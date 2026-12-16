//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // MD5 - формат dpkg md5sums, не защита
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

// Целостность и происхождение установленных копий компонентов из SBOM. Только чтение: dpkg -V не
// вызывается, найденные файлы не запускаются.
//
// 1. Целостность deb-пакетов (FileIntegrity). Версия dpkg не говорит, что лежит на диске: файл
// пакета могли поправить руками или подменить. Для каждого deb-пакета, которому принадлежит путь
// SBOM (owners.go), агент сверяет MD5 его файлов с /var/lib/dpkg/info/<пакет>.md5sums - как dpkg -V,
// но без запуска dpkg. Сверяется весь пакет, а не один путь SBOM: у пакета Python путь SBOM - это
// METADATA, а правят обычно код рядом. Отсутствующий файл изменением не считается (path-exclude в
// dpkg.cfg.d убирает документацию на минимальных образах), конфигурационные файлы в md5sums не входят.
// Панель не подтверждает решением Ubuntu и не принимает без явной пометки ручное решение по копии,
// файлы которой отличаются от пакета.
//
// 2. SHA-256 и сборка бинарников (Binaries). Для Go-бинарников из SBOM - SHA-256 файла и данные
// сборки из самого ELF (debug/buildinfo: основной модуль, версия, vcs.revision, vcs.modified, версия
// Go), для остальных путей SBOM без deb-владельца - SHA-256. Это самоотчет агента, а не подписанная
// аттестация: панель только показывает его и привязывает к SHA ручное решение, версию сопоставления
// он не меняет.

const (
	maxIntegrityBytes   = 1 << 30 // MD5 всех файлов пакетов-владельцев за сбор
	maxIntegrityFiles   = 200000
	maxMD5SumsBytes     = 16 << 20 // один файл md5sums
	integrityTimeout    = 45 * time.Second
	maxChangedListed    = 20
	maxHashPaths        = 5000
	maxHashBytes        = 2 << 30 // SHA-256 бинарников и файлов без владельца за сбор
	maxHashFileBytes    = 1 << 30
	maxGoBinaries       = 300
	binariesTimeout     = 60 * time.Second
	integrityOK         = "ok"
	integrityChanged    = "changed"
	integrityNoSums     = "no_md5sums"
	integrityUnchecked  = "unchecked"
	integrityUnlisted   = "unlisted"
	errIntegrityTooMany = "too many files or bytes to verify"
)

// FileIntegrity - сверка файлов deb-пакетов-владельцев с md5sums. Checked - все пакеты сверены в
// пределах лимитов. Paths - путь SBOM -> ok (MD5 совпал) | changed | unlisted (строки в md5sums
// нет), только для сверенных пакетов.
type FileIntegrity struct {
	Checked  bool                     `json:"checked"`
	Packages map[string]*PkgIntegrity `json:"packages,omitempty"`
	Paths    map[string]string        `json:"paths,omitempty"`
	Error    string                   `json:"error,omitempty"`
}

// PkgIntegrity - итог по пакету: ok | changed | no_md5sums | unchecked (не хватило времени или
// лимита). Changed - первые измененные файлы с их фактическим MD5: по нему панель видит, что
// измененный файл поменялся снова.
type PkgIntegrity struct {
	Status       string        `json:"status"`
	Files        int           `json:"files"`
	Missing      int           `json:"missing,omitempty"`
	Changed      []ChangedFile `json:"changed,omitempty"`
	ChangedCount int           `json:"changed_count,omitempty"`
}

type ChangedFile struct {
	Path string `json:"path"`
	MD5  string `json:"md5"`
}

type budget struct {
	bytes int64
	files int
}

func (b *budget) take(size int64) bool {
	if b.files <= 0 || size > b.bytes {
		return false
	}
	b.files--
	b.bytes -= size
	return true
}

// dpkgDiversions - пути, которые другой пакет отвел в сторону (dpkg-divert): по такому пути лежит
// чужой файл, и сверять его с md5sums исходного пакета нельзя. Файл - тройки строк: откуда, куда, кто.
func dpkgDiversions(merged bool) map[string]bool {
	out := map[string]bool{}
	data, err := readSmall("var/lib/dpkg/diversions", 4<<20)
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i := 0; i+1 < len(lines); i += 3 {
		for _, p := range lines[i : i+2] {
			if strings.HasPrefix(p, "/") {
				out[canonPath(p, merged)] = true
			}
		}
	}
	return out
}

func collectFileIntegrity(ctx context.Context, r *Report) {
	fo := r.FileOwners
	if fo == nil || !fo.Checked || len(fo.Owners) == 0 {
		return
	}
	ictx, cancel := context.WithTimeout(ctx, integrityTimeout)
	defer cancel()
	r.FileIntegrity = verifyOwners(ictx, fo.Owners, &budget{bytes: maxIntegrityBytes, files: maxIntegrityFiles})
}

// verifyOwners сверяет пакеты-владельцы путей SBOM (owners: путь SBOM -> имя .list пакета).
func verifyOwners(ctx context.Context, owners map[string]string, b *budget) *FileIntegrity {
	merged := usrMerged()
	diverted := dpkgDiversions(merged)
	byPkg := map[string][]string{}
	for p, pkg := range owners {
		byPkg[pkg] = append(byPkg[pkg], p)
	}
	pkgs := make([]string, 0, len(byPkg))
	for pkg := range byPkg {
		pkgs = append(pkgs, pkg)
	}
	sort.Strings(pkgs)
	fi := &FileIntegrity{Checked: true, Packages: map[string]*PkgIntegrity{}, Paths: map[string]string{}}
	for _, pkg := range pkgs {
		if ctx.Err() != nil {
			fi.Packages[pkg] = &PkgIntegrity{Status: integrityUnchecked}
			fi.Checked = false
			fi.Error = "timeout"
			continue
		}
		pi, listed, changed := verifyPackage(ctx, pkg, merged, diverted, b)
		fi.Packages[pkg] = pi
		if pi.Status == integrityUnchecked {
			fi.Checked = false
			if fi.Error == "" {
				fi.Error = errIntegrityTooMany
				if ctx.Err() != nil {
					fi.Error = "timeout"
				}
			}
		}
		if pi.Status != integrityOK && pi.Status != integrityChanged {
			continue
		}
		for _, p := range byPkg[pkg] {
			c := canonPath(absPath(p), merged)
			switch {
			case changed[c]:
				fi.Paths[p] = integrityChanged
			case listed[c]:
				fi.Paths[p] = integrityOK
			default:
				fi.Paths[p] = integrityUnlisted
			}
		}
	}
	return fi
}

// verifyPackage - MD5 каждого файла пакета против его md5sums. Возвращает итог, пути из md5sums и
// измененные пути (канонические, с ведущей косой).
func verifyPackage(ctx context.Context, pkg string, merged bool, diverted map[string]bool,
	b *budget) (*PkgIntegrity, map[string]bool, map[string]bool) {
	pi := &PkgIntegrity{Status: integrityOK}
	listed, changed := map[string]bool{}, map[string]bool{}
	f, err := os.Open(hostPath("var/lib/dpkg/info/" + pkg + ".md5sums"))
	if err != nil {
		pi.Status = integrityNoSums
		return pi, listed, changed
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, maxMD5SumsBytes))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		if ctx.Err() != nil {
			pi.Status = integrityUnchecked
			return pi, listed, changed
		}
		sum, rel, ok := strings.Cut(strings.TrimRight(sc.Text(), "\r"), "  ")
		if !ok || len(sum) != 32 || rel == "" {
			continue
		}
		c := canonPath(absPath(rel), merged)
		listed[c] = true
		if diverted[c] {
			continue
		}
		got, err := md5File(hostPath(c), b)
		switch {
		case errors.Is(err, os.ErrNotExist):
			pi.Missing++
			continue
		case errors.Is(err, errBudget):
			pi.Status = integrityUnchecked
			return pi, listed, changed
		case err != nil:
			// нет прав, каталог вместо файла, ошибка чтения: о содержимом ничего не известно
			got = "unreadable"
		}
		pi.Files++
		if !strings.EqualFold(got, sum) {
			changed[c] = true
			pi.ChangedCount++
			if len(pi.Changed) < maxChangedListed {
				pi.Changed = append(pi.Changed, ChangedFile{Path: clip(c, 500), MD5: got})
			}
		}
	}
	if sc.Err() != nil {
		pi.Status = integrityUnchecked
		return pi, listed, changed
	}
	if pi.ChangedCount > 0 {
		pi.Status = integrityChanged
	}
	return pi, listed, changed
}

var errBudget = errors.New("read limit")

// binaryOpen - файлы пакетов и бинарники из SBOM: обычные файлы обычных и сетевых ФС (openRegularWith)
var binaryOpen = openOpts{diskOnly: true, allowNetwork: true}

func md5File(p string, b *budget) (string, error) {
	// пути из md5sums пакетов: каталог по пути может оказаться в руках пользователя (ссылка на /proc,
	// файл fuse) - читаем только файлы обычных ФС и не больше их размера
	f, _, err := openRegularWith(p, binaryOpen)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("not a regular file")
	}
	if !b.take(st.Size()) {
		return "", errBudget
	}
	h := md5.New() //nolint:gosec
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------------------------------------------------------------- бинарники

// Binaries - SHA-256 файлов из SBOM: Go-бинарников и путей без deb-владельца. Checked - все
// кандидаты обработаны в пределах лимитов, Skipped - сколько не вошло.
type Binaries struct {
	Checked bool              `json:"checked"`
	Paths   int               `json:"paths"`
	SHA256  map[string]string `json:"sha256,omitempty"`
	Go      []GoBuild         `json:"go,omitempty"`
	Skipped int               `json:"skipped,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// GoBuild - данные сборки Go-бинарника из его ELF (runtime/debug.BuildInfo). Пустое поле - в
// бинарнике его нет; догадок из имени файла или строки версии здесь нет.
type GoBuild struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	GoVersion string `json:"go_version,omitempty"`
	Package   string `json:"package,omitempty"`
	Module    string `json:"module,omitempty"`
	Version   string `json:"version,omitempty"`
	VCS       string `json:"vcs,omitempty"`
	Revision  string `json:"revision,omitempty"`
	Time      string `json:"time,omitempty"`
	Modified  *bool  `json:"modified,omitempty"`
}

var golangPurl = []byte(`"purl":"pkg:golang/`)
var anyPurl = []byte(`"purl":"`)

// sbomGoPaths - места компонентов Go (purl pkg:golang/) в SBOM: бинарники с buildinfo. В CycloneDX
// от Syft поле purl идет перед properties, а следующее purl - уже другой компонент.
func sbomGoPaths(doc []byte) []string {
	seen := map[string]bool{}
	var out []string
	rest := doc
	for {
		i := bytes.Index(rest, golangPurl)
		if i < 0 {
			break
		}
		rest = rest[i+len(golangPurl):]
		window := rest
		if j := bytes.Index(rest, anyPurl); j >= 0 {
			window = rest[:j]
		}
		if m := sbomLocation0.FindSubmatch(window); m != nil {
			var p string
			if json.Unmarshal(m[1], &p) == nil && p != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func collectBinaries(ctx context.Context, r *Report) {
	if len(r.SBOM) == 0 {
		return
	}
	goPaths := sbomGoPaths(r.SBOM)
	var plain []string
	// без проверенных владельцев не понять, какой путь не из deb: тогда только Go-бинарники
	if fo := r.FileOwners; fo != nil && fo.Checked {
		for _, p := range sbomLocationPaths(r.SBOM) {
			if _, own := fo.Owners[p]; !own {
				plain = append(plain, p)
			}
		}
	}
	if len(goPaths) == 0 && len(plain) == 0 {
		return
	}
	bctx, cancel := context.WithTimeout(ctx, binariesTimeout)
	defer cancel()
	r.Binaries = hashBinaries(bctx, goPaths, plain, &budget{bytes: maxHashBytes, files: maxHashPaths})
}

func hashBinaries(ctx context.Context, goPaths, plain []string, b *budget) *Binaries {
	out := &Binaries{Checked: true, SHA256: map[string]string{}}
	isGo := map[string]bool{}
	var todo []string
	for _, p := range goPaths {
		isGo[p] = true
		todo = append(todo, p)
	}
	for _, p := range plain {
		if !isGo[p] {
			todo = append(todo, p)
		}
	}
	out.Paths = len(todo)
	for _, p := range todo {
		if ctx.Err() != nil {
			out.Skipped++
			out.Error = "timeout"
			continue
		}
		sum, build, err := hashFile(hostPath(strings.TrimPrefix(absPath(p), "/")), b, isGo[p] && len(out.Go) < maxGoBinaries)
		if err != nil {
			if errors.Is(err, errBudget) {
				out.Skipped++
				out.Error = "read limit"
			}
			continue // нет файла, нет прав, не обычный файл: SHA не известен
		}
		out.SHA256[p] = sum
		if build != nil {
			build.Path = p
			out.Go = append(out.Go, *build)
		}
	}
	out.Checked = out.Skipped == 0
	return out
}

// hashFile - SHA-256 файла и, если просили, buildinfo из того же открытого файла.
func hashFile(p string, b *budget, wantGo bool) (sum string, build *GoBuild, err error) {
	// путь из SBOM мог оказаться в каталоге пользователя: FIFO, ссылка на устройство, на /proc или файл fuse
	f, _, err := openRegularWith(p, binaryOpen)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", nil, err
	}
	if !st.Mode().IsRegular() {
		return "", nil, fmt.Errorf("not a regular file")
	}
	if st.Size() > maxHashFileBytes || !b.take(st.Size()) {
		return "", nil, errBudget
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, st.Size())); err != nil {
		return "", nil, err
	}
	sum = hex.EncodeToString(h.Sum(nil))
	if wantGo {
		build = readGoBuild(f)
		if build != nil {
			build.SHA256, build.Size = sum, st.Size()
		}
	}
	return sum, build, nil
}

// readGoBuild читает buildinfo из ELF, не запуская файл. Не Go-бинарник или поврежденный - nil.
func readGoBuild(r io.ReaderAt) (out *GoBuild) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	bi, err := buildinfo.Read(r)
	if err != nil {
		return nil
	}
	return fromBuildInfo(bi)
}

func fromBuildInfo(bi *debug.BuildInfo) *GoBuild {
	g := &GoBuild{
		GoVersion: clip(bi.GoVersion, 40), Package: clip(bi.Path, 300),
		Module: clip(bi.Main.Path, 300), Version: clip(bi.Main.Version, 200),
	}
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs":
			g.VCS = clip(s.Value, 16)
		case "vcs.revision":
			g.Revision = clip(s.Value, 80)
		case "vcs.time":
			g.Time = clip(s.Value, 40)
		case "vcs.modified":
			m := s.Value == "true"
			g.Modified = &m
		}
	}
	return g
}
