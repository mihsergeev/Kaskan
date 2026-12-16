//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Владельцы файлов из SBOM: какому deb-пакету принадлежит найденный Syft пакет языка
// (/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA -> python3-jaraco.context).
// По этой связи панель проверяет решение Ubuntu для той копии компонента, которая реально стоит:
// системный модуль из deb исправлен патчем в ревизии Ubuntu, а копия той же библиотеки внутри
// setuptools или venv - нет (backend/app/match/ubuntu.py).
//
// Только чтение: dpkg -S не вызывается, читаются /var/lib/dpkg/info/*.list, и ищутся в них только
// пути из SBOM (их тысячи), без индекса всех файлов системы. Память - набор путей SBOM, файлы
// списков читаются построчно. Время и объем чтения ограничены.

const (
	maxOwnerPaths     = 20000
	maxOwnerListBytes = 512 << 20 // все *.list вместе; на обычном сервере - десятки мегабайт
	maxOwnerLists     = 100000
	ownersTimeout     = 30 * time.Second
)

// FileOwners - путь из SBOM -> deb-пакет. Checked: сверка прошла целиком, путь без владельца -
// не из deb (pip, venv, сборка приложения). Без Checked панель решений по копиям не принимает.
type FileOwners struct {
	Checked bool              `json:"checked"`
	Paths   int               `json:"paths"`
	Owners  map[string]string `json:"owners,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// путь первого места компонента в CycloneDX от Syft; панель берет тот же (report.py sbom_packages)
var sbomLocation0 = regexp.MustCompile(`"name":"syft:location:0:path","value":("(?:[^"\\]|\\.)*")`)

// sbomLocationPaths - пути компонентов из готового SBOM (без разбора всего документа в память).
func sbomLocationPaths(doc []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range sbomLocation0.FindAllSubmatch(doc, -1) {
		var p string
		if json.Unmarshal(m[1], &p) != nil || p == "" || seen[p] {
			continue
		}
		// базы самих пакетных менеджеров: у пакетов ОС место - status dpkg, владельца у него нет
		if a := absPath(p); strings.HasPrefix(a, "/var/lib/dpkg/") || strings.HasPrefix(a, "/var/lib/rpm/") ||
			strings.HasPrefix(a, "/lib/apk/") {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= maxOwnerPaths {
			break
		}
	}
	return out
}

// absPath - путь от корня. Syft при сканировании каталога «/» пишет пути без ведущей косой
// (var/lib/dpkg/status), а списки dpkg - с ней. Ключом владельца остается строка из SBOM:
// по ней панель находит владельца (report.py sbom_packages).
func absPath(p string) string {
	if strings.HasPrefix(p, "/") {
		return p
	}
	return "/" + strings.TrimPrefix(p, "./")
}

// usrMerged - /bin, /lib... ссылки на /usr/bin, /usr/lib (usrmerge): dpkg хранит старые пути.
func usrMerged() bool {
	fi, err := os.Lstat(hostPath("bin"))
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

var mergedDirs = []string{"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"}

// canonPath сводит /lib/x и /usr/lib/x к одному пути на системе с usrmerge.
func canonPath(p string, merged bool) string {
	p = filepath.Clean(p)
	if !merged {
		return p
	}
	for _, d := range mergedDirs {
		if strings.HasPrefix(p+"/", d) || strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return p
}

var errOwnersBudget = errors.New("dpkg file lists are larger than the read limit")

// dpkgOwners - владелец каждого пути из paths по спискам файлов dpkg. Имя пакета - имя файла
// списка без .list (python3-jwt, libssl3t64:amd64).
func dpkgOwners(ctx context.Context, paths []string) (map[string]string, error) {
	merged := usrMerged()
	want := make(map[string][]string, len(paths))
	for _, p := range paths {
		c := canonPath(absPath(p), merged)
		want[c] = append(want[c], p)
	}
	dir := hostPath("var/lib/dpkg/info")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	owners := map[string]string{}
	var total int64
	lists := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".list") {
			continue
		}
		if lists++; lists > maxOwnerLists {
			return nil, errOwnersBudget
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pkg := strings.TrimSuffix(name, ".list")
		n, err := scanList(filepath.Join(dir, name), maxOwnerListBytes-total, func(line string) {
			for _, orig := range want[canonPath(line, merged)] {
				if _, ok := owners[orig]; !ok {
					owners[orig] = pkg
				}
			}
		})
		total += n
		if err != nil {
			return nil, err
		}
	}
	return owners, nil
}

func scanList(path string, budget int64, fn func(string)) (int64, error) {
	if budget <= 0 {
		return 0, errOwnersBudget
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, nil // пакет удаляется прямо сейчас: его список пропускаем
	}
	defer f.Close()
	var n int64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := sc.Bytes()
		n += int64(len(line)) + 1
		if n > budget {
			return n, errOwnersBudget
		}
		if len(line) > 0 && line[0] == '/' {
			fn(string(bytes.TrimRight(line, "\r")))
		}
	}
	return n, nil
}

// collectFileOwners - владельцы путей SBOM хоста. Нет SBOM или dpkg - блока нет.
func collectFileOwners(ctx context.Context, r *Report) {
	if len(r.SBOM) == 0 || !exists("var/lib/dpkg/info") {
		return
	}
	paths := sbomLocationPaths(r.SBOM)
	fo := &FileOwners{Paths: len(paths)}
	r.FileOwners = fo
	if len(paths) == 0 {
		fo.Checked = true
		return
	}
	octx, cancel := context.WithTimeout(ctx, ownersTimeout)
	defer cancel()
	owners, err := dpkgOwners(octx, paths)
	if err != nil {
		fo.Error = clip(err.Error(), 300)
		return
	}
	fo.Checked = true
	fo.Owners = owners
}
