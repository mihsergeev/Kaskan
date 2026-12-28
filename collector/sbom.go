//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"golang.org/x/sys/unix"
	// драйвер SQLite (чистый Go) для каталогизатора новых баз RPM
	_ "modernc.org/sqlite"
)

const maxSBOMBytes = 48 << 20

// Каталоги, которые не сканируем: виртуальные ФС, данные контейнеров (их
// образы - отдельная тема этапа 6), кэши, журналы и данные СУБД. Пакеты там
// не установлены, а время и диск тратятся.
var sbomExcludes = []string{
	"./proc", "./sys", "./dev", "./run", "./tmp", "./var/tmp", "./lost+found",
	"./var/lib/docker", "./var/lib/containerd", "./var/lib/containers", "./var/lib/kubelet",
	"./var/lib/lxc", "./var/lib/lxd", "./var/lib/snapd", "./snap",
	"./var/cache", "./var/log", "./var/spool", "./var/lib/apt/lists",
	"./var/lib/postgresql", "./var/lib/mysql", "./var/lib/mongodb", "./var/lib/elasticsearch",
	"./mnt", "./media", "./swapfile", "./swap.img",
	"./home/*/.cache", "./root/.cache",
	// кэш npm: архивы под хэшами, установленных пакетов там нет (десятки тысяч файлов)
	"./home/*/.npm/_cacache", "./root/.npm/_cacache",
	// много файлов и ни одного пакета: документация, локали, иконки,
	// заголовки и исходники ядра, модули и прошивки (ядро берем из uname и dpkg)
	"./usr/share/doc", "./usr/share/man", "./usr/share/info", "./usr/share/locale", "./usr/share/i18n",
	"./usr/share/icons", "./usr/share/fonts", "./usr/share/zoneinfo", "./usr/share/help", "./usr/share/X11",
	"./usr/share/mime", "./usr/share/themes", "./usr/share/pixmaps", "./usr/share/backgrounds",
	"./usr/include", "./usr/src", "./usr/lib/modules", "./lib/modules", "./usr/lib/firmware", "./lib/firmware",
	"./boot", "./usr/lib/debug",
	// образы, тома и база других дистрибутивов Kubernetes (k0s, k3s, RKE2, MicroK8s, Longhorn,
	// local-path, OpenEBS). Их бинарники (./var/lib/k0s/bin, ./var/lib/rancher/k3s/data) сканируем
	"./var/lib/k0s/containerd", "./var/lib/k0s/kubelet", "./var/lib/k0s/etcd", "./var/lib/k0s/run",
	"./var/lib/rancher/k3s/agent/containerd", "./var/lib/rancher/k3s/server/db", "./var/lib/rancher/k3s/storage",
	"./var/lib/rancher/rke2/agent/containerd", "./var/lib/rancher/rke2/server/db",
	"./var/snap/microk8s/common/var/lib/containerd", "./var/lib/longhorn", "./var/lib/etcd",
	"./opt/local-path-provisioner", "./var/openebs",
}

// Файлы, в которых пакетов не бывает, где бы они ни лежали: картинки, видео, звук, шрифты,
// карты исходников, страницы и документация (и rdoc Ruby), заголовки C, исходники Go (пакеты Go
// агент находит в бинарниках по buildinfo), байт-код Python, служебные каталоги
// систем контроля версий. Это то же правило, что исключения ./usr/share/icons и ./usr/share/doc,
// только по имени: загрузки сайта, node_modules, site-packages. Ни один каталогизатор Syft их не
// ищет: ни по имени (пакеты npm находятся по package.json, Python - по METADATA, плагины
// WordPress - по *.php), ни по MIME (бинарные каталогизаторы берут только исполняемые ELF, PE и
// Mach-O). Это проверяет TestSBOMSkipNotWantedBySyft по шаблонам каталогизаторов из исходников
// Syft: при обновлении Syft тест укажет на каталогизатор, которому эти файлы нужны.
//
// Исключение Syft по шаблону пропускает и каталог с таким именем целиком, поэтому в списке нет
// js и css: каталоги пакетов npm bn.js, chart.js, normalize.css - обычное дело, и их package.json
// пропал бы молча.
//
// А индекс Syft держит в памяти каждый файл дерева (около 2 КБ на файл) все время прохода и
// открывает каждый ради MIME. Подсчет перед SBOM (sbomCount) их тоже не считает: бюджет файлов
// идет на те, где пакеты бывают.
var sbomSkipExts = map[string]bool{
	"jpg": true, "jpeg": true, "png": true, "gif": true, "webp": true, "avif": true, "heic": true,
	"bmp": true, "tif": true, "tiff": true, "ico": true, "svg": true, "psd": true,
	"mp3": true, "mp4": true, "m4a": true, "m4v": true, "avi": true, "mov": true, "mkv": true,
	"webm": true, "wav": true, "ogg": true, "oga": true, "ogv": true, "flac": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
	"map": true, "html": true, "htm": true, "md": true, "markdown": true, "rst": true, "ri": true,
	"h": true, "hpp": true, "pyc": true, "go": true,
}

// каталоги с тем же свойством (по имени, где бы ни лежали)
var sbomSkipDirNames = map[string]bool{"__pycache__": true, ".git": true, ".svn": true, ".hg": true}

// sbomSkipName - файл или каталог, который не отдается Syft по имени. Расширение - целиком
// строчными или целиком заглавными буквами: так же совпадает шаблон Syft (sbomSkipPatterns),
// а подсчет и Syft должны пропускать одно и то же.
func sbomSkipName(name string) bool {
	if sbomSkipDirNames[name] {
		return true
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return false
	}
	ext := name[i+1:]
	if sbomSkipExts[ext] {
		return true
	}
	low := strings.ToLower(ext)
	return low != ext && strings.ToUpper(ext) == ext && sbomSkipExts[low]
}

// sbomSkipPatterns - те же правила для Syft: два шаблона с вариантами, а не по шаблону на
// расширение (Syft сверяет каждый путь с каждым исключением).
func sbomSkipPatterns() []string {
	exts := make([]string, 0, 2*len(sbomSkipExts))
	for e := range sbomSkipExts {
		exts = append(exts, e, strings.ToUpper(e))
	}
	sort.Strings(exts)
	dirs := make([]string, 0, len(sbomSkipDirNames))
	for d := range sbomSkipDirNames {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	return []string{"**/*.{" + strings.Join(exts, ",") + "}", "**/{" + strings.Join(dirs, ",") + "}"}
}

// sbomFileBudget - сколько файлов отдаем Syft. Перед каталогизацией он держит в
// памяти индекс всех файлов дерева (около 2 КБ на файл), и на сервере с
// сотнями тысяч файлов данных агент упирался в MemoryMax=1G своей службы.
// lowerPriority выводит его из предела кучи (sbomBudgetFor): 150 тыс. при MemoryMax=1G.
var sbomFileBudget = sbomBudgetFor(agentMemLimitDefault)

// мелкие каталоги не пропускаем: бюджет они не спасут, а пакеты в них бывают
var sbomMinSkip = 1000

// Здесь лежат пакеты ОС: эти каталоги не пропускаем даже сверх бюджета.
var sbomKeep = []string{
	"./usr", "./bin", "./sbin", "./lib", "./lib32", "./lib64", "./libx32", "./etc",
	"./var/lib/dpkg", "./var/lib/rpm", "./var/lib/apk", "./var/lib/pacman",
}

// Эти каталоги считаем по вложенным, а не целиком: пропустить можно ./var/lib/k0s, а не весь ./var.
var sbomSplit = map[string]bool{"./var": true, "./var/lib": true, "./opt": true, "./home": true, "./srv": true}

// sbomUnit - каталог, который целиком пропускается при нехватке бюджета.
func sbomUnit(rel string) string {
	parts := strings.Split(strings.TrimPrefix(rel, "./"), "/")
	unit := "./" + parts[0]
	for i := 1; i < len(parts)-1 && sbomSplit[unit]; i++ {
		unit += "/" + parts[i]
	}
	return unit
}

func sbomKept(unit string) bool {
	if sbomSplit[unit] {
		return true // файлы прямо в ./var или ./opt
	}
	for _, k := range sbomKeep {
		if unit == k || strings.HasPrefix(unit, k+"/") || strings.HasPrefix(k, unit+"/") {
			return true
		}
	}
	return false
}

// Драйверы хранения Docker: каталог данных Docker - это <root>/<драйвер> рядом с <root>/image/<драйвер>.
var dockerDrivers = map[string]bool{
	"overlay2": true, "vfs": true, "btrfs": true, "zfs": true, "fuse-overlayfs": true, "aufs": true, "devicemapper": true,
}

// containerRoot узнает каталог данных Docker или containerd по каталогу внутри него и возвращает
// корень. Стандартные /var/lib/docker и /var/lib/containerd уже в исключениях, а этот признак
// ловит нестандартные (data-root в /data, второй dockerd): там файловые системы контейнеров, и
// в SBOM хоста они дают чужие пакеты, вплоть до apk рядом с deb.
func containerRoot(root, rel, name string) string {
	parent := path.Dir(rel) // path.Dir чистит путь: "./a/b" -> "a"
	if parent == "." {
		return ""
	}
	parent = "./" + parent
	// корень данных Docker и containerd создает их демон от root, без записи для группы и остальных. Иначе
	// любой, кто пишет в каталог (взломанный www-data в /var/www), прятал бы его от SBOM подкаталогом
	// io.containerd.x или overlay2 с image/overlay2
	if !rootOnlyDir(filepath.Join(root, filepath.FromSlash(parent))) {
		return ""
	}
	if strings.HasPrefix(name, "io.containerd.") {
		return parent
	}
	if dockerDrivers[name] {
		if st, err := os.Stat(filepath.Join(root, filepath.FromSlash(parent), "image", name)); err == nil && st.IsDir() {
			return parent
		}
	}
	return ""
}

// rootOnlyDir - каталог (не ссылка) принадлежит root или самому агенту и недоступен на запись группе и остальным
func rootOnlyDir(p string) bool {
	var st unix.Stat_t
	if unix.Lstat(p, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 {
		return false
	}
	return st.Uid == 0 || st.Uid == uint32(os.Geteuid())
}

// sbomMatcher - исключения обхода. Точные пути (каталоги списка, точки монтирования) ищутся в
// таблице, по path.Match идут только шаблоны. Раньше каждый файл сверялся со всеми исключениями
// по очереди, а на сервере k0s с сотней контейнеров их было ~3000 (точки монтирования rootfs и
// томов подов): path.Match дочитывает шаблон до конца и при несовпадении, ~1 мс на файл, 330 тыс.
// файлов - больше 5 минут процессора, а со CPUQuota=50% службы подсчет не успевал за время SBOM.
type sbomMatcher struct {
	literal map[string]bool
	globs   []string
}

func newSBOMMatcher(excludes []string) sbomMatcher {
	m := sbomMatcher{literal: make(map[string]bool, len(excludes))}
	for _, p := range excludes {
		if strings.ContainsAny(p, `*?[\`) {
			m.globs = append(m.globs, p)
		} else {
			m.literal[p] = true
		}
	}
	return m
}

func (m sbomMatcher) match(rel string) bool {
	if m.literal[rel] {
		return true
	}
	for _, p := range m.globs {
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
	}
	return false
}

// sbomCompact убирает исключения, которые уже покрыты другими: путь внутри исключенного каталога
// (точки монтирования контейнеров под ./run и ./var/lib/kubelet) и повторы. Обход в такой путь и
// так не зайдет, а Syft сверяет с каждым исключением каждый свой путь.
func sbomCompact(excludes []string) []string {
	m := newSBOMMatcher(excludes)
	seen := make(map[string]bool, len(excludes))
	out := make([]string, 0, len(excludes))
	for _, p := range excludes {
		if seen[p] || sbomCovered(p, m) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// sbomCovered - исключен ли какой-нибудь из каталогов выше rel ("./a/b/c" -> "./a", "./a/b").
func sbomCovered(rel string, m sbomMatcher) bool {
	s := strings.TrimPrefix(rel, "./")
	for i := 0; i < len(s); i++ {
		if s[i] == '/' && m.match("./"+s[:i]) {
			return true
		}
	}
	return false
}

// sbomBudget считает файлы дерева без исключенных (обход потоковый, память не
// растет) и, если их больше бюджета, пропускает самые большие каталоги без
// пакетов ОС, пока не уложится. Возвращает новые исключения и их список для отчета.
func sbomBudget(ctx context.Context, root string, excludes []string, budget int) ([]string, []string, error) {
	extra, skipped, _, err := sbomCount(ctx, root, excludes, budget, nil)
	return extra, skipped, err
}

// sbomNamed находит при подсчете поддеревья, где есть только файлы, пропускаемые по имени
// (sbomSkipName): каталог загрузок сайта, медиатека. Сами файлы Syft и так не индексирует, но
// обходит: lstat каждого (сотни тысяч картинок - сотни мегабайт кэша inode и dentry в памяти
// службы и минуты чтения диска с IOSchedulingClass=idle), сверка каждого пути со всеми
// исключениями. Такое поддерево уходит в исключения Syft одним каталогом - верхним из чистых.
// Раньше такие каталоги пропускались по бюджету файлов вместе с соседними пакетами (node_modules
// сайта рядом с загрузками), теперь в бюджет они не входят вовсе.
//
// Обход WalkDir идет в глубину, поэтому хватает стека открытых каталогов: память - по глубине
// дерева, а не по числу каталогов.
type sbomNamed struct {
	stack []sbomNamedDir
	pure  []sbomNamedDir // найденные чистые поддеревья, верхние
}

type sbomNamedDir struct {
	rel             string
	relevant, named int // файлы поддерева: идут в Syft / пропускаются по имени
	mark            int // len(pure) при входе: чистые ниже этого каталога
}

var (
	// sbomNamedHugeFactor - во сколько раз больше бюджета файлов по имени делает каталог огромным
	sbomNamedHugeFactor = 4
	sbomNamedDirMin     = 1000 // мелкие чистые каталоги не исключаем: пользы мало, а каждое исключение Syft сверяет с каждым путем
	sbomNamedDirMax     = 32
)

func newSBOMNamed() *sbomNamed { return &sbomNamed{stack: []sbomNamedDir{{rel: "."}}} }

func sbomParent(rel string) string { return rel[:strings.LastIndexByte(rel, '/')] }

// at закрывает каталоги, из которых обход уже вышел, и возвращает каталог parent.
func (n *sbomNamed) at(parent string) *sbomNamedDir {
	for len(n.stack) > 1 && n.stack[len(n.stack)-1].rel != parent {
		n.pop()
	}
	return &n.stack[len(n.stack)-1]
}

func (n *sbomNamed) pop() {
	d := n.stack[len(n.stack)-1]
	n.stack = n.stack[:len(n.stack)-1]
	up := &n.stack[len(n.stack)-1]
	up.relevant += d.relevant
	up.named += d.named
	if d.relevant == 0 && d.named >= sbomNamedDirMin {
		n.pure = append(n.pure[:d.mark], d) // чистые внутри него покрыты им
	}
}

// enter - обход заходит в каталог rel.
func (n *sbomNamed) enter(rel string) {
	n.at(sbomParent(rel))
	n.stack = append(n.stack, sbomNamedDir{rel: rel, mark: len(n.pure)})
}

// file - файл в каталоге parent: в Syft (relevant) или пропуск по имени. Каталог, пропущенный
// подсчетом по другой причине (исключение, огромный, данные контейнеров, ошибка чтения), - как
// relevant: что в нем, неизвестно, и родителя целиком не исключаем.
func (n *sbomNamed) file(parent string, named bool) {
	d := n.at(parent)
	if named {
		d.named++
	} else {
		d.relevant++
	}
}

// done - верхние чистые поддеревья, самые большие первыми, не больше sbomNamedDirMax.
func (n *sbomNamed) done() []string {
	for len(n.stack) > 1 {
		n.pop()
	}
	sort.Slice(n.pure, func(i, j int) bool {
		if n.pure[i].named != n.pure[j].named {
			return n.pure[i].named > n.pure[j].named
		}
		return n.pure[i].rel < n.pure[j].rel
	})
	out := make([]string, 0, min(len(n.pure), sbomNamedDirMax))
	for _, d := range n.pure {
		if len(out) == sbomNamedDirMax {
			break
		}
		out = append(out, d.rel)
	}
	return out
}

// sbomCount - sbomBudget с памятью огромных каталогов. known - каталоги, в которых прошлый
// подсчет насчитал больше всего бюджета: они пропускаются без обхода. Возвращает и огромные
// каталоги этого подсчета (с числом файлов), в том числе когда подсчет оборвался по времени:
// найденное до обрыва верно и пригодится следующему сбору.
func sbomCount(ctx context.Context, root string, excludes []string, budget int,
	known map[string]int) ([]string, []string, map[string]int, error) {
	counts := map[string]int{}
	// файлы каталога, пропускаемые по имени: в бюджет не идут, но обход по ним тоже не бесконечен
	namedCounts := map[string]int{}
	// каталог, в котором файлов уже больше всего бюджета, все равно будет пропущен: дальше его
	// не обходим. Без этого подсчет /projects с миллионами файлов сам не укладывался во время.
	// Файлов по имени (картинок) для этого нужно в sbomNamedHugeFactor раз больше: они дешевле
	// (Syft их не индексирует), но обход миллионов картинок занимал бы весь сбор
	huge := map[string]bool{}
	var roots []string // найденные каталоги данных контейнеров
	var extra, skipped []string
	knownUnits := make([]string, 0, len(known))
	for u := range known {
		if !sbomKept(u) {
			knownUnits = append(knownUnits, u)
		}
	}
	sort.Slice(knownUnits, func(i, j int) bool {
		if known[knownUnits[i]] != known[knownUnits[j]] {
			return known[knownUnits[i]] > known[knownUnits[j]]
		}
		return knownUnits[i] < knownUnits[j]
	})
	// без обхода пропускаем только то, что и правда уйдет в исключения Syft. Раньше обход
	// пропускал все запомненные, а в исключения попадали первые 10: остальные и не считались,
	// и не исключались, и Syft шел в них целиком. Сверх предела запомненный каталог обходится
	// как обычный: на бюджете он снова станет огромным и уйдет в исключения, если есть место
	if len(knownUnits) > sbomKnownMax {
		knownUnits = knownUnits[:sbomKnownMax]
	}
	knownSkip := make(map[string]bool, len(knownUnits))
	for _, u := range knownUnits {
		knownSkip[u] = true
		extra = append(extra, u)
		skipped = append(skipped, fmt.Sprintf("%s: > %d (earlier count)", strings.TrimPrefix(u, "."), known[u]))
	}
	found := func() map[string]int {
		out := map[string]int{}
		for u := range huge {
			out[u] = counts[u] + namedCounts[u]
		}
		return out
	}
	exclude := newSBOMMatcher(excludes)
	named := newSBOMNamed()
	total, seen := 0, 0
	// обход без гонок с подменой каталога на FIFO или ссылку и без захода в точки autofs, сетевые и
	// виртуальные ФС, смонтированные после чтения списка монтирования (safefs_linux.go)
	err := safeWalkDir(ctx, mounts, root, sbomPolicy, func(p string, d fs.DirEntry, err error) error {
		if seen++; (seen%4096 == 0 || (d != nil && d.IsDir())) && ctx.Err() != nil {
			return ctx.Err()
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil || rel == "." {
			return nil
		}
		rel = "./" + filepath.ToSlash(rel)
		parent := sbomParent(rel)
		if exclude.match(rel) || sbomUnder(rel, roots) {
			if d != nil && d.IsDir() {
				named.file(parent, false)
				return filepath.SkipDir
			}
			return nil
		}
		if err != nil {
			named.file(parent, false)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// картинки, шрифты, байт-код: Syft их не получит (sbomSkipPatterns), в бюджет не идут
		if sbomSkipName(d.Name()) {
			named.file(parent, true)
			namedCounts[sbomUnit(rel)]++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if r := containerRoot(root, rel, d.Name()); r != "" {
				roots = append(roots, r)
				named.file(parent, false)
				return filepath.SkipDir
			}
			u := sbomUnit(rel + "/x")
			if knownSkip[u] {
				named.file(parent, false)
				return filepath.SkipDir
			}
			if huge[u] || ((counts[u] > budget || namedCounts[u] > sbomNamedHugeFactor*budget) && !sbomKept(u)) {
				huge[u] = true
				named.file(parent, false)
				return filepath.SkipDir
			}
			named.enter(rel)
			return nil
		}
		named.file(parent, false)
		counts[sbomUnit(rel)]++
		total++
		return nil
	})
	// подсчет не закончился (время вышло): SBOM в этот сбор не строим. Раньше здесь было
	// «исключений нет», и Syft шел по всему дереву, которое не успели даже сосчитать
	if err != nil {
		return nil, nil, found(), errSBOMCountCut
	}
	for _, r := range roots {
		extra = append(extra, r)
		skipped = append(skipped, strings.TrimPrefix(r, ".")+": container data")
	}
	// чистые поддеревья - в исключения, но не в список пропущенных: пакетов там нет, как и в
	// ./usr/share/icons. Только на места, оставшиеся после пропусков по бюджету (те важнее: без
	// них Syft пошел бы в огромный каталог); не уместились - Syft их обойдет, но не проиндексирует
	pure := named.done()
	withPure := func(extra []string) []string {
		for _, d := range pure {
			if len(extra) >= sbomExtraMax {
				break
			}
			extra = append(extra, d)
		}
		return extra
	}
	if total <= budget && len(huge) == 0 {
		return withPure(extra), sbomSkippedList(skipped), found(), nil
	}
	units := make([]string, 0, len(counts))
	for u, n := range counts {
		if n >= sbomMinSkip && !sbomKept(u) && !huge[u] {
			units = append(units, u)
		}
	}
	for u := range huge {
		units = append(units, u)
	}
	// огромные первыми: их пропуск обязателен (обход их не закончен), остальные - по размеру
	sort.Slice(units, func(i, j int) bool {
		if huge[units[i]] != huge[units[j]] {
			return huge[units[i]]
		}
		if counts[units[i]] != counts[units[j]] {
			return counts[units[i]] > counts[units[j]]
		}
		return units[i] < units[j]
	})
	left := 0 // огромные каталоги, которые не уместились в исключения
	for _, u := range units {
		if !huge[u] && total <= budget {
			continue
		}
		if len(extra) >= sbomExtraMax {
			if huge[u] {
				left++
			}
			continue
		}
		total -= counts[u]
		extra = append(extra, u)
		n := fmt.Sprintf("%d", counts[u])
		if huge[u] {
			n = fmt.Sprintf("> %d", counts[u]+namedCounts[u])
		}
		skipped = append(skipped, fmt.Sprintf("%s: %s", strings.TrimPrefix(u, "."), n))
	}
	// огромный каталог обойден не до конца: без исключения Syft пошел бы в него целиком.
	// SBOM в этот сбор не строим, найденное запоминается и пригодится следующему подсчету
	if left > 0 {
		return nil, nil, found(), errSBOMTooManyHuge
	}
	return withPure(extra), sbomSkippedList(skipped), found(), nil
}

// sbomSkippedList укладывает список пропущенных в предел панели: лишние сводятся в одну строку.
func sbomSkippedList(skipped []string) []string {
	if len(skipped) <= sbomSkippedMax {
		return skipped
	}
	out := append([]string{}, skipped[:sbomSkippedMax-1]...)
	return append(out, fmt.Sprintf("... %d more directories", len(skipped)-(sbomSkippedMax-1)))
}

// sbomHuge - огромные каталоги хоста из прошлых подсчетов. Такой каталог пропускается всегда, а
// обход его ради решения «пропустить» стоил больше половины времени SBOM: на сервере с /projects
// и /app по 250 тыс. файлов с низким приоритетом ввода-вывода подсчет не успевал за отведенное
// время, и сбор приходил без SBOM. Память сохраняется в sbomHugeFile и переживает перезапуск
// службы (каждое обновление агента - перезапуск); без файла (разовый сбор, служба старого
// установщика без StateDirectory) - только в процессе, и после перезапуска первый подсчет полный.
// Раз в sbomHugeRecount подсчет снова полный: каталог мог уменьшиться.
var sbomHuge struct {
	sync.Mutex
	units  map[string]int
	at     time.Time // последний полный подсчет
	loaded bool      // sbomHugeFile уже прочитан
	saved  []byte    // что последним записано в sbomHugeFile
}

// sbomHugeFile - файл памяти огромных каталогов в каталоге состояния службы агента
// (StateDirectory= юнита, systemd передает путь в STATE_DIRECTORY). Пусто - не сохраняется.
var sbomHugeFile string

// sbomHugeFileMax - предел файла памяти: sbomExtraMax путей с числами - единицы килобайт.
const sbomHugeFileMax = 64 << 10

// sbomHugeState - содержимое sbomHugeFile.
type sbomHugeState struct {
	At    time.Time      `json:"at"`
	Units map[string]int `json:"units"`
	// Rules - по каким правилам считались файлы (sbomHugeRules). Файл других правил не
	// используется: каталог загрузок сайта, огромный при подсчете вместе с картинками, без
	// картинок (sbomSkipName) может оказаться маленьким, а по памяти пропускался бы неделю
	Rules int `json:"rules,omitempty"`
}

// sbomHugeRules - версия правил подсчета: 2 - картинки, шрифты и прочее по sbomSkipName не считаются.
const sbomHugeRules = 2

// sbomHugeLoad читает память из файла. Файл - недоверенный ввод (его мог испортить сбой диска или
// кто угодно с root): слишком большой, не разбирается, с датой из будущего или с любой негодной
// записью - не используется целиком, и подсчет будет полным, как без файла.
func sbomHugeLoad(p string) (map[string]int, time.Time, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, time.Time{}, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, sbomHugeFileMax+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(data) > sbomHugeFileMax {
		return nil, time.Time{}, errors.New("file too large")
	}
	var st sbomHugeState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, time.Time{}, err
	}
	if st.Rules != sbomHugeRules {
		return nil, time.Time{}, fmt.Errorf("counted by older rules (%d)", st.Rules)
	}
	if st.At.IsZero() || st.At.After(sbomNow().Add(time.Hour)) {
		return nil, time.Time{}, errors.New("bad time")
	}
	if len(st.Units) > sbomExtraMax {
		return nil, time.Time{}, errors.New("too many directories")
	}
	for u, n := range st.Units {
		if !sbomHugeUnitOK(u) || n <= 0 || n > 1_000_000_000 {
			return nil, time.Time{}, fmt.Errorf("bad entry %q", clip(u, 80))
		}
	}
	return st.Units, st.At, nil
}

// sbomHugeUnitOK - запись памяти похожа на то, что пишет сам подсчет: каталог-единица sbomUnit
// в виде "./путь" без шаблонов, "..", лишних косых и управляющих знаков, не с пакетами ОС.
func sbomHugeUnitOK(u string) bool {
	if len(u) < 3 || len(u) > 512 || !strings.HasPrefix(u, "./") || strings.ContainsAny(u, `*?[\`) {
		return false
	}
	for _, c := range u {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	rest := u[2:]
	if path.Clean(rest) != rest || rest == ".." || strings.HasPrefix(rest, "../") || strings.HasPrefix(rest, "/") {
		return false
	}
	return sbomUnit(u+"/x") == u && !sbomKept(u)
}

// sbomHugeSave записывает память в sbomHugeFile атомарно (временный файл, fsync, rename), только
// когда она изменилась: сбор раз в несколько часов не должен писать на диск без нужды. Вызывать
// под sbomHuge.Mutex.
func sbomHugeSave() {
	if sbomHugeFile == "" {
		return
	}
	units := sbomHuge.units
	if units == nil {
		units = map[string]int{}
	}
	data, err := json.Marshal(sbomHugeState{At: sbomHuge.at.UTC(), Units: units, Rules: sbomHugeRules})
	if err != nil || bytes.Equal(data, sbomHuge.saved) {
		return
	}
	if err := writeSync(sbomHugeFile, append(data, '\n'), 0o600); err != nil {
		log.Printf("sbom memo: %v", err)
		return
	}
	sbomHuge.saved = data
}

var (
	sbomHugeRecount = 7 * 24 * time.Hour
	// sbomKnownMax - сколько запомненных огромных каталогов пропускаем без обхода, sbomExtraMax -
	// общий предел исключений Syft сверх постоянных (запомненные, данные контейнеров и найденные
	// в этом подсчете). Панель принимает до sbomSkippedMax строк о пропущенных, лишние сводятся
	// в одну строку, а исключения от этого не урезаются.
	sbomKnownMax   = 32
	sbomExtraMax   = 64
	sbomSkippedMax = 20
	sbomNow        = time.Now
)

// sbomHugeKnown - что пропустить без обхода в этот сбор (nil - подсчет полный).
func sbomHugeKnown() map[string]int {
	sbomHuge.Lock()
	defer sbomHuge.Unlock()
	if !sbomHuge.loaded {
		sbomHuge.loaded = true
		if sbomHugeFile != "" {
			units, at, err := sbomHugeLoad(sbomHugeFile)
			switch {
			case err == nil:
				sbomHuge.units, sbomHuge.at = units, at
				sbomHuge.saved, _ = json.Marshal(sbomHugeState{At: at.UTC(), Units: units, Rules: sbomHugeRules})
			case !errors.Is(err, fs.ErrNotExist):
				log.Printf("sbom memo ignored: %v", err)
			}
		}
	}
	if len(sbomHuge.units) == 0 || sbomNow().Sub(sbomHuge.at) >= sbomHugeRecount {
		return nil
	}
	out := make(map[string]int, len(sbomHuge.units))
	for u, n := range sbomHuge.units {
		out[u] = n
	}
	return out
}

// sbomHugeRemember запоминает огромные каталоги подсчета. После полного подсчета (full) память
// заменяется - и тогда, когда он оборвался по времени: следующий сбор пропустит то, что успели
// найти, а не начнет полный подсчет снова. После подсчета с памятью добавляются найденные заново.
func sbomHugeRemember(found map[string]int, full bool) {
	sbomHuge.Lock()
	defer sbomHuge.Unlock()
	if full || sbomHuge.units == nil {
		sbomHuge.units = map[string]int{}
		sbomHuge.at = sbomNow()
	}
	for u, n := range found {
		sbomHuge.units[u] = n
	}
	sbomHugeSave()
}

func sbomUnder(rel string, roots []string) bool {
	for _, r := range roots {
		if rel == r || strings.HasPrefix(rel, r+"/") {
			return true
		}
	}
	return false
}

var errSBOMCountCut = errors.New("file count before SBOM did not finish in time")

var errSBOMTooManyHuge = errors.New("too many huge directories to skip before SBOM")

// Сетевые и виртуальные ФС: их не обходим, даже если смонтированы внутри /.
var skipFSTypes = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "9p": true, "afs": true,
	"ceph": true, "glusterfs": true, "lustre": true, "sshfs": true, "davfs": true, "s3fs": true,
	"proc": true, "sysfs": true, "devtmpfs": true, "tmpfs": true, "overlay": true, "squashfs": true,
	"autofs": true, "cgroup": true, "cgroup2": true, "debugfs": true, "tracefs": true, "securityfs": true,
	"bpf": true, "pstore": true, "configfs": true, "fusectl": true, "binfmt_misc": true, "mqueue": true,
	"hugetlbfs": true, "nsfs": true, "efivarfs": true, "devpts": true,
}

// unescapeMountPath - путь из /proc/mounts и mountinfo: ядро заменяет пробел, таб, перевод строки и обратную
// косую восьмеричными \040, \011, \012 и \134 (seq_file mangle). Раньше декодировался только пробел, и точка
// монтирования fuse с табом или обратной косой в имени не попадала в исключения: обход заходил внутрь
func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal3(s[i+1:i+4]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// globEscape - путь как шаблон, который совпадает только с ним самим: *, ?, [ и \ экранируются
func globEscape(p string) string {
	if !strings.ContainsAny(p, `*?[\`) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if strings.IndexByte(`*?[\`, p[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

func isOctal3(s string) bool {
	return len(s) == 3 && s[0] >= '0' && s[0] <= '3' && s[1] >= '0' && s[1] <= '7' && s[2] >= '0' && s[2] <= '7'
}

func mountExcludes(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[1] == "/" {
			continue
		}
		fstype := f[2]
		if skipFSTypes[fstype] || strings.HasPrefix(fstype, "fuse") {
			// пробел, таб, перевод строки и обратную косую /proc/mounts кодирует как \040, \011, \012, \134
			// в исключениях шаблоны (path.Match у агента, doublestar у Syft): путь точки монтирования - буквально
			p := globEscape(unescapeMountPath(f[1]))
			out = append(out, "."+p)
		}
	}
	return out
}

func collectSBOM(ctx context.Context, r *Report) {
	start := time.Now()
	stats := &SBOMStats{Format: "CycloneDX", ByType: map[string]int{}}
	r.SBOMStats = stats
	excludes := append([]string{}, sbomExcludes...)
	if data, err := readSmall("proc/self/mounts", 4<<20); err == nil {
		excludes = append(excludes, mountExcludes(data)...)
	}
	// точки монтирования контейнеров (тысячи на сервере Kubernetes) почти все внутри уже
	// исключенных ./run и ./var/lib/kubelet: ни подсчету, ни Syft они не нужны
	excludes = sbomCompact(excludes)
	known := sbomHugeKnown()
	extra, skipped, found, cerr := sbomCount(ctx, rootDir, excludes, sbomFileBudget, known)
	sbomHugeRemember(found, known == nil)
	stats.CountMs = time.Since(start).Milliseconds()
	if cerr != nil {
		stats.Error = cerr.Error()
		stats.DurationMs = time.Since(start).Milliseconds()
		return
	}
	excludes = append(excludes, extra...)
	stats.Skipped = skipped
	doc, count, err := sbomWithTimeout(ctx, rootDir, excludes)
	stats.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		stats.Error = clip(err.Error(), 300)
		return
	}
	r.SBOM = doc
	for k, v := range count {
		stats.ByType[k] = v
		stats.Components += v
	}
}

// sbomSlot - одновременно идет только один проход Syft. По таймауту sbomWithTimeout
// возвращается сразу, но сам проход Syft контекст проверяет не везде и может работать
// дальше, держа индекс файлов в памяти. Без этого следующий образ запускал новый проход
// рядом с недоделанным, и на сервере с десятком тяжелых образов агент упирался в
// MemoryMax=1G своей службы. Пока прошлый проход не закончился, новый не начинается.
var sbomSlot = make(chan struct{}, 1)

// sbomSlotSince - когда текущий проход Syft занял sbomSlot (UnixNano; 0 - слот свободен)
var sbomSlotSince atomic.Int64

// sbomStuckAfter - проход Syft, который держит слот дольше, считается зависшим. Сбор целиком ограничен 15 минутами.
// Раньше Syft открывал файлы обычным open, и FIFO, подмененный пользователем после проверки типа, держал open (и
// горутину, и индекс файлов в памяти) бесконечно. Теперь файлы Syft открывает только свой источник
// (sbomsource_linux.go) без таких гонок, а перезапуск службы остался последней защитой: от зависания, о котором
// агент не знает (чтение с корня на мертвом NFS)
var sbomStuckAfter = 30 * time.Minute

// sbomStuck - проход Syft занимает слот дольше sbomStuckAfter: освободить его может только новый процесс
func sbomStuck(now time.Time) bool {
	since := sbomSlotSince.Load()
	return since != 0 && now.Sub(time.Unix(0, since)) > sbomStuckAfter
}

// restartBeforeCollect - служба должна перезапуститься до сбора: проход Syft прошлого сбора завис
func restartBeforeCollect() bool { return sbomStuck(time.Now()) }

// buildSBOMFn - для тестов
var buildSBOMFn = buildSBOM

var errSBOMBusy = errors.New("previous SBOM pass is still running")

// sbomWithTimeout строит SBOM каталога в отдельной горутине: Syft не везде
// проверяет контекст и может паниковать на поврежденных файлах.
func sbomWithTimeout(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
	select {
	case sbomSlot <- struct{}{}:
		sbomSlotSince.Store(time.Now().UnixNano())
	case <-ctx.Done():
		return nil, nil, errSBOMBusy
	}
	type result struct {
		doc   []byte
		count map[string]int
		err   error
	}
	done := make(chan result, 1)
	go func() {
		var res result
		defer func() {
			if p := recover(); p != nil {
				res.err = fmt.Errorf("panic: %v", p)
			}
			sbomSlotSince.Store(0)
			<-sbomSlot
			done <- res
		}()
		res.doc, res.count, res.err = buildSBOMFn(ctx, root, excludes)
	}()
	select {
	case res := <-done:
		return res.doc, res.count, res.err
	case <-ctx.Done():
		return nil, nil, errors.New("timeout")
	}
}

// sbomConfig - настройки Syft для хоста и образов. WithParallelism(1): каталогизаторы
// и чтение файлов идут последовательно, без горутин (по умолчанию Syft берет
// NumCPU*4, на 8 ядрах - 32 одновременно, каждая со своими буферами).
//
// Связи «пакет владеет файлом» (PackageFileOwnership) не строим: при WithoutFiles файлов в SBOM
// нет, и в CycloneDX эти связи не попадают, а Syft на каждом удаленном дубле бинарника
// перебирает их все (RemoveRelationshipsByID): на хосте с тысячей пакетов dpkg это пятая часть
// процессора SBOM и десятки мегабайт кучи. Связи перекрытия (PackageFileOwnershipOverlap), по
// которым Syft убирает бинарники, принадлежащие пакету ОС, от них не зависят и остаются.
func sbomConfig() *syft.CreateSBOMConfig {
	return syft.DefaultCreateSBOMConfig().
		WithTool("kaskan-agent", version).
		WithParallelism(1).
		WithoutFiles().
		WithRelationshipsConfig(cataloging.DefaultRelationshipsConfig().WithPackageFileOwnership(false)).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults(pkgcataloging.InstalledTag))
}

func buildSBOM(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
	watchSyftTmp()
	// корень - он же база для абсолютных символических ссылок: внутри файловой системы контейнера
	// "/usr/lib" значит ее /usr/lib, а не хоста. Файлы Syft открывает только через этот источник
	// (sbomsource_linux.go): без гонок с подменой на FIFO, устройство или ссылку наружу
	src, err := newSafeDirSource(ctx, root, excludes)
	if err != nil {
		return nil, nil, err
	}
	defer src.Close()
	s, err := syft.CreateSBOM(ctx, src, sbomConfig())
	if err != nil {
		return nil, nil, err
	}
	if s == nil {
		return nil, nil, errors.New("empty sbom")
	}
	countTmpUnknowns(s.Artifacts.Unknowns)
	return encodeSBOM(s)
}

// goBuildSettingsKept - настройки сборки Go-бинарника, которые остаются в SBOM: платформа, режим сборки, теги и
// ревизия исходников. Прочие (-ldflags, -gcflags, -asmflags, CGO_CFLAGS, CGO_LDFLAGS) Syft переносил в свойства
// CycloneDX как есть, а в -ldflags часто лежат секреты сборки: -X main.apiKey=..., DSN, лицензионные ключи.
// Версию главного модуля из -X Syft берет еще при разборе бинарника, так что она не теряется.
var goBuildSettingsKept = map[string]bool{
	"GOOS": true, "GOARCH": true, "GOAMD64": true, "GOARM": true, "GOARM64": true, "GO386": true, "GOPPC64": true,
	"GORISCV64": true, "GOMIPS": true, "GOMIPS64": true, "GOWASM": true, "CGO_ENABLED": true, "GOEXPERIMENT": true,
	"GOFIPS140": true, "DefaultGODEBUG": true, "-buildmode": true, "-compiler": true, "-trimpath": true, "-race": true,
	"-msan": true, "-asan": true, "-tags": true, "-pgo": true,
	"vcs": true, "vcs.revision": true, "vcs.time": true, "vcs.modified": true,
}

// redactGoBuildSettings - из метаданных Go-бинарников убираются настройки сборки не из goBuildSettingsKept
func redactGoBuildSettings(s *sbom.SBOM) {
	if s == nil || s.Artifacts.Packages == nil {
		return
	}
	var changed []pkg.Package
	for p := range s.Artifacts.Packages.Enumerate() {
		var settings pkg.KeyValues
		switch m := p.Metadata.(type) {
		case pkg.GolangBinaryBuildinfoEntry:
			settings = m.BuildSettings
		case *pkg.GolangBinaryBuildinfoEntry:
			if m != nil {
				settings = m.BuildSettings
			}
		}
		if len(settings) == 0 {
			continue
		}
		kept := settings[:0:0]
		for _, kv := range settings {
			if goBuildSettingsKept[kv.Key] {
				kept = append(kept, kv)
			}
		}
		if len(kept) == len(settings) {
			continue
		}
		switch m := p.Metadata.(type) {
		case pkg.GolangBinaryBuildinfoEntry:
			m.BuildSettings = kept
			p.Metadata = m
		case *pkg.GolangBinaryBuildinfoEntry:
			c := *m
			c.BuildSettings = kept
			p.Metadata = c
		}
		changed = append(changed, p)
	}
	// тот же ID: связи пакета в SBOM остаются
	for _, p := range changed {
		s.Artifacts.Packages.Delete(p.ID())
		s.Artifacts.Packages.Add(p)
	}
}

func encodeSBOM(s *sbom.SBOM) ([]byte, map[string]int, error) {
	redactGoBuildSettings(s)
	enc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := enc.Encode(&buf, *s); err != nil {
		return nil, nil, err
	}
	if buf.Len() > maxSBOMBytes {
		return nil, nil, fmt.Errorf("sbom too large: %d bytes", buf.Len())
	}
	doc := redactURLQuery(redactURLUserinfo(buf.Bytes()))
	if !json.Valid(doc) {
		return nil, nil, errors.New("sbom encoder produced invalid json")
	}
	count := map[string]int{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		count[string(p.Type)]++
	}
	return doc, count, nil
}

// urlUserinfo - «логин:пароль@» или «токен@» сразу после схемы URL. Из
// экранирований JSON в совпадение входят только целые \uXXXX (так кодируются
// &, < и >), кавычки и одиночная обратная косая - нет: вырезание не ломает JSON.
var urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]{0,31}://)(?:[^/?#@\s"\\]|\\u[0-9A-Fa-f]{4})+@`)

// redactURLUserinfo убирает учетные данные из URL в SBOM. Syft переносит в
// метаданные пакетов адреса источников (direct_url.json у pip, resolved в
// package-lock, адреса репозиториев), а в них бывают токены вида
// https://user:token@git.example.invalid/... Отчет уходит в панель, и секреты
// сервера туда попадать не должны.
func redactURLUserinfo(doc []byte) []byte {
	if !bytes.Contains(doc, []byte("@")) {
		return doc
	}
	return urlUserinfo.ReplaceAll(doc, []byte("${1}"))
}

// urlQuery - «?…» и «#…» URL внутри строки JSON: схема сразу после кавычки, пробела, «(» или «<»
// (так не задеваются purl и квалификаторы purl), затем путь и хвост до конца строки JSON или
// пробела. Экранирование JSON (\", \uXXXX) внутри хвоста учтено, чтобы не обрезать кавычку.
var urlQuery = regexp.MustCompile(`((?:^|["\s(<])[A-Za-z][A-Za-z0-9+.-]{0,31}://(?:[^?#"\\\s]|\\u[0-9A-Fa-f]{4}|\\/)*)[?#](?:[^"\\\s]|\\.)*`)

// redactURLQuery убирает query и fragment из URL в SBOM: в них бывают токены доступа
// (подписанные ссылки на артефакты, ?token=, ?access_token=, #access_token в resolved
// package-lock и direct_url.json). Панели они не нужны: имя, версию и purl она берет из своих полей.
func redactURLQuery(doc []byte) []byte {
	if !bytes.Contains(doc, []byte("://")) {
		return doc
	}
	return urlQuery.ReplaceAll(doc, []byte("${1}"))
}
