//go:build linux

package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Память агента. Больше всего ее занимает индекс файлов Syft при SBOM хоста: около 2 КБ кучи на
// каждый файл дерева, и держится он весь проход каталогизаторов. Поэтому бюджет файлов Syft
// (sbomFileBudget) выводится из мягкого предела кучи Go, а предел - из MemoryMax службы.
//
// Замер на хосте Ubuntu 24.04 с 1214 пакетами, venv и node_modules (146 тыс. файлов в индексе):
// живая куча 270 МБ, анонимная память 380 МБ при пределе 384 МБ. Остальное в cgroup службы -
// кэш inode и dentry после обхода и кэш страниц прочитанных файлов: ядро вытесняет их при
// нехватке, но они видны в «memory peak» journald.

const (
	// agentMemLimitDefault - мягкий предел кучи без предела cgroup (разовый сбор по SSH) и при
	// MemoryMax=1G установщика
	agentMemLimitDefault = 384 << 20
	agentMemLimitMin     = 128 << 20
	agentMemLimitMax     = 1 << 30
	// sbomBytesPerFile - память на файл индекса Syft с запасом на работу сборщика мусора: 384 МБ
	// предела - 150 тыс. файлов
	sbomBytesPerFile = 2684
)

// agentMemLimit - мягкий предел кучи Go: 3/8 предела памяти cgroup (MemoryMax), но не больше
// 1 ГБ и не меньше 128 МБ. Без предела cgroup - 384 МБ. Остальные 5/8 - стеки, буферы ядра и
// кэш, который не должен вытеснять кучу. GOMEMLIMIT в окружении службы (переопределение через
// systemctl edit) главнее: env - его значение, установленное рантаймом.
func agentMemLimit(env bool, envLimit, cgroupMax int64) int64 {
	if env && envLimit > 0 {
		return envLimit
	}
	if cgroupMax <= 0 {
		return agentMemLimitDefault
	}
	return min(max(cgroupMax/8*3, agentMemLimitMin), agentMemLimitMax)
}

// sbomBudgetFor - бюджет файлов Syft под предел кучи.
func sbomBudgetFor(limit int64) int {
	return int(limit / sbomBytesPerFile)
}

// cgroupMemoryMax - предел памяти cgroup процесса в байтах (memory.max cgroup v2 или
// memory.limit_in_bytes v1), 0 - предела нет или узнать не удалось. Читаются свои /proc и
// /sys/fs/cgroup, а не корня проверяемой системы (rootDir).
func cgroupMemoryMax() int64 {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	return cgroupMemoryMaxFrom(data, "/sys/fs/cgroup", func(p string) ([]byte, error) {
		return readFileMax(p, 64)
	})
}

func cgroupMemoryMaxFrom(selfCgroup []byte, root string, read func(string) ([]byte, error)) int64 {
	var v1 string
	sc := bufio.NewScanner(bytes.NewReader(selfCgroup))
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), ":", 3)
		if len(f) != 3 || !strings.HasPrefix(f[2], "/") || strings.Contains(f[2], "..") {
			continue
		}
		if f[0] == "0" && f[1] == "" {
			if n := cgroupLimit(read(filepath.Join(root, f[2], "memory.max"))); n > 0 {
				return n
			}
		}
		for _, c := range strings.Split(f[1], ",") {
			if c == "memory" {
				v1 = f[2]
			}
		}
	}
	if v1 != "" {
		n := cgroupLimit(read(filepath.Join(root, "memory", v1, "memory.limit_in_bytes")))
		// без предела v1 пишет почти 2^63, округленное до страницы
		if n > 0 && n < 1<<50 {
			return n
		}
	}
	return 0
}

func cgroupLimit(data []byte, err error) int64 {
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || n <= 0 {
		return 0 // "max" - предела нет
	}
	return n
}

func readFileMax(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, limit)
	n, err := f.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}
