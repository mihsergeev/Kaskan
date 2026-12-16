//go:build linux

package main

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAgentMemLimit(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		name      string
		env       bool
		envLimit  int64
		cgroupMax int64
		want      int64
	}{
		{"no cgroup limit (ssh)", false, 0, 0, 384 * mib},
		{"installer MemoryMax=1G", false, 0, 1024 * mib, 384 * mib},
		{"MemoryMax=2G", false, 0, 2048 * mib, 768 * mib},
		{"MemoryMax=8G capped", false, 0, 8192 * mib, 1024 * mib},
		{"MemoryMax=256M floored", false, 0, 256 * mib, 128 * mib},
		{"GOMEMLIMIT wins", true, 300 * mib, 1024 * mib, 300 * mib},
		{"GOMEMLIMIT=off ignored", true, 0, 1024 * mib, 384 * mib},
	} {
		if got := agentMemLimit(c.env, c.envLimit, c.cgroupMax); got != c.want {
			t.Errorf("%s: %d MiB, want %d MiB", c.name, got/mib, c.want/mib)
		}
	}
	// бюджет файлов Syft при MemoryMax=1G
	if b := sbomBudgetFor(384 * mib); b < 145_000 || b > 155_000 {
		t.Errorf("budget for 384 MiB = %d", b)
	}
}

func TestCgroupMemoryMax(t *testing.T) {
	files := map[string]string{
		"/sys/fs/cgroup/system.slice/kaskan-agent.service/memory.max":          "1073741824\n",
		"/sys/fs/cgroup/user.slice/memory.max":                                 "max\n",
		"/sys/fs/cgroup/memory/system.slice/old.service/memory.limit_in_bytes": "536870912\n",
		"/sys/fs/cgroup/memory/user.slice/memory.limit_in_bytes":               "9223372036854771712\n",
	}
	read := func(p string) ([]byte, error) {
		if v, ok := files[filepath.ToSlash(p)]; ok {
			return []byte(v), nil
		}
		return nil, errors.New("no file")
	}
	for self, want := range map[string]int64{
		"0::/system.slice/kaskan-agent.service\n":                  1 << 30,
		"0::/user.slice\n":                                         0,
		"12:memory:/system.slice/old.service\n1:name=systemd:/x\n": 512 << 20,
		"12:cpu,memory:/user.slice\n":                              0,
		"0::/../../etc\n":                                          0,
		"garbage":                                                  0,
	} {
		if got := cgroupMemoryMaxFrom([]byte(self), "/sys/fs/cgroup", read); got != want {
			t.Errorf("%q: %d, want %d", self, got, want)
		}
	}
}
