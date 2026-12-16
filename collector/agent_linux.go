//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Служба агента на Linux: конфиг, каталог состояния systemd и своя сборка.

const defaultConfigPath = "/etc/kaskan/agent.conf"

// agentArch - архитектура сборки в опросе (панель сравнивает с linux-<arch> манифеста)
var agentArch = runtime.GOARCH

// configPermMask - какие биты прав конфига запрещены. Обычный конфиг - строго 0600. Копию от
// systemd LoadCredential (служба kaskan-probe) systemd кладет в $CREDENTIALS_DIRECTORY с правами
// 0440 для группы службы: каталог доступен только самой службе, поэтому там запрещено лишь чтение
// остальными. Без этого служба узла падала на «must not be readable by group».
func configPermMask(path string) os.FileMode {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" && filepath.Dir(filepath.Clean(path)) == filepath.Clean(dir) {
		return 0o007
	}
	return 0o077
}

func loadAgentConfig(path string) (agentConfig, error) {
	var cfg agentConfig
	st, err := os.Stat(path)
	if err != nil {
		return cfg, err
	}
	if st.Mode().Perm()&configPermMask(path) != 0 {
		return cfg, fmt.Errorf("%s must not be readable by group or others (chmod 600)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

// agentStateDir - каталог состояния службы агента: StateDirectory= юнита, единственное место, куда
// служба пишет (память SBOM, sbomHugeFile). systemd передает путь в STATE_DIRECTORY, несколько - через
// двоеточие. Пусто - служба поставлена прежним установщиком, и файловая система вся только для чтения.
func agentStateDir() string {
	d, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":")
	if d == "" || !filepath.IsAbs(d) || filepath.Clean(d) != d {
		return ""
	}
	return d
}

// agentStart - SHA-256 и дата выпуска работающей сборки; каталог состояния для памяти SBOM
func agentStart() (build, released string) {
	build, released = selfBuild(runningBinary(), filepath.Join(updateStateDir, "update.json"))
	if d := agentStateDir(); d != "" {
		sbomHugeFile = filepath.Join(d, "sbom-huge.json")
		// метка незавершенной команды собирать (agent_pending.go)
		pendingCollectFile = filepath.Join(d, pendingCollectName)
	}
	return build, released
}

// notePoll - отметка удачного опроса нужна только самообновлению Windows (update_windows.go)
func notePoll(string) {}

// serveAgent - служба systemd: цикл опроса в этом же процессе
func serveAgent(ctx context.Context, cfg agentConfig, cfgPath string, timeout time.Duration) error {
	return runAgent(ctx, cfg, cfgPath, timeout)
}

// logStartError - на Linux ошибка запуска уже в журнале systemd (stderr службы)
func logStartError(string) {}

// hardenDLLSearch - только Windows (agent_windows.go)
func hardenDLLSearch() {}

// initPlatformPaths - на Linux пути постоянные
func initPlatformPaths() {}
