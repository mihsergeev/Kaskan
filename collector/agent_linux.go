//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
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

// maxAgentConfig - предел конфига: адрес панели, токен и выключатель - сотни байт
const maxAgentConfig = 64 << 10

// loadAgentConfig читает конфиг с токеном: без перехода по ссылке (O_NOFOLLOW), только обычный файл,
// владелец - root или пользователь этого процесса (как StrictModes у sshd), права - по fstat того же
// дескриптора, что читается. Раньше права проверялись по os.Stat пути (по ссылке), а читался файл
// отдельным открытием: ссылку или файл можно было подменить между проверкой и чтением.
func loadAgentConfig(path string) (agentConfig, error) {
	var cfg agentConfig
	// O_NONBLOCK: FIFO на месте конфига не вешает открытие (ниже он отвергается как не обычный файл)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return cfg, fmt.Errorf("%s is a symlink: refusing to read the config through it", path)
		}
		return cfg, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return cfg, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return cfg, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return cfg, fmt.Errorf("%s must be owned by root (owner uid %d)", path, st.Uid)
	}
	if os.FileMode(st.Mode).Perm()&configPermMask(path) != 0 {
		return cfg, fmt.Errorf("%s must not be readable by group or others (chmod 600)", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAgentConfig+1))
	if err != nil {
		return cfg, err
	}
	if len(data) > maxAgentConfig {
		return cfg, fmt.Errorf("%s is larger than %d bytes", path, maxAgentConfig)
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
