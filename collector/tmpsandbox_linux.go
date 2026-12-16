//go:build linux

package main

// Временные файлы Syft. Java-каталогизатор копирует каждый jar во временный каталог и распаковывает туда
// вложенные архивы, без общего предела: jar из нулей, который положил обычный пользователь, забивал /tmp
// сервера от имени root. Поэтому временный каталог агента - tmpfs с пределом tmpLimitBytes:
//   - служба: TemporaryFileSystem=/tmp в юните (install.sh), агент только проверяет (tmpLimited);
//   - сбор по SSH и разовый от root: агент перезапускает себя в своем пространстве имен монтирования и
//     монтирует tmpfs на /tmp там (runInTmpSandbox). Монтирование видно только этому процессу и его
//     потомкам и исчезает вместе с ними: на сервере ничего не меняется.
// Места не хватило - Syft пропускает архив (в отчете это видно ошибкой tmp, sbomTmpFull), сбор идет дальше.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/anchore/go-logger"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/file"
	"golang.org/x/sys/unix"
)

const (
	// tmpLimitBytes - предел временного каталога: столько же в юните службы (install.sh, TemporaryFileSystem).
	// Страницы tmpfs считаются в память службы (MemoryMax=1G), куча агента - до 3/8 MemoryMax (memlimit.go)
	tmpLimitBytes = 256 << 20
	// tmpLimitedMax - tmpfs не больше этого уже считается ограниченным (своя настройка владельца сервера)
	tmpLimitedMax = 1 << 30
	tmpSandboxEnv = "KASKAN_TMP_SANDBOX"
)

// tmpSandboxErr - почему временный каталог сбора не ограничен (nil - ограничен или не нужно)
var tmpSandboxErr error

// tmpLimited - каталог на tmpfs не больше tmpLimitedMax
func tmpLimited(dir string) bool {
	var sf unix.Statfs_t
	if unix.Statfs(dir, &sf) != nil {
		return false
	}
	return int64(sf.Type) == unix.TMPFS_MAGIC && uint64(sf.Blocks)*uint64(sf.Bsize) <= tmpLimitedMax //nolint:unconvert
}

// runInTmpSandbox - для сбора по SSH и разового от root: запускает этот же бинарник с теми же аргументами
// в своем пространстве имен монтирования (там /tmp - tmpfs с пределом, enterTmpSandbox) и ждет его.
// handled=false - сбор идет в этом процессе: уже в песочнице, временный каталог уже ограничен, нет root
// или песочницу не создать (старое ядро, seccomp) - тогда причина в tmpSandboxErr и в отчете.
func runInTmpSandbox(ctx context.Context) (code int, handled bool) {
	if os.Getenv(tmpSandboxEnv) != "" {
		if err := enterTmpSandbox(); err != nil {
			tmpSandboxErr = err
		}
		return 0, false
	}
	if os.Geteuid() != 0 || tmpLimited(os.TempDir()) {
		return 0, false
	}
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
	cmd.Args[0] = os.Args[0]
	cmd.Env = append(os.Environ(), tmpSandboxEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Go делает / в новом пространстве private (MS_REC|MS_PRIVATE) до exec: монтирования не уходят наружу
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS, Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		tmpSandboxErr = fmt.Errorf("private /tmp: %w", err)
		return 0, false
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = cmd.Process.Signal(syscall.SIGTERM)
		case <-stop:
		}
	}()
	err := cmd.Wait()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, true
	case errors.As(err, &ee) && ee.ExitCode() >= 0:
		return ee.ExitCode(), true
	}
	fmt.Fprintln(os.Stderr, "kaskan-agent:", err)
	return 1, true
}

// checkServiceTmp - служба: /tmp юнита должен быть tmpfs с пределом (install.sh). Юнит ставит только
// установщик, самообновление меняет лишь бинарник: у службы, поставленной прежним install.sh, предела нет,
// и каждый отчет говорит об этом, пока агент не переустановят.
func checkServiceTmp() {
	if !tmpLimited(os.TempDir()) {
		tmpSandboxErr = errors.New("the service unit has no size-limited /tmp (installed by an older install.sh: " +
			"reinstall the agent to update the unit)")
	}
}

// enterTmpSandbox - в перезапущенном процессе: tmpfs на /tmp. Только если процесс действительно в своем
// пространстве имен монтирования, а не в пространстве родителя: переменную окружения мог задать и человек
// в оболочке, и тогда монтирование закрыло бы /tmp всего сервера.
func enterTmpSandbox() error {
	self, err1 := os.Readlink("/proc/self/ns/mnt")
	parent, err2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", os.Getppid()))
	if err1 != nil || err2 != nil || self == "" || self == parent {
		return errors.New("private /tmp: not in a private mount namespace")
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("private /tmp: %w", err)
	}
	opts := fmt.Sprintf("size=%d,mode=1777", tmpLimitBytes)
	if err := unix.Mount("kaskan-tmp", "/tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, opts); err != nil {
		return fmt.Errorf("private /tmp: %w", err)
	}
	return os.Setenv("TMPDIR", "/tmp")
}

// tmpNote - что сказать в отчете о временном каталоге сбора (пусто - нечего)
func tmpNote() string {
	switch {
	case tmpSandboxErr != nil:
		return tmpSandboxErr.Error() + ": temporary files of SBOM are not size-limited"
	case sbomTmpFull.Load() > 0:
		return fmt.Sprintf("temporary directory %s was full (limit %d MiB): SBOM skipped archives %d times",
			os.TempDir(), tmpLimitBytes>>20, sbomTmpFull.Load())
	}
	return ""
}

// ---------------------------------------------------------------- нехватка места у Syft

// sbomTmpFull - сколько раз Syft не хватило места во временном каталоге за сбор. Ошибку первого уровня
// архива Syft кладет в unknowns SBOM (countTmpUnknowns), ошибки вложенных архивов только пишет в журнал
// отладки: их ловит tmpLogger.
var sbomTmpFull atomic.Int64

var tmpLoggerOnce sync.Once

// watchSyftTmp - журнал Syft: агенту из него нужна только нехватка места (остальное отбрасывается)
func watchSyftTmp() { tmpLoggerOnce.Do(func() { syft.SetLogger(tmpLogger{}) }) }

// isNoSpace - ошибка записи во временный каталог: нет места (tmpfs с пределом) или файл больше предела
func isNoSpace(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EFBIG) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "no space left on device") || strings.Contains(s, "file too large")
}

func countNoSpace(args []any) {
	for _, a := range args {
		if err, ok := a.(error); ok && isNoSpace(err) {
			sbomTmpFull.Add(1)
			return
		}
	}
}

type tmpLogger struct{}

var _ logger.Logger = tmpLogger{}

func (tmpLogger) Errorf(_ string, args ...any) { countNoSpace(args) }
func (tmpLogger) Error(args ...any)            { countNoSpace(args) }
func (tmpLogger) Warnf(_ string, args ...any)  { countNoSpace(args) }
func (tmpLogger) Warn(args ...any)             { countNoSpace(args) }
func (tmpLogger) Infof(_ string, args ...any)  { countNoSpace(args) }
func (tmpLogger) Info(args ...any)             { countNoSpace(args) }
func (tmpLogger) Debugf(_ string, args ...any) { countNoSpace(args) }
func (tmpLogger) Debug(args ...any)            { countNoSpace(args) }
func (tmpLogger) Tracef(_ string, args ...any) { countNoSpace(args) }
func (tmpLogger) Trace(args ...any)            { countNoSpace(args) }

// WithFields - ошибка приходит полем "error": считается здесь, сообщение после этого не нужно
func (l tmpLogger) WithFields(fields ...any) logger.MessageLogger {
	countNoSpace(fields)
	return l
}

func (l tmpLogger) Nested(...any) logger.Logger { return l }

// countTmpUnknowns - архивы, которые Syft пропустил из-за места (unknowns SBOM: текст ошибки)
func countTmpUnknowns(unknowns map[file.Coordinates][]string) {
	for _, list := range unknowns {
		for _, u := range list {
			if strings.Contains(u, "no space left on device") || strings.Contains(u, "file too large") {
				sbomTmpFull.Add(1)
			}
		}
	}
}
