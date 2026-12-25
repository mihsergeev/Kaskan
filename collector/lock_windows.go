package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// collectLockPath - замок «идет сбор» в каталоге состояния: писать туда могут только SYSTEM,
// Administrators и служба kaskan-agent (ACL ставит install.ps1). Без прав на каталог сбор идет без
// замка (с предупреждением), как на Linux без root.
var collectLockPath string // initPlatformPaths (agent_windows.go)

var errCollectBusy = errors.New("another collection is already running on this host")

// collectLockPoll - как часто пробовать замок, пока ждем чужой сбор.
var collectLockPoll = 2 * time.Second

// acquireCollectLock - один сбор за раз (аналог flock на Linux): LockFileEx на файле замка. Замок не открылся
// (нет прав на каталог) - сбор идет без него с предупреждением в журнале, как на Linux
func acquireCollectLock(path string, wait time.Duration) (release func(), err error) {
	return acquireCollectLockCtx(context.Background(), path, wait)
}

func acquireCollectLockCtx(ctx context.Context, path string, wait time.Duration) (release func(), err error) {
	release, err = acquireLockCtx(ctx, path, wait)
	if errors.Is(err, errLockUnavailable) {
		warnNoLock(path, err)
		return func() {}, nil
	}
	return release, err
}

// acquireLockCtx - строгий замок (самообновление): не открылся - ошибка errLockUnavailable, а не работа без замка
func acquireLockCtx(ctx context.Context, path string, wait time.Duration) (release func(), err error) {
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("%w: %v", errLockUnavailable, err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errLockUnavailable, err)
	}
	// FILE_FLAG_OPEN_REPARSE_POINT: ссылку на чужой файл не открываем как замок
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errLockUnavailable, path, err)
	}
	deadline := time.Now().Add(wait)
	for {
		ol := new(windows.Overlapped)
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
		if err == nil {
			return func() {
				_ = windows.UnlockFileEx(h, 0, 1, 0, ol)
				_ = windows.CloseHandle(h)
			}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) && !errors.Is(err, windows.ERROR_IO_PENDING) {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("%w: %s: %v", errLockUnavailable, path, err)
		}
		if !time.Now().Before(deadline) {
			_ = windows.CloseHandle(h)
			return nil, errCollectBusy
		}
		select {
		case <-ctx.Done():
			_ = windows.CloseHandle(h)
			return nil, ctx.Err()
		case <-time.After(collectLockPoll):
		}
	}
}
