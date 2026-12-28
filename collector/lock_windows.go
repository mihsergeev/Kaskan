package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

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
	h, err := openLockFile(path)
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

// openLockFile - файл замка в своем каталоге, без перехода по ссылкам. В каталог состояния (state) служба
// NT SERVICE\kaskan-agent пишет сама: она может его опустошить и превратить в junction (FSCTL_SET_REPARSE_POINT
// доступен любому, кто пишет в каталог; проверено на Server 2022). CreateFile по полному пути от SYSTEM (задача
// самообновления ждет сбор по collect.lock) или администратора (kaskan-agent.exe collect) создал бы collect.lock
// там, куда ведет ссылка, - в каталоге, куда служба писать не может, а FILE_FLAG_OPEN_REPARSE_POINT действует
// только на последний элемент пути. Поэтому каталог открывается сам (без перехода по ссылке) и проверяется, а
// файл создается относительно его дескриптора (NtCreateFile с RootDirectory): путь заново не разбирается, а в
// каталог, ставший ссылкой после проверки, NTFS относительно не создает (STATUS_OBJECT_NAME_INVALID). Жесткая
// ссылка вместо файла не принимается.
func openLockFile(path string) (windows.Handle, error) {
	dir, name := filepath.Dir(path), filepath.Base(path)
	dirp, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	dh, err := windows.CreateFile(dirp,
		windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(dh)
	var di windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dh, &di); err != nil {
		return 0, err
	}
	if !isDir(di.FileAttributes) || isReparse(di.FileAttributes) {
		return 0, fmt.Errorf("%s is a link or a file, not a directory", dir)
	}
	uname, err := ntName(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: dh,
		ObjectName: uname, Attributes: windows.OBJ_CASE_INSENSITIVE}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtCreateFile(&h, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.SYNCHRONIZE, &oa, &iosb, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0); err != nil {
		return 0, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil || isReparse(fi.FileAttributes) || fi.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		if err == nil {
			err = errors.New("a link, not a plain file")
		}
		return 0, err
	}
	return h, nil
}

// ntName - имя файла как NTUnicodeString для NtCreateFile. Не windows.NewNTUnicodeString: в x/sys до v0.44.0 там
// переполнение длины (GO-2026-5024), а legacy-сборка (Go 1.20) остается на x/sys v0.30.0. Длина в байтах - uint16,
// поэтому имя длиннее 32766 символов UTF-16 (с нулем) отклоняется.
func ntName(s string) (*windows.NTUnicodeString, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return nil, err
	}
	n := len(u) - 1 // без завершающего нуля
	if n <= 0 || n > 0x7ffe {
		return nil, fmt.Errorf("bad file name length %d", n)
	}
	return &windows.NTUnicodeString{Length: uint16(2 * n), MaximumLength: uint16(2 * (n + 1)), Buffer: &u[0]}, nil
}
