//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// collectLockPath - замок «идет сбор». /run принадлежит root, поэтому
// заранее создать или занять этот файл может только root.
var collectLockPath = "/run/kaskan-agent.lock"

var errCollectBusy = errors.New("another collection is already running on this host")

// collectLockPoll - как часто пробовать замок, пока ждем чужой сбор.
var collectLockPoll = 2 * time.Second

// acquireCollectLock не дает запустить второй сбор, пока идет первый. Иначе
// тот, у кого есть ключ SSH панели, мог бы открыть десятки сессий разом и
// каждая запустила бы полный сбор от root (память и диск сервера).
//
// wait - сколько ждать, если замок занят: 0 - отказ сразу (сбор по SSH:
// лишние сессии не копятся), иначе ждем чужой сбор до конца (разовый запуск
// человеком: его сбор не должен пропасть из-за совпавшего по времени сбора
// по SSH или агента).
//
// Замок - flock на файле в /run, ссылки не разыменовываются. Если файл нельзя
// открыть (запуск без root, /run только для чтения в службе прежнего установщика),
// сбор идет без замка с предупреждением в журнале: занять его сможет только root,
// а root и так может все. Отказ здесь сломал бы сбор, а защищает замок от
// перегрузки, а не от подмены данных. Самообновление так не делает (acquireLockCtx).
func acquireCollectLock(path string, wait time.Duration) (release func(), err error) {
	return acquireCollectLockCtx(context.Background(), path, wait)
}

// acquireCollectLockCtx - то же, ожидание прерывается ctx (остановка службы агента).
func acquireCollectLockCtx(ctx context.Context, path string, wait time.Duration) (release func(), err error) {
	release, err = acquireLockCtx(ctx, path, wait)
	if errors.Is(err, errLockUnavailable) {
		warnNoLock(path, err)
		return func() {}, nil
	}
	return release, err
}

// acquireLockCtx - строгий замок: файл не открылся или flock не работает - ошибка errLockUnavailable, а не
// работа без замка. Для самообновления: замена бинарника параллельно с установщиком или другой проверкой
// хуже, чем пропущенная проверка (она повторится по таймеру).
func acquireLockCtx(ctx context.Context, path string, wait time.Duration) (release func(), err error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		// существующий файл на файловой системе только для чтения: flock
		// работает и на дескрипторе, открытом на чтение
		var rerr error
		fd, rerr = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if rerr != nil {
			return nil, fmt.Errorf("%w: %s: %v", errLockUnavailable, path, err)
		}
	}
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = unix.Close(fd) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("%w: %s: flock: %v", errLockUnavailable, path, err)
		}
		if !time.Now().Before(deadline) {
			_ = unix.Close(fd)
			return nil, errCollectBusy
		}
		select {
		case <-ctx.Done():
			_ = unix.Close(fd)
			return nil, ctx.Err()
		case <-time.After(collectLockPoll):
		}
	}
}
