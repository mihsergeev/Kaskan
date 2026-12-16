//go:build linux

package main

import (
	"context"
	"errors"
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
// открыть (запуск без root, /run только для чтения в службе), сбор идет без
// замка: занять его сможет только root, а root и так может все.
func acquireCollectLock(path string, wait time.Duration) (release func(), err error) {
	return acquireCollectLockCtx(context.Background(), path, wait)
}

// acquireCollectLockCtx - то же, ожидание прерывается ctx (остановка службы агента).
func acquireCollectLockCtx(ctx context.Context, path string, wait time.Duration) (release func(), err error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		// существующий файл на файловой системе только для чтения: flock
		// работает и на дескрипторе, открытом на чтение
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return func() {}, nil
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
			return func() {}, nil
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
