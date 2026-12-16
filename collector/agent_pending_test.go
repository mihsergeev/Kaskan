package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Метка незавершенной команды: годная возвращается, старая, с исчерпанными попытками, из будущего и
// мусор - удаляются (служба, падающая на сборе, не зациклит его).
func TestLoadPendingCollect(t *testing.T) {
	now := time.Date(2026, 12, 14, 22, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), pendingCollectName)
	write := func(p pendingCollect) {
		data, _ := json.Marshal(p)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(pendingCollect{At: now.Add(-10 * time.Minute).Format(time.RFC3339), Tries: 1, MaxImages: 50})
	if p := loadPendingCollect(path, now); p == nil || p.Tries != 1 || p.MaxImages != 50 {
		t.Fatalf("fresh mark: %+v", p)
	}
	markPendingCollect(path, now, 50)
	if p, _ := readPendingCollect(path); p.Tries != 2 || p.At != now.Add(-10*time.Minute).Format(time.RFC3339) {
		t.Fatalf("the same command is one more try: %+v", p)
	}
	for name, p := range map[string]pendingCollect{
		"old":    {At: now.Add(-3 * time.Hour).Format(time.RFC3339), Tries: 1},
		"tries":  {At: now.Format(time.RFC3339), Tries: pendingCollectTries},
		"future": {At: now.Add(time.Hour).Format(time.RFC3339), Tries: 1},
		"bad at": {At: "yesterday", Tries: 1},
	} {
		write(p)
		if loadPendingCollect(path, now) != nil {
			t.Fatalf("%s: mark accepted", name)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: mark kept", name)
		}
	}
	if err := os.WriteFile(path, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if loadPendingCollect(path, now) != nil {
		t.Fatal("garbage accepted")
	}
	if loadPendingCollect("", now) != nil {
		t.Fatal("no state directory")
	}
	markPendingCollect("", now, 0) // без каталога состояния - ничего
}

// Контекст отправки переживает остановку службы на uploadStopGrace, не дольше.
func TestUploadContextGrace(t *testing.T) {
	old := uploadStopGrace
	uploadStopGrace = 150 * time.Millisecond
	defer func() { uploadStopGrace = old }()
	stop, cancelStop := context.WithCancel(context.Background())
	ctx, cancel := uploadContext(stop)
	defer cancel()
	cancelStop()
	time.Sleep(30 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("the upload is cut at once by the stop")
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the upload outlives the grace")
	}
	// отправка кончилась раньше остановки: контекст закрывается сразу, повторный cancel безвреден
	ctx2, cancel2 := uploadContext(context.Background())
	cancel2()
	cancel2()
	if ctx2.Err() == nil {
		t.Fatal("cancel")
	}
}
