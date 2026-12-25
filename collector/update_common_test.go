package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// Части самообновления Windows без вызовов Windows: задача планировщика, имена файлов агента, проверка, что
// новая служба вышла на связь. Идут на любой ОС.

func decodeUTF16LE(t *testing.T, b []byte) string {
	t.Helper()
	if len(b) < 2 || b[0] != 0xff || b[1] != 0xfe || len(b)%2 != 0 {
		t.Fatalf("not UTF-16LE with BOM: % x", b[:4])
	}
	u := make([]uint16, 0, len(b)/2-1)
	for i := 2; i < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

func TestUpdateTaskXML(t *testing.T) {
	start := time.Date(2026, 12, 14, 3, 17, 0, 0, time.UTC)
	text := decodeUTF16LE(t, updateTaskXML(`D:\Apps & Tools\Kaskan\kaskan-agent.exe`, start))
	for _, want := range []string{
		`<?xml version="1.0" encoding="UTF-16"?>`,
		`<Task version="1.2" `, // схема Windows 7 / Server 2008 R2
		"<UserId>S-1-5-18</UserId>", "<RunLevel>HighestAvailable</RunLevel>",
		"<Interval>PT6H</Interval>", "<RandomDelay>PT1H</RandomDelay>", "<Delay>PT20M</Delay>",
		"<StartBoundary>2026-12-14T03:17:00</StartBoundary>",
		"<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>", "<StartWhenAvailable>true</StartWhenAvailable>",
		"<ExecutionTimeLimit>PT1H</ExecutionTimeLimit>", "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
		// путь экранирован для XML и взят в кавычки (пробелы)
		`<Command>"D:\Apps &amp; Tools\Kaskan\kaskan-agent.exe"</Command>`,
		"<Arguments>update --auto</Arguments>",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("task XML has no %q", want)
		}
	}
	if strings.Contains(text, "Tools\\Kaskan\\kaskan-agent.exe update") || strings.Contains(strings.ReplaceAll(text, "\r\n", ""), "\n") {
		t.Fatalf("arguments outside <Arguments> or bare LF:\n%s", text)
	}
}

func TestOwnedNames(t *testing.T) {
	for _, name := range []string{"kaskan-agent.exe", "kaskan-agent.exe.prev", "release.json.prev", "kaskan-agent-update.xml",
		"version.txt.tmp-4120", "kaskan-agent.exe.new.tmp-77"} {
		if !ownedName(installFiles, name) {
			t.Errorf("%s must be an agent file", name)
		}
	}
	for _, name := range []string{"evil.dll", "kaskan-agent.exe.tmp-", "version.txt.tmp-1x", "x.tmp-1", "update.json"} {
		if ownedName(installFiles, name) {
			t.Errorf("%s must not be an agent file", name)
		}
	}
	for _, name := range []string{"agent.conf", "update.json", "update.lock", "update.json.tmp-12"} {
		if !ownedName(dataFiles, name) {
			t.Errorf("%s must be an agent data file", name)
		}
	}
	if ownedName(dataFiles, "state.tmp-1") || ownedName(dataFiles, "poll.json") {
		t.Fatal("foreign data file accepted")
	}
}

func TestPolledSince(t *testing.T) {
	since := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	build := strings.Repeat("a", 64)
	note := func(b, at string) []byte { return []byte(`{"build":"` + b + `","version":"0.11.0","at":"` + at + `"}`) }
	if !polledSince(note(build, "2026-12-14T10:00:05Z"), build, since, 42) {
		t.Fatal("a poll of the new build after the restart must count")
	}
	if !polledSince(note(build, "2026-12-14T09:59:59Z"), build, since, 42) {
		t.Fatal("one second of rounding is allowed")
	}
	for _, data := range [][]byte{note(build, "2026-12-14T09:58:00Z"), note(strings.Repeat("b", 64), "2026-12-14T10:01:00Z"),
		note(build, "soon"), []byte("{"), nil} {
		if polledSince(data, build, since, 42) {
			t.Fatalf("%s must not count", data)
		}
	}
	// отметку записал процесс службы, за которым следит SCM; другой процесс (ручной запуск exe, прежний
	// процесс) не в счет. Регрессия: здоровье после обновления доверяло poll.json без связи с SCM
	withPID := []byte(`{"build":"` + build + `","at":"2026-12-14T10:00:05Z","pid":42}`)
	if !polledSince(withPID, build, since, 42) {
		t.Fatal("a poll of the service process must count")
	}
	if polledSince(withPID, build, since, 43) {
		t.Fatal("a poll of another process must not count")
	}
}

func TestWaitServiceStable(t *testing.T) {
	ctx := context.Background()
	steady := func(pid uint32) func() (bool, uint32, error) {
		return func() (bool, uint32, error) { return true, pid, nil }
	}
	if err := waitServiceStable(ctx, 30*time.Millisecond, 5*time.Millisecond, steady(42), nil); err != nil {
		t.Fatal(err)
	}
	// вышла на связь не сразу, но до конца окна
	calls := 0
	late := func(pid uint32) bool { calls++; return pid == 42 && calls >= 3 }
	if err := waitServiceStable(ctx, 40*time.Millisecond, 5*time.Millisecond, steady(42), late); err != nil {
		t.Fatal(err)
	}
	// работает, но на связь не вышла: откат
	err := waitServiceStable(ctx, 20*time.Millisecond, 5*time.Millisecond, steady(42), func(uint32) bool { return false })
	if err == nil || !strings.Contains(err.Error(), "did not reach the panel") {
		t.Fatalf("got %v", err)
	}
	// перезапуск (другой процесс) и остановка
	n := 0
	restarting := func() (bool, uint32, error) { n++; return true, uint32(100 + n), nil }
	if err := waitServiceStable(ctx, 20*time.Millisecond, 5*time.Millisecond, restarting, nil); err == nil ||
		!strings.Contains(err.Error(), "restarted") {
		t.Fatalf("got %v", err)
	}
	m := 0
	stopping := func() (bool, uint32, error) { m++; return m < 2, 42, nil }
	if err := waitServiceStable(ctx, 20*time.Millisecond, 5*time.Millisecond, stopping, nil); err == nil ||
		!strings.Contains(err.Error(), "stopped") {
		t.Fatalf("got %v", err)
	}
	if err := waitServiceStable(ctx, time.Second, time.Millisecond, func() (bool, uint32, error) { return false, 0, nil }, nil); err == nil {
		t.Fatal("a stopped service is not healthy")
	}
	if err := waitServiceStable(ctx, time.Second, time.Millisecond, func() (bool, uint32, error) {
		return false, 0, errors.New("access denied")
	}, nil); err == nil {
		t.Fatal("query error must fail")
	}
}
