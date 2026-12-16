package main

// Служба Windows kaskan-agent: тот же цикл опроса панели, что у systemd-службы на Linux.
// Журнал - в «Приложение» (Application) под источником kaskan-agent; одинаковые строки
// (панель недоступна) пишутся не чаще раза в 15 минут.

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// serveAgent - под Service Control Manager работает как служба, из консоли - как обычный процесс
func serveAgent(ctx context.Context, cfg agentConfig, cfgPath string, timeout time.Duration) error {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return runAgent(ctx, cfg, cfgPath, timeout)
	}
	if el, err := eventlog.Open(serviceName); err == nil {
		defer el.Close()
		log.SetFlags(0)
		log.SetOutput(&eventWriter{log: el, seen: map[string]time.Time{}})
	}
	return svc.Run(serviceName, &agentService{run: func(ctx context.Context) error {
		return runAgent(ctx, cfg, cfgPath, timeout)
	}})
}

type agentService struct {
	run func(ctx context.Context) error
}

// stopWait - сколько ждать конца сбора после команды «стоп» (SCM ждет 20-30 секунд)
const stopWait = 15 * time.Second

func (s *agentService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				// код службы 1: SCM перезапустит по настройке восстановления (sc failure)
				log.Printf("agent stopped: %v", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(stopWait):
				}
				return false, 0
			}
		}
	}
}

// eventWriter - строки log в журнал событий; повтор той же строки - не чаще раза в 15 минут
type eventWriter struct {
	mu   sync.Mutex
	log  *eventlog.Log
	seen map[string]time.Time
}

func (w *eventWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if t, ok := w.seen[msg]; ok && now.Sub(t) < 15*time.Minute {
		return len(p), nil
	}
	if len(w.seen) > 200 {
		w.seen = map[string]time.Time{}
	}
	w.seen[msg] = now
	if strings.Contains(msg, "stopped") || strings.HasPrefix(msg, "poll:") || strings.HasPrefix(msg, "report:") {
		_ = w.log.Warning(2, msg)
	} else {
		_ = w.log.Info(1, msg)
	}
	return len(p), nil
}

// logStartError - ошибка до svc.Run (например, конфиг с чужими правами): у службы нет консоли,
// stderr никто не увидит, поэтому под SCM она уходит в журнал «Приложение».
func logStartError(msg string) {
	if isService, err := svc.IsWindowsService(); err != nil || !isService {
		return
	}
	if el, err := eventlog.Open(serviceName); err == nil {
		_ = el.Error(3, "kaskan-agent did not start: "+msg)
		el.Close()
	}
}
