package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"time"
)

// Незавершенная команда «собирать». Агент собирает и отправляет отчет минуты (Nice=19, CPUQuota), и
// служба может остановиться посреди этого: самообновление, рестарт, перезагрузка сервера. Новый процесс
// команду не знал, и панель ждала отчет до своего повтора. Теперь, получив команду, агент кладет метку в
// каталог состояния службы и снимает ее, когда отчет отправлен или сбор не удался сам по себе. Метка
// осталась после остановки - новый процесс после первого удачного опроса доделывает сбор, даже если
// панель (старая) команду не повторит. Несколько остановок подряд (служба падает на сборе, MemoryMax)
// не зацикливают сбор: попыток по одной метке не больше pendingCollectTries, метка старше
// pendingCollectMaxAge выбрасывается.

const (
	pendingCollectName   = "pending-collect.json"
	pendingCollectTries  = 3
	pendingCollectMaxAge = 2 * time.Hour
	uploadTimeout        = 5 * time.Minute
)

// uploadStopGrace - сколько начатая отправка отчета еще идет после остановки службы: меньше
// stopWait службы Windows (15 с) и TimeoutStopSec systemd (90 с). Не успела - метка остается
var uploadStopGrace = 10 * time.Second

// pendingCollectFile - метка в каталоге состояния (agent_linux.go, agent_windows.go); пусто - без
// метки (служба поставлена прежним установщиком без каталога состояния, сбор по SSH, тесты)
var pendingCollectFile string

type pendingCollect struct {
	// At - когда команда пришла (часы сервера: сравнивается только с ними же)
	At        string `json:"at"`
	Tries     int    `json:"tries"`
	MaxImages int    `json:"max_images,omitempty"`
}

func readPendingCollect(path string) (pendingCollect, bool) {
	var p pendingCollect
	if path == "" {
		return p, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &p) != nil {
		return pendingCollect{}, false
	}
	return p, true
}

// loadPendingCollect - метка при старте службы: годная (свежая, попытки не кончились) - доделать сбор,
// иначе она удаляется
func loadPendingCollect(path string, now time.Time) *pendingCollect {
	p, ok := readPendingCollect(path)
	if !ok {
		if path != "" {
			_ = os.Remove(path)
		}
		return nil
	}
	at, err := time.Parse(time.RFC3339, p.At)
	if err != nil || now.Sub(at) > pendingCollectMaxAge || at.Sub(now) > time.Minute || p.Tries >= pendingCollectTries ||
		p.Tries < 0 {
		_ = os.Remove(path)
		return nil
	}
	return &p
}

// markPendingCollect - метка перед сбором: та же команда (метка уже есть) - на попытку больше
func markPendingCollect(path string, now time.Time, maxImages int) {
	if path == "" {
		return
	}
	p, ok := readPendingCollect(path)
	if !ok {
		p = pendingCollect{At: now.UTC().Format(time.RFC3339)}
	}
	p.Tries++
	p.MaxImages = maxImages
	data, _ := json.Marshal(p)
	if err := writeSync(path, data, 0o600); err != nil {
		log.Printf("collect mark: %v", err)
	}
}

func clearPendingCollect(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

// uploadContext - контекст отправки: остановка службы (stop) не обрывает ее сразу, а дает
// uploadStopGrace, чтобы почти отправленный отчет дошел. Старый тулчейн (Go 1.20, legacy) - без
// context.WithoutCancel, поэтому вручную
func uploadContext(stop context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	done := make(chan struct{})
	go func() {
		select {
		case <-stop.Done():
			t := time.NewTimer(uploadStopGrace)
			defer t.Stop()
			select {
			case <-t.C:
				cancel()
			case <-done:
			}
		case <-done:
		}
	}()
	var once bool
	return ctx, func() {
		if !once {
			once = true
			close(done)
		}
		cancel()
	}
}
