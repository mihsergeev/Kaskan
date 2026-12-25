package main

// Общее для Linux и Windows: параметры сбора, ошибки разделов и кодирование отчета.

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Код Windows-сборки (этот файл, agent.go, report.go, winparse.go, main.go и *_windows.go) должен собираться
// и Go 1.20: им собирается агент для Windows Server 2008 R2 - 2012 R2 (Go 1.21+ не работает старше Windows 10 и
// Server 2016, см. legacy.mod). Поэтому здесь нет встроенных min/max и range по числу (Go 1.21/1.22).
type ordered interface {
	~int | ~int64 | ~uint32 | ~uint64
}

func minOf[T ordered](a, b T) T {
	if a < b {
		return a
	}
	return b
}

func maxOf[T ordered](a, b T) T {
	if a > b {
		return a
	}
	return b
}

type collectOptions struct {
	Mode    string
	Timeout time.Duration
	NoSBOM  bool
	// KnownImages - образы со свежим SBOM в панели (ответ на опрос): их SBOM не строится
	KnownImages map[string]bool
	// MaxImages - сколько образов принимает панель (max_images в ответе на опрос); 0 - как старая
	// панель, maxImageSBOMs. SBOM строится все равно не больше чем у maxImageSBOMs за сбор
	MaxImages int
	// Progress вызывается перед каждым разделом (номер с 1, всего, имя);
	// nil - молча. Разовый запуск печатает ход в stderr, иначе экран пуст минутами.
	Progress func(i, n int, name string)
}

func (r *Report) addErr(section string, err error) {
	if err == nil || len(r.Errors) >= 100 {
		return
	}
	r.Errors = append(r.Errors, clip(section+": "+err.Error(), 300))
}

// encodeReport - JSON, сжатый gzip. Так отчет идет по SSH, в файл и в панель.
func encodeReport(r *Report) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if err := writeReportJSON(zw, r); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeReportJSON - r в w как JSON (с переводом строки в конце, как у json.Encoder). Готовые SBOM хоста и
// образов (json.RawMessage, десятки мегабайт) идут в w сами, мимо буфера encoding/json: Encoder собирает
// весь документ в памяти, и каждый SBOM лежал в куче второй раз, в самый пик памяти сбора. Поэтому в JSON
// на их месте сначала метки (строки со случайной частью), а при записи вместо меток идут сами SBOM.
func writeReportJSON(w io.Writer, r *Report) error {
	fields := reportRawDocs(r)
	saved := make([]json.RawMessage, len(fields))
	marks := make([][]byte, len(fields))
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	defer func() {
		for i, f := range fields {
			*f = saved[i]
		}
	}()
	for i, f := range fields {
		saved[i] = *f
		if len(*f) == 0 {
			continue // пустое поле так и остается пустым (omitempty)
		}
		if !json.Valid(*f) {
			return errors.New("report: embedded SBOM is not valid JSON")
		}
		marks[i] = []byte(fmt.Sprintf(`"kaskan-raw-%x-%d"`, nonce, i))
		*f = marks[i]
	}
	var head bytes.Buffer
	enc := json.NewEncoder(&head)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return err
	}
	rest := head.Bytes()
	for {
		at, which := -1, -1
		for i, m := range marks {
			if m == nil {
				continue
			}
			if j := bytes.Index(rest, m); j >= 0 && (at < 0 || j < at) {
				at, which = j, i
			}
		}
		if which < 0 {
			break
		}
		if _, err := w.Write(rest[:at]); err != nil {
			return err
		}
		if _, err := w.Write(saved[which]); err != nil {
			return err
		}
		rest, marks[which] = rest[at+len(marks[which]):], nil
	}
	for _, m := range marks {
		if m != nil {
			return errors.New("report: SBOM placeholder lost")
		}
	}
	_, err := w.Write(rest)
	return err
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

// printable - текст с панели или из сети для журнала: управляющие символы (перевод строки, ESC,
// последовательности терминала) и символы смены направления текста - пробелом. Иначе ответ панели
// подделывал бы в журнале службы строки или управлял терминалом того, кто его читает.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

func shortBuild(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// agentUpdateInfo - что агент сообщает панели о самообновлении (только для показа)
type agentUpdateInfo struct {
	Status  string `json:"status,omitempty"`
	Version string `json:"version,omitempty"`
	From    string `json:"from,omitempty"`
	At      string `json:"at,omitempty"`
	Error   string `json:"error,omitempty"`
	// Checked - когда таймер последний раз сверялся с панелью: от него панель
	// примерно считает, когда агент поставит новую сборку сам
	Checked string `json:"checked,omitempty"`
}

// collectLockWait - сколько ждать занятый замок в этом режиме сбора.
func collectLockWait(mode string) time.Duration {
	if mode == "ssh" {
		return 0
	}
	return 10 * time.Minute
}

// maxAddresses - сколько адресов интерфейсов идет в отчет.
const maxAddresses = 32

// hostAddresses - адреса поднятых интерфейсов сервера. Ошибку не возвращает: без адресов панель
// судит о NAT по адресам слушающих сокетов, как со старым агентом.
func hostAddresses() []string {
	list, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []net.IP
	for _, it := range list {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ips = append(ips, ipn.IP)
			}
		}
	}
	return filterAddresses(ips)
}

// filterAddresses - адреса без loopback, link-local, неуказанных и повторов, не больше maxAddresses.
func filterAddresses(ips []net.IP) []string {
	var out []string
	seen := map[string]bool{}
	for _, ip := range ips {
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= maxAddresses {
			break
		}
	}
	return out
}

// errLockUnavailable - файл замка не открылся или замок не поддерживается (не «занят»: это errCollectBusy)
var errLockUnavailable = errors.New("lock file is unavailable")

var noLockWarned sync.Map

// warnNoLock - сбор идет без замка (acquireCollectLockCtx): предупреждение в журнал, раз на путь за процесс
func warnNoLock(path string, err error) {
	if _, dup := noLockWarned.LoadOrStore(path, true); !dup {
		log.Printf("collect lock %s is unavailable, running without it: %v", path, err)
	}
}
