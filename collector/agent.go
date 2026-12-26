package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// panelClient - единственный сетевой канал коллектора: отправить отчет и
// спросить «пора ли собирать». Команд от панели агент не принимает.
type panelClient struct {
	base  *url.URL
	token string
	http  *http.Client
}

// checkPanelURL разрешает https и http только к локальному адресу (например,
// через SSH-туннель): токен не должен уходить по сети открытым текстом.
func checkPanelURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("bad panel url")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return u, nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return u, nil
		}
		return nil, fmt.Errorf("panel url must be https (http is allowed only for loopback)")
	}
	return nil, fmt.Errorf("panel url must be https")
}

func newPanelClient(rawURL, token string) (*panelClient, error) {
	return newPanelClientCA(rawURL, token, nil)
}

// newPanelClientCA - то же с дополнительным CA панели (PEM), если панель за частным
// CA. Системные корневые сертификаты остаются в силе.
func newPanelClientCA(rawURL, token string, caPEM []byte) (*panelClient, error) {
	u, err := checkPanelURL(rawURL)
	if err != nil {
		return nil, err
	}
	if !validToken(token) {
		return nil, errors.New("bad token")
	}
	var pool *x509.CertPool
	if len(bytes.TrimSpace(caPEM)) > 0 {
		if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("bad panel CA: no PEM certificates")
		}
	}
	return &panelClient{base: u, token: token, http: newHTTPClient(pool, u.Hostname())}, nil
}

func validToken(token string) bool {
	return len(token) >= 20 && len(token) <= 200 && !strings.ContainsAny(token, " \t\r\n")
}

// newHTTPClient - TLS 1.2 и новее (legacy-сборка - только TLS 1.2), без редиректов: запросы уходят только по адресу
// из конфига.
// roots nil - системные корневые сертификаты. host - host адреса панели (u.Hostname()): с ним legacy-сборка
// сверяет имя в сертификате.
func newHTTPClient(roots *x509.CertPool, host string) *http.Client {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	if legacyToolchain {
		// Go 1.20 без исправлений: только HTTP/1.1 (без HTTP/2) и TLS 1.2 без возобновления сессий - так
		// недостижимы ошибки HTTP/2, TLS 1.3, ECH и session resumption (vuln-accepted-legacy.txt)
		tr.TLSClientConfig.MaxVersion = tls.VersionTLS12
		// Go 1.20 по умолчанию предлагает и обмен ключами RSA без PFS, CBC и 3DES (новые Go их убрали из
		// списка): только ECDHE с AEAD, как у обычной сборки
		tr.TLSClientConfig.CipherSuites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		}
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		if roots == nil {
			// корни Mozilla внутри exe, хранилище Windows - запасной путь со своим сроком (paneltls.go)
			applyLegacyTLS(tr.TLSClientConfig, host)
			tr.TLSHandshakeTimeout = legacyHandshakeTimeout
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Minute,
		// редиректы не выполняем: токен уходит только по указанному адресу
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *panelClient) do(ctx context.Context, path, ctype string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("X-Kaskan-Request", "1")
	req.Header.Set("User-Agent", "kaskan-agent/"+version)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return data, panelError{Code: resp.StatusCode, Body: clip(strings.TrimSpace(printable(string(data))), 200)}
	}
	return data, nil
}

// panelError - панель ответила не 2xx. 401 значит: токен больше не действует.
type panelError struct {
	Code int
	Body string
}

func (e panelError) Error() string { return fmt.Sprintf("panel answered %d: %s", e.Code, e.Body) }

func isUnauthorized(err error) bool {
	var pe panelError
	return errors.As(err, &pe) && pe.Code == http.StatusUnauthorized
}

func (c *panelClient) upload(ctx context.Context, gz []byte) error {
	_, err := c.do(ctx, "/api/collector/report", "application/gzip", gz)
	return err
}

// pollAnswer - все, что агент берет из ответа панели: «собрать сейчас», через
// сколько спросить снова и образы, SBOM которых у панели уже свежий. Других полей
// нет: адрес панели, пути, команды и настройки агент из ответа не читает, даже если
// они там есть.
type pollAnswer struct {
	Collect     bool `json:"collect"`
	PollSeconds int  `json:"poll_seconds"`
	// KnownImages - ID образов (sha256:<64 hex>), для которых у панели есть свежий SBOM
	// этого сервера: агент их SBOM не строит, а отправляет образ с пометкой sbom_cached.
	// Панель этим может только сэкономить агенту работу (или скрыть образ от пересборки,
	// но результатом она и так управляет); пусто - все как раньше.
	KnownImages map[string]bool `json:"known_images,omitempty"`
	// MaxImages - сколько образов панель примет в отчете (0 - не сказала: старая панель, до 15).
	// Только расширяет список образов в отчете до maxReportImages: SBOM за сбор строится не больше
	// чем у maxImageSBOMs, так что нагрузку на сервер панель этим не поднимет
	MaxImages int `json:"max_images,omitempty"`
}

// pollWire - ответ как он приходит: known_images разбирается отдельно, мягко
// (мусор отбрасывается, а не делает ответ ошибкой), чтобы список не мешал опросу.
type pollWire struct {
	Collect     bool            `json:"collect"`
	PollSeconds int             `json:"poll_seconds"`
	KnownImages json.RawMessage `json:"known_images"`
	// не число - как будто поля нет (json.Number не ломает разбор ответа целиком)
	MaxImages json.RawMessage `json:"max_images"`
}

const (
	// старые агенты (до known_images) принимают не больше 4 КБ: панель держит ответ
	// в этом пределе, а здесь запас на случай большего списка
	maxPollAnswer  = 16 << 10
	minPollSeconds = 15
	maxPollSeconds = 3600
	// maxKnownImages - сколько ID образов агент берет из ответа (лишние отбрасывает): столько же,
	// сколько образов бывает в отчете. 100 ID - около 7.5 КБ ответа
	maxKnownImages = maxReportImages
)

// parsePollAnswer разбирает ответ на опрос: не больше maxPollAnswer байт,
// один JSON-объект, неверные типы collect и poll_seconds - ошибка. Лишние поля
// игнорируются, неверный known_images - тоже (как будто его нет).
func parsePollAnswer(data []byte) (pollAnswer, error) {
	var w pollWire
	if len(data) > maxPollAnswer {
		return pollAnswer{}, errors.New("poll answer too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&w); err != nil {
		return pollAnswer{}, fmt.Errorf("bad poll answer: %w", err)
	}
	if dec.More() {
		return pollAnswer{}, errors.New("bad poll answer: trailing data")
	}
	return pollAnswer{Collect: w.Collect, PollSeconds: w.PollSeconds, KnownImages: parseKnownImages(w.KnownImages),
		MaxImages: parseMaxImages(w.MaxImages)}, nil
}

// parseMaxImages - целое от 0 до maxReportImages; не число или вне пределов - 0 или предел.
func parseMaxImages(raw json.RawMessage) int {
	var n int
	if len(raw) == 0 || json.Unmarshal(raw, &n) != nil || n < 0 {
		return 0
	}
	return minOf(n, maxReportImages)
}

var imageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// parseKnownImages - только строки вида sha256:<64 hex в нижнем регистре>, не больше
// maxKnownImages. Не массив - nil, элементы другого вида пропускаются.
func parseKnownImages(raw json.RawMessage) map[string]bool {
	var items []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &items) != nil {
		return nil
	}
	var out map[string]bool
	for _, it := range items {
		var id string
		if json.Unmarshal(it, &id) != nil || !imageIDRe.MatchString(id) {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[id] = true
		if len(out) >= maxKnownImages {
			break
		}
	}
	return out
}

// pollWait - пауза до следующего опроса. Панель может только сдвинуть ее в
// пределах 15 с - 1 ч: ни зациклить агента, ни заставить его замолчать надолго.
func pollWait(prev time.Duration, a pollAnswer) time.Duration {
	if a.PollSeconds <= 0 {
		return prev
	}
	return time.Duration(minOf(maxOf(a.PollSeconds, minPollSeconds), maxPollSeconds)) * time.Second
}

// pollInfo - что агент сообщает при опросе: версию, имя сервера и, для показа в
// панели, включено ли самообновление и чем кончилась последняя попытка
type pollInfo struct {
	Version    string           `json:"version"`
	Hostname   string           `json:"hostname"`
	AutoUpdate *bool            `json:"auto_update,omitempty"`
	Update     *agentUpdateInfo `json:"update,omitempty"`
	// Build - SHA-256 работающего бинарника (64 hex): номер версии меняется только при
	// релизе, а пересборки с исправлениями отличает только хэш. Released - дата выпуска
	// этой сборки из подписанного манифеста, если агент ее знает (update.json). Arch -
	// архитектура сборки. Только для показа: панель сравнивает с тем, что раздает.
	Build    string `json:"build,omitempty"`
	Released string `json:"released,omitempty"`
	Arch     string `json:"arch,omitempty"`
	// Error - почему не удался последний сбор (режим cluster: отчета нет, а панель
	// должна показать причину). Пусто - не сообщается.
	Error string `json:"error,omitempty"`
	// MaxImages - сколько образов агент готов прислать в отчете и принять в known_images
	// (служба агента: maxReportImages). Старая панель поле не знает и отвечает как раньше
	MaxImages int `json:"max_images,omitempty"`
	// Uptime - сколько секунд работает этот процесс: панель видит, что команду собирать получил
	// прежний процесс (служба перезапущена посреди сбора), и выдает ее снова. Шлется всегда, и 0
	Uptime int64 `json:"uptime"`
}

func (c *panelClient) poll(ctx context.Context, info pollInfo) (pollAnswer, error) {
	info.Version = version
	body, _ := json.Marshal(info)
	data, err := c.do(ctx, "/api/collector/agent/poll", "application/json", body)
	if err != nil {
		return pollAnswer{}, err
	}
	return parsePollAnswer(data)
}

type agentConfig struct {
	Panel string `json:"panel"`
	Token string `json:"token"`
	// AutoUpdate - самообновление по таймеру; нет поля - включено. Выключает
	// владелец сервера: "auto_update": false (kaskan-agent auto-update off)
	AutoUpdate *bool `json:"auto_update,omitempty"`
}

func (c agentConfig) autoUpdate() bool { return c.AutoUpdate == nil || *c.AutoUpdate }

// runAgent - служба: спрашивает панель раз в poll_seconds и собирает отчет,
// когда панель говорит, что пора (по расписанию или по кнопке «Собрать сейчас»).
// collectFn - сбор отчета (в тестах подменяется)
var collectFn = collect

// agentCollect - сбор по запросу панели и отправка отчета. Тот же замок, что у сбора по SSH и
// разового запуска: на сервере один полный сбор за раз (память, диск, Syft). Замок держится до конца
// отправки: по нему же самообновление ждет, пока агент не закончит (update.go). Занятый замок агент
// ждет, но не дольше collectLockWait и не после остановки службы; не дождался - сбор пропущен, панель
// запросит его снова при следующем опросе. В службе /run только для чтения: файл замка заранее
// создает ExecStartPre установщика, без него сбор идет без замка, как раньше.
//
// Остановка службы посреди сбора или отправки оставляет метку незавершенной команды
// (agent_pending.go): новый процесс доделает сбор сам. Сбор, оборванный остановкой, не отправляется:
// отчет с недособранными данными панель приняла бы за полный.
//
// collected - сбор действительно шел (замок взят): от его конца считается minCollectGap.
func agentCollect(ctx context.Context, client *panelClient, timeout time.Duration, known map[string]bool,
	maxImages int) (collected bool) {
	markPendingCollect(pendingCollectFile, time.Now(), maxImages)
	if restartBeforeCollect() {
		// проход Syft прошлого сбора завис и держит слот SBOM (и память): этот сбор ушел бы без SBOM, а
		// освобождает слот только новый процесс. Метка команды уже записана: systemd (Restart=always) запустит
		// службу снова, и она доделает сбор сама (agent_pending.go)
		log.Printf("the SBOM pass of an earlier collection has hung for over %s: restarting the service to free it",
			sbomStuckAfter)
		exitProcess(3)
		return false
	}
	release, err := acquireCollectLockCtx(ctx, collectLockPath, collectLockWait("agent"))
	if err != nil {
		if ctx.Err() == nil {
			clearPendingCollect(pendingCollectFile)
		}
		log.Printf("collection skipped: %v", err)
		return false
	}
	defer release()
	collected = true
	r := collectFn(ctx, collectOptions{Mode: "agent", Timeout: timeout, KnownImages: known, MaxImages: maxImages})
	if ctx.Err() != nil {
		log.Printf("collection interrupted by the service stop: the next start resumes it")
		return
	}
	gz, err := encodeReport(r)
	if err == nil {
		uctx, ucancel := uploadContext(ctx)
		err = client.upload(uctx, gz)
		ucancel()
	}
	switch {
	case err == nil:
		clearPendingCollect(pendingCollectFile)
		log.Printf("report sent: %d packages, %d bytes, %d ms", len(r.Packages), len(gz), r.DurationMs)
	case ctx.Err() != nil:
		log.Printf("report: %v (the service stopped: the next start sends a new one)", err)
	default:
		// отказ панели или сети - не остановка: повтор по правилам панели, а не сразу после старта
		clearPendingCollect(pendingCollectFile)
		log.Printf("report: %v", err)
	}
	return collected
}

// exitProcess - выход процесса (тесты подставляют свой)
var exitProcess = os.Exit

// minCollectGap - сколько агент сам выжидает от конца полного сбора до следующего. Панель просит собирать
// не чаще раза в час (interval_minutes), повторяет несостоявшийся сбор через 30 минут, а «Собрать сейчас»
// нажимают редко. Панель, которой подменили ответ (или чужая по адресу из конфига), иначе держала бы
// сервер в непрерывном сборе (Syft, диск, процессор). Отличить нажатие человека от подделки агент не может:
// любой признак в ответе подделывается так же. Поэтому просьба раньше срока не отбрасывается, а
// откладывается до конца паузы: сбор все равно будет, но не чаще раза в minCollectGap. Первый сбор после
// запуска службы (и доделка прерванного, agent_pending.go) идет сразу.
var minCollectGap = 10 * time.Minute

// deferredCollect - отложенная просьба собирать (параметры из ответа панели)
type deferredCollect struct {
	known     map[string]bool
	maxImages int
}

// collectGapLeft - сколько еще ждать до следующего сбора (0 - можно)
func collectGapLeft(lastEnd, now time.Time) time.Duration {
	if lastEnd.IsZero() {
		return 0
	}
	if left := lastEnd.Add(minCollectGap).Sub(now); left > 0 {
		return left
	}
	return 0
}

func runAgent(ctx context.Context, cfg agentConfig, cfgPath string, timeout time.Duration) error {
	client, err := newPanelClient(cfg.Panel, cfg.Token)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	// сборка считается один раз: после обновления служба перезапускается
	started := time.Now()
	build, released := agentStart()
	log.Printf("kaskan-agent %s (build %s) -> %s", version, shortBuild(build), client.base.String())
	// команда, которую прежний процесс не довел до отчета (agent_pending.go)
	resume := loadPendingCollect(pendingCollectFile, started)
	if resume != nil {
		log.Printf("resuming the collection the panel asked for at %s: the service stopped before the report was sent", resume.At)
	}
	wait := 30 * time.Second
	var lastEnd time.Time
	var deferred *deferredCollect
	run := func(known map[string]bool, maxImages int) {
		deferred = nil
		if agentCollect(ctx, client, timeout, known, maxImages) {
			lastEnd = time.Now()
		}
	}
	for {
		pctx, cancel := context.WithTimeout(ctx, time.Minute)
		info := pollInfo{Hostname: host, Build: build, Released: released, Arch: agentArch, MaxImages: maxReportImages,
			Uptime: int64(time.Since(started) / time.Second)}
		info.AutoUpdate, info.Update = updateReport(cfgPath)
		ans, err := client.poll(pctx, info)
		cancel()
		if err == nil {
			// Windows: отметка «на связи» для проверки после самообновления (update_windows.go). До сбора:
			// самообновление держит замок сбора, пока ждет эту отметку
			notePoll(build)
		}
		switch {
		case err != nil:
			log.Printf("poll: %v", err)
		case ans.Collect && collectGapLeft(lastEnd, time.Now()) > 0:
			resume = nil
			if deferred == nil {
				log.Printf("the panel asks to collect again %s after the last collection: postponed for %s",
					time.Since(lastEnd).Round(time.Second), collectGapLeft(lastEnd, time.Now()).Round(time.Second))
			}
			deferred = &deferredCollect{known: ans.KnownImages, maxImages: ans.MaxImages}
		case ans.Collect:
			resume = nil
			run(ans.KnownImages, ans.MaxImages)
		case resume != nil:
			// панель (старая, без повтора команды новому процессу) не просит: доделываем сами
			maxImages := resume.MaxImages
			resume = nil
			run(nil, maxImages)
		}
		if d := deferred; d != nil && collectGapLeft(lastEnd, time.Now()) == 0 {
			run(d.known, d.maxImages)
		}
		if err == nil {
			wait = pollWait(wait, ans)
		}
		sleep := wait
		if deferred != nil {
			// отложенный сбор - в свой срок, а не на следующем опросе (опрос бывает и раз в час)
			sleep = minOf(sleep, collectGapLeft(lastEnd, time.Now())+time.Second)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(sleep):
		}
	}
}
