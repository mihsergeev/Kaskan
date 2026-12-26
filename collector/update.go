package main

// Самообновление kaskan-agent: только подписанные сборки и только вперед.
//
// Проверяет и ставит обновление отдельная команда `kaskan-agent update`. Ее
// запускает таймер systemd kaskan-agent-update.timer раз в 6 часов (--auto) или
// администратор сервера руками. Служба kaskan-agent, которая собирает данные и
// говорит с панелью, файловую систему только читает и себя не меняет: ответ
// панели на опрос (collect и poll_seconds) обновление не запускает и ни на что в
// нем не влияет.
//
// Порядок проверки:
//  1. манифест с панели (публичный путь, без токена, без редиректов, до 4 КБ);
//     версия не новее установленной - на этом все: обновлять нечего. Исключение -
//     пересборка той же версии (исправления между релизами): другой SHA-256 своей
//     архитектуры и дата выпуска позже, чем у установленной сборки (installedReleased:
//     файл released рядом с бинарником или update.json). Дата установленной сборки
//     неизвестна - пересборка не ставится, пока агент не узнает ее из подписанного
//     манифеста своей же сборки или не выйдет новая версия;
//  2. подпись манифеста - одним из ключей, вшитых в бинарник при сборке
//     (signing-keys.txt через go:embed). Ключ с панели не читается вовсе;
//  3. анти-откат: версия новее установленной (или та же, но сборка выпущена позже) и не ниже min_version из
//     уже виденного подписанного манифеста (порог хранится в update.json);
//  4. дата выпуска не старше 180 дней и не из будущего по часам сервера;
//  5. бинарник своей архитектуры: размер и SHA-256 как в подписанном манифесте;
//  6. новый бинарник запускается (`version`) и называет ту же версию.
//
// Установка: копия текущего в kaskan-agent.prev, новый под именем .new, fsync,
// rename поверх штатного (атомарно), рестарт служб и наблюдение за ними (Linux, update_linux.go;
// Windows - задача планировщика от SYSTEM и служба kaskan-agent, update_windows.go). Не
// поднялась, перезапустилась или упала за время наблюдения - .prev возвращается
// на место, службы перезапускаются на прежней версии, а эта версия по таймеру
// больше не ставится (руками - можно). Итог (ok, rolled_back, failed) лежит в
// /var/lib/kaskan/update.json (Windows: C:\ProgramData\Kaskan\update.json), агент сообщает
// его панели при опросе.
//
// Бинарник общий у агента и узлов проверки (kaskan-probe@<имя> - по узлу на панель). Таймер
// агента проверяет его панель, один таймер узлов - панели всех узлов по очереди
// (--config-glob). Проверки не идут одновременно: замок update.lock в /var/lib/kaskan, его же
// берет установщик. После обновления перезапускаются все работавшие службы на этом бинарнике.
//
// Взломанная панель может отдать старый манифест или ничего не отдать, то есть
// задержать обновление. Подсунуть свой код она не может: ключ подписи офлайн, а
// проверяет его ключ, вшитый в уже установленный бинарник.

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxBinary      = 256 << 20
	maxBinaryGz    = 160 << 20
	maxStateFile   = 16 << 10
	maxUpdateError = 300
	// maxReleaseAge - сборка старше не ставится: панель не может поставить давний
	// подписанный выпуск, если он новее установленного, но с уже закрытой дырой
	maxReleaseAge  = 180 * 24 * time.Hour
	maxReleaseSkew = 24 * time.Hour
	healthWait     = 90 * time.Second
)

// busyWait - сколько ждать, пока агент закончит сбор и отправку, прежде чем перезапустить службу:
// дольше предела самого агента (15 минут сбор, 5 отправка), но с запасом до TimeoutStartSec=30min
// службы обновления и ExecutionTimeLimit задачи Windows (1 ч). Не дождались - обновление в следующий раз
var busyWait = 20 * time.Minute

// waitAgentIdle - замок сбора (тот же, что держит агент от команды до отправленного отчета, lock.go,
// lock_windows.go): пока он у апдейтера, агент новый сбор не начнет, а начатый - не оборвется рестартом.
// Нет файла замка (служба прежнего установщика) - не ждем, как раньше
func waitAgentIdle(ctx context.Context) (func(), error) {
	if release, err := acquireCollectLockCtx(ctx, collectLockPath, 0); !errors.Is(err, errCollectBusy) {
		return release, err
	}
	fmt.Fprintf(os.Stderr, "kaskan-agent update: the agent is collecting or sending a report, waiting up to %s "+
		"before restarting it\n", busyWait)
	return acquireCollectLockCtx(ctx, collectLockPath, busyWait)
}

func releaseFresh(m releaseManifest, now time.Time) error {
	t, err := time.Parse(time.RFC3339, m.Released)
	if err != nil {
		return errors.New("the manifest has no release date")
	}
	if t.Sub(now) > maxReleaseSkew {
		return fmt.Errorf("release date %s is in the future by this server's clock", t.UTC().Format("2006-01-02"))
	}
	if now.Sub(t) > maxReleaseAge {
		return fmt.Errorf("build %s was released %s, more than %d days ago: refusing a stale build (reinstall to update)",
			m.Version, t.UTC().Format("2006-01-02"), int(maxReleaseAge.Hours()/24))
	}
	return nil
}

// ---------------------------------------------------------------- состояние

// updateState - /var/lib/kaskan/update.json. Пишет только `kaskan-agent update`
// (root), служба агента его только читает и пересказывает панели.
type updateState struct {
	Status   string `json:"status,omitempty"` // pending, ok, rolled_back, failed
	Version  string `json:"version,omitempty"`
	From     string `json:"from,omitempty"`
	At       string `json:"at,omitempty"`
	Error    string `json:"error,omitempty"`
	Rejected string `json:"rejected,omitempty"` // откатилась: по таймеру больше не ставим
	Floor    string `json:"floor,omitempty"`    // наибольший min_version из подписанных манифестов
	// сборка: первые 12 знаков SHA-256 бинарника из манифеста. Версия между релизами не
	// меняется, а пересборки с исправлениями выходят часто: их отличает только хэш
	Build string `json:"build,omitempty"`
	// дата выпуска установленной сборки из подписанного манифеста: пересборку той же версии
	// ставим, только если она выпущена позже (иначе панель вернула бы старую сборку)
	Released string `json:"released,omitempty"`
	Checked  string `json:"checked,omitempty"`
}

func readUpdateState(path string) updateState {
	var st updateState
	f, err := os.Open(path)
	if err != nil {
		return st
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil || len(data) > maxStateFile || json.Unmarshal(data, &st) != nil {
		return updateState{}
	}
	return st
}

// writeSync - файл целиком через временный рядом: fsync данных, rename, fsync каталога
func writeSync(path string, data []byte, perm os.FileMode) error {
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(perm) // umask не должен отнять права
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameDurable(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// ---------------------------------------------------------------- служба

// serviceManager - служба агента (systemd на Linux, SCM на Windows); тесты подставляют свою
type serviceManager interface {
	Present() bool
	Active() bool
	Restart() error
	// WaitHealthy - служба работает d без перезапусков и падений
	WaitHealthy(ctx context.Context, d time.Duration) error
}

// buildExpecter - служба, которая после рестарта проверяет еще и то, что новая сборка (SHA-256) вышла
// на связь с панелью не раньше since (Windows, update_windows.go)
type buildExpecter interface {
	expectBuild(sha string, since time.Time)
}

// pollNoteName - отметка службы Windows об удачном опросе панели (в каталоге состояния службы)
const pollNoteName = "poll.json"

type pollNote struct {
	Build   string `json:"build"`
	Version string `json:"version,omitempty"`
	At      string `json:"at"`
	// PID процесса службы, который записал отметку: самообновление сверяет его с PID службы в SCM
	PID uint32 `json:"pid,omitempty"`
}

// polledSince - отметка опроса от сборки build не раньше since (секунда запаса на округление), записанная
// процессом pid - тем, что SCM считает работающей службой. Отметку без PID (сборка до этой проверки) - по
// сборке и времени, как раньше.
func polledSince(data []byte, build string, since time.Time, pid uint32) bool {
	var n pollNote
	if json.Unmarshal(data, &n) != nil || n.Build != build {
		return false
	}
	if n.PID != 0 && n.PID != pid {
		return false
	}
	at, err := time.Parse(time.RFC3339, n.At)
	return err == nil && !at.Before(since.Add(-time.Second))
}

// waitServiceStable - служба работает d без перезапусков (тот же процесс по SCM: состояние Running и PID не
// меняется), опрос query раз в step. polled (если задан) должен хоть раз ответить true до конца d: новая
// сборка вышла на связь с панелью, и отметку записал тот самый процесс pid, за которым следит SCM.
func waitServiceStable(ctx context.Context, d, step time.Duration, query func() (bool, uint32, error),
	polled func(pid uint32) bool) error {
	running, pid, err := query()
	if err != nil {
		return err
	}
	if !running || pid == 0 {
		return errors.New("service is not running")
	}
	seen := polled == nil || polled(pid)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		wait := step
		if left := time.Until(deadline); left < wait {
			wait = left
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		r, p, err := query()
		if err != nil {
			return err
		}
		if !r {
			return errors.New("service stopped")
		}
		if p != pid {
			return errors.New("service restarted")
		}
		if !seen {
			seen = polled(pid)
		}
	}
	if !seen {
		return fmt.Errorf("%w in %s", errNotPolled, d)
	}
	return nil
}

// errNotPolled - служба с новой сборкой работает, но за время наблюдения ни разу не опросила панель
var errNotPolled = errors.New("the new build did not reach the panel")

// ---------------------------------------------------------------- обновление

type updater struct {
	base       *url.URL
	http       *http.Client
	keys       []ed25519.PublicKey
	arch       string
	dir        string // каталог бинарника
	stateDir   string
	svc        serviceManager
	health     time.Duration
	now        func() time.Time
	runVersion func(ctx context.Context, path string) (string, error)
	logf       func(format string, args ...any)
	// idle - дождаться, пока агент не занят сбором, и не давать ему начать новый до release (nil - не ждать)
	idle func(ctx context.Context) (release func(), err error)
}

func (u *updater) bin() string       { return filepath.Join(u.dir, agentBinName) }
func (u *updater) statePath() string { return filepath.Join(u.stateDir, "update.json") }

// installedVersion - версия штатного бинарника: его ответ на `version`, иначе
// файл version установщика (version.txt на Windows), иначе версия этого процесса
func (u *updater) installedVersion(ctx context.Context) string {
	if v, err := u.runVersion(ctx, u.bin()); err == nil && releaseVersionRe.MatchString(v) {
		return v
	}
	if b, err := os.ReadFile(filepath.Join(u.dir, versionFileName)); err == nil {
		line, _, _ := strings.Cut(strings.TrimPrefix(string(b), "\xef\xbb\xbf"), "\n")
		if v := strings.TrimSpace(line); releaseVersionRe.MatchString(v) {
			return v
		}
	}
	return version
}

// installedSHA - SHA-256 штатного бинарника; "" - прочитать не удалось (тогда пересборку не ставим)
func (u *updater) installedSHA() string {
	f, err := os.Open(u.bin())
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBinary+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// releasedAfter - дата выпуска a позже b (обе RFC 3339; иначе - нет)
func releasedAfter(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	return errA == nil && errB == nil && ta.After(tb)
}

// stampPath - файл с датой выпуска установленной сборки (released на Linux, release.json на Windows)
func (u *updater) stampPath() string { return filepath.Join(u.dir, releaseStampName) }

// installedReleased - дата выпуска установленной сборки sha: файл released, иначе update.json,
// если там записана именно эта сборка. "" - неизвестна: тогда пересборка той же версии не ставится.
func (u *updater) installedReleased(st updateState, sha string) string {
	if s, r := readReleaseStamp(u.stampPath()); s == sha {
		return r
	}
	if st.Status != "pending" && len(st.Build) >= 12 && strings.HasPrefix(sha, st.Build) {
		if _, err := time.Parse(time.RFC3339, st.Released); err == nil {
			return st.Released
		}
	}
	return ""
}

// buildID - метка сборки для Rejected: «0.11.0+288bee7e3eca». Пустая сборка - просто версия
func buildID(ver, build string) string {
	if build == "" {
		return ver
	}
	return ver + "+" + build
}

func (u *updater) stamp() string { return u.now().UTC().Format(time.RFC3339) }

func (u *updater) save(st updateState) error {
	if err := os.MkdirAll(u.stateDir, 0o755); err != nil {
		return err
	}
	data, _ := json.Marshal(st)
	return writeSync(u.statePath(), append(data, '\n'), 0o644)
}

// fail - попытка обновления не удалась до замены файла: агент остается как был
func (u *updater) fail(st *updateState, ver string, err error) error {
	st.Status, st.Version, st.From, st.At = "failed", ver, "", u.stamp()
	st.Error = clip(err.Error(), maxUpdateError)
	if serr := u.save(*st); serr != nil {
		u.logf("update state: %v", serr)
	}
	if ver != "" {
		return fmt.Errorf("update to %s refused: %w", ver, err)
	}
	return fmt.Errorf("update refused: %w", err)
}

func (u *updater) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base.String()+path, nil)
	if err != nil {
		return nil, err
	}
	// токен не нужен: манифест, подпись и сборки панель отдает всем
	req.Header.Set("User-Agent", "kaskan-agent/"+version)
	resp, err := u.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: panel answered %d", path, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: answer too large", path)
	}
	return data, nil
}

// download - сборка из архива панели в dst (0755): поток распаковывается во временный файл рядом с dst, SHA-256
// и размер считаются на лету, и только сошедшийся с подписанным манифестом файл переименовывается в dst.
// Раньше в памяти держались архив (до 160 МБ) и бинарник (до 256 МБ) целиком. Пределы те же: архив не
// больше maxBinaryGz, бинарник - ровно art.Size байт; до сверки SHA-256 файл не запускается и не ставится.
func (u *updater) download(ctx context.Context, art releaseArtifact, dst string) (err error) {
	if art.Size <= 0 || art.Size > maxBinary {
		return errors.New("binary size in the manifest is out of range")
	}
	path := "/api/collector/download/" + u.arch
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base.String()+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "kaskan-agent/"+version)
	resp, err := u.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: panel answered %d", path, resp.StatusCode)
	}
	gzBody := &countingReader{r: io.LimitReader(resp.Body, maxBinaryGz+1)}
	zr, err := gzip.NewReader(gzBody)
	if err != nil {
		if gzBody.n > maxBinaryGz {
			return fmt.Errorf("%s: answer too large", path)
		}
		return errors.New("download is not gzip")
	}
	tmp := fmt.Sprintf("%s.tmp-%d", dst, os.Getpid())
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(zr, art.Size+1))
	if gzBody.n > maxBinaryGz {
		return fmt.Errorf("%s: answer too large", path)
	}
	if err != nil {
		if errors.Is(err, ctx.Err()) {
			return err
		}
		return errors.New("download is damaged")
	}
	if n != art.Size {
		return errors.New("binary size does not match the signed manifest")
	}
	if hex.EncodeToString(h.Sum(nil)) != art.SHA256 {
		return errors.New("binary SHA-256 does not match the signed manifest")
	}
	if err = f.Chmod(0o755); err != nil { // umask не должен отнять права
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = renameDurable(tmp, dst); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// countingReader - сколько байт прочитано (размер архива сборки)
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// run - одна проверка. manual: запуск руками (версия, которая откатилась, пробуется снова).
// Возвращает, что сделано; ошибка - обновление было нужно, но не поставлено.
func (u *updater) run(ctx context.Context, manual bool) (string, error) {
	u.repair()
	st := readUpdateState(u.statePath())
	if st.Status == "pending" {
		st = u.recover(ctx, st)
	}
	cur := u.installedVersion(ctx)
	mname, sname := updateManifestFiles()
	data, err := u.get(ctx, "/api/collector/"+mname, maxManifest)
	if err != nil {
		// панель недоступна - это не попытка обновления, итог прошлой не трогаем
		return "", fmt.Errorf("manifest: %w", err)
	}
	m, err := parseUpdateManifest(data)
	if err != nil {
		return "", u.fail(&st, "", err)
	}
	// та же версия, другая сборка: исправления между релизами (номер версии меняется только при
	// релизе). Ставим ее так же, как новую версию: подпись, свежесть, хэш, проверка запуска, откат
	art, hasArt := m.Artifacts[manifestArtifact(u.arch)]
	rebuild, learn := false, false
	if cur == m.Version && hasArt {
		if have := u.installedSHA(); have != "" {
			known := u.installedReleased(st, have)
			switch {
			case have == art.SHA256:
				// панель раздает установленную сборку: ее подписанная дата закрывает пробел
				learn = known == ""
			default:
				// дата установленной сборки неизвестна - сравнить не с чем, не ставим.
				// mtime бинарника для этого не годится: его меняют копирование и восстановление
				// из бэкапа, и тогда проходила бы более старая подписанная сборка той же версии
				rebuild = known != "" && releasedAfter(m.Released, known)
			}
		}
	}
	// не новее - обновлять нечего, подпись не нужна: такой ответ может лишь задержать обновление
	if !versionLess(cur, m.Version) && !rebuild {
		if learn {
			u.learnRelease(ctx, sname, data, m, art)
		}
		st.Checked = u.stamp()
		_ = u.save(st)
		return fmt.Sprintf("up to date: %s installed, the panel serves %s", cur, m.Version), nil
	}
	sig, err := u.get(ctx, "/api/collector/"+sname, maxSignature)
	if err != nil {
		return "", fmt.Errorf("signature: %w", err)
	}
	fp, err := verifyManifest(data, sig, u.keys)
	if err != nil {
		return "", u.fail(&st, m.Version, err)
	}
	if m.MinVersion != "" && versionLess(st.Floor, m.MinVersion) {
		st.Floor = m.MinVersion
	}
	if st.Floor != "" && versionLess(m.Version, st.Floor) {
		return "", u.fail(&st, m.Version, fmt.Errorf("build %s is older than %s, the minimum of a newer signed release: "+
			"refusing a rollback", m.Version, st.Floor))
	}
	build := ""
	if hasArt {
		build = shortBuild(art.SHA256)
	}
	if !manual && (st.Rejected == m.Version || (build != "" && st.Rejected == buildID(m.Version, build))) {
		st.Checked = u.stamp()
		_ = u.save(st)
		return fmt.Sprintf("skipped %s: it did not start here before (run `kaskan-agent update` by hand to retry)", m.Version), nil
	}
	if err := releaseFresh(m, u.now()); err != nil {
		return "", u.fail(&st, m.Version, err)
	}
	if !hasArt {
		return "", u.fail(&st, m.Version, fmt.Errorf("no build for %s in the manifest", u.arch))
	}
	newPath := u.bin() + ".new"
	if err := u.download(ctx, art, newPath); err != nil {
		return "", u.fail(&st, m.Version, err)
	}
	if got, err := u.runVersion(ctx, newPath); err != nil || got != m.Version {
		_ = os.Remove(newPath)
		if err == nil {
			err = fmt.Errorf("the new build reports version %q", clip(got, 40))
		}
		return "", u.fail(&st, m.Version, fmt.Errorf("the new build does not start: %v", err))
	}

	running := u.svc != nil && u.svc.Active()
	if running && u.idle != nil {
		// служба посреди сбора или отправки отчета: рестарт оборвал бы его, и панель ждала бы отчет
		// (рабочая панель, 14.12.2026). Ждем конца; замок держим до конца проверки и отката: новый процесс начнет
		// сбор уже на новой сборке
		release, err := u.idle(ctx)
		if err != nil {
			_ = os.Remove(newPath)
			if errors.Is(err, errCollectBusy) {
				st.Checked = u.stamp()
				_ = u.save(st)
				return fmt.Sprintf("postponed %s: the agent has been collecting or sending a report for %s, "+
					"the next check installs it", m.Version, busyWait), nil
			}
			return "", fmt.Errorf("waiting for the agent to finish its report: %w", err)
		}
		defer release()
	}
	floor, rejected, released := st.Floor, st.Rejected, st.Released
	st = updateState{Status: "pending", Version: m.Version, Build: build, From: cur, At: u.stamp(), Floor: floor,
		Rejected: rejected, Released: released}
	if err := u.save(st); err != nil {
		_ = os.Remove(newPath)
		return "", fmt.Errorf("update state: %w", err)
	}
	if err := u.swap(newPath, m.Version, art.SHA256, m.Released); err != nil {
		_ = os.Remove(newPath)
		return "", u.fail(&st, m.Version, err)
	}
	if running {
		// Windows: новая служба должна еще и выйти на связь с панелью (update_windows.go)
		if e, ok := u.svc.(buildExpecter); ok {
			e.expectBuild(art.SHA256, u.now())
		}
		err := u.svc.Restart()
		if err == nil {
			err = u.svc.WaitHealthy(ctx, u.health)
		}
		if err != nil {
			reject := true
			if errors.Is(err, errNotPolled) {
				// служба стабильна, но опроса нет: виновата сборка, только если панель отвечает. Панель
				// перезапускалась или мигнула сеть - откат без отбраковки: по таймеру сборка поставится снова
				// (раньше она больше не ставилась вовсе до следующей сборки или запуска руками)
				if _, perr := u.get(ctx, "/api/collector/"+mname, maxManifest); perr != nil {
					reject = false
					err = fmt.Errorf("%w; the panel does not answer this check either (%v): the build is tried again "+
						"at the next check", err, perr)
				}
			}
			return "", u.rollback(&st, err, reject)
		}
	}
	st.Status, st.Error, st.At, st.Checked = "ok", "", u.stamp(), u.stamp()
	st.Released = m.Released
	if st.Rejected == st.Version || st.Rejected == buildID(st.Version, st.Build) {
		st.Rejected = ""
	}
	if err := u.save(st); err != nil {
		u.logf("update state: %v", err)
	}
	if rebuild {
		return fmt.Sprintf("updated %s to build %s (same version, signed by %s)", cur, build, fp), nil
	}
	return fmt.Sprintf("updated %s -> %s (signed by %s)", cur, m.Version, fp), nil
}

// learnRelease - панель раздает ту же сборку, что установлена, а ее дата выпуска здесь не
// записана: после проверки подписи дата идет в файл released. Сбой - не ошибка обновления.
func (u *updater) learnRelease(ctx context.Context, sname string, data []byte, m releaseManifest, art releaseArtifact) {
	sig, err := u.get(ctx, "/api/collector/"+sname, maxSignature)
	if err == nil {
		_, err = verifyManifest(data, sig, u.keys)
	}
	if err == nil {
		if _, perr := time.Parse(time.RFC3339, m.Released); perr != nil {
			err = errors.New("the manifest has no release date")
		}
	}
	if err == nil {
		err = writeReleaseStamp(u.stampPath(), m.Version, art.SHA256, m.Released)
	}
	if err != nil {
		u.logf("release date of the installed build: %v", err)
	}
}

// rollback - новая версия не поднялась: прежний бинарник на место, служба на нем. reject - сборка виновата сама:
// по таймеру она больше не ставится (Rejected)
func (u *updater) rollback(st *updateState, cause error, reject bool) error {
	problems := u.restore(st)
	if u.svc != nil && u.svc.Present() {
		if err := u.svc.Restart(); err != nil {
			problems = append(problems, err.Error())
		}
	}
	msg := fmt.Sprintf("%s did not start (%v), rolled back to %s", st.Version, cause, st.From)
	if len(problems) > 0 {
		msg += "; " + strings.Join(problems, "; ")
	}
	st.Status, st.At = "rolled_back", u.stamp()
	if reject {
		st.Rejected = buildID(st.Version, st.Build)
	}
	st.Error = clip(msg, maxUpdateError)
	if err := u.save(*st); err != nil {
		u.logf("update state: %v", err)
	}
	return errors.New(msg)
}

// recover - прошлую проверку оборвали посреди установки (перезагрузка, kill)
func (u *updater) recover(ctx context.Context, st updateState) updateState {
	inst := u.installedVersion(ctx)
	switch {
	case inst != st.Version:
		// файл не успели заменить или уже вернули
		st.Status, st.Error = "failed", clip(fmt.Sprintf("update to %s was interrupted, still on %s", st.Version, inst), maxUpdateError)
	case u.svc != nil && u.svc.Active():
		if err := u.svc.WaitHealthy(ctx, u.health); err != nil {
			_ = u.rollback(&st, err, true)
			return st
		}
		st.Status, st.Error = "ok", ""
	case u.svc != nil && u.svc.Present():
		// служба есть, но не работает: новую версию не проверить - возвращаем прежнюю
		_ = u.rollback(&st, errors.New("service is not running"), true)
		return st
	default:
		st.Status, st.Error = "ok", ""
	}
	st.At = u.stamp()
	_ = u.save(st)
	return st
}

// ---------------------------------------------------------------- команды

// updateCommand - `kaskan-agent update`. cfgPaths - конфиги служб на этом бинарнике: агента
// (--config) или всех узлов проверки (--config-glob, у каждого узла своя панель). auto: запуск
// таймером, учитывает auto_update в конфигах. mk создает апдейтер (тесты подставляют свой).
//
// Панели проверяются по очереди под одним замком, каждая - полной проверкой run: панели могут
// раздавать разные версии, и так ставится самая новая подписанная из них (сборку старше
// установленной run не ставит). Бинарник общий, поэтому auto_update: false хоть в одном
// конфиге выключает проверку по таймеру для всех.
func updateCommand(ctx context.Context, cfgPaths []string, panel string, auto bool,
	mk func(string) (*updater, error)) (string, error) {
	var panels []string
	var errs []error
	seen := map[string]bool{}
	for _, p := range cfgPaths {
		cfg, err := loadAgentConfig(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("config: %w", err))
			continue
		}
		if auto && !cfg.autoUpdate() {
			return fmt.Sprintf("self-update is off (\"auto_update\": false in %s)", p), nil
		}
		if cfg.Panel != "" && !seen[cfg.Panel] {
			seen[cfg.Panel] = true
			panels = append(panels, cfg.Panel)
		}
	}
	// по таймеру с одним конфигом (агент, прежний узел) - как раньше: без конфига не обновляемся
	if auto && len(cfgPaths) == 1 && len(errs) > 0 {
		return "", errs[0]
	}
	if panel != "" {
		panels, errs = []string{panel}, nil
	}
	if len(panels) == 0 {
		if len(cfgPaths) == 0 {
			return "nothing to update: no config matches", nil
		}
		return "", fmt.Errorf("no panel address: pass --panel https://... or install the agent (%w)", errors.Join(errs...))
	}
	var ups []*updater
	for _, p := range panels {
		u, err := mk(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		return "", errors.Join(errs...)
	}
	if err := os.MkdirAll(ups[0].stateDir, 0o755); err != nil {
		return "", err
	}
	// замок строгий: без него две проверки (или проверка и установщик) могли бы менять бинарник и
	// update.json одновременно. Раньше неоткрывшийся замок молча пропускался
	release, err := acquireLockCtx(ctx, filepath.Join(ups[0].stateDir, "update.lock"), 0)
	if errors.Is(err, errCollectBusy) {
		return "", errors.New("another update check is running")
	}
	if err != nil {
		return "", fmt.Errorf("update lock: %w", err)
	}
	defer release()
	var msgs []string
	for _, u := range ups {
		msg, err := u.run(ctx, !auto)
		if len(ups) > 1 {
			msg = u.base.Host + ": " + msg
			if err != nil {
				err = fmt.Errorf("%s: %w", u.base.Host, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		msgs = append(msgs, msg)
	}
	return strings.Join(msgs, "; "), errors.Join(errs...)
}

// setAutoUpdate - auto_update в конфиге, остальные поля как были; файл 0600
func setAutoUpdate(path string, on bool) error {
	if _, err := loadAgentConfig(path); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	raw["auto_update"] = json.RawMessage(fmt.Sprint(on))
	out, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return writeConfigFile(path, append(out, '\n'))
}

func cmdAutoUpdate(args []string) int {
	fs := flag.NewFlagSet("auto-update", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "agent config")
	if len(args) == 0 {
		usage()
		return 2
	}
	what := args[0]
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	switch what {
	case "status":
		cfg, err := loadAgentConfig(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config:", err)
			return 2
		}
		if cfg.autoUpdate() {
			fmt.Println("on")
		} else {
			fmt.Println("off")
		}
		return 0
	case "on", "off":
		if err := setAutoUpdate(*cfgPath, what == "on"); err != nil {
			fmt.Fprintln(os.Stderr, "kaskan-agent auto-update:", err)
			return 1
		}
		fmt.Printf("kaskan-agent: self-update %s (the panel sees it at the next poll)\n", what)
		return 0
	}
	usage()
	return 2
}

// readUpdateReport - auto_update из конфига cfgPath (nil, если самообновление не установлено:
// scheduled false - нет таймера или задачи планировщика) и итог последней попытки из statePath
func readUpdateReport(cfgPath string, scheduled bool, statePath string) (*bool, *agentUpdateInfo) {
	var auto *bool
	if scheduled {
		if cfg, err := loadAgentConfig(cfgPath); err == nil {
			on := cfg.autoUpdate()
			auto = &on
		}
	}
	st := readUpdateState(statePath)
	checked := ""
	if _, err := time.Parse(time.RFC3339, st.Checked); err == nil {
		checked = st.Checked
	}
	switch st.Status {
	case "pending", "ok", "rolled_back", "failed":
	default:
		// обновлений еще не было, но таймер уже сверялся с панелью
		if checked != "" {
			return auto, &agentUpdateInfo{Checked: checked}
		}
		return auto, nil
	}
	info := &agentUpdateInfo{Status: st.Status, Error: clip(st.Error, maxUpdateError), Checked: checked}
	for _, v := range []struct {
		dst *string
		src string
	}{{&info.Version, st.Version}, {&info.From, st.From}} {
		if releaseVersionRe.MatchString(v.src) {
			*v.dst = v.src
		}
	}
	if _, err := time.Parse(time.RFC3339, st.At); err == nil {
		info.At = st.At
	}
	return auto, info
}
