import { useEffect, useState } from 'react'
import {
  checkScope, collectorInfo, createConnection, createSchedule, runJob,
  type Asset, type CollectorInfo, type ConnectionCreated, type ConnectionMode, type JobKind,
  type Profile, type Role, type ScopeCheck,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { reasonText } from '../../labels'
import { AfterAddConnection, useAfterAddConnection } from './AfterAddConnection'
import { CommandBox } from './HostPanel'
import { OrbitHeader } from './OrbitHeader'
import { ApproveButton, approvalNeeded } from './ScanApproval'

/** Проверка: вид задачи и профиль. */
type Scan = 'quick' | 'standard' | 'deep' | 'passive'
const SCAN_JOB: Record<Scan, [JobKind, Profile]> = {
  quick: ['discovery', 'standard'],
  standard: ['external', 'standard'],
  deep: ['external', 'deep'],
  passive: ['external', 'passive'],
}
const SCAN_LABEL: Record<Scan, string> = {
  quick: 'Быстрая',
  standard: 'Стандартная',
  deep: 'Глубокая ночью',
  passive: 'Пассивная',
}
const SCAN_NOTE: Record<Scan, string> = {
  quick: 'популярные порты и баннеры, ~2 мин',
  standard: 'порты, TLS, HTTP, Nuclei, SSH, ~10 мин',
  deep: 'в окне глубокого скана, до 4 часов',
  passive: 'Без прямых запросов к объекту',
}
const MODE_LABEL: Record<ConnectionMode, string> = { ssh: 'SSH-учетка', agent: 'Агент', once: 'Разово' }
const MODE_NOTE: Record<ConnectionMode, string> = {
  ssh: 'панель сама заходит по SSH и собирает данные',
  agent: 'рекомендуется: пакеты, ядро, контейнеры и настройки изнутри, входящие порты не нужны',
  once: 'один отчет без установки',
}
type Every = 1440 | 10080
const EVERY_LABEL: Record<Every, string> = { 1440: 'Раз в сутки', 10080: 'Раз в неделю' }

type Result = { label: string; ok: boolean; detail: string }

/** Шаг после добавления: сразу запустить проверку, подключить коллектор, поставить расписание. */
export function AfterAdd({ asset, role, onOpen, onClose }: {
  asset: Asset
  role: Role
  onOpen: () => void
  onClose: () => void
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [scope, setScope] = useState<ScopeCheck | null>(null)
  // объект после «Разрешить проверки» на этом шаге
  const [flags, setFlags] = useState<Asset>(asset)
  const [scopeRevision, setScopeRevision] = useState(0)
  const [scopeFailed, setScopeFailed] = useState(false)
  const [info, setInfo] = useState<CollectorInfo | null>(null)
  const isHost = asset.kind === 'host'
  const isCluster = asset.kind === 'cluster'
  const [doScan, setDoScan] = useState(!isCluster)
  const [scan, setScan] = useState<Scan>(asset.kind === 'network' ? 'quick' : 'standard')
  const [doCollect, setDoCollect] = useState(isHost && role === 'admin')
  // агент - основной способ сбора с сервера, SSH и разовый запуск - запасные
  const [mode, setMode] = useState<ConnectionMode>('agent')
  const [doSchedule, setDoSchedule] = useState(false)
  const [every, setEvery] = useState<Every>(1440)
  const [busy, setBusy] = useState(false)
  const [results, setResults] = useState<Result[] | null>(null)
  const [conn, setConn] = useState<ConnectionCreated | null>(null)
  const link = useAfterAddConnection(conn)

  useEffect(() => {
    let current = true
    checkScope(asset.id, 'standard').then((s) => {
      if (!current) return
      setScope(s)
      // активные проверки нельзя: предлагаем пассивную, если она вообще применима
      setScan(asset.kind === 'network' ? 'quick' : s.allowed ? 'standard' : 'passive')
    }).catch(() => { if (current) setScopeFailed(true) })
    return () => { current = false }
  }, [asset.id, asset.kind, scopeRevision])

  function refreshScope() {
    setScope(null)
    setScopeFailed(false)
    setScopeRevision((revision) => revision + 1)
  }

  useEffect(() => {
    if (isHost) collectorInfo().then(setInfo).catch(() => {})
  }, [asset.id, isHost])

  const active = scope?.allowed === true
  const scans: Scan[] = asset.kind === 'network' ? ['quick', 'standard'] : active ? ['passive', 'quick', 'standard', 'deep'] : ['passive']
  const scanUsable = scope !== null && !isCluster && !(asset.kind === 'network' && !active)
  const needed = scope && !scope.allowed ? approvalNeeded(flags, scope.reason) : null
  const passive = scan === 'passive'
  const collectUsable = isHost && role === 'admin' && info?.available !== false
  const chosen = [doScan && scanUsable, doCollect && collectUsable, doSchedule && scanUsable].filter(Boolean).length

  async function go() {
    setBusy(true)
    const out: Result[] = []
    const [kind, profile] = SCAN_JOB[scan]
    if (doScan && scanUsable) {
      try {
        const job = await runJob(asset.id, profile, kind)
        out.push({ label: t('Проверка: {s}', { s: t(SCAN_LABEL[scan]) }), ok: true, detail: t('задача #{id} в очереди', { id: job.id }) })
      } catch (err) {
        out.push({ label: t('Проверка: {s}', { s: t(SCAN_LABEL[scan]) }), ok: false, detail: errorText(err, t) })
      }
    }
    if (doSchedule && scanUsable) {
      try {
        await createSchedule(asset.id, profile, every, kind)
        out.push({ label: t('Расписание: {e}', { e: t(EVERY_LABEL[every]).toLowerCase() }), ok: true, detail: t(SCAN_LABEL[scan]) })
      } catch (err) {
        out.push({ label: t('Расписание'), ok: false, detail: errorText(err, t) })
      }
    }
    if (doCollect && collectUsable) {
      try {
        const res = await run(() => createConnection(asset.id, {
          mode, panel_url: window.location.origin, ttl_minutes: null, ssh_port: 22, interval_minutes: 720,
        }))
        setConn(res)
      } catch (err) {
        out.push({ label: t('Коллектор'), ok: false, detail: errorText(err, t) })
      }
    }
    setResults(out)
    setBusy(false)
  }

  const assetContext = (
    <>
      {asset.name !== asset.target && <>{asset.name} <span aria-hidden="true">/</span>{' '}</>}
      <span className="mono">{asset.target}</span>
    </>
  )

  if (results) {
    const connectionTitles: Record<ConnectionMode, string> = {
      agent: t('Подключить агент'),
      ssh: t('Подключить по SSH'),
      once: t('Получить отчет'),
    }
    const finished = link.view?.state === 'connected'
    const title = finished ? t('Связь установлена') : conn ? connectionTitles[mode] : t('Объект добавлен')
    return (
      <div className="form-stack after">
        <OrbitHeader step={3} title={title} kind={asset.kind}>{assetContext}</OrbitHeader>
        {results.length > 0 ? (
          <ul className="after-results">
            {results.map((r) => (
              <li key={r.label} className={r.ok ? 'after-res-ok' : 'after-res-bad'}>
                <span className="after-res-mark" aria-hidden="true">{r.ok ? '✓' : '!'}</span>
                <span><strong>{r.label}</strong> <span className="muted">· {r.detail}</span></span>
              </li>
            ))}
          </ul>
        ) : !conn && <p className="muted">{t('Ничего не выбрано.')}</p>}
        {conn && link.commandAvailable && (
          <div className="after-command">
            <CommandBox created={conn} info={info} panelFirst onCopied={link.markCopied} />
          </div>
        )}
        {link.view && <AfterAddConnection view={link.view} animate={link.animate} />}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>
            {link.commandAvailable ? t('Пропустить, подключу позже') : t('Закрыть')}
          </button>
          <button type="button" onClick={onOpen}>{t('Открыть объект')}</button>
        </div>
      </div>
    )
  }

  return (
    <div className="form-stack after">
      <OrbitHeader step={2} title={t('Настроить действия')} kind={asset.kind}>{assetContext}</OrbitHeader>
      {!isCluster && !scope && (scopeFailed
        ? <div role="alert">{t('Не удалось проверить доступ.')} <button type="button" className="ghost" onClick={refreshScope}>{t('Проверить доступ снова')}</button></div>
        : <p role="status" className="muted small">{t('Проверяем доступ…')}</p>)}
      <div className="after-cards">
        {/* сервер: агент первым, это основной способ сбора */}
        {isHost && (
          <div className={doCollect && collectUsable ? 'after-card after-card-on' : 'after-card'}>
            <label className="after-check">
              <input type="checkbox" checked={doCollect && collectUsable} disabled={!collectUsable}
                onChange={(e) => setDoCollect(e.target.checked)} />
              <span>
                <strong>{mode === 'agent' ? t('Подключить агент') : t('Подключить коллектор')}</strong>
                <span className="muted small">{t('Пакеты, SSH, Docker и проверки CIS изнутри. Только чтение')}</span>
              </span>
            </label>
            {collectUsable ? (
              <>
                <div className="after-pills" role="radiogroup" aria-label={t('Способ')}>
                  {(['agent', 'ssh', 'once'] as ConnectionMode[]).map((m) => (
                    <button key={m} type="button" role="radio" aria-checked={mode === m}
                      className={mode === m && doCollect ? 'after-pill after-pill-on' : 'after-pill'}
                      onClick={() => { setMode(m); setDoCollect(true) }}>{t(MODE_LABEL[m])}</button>
                  ))}
                </div>
                <span className="after-note">{doCollect ? t(MODE_NOTE[mode]) : t('не выбрано')}</span>
              </>
            ) : (
              <span className="after-note">
                {role !== 'admin' ? t('подключает администратор') : t('сборки коллектора не настроены')}
              </span>
            )}
          </div>
        )}

        {scanUsable && (
          <div className={doScan ? 'after-card after-card-on' : 'after-card'}>
            <label className="after-check">
              <input type="checkbox" checked={doScan} onChange={(e) => setDoScan(e.target.checked)} />
              <span>
                <strong>{passive ? t('Пассивная проверка') : t('Проверить снаружи')}</strong>
                <span className="muted small">{passive ? (
                  <>
                    {t('DNS-записи для домена или PTR для IP-адреса.')}
                    {asset.kind === 'site' && <> {t('Для сайта с доменным именем также доступны имена из журналов сертификатов.')}</>}
                  </>
                ) : t('Порты, TLS, SSH и уязвимые сервисы, как видит атакующий')}</span>
              </span>
            </label>
            <div className="after-pills" role="radiogroup" aria-label={t('Проверка')}>
              {scans.map((s) => (
                <button key={s} type="button" role="radio" aria-checked={scan === s}
                  className={scan === s && doScan ? 'after-pill after-pill-on' : 'after-pill'}
                  onClick={() => { setScan(s); setDoScan(true) }}>{t(SCAN_LABEL[s])}</button>
              ))}
            </div>
            <span className="after-note">{doScan ? t(SCAN_NOTE[scan]) : t('не выбрано')}</span>
          </div>
        )}

        {isCluster && (
          <div className="after-card">
            <span className="after-check">
              <span>
                <strong>{t('Подключение кластера')}</strong>
                <span className="muted small">{t('На вкладке «Кластер» панель выдаст манифест помощника для kubectl apply: он сам пришлет снимок, внутрь кластера ничего открывать не нужно.')}</span>
              </span>
            </span>
          </div>
        )}

        {scanUsable && (
          <div className={doSchedule ? 'after-card after-card-on' : 'after-card'}>
            <label className="after-check">
              <input type="checkbox" checked={doSchedule} onChange={(e) => setDoSchedule(e.target.checked)} />
              <span>
                <strong>{t('Повторять по расписанию')}</strong>
                <span className="muted small">{passive
                  ? t('Панель будет обновлять данные из внешних источников')
                  : t('Новые порты и находки придут в оповещения сами')}</span>
              </span>
            </label>
            <div className="after-pills" role="radiogroup" aria-label={t('Расписание')}>
              {([1440, 10080] as Every[]).map((v) => (
                <button key={v} type="button" role="radio" aria-checked={every === v}
                  className={every === v && doSchedule ? 'after-pill after-pill-on' : 'after-pill'}
                  onClick={() => { setEvery(v); setDoSchedule(true) }}>{t(EVERY_LABEL[v])}</button>
              ))}
            </div>
            <span className="after-note">{doSchedule ? t('та же проверка: {s}', { s: t(SCAN_LABEL[scan]).toLowerCase() }) : t('не выбрано')}</span>
          </div>
        )}
      </div>

      {scope && !scope.allowed && (
        <div className="after-warn" role="note">
          <strong>{t('Активные проверки пока недоступны.')}</strong>{' '}
          {needed && role !== 'admin' ? <>
            {needed === 'internal' && <>{t('Адрес во внутренней сети.')} </>}
            {t('Активные проверки ждут разрешения администратора.')}
          </> : reasonText(scope.reason, t)}
          {needed && role === 'admin' && (
            <div className="actions">
              <ApproveButton asset={flags} internal={needed === 'internal'} onApproved={(a) => { setFlags(a); refreshScope() }} />
            </div>
          )}
        </div>
      )}

      <div className="asset-form-foot">
        <p className="small mono">{chosen ? t('выбрано действий: {n}', { n: chosen }) : t('ничего не выбрано')}</p>
        <div className="actions">
          <button type="button" className="ghost" onClick={onOpen}>
            {collectUsable && doCollect ? t('Пропустить, подключу позже') : t('Позже, открыть объект')}
          </button>
          <button type="button" onClick={go} disabled={busy || chosen === 0}>
            {busy ? t('Запускаем…') : chosen ? t('Запустить выбранное ({n})', { n: chosen }) : t('Запустить выбранное')}
          </button>
        </div>
      </div>
    </div>
  )
}
