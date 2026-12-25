import { useCallback, useEffect, useId, useState } from 'react'
import {
  clusterCollect,
  clusterState,
  collectNow,
  collectorInfo,
  createConnection,
  deleteClusterAccess,
  deleteConnection,
  getClusterAccess,
  getJob,
  k8sRbac,
  listConnections,
  reissueToken,
  setClusterAccess,
  updateConnection,
  type ClusterAccess,
  type ClusterReport,
  type ClusterState,
  type CollectorInfo,
  type ConnectionCreated,
  type HostConnection,
  type K8sBinding,
  type K8sRbac,
  type Me,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { agoText, fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { CONN_STATUS_LABEL, INTERVALS, REASON_TEXT, reasonText } from '../../labels'
import { Modal } from '../../Modal'
import { applyFileCommand, checkCommands, manifestFileName, wantsPushDialog } from './clusterPush'
import { AgentUpdateLines, ConnStateLine, CopyBox, IpDenied, intervalText } from './HostPanel'
import { isFinalError, pollVisible } from '../../poll'
import { tabListKeys } from '../../ui'

const PLATFORM_NS = ['kube-system', 'kube-public', 'kube-node-lease']
const CONN_CLASS: Record<string, string> = {
  active: 'pill pill-ok', pending: 'pill pill-warn', done: 'pill', expired: 'pill muted', revoked: 'pill muted',
}

/** Кластер Kubernetes: помощник в кластере сам присылает снимок (push) или панель читает API
 *  под учеткой только на чтение (токен и CA). Оба способа дают один и тот же снимок. */
export function ClusterPanel({ assetId, assetName, me, refresh, onChanged }: {
  assetId: number
  assetName: string
  me: Me
  refresh: number
  onChanged: () => void
}) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const isAdmin = me.role === 'admin'
  const canOperate = me.role !== 'viewer'
  const [access, setAccess] = useState<ClusterAccess | null>(null)
  const [conns, setConns] = useState<HostConnection[] | null>(null)
  const [info, setInfo] = useState<CollectorInfo | null>(null)
  const [state, setState] = useState<ClusterState | null | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)
  const [connect, setConnect] = useState<'push' | 'api' | null>(() => (wantsPushDialog(window.location.hash) ? 'push' : null))
  const [reissued, setReissued] = useState<ConnectionCreated | null>(null)
  const [removed, setRemoved] = useState<HostConnection | null>(null)
  const [jobId, setJobId] = useState<number | null>(null)

  const load = useCallback(() => {
    getClusterAccess(assetId).then(setAccess).catch((err) => setError(errorText(err, t)))
    listConnections(assetId).then(setConns).catch(() => setConns([]))
    clusterState(assetId).then(setState).catch(() => setState(null))
  }, [assetId, t])
  useEffect(load, [load, refresh])
  useEffect(() => {
    collectorInfo().then(setInfo).catch(() => {})
  }, [])

  // окно помощника открыто по ссылке (#/assets/N/cluster/push): адрес возвращаем к вкладке
  useEffect(() => {
    if (wantsPushDialog(window.location.hash)) window.history.replaceState(null, '', `#/assets/${assetId}/cluster`)
  }, [assetId])

  // ждем окончания сбора сканером, который запустили кнопкой
  useEffect(() => {
    if (jobId === null) return
    return pollVisible(() => {
      getJob(jobId).then((j) => {
        if (j.status === 'queued' || j.status === 'running') return
        setJobId(null)
        if (j.status !== 'succeeded') setError(reasonText(j.error, t))
        load()
        onChanged()
      }).catch((err) => {
        // задачи нет (удалена) или нет прав: ждать нечего, иначе опрос шел бы каждые 3 с бесконечно
        if (!isFinalError(err)) return
        setJobId(null)
        setError(errorText(err, t))
      })
    }, 3000)
  }, [jobId, load, onChanged, t])

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function collectApi() {
    setError(null)
    try {
      setJobId((await clusterCollect(assetId)).job_id)
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function disconnectApi() {
    if (!confirm(t('Отключить кластер? Токен будет удален из панели; учетку и роль в кластере удалите сами.'))) return
    await act(() => run(() => deleteClusterAccess(assetId)))
  }

  const helpers = (conns ?? []).filter((c) => c.mode === 'cluster' && (c.status === 'active' || c.status === 'pending'))
  const connected = helpers.some((c) => c.status === 'active') || !!access?.configured
  return (
    <>
      <div className="card">
        <div className="card-head">
          <h3>{t('Кластер изнутри')}</h3>
          {connected && <span className="pill pill-ok">{t('подключен')}</span>}
          {info && !info.available && (
            <span className="pill pill-warn" title={t(REASON_TEXT[info.error] ?? info.error)}>{t('коллектор недоступен')}</span>
          )}
        </div>
        <p className="muted small">
          {t('Помощник в кластере сам читает API только на чтение и отправляет снимок в панель: внутрь кластера ничего открывать не нужно. Если панели можно ходить в API кластера, она может читать его сама по токену учетки только на чтение. Секреты и ConfigMap не читаются ни в одном способе.')}
        </p>
        {error && <p role="alert" className="form-error">{error}</p>}
        {conns === null || access === null ? <p className="muted">{t('Загрузка…')}</p> : (
          <div className="conn-list">
            {helpers.map((c) => (
              <div key={c.id} className="conn-item">
                <div className="conn-item-head">
                  <strong>{t('Помощник в кластере')}{c.agent_version && <span className="muted"> · v{c.agent_version}</span>}</strong>
                  <span className={CONN_CLASS[c.status]}>{t(CONN_STATUS_LABEL[c.status])}</span>
                </div>
                <dl className="kv conn-facts">
                  {c.hostname && <><dt>{t('Под')}</dt><dd className="mono">{c.hostname}</dd></>}
                  {c.source_ips && <><dt>{t('Адрес выхода')}</dt><dd className="mono">{c.source_ips}</dd></>}
                  <dt>{t('Как часто')}</dt>
                  <dd>
                    {canOperate && c.status === 'active' ? (
                      <select value={c.interval_minutes} aria-label={t('Как часто')}
                        onChange={(e) => void act(() => updateConnection(c.id, Number(e.target.value)))}>
                        {INTERVALS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
                      </select>
                    ) : intervalText(c.interval_minutes, t)}
                  </dd>
                  <dt>{t('Последний отчет')}</dt>
                  <dd>{c.last_report_at ? <>{fmtDate(c.last_report_at, lang)} <span className="muted small">· {agoText(c.last_report_at, t)}</span></> : '—'}</dd>
                  {c.status === 'pending' && c.enroll_expires_at && (
                    <><dt>{t('Токен')}</dt><dd>{t('до {date}', { date: fmtDate(c.enroll_expires_at, lang) })}</dd></>
                  )}
                </dl>
                {c.status === 'active' && c.state !== 'error' && <ConnStateLine conn={c} />}
                {c.status === 'active' && <AgentUpdateLines conn={c} />}
                {c.status === 'active' && c.available_version && c.restart_command && (
                  <>
                    <p className="muted small">{t('Под берет свежую подписанную сборку при перезапуске:')}</p>
                    <CopyBox text={c.restart_command} />
                  </>
                )}
                {c.last_error.startsWith('ip_denied:')
                  ? <IpDenied conn={c} canAllow={isAdmin} onChanged={() => load()} />
                  : c.last_error && <p className="form-error small break">{reasonText(c.last_error, t)}</p>}
                <div className="conn-actions">
                  {canOperate && c.status === 'active' && (
                    <button className="ghost small-btn" onClick={() => void act(() => collectNow(c.id))}>{t('Собрать сейчас')}</button>
                  )}
                  {isAdmin && c.status === 'pending' && (
                    <button className="ghost small-btn" onClick={() => void act(async () => {
                      setReissued(await run(() => reissueToken(c.id, window.location.origin)))
                    })}>{t('Новый манифест')}</button>
                  )}
                  {isAdmin && (
                    <button className="ghost danger small-btn" onClick={() => {
                      if (!confirm(t('Отключить помощника? Его токены будут отозваны.'))) return
                      void act(async () => setRemoved(await run(() => deleteConnection(c.id))))
                    }}>{t('Отключить')}</button>
                  )}
                </div>
              </div>
            ))}
            {access.configured && (
              <div className="conn-item">
                <div className="conn-item-head">
                  <strong>{t('Панель читает API')}</strong>
                  <span className="pill pill-ok">{t('доступ настроен')}</span>
                </div>
                <dl className="kv conn-facts">
                  <dt>{t('Учетка')}</dt><dd className="mono small break">{access.subject}</dd>
                  <dt>{t('Токен')}</dt><dd className="mono small">{access.token_fp}</dd>
                  <dt>CA</dt><dd className="small break">{access.ca || t('системные корневые сертификаты')}</dd>
                  <dt>{t('Сбор')}</dt>
                  <dd className="small">
                    {t(INTERVALS.find(([v]) => v === access.interval_minutes)?.[1] ?? '')}
                    {access.last_ok_at && <> · {t('последний {date}', { date: fmtDate(access.last_ok_at, lang) })}</>}
                    {access.last_error && <div className="form-error small break">{reasonText(access.last_error, t)}</div>}
                  </dd>
                  <dt>{t('Добавил')}</dt><dd className="small">{access.created_by}{access.created_at && <> · {fmtDate(access.created_at, lang)}</>}</dd>
                </dl>
                <div className="conn-actions">
                  {canOperate && (
                    <button className="ghost small-btn" onClick={collectApi} disabled={jobId !== null}>
                      {jobId !== null ? t('Собираем…') : t('Собрать сейчас')}
                    </button>
                  )}
                  {isAdmin && <button className="ghost small-btn" onClick={() => setConnect('api')}>{t('Заменить токен')}</button>}
                  {isAdmin && <button className="ghost danger small-btn" onClick={disconnectApi}>{t('Отключить')}</button>}
                </div>
              </div>
            )}
            {helpers.length === 0 && !access.configured && <p>{t('Кластер еще не подключен.')}</p>}
          </div>
        )}
        {isAdmin && (
          <div className="actions">
            <button onClick={() => setConnect('push')}>{t('Подключить кластер')}</button>
          </div>
        )}
      </div>
      {state && (
        <RoleOutdated errors={state.report.errors} agent={helpers.some((c) => c.status === 'active')}
          api={!!access?.configured} />
      )}
      {state && <ClusterSnapshot state={state} />}
      {connect && (
        <ConnectCluster assetId={assetId} assetName={assetName} info={info} access={access} start={connect}
          onClose={() => { setConnect(null); load(); onChanged() }} onAccess={(a) => { setAccess(a); setConnect(null) }} />
      )}
      {reissued && (
        <Modal title={t('Манифест помощника')} onClose={() => { setReissued(null); load() }} wide>
          <PushManifest created={reissued} assetName={assetName} info={info} />
          <div className="actions"><button onClick={() => { setReissued(null); load() }}>{t('Готово')}</button></div>
        </Modal>
      )}
      {removed && (
        <Modal title={t('Помощник отключен')} onClose={() => setRemoved(null)}>
          <p>{t('Панель больше не принимает снимки от этого помощника, его токены отозваны.')}</p>
          {removed.uninstall_command && (
            <>
              <p className="muted small">{t('Чтобы удалить помощника из кластера, выполните:')}</p>
              <CopyBox text={removed.uninstall_command} />
            </>
          )}
          <div className="actions"><button onClick={() => setRemoved(null)}>{t('Готово')}</button></div>
        </Modal>
      )}
    </>
  )
}

/** Окно подключения: помощник в кластере (рекомендуется) или доступ панели к API по токену и CA. */
function ConnectCluster({ assetId, assetName, info, access, start, onClose, onAccess }: {
  assetId: number
  assetName: string
  info: CollectorInfo | null
  access: ClusterAccess | null
  start: 'push' | 'api'
  onClose: () => void
  onAccess: (a: ClusterAccess) => void
}) {
  const { t } = useI18n()
  const [way, setWay] = useState<'push' | 'api'>(start)
  const ways: ['push' | 'api', string][] = [['push', 'Помощник в кластере (рекомендуется)'], ['api', 'Панель ходит в API (токен и CA)']]
  return (
    <Modal title={t('Подключить кластер')} onClose={onClose} wide>
      <div className="segmented" role="tablist" aria-label={t('Способ подключения')} onKeyDown={tabListKeys}>
        {ways.map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={way === id} tabIndex={way === id ? 0 : -1} className={way === id ? 'seg seg-active' : 'seg'}
            onClick={() => setWay(id)}>{t(label)}</button>
        ))}
      </div>
      {way === 'push'
        ? <PushSetup assetId={assetId} assetName={assetName} info={info} onClose={onClose} />
        : <ApiAccessForm assetId={assetId} current={access} onClose={onClose} onSaved={onAccess} />}
    </Modal>
  )
}

function PushSetup({ assetId, assetName, info, onClose }: {
  assetId: number
  assetName: string
  info: CollectorInfo | null
  onClose: () => void
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [interval, setIntervalMin] = useState(720)
  const [created, setCreated] = useState<ConnectionCreated | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function create() {
    setBusy(true)
    setError(null)
    try {
      setCreated(await run(() => createConnection(assetId, { mode: 'cluster', panel_url: window.location.origin, interval_minutes: interval })))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  if (created) {
    return (
      <div className="form-stack">
        <PushManifest created={created} assetName={assetName} info={info} />
        <PushWait assetId={assetId} connId={created.connection.id} />
        <div className="actions"><button onClick={onClose}>{t('Готово')}</button></div>
      </div>
    )
  }
  return (
    <div className="form-stack">
      <p className="small">
        {t('В кластере запускается маленький помощник: один под в пространстве имен kaskan. Он читает API только на чтение (поды, узлы, RBAC, сетевые политики, без Secrets и ConfigMap) и сам отправляет снимок в панель исходящим HTTPS.')}
      </p>
      <p className="small fact-ok">
        {t('Внутрь кластера ничего открывать не нужно: панели не нужны ни адрес API, ни токен. Кластеру нужен только выход к панели по HTTPS.')}
      </p>
      <label>
        {t('Как часто собирать')}
        <select value={interval} onChange={(e) => setIntervalMin(Number(e.target.value))}>
          {INTERVALS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
        </select>
      </label>
      {info && !info.available && <p className="form-error small">{t('Нет подписанных сборок коллектора: помощнику нечего запускать.')}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        <button className="ghost" onClick={onClose}>{t('Отмена')}</button>
        <button onClick={create} disabled={busy || (info !== null && !info.available)}>{t('Получить манифест')}</button>
      </div>
    </div>
  )
}

/** Манифест помощника: команда для терминала с kubectl, скачать YAML, что внутри. */
function PushManifest({ created, assetName, info }: { created: ConnectionCreated; assetName: string; info: CollectorInfo | null }) {
  const { t, lang } = useI18n()
  const manifest = created.manifest ?? ''
  const file = manifestFileName(assetName)

  function download() {
    const url = URL.createObjectURL(new Blob([manifest], { type: 'application/yaml' }))
    const a = document.createElement('a')
    a.href = url
    a.download = file
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <>
      <p className="small"><strong>1.</strong> {t('Выполните там, где есть kubectl с правами администратора кластера:')}</p>
      <CopyBox text={created.command} pre secret={created.token} />
      <div className="actions">
        <button type="button" className="ghost" onClick={download}>{t('Скачать YAML')}</button>
      </div>
      <p className="muted small">{t('Или скачайте файл и примените его:')}</p>
      <CopyBox text={applyFileCommand(file)} />
      <p className="muted small">
        {t('Токен установки действует до {date}. После первой регистрации он привязан к этому кластеру: под после перезапуска регистрируется им же, другой кластер с ним не подключится.', { date: fmtDate(created.expires_at, lang) })}
      </p>
      <details className="small">
        <summary>{t('Что внутри манифеста')}</summary>
        <ul>
          <li>{t('пространство имен kaskan, учетка kaskan-agent и роль только на чтение - те же права, что у учетки панели, без Secrets и ConfigMap')}</li>
          <li>{t('Secret с адресом панели и токеном установки')}</li>
          <li>{t('Deployment из одного пода: без root и привилегий, файловая система только для чтения, лимиты CPU и памяти')}</li>
          <li>{t('init-контейнер скачивает сборку kaskan-agent с панели и проверяет подпись ключами релиза из манифеста, анти-откат, размер и SHA-256')}</li>
        </ul>
        {info?.release_fingerprints && info.release_fingerprints.length > 0 && (
          <p className="muted">{t('Ключи релиза (сверьте с SECURITY.md):')} <span className="mono">{info.release_fingerprints.join(', ')}</span></p>
        )}
        <CopyBox text={manifest} pre secret={created.token} />
      </details>
      <p className="small"><strong>2.</strong> {t('Проверить помощника:')}</p>
      {checkCommands().map((c) => <CopyBox key={c} text={c} />)}
    </>
  )
}

/** Ждем, пока помощник зарегистрируется и пришлет первый снимок. */
function PushWait({ assetId, connId }: { assetId: number; connId: number }) {
  const { t } = useI18n()
  const [conn, setConn] = useState<HostConnection | null>(null)
  const done = !!conn?.last_report_at
  useEffect(() => {
    if (done) return
    const tick = () => listConnections(assetId).then((rows) => setConn(rows.find((c) => c.id === connId) ?? null)).catch(() => {})
    tick()
    return pollVisible(tick, 5000)
  }, [assetId, connId, done])
  const text = done ? t('Кластер подключен: первый снимок получен')
    : conn?.status === 'active' ? t('Помощник зарегистрировался, собирает снимок…')
      : conn?.last_error.startsWith('ip_denied:') ? t('Панель не пустила помощника с адреса {ip}', { ip: conn.last_error.slice('ip_denied:'.length) })
        : t('Ждем помощника…')
  return <p className={done ? 'small fact-ok' : 'small muted'} role="status">{text}</p>
}

function ApiAccessForm({ assetId, current, onClose, onSaved }: {
  assetId: number
  current: ClusterAccess | null
  onClose: () => void
  onSaved: (a: ClusterAccess) => void
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [rbac, setRbac] = useState<{ yaml: string; commands: string[] } | null>(null)
  const [token, setToken] = useState('')
  const [ca, setCa] = useState('')
  const [interval, setIntervalMin] = useState(current?.interval_minutes ?? 720)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    k8sRbac().then(setRbac).catch(() => {})
  }, [])

  async function save() {
    setBusy(true)
    setError(null)
    try {
      onSaved(await run(() => setClusterAccess(assetId, { token: token.trim(), ca_pem: ca.trim(), interval_minutes: interval })))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="form-stack">
      <p className="muted small">{t('Этот способ нужен, только если панели можно ходить в API кластера: сканер панели подключается к нему сам.')}</p>
      <p className="small"><strong>1.</strong> {t('Сохраните манифест учетки и роли только на чтение в kaskan-rbac.yaml:')}</p>
      {rbac ? (
        <details className="small">
          <summary>{t('Манифест RBAC')}</summary>
          <CopyBox text={rbac.yaml} pre />
        </details>
      ) : <p className="muted">{t('Загрузка…')}</p>}
      <p className="small"><strong>2.</strong> {t('Примените его и получите токен и CA кластера:')}</p>
      {rbac?.commands.map((c) => <CopyBox key={c} text={c} />)}
      <p className="small"><strong>3.</strong> {t('Вставьте токен и сертификат CA:')}</p>
      <label>
        {t('Токен учетки службы')}
        <textarea rows={3} className="mono small" value={token} autoComplete="off" spellCheck={false}
          onChange={(e) => setToken(e.target.value)} />
      </label>
      <label>
        {t('Сертификат CA (PEM, необязательно, если API под публичным сертификатом)')}
        <textarea rows={4} className="mono small" value={ca} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----"
          onChange={(e) => setCa(e.target.value)} />
      </label>
      <label>
        {t('Как часто собирать')}
        <select value={interval} onChange={(e) => setIntervalMin(Number(e.target.value))}>
          {INTERVALS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
        </select>
      </label>
      <p className="muted small">{t('Токен хранится в базе панели и уходит только сканеру в задаче сбора; в интерфейсе и журнале виден лишь его отпечаток.')}</p>
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        <button className="ghost" onClick={onClose}>{t('Отмена')}</button>
        <button onClick={save} disabled={busy || token.trim().length < 20}>{t('Сохранить')}</button>
      </div>
    </div>
  )
}

/** Виды маршрутов, права на которые добавлены в роль позже: без них не собираются имена приложений. */
const ROUTE_KINDS = ['ingresses', 'http_routes']
const ROUTE_KIND_LABEL: Record<string, string> = { ingresses: 'Ingress', http_routes: 'HTTPRoute' }

/** Снимок пришел с «<вид>: forbidden» по маршрутам: в кластере роль старше текущих прав. Панель в кластере
 *  ничего не меняет - показываем команду, которая обновляет только ClusterRole (права только на чтение). */
function RoleOutdated({ errors, agent, api }: { errors: string[]; agent: boolean; api: boolean }) {
  const { t } = useI18n()
  const [rbac, setRbac] = useState<K8sRbac | null>(null)
  const kinds = (rbac?.newer_kinds ?? ROUTE_KINDS).filter((k) => errors.includes(`${k}: forbidden`))
  useEffect(() => {
    if (kinds.length > 0 && !rbac) k8sRbac().then(setRbac).catch(() => {})
  }, [kinds.length, rbac])
  if (kinds.length === 0) return null
  const update = rbac?.role_update ?? {}
  const both = !agent && !api  // подключение уже сняли: какая роль в кластере, неизвестно
  return (
    <div className="card" data-role-outdated="">
      <div className="card-head">
        <h3>{t('Роль Kaskan в кластере устарела')}</h3>
        <span className="pill pill-warn">{t('нужно обновить роль')}</span>
      </div>
      <p className="small">
        {t('Нет прав читать маршруты приложений ({kinds}): имена приложений для вкладки «Поверхность атаки» не собираются, остальной снимок полный.', { kinds: kinds.map((k) => ROUTE_KIND_LABEL[k] ?? k).join(', ') })}
      </p>
      <p className="muted small">
        {t('Панель сама в кластере ничего не меняет. Выполните команду там, где настроен kubectl: она обновляет только ClusterRole, права остаются только на чтение (get и list, без Secrets и ConfigMap).')}
      </p>
      {(agent || both) && update.agent && (<>
        <p className="small"><strong>{t('Помощник в кластере')}</strong></p>
        <CopyBox text={update.agent} pre />
      </>)}
      {(api || both) && update.api && (<>
        <p className="small"><strong>{t('Панель читает API')}</strong></p>
        <CopyBox text={update.api} pre />
      </>)}
      <p className="muted small">{t('После обновления нажмите «Собрать сейчас» или дождитесь следующего сбора: предупреждение пропадет.')}</p>
    </div>
  )
}

type ClusterTab = 'pods' | 'rbac' | 'nodes'

function ClusterSnapshot({ state }: { state: ClusterState }) {
  const { t, lang } = useI18n()
  const [tab, setTab] = useState<ClusterTab>('pods')
  const panelId = useId()
  const r = state.report
  const tabs: [ClusterTab, string][] = [['pods', 'Поды'], ['rbac', 'RBAC'], ['nodes', 'Узлы']]
  return (
    <div className="card">
      <div className="card-head">
        <h3>Kubernetes {r.version.git_version}</h3>
        <span className="muted small">{t('собрано {date}', { date: fmtDate(state.collected_at, lang) })}</span>
      </div>
      <p className="small">
        {t('Узлов: {n}', { n: r.nodes.length })} · {t('пространств имен: {n}', { n: r.namespaces.length })} · {t('подов: {n}', { n: r.pods.length })} · {t('сетевых политик: {n}', { n: r.network_policies.length })} · {t('маршрутов приложений: {n}', { n: (r.ingresses?.length ?? 0) + (r.http_routes?.length ?? 0) })}
      </p>
      {r.errors.length > 0 && (
        <details className="small">
          <summary>{t('Не удалось прочитать: {n}', { n: r.errors.length })}</summary>
          <ul>{r.errors.map((e) => <li key={e} className="mono">{e}</li>)}</ul>
        </details>
      )}
      <div className="tabs" role="tablist" aria-label={t('Разделы снимка')} onKeyDown={tabListKeys}>
        {tabs.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} aria-controls={panelId}
            className={tab === id ? 'tab tab-active' : 'tab'} onClick={() => setTab(id)}>
            {t(label)}
          </button>
        ))}
      </div>
      <div id={panelId} role="tabpanel" aria-label={t(tabs.find(([id]) => id === tab)?.[1] ?? '')}>
      {tab === 'pods' && <Pods report={r} />}
      {tab === 'rbac' && <Rbac report={r} />}
      {tab === 'nodes' && (
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{t('Узел')}</th><th>kubelet</th><th>{t('ОС')}</th><th>{t('Среда')}</th></tr></thead>
            <tbody>
              {r.nodes.map((n) => (
                <tr key={n.name}>
                  <td className="mono">{n.name}{n.roles.length > 0 && <div className="muted small">{n.roles.join(', ')}</div>}</td>
                  <td className="mono small">{n.kubelet_version}</td>
                  <td className="small">{n.os_image}<div className="muted mono">{n.kernel}</div></td>
                  <td className="mono small">{n.runtime}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      </div>
    </div>
  )
}

function Pods({ report }: { report: ClusterReport }) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  const covered = new Set(report.network_policies.map((p) => p.namespace))
  const rows = report.pods.filter((p) => all || !PLATFORM_NS.includes(p.namespace))
  return (
    <>
      <label className="check small">
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
        {t('Показать поды платформы (kube-system и др.)')}
      </label>
      <div className="table-wrap">
        <table className="data">
          <thead><tr><th>{t('Под')}</th><th>{t('Образы')}</th><th>{t('Риски')}</th></tr></thead>
          <tbody>
            {rows.length === 0 && (
              <tr><td colSpan={3} className="muted">{t('Подов приложений нет: в кластере только поды платформы.')}</td></tr>
            )}
            {rows.map((p) => (
              <tr key={`${p.namespace}/${p.name}`}>
                <td>
                  <span className="mono small">{p.namespace}/{p.name}</span>
                  <div className="muted small">{p.phase}{p.owner && <> · {p.owner}</>}</div>
                </td>
                <td className="mono small break">{p.containers.map((c) => <div key={c.name}>{c.image}</div>)}</td>
                <td className="small">
                  {p.containers.some((c) => c.privileged) && <span className="pill pill-danger">privileged</span>}{' '}
                  {p.volumes.map((v) => (
                    <span key={v.name} className={v.read_only ? 'pill pill-warn' : 'pill pill-danger'}>hostPath {v.host_path}{v.read_only ? ':ro' : ''}</span>
                  ))}{' '}
                  {p.host_network && <span className="pill">hostNetwork</span>}{' '}
                  {p.host_pid && <span className="pill pill-warn">hostPID</span>}{' '}
                  {p.containers.flatMap((c) => c.caps_add).length > 0 && <span className="pill">+{[...new Set(p.containers.flatMap((c) => c.caps_add))].join(', ')}</span>}{' '}
                  {!covered.has(p.namespace) && !PLATFORM_NS.includes(p.namespace) && <span className="pill muted">{t('без NetworkPolicy')}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function subjects(b: K8sBinding): string {
  return b.subjects.map((s) => (s.kind === 'ServiceAccount' ? `sa:${s.namespace}/${s.name}` : `${s.kind.toLowerCase()}:${s.name}`)).join(', ')
}

function Rbac({ report }: { report: ClusterReport }) {
  const { t } = useI18n()
  const admin = [...report.cluster_role_bindings, ...report.role_bindings].filter((b) => b.role === 'cluster-admin')
  const others = report.cluster_role_bindings.filter((b) => b.role !== 'cluster-admin' && !b.name.startsWith('system:'))
  return (
    <>
      <h4>{t('Кому выдан cluster-admin')}</h4>
      <div className="table-wrap">
        <table className="data">
          <thead><tr><th>{t('Привязка')}</th><th>{t('Кому')}</th></tr></thead>
          <tbody>
            {admin.map((b) => (
              <tr key={`${b.namespace}/${b.name}`}>
                <td className="mono small">{b.namespace ? `${b.namespace}/` : ''}{b.name}</td>
                <td className="mono small break">{subjects(b)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h4>{t('Остальные привязки на весь кластер')}</h4>
      <p className="muted small">{t('Без системных (system:*).')}</p>
      <div className="table-wrap">
        <table className="data">
          <thead><tr><th>{t('Привязка')}</th><th>{t('Роль')}</th><th>{t('Кому')}</th></tr></thead>
          <tbody>
            {others.map((b) => (
              <tr key={b.name}>
                <td className="mono small">{b.name}</td>
                <td className="mono small">{b.role}</td>
                <td className="mono small break">{subjects(b)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
