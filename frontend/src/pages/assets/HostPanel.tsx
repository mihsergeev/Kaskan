import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react'
import {
  collectNow,
  collectorInfo,
  createConnection,
  deleteConnection,
  getAsset,
  hostState,
  listConnections,
  listPackages,
  listSnapshots,
  reissueToken,
  setConnectionSources,
  sbomUrl,
  updateConnection,
  uploadReport,
  type CollectorInfo,
  type ConnectionCreated,
  type ConnectionMode,
  type HostConnection,
  type HostReport,
  type HostState,
  type HostWindows,
  type MSProduct,
  type Me,
  type PackagePage,
  type SnapshotMeta,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { agoText, fmtDate } from '../../format'
import { latestOnly } from '../../latest'
import { useI18n } from '../../i18n'
import { CONN_STATUS_LABEL, INTERVALS, MODE_LABEL, REASON_TEXT, TTL_OPTIONS, reasonText } from '../../labels'
import { Modal } from '../../Modal'
import { LoadFailed, tabListKeys } from '../../ui'
import { agentBuildView, buildLabel } from './agentBuild'
import { splitCollectorErrors } from './collectorNotes'
import { connStateView, timeText } from './collectorState'
import { WizardHintCheck, useWizardHint } from './ScheduleHint'
import { HelpLink } from '../../help/HelpLink'
import { pollVisible } from '../../poll'

type T = (s: string, p?: Record<string, string | number>) => string

const CONN_CLASS: Record<string, string> = {
  pending: 'pill pill-warn',
  active: 'pill pill-ok',
  done: 'pill',
  expired: 'pill',
  revoked: 'pill',
}

export function intervalText(m: number, t: T): string {
  const known = INTERVALS.find(([v]) => v === m)
  return known ? t(known[1]) : t('каждые {n} мин', { n: m })
}

export function uptimeText(sec: number, t: T): string {
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  return d > 0 ? t('{d} дн {h} ч', { d, h }) : t('{h} ч {m} мин', { h, m: Math.floor((sec % 3600) / 60) })
}

/** Есть ли установленное ядро новее работающего (тот же вариант: generic, cloud...). */
function newerKernel(r: HostReport): string | null {
  const running = r.host.kernel.release
  const flavor = (k: string) => k.replace(/^[\d.]+-[\d.]+-?/, '')
  const key = (k: string) => k.split(/(\d+)/).map((p) => (/^\d+$/.test(p) ? p.padStart(8, '0') : p)).join('')
  const newer = (r.host.kernel.installed ?? []).filter((k) => flavor(k) === flavor(running) && key(k) > key(running))
  return newer.length ? newer.sort((a, b) => (key(a) < key(b) ? 1 : -1))[0] : null
}

export function HostPanel({ assetId, me, refresh, onChanged, variant = 'full', onOpenSnapshot, onSettings, children }: {
  assetId: number
  me: Me
  refresh: number
  onChanged: () => void
  /** summary - короткая сводка на «Обзоре», full - управление подключениями на вкладке «Настройки» */
  variant?: 'summary' | 'full'
  onOpenSnapshot?: () => void
  onSettings?: () => void
  /** дополнительные строки сводки (скан снаружи) */
  children?: ReactNode
}) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const isAdmin = me.role === 'admin'
  const canOperate = me.role !== 'viewer'
  const full = variant === 'full'
  const [info, setInfo] = useState<CollectorInfo | null>(null)
  const [conns, setConns] = useState<HostConnection[] | null>(null)
  const [state, setState] = useState<HostState | null | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)
  const [wizard, setWizard] = useState(false)
  // переустановка агента без таймера самообновления: мастер сразу с командой агента
  const [reinstall, setReinstall] = useState(false)
  const [reissued, setReissued] = useState<ConnectionCreated | null>(null)
  const [removed, setRemoved] = useState<HostConnection | null>(null)
  const [uploading, setUploading] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)

  const load = useCallback(() => {
    listConnections(assetId).then(setConns).catch((err) => setError(errorText(err, t)))
    hostState(assetId).then(setState).catch(() => setState(null))
  }, [assetId, t])

  useEffect(() => {
    collectorInfo().then(setInfo).catch(() => {})
  }, [])
  useEffect(load, [load, refresh])

  // пока что-то ждет (установка, сбор по запросу), обновляем чаще
  const waiting = conns?.some((c) => c.status === 'pending' || (c.status === 'active' && c.collect_requested_at)) ?? false
  useEffect(() => {
    if (!waiting) return
    return pollVisible(load, 5000)
  }, [waiting, load])

  const lastSnapshotId = state?.snapshot.id
  const prevSnapshot = useRef<number | null | undefined>(undefined)
  useEffect(() => {
    if (state === undefined) return
    if (prevSnapshot.current !== undefined && lastSnapshotId && lastSnapshotId !== prevSnapshot.current) onChanged()
    prevSnapshot.current = lastSnapshotId ?? null
  }, [lastSnapshotId, state, onChanged])

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function upload(file: File) {
    setUploading(true)
    setError(null)
    try {
      await uploadReport(assetId, file)
      load()
      onChanged()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setUploading(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  const visible = (conns ?? []).filter((c) => c.status !== 'revoked' || c.id === conns?.[0]?.id)
  // в сводке - только действующие подключения, история подключений - в настройках
  const shown = full ? visible : visible.filter((c) => c.status === 'active' || c.status === 'pending').slice(0, 3)
  const currentConnection = visible.find((c) => c.status === 'active') ?? visible[0]
  return (
    <>
      <div className="card">
        <div className="card-head">
          <h3 title={t('Коллектор kaskan-agent только читает: версии пакетов, SSH, пользователей, фаервол, открытые порты и SBOM. Он ничего не меняет на сервере и не принимает команд от панели.')}>{t('Сбор данных')}<HelpLink section="agent-status" name={t('Сбор данных')} /></h3>
          {currentConnection && <span className={CONN_CLASS[currentConnection.status]}>{t(CONN_STATUS_LABEL[currentConnection.status])}</span>}
          {info && !info.available && (
            <span className="pill pill-warn" title={t(REASON_TEXT[info.error] ?? info.error)}>{t('коллектор недоступен')}</span>
          )}
        </div>
        {error && conns !== null && <p role="alert" className="form-error">{error}</p>}
        {conns === null ? (error ? <LoadFailed error={error} onRetry={() => { setError(null); load() }} />
          : <p className="muted">{t('Загрузка…')}</p>) : shown.length === 0 ? (
          <p className="muted">{visible.length === 0 ? t('Сервер еще не подключен.') : t('Действующих подключений нет.')}</p>
        ) : (
          <div className="conn-list">
            {shown.map((c) => (
              <div key={c.id} className="conn-item">
                <div className="conn-item-head">
                  <strong>{t(MODE_LABEL[c.mode])}{(c.agent_version || c.build) && <span className="muted"> · {buildLabel(c, t, lang)}</span>}</strong>
                  {(full || shown.length > 1) && <span className={CONN_CLASS[c.status]}>{t(CONN_STATUS_LABEL[c.status])}</span>}
                </div>
                <dl className="kv conn-facts">
                  {c.hostname && <><dt>{t('Имя')}</dt><dd className="mono">{c.hostname}</dd></>}
                  {c.mode === 'ssh' && <><dt>SSH</dt><dd className="mono">{c.ssh_user}@:{c.ssh_port}</dd></>}
                  <dt>{t('Как часто')}</dt>
                  <dd>
                    {c.mode === 'once' ? t('один раз') : full && canOperate && c.status === 'active' ? (
                      <select value={c.interval_minutes} aria-label={t('Как часто')}
                        onChange={(e) => act(() => updateConnection(c.id, Number(e.target.value)))}>
                        {INTERVALS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
                      </select>
                    ) : intervalText(c.interval_minutes, t)}
                  </dd>
                  <dt>{t('Последний отчет')}</dt>
                  <dd>{c.last_report_at ? <>{fmtDate(c.last_report_at, lang)} <span className="muted small">· {agoText(c.last_report_at, t)}</span></> : '—'}</dd>
                  {c.expires_at && c.status === 'active' && <><dt>{t('Действует')}</dt><dd>{t('до {date}', { date: fmtDate(c.expires_at, lang) })}</dd></>}
                  {c.status === 'pending' && c.enroll_expires_at && (
                    <><dt>{t('Токен')}</dt><dd>{t('до {date}', { date: fmtDate(c.enroll_expires_at, lang) })}</dd></>
                  )}
                </dl>
                {c.status === 'active' && c.mode !== 'once' && c.state !== 'error' && <ConnStateLine conn={c} />}
                {c.status === 'active' && c.mode === 'agent' && (
                  <AgentBuildLine conn={c} onReinstall={isAdmin && info?.available ? () => setReinstall(true) : undefined} />
                )}
                {c.status === 'active' && c.mode !== 'once' && <AgentUpdateLines conn={c} />}
                {c.mode === 'ssh' && (c.status === 'active' || c.status === 'pending') && !c.ssh_from && (
                  <p className="small fact-warn break" title={t(NO_FROM_HINT)}>
                    {t('Ключ панели без from=: принимается с любого адреса')}
                  </p>
                )}
                {c.last_error.startsWith('ip_denied:')
                  ? <IpDenied conn={c} canAllow={isAdmin} onChanged={() => load()} />
                  : c.last_error && <p className="form-error small break">{reasonText(c.last_error, t)}</p>}
                <div className="conn-actions">
                  {canOperate && c.status === 'active' && c.mode !== 'once' && (
                    <button className="ghost small-btn" onClick={() => act(() => collectNow(c.id))}>{t('Собрать сейчас')}</button>
                  )}
                  {full && isAdmin && c.status === 'pending' && (
                    <button className="ghost small-btn" onClick={() => act(async () => {
                      setReissued(await run(() => reissueToken(c.id, window.location.origin)))
                    })}>{t('Новая команда')}</button>
                  )}
                  {full && isAdmin && (c.status === 'active' || c.status === 'pending') && (
                    <button className="ghost danger small-btn" onClick={() => {
                      if (!confirm(t('Отключить сервер от панели? Токены будут отозваны.'))) return
                      act(async () => setRemoved(await run(() => deleteConnection(c.id))))
                    }}>{t('Отключить')}</button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
        {children && <dl className="kv conn-facts conn-extra">{children}</dl>}
        {state && <p className="small muted">{t('Последний снимок')} · {fmtDate(state.snapshot.collected_at, lang)}</p>}
        <div className="actions">
          {state && onOpenSnapshot && <button className="ghost" onClick={onOpenSnapshot}>{t('Открыть снимок')}</button>}
          {!full && onSettings && <button className="ghost" onClick={onSettings}>{t('Настроить')}</button>}
          {full && canOperate && (
            <>
              <input ref={fileRef} type="file" accept=".gz,application/gzip" hidden
                onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
              <button className="ghost" disabled={uploading} onClick={() => fileRef.current?.click()}
                title={t('Отчет из закрытого контура: kaskan-agent collect --out report.json.gz')}>
                {uploading ? t('Загрузка…') : t('Загрузить отчет')}
              </button>
            </>
          )}
          {full && isAdmin && (
            <button disabled={info !== null && !info.available} onClick={() => setWizard(true)}>{t('Подключить сервер')}</button>
          )}
        </div>
      </div>
      {wizard && info && (
        <ConnectWizard assetId={assetId} info={info} onClose={() => { setWizard(false); load() }} onCreated={load} />
      )}
      {reinstall && info && (
        <ConnectWizard assetId={assetId} info={info} start="agent" onClose={() => { setReinstall(false); load() }} onCreated={load} />
      )}
      {reissued && (
        <Modal title={t('Команда установки')} onClose={() => setReissued(null)} wide>
          <CommandBox created={reissued} info={info} />
          <div className="actions"><button onClick={() => setReissued(null)}>{t('Готово')}</button></div>
        </Modal>
      )}
      {removed && (
        <Modal title={t('Сервер отключен')} onClose={() => setRemoved(null)}>
          <p>{t('Панель больше не собирает данные с этого сервера, токены отозваны.')}</p>
          {removed.uninstall_command ? (
            <>
              <p className="muted small">{t('Чтобы удалить учетку или службу с самого сервера, выполните на нем:')}</p>
              <CopyBox text={removed.uninstall_command} />
            </>
          ) : null}
          <div className="actions"><button onClick={() => setRemoved(null)}>{t('Готово')}</button></div>
        </Modal>
      )}
    </>
  )
}

/** Состояние подключения: цветная точка, текст и подсказка, что делать. */
export function ConnStateLine({ conn }: { conn: HostConnection }) {
  const { t, lang } = useI18n()
  const v = connStateView(conn, t, lang)
  if (!v.text) return null
  return <>
    <p className={`small conn-state tone-${v.tone}`}><i className="state-dot" aria-hidden="true" />{v.text}</p>
    {v.hint && <p className="muted small break">{v.hint}</p>}
  </>
}

/** Сборка агента и обновление одной строкой (agentBuild.ts): последняя ли сборка, обновится ли
 *  сам и до какого времени, команда для сервера и переустановка, если таймера самообновления нет. */
export function AgentBuildLine({ conn, onReinstall }: { conn: HostConnection; onReinstall?: () => void }) {
  const { t, lang } = useI18n()
  const [open, setOpen] = useState(false)
  const v = agentBuildView(conn, t, lang, Date.now(), (ms) => timeText(new Date(ms).toISOString(), lang))
  if (!v) return null
  return <div className="agent-build">
    <p className={`small conn-state tone-${v.tone}`}><i className="state-dot" aria-hidden="true" />{v.text}</p>
    {conn.agent_state === 'rolled_back' && conn.update_error && <p className="muted small break">{conn.update_error}</p>}
    {v.hint && <p className="muted small break">{v.hint}</p>}
    {(v.command || (v.reinstall && onReinstall)) && (
      <div className="conn-actions">
        {v.command && !open && (
          <button type="button" className="ghost small-btn" onClick={() => setOpen(true)}>{v.commandButton}</button>
        )}
        {v.reinstall && onReinstall && (
          <button type="button" className="small-btn" onClick={onReinstall}>{t('Переустановить агент')}</button>
        )}
      </div>
    )}
    {v.command && open && <>
      <p className="muted small break">{v.commandLabel}</p>
      {/* в узкой колонке «Сбор данных» команда не рвется посреди слов: одной строкой с прокруткой */}
      <CopyBox text={v.command} pre />
    </>}
  </div>
}

const UPDATE_ON_HINT = 'Включить на сервере: sudo /usr/local/libexec/kaskan/kaskan-agent auto-update on'

/** Самообновление агента: доступная версия, выключено ли владельцем сервера, итог последней попытки.
 *  У агента сервера доступное обновление, выключенное самообновление и откат показывает AgentBuildLine,
 *  здесь остается история попыток; у помощника в кластере - все строки. */
export function AgentUpdateLines({ conn: c }: { conn: HostConnection }) {
  const { t, lang } = useI18n()
  const when = c.update_at ? `${fmtDate(c.update_at, lang)} · ${agoText(c.update_at, t)}` : ''
  // новая панель считает состояние сборки агента: эти строки показывает AgentBuildLine
  const covered = c.mode === 'agent' && !!c.agent_state
  return <>
    {c.available_version && !covered && (
      <p className="small fact-warn break">
        {c.mode === 'agent' && c.auto_update === true
          ? t('Доступно обновление v{version}: агент поставит его сам в течение 6 часов', { version: c.available_version })
          : t('Доступно обновление v{version}', { version: c.available_version })}
      </p>
    )}
    {c.auto_update === false && !covered && (
      <p className="small muted break" title={t(UPDATE_ON_HINT)}>{t('Самообновление выключено владельцем сервера')}</p>
    )}
    {c.update_status === 'ok' && c.update_version && (
      <p className="small muted break">
        {t('Обновился с v{from} до v{version}', { from: c.update_from || '?', version: c.update_version })}
        {when && <> · {when}</>}
      </p>
    )}
    {c.update_status === 'pending' && (
      <p className="small muted break">{t('Идет обновление до v{version}', { version: c.update_version || '?' })}</p>
    )}
    {(c.update_status === 'failed' || (c.update_status === 'rolled_back' && c.agent_state !== 'rolled_back')) && (
      <p className="small fact-warn break" title={c.update_error}>
        {c.update_status === 'rolled_back'
          ? t('Обновление до v{version} не запустилось и откатилось на v{from}', { version: c.update_version || '?', from: c.update_from || '?' })
          : t('Обновление до v{version} не установлено', { version: c.update_version || '?' })}
        {when && <> · {when}</>}
        {c.update_error && <span className="muted"> · {c.update_error}</span>}
      </p>
    )}
  </>
}

// ---------------------------------------------------------------- мастер подключения
const MODE_TEXT: Record<ConnectionMode, [string, string]> = {
  ssh: ['SSH, только чтение', 'Панель сама заходит на сервер по расписанию. Ключ разрешает ровно одну команду сбора: ни shell, ни туннелей.'],
  agent: ['Агент', 'Служба на сервере сама отправляет отчеты в панель: пакеты, ядро, контейнеры и настройки изнутри. Подходит и для серверов за NAT.'],
  once: ['Разовый запуск', 'Один отчет прямо сейчас. Скрипт удаляет за собой все файлы.'],
}

// главные факты для выбора: входящий порт, что остается на сервере, как часто сбор
const MODE_FACTS: Record<ConnectionMode, { badge: string; portOk: boolean; port: string; stays: string; when: string }> = {
  ssh: { badge: '', portOk: false, port: 'нужен SSH', stays: 'учетка kaskan-audit', when: 'по расписанию' },
  agent: { badge: 'рекомендуется', portOk: true, port: 'не нужен', stays: 'служба kaskan-agent', when: 'по расписанию' },
  once: { badge: '', portOk: true, port: 'не нужен', stays: 'ничего', when: 'один раз' },
}

const MODE_STEPS: Record<ConnectionMode, string[]> = {
  ssh: [
    'скачивает коллектор и проверяет подпись манифеста и SHA-256',
    'создает учетку kaskan-audit без пароля; ее ключи и правило sudo принадлежат root',
    'разрешает в sudoers ровно одну команду: kaskan-agent collect --stdout --mode ssh',
    'для временной учетки ставит таймер, который удалит учетку, ключ и правило сам',
  ],
  agent: [
    'скачивает коллектор и проверяет подпись манифеста и SHA-256',
    'получает у панели токен агента (только отчеты и вопрос «пора ли собирать»)',
    'ставит службу kaskan-agent: файловая система только на чтение, урезанные права root, лимиты CPU и памяти',
    'ставит таймер самообновления: раз в 6 часов только сборка новее, подписанная ключом релиза, вшитым в агент; не поднялась - вернется прежняя',
  ],
  once: [
    'скачивает коллектор во временный каталог и проверяет подпись',
    'собирает данные с низким приоритетом и отправляет отчет по одноразовому токену',
    'удаляет временные файлы',
  ],
}

/** Отказ по адресу (KASKAN_COLLECTOR_IPS=auto): какой адрес пришел и кнопка «Разрешить». */
export function IpDenied({ conn, canAllow, onChanged }: {
  conn: HostConnection
  canAllow: boolean
  onChanged: (c: HostConnection) => void
}) {
  const { t } = useI18n()
  // адреса, с которых сервер ходит в панель, расширяют доступ к ней: с подтверждением пароля
  const { run } = useElevation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ip = conn.last_error.startsWith('ip_denied:') ? conn.last_error.slice('ip_denied:'.length) : ''
  if (!ip) return null

  async function allow() {
    setBusy(true)
    setError(null)
    try {
      const list = [conn.source_ips, ip].filter(Boolean).join(', ')
      onChanged(await run(() => setConnectionSources(conn.id, list)))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="ip-denied">
      <span className="form-error small">
        {t('Панель не пустила сервер: он пришел с адреса {ip}, а разрешены {list}.', { ip, list: conn.source_ips || '—' })}
      </span>
      {canAllow && (
        <button type="button" className="small-btn" disabled={busy} onClick={() => void allow()}>
          {t('Разрешить {ip}', { ip })}
        </button>
      )}
      {error && <span role="alert" className="form-error small">{error}</span>}
    </div>
  )
}

type FlowLink = { label: string; dir: 'to-server' | 'to-panel'; dashed?: boolean; tone: 'accent' | 'ok' | 'muted' }

/** Схема соединения: кто к кому подключается и что передается. */
function ConnectFlow({ mode, port, server, target }: { mode: ConnectionMode; port: number; server: string; target: string }) {
  const { t } = useI18n()
  const links: FlowLink[] = mode === 'ssh'
    ? [
        { label: t('SSH на порт {port} · одна команда сбора', { port }), dir: 'to-server', tone: 'accent' },
        { label: t('отчет в ответ на эту команду'), dir: 'to-panel', dashed: true, tone: 'ok' },
      ]
    : mode === 'agent'
      ? [
          { label: t('HTTPS · отчеты по расписанию'), dir: 'to-panel', tone: 'ok' },
          { label: t('ответ: «пора собирать» - других команд агент не принимает'), dir: 'to-server', dashed: true, tone: 'muted' },
        ]
      : [{ label: t('HTTPS · один отчет'), dir: 'to-panel', tone: 'ok' }]
  const portOk = MODE_FACTS[mode].portOk
  const direction = (dir: FlowLink['dir']) => (dir === 'to-server' ? t('панель → сервер') : t('сервер → панель'))
  const summary = links.map((l) => direction(l.dir) + ': ' + l.label).join('; ')
  return (
    <div className="connect-flow" role="img" aria-label={summary}>
      <div className="flow-node">
        <span className="flow-kicker">{t('Панель')}</span>
        <strong className="break">{window.location.host}</strong>
      </div>
      <div className="flow-links" aria-hidden="true">
        {links.map((l) => (
          <div key={l.label} className="flow-link">
            <span className="small">{l.label}</span>
            <span className={`flow-line flow-${l.dir} flow-${l.tone}${l.dashed ? ' flow-dashed' : ''}`} />
          </div>
        ))}
      </div>
      <div className="flow-node">
        <span className="flow-kicker">{t('Сервер')}</span>
        <strong className="break">{server}</strong>
        {target && target !== server && <span className="mono small muted break">{target}</span>}
        <span className={portOk ? 'small fact-ok' : 'small fact-warn'}>
          {portOk ? t('входящие порты не нужны') : t('нужен входящий SSH')}
        </span>
      </div>
    </div>
  )
}

/** Способы в мастере: агент первым, он рекомендуемый. */
const MODES: ConnectionMode[] = ['agent', 'ssh', 'once']

/** Мастер подключения сервера. start='agent' - сразу выдать команду установки агента с настройками
 *  по умолчанию (кнопка «Подключить агент»), pending - показать команду для ожидающей установки
 *  агента: панель выдает новый одноразовый токен, прежний перестает действовать. */
export function ConnectWizard({ assetId, info, onClose, onCreated, start = 'choose', pending }: {
  assetId: number
  info: CollectorInfo
  onClose: () => void
  onCreated: () => void
  start?: 'choose' | 'agent'
  pending?: HostConnection
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [mode, setMode] = useState<ConnectionMode>('agent')
  const [ttl, setTtl] = useState<number | null>(null)
  const [port, setPort] = useState(22)
  // from= по умолчанию - адреса панели из настроек коллектора; без них не подставляется
  const [from, setFrom] = useState(info.ssh_from ?? '')
  const [interval, setIntervalMin] = useState(720)
  const [sources, setSources] = useState('')
  const [created, setCreated] = useState<ConnectionCreated | null>(null)
  const [status, setStatus] = useState<HostConnection | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [asset, setAsset] = useState<{ name: string; target: string } | null>(null)

  useEffect(() => {
    let live = true
    getAsset(assetId).then((a) => { if (live) setAsset({ name: a.name, target: a.target }) }).catch(() => {})
    return () => { live = false }
  }, [assetId])

  async function submit(how: 'create' | 'reissue' = 'create') {
    setBusy(true)
    setError(null)
    try {
      const res = await run(() => how === 'reissue' && pending
        ? reissueToken(pending.id, window.location.origin)
        : createConnection(assetId, {
          mode, panel_url: window.location.origin, ttl_minutes: mode === 'ssh' ? ttl : null,
          ssh_port: port, ssh_from: mode === 'ssh' ? from : '', interval_minutes: interval,
          source_ips: sources.trim(),
        }))
      setCreated(res)
      setStatus(res.connection)
      onCreated()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  // «Подключить агент» и «показать команду»: команда сразу, без выбора способа. Не вышло
  // (отказ, отмена подтверждения) - остается обычный выбор с ошибкой и выбранным агентом
  const autostart = useRef(false)
  const auto = start === 'agent' || !!pending
  useEffect(() => {
    if (!auto || autostart.current) return
    autostart.current = true
    void submit(pending ? 'reissue' : 'create')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // ждем, пока установщик отметится в панели
  const reported = !!status?.last_report_at
  useEffect(() => {
    if (!created || reported) return
    return pollVisible(() => {
      listConnections(assetId).then((rows) => {
        const c = rows.find((r) => r.id === created.connection.id)
        if (c) setStatus(c)
      }).catch(() => {})
    }, 4000)
  }, [created, assetId, reported])

  return (
    <Modal title={t('Подключить сервер')} onClose={onClose} size="xl">
      {!created && auto && busy ? (
        <p role="status" className="muted">{pending ? t('Выдаем новую команду установки…') : t('Готовим команду установки агента…')}</p>
      ) : !created ? (
        <div className="form-stack connect-form">
          <p className="muted">{t('Выберите, как панель будет получать данные. В любом варианте панель только читает: команд на сервере не выполняет и ничего не меняет.')}</p>
          <div className="connect-cards" role="radiogroup" aria-label={t('Способ')}>
            {MODES.map((m) => {
              const f = MODE_FACTS[m]
              return (
                <button key={m} type="button" role="radio" aria-checked={mode === m}
                  className={mode === m ? 'connect-card connect-card-active' : 'connect-card'} onClick={() => setMode(m)}>
                  <span className="connect-card-head">
                    <strong>{t(MODE_TEXT[m][0])}</strong>
                    {f.badge && <span className="connect-badge">{t(f.badge)}</span>}
                  </span>
                  <span className="small muted">{t(MODE_TEXT[m][1])}</span>
                  <span className="connect-facts">
                    <span><span className="muted">{t('Входящий порт')}</span><span className={f.portOk ? 'fact-ok' : 'fact-warn'}>{t(f.port)}</span></span>
                    <span><span className="muted">{t('Остается на сервере')}</span><span>{t(f.stays)}</span></span>
                    <span><span className="muted">{t('Сбор')}</span><span>{t(f.when)}</span></span>
                  </span>
                </button>
              )
            })}
          </div>

          <ConnectFlow mode={mode} port={port} server={asset?.name ?? ''} target={asset?.target ?? ''} />

          {(mode !== 'once' || info.ip_check) && (
            <div className="connect-settings">
              {mode === 'ssh' && (<>
                <label>
                  {t('Срок учетки')}
                  <select value={ttl ?? ''} onChange={(e) => setTtl(e.target.value ? Number(e.target.value) : null)}>
                    {TTL_OPTIONS.map(([v, label]) => <option key={label} value={v ?? ''}>{t(label)}</option>)}
                  </select>
                  <span className="muted small">{t('временная удалится сама')}</span>
                </label>
                <label>
                  {t('Порт SSH')}
                  <input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} />
                  <span className="muted small">{t('куда подключаться панели')}</span>
                </label>
                <label className="connect-wide">
                  {t('Пускать ключ только с адресов')}
                  <input value={from} placeholder={t('необязательно, например 203.0.113.10')} onChange={(e) => setFrom(e.target.value)} />
                  <span className="muted small">
                    {t('from= ограничивает ключ панели адресом панели: даже утекший ключ не сработает с другого адреса. Неверный адрес сломает подключение.')}
                    {' '}
                    {info.ssh_from
                      ? from.trim() === info.ssh_from && t('Подставлен адрес панели из настроек коллектора.')
                      : (<>
                          {t('Адрес панели не задан, поэтому from= не добавляется. Задайте его один раз в разделе')}
                          {' '}<a href="#/settings/collector">{t('Настройки → Коллектор')}</a>
                        </>)}
                  </span>
                  {!from.trim() && <span className="small fact-warn">{t(NO_FROM_HINT)}</span>}
                  <span className="muted small mono break">{authorizedKeysPreview(from)}</span>
                </label>
              </>)}
              {info.ip_check && (
                <label className="connect-wide">
                  {t('Адреса сервера для панели')}
                  <input value={sources} placeholder={asset?.target ?? ''} onChange={(e) => setSources(e.target.value)} />
                  <span className="muted small">{t('Панель закрыта для остальных адресов. Пусто - адрес объекта. За NAT укажите внешний адрес сервера.')}</span>
                </label>
              )}
              {mode !== 'once' && <label>
                {t('Как часто собирать')}
                <select value={interval} onChange={(e) => setIntervalMin(Number(e.target.value))}>
                  {INTERVALS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
                </select>
              </label>}
            </div>
          )}

          <details className="connect-details">
            <summary>{t('Что появится на сервере и что сделает скрипт')}</summary>
            <ul className="small">
              {MODE_STEPS[mode].map((s) => <li key={s}>{t(s)}</li>)}
            </ul>
            {mode === 'once' && (
              <p className="small muted">
                {t('Для закрытого контура без доступа к панели: kaskan-agent collect --out report.json.gz, затем кнопка «Загрузить отчет».')}
              </p>
            )}
          </details>
          {error && <p role="alert" className="form-error">{error}</p>}
          <div className="connect-foot">
            <span className="muted small">{t('Дальше: команда для запуска на сервере от root')}</span>
            <div className="actions">
              <button className="ghost" onClick={onClose}>{t('Отмена')}</button>
              <button onClick={() => void submit()} disabled={busy}>{t('Получить команду')}</button>
            </div>
          </div>
        </div>
      ) : (
        <ConnectStatus assetId={assetId} created={created} status={status ?? created.connection} info={info}
          server={asset?.name ?? ''} onClose={onClose} onChanged={setStatus}
          onOther={auto ? () => { setCreated(null); setStatus(null) } : undefined} />
      )}
    </Modal>
  )
}

// SSH без from=: при взломе самой панели ничего не меняет, но спасает при утечке ключа
const NO_FROM_HINT = 'Без from= ключ панели принимается с любого адреса: если ключ утечет (бэкап, дамп базы), им можно будет запускать сбор и читать отчеты сервера откуда угодно. Укажите адрес, с которого ходит панель.'

/** Как установщик запишет ключ панели в authorized_keys (без срока для временной учетки). */
function authorizedKeysPreview(from: string): string {
  const list = from.split(/[\s,]+/).filter(Boolean).join(',')
  return 'restrict,command="…"' + (list ? `,from="${list}"` : '') + ' ssh-ed25519 … kaskan-panel'
}

/** Команда с одноразовым токеном: токен размыт на экране (от взгляда через плечо
 * и скриншотов), «Копировать» берет команду целиком. */
function SecretCommand({ command, secret, onCopied }: { command: string; secret: string; onCopied?: () => void }) {
  const { t } = useI18n()
  const [shown, setShown] = useState(false)
  const [copied, setCopied] = useState(false)
  const [copyFailed, setCopyFailed] = useState(false)
  const at = secret ? command.indexOf(secret) : -1
  async function copy() {
    try {
      await navigator.clipboard.writeText(command)
    } catch {
      setCopyFailed(true)
      return
    }
    setCopyFailed(false)
    setCopied(true)
    onCopied?.()
    setTimeout(() => setCopied(false), 1500)
  }
  return (
    <div className="secret-command">
      <code className="mono">
        {at < 0 ? command : (<>
          {command.slice(0, at)}
          <span className={shown ? 'secret-token' : 'secret-token secret-token-hidden'}>{secret}</span>
          {command.slice(at + secret.length)}
        </>)}
      </code>
      <div className="secret-command-actions">
        <button type="button" onClick={() => void copy()}>{copied ? t('Скопировано') : t('Копировать')}</button>
        {copyFailed && <span role="alert" className="small">{t('Не удалось скопировать: браузер не дал доступ к буферу обмена')}</span>}
        {at >= 0 && (
          <button type="button" className="ghost small-btn" onClick={() => setShown((v) => !v)}>
            {shown ? t('Скрыть токен') : t('Показать токен')}
          </button>
        )}
      </div>
    </div>
  )
}

/** Минуты до срока: для обратного отсчета токена установки. */
function useMinutesLeft(iso: string): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 15_000)
    return () => clearInterval(id)
  }, [])
  return Math.ceil((Date.parse(iso) - now) / 60_000)
}

type StepState = 'done' | 'current' | 'pending' | 'error'

/** После «Получить команду»: команда крупно, срок токена и живой статус подключения по шагам. */
function ConnectStatus({ assetId, created, status, info, server, onClose, onChanged, onOther }: {
  assetId: number
  created: ConnectionCreated
  status: HostConnection
  info: CollectorInfo
  server: string
  onClose: () => void
  onChanged: (c: HostConnection) => void
  /** команда выдана сразу (кнопка «Подключить агент»): вернуться к выбору способа и настройкам */
  onOther?: () => void
}) {
  const { t, lang } = useI18n()
  const left = useMinutesLeft(created.expires_at)
  const [allowed, setAllowed] = useState('')
  const [way, setWay] = useInstallWay(created, info)
  const mode = status.mode
  const installed = !!status.installed_at || (status.status !== 'pending' && status.status !== 'expired')
  const reported = !!status.last_report_at
  const denied = status.last_error.startsWith('ip_denied:')
  const failed = !!status.last_error && !reported && !denied
  const expired = !installed && (left <= 0 || status.status === 'expired')
  // агент прислал первый отчет: предложить внешние проверки по расписанию (app/schedule_hint.py)
  const hint = useWizardHint(assetId, reported && mode === 'agent')
  const [finishing, setFinishing] = useState(false)
  const [finishError, setFinishError] = useState<string | null>(null)

  async function finish() {
    if (!reported || !hint.choice) {
      onClose()
      return
    }
    setFinishing(true)
    setFinishError(null)
    try {
      await hint.commit()
      onClose()
    } catch (err) {
      setFinishError(errorText(err, t))
      setFinishing(false)
    }
  }

  const steps: { label: string; detail?: string; at?: string | null; state: StepState }[] = [
    { label: t('Команда выдана'), at: status.created_at, state: 'done' },
  ]
  if (mode === 'once') {
    steps.push({
      label: t('Отчет с сервера'),
      detail: reported ? undefined : expired ? t('токен истек: получите команду заново') : status.last_seen_at ? t('сервер на связи, идет сбор данных') : t('ждем, пока скрипт отправит отчет'),
      at: status.last_report_at, state: reported ? 'done' : expired ? 'error' : 'current',
    })
  } else {
    steps.push({
      label: !installed ? t('Установка на сервере')
        : mode === 'ssh' ? t('Установщик создал учетку kaskan-audit') : t('Установщик запустил службу kaskan-agent'),
      detail: installed ? undefined : expired ? t('токен истек: получите команду заново') : status.last_seen_at ? t('сервер на связи, идет установка') : t('ждем, пока скрипт отметится в панели · проверяем каждые 4 секунды'),
      at: status.installed_at, state: installed ? 'done' : expired ? 'error' : 'current',
    })
    steps.push({
      label: t('Первый отчет: пакеты, порты, настройки'),
      detail: reported ? undefined : failed ? status.last_error : installed
        ? mode === 'ssh' ? t('панель заходит по SSH и собирает данные, обычно до минуты') : t('агент отправит отчет в течение минуты')
        : undefined,
      at: status.last_report_at, state: reported ? 'done' : failed ? 'error' : installed ? 'current' : 'pending',
    })
  }

  const title = reported
    ? mode === 'once' ? t('Отчет получен') : t('Сервер подключен')
    : installed ? t('Сервер подключается') : t('Выполните команду на сервере')

  return (
    <div className="form-stack connect-after">
      <div className="connect-after-head">
        <span className="flow-kicker">{server} · {t(MODE_TEXT[mode as ConnectionMode]?.[0] ?? MODE_LABEL[mode] ?? mode)}</span>
        <h3>{title}</h3>
        {!installed && !reported && (
          <p className="muted">
            {way === 'windows'
              ? t('Зайдите на сервер и запустите команду в PowerShell от имени администратора. Окно само покажет, когда сервер подключится.')
              : t('Зайдите на сервер и запустите команду от root или через sudo. Окно само покажет, когда сервер подключится.')}
          </p>
        )}
      </div>

      {!installed && !reported && (
        <div className="connect-command">
          <InstallWays created={created} info={info} current={way} setWay={setWay} />
          <div className="connect-command-meta small muted">
            <span className={expired ? 'form-error' : left <= 10 ? 'fact-warn' : undefined}>
              {expired
                ? t('Токен истек')
                : t('Токен одноразовый · действует еще {n} мин', { n: Math.max(left, 1) })}
            </span>
          </div>
        </div>
      )}

      {denied && !reported && (
        <div className="connect-denied">
          <IpDenied conn={status} canAllow onChanged={(c) => { setAllowed(status.last_error.slice('ip_denied:'.length)); onChanged(c) }} />
          <span className="small muted">{t('После разрешения запустите ту же команду на сервере еще раз: токен не израсходован.')}</span>
        </div>
      )}

      {allowed && !denied && !installed && !reported && (
        <p className="form-ok small">{t('Адрес {ip} разрешен. Запустите ту же команду на сервере еще раз.', { ip: allowed })}</p>
      )}

      <div className="connect-steps">
        <div className="connect-steps-title">{t('Статус подключения')}</div>
        <ol>
          {steps.map((s) => (
            <li key={s.label} data-state={s.state}>
              <span className="connect-step-mark" aria-hidden="true" />
              <span className="connect-step-text">
                <span>{s.label}</span>
                {s.detail && <span className={s.state === 'error' ? 'small form-error break' : 'small muted'}>{s.detail}</span>}
              </span>
              <span className="small muted mono">{s.at ? fmtDate(s.at, lang) : ''}</span>
            </li>
          ))}
        </ol>
      </div>

      {!reported && (
        <details className="connect-details">
          <summary>{t('Не подключается? Частые причины')}</summary>
          <ul className="small">
            <li>{t('на сервере нет curl: apt install curl (или dnf install curl)')}</li>
            <li>{t('сервер не достает до панели по HTTPS: проверьте curl -sI {url}', { url: window.location.origin })}</li>
            <li>{t('обрыв соединения или curl: (92) - панель закрыта списком адресов: исходящий адрес сервера нужно добавить в KASKAN_AGENT_ALLOW_IPS (открывает только эндпоинты коллектора)')}</li>
            <li>{t('sudo просит пароль: запустите команду из-под root')}</li>
            {mode === 'ssh' && <li>{t('после установки панель заходит по SSH на порт {port}: он должен быть открыт для адреса панели', { port: status.ssh_port })}</li>}
            <li>{t('токен истек: закройте окно и получите команду заново')}</li>
          </ul>
        </details>
      )}

      {reported && hint.choice && <WizardHintCheck choice={hint.choice} onChange={hint.setChecked} />}
      {finishError && <p role="alert" className="form-error">{finishError}</p>}

      <div className="connect-foot">
        <span className="muted small">{reported ? '' : t('Можно закрыть: статус останется в карточке сервера.')}</span>
        <div className="actions">
          {onOther && !installed && !reported && (
            <button type="button" className="link small" onClick={onOther}>{t('Другой способ или настройки')}</button>
          )}
          <button className={reported ? undefined : 'ghost'} disabled={finishing}
            onClick={() => void finish()}>{reported ? t('Готово') : t('Закрыть')}</button>
        </div>
      </div>
    </div>
  )
}

type CommandBoxProps = {
  created: ConnectionCreated
  info: CollectorInfo | null
  onCopied?: () => void
  panelFirst?: boolean
}

export function CommandBox({ created, info, panelFirst, onCopied }: CommandBoxProps) {
  const { t, lang } = useI18n()
  const mode = created.connection.mode
  const [current, setWay] = useInstallWay(created, info, panelFirst)
  return (
    <>
      {/* подпись - для выбранной вкладки: у Linux root через sudo, у Windows PowerShell администратора */}
      <p className="small">
        {current === 'windows' ? t('Выполните в PowerShell от имени администратора:')
          : mode === 'once'
            ? t('Выполните на сервере (лучше от root, иначе часть данных будет недоступна):')
            : t('Выполните на сервере от root (через sudo):')}
      </p>
      <div className="connect-command">
        <InstallWays created={created} info={info} panelFirst={panelFirst} onCopied={onCopied} current={current}
          setWay={setWay} />
      </div>
      {mode === 'ssh' && !created.connection.ssh_from && <p className="small fact-warn">{t(NO_FROM_HINT)}</p>}
      <p className="muted small">
        {(current === 'fast' && created.prompt_command) || (current === 'verified' && created.verified_prompt_command)
          ? t('Токен одноразовый и действует до {date}.', { date: fmtDate(created.expires_at, lang) })
          : t('Токен в команде одноразовый и действует до {date}.', { date: fmtDate(created.expires_at, lang) })}
      </p>
    </>
  )
}

type InstallWay = 'verified' | 'fast' | 'windows'

/** Вкладка способа установки. Состояние - у окна с командой: подпись над вкладками зависит от выбранной (у Linux
 *  root через sudo, у Windows PowerShell от администратора). Windows - только у агента (служба), разового сбора
 *  и SSH у Windows нет; проверенный способ - если панель прислала его команду. */
function useInstallWay(created: ConnectionCreated, info: CollectorInfo | null, panelFirst?: boolean) {
  const verified = created.verified_command ?? ''
  const [way, setWay] = useState<InstallWay>(!panelFirst && verified && info?.key_published ? 'verified' : 'fast')
  const current: InstallWay = way === 'windows' && created.connection.mode === 'agent' ? 'windows'
    : way === 'verified' && verified ? 'verified' : 'fast'
  return [current, setWay] as const
}

/** Запасной способ для Windows Server 2008 R2 SP1 - 2012 R2, если команда PowerShell не сработала (на 2008 R2 нет
 *  TLS 1.2 в .NET или корня центра сертификации панели): администратор скачивает kaskan-agent.exe с панели в папку,
 *  куда пишут только администраторы, сверяет SHA-256 и запускает его в командной строке от администратора. TLS 1.2
 *  и корни Mozilla у exe свои. Сверка exe с подписанным манифестом ловит не ту сборку; от подмененного exe
 *  защищают HTTPS и SHA-256. Токен exe спрашивает без эха. */
export function legacyInstallCommand(origin = window.location.origin): string {
  return `kaskan-agent.exe install --panel ${new URL(origin).origin}`
}

/** Два способа установки. Проверенный: установщик из релиза на GitHub, ключи
 *  подписи вшиты в него, от панели он берет только манифест и сборки. Быстрый:
 *  скрипт с самой панели, он доверяет панели. Пока ключ панели не из релиза
 *  (свой ключ, стенд) или релиза нет, по умолчанию открыт быстрый. */
function InstallWays({ created, info, panelFirst, onCopied, current, setWay }: CommandBoxProps & {
  current: InstallWay
  setWay: (w: InstallWay) => void
}) {
  const { t } = useI18n()
  const verified = created.verified_command ?? ''
  const published = !!info?.key_published
  const scriptUrl = new URL('/api/collector/install.sh', window.location.origin).toString()
  const releaseFps = info?.release_fingerprints ?? []
  const winOk = created.connection.mode === 'agent'
  const ways: InstallWay[] = [
    ...(verified ? (panelFirst ? ['fast', 'verified'] : ['verified', 'fast']) as InstallWay[] : ['fast' as InstallWay]),
    ...(winOk ? ['windows'] as InstallWay[] : []),
  ]
  return (
    <>
      {ways.length > 1 && (
        <div className="segmented" role="tablist" aria-label={t('Способ установки')} onKeyDown={tabListKeys}>
          {ways.map((w) => (
            <button key={w} type="button" role="tab" aria-selected={current === w} tabIndex={current === w ? 0 : -1}
              className={current === w ? 'seg seg-active' : 'seg'} onClick={() => setWay(w)}>
              {w === 'verified' ? t('Установщик из релиза') : w === 'windows' ? 'Windows' : t('Скрипт с панели')}
            </button>
          ))}
        </div>
      )}
      {current === 'windows' ? (
        <>
          <p className="small muted">
            {t('Windows 10 и 11, Windows Server 2008 R2 SP1 и новее. Скрипт установки загружается с этой панели и сам выбирает сборку агента для версии Windows, перед запуском можно посмотреть его содержимое.')}
          </p>
          {created.windows_command ? (
            <SecretCommand key={current} command={created.windows_command} secret={created.token} onCopied={onCopied} />
          ) : (
            <p className="small fact-warn">{t('На панели нет сборки агента для Windows (manifest-windows.txt).')}</p>
          )}
          <p className="small muted">
            {t('Скрипт сразу убирает токен из переменных сессии PowerShell, а после установки - и из файла истории PSReadLine (если он есть).')}
          </p>
          <p className="small muted">
            {t('Windows Server 2008 R2: если команда сразу падает с ошибками SecurityProtocolType («Cannot convert value») и WebClient («The underlying connection was closed»), скрипт установки до сервера не дошел: в .NET 3.5.1 нет TLS 1.2 или нет корневого сертификата панели. Нужны обновления KB3154518 (.NET 3.5.1), KB3140245 с включенным клиентом TLS 1.2 в Schannel и обновление корневых сертификатов, либо ручной способ ниже.')}
          </p>
          <a className="small" href={new URL('/api/collector/install.ps1', window.location.origin).toString()}
            target="_blank" rel="noopener noreferrer">{t('Посмотреть скрипт установки')}</a>
          <details className="small">
            <summary>{t('Если команда не сработала: ручная установка на Windows Server 2008 R2 SP1 - 2012 R2')}</summary>
            <LegacyManual created={created} info={info} onCopied={onCopied} />
          </details>
        </>
      ) : current === 'verified' ? (
        <>
          <p className="small muted">
            {t('Команда загружает установщик из релиза Kaskan на GitHub и сверяет SHA256SUMS. Установщик проверяет сборки ключами релиза.')}
          </p>
          {created.verified_prompt_command ? (
            <PromptInstall key={current} created={created} prompt={created.verified_prompt_command} inline={verified}
              onCopied={onCopied} />
          ) : (
            <SecretCommand key={current} command={verified} secret={created.token} onCopied={onCopied} />
          )}
          {!published && (
            <p className="small fact-warn">
              {t('Ключ этой панели отсутствует в релизе. Для ее сборок выберите «Скрипт с панели».')}
            </p>
          )}
          <p className="small muted">
            {t('Если релиз v{v} еще не опубликован, выберите «Скрипт с панели».', { v: info?.release_version ?? '' })}
            {info?.release_url && <>{' '}<a href={info.release_url} target="_blank" rel="noopener noreferrer">{t('Релиз на GitHub')}</a></>}
          </p>
        </>
      ) : (
        <>
          <p className="small muted">
            {t('Источником скрипта служит эта панель. Перед запуском с правами администратора можно посмотреть его содержимое.')}
          </p>
          {created.prompt_command ? (
            <PromptInstall key={current} created={created} prompt={created.prompt_command} inline={created.command}
              onCopied={onCopied} />
          ) : (
            <SecretCommand key={current} command={created.command} secret={created.token} onCopied={onCopied} />
          )}
          <a className="small" href={scriptUrl} target="_blank" rel="noopener noreferrer">{t('Посмотреть скрипт установки')}</a>
        </>
      )}
      <details className="small muted break">
        <summary>{t('Ключи подписи')}</summary>
        {info?.fingerprint && <>{t('Ключ подписи сборок панели')}: <span className="mono">{info.fingerprint}</span>{' · '}</>}
        {releaseFps.length
          ? <>{t('ключи релиза')}: <span className="mono">{releaseFps.join(', ')}</span>{' · '}{t('сверьте с SECURITY.md в репозитории')}</>
          : t('ключи релиза еще не опубликованы')}
      </details>
    </>
  )
}

/** Способ без токена в команде (prompt_command, verified_prompt_command): команда спрашивает токен и не показывает
 *  ввод, в историю shell попадает только она сама. Токен копируется отдельно и вставляется после запуска. Команда с
 *  токеном внутри (одной строкой, для скриптов) - запасной вариант под ней. */
function PromptInstall({ created, prompt, inline, onCopied }: Pick<CommandBoxProps, 'created' | 'onCopied'> & {
  prompt: string
  inline: string
}) {
  const { t } = useI18n()
  return (
    <>
      <p className="small">{t('1. Запустите команду. Токена в ней нет: в историю shell он не попадет.')}</p>
      <SecretCommand key="prompt" command={prompt} secret="" onCopied={onCopied} />
      <p className="small">{t('2. Когда команда спросит Kaskan token, вставьте токен. Ввод не отображается.')}</p>
      <SecretCommand key="prompt-token" command={created.token} secret={created.token} onCopied={onCopied} />
      <details className="small">
        <summary>{t('Команда с токеном внутри, одной строкой')}</summary>
        <p className="small muted">{t('Для запуска без терминала, например из скрипта. Пробел в начале не дает bash записать ее в историю при HISTCONTROL=ignorespace (по умолчанию в Debian и Ubuntu).')}</p>
        <SecretCommand key="inline" command={inline} secret={created.token} onCopied={onCopied} />
      </details>
    </>
  )
}

/** Запасной ручной способ для Windows Server 2008 R2 SP1 - 2012 R2 (свернут под командой PowerShell): exe с панели,
 *  сверка SHA-256, запуск в командной строке от администратора. Токен показывается отдельно, exe спросит его сам. */
function LegacyManual({ created, info, onCopied }: Pick<CommandBoxProps, 'created' | 'info' | 'onCopied'>) {
  const { t } = useI18n()
  const published = !!info?.key_published
  return (
    <>
      <p className="small muted">
        {t('Скачайте kaskan-agent.exe для Windows Server 2008 R2 SP1, 2012 и 2012 R2, перенесите его на сервер в папку, куда пишут только администраторы (например, создайте C:\\Program Files\\Kaskan-setup, не «Загрузки»), сверьте SHA-256 и выполните команду в командной строке от имени администратора. PowerShell не нужен, TLS 1.2 у exe свой: он поставит себя службой и спросит токен установки (ввод не отображается). Exe сверяет себя с подписанным манифестом панели, но подмененный exe эту проверку пропустит: от подмены защищают HTTPS к панели и SHA-256 ниже.')}
      </p>
      <p className="small muted">
        {t('Сертификат панели от публичного центра сертификации exe проверяет по корням Mozilla, встроенным в него: на этих версиях Windows хранилище корней часто устарело. Если сертификат панели выпущен частным центром, импортируйте его корень в «Локальный компьютер > Доверенные корневые центры сертификации».')}
      </p>
      {info?.legacy_sha256 ? (
        <>
          <a className="small" href={new URL('/api/collector/kaskan-agent-legacy.exe', window.location.origin).toString()}
            download="kaskan-agent.exe">{t('Скачать kaskan-agent.exe {v}', { v: info.legacy_version ?? '' })}</a>
          <p className="small muted">
            {t('SHA-256 файла (проверка на сервере: certutil -hashfile kaskan-agent.exe SHA256):')}{' '}
            <span className="mono">{info.legacy_sha256}</span>
          </p>
        </>
      ) : (
        <p className="small fact-warn">{t('На панели нет сборки для этих версий Windows (manifest-windows-legacy.txt).')}</p>
      )}
      {!published && (
        <p className="small fact-warn">
          {t('Сборки этой панели подписаны ключом не из релиза Kaskan: kaskan-agent.exe принимает только ключи релиза и установку не выполнит.')}
        </p>
      )}
      <SecretCommand key="legacy" command={legacyInstallCommand()} secret="" onCopied={onCopied} />
      <p className="small muted">{t('Токен установки (exe спросит его сам):')}</p>
      <SecretCommand key="legacy-token" command={created.token} secret={created.token} onCopied={onCopied} />
      <p className="small muted">
        {t('Удаление: "C:\\Program Files\\Kaskan\\kaskan-agent.exe" uninstall. Server 2008 без R2 не поддерживается: для него остается находка о системе вне поддержки по сетевому скану.')}
      </p>
    </>
  )
}

/** pre: многострочный текст (YAML) без переносов внутри слов, с прокруткой. */
/** secret: токен внутри text размыт и проявляется при наведении или фокусе на
 *  команде - через плечо и на демонстрации экрана его не прочитать. Копируется текст целиком. */
export function CopyBox({ text, pre = false, secret }: { text: string; pre?: boolean; secret?: string }) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)
  const at = secret ? text.indexOf(secret) : -1
  return (
    <div className="copy-box">
      <code className={pre ? 'secret-box mono copy-pre' : 'secret-box mono'} tabIndex={at >= 0 ? 0 : undefined}
        title={at >= 0 ? t('Токен виден при наведении') : undefined}>
        {at < 0 ? text : (<>
          {text.slice(0, at)}
          <span className="copy-secret">{secret}</span>
          {text.slice(at + (secret ?? '').length)}
        </>)}
      </code>
      <button className="ghost small-btn" onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setCopied(true)
          setTimeout(() => setCopied(false), 1500)
        }).catch(() => {})
      }}>{copied ? t('Скопировано') : t('Копировать')}</button>
    </div>
  )
}

// ---------------------------------------------------------------- снимок
type SnapTab = 'overview' | 'packages' | 'ports' | 'containers' | 'access' | 'kernel' | 'services'

export function SnapshotCard({ state, assetId }: { state: HostState; assetId: number }) {
  const { t, lang } = useI18n()
  const [tab, setTab] = useState<SnapTab>('overview')
  const panelId = useId()
  const r = state.report
  const s = state.snapshot
  const win = !!r.windows && r.host.os.id === 'windows'
  const tabs: [SnapTab, string][] = win ? [
    ['overview', 'Обзор'],
    ['packages', 'Программы'],
    ['ports', 'Порты'],
    ['access', 'Учетные записи'],
    ['services', 'Службы'],
  ] : [
    ['overview', 'Обзор'],
    ['packages', 'Пакеты'],
    ['ports', 'Порты'],
    ...(r.docker.present || (r.docker.images ?? []).length > 0 ? [['containers', 'Контейнеры'] as [SnapTab, string]] : []),
    ['access', 'Доступ и SSH'],
    ['kernel', 'Ядро и CPU'],
    ['services', 'Службы'],
  ]
  return (
    <div className="card">
      <div className="card-head">
        <h3>{r.host.os.pretty_name || r.host.hostname}</h3>
        <span className="muted small">
          {t('собрано {date}', { date: fmtDate(s.collected_at, lang) })} · {t(MODE_LABEL[s.mode] ?? s.mode)}
          {s.agent_version && <> · kaskan-agent {s.agent_version}</>}
        </span>
      </div>
      <div className="tabs" role="tablist" aria-label={t('Разделы снимка')} onKeyDown={tabListKeys}>
        {tabs.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} aria-controls={panelId}
            className={tab === id ? 'tab tab-active' : 'tab'} onClick={() => setTab(id)}>
            {t(label)}
          </button>
        ))}
      </div>
      <div id={panelId} role="tabpanel" aria-label={t(tabs.find(([id]) => id === tab)?.[1] ?? '')}>
      {tab === 'overview' && <Overview state={state} />}
      {tab === 'packages' && <Packages assetId={assetId} programs={win} />}
      {tab === 'ports' && <Ports report={r} />}
      {tab === 'containers' && <Containers report={r} />}
      {tab === 'access' && <Access report={r} />}
      {tab === 'kernel' && <Kernel report={r} />}
      {tab === 'services' && (
        r.services.length === 0 ? <p className="muted">{t('Нет данных о службах')}</p> : (
          <div className="tags">{r.services.map((x) => <span key={x} className="tag mono">{x.replace(/\.service$/, '')}</span>)}</div>
        )
      )}
      </div>
    </div>
  )
}

function Overview({ state }: { state: HostState }) {
  const { t, lang } = useI18n()
  const r = state.report
  const h = r.host
  const s = state.snapshot
  const newer = newerKernel(r)
  const collected = splitCollectorErrors(r.errors)
  const [history, setHistory] = useState<SnapshotMeta[]>([])
  const [historyError, setHistoryError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let live = true
    listSnapshots(s.asset_id)
      .then((rows) => { if (live) { setHistory(rows); setHistoryError(null) } })
      .catch((err) => { if (live) setHistoryError(errorText(err, t)) })
    return () => { live = false }
  }, [s.asset_id, s.id, attempt, t])
  const fw = r.firewall
  return (
    <>
      {r.windows && h.os.id === 'windows' ? <WindowsFacts report={r} win={r.windows} packages={s.package_count} /> : (
      <div className="grid">
        <dl className="kv">
          <dt>{t('Имя')}</dt><dd className="mono">{h.hostname}</dd>
          <dt>{t('ОС')}</dt><dd>{h.os.pretty_name || `${h.os.id} ${h.os.version_id}`}</dd>
          <dt>{t('Ядро')}</dt>
          <dd>
            <span className="mono">{h.kernel.release}</span>{' '}
            {(h.reboot_required || newer) && <span className="pill pill-warn">{t('нужна перезагрузка')}</span>}
            {newer && <div className="muted small">{t('установлено {k}', { k: newer })}</div>}
          </dd>
          <dt>{t('Платформа')}</dt><dd>{h.arch} · {h.virtualization}</dd>
          <dt>{t('Процессор')}</dt><dd>{h.cpu.model} · {t('ядер: {n}', { n: h.cpu.cores })}</dd>
          <dt>{t('Память')}</dt><dd>{(h.memory_total_mb / 1024).toFixed(1)} {t('ГБ')}</dd>
          <dt>{t('Работает')}</dt><dd>{uptimeText(h.uptime_s, t)}</dd>
        </dl>
        <dl className="kv">
          <dt>{t('Пакеты')}</dt>
          <dd>{s.package_count} {t('ОС')}{s.sbom_components > 0 && <> · {t('в SBOM: {n}', { n: s.sbom_components })}</>}</dd>
          <dt>{t('Автообновления')}</dt>
          <dd>{h.auto_updates === 'off' ? <span className="pill pill-warn">{t('выключены')}</span> : h.auto_updates}</dd>
          <dt>{t('Фаервол')}</dt>
          <dd>
            {fw.active ? <span className="pill pill-ok">{t('включен')}</span> : <span className="pill pill-warn">{t('не фильтрует вход')}</span>}
            <span className="muted small"> {fw.backend}{fw.input_policy && ` · input ${fw.input_policy}`} · {t('правил: {n}', { n: fw.rules })}</span>
          </dd>
          <dt>SSH</dt><dd>{r.ssh.version || '—'}</dd>
          <dt>Docker</dt><dd>{r.docker.present ? r.docker.version || t('есть') : t('нет')}</dd>
          <dt>{t('Защита')}</dt><dd>AppArmor {h.apparmor || '—'}{h.selinux && ` · SELinux ${h.selinux}`}</dd>
          <dt>{t('Сбор')}</dt>
          <dd>
            {t('{s} с', { s: Math.round(r.duration_ms / 1000) })}
            {r.agent.euid !== 0 && <span className="pill pill-warn"> {t('не от root: данные неполные')}</span>}
          </dd>
        </dl>
      </div>
      )}
      {collected.warnings.length > 0 && (
        <details className="small">
          <summary>{t('Предупреждения коллектора: {n}', { n: collected.warnings.length })}</summary>
          <ul>{collected.warnings.map((e) => <li key={e} className="mono break">{e}</li>)}</ul>
        </details>
      )}
      {collected.notes.length > 0 && (
        <details className="small">
          <summary className="muted">{t('Сведения о сборе: {n}', { n: collected.notes.length })}</summary>
          <ul className="muted">{collected.notes.map((e) => <li key={e}>{t(e)}</li>)}</ul>
        </details>
      )}
      {r.sbom_stats?.error && <p className="form-error small">{t('SBOM не собран')}: {r.sbom_stats.error}</p>}
      {(r.sbom_stats?.skipped?.length ?? 0) > 0 && (
        <p role="note" className="small">
          <span className="pill pill-warn">{t('SBOM неполный')}</span>{' '}
          {t('Пакеты приложений в этих каталогах не проверялись, уязвимости в них не видны.')}{' '}
          {t('Пакеты не искались в больших каталогах без пакетов ОС, чтобы агент уложился в свою память (файлов):')}{' '}
          <span className="mono break">{r.sbom_stats?.skipped?.join(', ')}</span>
        </p>
      )}
      <div className="actions">
        {s.has_sbom && (
          <a className="button ghost" href={sbomUrl(s.id)} download>{t('Скачать SBOM (CycloneDX)')}</a>
        )}
      </div>
      {historyError && (
        <p role="alert" className="form-error small">
          {t('История сборов не загрузилась')}: {historyError}{' '}
          <button type="button" className="link small" onClick={() => setAttempt((n) => n + 1)}>{t('Повторить')}</button>
        </p>
      )}
      {history.length > 1 && (
        <details className="small">
          <summary>{t('История сборов: {n}', { n: history.length })}</summary>
          <div className="table-wrap">
            <table className="data">
              <tbody>
                {history.map((x) => (
                  <tr key={x.id}>
                    <td className="nowrap">{fmtDate(x.collected_at, lang)}</td>
                    <td>{t(MODE_LABEL[x.mode] ?? x.mode)}</td>
                    <td>{t('пакетов: {n}', { n: x.package_count })}</td>
                    <td>{x.has_sbom ? <a href={sbomUrl(x.id)} download>SBOM</a> : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </>
  )
}

/** Сведения Windows: выпуск и сборка (по ней сопоставляются уязвимости MSRC), обновления KB, защита. */
function WindowsFacts({ report, win, packages }: { report: HostReport; win: HostWindows; packages: number }) {
  const { t, lang } = useI18n()
  const h = report.host
  const sec = win.security ?? {}
  const kbs = [...(win.hotfixes ?? [])].sort((a, b) => (b.installed_on || '').localeCompare(a.installed_on || ''))
  const last = win.last_update_at || kbs[0]?.installed_on || ''
  const lastAt = last ? new Date(last).getTime() : NaN
  const stale = !Number.isNaN(lastAt) && Date.now() - lastAt > 60 * 86400_000
  const flag = (key: string, good: string) => {
    const v = sec[key]
    if (v !== 'true' && v !== 'false') return <span className="muted">{t('нет данных')}</span>
    return v === good ? <span className="pill pill-ok">{t('да')}</span> : <span className="pill pill-warn">{t('нет')}</span>
  }
  const profiles: [string, string][] = [['firewall_domain', 'Domain'], ['firewall_private', 'Private'], ['firewall_public', 'Public']]
  const fwOff = profiles.filter(([k]) => sec[k] === 'false').map(([, n]) => n)
  const fwKnown = profiles.some(([k]) => sec[k] === 'true' || sec[k] === 'false')
  const age = Number(sec.defender_signature_age_days)
  return (
    <>
      <div className="grid">
        <dl className="kv">
          <dt>{t('Имя')}</dt><dd className="mono">{h.hostname}</dd>
          <dt>{t('ОС')}</dt><dd>{h.os.pretty_name || 'Windows'}{win.display_version && ` · ${win.display_version}`}</dd>
          <dt>{t('Сборка')}</dt>
          <dd>
            <span className="mono">{win.kernel_build || `${win.version || '10.0'}.${win.build}.${win.ubr}`}</span>{' '}
            {h.reboot_required && <span className="pill pill-warn">{t('нужна перезагрузка')}</span>}
          </dd>
          <dt>{t('Вид установки')}</dt>
          <dd>{win.installation_type ? t(WIN_INSTALL_LABEL[win.installation_type] ?? win.installation_type) : '—'}{win.edition_id && <span className="muted small"> · {win.edition_id}</span>}</dd>
          <dt>{t('Платформа')}</dt><dd>{h.arch}{h.virtualization && ` · ${h.virtualization}`}</dd>
          <dt>{t('Последнее обновление')}</dt>
          <dd>{fmtDate(last || null, lang)}{stale && <> <span className="pill pill-warn">{t('больше 60 дней назад')}</span></>}</dd>
          <dt>{t('Обновления KB')}</dt>
          <dd>{kbs.length ? <span className="mono small">{kbs.slice(0, 3).map((k) => k.id).join(', ')}</span> : '—'}{kbs.length > 3 && <span className="muted small"> {t('и еще {n}', { n: kbs.length - 3 })}</span>}</dd>
        </dl>
        <dl className="kv">
          <dt>{t('Программы')}</dt><dd>{packages}</dd>
          <dt>{t('Брандмауэр')}</dt>
          <dd>
            {!fwKnown ? <span className="muted">{t('нет данных')}</span>
              : fwOff.length ? <span className="pill pill-warn">{t('выключен: {p}', { p: fwOff.join(', ') })}</span>
                : <span className="pill pill-ok">{t('включен')}</span>}
          </dd>
          <dt>{t('Defender, защита в реальном времени')}</dt><dd>{flag('defender_realtime', 'true')}</dd>
          <dt>{t('Сигнатуры Defender')}</dt>
          <dd>{Number.isFinite(age) && sec.defender_signature_age_days ? t('дней: {n}', { n: age }) : <span className="muted">{t('нет данных')}</span>}</dd>
          <dt>{t('Автообновления')}</dt><dd>{flag('auto_update', 'true')}</dd>
          <dt>{t('SMBv1 выключен')}</dt><dd>{flag('smb1_enabled', 'false')}</dd>
          <dt>{t('Сбор')}</dt><dd>{t('{s} с', { s: Math.round(report.duration_ms / 1000) })}</dd>
        </dl>
      </div>
      {kbs.length > 0 && (
        <details className="small">
          <summary>{t('Установленные обновления: {n}', { n: kbs.length })}</summary>
          <div className="table-wrap">
            <table className="data">
              <tbody>
                {kbs.map((k) => (
                  <tr key={k.id}><td className="mono">{k.id}</td><td className="nowrap">{fmtDate(k.installed_on || null, lang)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      <MSProducts products={win.products} />
      {(win.features ?? []).length > 0 && (
        <details className="small">
          <summary>{t('Роли и компоненты: {n}', { n: win.features.length })}</summary>
          <div className="tags">{win.features.map((f) => <span key={f} className="tag mono">{f}</span>)}</div>
        </details>
      )}
    </>
  )
}

// вид продукта Microsoft -> название; сопоставляются с MSRC только MS_MATCHED (app/match/msproducts.py)
const MS_KIND_LABEL: Record<string, string> = {
  exchange: 'Exchange Server', sqlserver: 'SQL Server', dotnet: '.NET', aspnetcore: 'ASP.NET Core',
  windowsdesktop: '.NET Windows Desktop', 'dotnet-sdk': '.NET SDK', dotnetfx: '.NET Framework', 'office-c2r': 'Office',
}
const MS_MATCHED = new Set(['exchange', 'sqlserver', 'dotnet', 'aspnetcore', 'dotnet-sdk'])

/** Продукты Microsoft поверх ОС: версия и проверяется ли она по MSRC; не прочитано - «не собрано» с причиной */
function MSProducts({ products }: { products?: MSProduct[] | null }) {
  const { t } = useI18n()
  if (products == null) {
    return <p className="muted small">{t('Продукты Microsoft (Exchange, SQL Server, .NET): агент этой версии их не собирает.')}</p>
  }
  if (products.length === 0) return null
  return (
    <details className="small">
      <summary>{t('Продукты Microsoft: {n}', { n: products.length })}</summary>
      <div className="table-wrap">
        <table className="data">
          <tbody>
            {products.map((p, i) => (
              <tr key={`${p.kind}-${p.instance}-${p.arch}-${p.version}-${i}`}>
                <td>{MS_KIND_LABEL[p.kind] ?? p.kind}{p.instance && <span className="muted"> · {p.instance}</span>}{p.kind === 'dotnetfx' && p.name && <span className="muted"> · {p.name}</span>}</td>
                <td className="mono">{p.version || '—'}{p.arch && <span className="muted"> {p.arch}</span>}</td>
                <td>
                  {p.error ? <span className="pill pill-warn" title={p.error}>{t('не собрано')}</span>
                    : MS_MATCHED.has(p.kind) ? <span className="muted">{t('проверяется по MSRC')}</span>
                      : <span className="muted">{t('только список')}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}

const WIN_INSTALL_LABEL: Record<string, string> = {
  Server: 'Сервер с рабочим столом',
  'Server Core': 'Server Core',
  Client: 'Клиентская Windows',
}

/** Больше пакетов за раз панель не отдает (backend limit le=500): дальше - поиск и тип */
const PACKAGES_MAX = 500

function Packages({ assetId, programs = false }: { assetId: number; programs?: boolean }) {
  const { t } = useI18n()
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [page, setPage] = useState<PackagePage | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [limit, setLimit] = useState(100)
  const [start] = useState(latestOnly)
  useEffect(() => {
    const id = setTimeout(() => {
      const isLatest = start()
      listPackages(assetId, { q, type, limit })
        .then((p) => { if (isLatest()) { setPage(p); setError(null) } })
        .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
    }, 250)
    return () => clearTimeout(id)
  }, [assetId, q, type, limit, start, attempt, t])
  return (
    <>
      <div className="toolbar">
        <input type="search" placeholder={programs ? t('Поиск программы') : t('Поиск пакета')} value={q}
          aria-label={programs ? t('Поиск программы') : t('Поиск пакета')}
          onChange={(e) => { setQ(e.target.value); setLimit(100) }} />
        <select value={type} aria-label={t('Тип')} onChange={(e) => { setType(e.target.value); setLimit(100) }}>
          <option value="">{t('Все типы')}</option>
          {page && Object.entries(page.types).sort((a, b) => b[1] - a[1]).map(([k, n]) => (
            <option key={k} value={k}>{k} ({n})</option>
          ))}
        </select>
        {page && <span className="muted small">{t('Найдено: {n}', { n: page.total })}</span>}
      </div>
      {error && page !== null && <p role="alert" className="form-error">{error}</p>}
      {page === null ? (error ? <LoadFailed error={error} onRetry={() => setAttempt((n) => n + 1)} />
        : <p className="muted">{t('Загрузка…')}</p>) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>{programs ? t('Программа') : t('Пакет')}</th><th>{t('Версия')}</th><th>{t('Тип')}</th>
                <th>{programs ? t('Издатель') : t('Исходный пакет / путь')}</th></tr>
            </thead>
            <tbody>
              {page.items.map((p, i) => (
                <tr key={`${p.type}:${p.name}:${p.version}:${i}`}>
                  <td className="mono">{p.name}</td>
                  <td className="mono small break">{p.version}</td>
                  <td className="small">{p.type}{p.arch && <span className="muted"> · {p.arch}</span>}</td>
                  <td className="small muted mono break">{p.source ? `${p.source}${p.source_version && p.source_version !== p.version ? ` ${p.source_version}` : ''}` : p.location}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {page && page.items.length < page.total && (limit < PACKAGES_MAX ? (
        <div className="actions"><button className="ghost" onClick={() => setLimit((n) => Math.min(PACKAGES_MAX, n + 200))}>{t('Показать еще')}</button></div>
      ) : (
        <p className="muted small">{t('Показано {n} из {m}, уточните фильтр.', { n: page.items.length, m: page.total })}</p>
      ))}
    </>
  )
}

function Ports({ report }: { report: HostReport }) {
  const { t } = useI18n()
  const all = (a: string) => a === '0.0.0.0' || a === '::'
  if (report.listening.length === 0) return <p className="muted">{t('Слушающих портов нет')}</p>
  return (
    <div className="table-wrap">
      <table className="data">
        <thead><tr><th>{t('Порт')}</th><th>{t('Адрес')}</th><th>{t('Процесс')}</th><th>{t('Пользователь')}</th></tr></thead>
        <tbody>
          {report.listening.map((l) => (
            <tr key={`${l.proto}${l.address}${l.port}`}>
              <td className="mono">{l.proto}/{l.port}</td>
              <td className="mono">
                {l.address}{' '}
                {all(l.address) && <span className="pill pill-warn">{t('все интерфейсы')}</span>}
                {(l.address.startsWith('127.') || l.address === '::1') && <span className="pill">{t('только локально')}</span>}
              </td>
              <td className="mono small">{l.process || '—'}{l.pid ? <span className="muted"> ({l.pid})</span> : null}</td>
              <td className="small">{l.user || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const SENSITIVE = ['/', '/etc', '/root', '/proc', '/sys', '/dev', '/boot', '/var/lib/docker', '/var/run', '/run']

export function Containers({ report }: { report: HostReport }) {
  const { t, lang } = useI18n()
  const d = report.docker
  const containers = d.containers ?? []
  const images = d.images ?? []
  const fwActive = report.firewall.active
  const sock = (m: { source: string }) => /\/docker\.sock$|containerd\.sock$/.test(m.source)
  return (
    <>
      {/* без Docker (сервер Kubernetes на containerd) - только образы */}
      {d.present && (<>
      <dl className="kv">
        <dt>Docker</dt><dd>{d.version || '—'}{d.daemon?.rootless && <> · rootless</>}</dd>
        {d.daemon && (<>
          <dt>{t('Демон')}</dt>
          <dd className="small">
            {d.daemon.storage_driver} · cgroup v{d.daemon.cgroup_version || '?'}
            {d.daemon.userns_remap && <> · userns-remap</>}
            {d.daemon.live_restore && <> · live-restore</>}
            {d.daemon.tcp_hosts.length > 0 && <> <span className={d.daemon.tls_verify ? 'pill' : 'pill pill-danger'}>TCP {d.daemon.tcp_hosts.join(', ')}</span></>}
            {d.daemon.insecure_registries.length > 0 && <> <span className="pill pill-warn">{t('реестры без TLS')}: {d.daemon.insecure_registries.join(', ')}</span></>}
          </dd>
          <dt>{t('Защита')}</dt><dd className="small mono break">{d.daemon.security_options.join(', ') || '—'}</dd>
        </>)}
      </dl>
      {containers.length === 0 ? <p className="muted">{t('Контейнеров нет')}</p> : (
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{t('Контейнер')}</th><th>{t('Образ')}</th><th>{t('Порты')}</th><th>{t('Риски')}</th></tr></thead>
            <tbody>
              {containers.map((c) => {
                const risky = c.mounts.filter((m) => sock(m) || SENSITIVE.includes(m.source))
                const hostNet = c.network_mode === 'host'
                return (
                  <tr key={c.id || c.name}>
                    <td>
                      <span className="mono">{c.name}</span>
                      <div className="muted small">{c.state}{c.compose_project && <> · compose {c.compose_project}</>}</div>
                    </td>
                    <td className="mono small break">{c.image}</td>
                    <td className="mono small">
                      {hostNet ? <span className="muted">{t('сеть хоста')}</span> : c.ports.length === 0 ? '—' : c.ports.map((p) => {
                        const open = p.host_ip === '' || p.host_ip === '0.0.0.0' || p.host_ip === '::'
                        return (
                          <div key={`${p.host_ip}:${p.host_port}/${p.proto}`}>
                            {p.host_ip || '0.0.0.0'}:{p.host_port} → {p.container_port}/{p.proto}
                            {open && fwActive && <> <span className="pill pill-warn">{t('в обход фаервола')}</span></>}
                          </div>
                        )
                      })}
                    </td>
                    <td className="small">
                      {c.privileged && <span className="pill pill-danger">privileged</span>}{' '}
                      {risky.map((m) => <span key={m.source} className={sock(m) ? 'pill pill-danger' : 'pill pill-warn'}>{m.source}{m.rw ? '' : ':ro'}</span>)}{' '}
                      {c.pid_mode === 'host' && <span className="pill pill-warn">pid=host</span>}{' '}
                      {hostNet && <span className="pill">net=host</span>}{' '}
                      {c.cap_add.length > 0 && <span className="pill">+{c.cap_add.join(', ')}</span>}{' '}
                      {c.security_opt.some((o) => o.includes('unconfined')) && <span className="pill pill-warn">unconfined</span>}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      </>)}
      {images.length > 0 && (<>
        <h4>{t('Образы с SBOM')}</h4>
        <p className="muted small">{t('Состав образов собирается с файловой системы запущенных контейнеров; уязвимости пакетов в образах показаны в блоке «Уязвимости пакетов».')}</p>
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{t('Образ')}</th><th>{t('Компонентов')}</th><th>{t('Контейнеры')}</th></tr></thead>
            <tbody>
              {images.map((i) => (
                <tr key={i.image_id || i.image}>
                  <td className="mono small break">
                    {i.image}{i.runtime === 'containerd' && <> <span className="pill">k8s</span></>}
                  </td>
                  <td className="small">
                    {i.stats?.queued
                      ? (
                        <>
                          <span className="pill pill-muted" title={t('За один сбор агент строит SBOM ограниченного числа образов, остальные - в следующих сборах')}>
                            {t('в очереди')}
                          </span>
                          <div className="muted">{t('SBOM построится в следующих сборах')}</div>
                        </>
                      )
                      : i.stats?.error ? <span className="form-error">{i.stats.error}</span> : i.stats?.components ?? '—'}
                    {i.sbom_cached && (
                      <div className="muted">
                        {i.sbom_at ? t('SBOM от {date}', { date: fmtDate(i.sbom_at, lang) }) : t('SBOM - при следующем сборе')}
                      </div>
                    )}
                  </td>
                  <td className="small mono">{i.containers.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </>)}
    </>
  )
}

// Настройки sshd, которые показываем первыми, и «опасные» значения
const SSH_KEYS: [string, (v: string) => boolean][] = [
  ['permitrootlogin', (v) => v === 'yes'],
  ['passwordauthentication', (v) => v === 'yes'],
  ['kbdinteractiveauthentication', (v) => v === 'yes'],
  ['permitemptypasswords', (v) => v === 'yes'],
  ['pubkeyauthentication', (v) => v === 'no'],
  ['port', () => false],
  ['maxauthtries', (v) => Number(v) > 6],
  ['x11forwarding', (v) => v === 'yes'],
  ['allowtcpforwarding', () => false],
  ['permittunnel', (v) => v !== 'no'],
  ['allowusers', () => false],
  ['allowgroups', () => false],
  ['loglevel', () => false],
]

function Access({ report }: { report: HostReport }) {
  const { t } = useI18n()
  const u = report.users
  const login = u.accounts.filter((a) => a.login)
  return (
    <>
      <h4>SSH {report.ssh.version && <span className="muted small">{report.ssh.version}</span>}</h4>
      {report.ssh.error && <p className="form-error small">{report.ssh.error}</p>}
      {report.ssh.config && Object.keys(report.ssh.config).length > 0 ? (
        <dl className="kv">
          {SSH_KEYS.filter(([k]) => report.ssh.config[k] !== undefined).map(([k, bad]) => (
            <div key={k} style={{ display: 'contents' }}>
              <dt className="mono">{k}</dt>
              <dd className="mono">{report.ssh.config[k]} {bad(report.ssh.config[k].toLowerCase()) && <span className="pill pill-warn">{t('стоит проверить')}</span>}</dd>
            </div>
          ))}
        </dl>
      ) : <p className="muted">{t('sshd не найден или настройки не прочитаны')}</p>}

      <h4>{t('Учетки со входом')}</h4>
      <div className="table-wrap">
        <table className="data">
          <thead><tr><th>{t('Пользователь')}</th><th>UID</th><th>Shell</th><th>{t('Пароль')}</th></tr></thead>
          <tbody>
            {login.map((a) => (
              <tr key={a.name}>
                <td className="mono">{a.name} {a.uid === 0 && a.name !== 'root' && <span className="pill pill-danger">UID 0</span>}</td>
                <td className="mono">{a.uid}</td>
                <td className="mono small">{a.shell}</td>
                <td>{a.password === 'empty' ? <span className="pill pill-danger">{t('пустой')}</span> : t(PASSWORD_LABEL[a.password] ?? a.password)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h4>{t('sudo без пароля')}</h4>
      {u.sudo_nopasswd.length === 0 ? <p className="muted">{t('Нет')}</p> : (
        <ul className="small">{u.sudo_nopasswd.map((s) => <li key={s.file + s.rule}><span className="mono break">{s.rule}</span> <span className="muted">{s.file}</span></li>)}</ul>
      )}

      <h4>{t('Привилегированные группы')}</h4>
      <dl className="kv">
        {Object.entries(u.privileged_groups).filter(([, m]) => m.length > 0).map(([g, m]) => (
          <div key={g} style={{ display: 'contents' }}><dt className="mono">{g}</dt><dd className="mono">{m.join(', ')}</dd></div>
        ))}
      </dl>
      {Object.values(u.privileged_groups).every((m) => m.length === 0) && <p className="muted">{t('Дополнительных участников нет')}</p>}

      <h4>{t('Ключи SSH (authorized_keys)')}</h4>
      <p className="muted small">{t('Только отпечатки: сами ключи коллектор не передает.')}</p>
      {u.authorized_keys.length === 0 ? <p className="muted">{t('Нет')}</p> : (
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{t('Пользователь')}</th><th>{t('Отпечаток')}</th><th>{t('Комментарий')}</th><th>{t('Ограничения')}</th></tr></thead>
            <tbody>
              {u.authorized_keys.map((k, i) => (
                <tr key={k.fingerprint + i}>
                  <td className="mono">{k.user}</td>
                  <td className="mono small break">{k.type} {k.fingerprint}</td>
                  <td className="small">{k.comment}</td>
                  <td className="small mono">{k.options?.length ? k.options.join(', ') : <span className="muted">{t('нет')}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

const PASSWORD_LABEL: Record<string, string> = {
  set: 'задан',
  locked: 'заблокирован',
  none: 'нет',
  unknown: 'неизвестно',
}

function Kernel({ report }: { report: HostReport }) {
  const { t } = useI18n()
  const h = report.host
  const vulns = Object.entries(h.cpu_vulnerabilities).sort(([a], [b]) => a.localeCompare(b))
  return (
    <>
      <h4>{t('Уязвимости процессора')}</h4>
      <div className="table-wrap">
        <table className="data">
          <tbody>
            {vulns.map(([k, v]) => (
              <tr key={k}>
                <td className="mono small">{k}</td>
                <td className="small">{v.toLowerCase().startsWith('vulnerable') ? <span className="pill pill-warn">{v}</span> : <span className={v === 'Not affected' ? 'muted' : ''}>{v}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <h4>{t('Параметры ядра')}</h4>
      <dl className="kv">
        {Object.entries(h.sysctl).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => (
          <div key={k} style={{ display: 'contents' }}><dt className="mono small">{k}</dt><dd className="mono small">{v}</dd></div>
        ))}
      </dl>
      <h4>{t('Точки монтирования')}</h4>
      <dl className="kv">
        {h.mounts.map((m) => (
          <div key={m.path} style={{ display: 'contents' }}><dt className="mono small">{m.path}</dt><dd className="mono small break">{m.fstype} · {m.options}</dd></div>
        ))}
      </dl>
      <p className="muted small">{t('Установленные ядра')}: <span className="mono">{(h.kernel.installed ?? []).join(', ') || '—'}</span></p>
    </>
  )
}
