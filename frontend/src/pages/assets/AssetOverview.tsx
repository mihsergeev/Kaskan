import { useEffect, useState } from 'react'
import {
  hardeningCatalog,
  listAlerts,
  type AlertRow,
  type Asset,
  type AssetExposure,
  type AssetHardening,
  type AssetTasks,
  type HardeningCatalog,
  type HostConnection,
  type HostState,
  type JobKind,
  type Schedule,
} from '../../api'
import { agoText, fmtDate, fmtDay } from '../../format'
import { useI18n } from '../../i18n'
import { lookup } from '../../apiShape'
import { JOB_KIND_LABEL, MODE_LABEL, PROFILE_LABEL } from '../../labels'
import { GradeHex } from '../../glyphs'
import { CritPill } from '../../ui'
import { gradeClass } from './HardeningCard'
import { intervalText } from './HostPanel'
import { CATEGORY_LABEL } from './AssetTasks'
import { connStateView } from './collectorState'
import { HARDENING_HINT } from './assetCounts'
import { openCount, unconfirmed } from './exposureView'
import type { AgentNeed } from './agentNeed'
import { PanelComponentsTile } from './SelfCheck'
import { HelpLink } from '../../help/HelpLink'

export { ExposureCard } from './ExposureCard'

const MONTH_MS = 30 * 86_400_000

/** Тон оценки для цвета: A-B хорошо, C средне, D-E плохо. */
function tone(grade: string): string {
  if (grade === 'A' || grade === 'B') return 'good'
  return grade === 'C' ? 'mid' : grade ? 'bad' : ''
}

/** Балл месяц назад: последняя точка истории не позже чем 30 дней назад. */
export function scoreMonthAgo(h: AssetHardening | null): number | null {
  if (!h) return null
  const edge = Date.now() - MONTH_MS
  const old = h.history.filter((p) => p.score !== null && Date.parse(p.at) <= edge)
  return old.length ? old[old.length - 1].score : null
}

/** Ближайший запуск включенного расписания. */
export function nextScheduled(rows: Schedule[]): string | null {
  const next = rows.filter((s) => s.enabled).map((s) => s.next_run_at).sort()
  return next[0] ?? null
}

/** Действующее подключение коллектора и когда ждать следующий отчет. */
export function activeCollector(conns: HostConnection[]): { conn: HostConnection; next: string | null } | null {
  const conn = conns.find((c) => c.status === 'active')
  if (!conn) return null
  const next = conn.mode !== 'once' && conn.last_report_at
    ? new Date(Date.parse(conn.last_report_at) + conn.interval_minutes * 60_000).toISOString()
    : null
  return { conn, next }
}

/** Полоса из шести цифр под шапкой карточки. */
export function StatStrip({ asset, tasks, hardening, exposure, conns, schedules, agent = 'na', onConnect }: {
  asset: Asset
  tasks: AssetTasks | null
  hardening: AssetHardening | null | undefined
  exposure: AssetExposure | null
  conns: HostConnection[]
  schedules: Schedule[]
  /** нужен ли серверу агент (agentNeed.ts): без данных изнутри плитка «Данные» зовет подключить */
  agent?: AgentNeed
  /** открыть мастер агента; нет - у пользователя нет прав подключать */
  onConnect?: () => void
}) {
  const { t, lang } = useI18n()
  const s = tasks?.stats
  const host = asset.kind === 'host'
  const before = scoreMonthAgo(hardening ?? null)
  const collector = activeCollector(conns)
  const next = nextScheduled(schedules)
  const scoreClass = hardening?.grade ? `strip-${tone(hardening.grade)}` : undefined
  // агент на связи или молчит: без этой строки зависший агент выглядит как обычный «4 ч назад»
  const view = collector && collector.conn.mode !== 'once' ? connStateView(collector.conn, t, lang) : null
  // объект самой панели: оценки и открытых наружу служб у него не бывает, вместо них - компоненты
  const panel = asset.system === 'panel'
  const listening = exposure ? exposure.ports.filter(unconfirmed).length : 0
  return (
    <section className={panel ? 'asset-strip strip-5' : 'asset-strip'} aria-label={t('Состояние')}>
      {/* балл защищенности настроек (CIS), а не уязвимости: они - в «Срочно», «Важно» и «Пакеты к обновлению» */}
      {!panel && <div title={t(HARDENING_HINT)}>
        <span className="strip-label">{t('Настройки')}</span>
        {hardening?.score != null ? (
          <b className={`strip-grade ${scoreClass ?? ''}`}>
            <GradeHex grade={hardening.grade} score={hardening.score} size={24} />{hardening.score}
          </b>
        ) : <b>—</b>}
        <span className="strip-note">
          {hardening?.score == null ? t('Без оценки')
            : before !== null ? t('было {n} месяц назад', { n: before }) : t('балл защищенности, не уязвимости')}
        </span>
      </div>}
      <div>
        <span className="strip-label">{t('Срочно')}</span>
        <b className={s && s.urgent > 0 ? 'strip-bad' : undefined}>{s ? s.urgent : '—'}</b>
        <span className="strip-note">{s?.urgent_due ? t('до {date}', { date: fmtDay(s.urgent_due, lang) }) : t('критичные и P1')}</span>
      </div>
      <div>
        <span className="strip-label">{t('Важно')}</span>
        <b className={s && s.important > 0 ? 'strip-mid' : undefined}>{s ? s.important : '—'}</b>
        <span className="strip-note">{s?.important_due ? t('до {date}', { date: fmtDay(s.important_due, lang) }) : t('высокие и P2')}</span>
      </div>
      {host ? (
        <div>
          <span className="strip-label">{t('Пакеты к обновлению')}</span>
          <b>{s ? s.packages : '—'}</b>
          <span className="strip-note">{s && (s.packages_p1 || s.packages_p2) ? t('P1: {a} · P2: {b}', { a: s.packages_p1, b: s.packages_p2 }) : t('срочных нет')}</span>
        </div>
      ) : (
        <div>
          <span className="strip-label">{t('Открытые находки')}</span>
          <b>{s ? s.findings : '—'}</b>
          <span className="strip-note">{tasks?.muted ? t('скрыто порогом: {n}', { n: tasks.muted }) : t('все видимые')}</span>
        </div>
      )}
      {panel ? <PanelComponentsTile assetId={asset.id} /> : <div>
        <span className="strip-label">{t('Открыто наружу')}</span>
        {/* без подтверждения снаружи (за NAT, снаружи не проверялось) службы на всех интерфейсах не считаются */}
        <b>{exposure && exposure.source ? openCount(exposure.ports) : '—'}</b>
        <span className={exposure && exposure.extra > 0 ? 'strip-note strip-bad' : 'strip-note'}>
          {!exposure || !exposure.source ? t('скана портов не было')
            : exposure.extra > 0 ? t('лишних: {n}', { n: exposure.extra })
              : exposure.place === 'nat' ? t('сервер за NAT, снаружи не известно')
                : listening > 0 ? t('слушают на всех интерфейсах: {n}', { n: listening })
                  : exposure.source === 'host' ? t('по данным сервера') : t('лишних нет')}
        </span>
      </div>}
      <div>
        <span className="strip-label">{t('Данные')}</span>
        {collector ? <>
          <b className="strip-small">{t(MODE_LABEL[collector.conn.mode] ?? collector.conn.mode)} · {agoText(collector.conn.last_report_at, t)}</b>
          <span className="strip-note">{collector.next ? t('следующий сбор {date}', { date: fmtDate(collector.next, lang) }) : t('разовый сбор')}</span>
          {view?.text && <span className={`strip-note strip-state tone-${view.tone}`} title={view.hint || undefined}>
            <i className="state-dot" aria-hidden="true" />{view.text}
          </span>}
        </> : <>
          <b className="strip-small">{asset.last_job_at ? t('скан · {ago}', { ago: agoText(asset.last_job_at, t) }) : t('нет данных')}</b>
          <span className="strip-note">{next ? t('следующий {date}', { date: fmtDate(next, lang) }) : t('без расписания')}</span>
          {agent === 'none' && <span className="strip-note strip-agent">
            {t('агент не подключен')}
            {onConnect && <> · <button type="button" className="link" onClick={onConnect}>{t('подключить')}</button></>}
          </span>}
          {agent === 'pending' && <span className="strip-note strip-agent">{t('ждем агента')}</span>}
        </>}
      </div>
    </section>
  )
}

/** «Сведения»: кто отвечает, критичность, группа, теги, железо из снимка. */
export function InfoCard({ asset, group, state, canEdit, onEdit }: {
  asset: Asset
  group: string | undefined
  state: HostState | null
  canEdit: boolean
  onEdit: () => void
}) {
  const { t, lang } = useI18n()
  const h = state?.report.host
  const containers = state?.report.docker.present ? (state.report.docker.containers ?? []).length : null
  return (
    <div className="card">
      <h3>{t('Сведения')}</h3>
      <dl className="kv asset-facts">
        <dt>{t('Критичность')}</dt><dd><CritPill value={asset.criticality} /></dd>
        <dt>{t('Ответственный')}</dt><dd>{asset.owner || '—'}</dd>
        <dt>{t('Группа')}</dt><dd>{group || '—'}</dd>
        <dt>{t('Теги')}</dt>
        <dd>{asset.tags.length ? <span className="tags">{asset.tags.map((x) => <span key={x} className="tag">{x}</span>)}</span> : '—'}</dd>
        {h && <>
          <dt>{t('Железо')}</dt>
          <dd>{[h.cpu?.cores ? t('ядер: {n}', { n: h.cpu.cores }) : '', h.memory_total_mb ? (h.memory_total_mb / 1024).toFixed(1) + ' ' + t('ГБ') : '',
            h.virtualization, h.arch].filter(Boolean).join(' · ') || '—'}</dd>
          <dt>{t('Пакеты')}</dt>
          <dd>{state.snapshot.package_count}{containers !== null && <> · {t('контейнеров: {n}', { n: containers })}</>}</dd>
        </>}
        <dt>{t('Добавил')}</dt><dd>{asset.created_by} · {fmtDay(asset.created_at, lang)}</dd>
      </dl>
      {asset.notes && <p className="notes break">{asset.notes}</p>}
      {canEdit && <div className="actions"><button className="ghost small-btn" onClick={onEdit}>{t('Изменить')}</button></div>}
    </div>
  )
}

/** «Сбор данных» для сайта, подсети и кластера: последний скан и расписание. */
export function ScanDataCard({ asset, exposure, schedules, onSettings }: {
  asset: Asset
  exposure: AssetExposure | null
  schedules: Schedule[]
  onSettings: () => void
}) {
  const { t, lang } = useI18n()
  const active = schedules.filter((s) => s.enabled)
  return (
    <div className="card">
      <h3>{t('Сбор данных')}<HelpLink section="schedules" name={t('Сбор данных')} /></h3>
      <dl className="kv asset-facts">
        <ScanRows asset={asset} exposure={exposure} />
        <dt>{t('Расписание')}</dt>
        <dd>{active.length === 0 ? t('нет') : active.map((s) => (
          <div key={s.id}>{t(JOB_KIND_LABEL[s.kind as JobKind] ?? s.kind)} · {intervalText(s.interval_minutes, t)}
            <span className="muted small"> · {t('следующий {date}', { date: fmtDate(s.next_run_at, lang) })}</span></div>
        ))}</dd>
      </dl>
      <div className="actions"><button className="ghost" onClick={onSettings}>{t('Настроить')}</button></div>
    </div>
  )
}

/** Строки «Последняя проверка» и «Скан снаружи» для сводок сбора данных. */
export function ScanRows({ asset, exposure }: { asset: Asset; exposure: AssetExposure | null }) {
  const { t, lang } = useI18n()
  return <>
    <dt>{t('Последняя проверка')}</dt>
    <dd>{asset.last_job_at ? <>{fmtDate(asset.last_job_at, lang)} <span className="muted small">· {agoText(asset.last_job_at, t)}</span></> : '—'}</dd>
    <dt>{t('Скан снаружи')}</dt>
    <dd>{exposure?.at ? <>{fmtDate(exposure.at, lang)}{exposure.profile && <span className="muted small"> · {t(PROFILE_LABEL[exposure.profile])}</span>}</> : t('не было')}</dd>
  </>
}

/** Последние события объекта. */
export function RecentEvents({ assetId, refresh, onAll }: { assetId: number; refresh: number; onAll: () => void }) {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<AlertRow[] | null>(null)
  useEffect(() => {
    let live = true
    listAlerts({ asset_id: assetId, limit: 5 }).then((r) => { if (live) setRows(r) }).catch(() => { if (live) setRows([]) })
    return () => { live = false }
  }, [assetId, refresh])
  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Последние события')}</h3>
        <button type="button" className="link small" onClick={onAll}>{t('все события')}</button>
      </div>
      {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? <p className="muted">{t('Событий пока нет.')}</p> : (
        <ul className="event-list">
          {rows.map((a) => (
            <li key={a.id} className="small">
              <span className="muted nowrap">{fmtDay(a.created_at, lang)}</span>{' '}
              {a.link ? <a href={a.link} className="break">{lang === 'ru' ? a.text_ru : a.text_en}</a>
                : <span className="break">{lang === 'ru' ? a.text_ru : a.text_en}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/** Оценка по разделам: баллы защищенности по категориям, без оценки - задачи по разделам. */
export function ScoreCard({ hardening, tasks }: { hardening: AssetHardening | null | undefined; tasks: AssetTasks | null }) {
  const { t, lang } = useI18n()
  const [cat, setCat] = useState<HardeningCatalog | null>(null)
  useEffect(() => {
    if (hardening) hardeningCatalog().then(setCat).catch(() => {})
  }, [hardening])
  if (hardening && hardening.score != null) {
    const title = new Map((cat?.categories ?? []).map((c) => [c.id, c.title[lang]]))
    return (
      <div className="card">
        <div className="card-head">
          <h3 title={t(HARDENING_HINT)}>{t('Настройки')}</h3>
          <span className={gradeClass(hardening.grade)}>{hardening.grade} {hardening.score}</span>
        </div>
        <div className="score-bars">
          {hardening.categories.filter((c) => c.score !== null).map((c) => (
            <div key={c.id} className="score-row">
              <span className="break">{title.get(c.id) ?? c.id}</span>
              <span className="score-bar"><i className={`bar-${tone(c.grade)}`} style={{ width: `${c.score}%` }} /></span>
              <span className="mono">{c.score}</span>
            </div>
          ))}
        </div>
      </div>
    )
  }
  const counts = new Map<string, number>()
  for (const task of tasks?.tasks ?? []) counts.set(task.category, (counts.get(task.category) ?? 0) + 1)
  return (
    <div className="card">
      <h3>{t('Задачи по разделам')}</h3>
      {counts.size === 0 ? <p className="muted">{t('Задач нет')}</p> : (
        <dl className="kv asset-facts">
          {[...counts].map(([k, n]) => <div key={k} style={{ display: 'contents' }}>
            <dt>{t(lookup(CATEGORY_LABEL, k, k))}</dt><dd>{n}</dd>
          </div>)}
        </dl>
      )}
    </div>
  )
}
