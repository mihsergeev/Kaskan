import { Suspense, useEffect, useState } from 'react'
import { HelpLink } from '../help/HelpLink'
import {
  ApiError, findingSummary, hardeningSummary, listAssets, listFindings, listGroups, overviewTrends, overviewVulns,
  queueState, reportPreview, vulnStats,
  type Asset, type Finding, type FindingSummary, type Group, type HardeningSummaryRow, type Me, type QueueState,
  type ReportPreview, type Trends, type VulnOverview, type VulnStats,
} from '../api'
import { VulnPicture } from './VulnPicture'
import { TaskChip } from './assets/taskChip'
import { SILENT_STATES, shortStateText } from './assets/collectorState'
import { engineIssue, errorsLine, errorsTitle, incompleteAssets } from './assets/matchIssue'
import { OverviewHero } from './OverviewHero'
import { EmptyState } from '../illustrations'
import { fmtDate, fmtDay } from '../format'
import { useI18n } from '../i18n'
import { Icon, IconChip, type IconName, type Tone } from '../icons'
import { lazyPage } from '../lazyPage'
import { useUiMode } from '../uiMode'
import { overdueSplit } from './overdueTile'

// форма добавления нужна только по кнопке «+ Объект»: своим чанком, не в коде главной
const AssetForm = lazyPage(() => import('./assets/AssetForm').then((m) => m.AssetForm))

/** Сколько серверов с молчащим агентом назвать поименно. */
const AGENTS_SHOWN = 3

/** Без ответа API обзор не показывает пустую картину, а повторяет запрос через это время. */
const RETRY_MS = 10_000

/** API не отвечает (нет сети, панель перезапускается, 5xx), а не отказал в доступе. */
function unreachable(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 0 || err.status >= 500)
}

/** Мини-график на плитке. Без данных - ровная линия. */
function Sparkline({ values, color }: { values: number[]; color: string }) {
  const max = Math.max(1, ...values)
  const step = values.length > 1 ? 84 / (values.length - 1) : 84
  const points = values.map((v, i) => `${(i * step).toFixed(1)},${(25 - (v / max) * 22).toFixed(1)}`).join(' ')
  return (
    <svg className="spark" width="84" height="28" viewBox="0 0 84 28" aria-hidden="true">
      <polyline points={points} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  )
}

function gradeOf(score: number): string {
  return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'E'
}

function ago(iso: string | null, t: ReturnType<typeof useI18n>['t']): string {
  if (!iso) return t('сканов еще не было')
  const min = Math.round((Date.now() - new Date(iso).getTime()) / 60000)
  if (min < 1) return t('последний скан только что')
  if (min < 60) return t('последний скан {n} мин назад', { n: min })
  if (min < 48 * 60) return t('последний скан {n} ч назад', { n: Math.round(min / 60) })
  return t('последний скан {n} дн. назад', { n: Math.round(min / 1440) })
}

function dueText(f: Finding, t: ReturnType<typeof useI18n>['t']): [string, boolean] {
  if (!f.due_at) return ['—', false]
  const days = Math.ceil((new Date(f.due_at).getTime() - Date.now()) / 86400000)
  if (days < 0) return [t('просрочено'), true]
  if (days === 0) return [t('сегодня'), true]
  return [t('{n} дн.', { n: days }), days <= 2]
}

export function OverviewPage({ me, onGo }: { me: Me; onGo: (view: string, id?: number) => void }) {
  const { t, lang } = useI18n()
  // простой вид: герой, «Что сделать» (срочно и важно), четыре плитки и риск по объектам простыми словами
  const { simple } = useUiMode()
  const [assets, setAssets] = useState<Asset[] | null>(null)
  const [adding, setAdding] = useState(false)
  const [groups, setGroups] = useState<Group[]>([])
  const canAdd = me.role !== 'viewer'
  const [queue, setQueue] = useState<QueueState | null>(null)
  const [fs, setFs] = useState<FindingSummary | null>(null)
  const [vs, setVs] = useState<VulnStats | null>(null)
  const [hard, setHard] = useState<HardeningSummaryRow[] | null>(null)
  const [trends, setTrends] = useState<Trends | null>(null)
  // общая картина уязвимостей: счетчики и «что обновить» по всем объектам
  const [vulns, setVulns] = useState<VulnOverview | null>(null)
  const [urgent, setUrgent] = useState<Finding[]>([])
  // первая страница отчета: вердикт, оценка, срочное и задачи для героя и «Что сделать»
  const [preview, setPreview] = useState<ReportPreview | null>(null)
  const [previewFailed, setPreviewFailed] = useState(false)
  // сбой загрузки: показываем ошибку вместо нулей и повторяем, пока API не ответит
  const [offline, setOffline] = useState(false)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let current = true
    if (adding) {
      listGroups().then((rows) => { if (current) setGroups(rows) }).catch(() => {})
    } else {
      listAssets().then((rows) => { if (current) setAssets(rows) }).catch((err) => { if (current && unreachable(err)) setOffline(true) })
    }
    return () => { current = false }
  }, [adding, attempt])

  useEffect(() => {
    const req = new AbortController()
    const ok = <T,>(set: (v: T) => void) => (v: T) => { if (!req.signal.aborted) set(v) }
    const fail = (err: unknown) => { if (!req.signal.aborted && unreachable(err)) setOffline(true) }
    queueState().then(ok(setQueue)).catch(fail)
    findingSummary().then(ok(setFs)).catch(fail)
    vulnStats(req.signal).then(ok(setVs)).catch(fail)
    hardeningSummary().then(ok(setHard)).catch(fail)
    overviewTrends(14).then(ok(setTrends)).catch(fail)
    listFindings({ kind: 'packages', status: 'open', sort: 'priority', limit: 6 }).then(ok(setUrgent)).catch(fail)
    return () => req.abort()
  }, [attempt])

  // «Что сделать» приходит с названиями на языке интерфейса
  useEffect(() => {
    const req = new AbortController()
    overviewVulns(lang, req.signal).then((v) => { if (!req.signal.aborted) setVulns(v) })
      .catch((err) => { if (!req.signal.aborted && unreachable(err)) setOffline(true) })
    return () => req.abort()
  }, [attempt, lang])

  useEffect(() => {
    let current = true
    setPreviewFailed(false)
    reportPreview('all', null, lang).then((p) => { if (current) setPreview(p) }).catch((err) => {
      if (!current) return
      if (unreachable(err)) setOffline(true)
      else setPreviewFailed(true)
    })
    return () => { current = false }
  }, [attempt, lang])

  const retry = () => {
    setOffline(false)
    setAttempt((n) => n + 1)
  }

  useEffect(() => {
    if (!offline) return
    const id = window.setTimeout(retry, RETRY_MS)
    return () => window.clearTimeout(id)
  }, [offline])

  const last = (xs?: number[]) => (xs && xs.length ? xs[xs.length - 1] : 0)
  const scored = (hard ?? []).filter((h) => h.score !== null)
  const avg = scored.length ? Math.round(scored.reduce((a, h) => a + (h.score ?? 0), 0) / scored.length) : null
  const lastScan = assets?.reduce<string | null>((m, a) => (a.last_job_at && (!m || a.last_job_at > m) ? a.last_job_at : m), null) ?? null
  const failed = assets?.filter((a) => a.last_job_status === 'failed').length ?? 0
  // агенты, которые не выходят на связь или не прислали отчет после команды собирать
  const silent = (assets ?? []).filter((a) => a.facts?.collector_state?.mode === 'agent'
    && SILENT_STATES.includes(a.facts.collector_state.code))
  // сопоставление неполное: движок падает на сервере, находки там не закрываются сами
  const incomplete = incompleteAssets(assets ?? [])

  type Tile = {
    label: string; value: string | number; spark?: number[]; color: string; note: string; tone: string; go: string
    icon: IconName; chip: Tone
  }
  const newUrgent = last(trends?.new_urgent)
  // «Срочно» - как плитка карточки объекта и герой: открытые видимые находки (критичные и P1)
  // по первой странице отчета, рядом - сколько задач они составляют
  const urgentNote = !preview ? ''
    : preview.urgent === 0 ? t('критичные и P1')
      : [t('задач: {n}', { n: preview.urgent_tasks }), newUrgent ? t('+{n} за сутки', { n: newUrgent }) : ''].filter(Boolean).join(' · ')
  const newHigh = last(trends?.new_findings_high)
  // критичные и высокие находки сканов складываются в задачи к исправлению видов «настройка» и «служба»
  // («По объектам» общей картины, vuln_overview.asset_matrix); старый API без by_asset - без числа задач
  const highTasks = vulns?.by_asset
    ? vulns.by_asset.reduce((n, a) => n + (a.kinds.rule?.n ?? 0) + (a.kinds.svc?.n ?? 0), 0) : null
  const highNote = !trends ? ''
    : [fs && highTasks !== null && fs.open.critical + fs.open.high > 0 ? t('задач: {n}', { n: highTasks }) : '',
      newHigh ? t('+{n} за сутки', { n: newHigh }) : t('новых нет')].filter(Boolean).join(' · ')
  // просроченные уязвимости пакетов - в каких задачах к исправлению они лежат (обычно одна «Обновить пакеты ОС»
  // на объект); старый API без overdue_tasks - как раньше
  // число - как в заголовке героя (все просроченные находки отчета), в подписи - пакеты и сканы (overdueTile.ts)
  const od = overdueSplit(preview?.overdue, fs?.packages_overdue)
  const overdueNote = !fs && !preview ? ''
    : !od.value ? t('все в срок')
      : preview
        ? [od.packages ? t('пакеты: {n}', { n: od.packages }) : '', od.scans ? t('сканы: {n}', { n: od.scans }) : '']
          .filter(Boolean).join(' · ')
        : typeof vulns?.overdue_tasks === 'number'
          ? [t('задач: {n}', { n: vulns.overdue_tasks }), t('срок исправления вышел')].join(' · ')
          : t('срок исправления вышел')
  const tiles: Tile[] = [
    { label: 'Объекты', value: assets?.length ?? '—', spark: trends?.assets, color: 'var(--accent)', go: 'assets',
      icon: 'server', chip: 'info',
      note: !assets ? '' : failed ? t('проверок с ошибкой: {n}', { n: failed }) : t('без ошибок проверки'), tone: failed ? 'warn' : 'muted' },
    { label: 'Срочно', value: preview ? preview.urgent : '—', spark: trends?.new_urgent, color: 'var(--sev-critical)', go: 'reports',
      icon: 'alert', chip: 'danger', note: urgentNote, tone: newUrgent ? 'bad' : 'muted' },
    { label: 'Критичные и высокие', value: fs ? fs.open.critical + fs.open.high : '—', spark: trends?.new_findings_high, color: 'var(--sev-high)', go: 'findings/high',
      icon: 'shieldAlert', chip: 'high',
      note: highNote, tone: newHigh ? 'bad' : 'muted' },
    // только пакеты - их список с фильтром «просрочено»; есть и находки сканов - задачи со сроками (Отчеты)
    { label: 'Просрочено', value: od.value ?? '—', color: 'var(--sev-medium)', go: od.scans ? 'reports' : 'findings/overdue',
      icon: 'clock', chip: 'medium',
      note: overdueNote, tone: od.value ? 'warn' : 'ok' },
    { label: 'Защищенность', value: avg ?? '—', color: 'var(--ok)', go: 'assets',
      icon: 'shieldCheck', chip: 'ok',
      note: !hard ? '' : avg !== null ? t('средний балл, оценка {g}', { g: gradeOf(avg) }) : t('нет снимков серверов'), tone: avg !== null && avg >= 75 ? 'ok' : 'muted' },
    { label: 'Новые CVE за сутки', value: vs ? vs.new_24h : '—', spark: trends?.new_cves, color: '#a78bfa', go: 'vulns',
      icon: 'radar', chip: 'violet',
      note: vs ? t('в KEV всего: {n}', { n: vs.kev }) : '', tone: 'muted' },
  ]

  // плитки простого вида: сколько объектов, сколько срочного и просроченного, общая оценка
  const SIMPLE_TILES = new Set(['Объекты', 'Срочно', 'Просрочено', 'Защищенность'])
  const shownTiles = simple ? tiles.filter((k) => SIMPLE_TILES.has(k.label)) : tiles

  // риск по объектам: P1, P2, критичные и высокие находки, средние
  const risk = (assets ?? []).map((a) => {
    const seg = [a.packages.P1 ?? 0, a.packages.P2 ?? 0, (a.findings.critical ?? 0) + (a.findings.high ?? 0), a.findings.medium ?? 0]
    return { a, seg, total: seg.reduce((x, y) => x + y, 0) }
  }).filter((r) => r.total > 0).sort((x, y) => y.total - x.total).slice(0, 6)
  const riskMax = Math.max(1, ...risk.map((r) => r.total))
  const RISK_COLORS = ['var(--sev-critical)', 'var(--sev-high)', 'var(--sev-medium)', 'var(--sev-low)']

  return (
    <section className="ov">
      <div className="ov-head">
        <span className="title-help"><h1>
          {t('Состояние на {date}', { date: fmtDate(new Date().toISOString(), lang) })}
          {assets && <span className="ov-sub">
            {t('объектов: {n}', { n: assets.length })} · {ago(lastScan, t)}
            {fs && fs.muted > 0 && <> · {t('скрыто порогом: {n}', { n: fs.muted })}</>}
          </span>}
        </h1><HelpLink section="overview" name={t('Обзор')} /></span>
        {canAdd && <div className="actions">
          <button type="button" onClick={() => setAdding(true)}>{t('+ Объект')}</button>
        </div>}
      </div>

      {offline && (
        <div className="card notice notice-danger ov-error" role="alert">
          <div>
            <strong>{t('Панель не отвечает.')}</strong>{' '}
            <span className="muted">
              {t('Данные обзора не загрузились: сервер панели недоступен или перезапускается. Повторим автоматически через 10 секунд.')}
            </span>
          </div>
          <button type="button" className="ghost small-btn" onClick={retry}>{t('Повторить')}</button>
        </div>
      )}

      {queue?.paused && (
        <div className="card notice notice-danger">
          <strong>{t('Сканы остановлены.')}</strong>{' '}
          <button className="link" onClick={() => onGo('scans')}>{t('Перейти к сканам')}</button>
        </div>
      )}

      {silent.length > 0 && (
        <div className="card notice ov-agents" role="status">
          <span className="ov-agents-title"><Icon name="alert" size={16} /><strong>{t('Агенты без связи: {n}', { n: silent.length })}</strong></span>
          <span className="ov-agents-list">
            {silent.slice(0, AGENTS_SHOWN).map((a) => (
              <span key={a.id} className="ov-agent">
                <button type="button" className="link" onClick={() => onGo('assets', a.id)}>{a.name}</button>
                <span className="muted small"> · {shortStateText(a.facts?.collector_state?.code ?? '', a.facts?.collector_state?.since, t)}</span>
              </span>
            ))}
            {silent.length > AGENTS_SHOWN && <span className="muted small">{t('и еще {n}', { n: silent.length - AGENTS_SHOWN })}</span>}
          </span>
          <span className="muted small">{t('проверьте службу kaskan-agent на этих серверах')}</span>
        </div>
      )}

      {/* неполное сопоставление - забота специалиста: в простом виде его видно в карточке сервера */}
      {incomplete.length > 0 && !simple && (
        <div className="card notice notice-danger ov-agents ov-match" role="status">
          <span className="ov-agents-title"><Icon name="alert" size={16} /><strong>{t('Серверов с неполным сопоставлением: {n}', { n: incomplete.length })}</strong></span>
          <span className="ov-agents-list">
            {incomplete.slice(0, AGENTS_SHOWN).map((a) => {
              const mi = engineIssue(a)
              return (
                <span key={a.id} className="ov-agent" title={mi ? errorsTitle(mi.engines) : undefined}>
                  <a href={`#/assets/${a.id}/packages`}>{a.name}</a>
                  {mi && <span className="muted small"> · {errorsLine(mi.engines, 1)}</span>}
                </span>
              )
            })}
            {incomplete.length > AGENTS_SHOWN && <span className="muted small">{t('и еще {n}', { n: incomplete.length - AGENTS_SHOWN })}</span>}
          </span>
          <span className="muted small">{t('движок сопоставления падает: находки пакетов на этих серверах не закрываются автоматически')}</span>
        </div>
      )}

      {/* без объектов говорить не о чем: вместо героя ниже баннер «Первые шаги» */}
      {!previewFailed && !(offline && preview === null) && !(assets && assets.length === 0) && (
        <OverviewHero data={preview} assets={assets ? assets.length : null} onGo={onGo} />
      )}

      {vulns && !(assets && assets.length === 0) && <VulnPicture data={vulns} />}

      <div className="ov-tiles">
        {shownTiles.map((k) => (
          <button key={k.label} type="button" className="ov-tile"
            onClick={() => (k.go.includes('/') ? (window.location.hash = '/' + k.go) : onGo(k.go))}>
            <span className="ov-tile-head">
              <IconChip name={k.icon} tone={k.chip} size="sm" />
              <span className="ov-tile-label">{t(k.label)}</span>
            </span>
            <span className="ov-tile-row">
              <span className="ov-tile-value">{k.value}</span>
              {k.spark && k.spark.length > 1 && <Sparkline values={k.spark} color={k.color} />}
            </span>
            <span className={`ov-tile-note tone-${k.tone}`}>{k.note}</span>
          </button>
        ))}
        <span className="ov-tiles-help"><HelpLink section="overview-tiles" name={t('Плитки обзора')} /></span>
      </div>

      {assets === null ? null : assets.length === 0 ? (
        <div className="card">
          <EmptyState kind="start" size="lg" kicker={t('Первые шаги')}
            title={canAdd ? t('Добавьте первый сервер или сайт') : t('Объектов пока нет')}
            text={canAdd ? t('Панель проверит порты, TLS и уязвимые пакеты и покажет, что исправить в первую очередь.')
              : t('Объекты добавляет оператор или администратор. Затем здесь будет видно, что проверено и что исправить.')}
            actions={canAdd ? <button type="button" onClick={() => setAdding(true)}>{t('Добавить объект')}</button> : undefined} />
        </div>
      ) : (
        <section className="card ov-panel" aria-labelledby="ov-risk">
          <div className="card-head">
            <h2 id="ov-risk" className="card-title-icon"><Icon name="activity" />{t('Риск по объектам')}</h2>
            {simple ? (
              <span className="ov-legend">
                <span><i style={{ background: RISK_COLORS[0] }} />{t('срочно')}</span>
                <span><i style={{ background: RISK_COLORS[1] }} />{t('важно')}</span>
                <span><i style={{ background: RISK_COLORS[2] }} />{t('серьезные проблемы')}</span>
                <span><i style={{ background: RISK_COLORS[3] }} />{t('средние')}</span>
              </span>
            ) : (
            <span className="ov-legend">
              <span><i style={{ background: RISK_COLORS[0] }} />P1</span>
              <span><i style={{ background: RISK_COLORS[1] }} />P2</span>
              <span><i style={{ background: RISK_COLORS[2] }} />{t('крит. и выс.')}</span>
              <span><i style={{ background: RISK_COLORS[3] }} />{t('средние')}</span>
            </span>
            )}
          </div>
          {risk.length === 0 ? (
            <p className="muted">{t('Срочного нет: ни уязвимостей P1/P2, ни серьезных находок.')}</p>
          ) : (
            <ul className="ov-risk">
              {risk.map(({ a, seg, total }) => (
                <li key={a.id}>
                  <button type="button" className="link ov-risk-name" onClick={() => onGo('assets', a.id)}>{a.name}</button>
                  <span className="ov-bar" role="img"
                    aria-label={t('P1: {a}, P2: {b}, критичные и высокие: {c}, средние: {d}', { a: seg[0], b: seg[1], c: seg[2], d: seg[3] })}>
                    {seg.map((n, i) => n > 0 && (
                      <span key={i} style={{ width: `${(n / riskMax) * 100}%`, background: RISK_COLORS[i] }} />
                    ))}
                  </span>
                  <span className="ov-risk-total">{total}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* в простом виде «Что сделать» уже выше (VulnPicture): второй список и таблица CVE - для специалиста */}
      {!simple && preview === null && !previewFailed && !offline && !(assets && assets.length === 0) && (
        <section className="card ov-panel" aria-busy="true" aria-labelledby="ov-todo-wait">
          <div className="card-head">
            <h2 id="ov-todo-wait" className="card-title-icon"><Icon name="list" />{t('Что сделать')}</h2>
            <span className="muted small">{t('главные задачи по всем объектам, как в отчете')}</span>
          </div>
          <ul className="ov-todo" aria-hidden="true">
            {[0, 1, 2].map((i) => <li key={i} className="ov-skel-row"><span /><span /></li>)}
          </ul>
        </section>
      )}

      {!simple && preview && preview.tasks.length > 0 && (
        <section className="card ov-panel" aria-labelledby="ov-todo">
          <div className="card-head">
            <h2 id="ov-todo" className="card-title-icon"><Icon name="list" />{t('Что сделать')}</h2>
            <span className="muted small">{t('главные задачи по всем объектам, как в отчете')}</span>
          </div>
          <ul className="ov-todo">
            {preview.tasks.map((task) => {
              const first = task.where[0]
              const names = task.where.map((w) => w.asset).join(', ') + (task.more ? ` +${task.more}` : '')
              return (
                <li key={`${task.key}|${first?.id ?? ''}`}>
                  <button type="button" className="ov-todo-row" disabled={!first}
                    onClick={() => { if (first) window.location.hash = `/assets/${first.id}/tasks` }}>
                    <TaskChip kind={task.kind} category={task.category} taskKey={task.key} level={task.level} />
                    <span className="ov-todo-main">
                      <strong className="break">{task.title}</strong>
                      <span className="small muted break">
                        {[task.label, names, task.amount].filter(Boolean).join(' · ')}
                      </span>
                    </span>
                    <span className={task.overdue ? 'small ov-due-hot nowrap' : 'small muted nowrap'}>
                      {!task.due ? '' : task.overdue ? t('просрочено: {d}', { d: fmtDay(task.due, lang) })
                        : t('до {date}', { date: fmtDay(task.due, lang) })}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        </section>
      )}

      {!simple && urgent.length > 0 && (
        <section className="card ov-panel ov-table" aria-labelledby="ov-urgent">
          <div className="card-head">
            <h2 id="ov-urgent" className="card-title-icon"><Icon name="package" />{t('Исправить в первую очередь')}</h2>
            <span className="muted small">{t('уязвимости пакетов по приоритету и сроку')}</span>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>{t('Приоритет')}</th><th>CVE</th><th>{t('Пакет')}</th><th>{t('Объект')}</th>
                  <th>{t('Исправление')}</th><th style={{ textAlign: 'right' }}>{t('Срок')}</th>
                </tr>
              </thead>
              <tbody>
                {urgent.map((f) => {
                  const [due, hot] = dueText(f, t)
                  return (
                    <tr key={f.id}>
                      <td><span className={`prio-pill prio-${(f.priority || 'P4').toLowerCase()}`}>{f.priority || '—'}</span></td>
                      <td className="mono"><a href={`#/vulns/${f.rule_id}`}>{f.rule_id}</a></td>
                      <td className="mono ov-muted">{f.package} {f.package_version}</td>
                      <td><button type="button" className="link" onClick={() => onGo('assets', f.asset_id)}>{f.asset_name}</button></td>
                      <td className="mono ov-fix">{f.fix_version || '—'}</td>
                      <td className={hot ? 'mono ov-due ov-due-hot' : 'mono ov-due'}>{due}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {canAdd && adding && (
        <Suspense fallback={null}>
          <AssetForm groups={groups} role={me.role} onClose={() => setAdding(false)}
            onExisting={(id) => { setAdding(false); onGo('assets', id) }}
            onSaved={(asset) => { setAdding(false); onGo('assets', asset.id) }} />
        </Suspense>
      )}
    </section>
  )
}
