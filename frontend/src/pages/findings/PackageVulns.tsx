import { useCallback, useEffect, useId, useState } from 'react'
import {
  assetUpdates,
  findingSummary,
  listFindings,
  type Finding,
  type FindingSummary,
  type Me,
  type Priority,
  type Updates,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { latestOnly } from '../../latest'
import { useI18n } from '../../i18n'
import { ENGINE_LABEL, FINDING_STATUS_LABEL, PRIORITIES, PRIORITY_CLASS, PRIORITY_HINT, PRIORITY_LABEL } from '../../labels'
import { MutedPill, tabListKeys } from '../../ui'
import { EmptyState } from '../../illustrations'
import { FindingModal } from './FindingModal'
import { WhereList } from './PlaceView'
import { FILTER_NOWHERE, FILTER_OS, filterUpdates, updateApps } from './pkgWhere'
import { pollVisible } from '../../poll'

export function PriorityPill({ value, due }: { value: Priority | ''; due?: string | null }) {
  const { t, lang } = useI18n()
  if (!value) return <span className="muted">—</span>
  const overdue = due ? new Date(due).getTime() < Date.now() : false
  return (
    <span className="nowrap">
      <span className={`pill sev ${PRIORITY_CLASS[value]}`} title={t(PRIORITY_HINT[value])}>{t(PRIORITY_LABEL[value])}</span>
      {due && (
        <div className={overdue ? 'form-error small' : 'muted small'}>
          {overdue ? t('просрочено: {d}', { d: fmtDate(due, lang) }) : t('до {date}', { date: fmtDate(due, lang) })}
        </div>
      )}
    </span>
  )
}

export function EngineTags({ f }: { f: Pick<Finding, 'engines' | 'needs_review' | 'exposed'> }) {
  const { t } = useI18n()
  return (
    <span className="small">
      {f.engines.map((e) => ENGINE_LABEL[e] ?? e).join(' · ')}
      {f.needs_review && <span className="pill pill-warn" title={t('Нашел только один движок из нескольких: стоит проверить вручную')}> {t('проверить')}</span>}
      {f.exposed && <span className="pill pill-danger" title={t('Служба пакета слушает на всех интерфейсах')}> {t('открыт')}</span>}
    </span>
  )
}

export function PackageVulnTable({ rows, onOpen, showAsset = true }: {
  rows: Finding[]
  onOpen: (id: number) => void
  showAsset?: boolean
}) {
  const { t } = useI18n()
  return (
    <div className="table-wrap">
      <table className="data clickable">
        <thead>
          <tr>
            <th>{t('Приоритет')}</th>
            <th>{t('Уязвимость')}</th>
            <th>{t('Пакет')}</th>
            {showAsset && <th>{t('Объект')}</th>}
            <th>{t('Кто нашел')}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.id} className={f.muted ? 'is-muted' : undefined} onClick={() => onOpen(f.id)} tabIndex={0}
              onKeyDown={(e) => { if (e.key === 'Enter') onOpen(f.id) }}>
              <td><PriorityPill value={f.priority} due={f.status === 'open' ? f.due_at : null} /></td>
              <td>
                <span className="mono">{f.rule_id}</span>
                {f.muted && <> <MutedPill /></>}
                {f.cvss !== null && <span className="muted small"> · CVSS {f.cvss.toFixed(1)}</span>}
                {f.status !== 'open' && <div className="muted small">{t(FINDING_STATUS_LABEL[f.status])}</div>}
              </td>
              <td className="small">
                <span className="mono">{f.package}</span> <span className="muted mono">{f.package_version}</span>
                <div className={f.fix_version ? 'mono' : 'muted'}>
                  {f.fix_version ? `→ ${f.fix_version}` : t('исправления нет')}
                </div>
              </td>
              {showAsset && <td>{f.asset_name}</td>}
              <td><EngineTags f={f} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Фильтры и список уязвимостей пакетов (страница находок и карточка сервера). */
export function PackageVulnList({ me, assetId, refresh = 0, initialPrio = '', initialOverdue = false, initialReview = false,
  initialVex = false, vexCount }: {
  me: Me
  assetId?: number
  refresh?: number
  /** P1,P2 - «исправить сейчас» из обзора */
  initialPrio?: Priority | 'P1,P2' | ''
  initialOverdue?: boolean
  initialReview?: boolean
  initialVex?: boolean
  /** сколько находок «не затронуто» (VEX панели, решения Ubuntu): флажок показывается, только если они есть */
  vexCount?: number
}) {
  const { t } = useI18n()
  const [rows, setRows] = useState<Finding[] | null>(null)
  const [prio, setPrio] = useState<Priority | 'P1,P2' | ''>(initialPrio)
  const [review, setReview] = useState(initialReview)
  const [overdue, setOverdue] = useState(initialOverdue)
  const [showMuted, setShowMuted] = useState(false)
  // «не затронуто»: VEX компонентов самой панели и решения Ubuntu, в задачи и счетчики не входят
  const [vex, setVex] = useState(initialVex)
  const [q, setQ] = useState('')
  const [limit, setLimit] = useState(200)
  const [open, setOpen] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [start] = useState(latestOnly)

  const load = useCallback(() => {
    const isLatest = start()
    listFindings({ kind: 'packages', sort: 'priority', asset_id: assetId, priority: prio || undefined,
      needs_review: review ? true : undefined, overdue: overdue ? true : undefined, q: q.trim(), limit,
      muted: showMuted || undefined, status: vex ? 'not_affected' : undefined })
      .then((items) => { if (isLatest()) { setRows(items); setError(null) } })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }, [assetId, prio, review, overdue, showMuted, vex, q, limit, t, start])

  useEffect(() => {
    const id = setTimeout(load, 250)
    return () => clearTimeout(id)
  }, [load, refresh])

  return (
    <>
      <div className="toolbar">
        <input type="search" value={q} placeholder={t('CVE или пакет')} aria-label={t('Поиск')}
          onChange={(e) => { setQ(e.target.value); setLimit(200) }} />
        <select value={prio} aria-label={t('Приоритет')}
          onChange={(e) => { setPrio(e.target.value as Priority | 'P1,P2' | ''); setLimit(200) }}>
          <option value="">{t('Все приоритеты')}</option>
          <option value="P1,P2">{t('P1 и P2: исправить сейчас')}</option>
          {PRIORITIES.map((p) => <option key={p} value={p}>{t(PRIORITY_LABEL[p])}</option>)}
        </select>
        <label className="check">
          <input type="checkbox" checked={review} onChange={(e) => setReview(e.target.checked)} />
          {t('только требующие проверки')}
        </label>
        <label className="check">
          <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} />
          {t('только просроченные')}
        </label>
        <label className="check">
          <input type="checkbox" checked={showMuted} onChange={(e) => setShowMuted(e.target.checked)} />
          {t('показать скрытые порогом')}
        </label>
        {(vexCount ?? 0) > 0 && <label className="check" title={t('Компоненты Kaskan по заявлению VEX и пакеты, которые Ubuntu исправила в установленной сборке или признала незатронутыми: обоснование - в карточке находки')}>
          <input type="checkbox" checked={vex} onChange={(e) => setVex(e.target.checked)} />
          {t('не затронуто: {n}', { n: vexCount ?? 0 })}
        </label>}
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (q.trim() || prio || review || overdue || vex ? (
        <EmptyState kind="notFound" size="sm" title={t('Ничего не найдено')}
          text={t('Под условия не попала ни одна уязвимость. Измените поиск, приоритет или флажки.')} />
      ) : (
        <EmptyState kind="allClear" size="sm" title={t('Уязвимостей пакетов не найдено')}
          text={t('Пакеты сверяются с базами уязвимостей после каждого сбора с сервера.')} />
      )) : (
        <PackageVulnTable rows={rows} onOpen={setOpen} showAsset={assetId === undefined} />
      )}
      {rows && rows.length >= limit && limit < 1000 && (
        <div className="actions"><button className="ghost" onClick={() => setLimit((n) => Math.min(1000, n + 300))}>{t('Показать еще')}</button></div>
      )}
      {open !== null && <FindingModal id={open} me={me} onClose={() => setOpen(null)} onChanged={load} />}
    </>
  )
}

export function PriorityStats({ s }: { s: FindingSummary | null }) {
  const { t } = useI18n()
  return (
    <div className="prio-stats">
      {PRIORITIES.map((p) => (
        <span key={p} className={`prio-stat ${PRIORITY_CLASS[p]}`} title={t(PRIORITY_HINT[p])}>
          <span className="prio-name">{t(PRIORITY_LABEL[p])}</span>
          <strong>{s ? s.packages[p] ?? 0 : '—'}</strong>
        </span>
      ))}
      {s && s.packages_overdue > 0 && <span className="pill pill-danger">{t('просрочено: {n}', { n: s.packages_overdue })}</span>}
      {s && s.packages_review > 0 && <span className="pill pill-warn">{t('требуют проверки: {n}', { n: s.packages_review })}</span>}
      {s && s.muted > 0 && <span className="pill pill-muted">{t('скрыто порогом: {n}', { n: s.muted })}</span>}
    </div>
  )
}

// ---------------------------------------------------------------- карточка сервера
type Tab = 'updates' | 'all'

export function PackageVulnsCard({ assetId, me, refresh, onData, connected, onConnect }: {
  assetId: number
  me: Me
  refresh: number
  onData: (value: Updates | null) => void
  /** у сервера есть действующее подключение сбора: пакеты придут сами */
  connected?: boolean
  /** открыть подключение сбора, когда данных еще нет */
  onConnect?: () => void
}) {
  const { t, lang } = useI18n()
  const [tab, setTab] = useState<Tab>('updates')
  const panelId = useId()
  const [data, setData] = useState<Updates | null>(null)
  const [summary, setSummary] = useState<FindingSummary | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    assetUpdates(assetId).then((value) => {
      setData(value)
      onData(value)
      setError(null)
    }).catch((err) => { setData(null); onData(null); setError(errorText(err, t)) })
    findingSummary(assetId).then(setSummary).catch(() => {})
  }, [assetId, t, onData])
  useEffect(load, [load, refresh])
  // пока сопоставление не догнало последний снимок, обновляем
  useEffect(() => {
    if (!data?.match.pending) return
    return pollVisible(load, 10000)
  }, [data?.match.pending, load])

  const m = data?.match
  const wait = new Set(m?.waiting ?? [])
  const failed = Object.entries(m?.errors ?? {}).filter(([k]) => !wait.has(k))
  const waiting = Object.entries(m?.errors ?? {}).filter(([k]) => wait.has(k))
  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Уязвимости пакетов')}</h3>
        {m?.pending && <span className="pill pill-info">{t('сопоставление идет')}</span>}
      </div>
      <PriorityStats s={m?.matched_at || data?.items.length ? summary : null} />
      {m && (
        <p className="muted small">
          {m.matched_at
            ? t('Сопоставлено {date}: OSV {osv}, Grype {grype}, Trivy {trivy} совпадений', {
              date: fmtDate(m.matched_at, lang), osv: m.engines.osv ?? 0, grype: m.engines.grype ?? 0, trivy: m.engines.trivy ?? 0,
            })
            : t('Сопоставления еще не было: оно начнется после первого сбора с сервера.')}
          {failed.length > 0 && (
            <span className="form-error"> · {failed.map(([k, v]) => `${ENGINE_LABEL[k] ?? k}: ${v}`).join('; ')}
              {m.failing_since && <> · {t('сбой с {date}, находки не закрываются автоматически', { date: fmtDate(m.failing_since, lang) })}</>}
            </span>
          )}
          {/* ожидание (нет SBOM, выпуск ОС еще грузится в OSV) - не сбой */}
          {waiting.length > 0 && (
            <span> · {waiting.map(([k, v]) => `${ENGINE_LABEL[k] ?? k}: ${v}`).join('; ')}</span>
          )}
        </p>
      )}
      {/* предел находок: отброшенные (самые несрочные) не видны и не закрываются */}
      {m && ((m.dropped ?? 0) > 0 || (m.image_dropped ?? 0) > 0) && (
        <p className="form-error small" role="status">
          {t('Показаны не все уязвимости: у объекта их больше предела, самые несрочные не сохранены и не закрываются автоматически.')}
          {(m.dropped ?? 0) > 0 && <> {t('Пакеты сервера: не сохранено {n}, предел {limit}.', { n: m.dropped ?? 0, limit: m.limit ?? 0 })}</>}
          {(m.image_dropped ?? 0) > 0 && <> {t('Образы контейнеров: не сохранено {n}, предел {limit}.', { n: m.image_dropped ?? 0, limit: m.image_limit ?? 0 })}</>}
        </p>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="tabs" role="tablist" aria-label={t('Уязвимости пакетов')} onKeyDown={tabListKeys}>
        {([['updates', 'Что обновить'], ['all', 'Все уязвимости']] as [Tab, string][]).map(([id, label]) => (
          <button key={id} role="tab" aria-selected={tab === id} tabIndex={tab === id ? 0 : -1} aria-controls={panelId}
            className={tab === id ? 'tab tab-active' : 'tab'} onClick={() => setTab(id)}>{t(label)}</button>
        ))}
      </div>
      <div id={panelId} role="tabpanel" aria-label={t(tab === 'updates' ? 'Что обновить' : 'Все уязвимости')}>
        {tab === 'updates' && data && <UpdatesTable data={data} connected={connected} onConnect={onConnect} />}
        {tab === 'all' && <PackageVulnList me={me} assetId={assetId} refresh={refresh} vexCount={summary?.not_affected} />}
      </div>
    </div>
  )
}

function UpdatesTable({ data, connected, onConnect }: { data: Updates; connected?: boolean; onConnect?: () => void }) {
  const { t } = useI18n()
  const [copied, setCopied] = useState('')
  const [app, setApp] = useState('')
  if (!data.match.matched_at && data.items.length === 0) {
    return (
      <EmptyState kind="noData" title={t('Данных о пакетах еще нет')}
        text={connected
          ? t('Список пакетов придет с первым сбором, затем панель сверит его с базами уязвимостей.')
          : t('Подключите сбор данных: панель только читает список пакетов и ничего не меняет на сервере.')}
        actions={!connected && onConnect ? <button type="button" onClick={onConnect}>{t('Подключить сервер')}</button> : undefined} />
    )
  }
  if (data.items.length === 0) {
    return <EmptyState kind="allClear" size="sm" title={t('Обновлять нечего')} text={t('Открытых уязвимостей пакетов нет.')} />
  }
  const copy = (text: string) => {
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(text)
      setTimeout(() => setCopied(''), 1500)
    }).catch(() => {})
  }
  const apps = updateApps(data.items)
  const current = apps.some((o) => o.key === app) ? app : ''
  const rows = filterUpdates(data.items, current)
  const optionLabel = (key: string, label: string) =>
    key === FILTER_OS ? t('Пакеты ОС') : key === FILTER_NOWHERE ? t('Путь неизвестен') : label
  return (
    <>
      {apps.length > 1 && (
        <div className="toolbar">
          <select className="where-filter" value={current} aria-label={t('Приложение')} onChange={(e) => setApp(e.target.value)}>
            <option value="">{t('Все приложения и пакеты')}</option>
            {apps.map((o) => <option key={o.key} value={o.key}>{optionLabel(o.key, o.label)} ({o.count})</option>)}
          </select>
        </div>
      )}
      {data.commands.deb && (
        <div className="note">
          <strong className="small">{t('Все пакеты ОС с исправлениями одной командой')}</strong>
          <div className="copy-box">
            <code className="secret-box mono">{data.commands.deb}</code>
            <button className="ghost small-btn" onClick={() => copy(data.commands.deb)}>{copied === data.commands.deb ? t('Скопировано') : t('Копировать')}</button>
          </div>
        </div>
      )}
      <div className="table-wrap">
        <table className="data updates-table">
          <thead>
            <tr><th>{t('Приоритет')}</th><th>{t('Пакет')}</th><th>{t('Версия')}</th><th>{t('Уязвимостей')}</th><th>{t('Как обновить')}</th></tr>
          </thead>
          <tbody>
            {rows.map((i) => (
              <tr key={`${i.type}:${i.package}:${(i.old_kernels?.length ?? 0) > 0 ? 'old' : ''}`}>
                <td className="upd-prio"><PriorityPill value={i.priority} due={i.due_at} /></td>
                <td className="upd-pkg">
                  <span className="mono break">{i.package}</span> <span className="muted small">{i.type === 'image' ? t('образ') : i.type}</span>
                  {i.type === 'image' && i.binaries.length > 0 && i.where.length === 0 && (
                    <div className="muted small">{t('контейнеры: {list}', { list: i.binaries.join(', ') })}</div>
                  )}
                  {i.exposed && <> <span className="pill pill-danger">{t('открыт')}</span></>}
                  {i.restart && <div className="muted small">{t('нужна перезагрузка или перезапуск служб')}</div>}
                  {(i.old_kernels?.length ?? 0) > 0 && <div className="muted small">{t('старые ядра: {list}', { list: (i.old_kernels ?? []).join(', ') })}</div>}
                  {i.where.length > 0 ? <WhereList where={i.where} />
                    : i.locations.map((l) => <div key={l} className="muted small mono break">{l}</div>)}
                </td>
                <td className="mono small" data-label={t('Версия')}>
                  {i.type === 'image' ? <span className="muted">—</span> : (<>
                    {i.installed}
                    <div className={i.target ? '' : 'muted'}>{i.target ? `→ ${i.target}` : (i.old_kernels?.length ?? 0) > 0 ? t('удалить') : t('исправления нет')}</div>
                  </>)}
                </td>
                <td className="small nowrap" data-label={t('Уязвимостей')}>
                  {i.vulns}
                  {i.kev > 0 && <span className="pill pill-danger"> KEV {i.kev}</span>}
                  {i.without_fix > 0 && <div className="muted">{t('без исправления: {n}', { n: i.without_fix })}</div>}
                </td>
                <td className="small" data-label={t('Как обновить')}>
                  {i.command ? (
                    <div className="copy-box">
                      <code className="mono break">{i.command}</code>
                      <button className="ghost small-btn" onClick={() => copy(i.command)}>{copied === i.command ? t('Скопировано') : t('Копировать')}</button>
                    </div>
                  ) : i.type === 'image' ? (
                    <span className="muted">{t('Пересоберите или обновите образ до свежей версии и пересоздайте контейнеры: пакеты внутри образа обновляются вместе с ним.')}</span>
                  ) : i.where.length > 0 ? (
                    <span className="muted">{t('Пакет вшит в приложение: обновите {list} до версии с исправлением.', { list: [...new Set(i.where.map((w) => w.app))].join(', ') })}</span>
                  ) : i.locations.length > 0 && i.target ? (
                    <span className="muted">{t('Пакет входит в приложение или окружение по этому пути: обновите его владельца.')}</span>
                  ) : <span className="muted">—</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

