import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { findingSummary, listFindings, type Finding, type FindingSummary, type Me, type Priority, type Severity } from '../../api'
import { HelpLink } from '../../help/HelpLink'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { latestOnly } from '../../latest'
import { useI18n } from '../../i18n'
import { FINDING_STATUS_LABEL, SEVERITIES, SEVERITY_LABEL, SOURCE_LABEL, findingText } from '../../labels'
import { SeverityMark } from '../../glyphs'
import { MutedPill, SeverityPill, tabListKeys } from '../../ui'
import { EmptyState } from '../../illustrations'
import { FindingModal } from './FindingModal'
import { PackageVulnList, PriorityStats } from './PackageVulns'
import { SharedAssets, SharedLine } from './SharedPlace'
import { collapsedCount, groupShared } from './sharedPlace'
import { useUiMode } from '../../uiMode'

type StatusFilter = 'open' | 'accepted' | 'false_positive' | 'fixed' | 'all'
type Mode = 'findings' | 'packages'

/** Сколько находок запрашивать: больше - уточнять фильтром */
const FINDINGS_LIMIT = 500

/** group - находки одной службы (тот же IP:порт и правило) на нескольких объектах одной строкой
 *  (sharedPlace.ts); без него - строка на находку с подписью «та же служба еще у N объектов». */
export function FindingsTable({ rows, onOpen, showAsset = true, group = false }: {
  rows: Finding[]
  onOpen: (id: number) => void
  showAsset?: boolean
  group?: boolean
}) {
  const { t, lang } = useI18n()
  // простой вид: без адреса, источника и номеров CVE - они в карточке находки
  const { simple } = useUiMode()
  return (
    <div className="table-wrap">
      <table className="data clickable">
        <thead>
          <tr>
            <th>{t('Критичность')}</th>
            <th>{t('Находка')}</th>
            {showAsset && <th>{t('Объект')}</th>}
            {!simple && <th>{t('Где')}</th>}
            {!simple && <th>{t('Источник')}</th>}
            <th>{t('Последний раз')}</th>
          </tr>
        </thead>
        <tbody>
          {groupShared(rows, group).map((row) => { const f = row.f; return (
            <tr key={f.id} data-members={row.members.length > 1 ? row.members.length : undefined} className={f.muted ? 'is-muted' : undefined} onClick={() => onOpen(f.id)} tabIndex={0}
              onKeyDown={(e) => { if (e.key === 'Enter') onOpen(f.id) }}>
              <td><SeverityPill value={f.severity} /></td>
              <td>
                {findingText(f, '', t)[0]}
                {f.muted && <> <MutedPill /></>}
                {!simple && f.cves.length > 0 && <div className="muted small mono">{f.cves.slice(0, 3).join(' ')}</div>}
                {f.status !== 'open' && <div className="muted small">{t(FINDING_STATUS_LABEL[f.status])}</div>}
                <SharedLine row={row} />
              </td>
              {showAsset && <td><SharedAssets row={row} /></td>}
              {!simple && <td className="mono small loc" title={f.location}>{f.location}</td>}
              {!simple && <td className="small">{SOURCE_LABEL[f.source] ? t(SOURCE_LABEL[f.source]) : f.source}</td>}
              <td className="nowrap small">{fmtDate(f.last_seen_at, lang)}</td>
            </tr>
          ) })}
        </tbody>
      </table>
    </div>
  )
}

/** Пресеты уязвимостей пакетов: счетчики блока «Общая картина уязвимостей» обзора (VulnPicture). */
const PRESET_PRIO: Record<string, Priority | 'P1,P2'> = { fix: 'P1,P2', p1: 'P1', p2: 'P2', p3: 'P3', p4: 'P4' }
const PACKAGE_PRESETS = new Set([...Object.keys(PRESET_PRIO), 'overdue', 'review', 'vendor'])

/** Пресеты находок сканов и серверов: high (критичные и высокие), medium, low - счетчики обзора (VulnPicture). */
const SCAN_PRESETS: Record<string, Severity | 'critical,high'> = { high: 'critical,high', medium: 'medium', low: 'low' }

/** preset из адреса: #/findings/p1, #/findings/high, #/findings/overdue - так ведут плитки обзора;
 *  fix (P1 и P2), p2-p4, review (на разборе), vendor (закрыто Ubuntu или поставщиком) - счетчики обзора;
 *  #/findings/123 - сразу карточка находки (так открывает поиск Ctrl K). */
export function FindingsPage({ me, preset = null }: { me: Me; preset?: string | null }) {
  const { t } = useI18n()
  const { simple } = useUiMode()
  const [summary, setSummary] = useState<FindingSummary | null>(null)
  const [rows, setRows] = useState<Finding[] | null>(null)
  const [shown, setShown] = useState({ narrowed: false })
  const [status, setStatus] = useState<StatusFilter>('open')
  const [sev, setSev] = useState<Severity | 'critical,high' | ''>(SCAN_PRESETS[preset ?? ''] ?? '')
  const [q, setQ] = useState('')
  const [showMuted, setShowMuted] = useState(false)
  // одна проблема общей службы на нескольких объектах - одной строкой (счетчики выше - по объектам)
  const [group, setGroup] = useState(true)
  const linked = preset !== null && /^\d+$/.test(preset) ? Number(preset) : null
  const [open, setOpen] = useState<number | null>(linked)
  const [error, setError] = useState<string | null>(null)
  const pkgPreset = preset !== null && PACKAGE_PRESETS.has(preset)
  const [mode, setMode] = useState<Mode>(pkgPreset ? 'packages' : 'findings')

  const [start] = useState(latestOnly)
  const load = useCallback(() => {
    findingSummary().then(setSummary).catch(() => {})
    // уязвимости пакетов - отдельный режим: их тысячи, и в общем списке они заслонили бы остальное
    // сузил ли список фильтр: пустой результат тогда - «ничего не найдено», а не «все чисто»
    const narrowed = Boolean(sev || q.trim())
    const isLatest = start()
    listFindings({ status, severity: sev || undefined, q: q.trim(), limit: FINDINGS_LIMIT, kind: 'findings', muted: showMuted || undefined })
      .then((items) => { if (isLatest()) { setRows(items); setShown({ narrowed }); setError(null) } })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }, [status, sev, q, showMuted, t, start])

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => load(), [status, sev, showMuted])

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('Находки')}</h1><HelpLink section="findings" name={t('Находки')} /></span>
        {summary && !simple && (
          <span className="muted small">
            {t('принят риск: {a} · ложных: {f} · исправлено за 30 дней: {x}',
              { a: summary.accepted, f: summary.false_positive, x: summary.fixed_30d })}
            {summary.muted > 0 && <> · {t('скрыто порогом: {n}', { n: summary.muted })}</>}
          </span>
        )}
      </div>
      <div className="segmented" role="radiogroup" aria-label={t('Что показать')} style={{ marginBottom: '1rem' }}>
        {([['findings', 'Находки сканов и серверов'], ['packages', 'Уязвимости пакетов']] as [Mode, string][]).map(([m, l]) => (
          <button key={m} type="button" role="radio" aria-checked={mode === m}
            className={mode === m ? 'seg seg-active' : 'seg'} onClick={() => setMode(m)}>{t(l)}</button>
        ))}
      </div>
      {mode === 'packages' ? (
        <div className="card">
          <PriorityStats s={summary} />
          <PackageVulnList me={me} initialPrio={PRESET_PRIO[preset ?? ''] ?? ''} initialOverdue={preset === 'overdue'}
            initialReview={preset === 'review'} initialVex={preset === 'vendor'}
            vexCount={preset === 'vendor' ? Math.max(1, summary?.not_affected ?? 0) : summary?.not_affected} />
        </div>
      ) : (<>
      <div className="grid grid-stats">
        {SEVERITIES.filter((s) => s !== 'info').map((s) => (
          <button key={s} className={`card stat-card stat-link sev-card sev-${s}${sev === s ? ' active' : ''}`}
            onClick={() => { setStatus('open'); setSev(sev === s ? '' : s) }}>
            <div className="stat-label"><SeverityMark level={s} size={11} decorative />{t(SEVERITY_LABEL[s])}</div>
            <div className="stat-value">{summary ? summary.open[s] : '—'}</div>
          </button>
        ))}
      </div>
      <div className="card" style={{ marginTop: '1rem' }}>
        <div className="tabs" role="tablist" aria-label={t('Статус находок')} onKeyDown={tabListKeys}>
          {([['open', 'Открытые'], ['accepted', 'Риск принят'], ['false_positive', 'Ложные'], ['fixed', 'Исправленные'],
            ['all', 'Все']] as [StatusFilter, string][]).map(([s, l]) => (
            <button key={s} role="tab" aria-selected={status === s} tabIndex={status === s ? 0 : -1} className={status === s ? 'tab tab-active' : 'tab'}
              onClick={() => setStatus(s)}>{t(l)}</button>
          ))}
        </div>
        <form className="toolbar" onSubmit={(e: FormEvent) => { e.preventDefault(); load() }}>
          <label style={{ flex: 1 }}>
            {t('Поиск')}
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('название, CVE, объект, адрес')} />
          </label>
          <label>
            {t('Критичность')}
            <select value={sev} onChange={(e) => setSev(e.target.value as Severity | 'critical,high' | '')}>
              <option value="">{t('Все')}</option>
              <option value="critical,high">{t('Критичные и высокие')}</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{t(SEVERITY_LABEL[s])}</option>)}
            </select>
          </label>
          {/* тонкая настройка списка - для специалиста */}
          {!simple && <label className="check">
            <input type="checkbox" checked={showMuted} onChange={(e) => setShowMuted(e.target.checked)} />
            {t('показать скрытые порогом')}
          </label>}
          {!simple && <label className="check">
            <input type="checkbox" checked={group} onChange={(e) => setGroup(e.target.checked)} />
            {t('одна служба - одной строкой')}
          </label>}
          <button type="submit" className="ghost">{t('Показать')}</button>
        </form>
        {error && rows !== null && <p className="form-error">{error}</p>}
        {rows === null ? (error
          ? <EmptyState kind="error" role="alert" title={t('Не удалось загрузить находки')} text={error}
            actions={<button type="button" className="ghost" onClick={() => { setError(null); load() }}>{t('Повторить')}</button>} />
          : <p className="muted">{t('Загрузка…')}</p>
        ) : rows.length === 0 ? (status === 'open' && !shown.narrowed ? (
          <EmptyState kind="allClear" title={t('Открытых находок нет')}
            text={t('Сканы и сбор с серверов не нашли открытых проблем. Новые появятся здесь после следующей проверки.')} />
        ) : (
          <EmptyState kind="notFound" title={t('Ничего не найдено')}
            text={t('Под условия не попала ни одна находка. Измените поиск, критичность или вкладку.')} />
        )) : (
          <>
            <FindingsTable rows={rows} onOpen={setOpen} group={group} />
            {rows.length >= FINDINGS_LIMIT && (
              <p className="muted small">{t('Показаны первые {n}, уточните фильтр.', { n: rows.length })}</p>
            )}
            {group && collapsedCount(groupShared(rows, true)) > 0 && (
              <p className="muted small" data-collapsed="">
                {t('Находки одной службы (тот же IP:порт и правило) на нескольких объектах показаны одной строкой, свернуто: {n}. Счетчики и сроки считаются по каждому объекту.',
                  { n: collapsedCount(groupShared(rows, true)) })}
              </p>
            )}
          </>
        )}
      </div>
      </>)}
      {open !== null && <FindingModal id={open} me={me} onChanged={load} onClose={() => {
        setOpen(null)
        // карточка из ссылки закрыта: адрес - снова список, иначе обновление страницы откроет ее опять
        if (open === linked) window.location.hash = '/findings'
      }} />}
    </section>
  )
}
