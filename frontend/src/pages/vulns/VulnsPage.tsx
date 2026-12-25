import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { listVulns, vulnStats, type Vuln, type VulnBrief, type VulnStats } from '../../api'
import { HelpLink } from '../../help/HelpLink'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { SEVERITY_LABEL } from '../../labels'
import { EmptyState } from '../../illustrations'
import { SeverityMark } from '../../glyphs'
import { VulnModal } from './VulnModal'

const PAGE = 100

/** Оценки CVE одной строкой: CVSS, KEV, EPSS, эксплойты. */
export function VulnScore({ v }: { v: Pick<VulnBrief, 'cvss_score' | 'severity' | 'kev' | 'epss' | 'exploit_count'> }) {
  const { t } = useI18n()
  const sev = SEVERITY_LABEL[v.severity as keyof typeof SEVERITY_LABEL] ? v.severity as keyof typeof SEVERITY_LABEL : 'info'
  return (
    <span className="vuln-score">
      {v.cvss_score !== null
        ? <span className={`pill sev sev-${sev}`}>
          <SeverityMark level={sev} size={10} />CVSS {v.cvss_score.toFixed(1)}
        </span>
        : <span className="pill">{t('без оценки')}</span>}
      {v.kev && <span className="pill pill-danger" title={t('Эксплуатируется в атаках (CISA KEV)')}>KEV</span>}
      {v.epss !== null && v.epss >= 0.1 && <span className="pill pill-warn" title="EPSS">EPSS {(v.epss * 100).toFixed(0)}%</span>}
      {v.exploit_count > 0 && <span className="pill pill-warn">{t('эксплойт')}</span>}
    </span>
  )
}

type Filters = { kev: boolean; exploit: boolean; in_use: boolean; severity: string; period: string; sort: string }
type CatalogQuery = Filters & { q: string }
type CatalogPage = { query: CatalogQuery; rows: Vuln[]; more: boolean }

export function VulnsPage({ openId = null, onOpenAsset }: { openId?: string | null; onOpenAsset: (id: number) => void }) {
  const { t, lang } = useI18n()
  const [stats, setStats] = useState<VulnStats | null>(null)
  const [page, setPage] = useState<CatalogPage | null>(null)
  const [loading, setLoading] = useState(false)
  const activeRequest = useRef<AbortController | null>(null)
  const [q, setQ] = useState('')
  const [f, setF] = useState<Filters>({ kev: false, exploit: false, in_use: false, severity: '', period: '', sort: 'published' })
  const [open, setOpen] = useState<string | null>(openId && /^CVE-\d{4}-\d+$/i.test(openId) ? openId.toUpperCase() : null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback((query: CatalogQuery, offset = 0) => {
    if (offset && activeRequest.current) return
    activeRequest.current?.abort()
    const request = new AbortController()
    activeRequest.current = request
    setLoading(true)
    setError(null)
    listVulns({ ...query, limit: PAGE, offset }, request.signal)
      .then((rows) => {
        if (request.signal.aborted) return
        setPage((prev) => ({ query, rows: offset && prev ? [...prev.rows, ...rows] : rows, more: rows.length === PAGE }))
      })
      .catch((err) => { if (!request.signal.aborted) setError(errorText(err, t)) })
      .finally(() => {
        if (activeRequest.current !== request) return
        activeRequest.current = null
        setLoading(false)
      })
  }, [t])

  // Текст поиска применяется при отправке формы или смене фильтра.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => load({ ...f, q: q.trim() }), [f])
  useEffect(() => {
    const request = new AbortController()
    vulnStats(request.signal).then((data) => { if (!request.signal.aborted) setStats(data) }).catch(() => {})
    return () => {
      request.abort()
      activeRequest.current?.abort()
      activeRequest.current = null
    }
  }, [])

  const rows = page?.rows ?? null
  const toggle = (key: 'kev' | 'exploit' | 'in_use') => setF((p) => ({ ...p, [key]: !p[key] }))
  const cards: [string, number | undefined, () => void, boolean][] = [
    ['Есть у нас', stats?.in_use, () => toggle('in_use'), f.in_use],
    ['Эксплуатируются (KEV)', stats?.kev, () => toggle('kev'), f.kev],
    ['С публичным эксплойтом', stats?.with_exploits, () => toggle('exploit'), f.exploit],
    ['Новые за сутки', stats?.new_24h, () => setF((p) => ({ ...p, period: p.period === '1d' ? '' : '1d' })), f.period === '1d'],
  ]

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('Уязвимости')}</h1><HelpLink section="vulns" name={t('Уязвимости')} /></span>
        {stats && <span className="muted small">{t('в базе {n} CVE', { n: stats.total.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU') })}</span>}
      </div>
      <div className="grid grid-stats">
        {cards.map(([label, value, onClick, active]) => (
          <button key={label} className={`card stat-card stat-link${active ? ' stat-active' : ''}`} onClick={onClick} aria-pressed={active}>
            <div className="stat-label">{t(label)}</div>
            <div className="stat-value">{value === undefined ? '—' : value.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU')}</div>
          </button>
        ))}
      </div>
      <div className="card" style={{ marginTop: '1rem' }}>
        <form className="toolbar" onSubmit={(e: FormEvent) => { e.preventDefault(); load({ ...f, q: q.trim() }) }}>
          <label style={{ flex: 1, minWidth: 220 }}>
            {t('Поиск')}
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('CVE-2026-1234, продукт или слово из описания')} />
          </label>
          <label>
            {t('Критичность')}
            <select value={f.severity} onChange={(e) => setF((p) => ({ ...p, severity: e.target.value }))}>
              <option value="">{t('Все')}</option>
              <option value="critical">{t(SEVERITY_LABEL.critical)}</option>
              <option value="critical,high">{t('Критическая и высокая')}</option>
              <option value="medium">{t(SEVERITY_LABEL.medium)}</option>
              <option value="low">{t(SEVERITY_LABEL.low)}</option>
            </select>
          </label>
          <label>
            {t('Опубликована')}
            <select value={f.period} onChange={(e) => setF((p) => ({ ...p, period: e.target.value }))}>
              <option value="">{t('за все время')}</option>
              <option value="1d">{t('за сутки')}</option>
              <option value="7d">{t('за неделю')}</option>
              <option value="30d">{t('за месяц')}</option>
              <option value="90d">{t('за 3 месяца')}</option>
            </select>
          </label>
          <label>
            {t('Сортировка')}
            <select value={f.sort} onChange={(e) => setF((p) => ({ ...p, sort: e.target.value }))}>
              <option value="published">{t('сначала новые')}</option>
              <option value="epss">{t('по вероятности эксплуатации')}</option>
              <option value="cvss">{t('по CVSS')}</option>
            </select>
          </label>
          <button type="submit" className="ghost">{t('Показать')}</button>
        </form>
        {error && <p role="alert" className="form-error">{error}</p>}
        {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (stats && stats.total === 0 ? (
          <EmptyState kind="noData" title={t('База еще наполняется')}
            text={t('Источники обновляются в фоне. Состояние - в Настройки → Источники.')} />
        ) : (
          <EmptyState kind="notFound" title={t('Ничего не найдено')}
            text={t('Попробуйте другой CVE, продукт, критичность или период публикации.')} />
        )) : (
          <div className="table-wrap">
            <table className="data clickable">
              <thead>
                <tr><th>CVE</th><th>{t('Описание')}</th><th>{t('Оценки')}</th><th>{t('Опубликована')}</th></tr>
              </thead>
              <tbody>
                {rows.map((v) => (
                  <tr key={v.id} onClick={() => setOpen(v.id)} tabIndex={0} onKeyDown={(e) => { if (e.key === 'Enter') setOpen(v.id) }}>
                    <td className="mono nowrap">{v.id}</td>
                    <td className="vuln-desc">{v.title || v.description.slice(0, 220)}</td>
                    <td><VulnScore v={v} /></td>
                    <td className="nowrap small">{fmtDate(v.published, lang)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {page?.more && (
          <div className="actions">
            <button className="ghost" disabled={loading} onClick={() => load(page.query, page.rows.length)}>{t('Показать еще')}</button>
          </div>
        )}
      </div>
      {open && <VulnModal id={open} onClose={() => setOpen(null)} onOpenAsset={(id) => { setOpen(null); onOpenAsset(id) }} />}
    </section>
  )
}
