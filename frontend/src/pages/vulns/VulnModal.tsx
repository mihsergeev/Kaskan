import { useEffect, useState } from 'react'
import { getVuln, type VulnDetail } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { FINDING_STATUS_LABEL } from '../../labels'
import { Modal } from '../../Modal'
import { MutedPill } from '../../ui'
import { VulnScore } from './VulnsPage'

function SafeLink({ href, children }: { href: string; children?: string }) {
  if (!/^https?:\/\//i.test(href)) return <span className="mono small">{href}</span>
  return <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="break">{children ?? href}</a>
}

export function VulnModal({ id, onClose, onOpenAsset }: { id: string; onClose: () => void; onOpenAsset?: (id: number) => void }) {
  const { t, lang } = useI18n()
  const [v, setV] = useState<VulnDetail | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    getVuln(id).then((d) => { if (live) setV(d) }).catch((err) => { if (live) setError(errorText(err, t)) })
    return () => { live = false }
  }, [id, t])

  return (
    <Modal title={id} onClose={onClose} wide>
      {error && <p role="alert" className="form-error">{error}</p>}
      {!v ? (!error && <p className="muted">{t('Загрузка…')}</p>) : (
        <>
          {v.title && <p><strong>{v.title}</strong></p>}
          <div className="finding-head"><VulnScore v={v} /></div>
          <p className="break">{v.description || t('Описания нет')}</p>
          {v.kev && (
            <div className="card notice notice-danger">
              <strong>{t('Эксплуатируется в атаках (CISA KEV)')}</strong>
              <div className="small">
                {v.kev_name}
                {v.kev_added && <> · {t('добавлена {date}', { date: fmtDate(v.kev_added, lang) })}</>}
                {v.kev_ransomware && <> · <span className="form-error">{t('используется вымогателями')}</span></>}
              </div>
            </div>
          )}
          {(v.assets.length > 0 || v.muted > 0) && (
            <>
              <h3>{t('Наши объекты с этой уязвимостью')}</h3>
              <ul className="refs">
                {v.assets.map((a) => (
                  <li key={a.finding_id}>
                    {onOpenAsset ? <button className="link" onClick={() => onOpenAsset(a.asset_id)}>{a.asset_name}</button> : a.asset_name}
                    {' '}<span className="muted small mono">{a.location}</span>{' '}
                    <span className="muted small">{t(FINDING_STATUS_LABEL[a.status as keyof typeof FINDING_STATUS_LABEL] ?? a.status)}</span>
                    {a.muted && <> <MutedPill /></>}
                  </li>
                ))}
              </ul>
              {v.muted > 0 && <p className="muted small">{t('скрыто порогом: {n}', { n: v.muted })}</p>}
            </>
          )}
          <dl className="kv">
            <dt>{t('Опубликована')}</dt><dd>{fmtDate(v.published, lang)}</dd>
            <dt>{t('Обновлена')}</dt><dd>{fmtDate(v.modified, lang)}</dd>
            {v.cvss_vector && <><dt>CVSS {v.cvss_version}</dt><dd className="mono small break">{v.cvss_vector} <span className="muted">({v.cvss_source})</span></dd></>}
            {v.epss !== null && <><dt>EPSS</dt><dd>{(v.epss * 100).toFixed(1)}% · {t('выше чем у {p}% CVE', { p: Math.round((v.epss_percentile ?? 0) * 100) })}</dd></>}
            {v.cwes.length > 0 && <><dt>CWE</dt><dd className="mono small">{v.cwes.join(', ')}</dd></>}
            <dt>{t('Кто выпустил')}</dt><dd>{v.assigner || '—'}{v.nvd_status && <span className="muted"> · NVD: {v.nvd_status}</span>}</dd>
            <dt>{t('Источники')}</dt><dd className="small">{v.sources.join(', ')}</dd>
          </dl>
          {v.exploits.length > 0 && (
            <>
              <h3>{t('Публичные эксплойты ({n})', { n: v.exploits.length })}</h3>
              <ul className="refs">
                {v.exploits.map((e, i) => (
                  <li key={i} className="small">
                    <span className="pill">{e.source}</span>{' '}
                    {e.url ? <SafeLink href={e.url}>{e.name || e.id}</SafeLink> : <span className="mono">{e.id}</span>}
                    {e.name && e.url === '' && <span className="muted"> · {e.name}</span>}
                  </li>
                ))}
              </ul>
            </>
          )}
          {v.affected.length > 0 && (
            <>
              <h3>{t('Затронутые продукты')}</h3>
              <ul className="refs small">
                {v.affected.map((a, i) => (
                  <li key={i}>{[a.vendor, a.product].filter(Boolean).join(' / ')}{a.versions.length > 0 && <span className="muted mono"> · {a.versions.join('; ')}</span>}</li>
                ))}
              </ul>
            </>
          )}
          {v.osv.length > 0 && (
            <>
              <h3>{t('Пакеты и исправления (OSV)')}</h3>
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>{t('Бюллетень')}</th><th>{t('Пакет')}</th><th>{t('Исправлено в')}</th></tr></thead>
                  <tbody>
                    {v.osv.flatMap((o) => (o.affected.length ? o.affected : [{ package: o.packages[0] ?? '', ecosystem: o.ecosystem, fixed: [] }]).slice(0, 6).map((a, i) => (
                      <tr key={`${o.id}-${i}`}>
                        <td className="mono small">{i === 0 ? o.id : ''}</td>
                        <td className="small">{a.package} <span className="muted">{a.ecosystem}</span></td>
                        <td className="mono small">{a.fixed.join(', ') || '—'}</td>
                      </tr>
                    )))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          {v.references.length > 0 && (
            <>
              <h3>{t('Ссылки')}</h3>
              <ul className="refs small">{v.references.map((r) => <li key={r}><SafeLink href={r} /></li>)}</ul>
            </>
          )}
          <p className="small">
            <a href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.id)}`} target="_blank" rel="noopener noreferrer nofollow">NVD</a>
            {' · '}
            <a href={`https://www.cve.org/CVERecord?id=${encodeURIComponent(v.id)}`} target="_blank" rel="noopener noreferrer nofollow">CVE.org</a>
          </p>
        </>
      )}
      <div className="actions"><button className="ghost" onClick={onClose}>{t('Закрыть')}</button></div>
    </Modal>
  )
}
