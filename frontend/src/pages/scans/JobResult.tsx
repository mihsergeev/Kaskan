import { useEffect, useState } from 'react'
import { getJob, type DiscoveryResult, type HttpInfo, type JobDetail } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { isPassiveScan, jobKindText, STATUS_LABEL } from '../../labels'
import { Modal } from '../../Modal'
import { isFinalError } from '../../poll'
import { splitCollectorErrors } from '../assets/collectorNotes'
import { DeepWait, useDeepWindow } from './deepWindow'
import { JobRoute } from './JobRoute'
import { LimitsPart, ScanHow } from './ScanHow'

/** Подробности задачи. Все данные от проверяемых систем выводятся только как текст. */
export function JobModal({ jobId, isAdmin = false, onClose }: { jobId: number; isAdmin?: boolean; onClose: () => void }) {
  const { t } = useI18n()
  const title = t('Задача #{id}', { id: jobId })
  return (
    <Modal title={title} onClose={onClose} wide bare>
      <JobModalContent key={jobId} jobId={jobId} title={title} isAdmin={isAdmin} onClose={onClose} />
    </Modal>
  )
}

function JobModalContent({ jobId, title, isAdmin, onClose }: { jobId: number; title: string; isAdmin: boolean; onClose: () => void }) {
  const { t, lang } = useI18n()
  const [job, setJob] = useState<JobDetail | null>(null)
  const [error, setError] = useState<{ cause: unknown } | null>(null)
  const [reload, setReload] = useState(0)
  const deepSpan = useDeepWindow()

  useEffect(() => {
    let alive = true
    let poll: ReturnType<typeof setTimeout> | undefined
    // вкладка скрыта: следующий опрос - когда пользователь на нее вернется
    let waiting = false
    async function load() {
      if (document.visibilityState === 'hidden') {
        waiting = true
        return
      }
      try {
        const next = await getJob(jobId)
        if (!alive) return
        setJob(next)
        setError(null)
        if (next.status !== 'queued' && next.status !== 'running') return
      } catch (cause) {
        if (!alive) return
        setError({ cause })
        // задачи нет (удалена вместе с объектом) или нет прав: повтор ничего не даст
        if (isFinalError(cause)) return
      }
      poll = setTimeout(load, 3000)
    }
    const onVisible = () => {
      if (!waiting || document.visibilityState === 'hidden') return
      waiting = false
      void load()
    }
    document.addEventListener('visibilitychange', onVisible)
    void load()
    return () => {
      alive = false
      clearTimeout(poll)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [jobId, reload])

  const passive = job !== null && isPassiveScan(job)
  const ips = job?.targets?.ips ?? []

  return (
    <div className={`job-route${job ? ` job-route--${job.status}` : ''}`}>
      <div className="job-route__top">
        <span className="mono muted">{title}</span>
        {job && <span className="job-route__status">{t(STATUS_LABEL[job.status])}</span>}
      </div>
      {error && <p role="alert" className="form-error">{errorText(error.cause, t)}</p>}
      {!job ? (
        !error && <p role="status" className="muted">{t('Загрузка…')}</p>
      ) : (
        <>
          <header className="job-route__heading">
            <h2>{job.asset_name}</h2>
            <p className="muted">{jobKindText(job.kind, job.profile, t)}</p>
          </header>
          <JobRoute job={job} passive={passive}
            waitNote={<DeepWait job={job} span={deepSpan} isAdmin={isAdmin} onStarted={() => setReload((n) => n + 1)} />} />
          {passive && <p className="muted small">{t('Пассивный профиль использует внешние источники без прямых запросов к объекту.')}</p>}
          {job.result && (
            <div className="job-route__results">
              {job.kind === 'collect'
                ? <CollectView result={job.result as unknown as CollectResult} />
                : <DiscoveryView result={job.result} passive={passive} external={job.kind === 'external'} />}
            </div>
          )}
          {(job.started_at || job.finished_at || (job.status === 'running' && job.message)) && (
            <details className="job-route__details">
              <summary>{t('Подробности')}</summary>
              <dl className="kv">
                {job.started_at && <><dt>{t('Начата')}</dt><dd>{fmtDate(job.started_at, lang)}</dd></>}
                {job.finished_at && <><dt>{t('Завершена')}</dt><dd>{fmtDate(job.finished_at, lang)}</dd></>}
                {job.status === 'running' && job.message && (
                  <><dt>{t('Сообщение сканера')}</dt><dd>{job.message}</dd></>
                )}
              </dl>
            </details>
          )}
        </>
      )}
      <footer className="job-route__footer">
        {job && (
          <div className="job-route__meta muted small">
            <div>{t('Запущена')} · {job.requested_by === 'scheduler' ? t('по расписанию') : job.requested_by}</div>
            <div>{t('Создана')} · {fmtDate(job.created_at, lang)}</div>
            {ips.length > 0 && (
              <div>{t('Адреса')} · <span className="mono">{ips.slice(0, 20).join(', ')}{ips.length > 20 ? ` … (${ips.length})` : ''}</span></div>
            )}
          </div>
        )}
        <button className="ghost" onClick={onClose}>{t('Закрыть')}</button>
      </footer>
    </div>
  )
}

type CollectResult = {
  mode?: string
  ip?: string
  packages?: number
  sbom_components?: number
  ssh_seconds?: number
  errors?: string[]
  findings_stats?: { new?: number; reopened?: number; updated?: number; fixed?: number }
}

function CollectView({ result }: { result: CollectResult }) {
  const { t } = useI18n()
  const stats = result.findings_stats
  const collected = splitCollectorErrors(result.errors)
  return (
    <div className="result">
      {stats && (
        <p>
          <strong>{t('Находки')}:</strong>{' '}
          {t('новых {n} · снова найдено {r} · подтверждено {u} · исправлено {f}',
            { n: stats.new ?? 0, r: stats.reopened ?? 0, u: stats.updated ?? 0, f: stats.fixed ?? 0 })}
        </p>
      )}
      <p>
        {t('Пакетов: {n}', { n: result.packages ?? 0 })}
        {result.sbom_components ? <> · {t('в SBOM: {n}', { n: result.sbom_components })}</> : null}
        {result.ip && <> · <span className="mono">{result.ip}</span></>}
        {result.ssh_seconds !== undefined && <> · {t('{s} с', { s: result.ssh_seconds })}</>}
      </p>
      {collected.warnings.length > 0 && (
        <ul className="small">{collected.warnings.map((e) => <li key={e} className="mono break">{e}</li>)}</ul>
      )}
      {collected.notes.length > 0 && (
        <ul className="small muted">{collected.notes.map((e) => <li key={e}>{t(e)}</li>)}</ul>
      )}
    </div>
  )
}

function DiscoveryView({ result, passive, external }: { result: DiscoveryResult; passive: boolean; external: boolean }) {
  const { t } = useI18n()
  const dnsRows = Object.entries(result.dns ?? {}).filter(([, v]) => Array.isArray(v) && v.length > 0)
  const ptrRows = Object.entries(result.ptr ?? {}).filter(([, v]) => Array.isArray(v) && v.length > 0)
  const names = result.subdomains ?? []
  const stats = result.findings_stats
  const counts = stats && [stats.new, stats.reopened, stats.updated, stats.fixed]
  const hasCounts = counts?.some((count) => count !== undefined)
  const hasPublicData = dnsRows.length > 0 || ptrRows.length > 0 || names.length > 0
  return (
    <div className="result">
      {passive && !hasPublicData && <p className="muted">{t('В результате нет записей из внешних источников.')}</p>}
      {stats && (passive ? hasCounts : 'new' in stats) && (
        passive && counts?.every((count) => count === 0) ? (
          <p>{t('Изменений в находках нет.')}</p>
        ) : (
          <p>
            <strong>{t(passive ? 'Изменения находок' : 'Находки')}</strong>{passive ? ' · ' : ': '}
            {t('новых {n} · снова найдено {r} · подтверждено {u} · исправлено {f}', {
              n: stats.new ?? (passive ? '—' : 0),
              r: stats.reopened ?? (passive ? '—' : 0),
              u: stats.updated ?? (passive ? '—' : 0),
              f: stats.fixed ?? (passive ? '—' : 0),
            })}
          </p>
        )
      )}
      {passive && !!stats?.invalid && <p className="muted small">{t('Некорректные записи о находках · {n}', { n: stats.invalid })}</p>}
      {passive && !!stats?.skipped && <p className="muted small">{t('Пропущенные записи о находках · {n}', { n: stats.skipped })}</p>}
      {result.errors && result.errors.length > 0 && (
        <div className="notice card">
          <strong>{t('Не все проверки отработали')}</strong>
          <ul className="small">{result.errors.map((e) => <li key={e} className="break">{e}</li>)}</ul>
          {!passive && <p className="muted small">{t('Находки этих проверок не закрываются, пока проверка не пройдет успешно.')}</p>}
        </div>
      )}
      {!passive && result.tls && Object.keys(result.tls).length > 0 && (
        <p className="small">
          {t('Оценка TLS (testssl.sh)')}:{' '}
          {Object.entries(result.tls).map(([ep, v]) => <span key={ep} className="pill" style={{ marginRight: 6 }}>{ep} · {v.grade || '—'}</span>)}
        </p>
      )}
      {!passive && result.summary && result.summary.open_ports !== null && (
        <p>
          <strong>{t('Открытых портов: {n}', { n: result.summary.open_ports ?? 0 })}</strong>
          {(result.hosts?.length ?? 0) > 1 && <span className="muted"> · {t('хостов отвечает: {n}', { n: result.summary.hosts_up ?? 0 })}</span>}
        </p>
      )}
      {!passive && result.port_diff && (
        <div className="note small">
          <strong>{t('По сравнению с прошлым сканом')}:</strong>{' '}
          {result.port_diff.opened.length === 0 && result.port_diff.closed.length === 0 ? t('порты те же') : (<>
            {result.port_diff.opened.length > 0 && (
              <span>{t('открылись')}: {result.port_diff.opened.map(([ip, p]) => <span key={`${ip}:${p}`} className="pill pill-danger mono">{ip}:{p}</span>)} </span>
            )}
            {result.port_diff.closed.length > 0 && (
              <span>{t('закрылись')}: {result.port_diff.closed.map(([ip, p]) => <span key={`${ip}:${p}`} className="pill mono">{ip}:{p}</span>)}</span>
            )}
          </>)}
        </div>
      )}
      {external ? <ScanHow result={result} /> : !passive && <LimitsPart result={result} standalone />}
      {(dnsRows.length > 0 || ptrRows.length > 0) && (
        <>
          <h3>DNS</h3>
          <table className="data">
            <tbody>
              {dnsRows.map(([type, values]) => (
                <tr key={type}><td className="mono nowrap">{type}</td><td className="mono small break">{values.join('\n')}</td></tr>
              ))}
              {ptrRows.map(([ip, values]) => (
                <tr key={ip}><td className="mono nowrap">PTR {ip}</td><td className="mono small break">{values.join('\n')}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {!passive && (result.hosts ?? []).map((h) => (
        <div key={h.ip} className="host-block">
          <h3 className="mono">{h.ip}</h3>
          {h.open_ports.length === 0 ? (
            <p className="muted">{t('Открытых портов из проверенного списка нет')}</p>
          ) : (
            <table className="data">
              <thead>
                <tr><th>{t('Порт')}</th><th>{t('Сервис')}</th><th>{t('Что видно')}</th></tr>
              </thead>
              <tbody>
                {h.open_ports.map((p) => (
                  <tr key={p.port}>
                    <td className="mono">{p.port}</td>
                    <td>{p.service || '—'}</td>
                    <td className="break">{p.banner ? <code>{p.banner}</code> : p.http ? <HttpView http={p.http} /> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ))}
      {names.length > 0 && (
        <>
          <h3>{t('Имена из Certificate Transparency ({n})', { n: names.length })}</h3>
          <p className="mono small break">{(passive ? names : names.slice(0, 200)).join('  ')}</p>
        </>
      )}
      {!passive && result.tools && Object.keys(result.tools).length > 0 && (
        <p className="muted small">
          {Object.entries(result.tools).map(([k, v]) => `${k} ${v}`).join(' · ')}
        </p>
      )}
    </div>
  )
}

function HttpView({ http }: { http: HttpInfo }) {
  const { t, lang } = useI18n()
  if (http.error) return <span className="muted">{t('ошибка соединения')}: {http.error}</span>
  const days = http.tls?.not_after ? Math.floor((new Date(http.tls.not_after).getTime() - Date.now()) / 86400000) : null
  return (
    <div className="http">
      <div>
        <strong>{http.status ?? '—'}</strong>
        {http.title && <> · {http.title}</>}
        {http.headers?.server && <span className="muted"> · {http.headers.server}</span>}
      </div>
      {http.headers?.location && <div className="muted small">→ {http.headers.location}</div>}
      {http.tls && (
        <div className="small">
          TLS {http.tls.version}: {http.tls.subject}{' '}
          <span className="muted">({t('выдал')} {http.tls.issuer})</span>{' '}
          {http.tls.valid
            ? <span className="pill pill-ok">{t('сертификат валиден')}</span>
            : <span className="pill pill-danger">{t('сертификат невалиден')}{http.tls.error ? `: ${http.tls.error}` : ''}</span>}
          {days !== null && (
            <span className={days < 14 ? 'pill pill-warn' : 'muted'}>
              {' '}{days < 0 ? <>{t('истек')} {fmtDate(http.tls.not_after, lang)}</>
                : t('до {date} ({n} дн.)', { date: fmtDate(http.tls.not_after, lang), n: days })}
            </span>
          )}
        </div>
      )}
    </div>
  )
}
