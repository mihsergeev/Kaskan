import { useCallback, useEffect, useRef, useState } from 'react'
import { cancelJob, listJobs, queueState, resumeScans, stopAll, type Job, type Me, type QueueState } from '../../api'
import { HelpLink } from '../../help/HelpLink'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { jobKindText, jobOutcomeText } from '../../labels'
import { Progress, StatusPill } from '../../ui'
import { EmptyState } from '../../illustrations'
import { DeepWait, useDeepWindow, waitsForWindow } from './deepWindow'
import { JobModal } from './JobResult'
import { pollVisible } from '../../poll'

type Filter = 'active' | 'all' | 'failed'

export function ScansPage({ me, openId = null, onOpenAsset }: { me: Me; openId?: number | null; onOpenAsset: (id: number) => void }) {
  const { t, lang } = useI18n()
  const isAdmin = me.role === 'admin'
  const canEdit = me.role !== 'viewer'
  const [state, setState] = useState<QueueState | null>(null)
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const [open, setOpen] = useState<number | null>(openId)
  const [error, setError] = useState<string | null>(null)
  const deepSpan = useDeepWindow()

  // ответ по прежнему фильтру, пришедший после переключения, не показываем; опросы одного фильтра
  // друг друга не отменяют - иначе при ответе дольше интервала опроса список не обновлялся бы вовсе
  const shownFilter = useRef(filter)
  useEffect(() => { shownFilter.current = filter }, [filter])
  const load = useCallback(() => {
    queueState().then(setState).catch(() => {})
    listJobs({ status: filter === 'all' ? undefined : filter, limit: 200 })
      .then((rows) => { if (shownFilter.current === filter) { setJobs(rows); setError(null) } })
      .catch((err) => { if (shownFilter.current === filter) setError(errorText(err, t)) })
  }, [filter, t])

  useEffect(() => {
    load()
    return pollVisible(load, 4000)
  }, [load])

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('Сканы')}</h1><HelpLink section="scans" name={t('Сканы')} /></span>
        {state && (
          <span className="muted small">
            {t('в очереди: {q} · выполняется: {r} (одновременно до {p})', { q: state.queued, r: state.running, p: state.parallel })}
          </span>
        )}
      </div>
      {state?.paused ? (
        <div className="card notice notice-danger">
          <div className="card-head" style={{ marginBottom: 0 }}>
            <div>
              <strong>{t('Сканы остановлены.')}</strong>{' '}
              <span className="muted">{t('Новые задачи не ставятся и не выдаются сканеру, расписания ждут.')}</span>
            </div>
            {isAdmin && <button onClick={() => act(resumeScans)}>{t('Возобновить')}</button>}
          </div>
        </div>
      ) : isAdmin && (
        <div className="card">
          <div className="card-head" style={{ marginBottom: 0 }}>
            <span className="muted small">
              {t('Если проверка мешает работе сервиса, остановите все сразу: очередь отменится, выполняемые задачи прервутся.')}
            </span>
            <button className="danger-solid"
              onClick={() => { if (confirm(t('Остановить все сканы?'))) act(stopAll) }}>
              {t('Остановить все')}
            </button>
          </div>
        </div>
      )}
      <div className="card">
        <div className="tabs" role="tablist">
          {([['all', 'Все'], ['active', 'Активные'], ['failed', 'С ошибкой']] as [Filter, string][]).map(([f, l]) => (
            <button key={f} role="tab" aria-selected={filter === f}
              className={filter === f ? 'tab tab-active' : 'tab'} onClick={() => setFilter(f)}>
              {t(l)}
            </button>
          ))}
        </div>
        {error && <p className="form-error">{error}</p>}
        {jobs === null ? <p className="muted">{t('Загрузка…')}</p> : jobs.length === 0 ? (
          filter === 'failed' ? (
            <EmptyState kind="allClear" title={t('Задач с ошибкой нет')}
              text={t('Ни одна проверка не завершилась ошибкой.')} />
          ) : filter === 'active' ? (
            <EmptyState kind="noData" title={t('Сейчас ничего не выполняется')}
              text={t('Очередь пуста. Задачи появятся здесь, когда проверку запустят вручную или по расписанию.')} />
          ) : (
            <EmptyState kind="noData" title={t('Проверок еще не было')}
              text={t('Запустите проверку из карточки объекта или настройте в ней расписание.')}
              actions={<a className="button ghost" href="#/assets">{t('Открыть объекты')}</a>} />
          )
        ) : (
          <div className="table-wrap">
            <table className="data clickable">
              <thead>
                <tr>
                  <th>#</th><th>{t('Объект')}</th><th>{t('Проверка')}</th><th>{t('Статус')}</th>
                  <th>{t('Кто')}</th><th>{t('Создана')}</th><th>{t('Итог')}</th><th />
                </tr>
              </thead>
              <tbody>
                {jobs.map((j) => (
                  <tr key={j.id} onClick={() => setOpen(j.id)}>
                    <td className="mono">{j.id}</td>
                    <td>
                      <button className="link" onClick={(e) => { e.stopPropagation(); onOpenAsset(j.asset_id) }}>
                        {j.asset_name}
                      </button>
                    </td>
                    <td>{jobKindText(j.kind, j.profile, t)}</td>
                    <td className="nowrap">
                      <StatusPill status={j.status} />{' '}
                      {j.status === 'running' && <><Progress value={j.progress} /> <span className="muted small">{j.message}</span></>}
                    </td>
                    <td>{j.requested_by === 'scheduler' ? t('по расписанию') : j.requested_by}</td>
                    <td className="nowrap">{fmtDate(j.created_at, lang)}</td>
                    <td className="small">
                      {waitsForWindow(j, deepSpan) || (j.skip_window && j.status === 'queued')
                        ? <DeepWait job={j} span={deepSpan} isAdmin={isAdmin} compact onStarted={load} />
                        : jobOutcomeText(j, t)}
                    </td>
                    <td>
                      {canEdit && (j.status === 'queued' || j.status === 'running') && !j.cancel_requested && (
                        <button className="ghost danger small-btn"
                          onClick={(e) => { e.stopPropagation(); act(() => cancelJob(j.id)) }}>
                          {t('Отменить')}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {open !== null && <JobModal jobId={open} isAdmin={isAdmin} onClose={() => { setOpen(null); load() }} />}
    </section>
  )
}
