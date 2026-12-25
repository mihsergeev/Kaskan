import { useCallback, useEffect, useState } from 'react'
import { listFeeds, runFeed, setFeedEnabled, type Feed, type Me } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import { feedDataLine, fmtDuration, fmtTotal, fmtWhen } from './feedInfo'
import { FEED_TEXT } from './feedText'
import { pollVisible } from '../../poll'

const STATUS_CLASS: Record<string, string> = { ok: 'pill pill-ok', error: 'pill pill-danger', running: 'pill pill-info' }
const STATUS_TEXT: Record<string, string> = { ok: 'обновлен', error: 'ошибка', running: 'обновляется', idle: 'ожидает', pending: 'ожидает' }

function every(minutes: number, t: (s: string, p?: Record<string, string | number>) => string): string {
  return minutes % 60 === 0 ? t('каждые {n} ч', { n: minutes / 60 }) : t('каждые {n} мин', { n: minutes })
}

export function FeedsTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const isAdmin = me.role === 'admin'
  const [feeds, setFeeds] = useState<Feed[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    listFeeds().then((rows) => { setFeeds(rows); setError(null) }).catch((err) => setError(errorText(err, t)))
  }, [t])

  useEffect(() => {
    load()
    return pollVisible(load, 10000)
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

  function totalHint(f: Feed): string {
    if (f.total_bytes) return t('Размер базы на диске: записей у нее нет, база - один файл')
    if (f.name === 'nuclei_templates') return t('Шаблонов в текущей версии')
    return t('Записей источника в базе панели')
  }

  const num = (n: number) => n.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU')

  return (
    <div className="card">
      <h3>{t('Источники уязвимостей')}</h3>
      <p className="muted small">
        {t('База обновляется в фоне сервисом feeds. Ошибка одного источника не мешает остальным; при ошибке источник повторяется в течение часа.')}
      </p>
      {error && <p role="alert" className="form-error">{error}</p>}
      {feeds === null ? <p className="muted">{t('Загрузка…')}</p> : (
        <div className="table-wrap">
          <table className="data feeds">
            <thead>
              <tr>
                <th>{t('Источник')}</th>
                <th>{t('Статус')}</th>
                <th>{t('Обновлено')}</th>
                <th>{t('В базе')}</th>
                <th>{t('Следующее')}</th>
                {isAdmin && <th aria-label={t('Действия')} />}
              </tr>
            </thead>
            <tbody>
              {feeds.map((f) => {
                const [title, hint] = FEED_TEXT[f.name] ?? [f.name, '']
                const name = t(title)
                const data = feedDataLine(f, lang, t)
                const failed = f.enabled && f.status === 'error'
                return (
                  <tr key={f.name} className={f.enabled ? undefined : 'feed-off'}>
                    <td className="feed-name">
                      <strong>{name}</strong>
                      <div className="muted small">{hint ? `${t(hint)} · ` : ''}{every(f.interval_minutes, t)}</div>
                      {/* текст ошибки - под названием: здесь колонка шире всего */}
                      {failed && f.last_error && (
                        <details className="feed-error">
                          <summary className="small">{t('текст ошибки')}</summary>
                          <div className="form-error small break">{f.last_error}</div>
                        </details>
                      )}
                    </td>
                    <td className="feed-status" data-label={t('Статус')}>
                      {f.enabled
                        ? (
                          <span className={STATUS_CLASS[f.status] ?? 'pill'} title={failed ? f.last_error : undefined}>
                            {t(STATUS_TEXT[f.status] ?? f.status)}
                          </span>
                        )
                        : <span className="pill pill-muted">{t('выключен')}</span>}
                      {data && <div className="muted small" title={f.cursor || undefined}>{data}</div>}
                    </td>
                    <td className="small" data-label={t('Обновлено')}
                      title={f.last_success_at ? fmtDate(f.last_success_at, lang) : undefined}>
                      <span className="nowrap">{fmtWhen(f.last_success_at, lang) || '—'}</span>
                      {/* длительность последнего прохода; при ошибке он не тот, что дал это время */}
                      {f.status === 'ok' && f.duration_ms > 0 && (
                        <div className="muted nowrap">{fmtDuration(f.duration_ms, t)}</div>
                      )}
                    </td>
                    <td className="small" data-label={t('В базе')}>
                      <span className="nowrap" title={totalHint(f)}>{fmtTotal(f, lang, t)}</span>
                      {f.delta && f.last_success_at && (
                        <div className="muted nowrap"
                          title={t('Сколько записей пришло в изменениях источника за последний проход. Неизменившиеся записи в базе не переписываются.')}>
                          {t('за проход: {n}', { n: num(f.last_items) })}
                        </div>
                      )}
                    </td>
                    <td className="small nowrap" data-label={t('Следующее')}
                      title={f.enabled && f.next_run_at ? fmtDate(f.next_run_at, lang) : undefined}>
                      {f.enabled ? fmtWhen(f.next_run_at, lang) || '—' : '—'}
                    </td>
                    {isAdmin && (
                      <td className="feed-actions">
                        <div className="cell-actions">
                          {f.enabled ? (
                            <>
                              <button type="button" className="ghost icon-btn" disabled={f.status === 'running'}
                                onClick={() => act(() => runFeed(f.name))}
                                title={t('Обновить сейчас')} aria-label={t('Обновить сейчас: {name}', { name })}>
                                <Icon name="refresh" size={16} />
                              </button>
                              <button type="button" className="ghost icon-btn"
                                onClick={() => act(() => setFeedEnabled(f.name, false))}
                                title={t('Выключить')} aria-label={t('Выключить: {name}', { name })}>
                                <Icon name="power" size={16} />
                              </button>
                            </>
                          ) : (
                            <button type="button" className="ghost small-btn"
                              onClick={() => act(() => setFeedEnabled(f.name, true))}
                              aria-label={t('Включить: {name}', { name })}>
                              {t('Включить')}
                            </button>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
