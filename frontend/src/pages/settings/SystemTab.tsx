import { useEffect, useRef, useState } from 'react'
import { channelAction, resumeScans, runFeed, type Me } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { placeHref, useSystem, type HealthCard } from '../../system'
import { DeepWindowCard, ScanParallelCard, ScopeTab } from './ScopeTab'

const STATE_TEXT = { ok: 'в порядке', warn: 'требует внимания', bad: 'сбой', off: 'не настроено' } as const

/** Раздел «Система»: состояние частей панели одним экраном; внизу свернутый блок «Дополнительно».
 *  advanced - открыть его и прокрутить к нему (#/settings/advanced и старый #/settings/scope). */
export function SystemTab({ me, advanced = false }: { me: Me; advanced?: boolean }) {
  const { t, lang } = useI18n()
  const { status, cards, problems, error, reload } = useSystem()
  const { run } = useElevation()
  const more = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    if (!advanced || !more.current) return
    more.current.open = true
    more.current.scrollIntoView({ block: 'start' })
  }, [advanced])
  const [busy, setBusy] = useState<string | null>(null)
  const [message, setMessage] = useState<{ key: string; text: string; error?: boolean } | null>(null)

  async function act(key: string, fn: () => Promise<unknown>, done: string) {
    setBusy(key)
    setMessage(null)
    try {
      await fn()
      setMessage({ key, text: done })
      await reload()
    } catch (err) {
      const text = errorText(err, t)
      setMessage(text ? { key, text, error: true } : null)
    } finally {
      setBusy(null)
    }
  }

  async function checkAll() {
    setBusy('all')
    await reload()
    setBusy(null)
  }

  function action(c: HealthCard) {
    if (!status) return null
    if (c.key === 'queue' && status.queue.paused) {
      return <button type="button" className="small-btn" disabled={busy !== null}
        onClick={() => act(c.key, resumeScans, t('Пауза снята'))}>{t('Снять паузу')}</button>
    }
    const feeds = status.feeds.filter((f) => f.enabled && (f.status === 'error')).map((f) => f.name)
    if (c.key === 'feeds' && feeds.length) {
      return <button type="button" className="small-btn" disabled={busy !== null}
        onClick={() => act(c.key, () => Promise.all(feeds.map(runFeed)), t('Источники поставлены на обновление'))}>
        {t('Обновить сбойные')}</button>
    }
    if (c.key === 'notify' && status.notify.failing.length) {
      return <button type="button" className="small-btn" disabled={busy !== null}
        onClick={() => act(c.key, () => run(() => Promise.all(status.notify.failing.map((ch) => channelAction(ch.id, 'test')))),
          t('Тестовое сообщение поставлено в очередь'))}>{t('Отправить тест')}</button>
    }
    return null
  }

  const ok = cards.filter((c) => c.state === 'ok').length
  return (
    <>
      <div className="settings-head">
        <div>
          <h2>{t('Система')}</h2>
          <p className="muted small">
            {status
              ? t('{ok} из {n} в порядке · проверено {date}', { ok, n: cards.length, date: fmtDate(status.now, lang) })
              : error ? t('Не удалось получить состояние панели') : t('Загрузка…')}
          </p>
        </div>
        <button type="button" className="ghost" disabled={busy !== null} onClick={checkAll}>
          {busy === 'all' ? t('Проверяем…') : t('Проверить все')}
        </button>
      </div>

      {problems.length > 0 && (
        <div className="card health-problems">
          <h3>{t('Требует внимания')}</h3>
          <ul>
            {problems.map((p, i) => (
              <li key={i} className={`health-${p.level}`}>
                <span className="health-dot" aria-hidden="true" />
                <a href={placeHref(p.place)}>{p.title}</a>
                {p.detail && <span className="muted small"> - {p.detail}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="health-grid">
        {cards.map((c) => (
          <div key={c.key} className={`card health-card health-${c.state}`}>
            <div className="health-card-head">
              <span className="health-dot" aria-hidden="true" />
              <h3>{c.title}</h3>
              <span className="health-state small">{t(STATE_TEXT[c.state])}</span>
            </div>
            <p className="health-line">{c.line}</p>
            {c.meta && <p className="health-meta mono small">{c.meta}</p>}
            {message?.key === c.key && <p className={message.error ? 'form-error small' : 'small health-done'}>{message.text}</p>}
            <div className="health-actions">
              {action(c)}
              {c.key !== 'database' && <a className="small" href={placeHref(c.place)}>{t('Открыть раздел')}</a>}
            </div>
          </div>
        ))}
      </div>

      <details ref={more} className="settings-more" id="advanced">
        <summary>{t('Дополнительно')}</summary>
        <ScopeTab me={me} />
        <DeepWindowCard me={me} />
        <ScanParallelCard me={me} />
      </details>
    </>
  )
}
