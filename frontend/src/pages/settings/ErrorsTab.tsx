import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { listPanelErrors, resolvePanelErrors, type PanelErrorList, type PanelErrorRow } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { shortBuild } from '../../buildInfo'
import { useI18n } from '../../i18n'
import { latestOnly } from '../../latest'
import { ago, ERROR_SOURCE, useSystem } from '../../system'

type State = 'open' | 'resolved' | 'all'

const STATES: [State, string][] = [['open', 'Неразобранные'], ['resolved', 'Разобранные'], ['all', 'Все']]

/** Текст для тикета или письма: что, где, сколько раз и подробности. */
function ticketText(r: PanelErrorRow): string {
  return [
    `[${r.source}] ${r.action}`,
    r.message,
    `count: ${r.count}, first: ${r.first_at}, last: ${r.last_at}`,
    [r.status ? `HTTP ${r.status}` : '', r.page ? `page: ${r.page}` : '', r.username ? `user: ${r.username}` : '',
      r.version ? `version: ${r.version}` : '', r.build ? `build: ${r.build}` : '', r.stale ? 'stale tab' : '']
      .filter(Boolean).join(', '),
    r.detail ? `\n${r.detail}` : '',
  ].filter(Boolean).join('\n')
}

/** Ошибки самой панели: бэкенд, фоновые службы, формы и интерфейс. Только админ. */
export function ErrorsTab() {
  const { t, lang } = useI18n()
  const { reload: reloadSystem } = useSystem()
  const [state, setState] = useState<State>('open')
  const [source, setSource] = useState('')
  const [q, setQ] = useState('')
  const [data, setData] = useState<PanelErrorList | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [openIds, setOpenIds] = useState<Set<number>>(new Set())
  const [copied, setCopied] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)

  // ответ на прежний фильтр, пришедший позже, не перетирает свежий
  const [start] = useState(latestOnly)
  const load = useCallback(() => {
    setError(null)
    const isLatest = start()
    listPanelErrors({ state, source, q: q.trim() })
      .then((d) => { if (isLatest()) setData(d) })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }, [state, source, q, t, start])

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(load, [state, source])

  function search(e: FormEvent) {
    e.preventDefault()
    load()
  }

  async function mark(ids: number[], resolved: boolean) {
    setBusy(true)
    setError(null)
    try {
      await resolvePanelErrors(ids, resolved)
      load()
      void reloadSystem()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  function toggle(id: number) {
    setOpenIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  async function copy(r: PanelErrorRow) {
    try {
      await navigator.clipboard.writeText(ticketText(r))
      setCopied(r.id)
      window.setTimeout(() => setCopied((c) => (c === r.id ? null : c)), 2000)
    } catch {
      setError(t('Не удалось скопировать: браузер не дал доступ к буферу обмена'))
    }
  }

  const items = data?.items ?? []
  const unresolved = items.filter((r) => !r.resolved).map((r) => r.id)
  const now = Date.now()

  return (
    <>
      <div className="settings-head">
        <div>
          <h2>{t('Ошибки панели')}</h2>
          <p className="muted small">
            {t('Сбои самой панели, а не проверяемых систем: исключения бэкенда, формы, которые бэкенд не принял, ошибки фоновых служб и интерфейса. Одинаковые складываются в одну строку со счетчиком. Хранятся {n} дней.', { n: data?.keep_days ?? 30 })}
          </p>
        </div>
        {unresolved.length > 0 && (
          <button type="button" className="ghost" disabled={busy} onClick={() => mark(unresolved, true)}>
            {t('Все разобраны ({n})', { n: unresolved.length })}
          </button>
        )}
      </div>

      <form className="toolbar perr-toolbar" onSubmit={search}>
        <span className="segmented" role="radiogroup" aria-label={t('Состояние')}>
          {STATES.map(([id, label]) => (
            <button key={id} type="button" role="radio" aria-checked={state === id}
              className={state === id ? 'seg seg-active' : 'seg'} onClick={() => setState(id)}>
              {t(label)}{id === 'open' && data ? ` ${data.counts.open}` : ''}
            </button>
          ))}
        </span>
        <label>{t('Откуда')}
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">{t('Все')}</option>
            {Object.entries(ERROR_SOURCE).map(([k, v]) => <option key={k} value={k}>{t(v)}</option>)}
          </select>
        </label>
        <label>{t('Поиск')}
          <input value={q} maxLength={100} placeholder={t('текст, маршрут, учетка')} onChange={(e) => setQ(e.target.value)} />
        </label>
        <button type="submit" className="ghost">{t('Показать')}</button>
      </form>

      {error && <p role="alert" className="form-error">{error}</p>}

      {data === null ? (
        <p className="muted">{t('Загрузка…')}</p>
      ) : items.length === 0 ? (
        <div className="card">
          <p className="muted">
            {state === 'open' && !source && !q.trim()
              ? t('Неразобранных ошибок нет. Если что-то в панели сломается, оно появится здесь, а у шестеренки загорится счетчик.')
              : t('Ничего не нашлось.')}
          </p>
        </div>
      ) : (
        <ul className="perr-list">
          {items.map((r) => {
            const open = openIds.has(r.id)
            return (
              <li key={r.id} className={r.resolved ? 'card perr perr-resolved' : 'card perr'}>
                <div className="perr-head">
                  <span className="pill">{t(ERROR_SOURCE[r.source] ?? r.source)}</span>
                  <code className="perr-action">{r.action}</code>
                  {r.count > 1 && <span className="pill mono" title={t('Сколько раз повторилась')}>×{r.count}</span>}
                  {r.reopened && !r.resolved && <span className="pill perr-again">{t('снова')}</span>}
                  {r.stale && (
                    <span className="pill perr-stale"
                      title={t('Ошибка пришла из вкладки, открытой до обновления панели: ее код старше текущего. Обычно это лечит перезагрузка страницы.')}>
                      {r.build ? t('старая вкладка (сборка {b})', { b: shortBuild(r.build) }) : t('старая вкладка')}
                    </span>
                  )}
                  <span className="perr-when muted small" title={fmtDate(r.last_at, lang)}>
                    {ago(r.last_at, t, now)}{r.username ? ` · ${r.username}` : ''}
                  </span>
                </div>
                <p className="perr-message">{r.message}</p>
                {open && (
                  <div className="perr-more">
                    <dl className="perr-meta small">
                      <dt>{t('Впервые')}</dt><dd>{fmtDate(r.first_at, lang)}</dd>
                      <dt>{t('Последний раз')}</dt><dd>{fmtDate(r.last_at, lang)}</dd>
                      {r.page && <><dt>{t('Страница')}</dt><dd className="mono">{r.page}</dd></>}
                      {r.status !== null && <><dt>{t('Код ответа')}</dt><dd className="mono">{r.status}</dd></>}
                      {r.version && <><dt>{t('Версия')}</dt><dd className="mono">{r.version}</dd></>}
                      {r.build && <><dt>{t('Сборка')}</dt><dd className="mono">{r.build}</dd></>}
                      {r.resolved && (
                        <><dt>{t('Разобрал')}</dt><dd>{r.resolved_by || '—'}{r.resolved_at ? `, ${fmtDate(r.resolved_at, lang)}` : ''}</dd></>
                      )}
                    </dl>
                    {r.detail && <pre className="perr-detail">{r.detail}</pre>}
                  </div>
                )}
                <div className="perr-actions">
                  <button type="button" className="ghost small-btn" aria-expanded={open} onClick={() => toggle(r.id)}>
                    {open ? t('Скрыть') : t('Подробнее')}
                  </button>
                  <button type="button" className="ghost small-btn" onClick={() => copy(r)}>
                    {copied === r.id ? t('Скопировано') : t('Скопировать для тикета')}
                  </button>
                  <button type="button" className="ghost small-btn" disabled={busy} onClick={() => mark([r.id], !r.resolved)}>
                    {r.resolved ? t('Вернуть в неразобранные') : t('Разобрано')}
                  </button>
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {data?.more && <p className="muted small">{t('Показаны последние 300. Уточните поиск, чтобы найти остальные.')}</p>}
    </>
  )
}
