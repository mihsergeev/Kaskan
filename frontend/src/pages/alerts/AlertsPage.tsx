import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { HelpLink } from '../../help/HelpLink'
import {
  addWatch,
  alertsUnseen,
  deleteWatch,
  hideHot,
  hotAlerts,
  listAlerts,
  listWatch,
  markAlertsSeen,
  unhideHot,
  type AlertKind,
  type AlertRow,
  type HotList,
  type Me,
  type WatchTermRow,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDate, pluralKey } from '../../format'
import { useI18n } from '../../i18n'
import { ALERT_KIND_LABEL, SEVERITIES, SEVERITY_LABEL } from '../../labels'
import { MutedPill, SeverityPill } from '../../ui'
import { EmptyState } from '../../illustrations'
import { VulnScore } from '../vulns/VulnsPage'
import { notifyAlertsSeen } from './unseen'
import { latestOnly } from '../../latest'

const PAGE = 100

/** Лента событий. compact - короткий список на странице объекта. События новее seenAt подсвечены. */
export function AlertList({ assetId, compact = false, seenAt = null, onOpen }: {
  assetId?: number
  compact?: boolean
  seenAt?: string | null
  onOpen: (link: string) => void
}) {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<AlertRow[] | null>(null)
  const [kind, setKind] = useState('')
  const [severity, setSeverity] = useState('')
  const [more, setMore] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const limit = compact ? 10 : PAGE
  const seenMs = seenAt ? Date.parse(seenAt) : NaN
  const seen = Number.isNaN(seenMs) ? null : seenMs
  // ответ на прежний фильтр (или «показать еще» до его смены), пришедший позже, не применяется
  const [start] = useState(latestOnly)

  useEffect(() => {
    setRows(null)
    setError(null)
    const isLatest = start()
    listAlerts({ asset_id: assetId, kind, severity, limit })
      .then((r) => { if (isLatest()) { setRows(r); setMore(r.length === limit) } })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }, [assetId, kind, severity, limit, t, start])

  function loadMore() {
    if (!rows?.length) return
    setError(null)
    const isLatest = start()
    listAlerts({ asset_id: assetId, kind, severity, limit, before_id: rows[rows.length - 1].id })
      .then((r) => {
        if (!isLatest()) return
        setRows((prev) => [...(prev ?? []), ...r])
        setMore(r.length === limit)
      })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }

  return (
    <>
      {!compact && (
        <div className="toolbar">
          <select value={kind} aria-label={t('Вид события')} onChange={(e) => setKind(e.target.value)}>
            <option value="">{t('Все события')}</option>
            {(Object.keys(ALERT_KIND_LABEL) as AlertKind[]).map((k) => <option key={k} value={k}>{t(ALERT_KIND_LABEL[k])}</option>)}
          </select>
          <select value={severity} aria-label={t('Важность')} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">{t('Любая важность')}</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{t('от: {s}', { s: t(SEVERITY_LABEL[s]) })}</option>)}
          </select>
        </div>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (compact ? (
        <p className="muted">{t('Событий пока нет.')}</p>
      ) : kind || severity ? (
        <EmptyState kind="notFound" size={assetId === undefined ? 'md' : 'sm'} title={t('Ничего не найдено')}
          text={t('Под условия не попало ни одно событие. Измените вид события или важность.')} />
      ) : (
        <EmptyState kind="noData" size={assetId === undefined ? 'md' : 'sm'} title={t('Событий пока нет')}
          text={t('Здесь появятся новые находки, исправления и горячие уязвимости на ваших объектах.')} />
      )) : (
        <ul className="alert-list">
          {rows.map((a) => {
            // события ниже порога показа (или объекта на паузе) не рассылались и в «новые» не входят
            const fresh = !a.muted && seen !== null && Date.parse(a.created_at) > seen
            return (
              <li key={a.id} className={fresh ? 'alert-new' : undefined}>
                <SeverityPill value={a.severity} />
                <div className="alert-body">
                  <div className="muted small">
                    {fresh && <span className="pill pill-info alert-new-tag">{t('новое')}</span>}
                    {fmtDate(a.created_at, lang)} · {t(ALERT_KIND_LABEL[a.kind] ?? a.kind)}
                    {a.muted && <> <MutedPill title={t('Ниже порога показа объекта или объект на паузе: событие не рассылалось')} /></>}
                  </div>
                  {a.link ? (
                    <button type="button" className="link alert-text" onClick={() => onOpen(a.link)}>
                      {lang === 'ru' ? a.text_ru : a.text_en}
                    </button>
                  ) : <span className="alert-text">{lang === 'ru' ? a.text_ru : a.text_en}</span>}
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {!compact && more && <div className="actions"><button className="ghost" onClick={loadMore}>{t('Показать еще')}</button></div>}
    </>
  )
}

function WatchCard({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const canEdit = me.role !== 'viewer'
  const [rows, setRows] = useState<WatchTermRow[]>([])
  const [term, setTerm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => {
    listWatch().then(setRows).catch((err) => setError(errorText(err, t)))
  }, [t])
  useEffect(load, [load])

  async function add(e: FormEvent) {
    e.preventDefault()
    setError(null)
    try {
      await addWatch(term.trim())
      setTerm('')
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function remove(id: number) {
    setError(null)
    try {
      await deleteWatch(id)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <div className="card">
      <div className="card-head"><h3>{t('Список наблюдения')}</h3></div>
      <p className="muted small">
        {t('Радар CVE сообщает о свежих CVE (опубликованных за последние две недели), в описании или списке продуктов которых встречается термин, и о каждой CVE, недавно добавленной в KEV. Уязвимости установленных пакетов приходят отдельно, после сопоставления.')}
      </p>
      {canEdit && (
        <form className="toolbar" onSubmit={add}>
          <input className="watch-input" value={term} onChange={(e) => setTerm(e.target.value)} maxLength={100}
            placeholder={t('продукт, вендор или CVE, например: nginx, fortinet')} aria-label={t('Термин')} />
          <button type="submit" disabled={term.trim().length < 3}>{t('Добавить')}</button>
        </form>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows.length === 0 ? <p className="muted">{t('Список пуст.')}</p> : (
        <div className="tags">
          {rows.map((w) => (
            <span key={w.id} className="tag" title={`${w.created_by} · ${fmtDate(w.created_at, lang)}`}>
              {w.term}
              {canEdit && (
                <button type="button" className="tag-x" aria-label={t('Убрать {term}', { term: w.term })}
                  onClick={() => remove(w.id)}>×</button>
              )}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}

/** «Горячее»: свежие критичные CVE в распространенном ПО с признаками атак. Считается на сервере. */
const HOT_LEAD_FORMS = [
  'Свежие критичные уязвимости в распространенном ПО, которые уже атакуют или для которых есть эксплойт. Окно - {n} день от публикации или добавления в KEV, блок обновляется сам.',
  'Свежие критичные уязвимости в распространенном ПО, которые уже атакуют или для которых есть эксплойт. Окно - {n} дня от публикации или добавления в KEV, блок обновляется сам.',
  'Свежие критичные уязвимости в распространенном ПО, которые уже атакуют или для которых есть эксплойт. Окно - {n} дней от публикации или добавления в KEV, блок обновляется сам.',
] as const

function HotBlock({ onOpen }: { onOpen: (link: string) => void }) {
  const { t, lang } = useI18n()
  const [data, setData] = useState<HotList | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => {
    // блок дополнительный: если не загрузился, лента работает как раньше
    hotAlerts().then(setData).catch(() => setData(null))
  }, [])
  useEffect(load, [load])

  async function hide(id: string) {
    setError(null)
    try {
      await hideHot(id)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  async function unhide() {
    setError(null)
    try {
      await unhideHot()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  if (!data) return null
  const restore = data.hidden > 0 && (
    <button type="button" className="link small" onClick={unhide}>{t('Показать скрытое ({n})', { n: data.hidden })}</button>
  )
  if (data.items.length === 0) return restore ? <p className="muted small hot-restore">{restore}</p> : null
  return (
    <div className="card hot-card">
      <div className="card-head">
        <h3>{t('Горячее')}</h3>
        {restore}
      </div>
      <p className="muted small">
        {t(pluralKey(data.window_days, lang, HOT_LEAD_FORMS), { n: data.window_days })}
      </p>
      {error && <p role="alert" className="form-error">{error}</p>}
      <ul className="hot-list">
        {data.items.map((h) => (
          <li key={h.id} className={h.assets > 0 ? 'hot-item hot-item-ours' : 'hot-item'}>
            <div className="hot-head">
              <button type="button" className="link hot-id" onClick={() => onOpen(`#/vulns/${h.id}`)}>{h.id}</button>
              <button type="button" className="ghost small-btn hot-hide" title={t('Скрыть для своей учетки')}
                onClick={() => hide(h.id)}>{t('Скрыть')}</button>
            </div>
            <div className="hot-score">
              <VulnScore v={h} />
              {h.kev_ransomware && (
                <span className="pill pill-danger" title={t('Используется вымогателями (CISA KEV)')}>{t('вымогатели')}</span>
              )}
            </div>
            {(h.product || h.software) && <div className="hot-product">{h.product || h.software}</div>}
            {h.title && <div className="hot-title" title={h.title}>{h.title}</div>}
            <div className="muted small">
              {h.published && t('опубликована {date}', { date: fmtDate(h.published, lang) })}
              {h.published && h.kev_added && ' · '}
              {h.kev_added && t('в KEV с {date}', { date: fmtDate(h.kev_added, lang) })}
            </div>
            <div className="small">
              {h.assets > 0 ? (
                <button type="button" className="link hot-ours" title={t('Объекты с открытой находкой по этой CVE')}
                  onClick={() => onOpen(`#/vulns/${h.id}`)}>
                  {t('есть у вас: {n}', { n: h.assets })}
                </button>
              ) : <span className="muted">{t('у вас не найдено')}</span>}
            </div>
          </li>
        ))}
      </ul>
    </div>
  )
}

// сколько пробыть в разделе, чтобы события считались просмотренными
const SEEN_DELAY_MS = 3000

type SeenState = { seenAt: string; count: number }

export function AlertsPage({ me, onOpen }: { me: Me; onOpen: (link: string) => void }) {
  const { t } = useI18n()
  // снимок на момент открытия: подсветка новых остается, пока человек на странице
  const [seen, setSeen] = useState<SeenState | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    let timer: number | undefined
    let until = ''
    function mark() {
      if (document.visibilityState !== 'visible') return
      document.removeEventListener('visibilitychange', arm)
      // прочитано до момента открытия: пришедшее позже останется новым
      markAlertsSeen(until).then(notifyAlertsSeen).catch(() => {})
    }
    function arm() {
      window.clearTimeout(timer)
      if (document.visibilityState === 'visible') timer = window.setTimeout(mark, SEEN_DELAY_MS)
    }
    alertsUnseen()
      .then((u) => {
        if (!active) return
        setSeen({ seenAt: u.seen_at, count: u.count })
        if (u.count > 0) {
          until = u.now
          // вкладка в фоне - отметка после того, как ее откроют
          document.addEventListener('visibilitychange', arm)
          arm()
        }
      })
      .catch(() => {})
    return () => {
      active = false
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', arm)
    }
  }, [])

  async function markAll() {
    setError(null)
    try {
      const u = await markAlertsSeen()
      setSeen({ seenAt: u.seen_at, count: 0 })
      notifyAlertsSeen()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('События')}</h1><HelpLink section="events" name={t('События')} /></span>
        <span className="muted small">
          {me.role === 'admin'
            ? t('Каналы доставки (Telegram, email, webhook) - в настройках, вкладка «Оповещения».')
            : t('Каналы доставки настраивает администратор.')}
        </span>
      </div>
      <HotBlock onOpen={onOpen} />
      <WatchCard me={me} />
      <div className="card">
        {seen && seen.count > 0 && (
          <div className="alerts-new-bar">
            <span className="pill pill-info">{t('Новых событий: {n}', { n: seen.count >= 1000 ? '1000+' : seen.count })}</span>
            <button type="button" className="ghost small-btn" onClick={markAll}>{t('Отметить все прочитанными')}</button>
          </div>
        )}
        {error && <p role="alert" className="form-error">{error}</p>}
        <AlertList seenAt={seen?.seenAt ?? null} onOpen={onOpen} />
      </div>
    </section>
  )
}
