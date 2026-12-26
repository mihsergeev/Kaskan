import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { systemStatus, type SystemStatus } from './api'
import { useI18n } from './i18n'
import { FEED_TEXT } from './pages/settings/feedText'
import { pollVisible } from './poll'

type T = (s: string, params?: Record<string, string | number>) => string

export type Health = 'ok' | 'warn' | 'bad' | 'off'

/** Раздел настроек (или страница), куда ведет проблема. */
export type Place = 'system' | 'scans' | 'feeds' | 'collector' | 'notify' | 'backups' | 'errors'

export type Problem = { place: Place; level: 'warn' | 'bad'; title: string; detail: string }

export type HealthCard = {
  key: 'database' | 'queue' | 'feeds' | 'collector' | 'notify' | 'backup' | 'errors'
  title: string
  place: Place
  state: Health
  line: string
  meta: string
}

const MIN = 60_000

export function fmtSize(n: number): string {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GB`
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`
  if (n >= 1 << 10) return `${Math.round(n / (1 << 10))} KB`
  return `${n} B`
}

/** «5 мин назад», «3 ч назад», «2 дн назад». */
export function ago(iso: string | null | undefined, t: T, now = Date.now()): string {
  if (!iso) return '—'
  const m = Math.max(0, Math.round((now - new Date(iso).getTime()) / MIN))
  if (m < 1) return t('только что')
  if (m < 60) return t('{n} мин назад', { n: m })
  if (m < 48 * 60) return t('{n} ч назад', { n: Math.round(m / 60) })
  return t('{n} дн назад', { n: Math.round(m / 1440) })
}

/** «через 4 дн», «через 3 ч». */
export function within(iso: string, t: T, now = Date.now()): string {
  const m = Math.round((new Date(iso).getTime() - now) / MIN)
  if (m <= 0) return t('истек')
  if (m < 48 * 60) return t('через {n} ч', { n: Math.max(1, Math.round(m / 60)) })
  return t('через {n} дн', { n: Math.round(m / 1440) })
}

/** Откуда ошибка панели (app/panel_errors.py, SOURCES). */
export const ERROR_SOURCE: Record<string, string> = {
  api: 'API', backend: 'Бэкенд', feeds: 'Источники уязвимостей', matcher: 'Сопоставление',
  notifier: 'Оповещения', scanner: 'Сканер', interface: 'Интерфейс',
}

export function feedName(name: string): string {
  return FEED_TEXT[name]?.[0] ?? name
}

/** Источник отстал: последний успех старше трех интервалов и не меньше суток. */
function feedStale(f: SystemStatus['feeds'][number], now: number): boolean {
  if (!f.last_success_at) return f.last_run_at !== null && f.status !== 'running'
  const limit = Math.max(3 * f.interval_minutes, 24 * 60) * MIN
  return now - new Date(f.last_success_at).getTime() > limit
}

/** Карточки раздела «Система» и список проблем для шестеренки. */
export function evaluate(st: SystemStatus, t: T): { cards: HealthCard[]; problems: Problem[] } {
  const now = new Date(st.now).getTime() || Date.now()
  const problems: Problem[] = []
  const cards: HealthCard[] = []

  const db = st.database
  let dbState: Health = 'ok'
  let dbLine = t('Отвечает за {ms} мс', { ms: db.latency_ms })
  const roles = st.db_roles
  if (roles) {
    // сервис без своей роли (пароль не задан или контейнер не пересоздан) ходит в базу учеткой владельца
    const shared = roles.services.filter((s) => !s.configured || s.connected_as.some((u) => u !== s.role))
    const names = shared.map((s) => t(ERROR_SOURCE[s.service] ?? s.service)).join(', ')
    if (roles.error) {
      dbState = 'warn'
      dbLine = t('Роли сервисов в базе не созданы')
      problems.push({ place: 'system', level: 'warn', title: t('Роли сервисов в базе не созданы'), detail: roles.error.slice(0, 140) })
    } else if (shared.length) {
      dbState = 'warn'
      dbLine = t('С полными правами в базе: {names}', { names })
      const vars = shared.filter((s) => !s.configured).map((s) => s.env).join(', ')
      problems.push({
        place: 'system', level: 'warn', title: t('Сервисы ходят в базу учеткой владельца: {names}', { names }),
        detail: vars ? t('задайте {vars} в .env и пересоздайте контейнеры', { vars }) : t('пересоздайте контейнеры: docker compose up -d'),
      })
    }
    // бэкенд суперпользователем PostgreSQL: взлом бэкенда дал бы выход из базы в контейнер db
    const be = roles.backend
    if (be?.superuser) {
      if (dbState === 'ok') {
        dbState = 'warn'
        dbLine = t('Бэкенд ходит в базу суперпользователем')
      }
      problems.push({
        place: 'system', level: 'warn', title: t('Бэкенд ходит в базу суперпользователем {user}', { user: be.connected_as }),
        detail: t('задайте {vars} в .env и выполните docker compose up -d', { vars: be.env }),
      })
    }
  }
  cards.push({
    key: 'database', title: t('База данных'), place: 'system', state: dbState,
    line: dbLine,
    meta: [`PostgreSQL ${db.version}`, fmtSize(db.size), t('миграция {v}', { v: db.migration })].join(' · '),
  })

  const q = st.queue
  const seenAge = q.scanner_seen_at ? now - new Date(q.scanner_seen_at).getTime() : null
  let qState: Health = 'ok'
  let qLine = q.running || q.queued ? t('{r} в работе, {q} в очереди', { r: q.running, q: q.queued }) : t('Очередь пуста, сканер на связи')
  if (q.paused) {
    qState = 'warn'
    qLine = t('Сканы на паузе: новые задачи не выдаются')
    problems.push({ place: 'scans', level: 'warn', title: t('Сканы на паузе'), detail: t('новые задачи ждут, пока паузу не снимут') })
  } else if (seenAge === null || seenAge > 5 * MIN) {
    qState = q.queued ? 'bad' : 'warn'
    qLine = seenAge === null ? t('Сканер еще не выходил на связь') : t('Сканер не на связи {ago}', { ago: ago(q.scanner_seen_at, t, now) })
    problems.push({
      place: 'scans', level: qState === 'bad' ? 'bad' : 'warn', title: t('Сканер не забирает задачи'),
      detail: q.queued ? t('в очереди {n}, проверьте контейнер scanner', { n: q.queued }) : t('проверьте контейнер scanner'),
    })
  }
  cards.push({
    key: 'queue', title: t('Очередь и сканер'), place: 'scans', state: qState, line: qLine,
    meta: q.scanner_seen_at ? t('сканер: {ago}', { ago: ago(q.scanner_seen_at, t, now) }) : t('сканер: нет данных'),
  })

  const enabled = st.feeds.filter((f) => f.enabled)
  const broken = enabled.filter((f) => f.status === 'error' || feedStale(f, now))
  for (const f of broken) {
    problems.push({
      place: 'feeds', level: 'warn',
      title: f.last_success_at
        ? t('{name}: последнее обновление {ago}', { name: t(feedName(f.name)), ago: ago(f.last_success_at, t, now) })
        : t('{name} еще ни разу не обновился', { name: t(feedName(f.name)) }),
      detail: f.last_error ? f.last_error.slice(0, 140) : t('данные об уязвимостях могут быть неполными'),
    })
  }
  const fresh = Math.max(0, ...enabled.map((f) => (f.last_success_at ? new Date(f.last_success_at).getTime() : 0)))
  cards.push({
    key: 'feeds', title: t('Источники уязвимостей'), place: 'feeds', state: broken.length ? 'warn' : 'ok',
    line: broken.length
      ? t('{n} из {m} с ошибкой или отстали', { n: broken.length, m: enabled.length })
      : t('Все {m} обновляются по расписанию', { m: enabled.length }),
    meta: fresh ? t('последнее обновление {ago}', { ago: ago(new Date(fresh).toISOString(), t, now) }) : '',
  })

  const c = st.collector
  let cState: Health = 'ok'
  let cLine = t('Подключено серверов: {n}', { n: c.active })
  if (!c.available) {
    cState = 'warn'
    cLine = t('Сборка коллектора недоступна: новые серверы не подключить')
    problems.push({ place: 'collector', level: 'warn', title: t('Сборка коллектора недоступна'), detail: c.error.slice(0, 140) })
  } else if (c.failing) {
    cState = 'warn'
    cLine = t('Серверов с ошибкой сбора: {n} из {m}', { n: c.failing, m: c.active })
    problems.push({ place: 'collector', level: 'warn', title: t('Сбор с серверов: ошибки у {n}', { n: c.failing }), detail: t('откройте объект, чтобы увидеть ошибку') })
  }
  cards.push({
    key: 'collector', title: t('Коллектор'), place: 'collector', state: cState, line: cLine,
    meta: c.version ? t('версия {v}, подпись проверена', { v: c.version }) : '',
  })

  const n = st.notify
  let nState: Health = n.enabled ? 'ok' : 'off'
  let nLine = n.enabled ? t('Каналов работает: {n}', { n: n.enabled }) : t('Каналы не настроены: о новых находках никто не узнает')
  if (n.failing.length) {
    nState = 'warn'
    nLine = t('Не доставляют: {names}', { names: n.failing.map((ch) => ch.name).join(', ') })
    for (const ch of n.failing) {
      problems.push({
        place: 'notify', level: 'warn', title: t('Канал {name} не принимает оповещения', { name: ch.name }),
        detail: t('сбоев подряд: {n}', { n: ch.fail_count }) + (ch.last_error ? `, ${ch.last_error.slice(0, 100)}` : ''),
      })
    }
  }
  cards.push({
    key: 'notify', title: t('Оповещения'), place: 'notify', state: nState, line: nLine,
    meta: n.channels ? t('каналов всего: {n}', { n: n.channels }) : '',
  })

  const b = st.backup
  let bState: Health = 'ok'
  let bLine = b.at ? t('Последний {ago}, {size}', { ago: ago(b.at, t, now), size: fmtSize(b.size) }) : ''
  if (!b.configured) {
    bState = 'warn'
    bLine = t('Бэкапы не настроены')
    problems.push({ place: 'backups', level: 'warn', title: t('Бэкапы не настроены'), detail: t('при сбое диска данные не восстановить') })
  } else if (!b.ok) {
    bState = 'bad'
    bLine = t('Последний бэкап не удался')
    problems.push({ place: 'backups', level: 'bad', title: t('Последний бэкап не удался'), detail: b.detail.slice(0, 140) })
  } else if (b.stale) {
    bState = 'bad'
    bLine = t('Бэкап не делался больше {h} ч', { h: b.max_age_hours })
    problems.push({ place: 'backups', level: 'bad', title: t('Бэкап давно не делался'), detail: t('последний {ago}', { ago: ago(b.at, t, now) }) })
  }
  cards.push({
    key: 'backup', title: t('Бэкапы'), place: 'backups', state: bState, line: bLine,
    meta: b.configured ? t('копий: {n}, хранится {keep}', { n: b.copies, keep: b.keep || '—' }) : '',
  })

  const e = st.errors
  if (e) {
    const where = Object.keys(e.by_source).map((s) => t(ERROR_SOURCE[s] ?? s)).join(', ')
    cards.push({
      key: 'errors', title: t('Ошибки панели'), place: 'errors', state: e.open ? 'warn' : 'ok',
      line: e.open ? t('Неразобранных: {n} ({where})', { n: e.open, where }) : t('Неразобранных ошибок нет'),
      meta: t('за сутки: {n}', { n: e.day }),
    })
    if (e.open) {
      problems.push({
        place: 'errors', level: 'warn', title: t('Ошибки панели: {n}', { n: e.open }),
        detail: t('неразобранные, откуда: {where}', { where }),
      })
    }
  }

  return { cards, problems }
}

export function placeHref(p: Place): string {
  return p === 'scans' ? '#/scans' : `#/settings/${p}`
}

type Ctx = {
  status: SystemStatus | null
  problems: Problem[]
  cards: HealthCard[]
  error: boolean
  reload: () => Promise<void>
}

const SystemContext = createContext<Ctx>({ status: null, problems: [], cards: [], error: false, reload: async () => {} })

/** Сводка для админа: обновляется раз в минуту, остальные роли ее не запрашивают. */
export function SystemProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const { t } = useI18n()
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [error, setError] = useState(false)

  const reload = useCallback(async () => {
    try {
      setStatus(await systemStatus())
      setError(false)
    } catch {
      setError(true)
    }
  }, [])

  useEffect(() => {
    if (!enabled) {
      setStatus(null)
      return
    }
    void reload()
    // скрытая вкладка сводку не опрашивает
    return pollVisible(() => void reload(), 60_000)
  }, [enabled, reload])

  // Провайдер стоит выше ErrorBoundary страниц: ответ неожиданной формы (вкладка другой сборки,
  // бэкенд моложе или старше) не должен ронять все приложение - сводка просто считается недоступной
  let view: { cards: HealthCard[]; problems: Problem[] } = { cards: [], problems: [] }
  let broken = false
  if (status) {
    try {
      if (typeof status !== 'object' || Array.isArray(status)) throw new TypeError('system status shape')
      view = evaluate(status, t)
    } catch {
      broken = true
    }
  }
  const { cards, problems } = view
  // сломанную сводку потребителям не отдаем: меню шестеренки и плашки читают ее поля без проверок
  const shown = broken ? null : status
  return (
    <SystemContext.Provider value={{ status: shown, cards, problems, error: error || broken, reload }}>{children}</SystemContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export const useSystem = () => useContext(SystemContext)
