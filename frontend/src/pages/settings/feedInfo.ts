// Подписи страницы источников: дата данных, версия, длительность прохода, размер базы.
// Чистые функции без React: их проверяет npm test (scripts/feed-info.test.mjs).
import type { Feed } from '../../api'
import type { Lang } from '../../i18n'

type Tr = (s: string, p?: Record<string, string | number>) => string

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/

/** Короткая дата по локали: «25.11 18:30», «25.11» (у источника только день), с годом - если не этот год. */
export function fmtWhen(value: string | null | undefined, lang: Lang, now = new Date()): string {
  if (!value) return ''
  const day = DAY.exec(value)
  // «2026-11-25» - день источника: без перевода в часовой пояс, иначе западнее UTC он стал бы 24.11
  const d = day ? new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3])) : new Date(value)
  if (Number.isNaN(d.getTime())) return ''
  const opts: Intl.DateTimeFormatOptions = { day: '2-digit', month: '2-digit' }
  if (d.getFullYear() !== now.getFullYear()) opts.year = 'numeric'
  if (!day) Object.assign(opts, { hour: '2-digit', minute: '2-digit' })
  return d.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU', opts).replace(', ', ' ')
}

/** Что за данные у источника: «данные на 25.11 18:30», «версия 10.5.2», у EPSS - модель и день оценок. */
export function feedDataLine(f: Pick<Feed, 'name' | 'data_date' | 'version'>, lang: Lang, t: Tr, now = new Date()): string {
  const d = fmtWhen(f.data_date, lang, now)
  const v = f.version
  if (f.name === 'epss' && v) return d ? t('модель {v}, оценки на {d}', { v, d }) : t('модель {v}', { v })
  if (v && d) return t('версия {v}, данные на {d}', { v, d })
  if (v) return t('версия {v}', { v })
  if (d) return t('данные на {d}', { d })
  return ''
}

/** Длительность прохода: «за 83 с» -> «за 1 мин 23 с», «за 2 ч 5 мин». */
export function fmtDuration(ms: number, t: Tr): string {
  if (ms < 1000) return t('быстрее 1 с')
  const s = Math.round(ms / 1000)
  if (s < 60) return t('за {n} с', { n: s })
  const m = Math.floor(s / 60)
  if (m < 60) return s % 60 ? t('за {m} мин {s} с', { m, s: s % 60 }) : t('за {m} мин', { m })
  return t('за {h} ч {m} мин', { h: Math.floor(m / 60), m: m % 60 })
}

/** Размер базы: «1,7 ГБ», «340 МБ». */
export function fmtBytes(n: number, lang: Lang, t: Tr): string {
  const num = (x: number, digits: number) =>
    x.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU', { maximumFractionDigits: digits })
  if (n >= 1 << 30) return t('{n} ГБ', { n: num(n / (1 << 30), 1) })
  if (n >= 1 << 20) return t('{n} МБ', { n: num(n / (1 << 20), 0) })
  if (n >= 1 << 10) return t('{n} КБ', { n: num(n / (1 << 10), 0) })
  return t('{n} Б', { n })
}

/** Сколько всего в базе: число записей, размер файла базы (Trivy, Grype) или «—», если еще не считали. */
export function fmtTotal(f: Pick<Feed, 'total' | 'total_bytes'>, lang: Lang, t: Tr): string {
  if (f.total == null) return '—'
  return f.total_bytes ? fmtBytes(f.total, lang, t) : f.total.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU')
}
