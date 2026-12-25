import type { Lang } from './i18n'

export function fmtDate(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** Короткая дата без времени: 26.11 (в этом году) или 26.11.2027. */
export function fmtDay(iso: string | null | undefined, lang: Lang): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const sameYear = d.getFullYear() === new Date().getFullYear()
  return d.toLocaleDateString(lang === 'en' ? 'en-GB' : 'ru-RU', sameYear
    ? { day: '2-digit', month: '2-digit' }
    : { day: '2-digit', month: '2-digit', year: 'numeric' })
}

/** Локальная дата для <input type="date">: 2026-12-25 (min, value). */
export function inputDay(d: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

type Tr = (s: string, p?: Record<string, string | number>) => string

/** Ключ перевода по числу: [«{n} контейнер», «{n} контейнера», «{n} контейнеров»]. В английском - 1 или много. */
export function pluralKey(n: number, lang: Lang, forms: readonly [string, string, string]): string {
  if (lang === 'en') return n === 1 ? forms[0] : forms[2]
  const d10 = n % 10
  const d100 = n % 100
  if (d10 === 1 && d100 !== 11) return forms[0]
  if (d10 >= 2 && d10 <= 4 && (d100 < 12 || d100 > 14)) return forms[1]
  return forms[2]
}

/** Сколько прошло: «3 мин назад», «5 ч назад», «2 дн назад». */
export function agoText(iso: string | null | undefined, t: Tr, now = Date.now()): string {
  if (!iso) return '—'
  const ms = now - Date.parse(iso)
  if (Number.isNaN(ms)) return '—'
  const min = Math.floor(ms / 60_000)
  if (min < 1) return t('только что')
  if (min < 60) return t('{n} мин назад', { n: min })
  const h = Math.floor(min / 60)
  if (h < 48) return t('{n} ч назад', { n: h })
  return t('{n} дн назад', { n: Math.floor(h / 24) })
}

/** Короткое имя браузера и ОС из User-Agent для списка сессий. */
export function shortAgent(ua: string): string {
  if (!ua) return '—'
  const browser =
    /Edg\//.test(ua) ? 'Edge' :
    /OPR\//.test(ua) ? 'Opera' :
    /Firefox\//.test(ua) ? 'Firefox' :
    /Chrome\//.test(ua) ? 'Chrome' :
    /Safari\//.test(ua) ? 'Safari' :
    /python|curl|httpx/i.test(ua) ? ua.split(' ')[0] : ''
  const os =
    /Windows/.test(ua) ? 'Windows' :
    /Android/.test(ua) ? 'Android' :
    /iPhone|iPad/.test(ua) ? 'iOS' :
    /Mac OS X/.test(ua) ? 'macOS' :
    /Linux/.test(ua) ? 'Linux' : ''
  const out = [browser, os].filter(Boolean).join(' · ')
  return out || ua.slice(0, 40)
}
