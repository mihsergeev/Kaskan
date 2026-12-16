/** Флаг страны по ISO-коду, который бэкенд определил по IP офлайн (backend/app/geoip.py).
 *
 * Флаг - SVG из flag-icons (MIT): scripts/copy-flags.mjs кладет их в public/flags, и они
 * отдаются со своего origin (CSP img-src 'self'). Эмодзи-флаг не годится: Windows рисует
 * его двумя буквами. Название страны берется из Intl.DisplayNames на языке интерфейса.
 */

import { useState } from 'react'
import { useI18n } from './i18n'

const names = new Map<string, Intl.DisplayNames>()

function countryName(code: string, lang: string): string {
  try {
    let dn = names.get(lang)
    if (!dn) {
      dn = new Intl.DisplayNames([lang], { type: 'region' })
      names.set(lang, dn)
    }
    return dn.of(code) || code
  } catch {
    return code
  }
}

export function CountryFlag({ code }: { code?: string }) {
  const { lang } = useI18n()
  const [broken, setBroken] = useState(false)
  const cc = (code || '').trim().toUpperCase()
  if (!/^[A-Z]{2}$/.test(cc)) return null
  const hint = `${countryName(cc, lang)} (${cc})`
  // нет файла для редкого кода - показываем сам код, а не битую картинку
  if (broken) return <span className="country-flag country-flag-txt" title={hint}>{cc}</span>
  return (
    <img className="country-flag" src={`/flags/${cc.toLowerCase()}.svg`} alt={cc} title={hint}
      width="16" height="12" loading="lazy" decoding="async" onError={() => setBroken(true)} />
  )
}
