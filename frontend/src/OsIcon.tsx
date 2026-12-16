import { OS_ICONS, osIconKey } from './osIcon'

/** Значок ОС сервера: инлайновый SVG (никаких внешних картинок), подсказка - полное имя ОС. */
export function OsIcon({ osId, osName }: { osId?: string; osName?: string }) {
  const key = osIconKey(osId, osName)
  if (!key) return null
  const icon = OS_ICONS[key]
  const full = (osName || osId || '').trim() || icon.title
  return (
    <svg className={`os-ico os-${key}`} viewBox="0 0 24 24" width="14" height="14" role="img" aria-label={full}
      focusable="false">
      <title>{full}</title>
      <path fill="currentColor" d={icon.path} />
    </svg>
  )
}
