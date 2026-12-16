import type { MouseEvent } from 'react'
import { useI18n } from '../i18n'
import { useHelp } from './HelpContext'
import './help-link.css'

/** «?» у заголовка страницы или блока: открывает справку по id в боковой панели, не уводя со
 *  страницы. Это обычная ссылка #/help/<id>: Ctrl/Cmd-щелчок, средняя кнопка и работа без
 *  провайдера открывают справку целиком. */
export function HelpLink({ section, name }: { section: string; name: string }) {
  const { t } = useI18n()
  const help = useHelp()
  const label = t('Справка: {name}', { name })
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (!help || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    help.open(section, e.currentTarget)
  }
  return (
    <a className="help-link" href={`#/help/${section}`} title={label} aria-label={label}
      aria-haspopup={help ? 'dialog' : undefined} onClick={onClick}>
      <span aria-hidden="true">?</span>
    </a>
  )
}
