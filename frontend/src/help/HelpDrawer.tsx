// Боковая панель справки поверх страницы: короткий фрагмент статьи, «Что можно сделать» и
// «Открыть целиком». Esc и фон закрывают, Tab не выходит за пределы панели, фокус потом
// возвращается на кнопку «?» (это делает HelpContext). На телефоне панель на весь экран.
import { useEffect, useRef, type KeyboardEvent } from 'react'
import { useI18n } from '../i18n'
import { Icon, IconChip } from '../icons'
import { Blocks, Inlines } from './Blocks'
import { DEFAULT_LOOK, SECTION_LOOK, useGuide } from './guideData'
import { excerpt, resolveTarget, type Inline } from './markdown'
import './help.css'

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'

export function HelpDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { t, lang } = useI18n()
  const guide = useGuide(lang)
  const panel = useRef<HTMLDivElement>(null)
  const closeBtn = useRef<HTMLButtonElement>(null)
  const target = guide && guide !== 'error' ? resolveTarget(guide, id) : null

  useEffect(() => {
    closeBtn.current?.focus()
    // страница под панелью не прокручивается, пока панель открыта
    const prev = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    return () => { document.body.style.overflow = prev }
  }, [])
  useEffect(() => {
    function onKey(e: globalThis.KeyboardEvent) {
      if (e.key === 'Escape' && !e.defaultPrevented) {
        e.preventDefault()
        onClose()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  const trap = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== 'Tab' || !panel.current) return
    const els = [...panel.current.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null)
    if (!els.length) return
    const first = els[0]
    const last = els[els.length - 1]
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
  }

  let title = ''
  let lead: Inline[] | null = null
  let body = null
  let actions: { href: string; label: string }[] = []
  let related: Inline[][] = []
  let section = ''
  if (target?.kind === 'section') {
    section = target.section.id
    title = target.section.title
    lead = target.section.summary
    actions = target.section.articles.map((a) => ({ href: `#/help/${a.id}`, label: a.title }))
  } else if (target) {
    const a = target.article
    section = a.sectionId
    const head = target.anchor ? a.headings.find((h) => h.id === target.anchor) : null
    title = head?.title ?? a.title
    lead = head ? null : a.lead
    body = excerpt(a, target.anchor)
    // подразделы, которых нет в показанном фрагменте
    const shown = new Set(body.flatMap((b) => (b.kind === 'heading' ? [b.id] : [])))
    actions = a.headings.filter((h) => h.id !== target.anchor && !shown.has(h.id)).map((h) => ({ href: `#/help/${h.id}`, label: h.title }))
    related = a.related
  }
  const look = SECTION_LOOK[section] ?? DEFAULT_LOOK
  const full = `#/help/${id}`

  return (
    <div className="help-drawer-wrap">
      <div className="help-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <div ref={panel} className="help-drawer" role="dialog" aria-modal="true" aria-labelledby="help-drawer-title" onKeyDown={trap}>
        <div className="help-drawer-top">
          <span className="help-drawer-kicker"><Icon name="book" size={15} />{t('Справка')}</span>
          <a href={full} className="help-drawer-full">{t('Открыть целиком')}<Icon name="external" size={14} /></a>
          <button ref={closeBtn} type="button" className="ghost icon-btn help-drawer-close" onClick={onClose} aria-label={t('Закрыть')}>
            <Icon name="close" size={18} />
          </button>
        </div>
        <div className="help-drawer-scroll">
          {guide === 'error' ? <p className="form-error" role="alert">{t('Не удалось загрузить справку')}</p>
            : !guide ? <p className="muted" role="status">{t('Загрузка…')}</p>
            : !target ? <p className="muted">{t('Такой статьи нет')}</p> : (
              <>
                <div className="help-drawer-head">
                  <IconChip name={look.icon} tone={look.tone} size="md" />
                  <h2 id="help-drawer-title">{title}</h2>
                </div>
                {lead && <p className="help-lead"><Inlines items={lead} /></p>}
                {body && <div className="help-body help-drawer-body"><Blocks blocks={body} headingLevel={3} /></div>}
                {actions.length > 0 && (
                  <>
                    <p className="help-aside-title">{target.kind === 'section' ? t('Статьи раздела') : t('Что можно сделать')}</p>
                    <ul className="help-drawer-links">
                      {actions.map((x) => (
                        <li key={x.href}><a href={x.href}><Icon name="chevronRight" size={14} />{x.label}</a></li>
                      ))}
                    </ul>
                  </>
                )}
                {related.length > 0 && (
                  <>
                    <p className="help-aside-title">{t('Связано')}</p>
                    <ul className="help-drawer-links">
                      {related.map((r, i) => <li key={i}><Icon name="chevronRight" size={14} /><Inlines items={r} /></li>)}
                    </ul>
                  </>
                )}
              </>
            )}
        </div>
        <p className="help-drawer-foot">
          {t('Справка открывается кнопкой «?» у блока и не уводит со страницы. Клавиша')} <kbd className="help-kbd">?</kbd> {t('открывает поиск по справке.')}
        </p>
      </div>
    </div>
  )
}
