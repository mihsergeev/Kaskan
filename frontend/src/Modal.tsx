import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { isTopModal, popModal, pushModal } from './modalStack'

type Props = {
  title: string
  onClose: () => void
  children: ReactNode
  wide?: boolean
  /** xl - широкие формы (добавление объектов) */
  size?: 'xl'
  /** без стандартного заголовка и отступов: разметку шапки задает содержимое */
  bare?: boolean
}

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), '
  + 'textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'

/** Видимые элементы окна, до которых доходит Tab (без вложенных окон: у них своя ловушка). */
function focusables(box: HTMLElement): HTMLElement[] {
  return [...box.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) =>
    el.closest('[role="dialog"]') === box && el.getClientRects().length > 0)
}

/** Окно закрывается по Escape или явному действию внутри него. Escape - только верхнее из
 *  вложенных окон (modalStack.ts). Фокус переходит в окно (поле с autoFocus или само окно),
 *  Tab не уходит за его пределы, после закрытия фокус возвращается туда, где был до открытия. */
export function Modal({ title, onClose, children, wide, size, bare }: Props) {
  // onClose обычно новая стрелка на каждой отрисовке: место окна в стопке от нее не зависит
  const close = useRef(onClose)
  const box = useRef<HTMLDivElement>(null)
  const stackId = useRef<object | null>(null)
  // откуда открыли окно: запоминается при первой отрисовке, до autoFocus полей внутри окна
  const [opener] = useState(() => document.activeElement)
  useEffect(() => { close.current = onClose })
  useEffect(() => {
    const id = pushModal()
    stackId.current = id
    const el = box.current
    const before = opener instanceof HTMLElement && !el?.contains(opener) ? opener : null
    // поле с autoFocus уже получило фокус: его не трогаем. Иначе фокус - на само окно (читалка экрана
    // назовет его заголовок), первый Tab ведет к первому элементу окна
    if (el && !el.contains(document.activeElement)) el.focus({ preventScroll: true })
    function onKey(e: globalThis.KeyboardEvent) {
      if (e.key === 'Escape' && !e.defaultPrevented && isTopModal(id)) close.current()
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      popModal(id)
      // элемент, с которого окно открыли, мог исчезнуть вместе со строкой списка
      if (before?.isConnected) before.focus()
    }
  }, [opener])

  function trap(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key !== 'Tab' || !box.current || !stackId.current || !isTopModal(stackId.current)) return
    const items = focusables(box.current)
    if (items.length === 0) {
      e.preventDefault()
      return
    }
    const first = items[0]
    const last = items[items.length - 1]
    const active = document.activeElement
    if (e.shiftKey && (active === first || active === box.current)) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && active === last) {
      e.preventDefault()
      first.focus()
    }
  }

  return (
    <div className="modal-backdrop">
      <div ref={box} tabIndex={-1} onKeyDown={trap}
        className={`card modal${wide ? ' modal-wide' : ''}${size === 'xl' ? ' modal-xl' : ''}${bare ? ' modal-bare' : ''}`}
        role="dialog" aria-modal="true" aria-label={title}>
        {!bare && <h2>{title}</h2>}
        {children}
      </div>
    </div>
  )
}
