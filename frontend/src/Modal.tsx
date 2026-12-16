import { useEffect, useRef, type ReactNode } from 'react'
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

/** Окно закрывается по Escape или явному действию внутри него. Escape - только верхнее из
 *  вложенных окон (modalStack.ts). */
export function Modal({ title, onClose, children, wide, size, bare }: Props) {
  // onClose обычно новая стрелка на каждой отрисовке: место окна в стопке от нее не зависит
  const close = useRef(onClose)
  useEffect(() => { close.current = onClose })
  useEffect(() => {
    const id = pushModal()
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.defaultPrevented && isTopModal(id)) close.current()
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      popModal(id)
    }
  }, [])

  return (
    <div className="modal-backdrop">
      <div className={`card modal${wide ? ' modal-wide' : ''}${size === 'xl' ? ' modal-xl' : ''}${bare ? ' modal-bare' : ''}`} role="dialog" aria-modal="true" aria-label={title}>
        {!bare && <h2>{title}</h2>}
        {children}
      </div>
    </div>
  )
}
