import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'

export type MenuItem = {
  label?: string
  /** справа от пункта: счетчик или короткая подпись */
  note?: ReactNode
  onClick?: () => void
  danger?: boolean
  disabled?: boolean
  divider?: boolean
}

type Props = {
  label: ReactNode
  items: MenuItem[]
  className?: string
  align?: 'left' | 'right'
  title?: string
  /** блок над пунктами: например, карточка учетной записи; функция получает close */
  header?: ReactNode | ((close: () => void) => ReactNode)
  /** блок под пунктами: переключатели, версия */
  footer?: ReactNode | ((close: () => void) => ReactNode)
  /** дополнительный класс списка */
  popClassName?: string
}

/** Выпадающее меню. Позиция фиксированная от кнопки: внутри таблицы с прокруткой
 *  абсолютный список обрезался бы краем контейнера. Закрывается по клику вне,
 *  Escape, прокрутке и изменению размера окна. */
export function Menu({ label, items, className = 'ghost', align = 'right', title, header, footer, popClassName }: Props) {
  const [pos, setPos] = useState<CSSProperties | null>(null)
  const ref = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const open = pos !== null
  const close = () => setPos(null)

  function toggle() {
    if (open || !btn.current) {
      setPos(null)
      return
    }
    const r = btn.current.getBoundingClientRect()
    const below = window.innerHeight - r.bottom
    const vertical: CSSProperties = below < 260 && r.top > below
      ? { bottom: window.innerHeight - r.top + 6 }
      : { top: r.bottom + 6 }
    const horizontal: CSSProperties = align === 'right'
      ? { right: Math.max(8, window.innerWidth - r.right) }
      : { left: Math.max(8, r.left) }
    setPos({ position: 'fixed', ...vertical, ...horizontal })
  }

  useEffect(() => {
    if (!open) return
    const close = () => setPos(null)
    function onDoc(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) close()
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') close()
    }
    document.addEventListener('mousedown', onDoc)
    document.addEventListener('keydown', onKey)
    window.addEventListener('scroll', close, true)
    window.addEventListener('resize', close)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      document.removeEventListener('keydown', onKey)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('resize', close)
    }
  }, [open])

  return (
    <div className="menu-wrap" ref={ref}>
      <button
        ref={btn}
        className={className}
        title={title}
        aria-label={title}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={toggle}
      >
        {label}
      </button>
      {pos && (
        <div className={popClassName ? `menu-pop ${popClassName}` : 'menu-pop'} role="menu" style={pos}>
          {header && <div className="menu-header">{typeof header === 'function' ? header(close) : header}</div>}
          {items.map((it, i) =>
            it.divider ? (
              <div key={i} className="menu-divider" role="separator" />
            ) : (
              <button
                key={i}
                role="menuitem"
                className={`menu-item${it.danger ? ' menu-item-danger' : ''}`}
                disabled={it.disabled}
                onClick={() => {
                  setPos(null)
                  it.onClick?.()
                }}
              >
                <span>{it.label}</span>
                {it.note !== undefined && it.note !== null && it.note !== '' && <span className="menu-note">{it.note}</span>}
              </button>
            ),
          )}
          {footer && <div className="menu-footer">{typeof footer === 'function' ? footer(close) : footer}</div>}
        </div>
      )}
    </div>
  )
}
