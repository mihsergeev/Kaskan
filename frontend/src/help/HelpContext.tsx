// Справка рядом с экраном: «?» у блока открывает боковую панель со статьей, не уводя со
// страницы. Провайдер маленький и живет в основном чанке; сама панель и текст справки
// грузятся отдельно при первом открытии. Клавиша «?» в любом месте панели открывает поиск
// по справке.
import { Component, createContext, lazy, Suspense, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

type Ctx = { open: (id: string, from?: HTMLElement | null) => void }

const HelpCtx = createContext<Ctx | null>(null)
const HelpDrawer = lazy(() => import('./HelpDrawer').then((m) => ({ default: m.HelpDrawer })))

let pendingFocus = false

/** Чанк панели не загрузился (нет связи, новая сборка): панель просто закрывается, а не роняет страницу. */
class DrawerBoundary extends Component<{ onError: () => void; children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  componentDidCatch() {
    this.props.onError()
  }
  render() {
    return this.state.failed ? null : this.props.children
  }
}

/** Центр справки открыт клавишей «?»: поиск должен получить фокус (один раз). */
// eslint-disable-next-line react-refresh/only-export-components
export function takeSearchFocus(): boolean {
  const v = pendingFocus
  pendingFocus = false
  return v
}

function isTyping(el: EventTarget | null): boolean {
  return el instanceof HTMLElement && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))
}

export function HelpProvider({ children }: { children: ReactNode }) {
  const [shown, setShown] = useState<string | null>(null)
  const from = useRef<HTMLElement | null>(null)

  const open = useCallback((id: string, el?: HTMLElement | null) => {
    from.current = el ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null)
    setShown(id)
  }, [])
  const close = useCallback(() => {
    setShown(null)
    // фокус возвращается на кнопку «?», с которой панель открыли
    const el = from.current
    from.current = null
    if (el?.isConnected) window.requestAnimationFrame(() => el.focus())
  }, [])

  useEffect(() => {
    // переход по ссылке из панели (или любой другой) закрывает ее без возврата фокуса
    const onHash = () => {
      from.current = null
      setShown(null)
    }
    function onKey(e: KeyboardEvent) {
      if (e.key !== '?' || e.ctrlKey || e.metaKey || e.altKey || isTyping(e.target)) return
      if (window.location.hash.startsWith('#/help')) return // там поиск ловит клавишу сам
      if (document.querySelector('[aria-modal="true"]')) return
      e.preventDefault()
      pendingFocus = true
      window.location.hash = '/help'
    }
    window.addEventListener('hashchange', onHash)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('hashchange', onHash)
      window.removeEventListener('keydown', onKey)
    }
  }, [])

  const value = useMemo(() => ({ open }), [open])
  return (
    <HelpCtx.Provider value={value}>
      {children}
      {shown && (
        <DrawerBoundary onError={close}>
          <Suspense fallback={null}><HelpDrawer id={shown} onClose={close} /></Suspense>
        </DrawerBoundary>
      )}
    </HelpCtx.Provider>
  )
}

/** null - вне провайдера: «?» работает как обычная ссылка на справку. */
// eslint-disable-next-line react-refresh/only-export-components
export const useHelp = () => useContext(HelpCtx)
