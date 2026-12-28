// Вид интерфейса: полный (для инженера ИБ) или простой. Настройка учетки на сервере (users.ui_mode), меняется
// в «Профиль и безопасность» и в меню шестеренки. Это только представление: права задает роль, простой вид
// ничего не открывает и не закрывает на сервере - он прячет разделы и сворачивает технические подробности.
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import { setUiMode, type Me, type UiMode } from './api'
import { errorText } from './errors'
import { useI18n } from './i18n'

type Value = { mode: UiMode; setMode: (mode: UiMode) => Promise<void> }

const UiModeContext = createContext<Value>({ mode: 'full', setMode: async () => {} })

/** Вид учетки; старый сервер без поля - полный, как раньше. */
export function uiModeOf(me: Pick<Me, 'ui_mode'> | null | undefined): UiMode {
  return me?.ui_mode === 'simple' ? 'simple' : 'full'
}

/** me - текущая учетка (до входа - null/undefined: полный вид). */
export function UiModeProvider({ me, onMe, children }: { me: Me | null | undefined; onMe: (me: Me) => void; children: ReactNode }) {
  const mode = uiModeOf(me)
  const setMode = useCallback(async (next: UiMode) => {
    if (next === mode) return
    onMe(await setUiMode(next))
  }, [mode, onMe])
  const value = useMemo(() => ({ mode, setMode }), [mode, setMode])
  return <UiModeContext.Provider value={value}>{children}</UiModeContext.Provider>
}

export function useUiMode(): Value & { simple: boolean } {
  const value = useContext(UiModeContext)
  return { ...value, simple: value.mode === 'simple' }
}

/** Переключение с сообщением об ошибке: для кнопок и переключателей. */
export function useUiModeSwitch() {
  const { t } = useI18n()
  const { mode, simple, setMode } = useUiMode()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const change = useCallback(async (next: UiMode) => {
    setBusy(true)
    setError(null)
    try {
      await setMode(next)
    } catch (err) {
      setError(errorText(err, t) || t('Не удалось сменить вид интерфейса'))
    } finally {
      setBusy(false)
    }
  }, [setMode, t])
  return { mode, simple, busy, error, change }
}

/** Технические подробности в простом виде: свернуты под «Подробнее для специалиста». В полном - как есть. */
export function ForSpecialist({ children, label, className }: { children: ReactNode; label?: string; className?: string }) {
  const { t } = useI18n()
  const { simple } = useUiMode()
  const [open, setOpen] = useState(false)
  if (!simple) return <>{children}</>
  return (
    <div className={className ? `for-specialist ${className}` : 'for-specialist'}>
      <button type="button" className="link small for-specialist-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? '▾ ' : '▸ '}{label ?? t('Подробнее для специалиста')}
      </button>
      {open && <div className="for-specialist-body">{children}</div>}
    </div>
  )
}

/** Плашка на разделе, которого нет в меню простого вида (открыт по прямой ссылке): раздел работает как обычно. */
export function FullViewNotice() {
  const { t } = useI18n()
  const { simple, busy, error, change } = useUiModeSwitch()
  if (!simple) return null
  return (
    <div className="card notice full-view-notice" role="status">
      <span>
        <strong>{t('Раздел полного вида.')}</strong>{' '}
        <span className="muted">{t('В простом виде его нет в меню, но открыть по ссылке можно.')}</span>
      </span>
      <button type="button" className="ghost small-btn" disabled={busy} onClick={() => change('full')}>
        {t('Включить полный вид')}
      </button>
      {error && <span role="alert" className="form-error small">{error}</span>}
    </div>
  )
}

/** Метка в шапке простого вида: всегда видно, что вид упрощен, и один клик возвращает полный. */
export function SimpleModeChip() {
  const { t } = useI18n()
  const { simple, busy, change } = useUiModeSwitch()
  if (!simple) return null
  return (
    <button type="button" className="ghost simple-chip" disabled={busy} onClick={() => change('full')}
      title={t('Сейчас простой вид. Нажмите, чтобы включить полный вид для инженера ИБ')}>
      <span className="simple-chip-label">{t('Простой вид')}</span>
      <span className="simple-chip-action">{t('→ полный')}</span>
    </button>
  )
}
