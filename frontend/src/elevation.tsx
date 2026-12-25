import { createContext, useCallback, useContext, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, elevate } from './api'
import { ElevationCancelled, errorText } from './errors'
import { useI18n } from './i18n'
import { Modal } from './Modal'

// Чувствительные действия (пользователи, 2FA) требуют подтвердить личность.
// run(fn) выполняет запрос, а если бэкенд ответил elevation_required,
// спрашивает пароль (и код 2FA), подтверждает и повторяет запрос.

type Ctx = { run: <T>(fn: () => Promise<T>) => Promise<T> }

const ElevationContext = createContext<Ctx>({ run: (fn) => fn() })

type Pending = { resolve: () => void; reject: (e: Error) => void }

export function ElevationProvider({ needOtp, children }: { needOtp: boolean; children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null)
  const pendingRef = useRef<Pending | null>(null)

  const ask = useCallback(
    () =>
      new Promise<void>((resolve, reject) => {
        const p = { resolve, reject }
        pendingRef.current = p
        setPending(p)
      }),
    [],
  )

  const run = useCallback(
    async <T,>(fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn()
      } catch (err) {
        if (!(err instanceof ApiError && err.code === 'elevation_required')) throw err
        await ask()
        return await fn()
      }
    },
    [ask],
  )

  function finish(ok: boolean) {
    const p = pendingRef.current
    pendingRef.current = null
    setPending(null)
    if (!p) return
    if (ok) p.resolve()
    else p.reject(new ElevationCancelled())
  }

  return (
    <ElevationContext.Provider value={{ run }}>
      {children}
      {pending && <ElevateModal needOtp={needOtp} onDone={finish} />}
    </ElevationContext.Provider>
  )
}

function ElevateModal({ needOtp, onDone }: { needOtp: boolean; onDone: (ok: boolean) => void }) {
  const { t } = useI18n()
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await elevate(password, needOtp ? otp.trim() : null)
      onDone(true)
    } catch (err) {
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Подтвердите, что это вы')} onClose={() => onDone(false)}>
      <form className="form-stack" onSubmit={submit}>
        <p className="muted small">
          {t('Для этого действия нужен пароль. Подтверждение действует 10 минут.')}
        </p>
        <label>
          {t('Пароль')}
          <input type="password" autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} autoFocus required />
        </label>
        {needOtp && (
          <label>
            {t('Код из приложения (2FA)')}
            <input inputMode="numeric" autoComplete="one-time-code" placeholder="123456" value={otp}
              onChange={(e) => setOtp(e.target.value)} required />
          </label>
        )}
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={() => onDone(false)}>{t('Отмена')}</button>
          <button type="submit" disabled={busy}>{busy ? t('Проверка…') : t('Подтвердить')}</button>
        </div>
      </form>
    </Modal>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export const useElevation = () => useContext(ElevationContext)
