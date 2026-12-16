import { useState, type FormEvent } from 'react'
import { ApiError, login, type Me } from './api'
import { errorText } from './errors'
import { useI18n } from './i18n'
import { OrgLogo } from './OrgLogo'

export function LoginPage({ onLogin }: { onLogin: (me: Me) => void }) {
  const { t } = useI18n()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [needOtp, setNeedOtp] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      onLogin(await login(username, password, needOtp ? otp.trim() : null))
    } catch (err) {
      if (err instanceof ApiError && err.code === '2fa_required') {
        setNeedOtp(true)
      } else {
        if (err instanceof ApiError && err.code === 'invalid_credentials') {
          setNeedOtp(false)
          setOtp('')
        }
        setError(errorText(err, t))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login-card form-stack" onSubmit={submit}>
        <OrgLogo where="login" />
        <h1>{t('Вход в панель')}</h1>
        <label>
          {t('Логин')}
          <input value={username} onChange={(e) => setUsername(e.target.value)}
            autoComplete="username" disabled={needOtp} autoFocus required />
        </label>
        <label>
          {t('Пароль')}
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password" disabled={needOtp} required />
        </label>
        {needOtp && (
          <label>
            {t('Код из приложения (2FA)')}
            <input value={otp} onChange={(e) => setOtp(e.target.value)} autoComplete="one-time-code"
              inputMode="numeric" placeholder="123456" autoFocus required />
          </label>
        )}
        {error && <p className="form-error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? t('Проверка…') : t('Войти')}</button>
        {needOtp && (
          <button type="button" className="ghost" disabled={busy}
            onClick={() => { setNeedOtp(false); setOtp(''); setError(null) }}>
            {t('Вернуться к логину и паролю')}
          </button>
        )}
      </form>
    </div>
  )
}
