import { useEffect, useState, type FormEvent } from 'react'
import QRCode from 'qrcode'
import { twofaEnable, twofaSetup, type Me } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { Modal } from '../../Modal'

/** Включение 2FA: подтверждение пароля -> QR и секрет -> первый код. */
export function TwoFAModal({ onClose, onDone }: { onClose: () => void; onDone: (me: Me) => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [secret, setSecret] = useState<string | null>(null)
  const [qr, setQr] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let alive = true
    run(twofaSetup)
      .then(async ({ secret, otpauth_uri }) => {
        if (!alive) return
        setSecret(secret)
        setQr(await QRCode.toDataURL(otpauth_uri, { margin: 1, width: 400 }))
      })
      .catch((err) => {
        if (!alive) return
        const text = errorText(err, t)
        if (text) setError(text)
        else onClose()
      })
    return () => {
      alive = false
    }
    // setup запрашивается один раз при открытии окна
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      onDone(await run(() => twofaEnable(code.trim())))
    } catch (err) {
      setError(errorText(err, t) || null)
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Двухфакторная аутентификация')} onClose={onClose}>
      {secret ? (
        <form className="form-stack" onSubmit={submit}>
          <p className="muted small">
            {t('Отсканируйте QR-код в приложении-аутентификаторе (Aegis, 2FAS, Google Authenticator, KeePassXC) или введите секрет вручную.')}
          </p>
          {qr && <img className="qr" src={qr} alt={t('QR-код для приложения')} />}
          <div className="secret-box mono">{secret}</div>
          <label>
            {t('Код из приложения')}
            <input inputMode="numeric" autoComplete="one-time-code" placeholder="123456" value={code}
              onChange={(e) => setCode(e.target.value)} autoFocus required />
          </label>
          {error && <p role="alert" className="form-error">{error}</p>}
          <div className="actions">
            <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
            <button type="submit" disabled={busy}>{t('Включить 2FA')}</button>
          </div>
        </form>
      ) : (
        <>
          {error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Загрузка…')}</p>}
          <div className="actions">
            <button type="button" className="ghost" onClick={onClose}>{t('Закрыть')}</button>
          </div>
        </>
      )}
    </Modal>
  )
}
