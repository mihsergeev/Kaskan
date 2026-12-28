import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  changePassword,
  listSessions,
  revokeOtherSessions,
  revokeSession,
  twofaDisable,
  type Me,
  type SessionRow,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate, shortAgent } from '../../format'
import { useI18n } from '../../i18n'
import { ROLE_LABEL } from '../../roles'
import { useUiModeSwitch } from '../../uiMode'
import { TwoFAModal } from './TwoFAModal'

export function ProfileTab({ me, onMe }: { me: Me; onMe: (me: Me) => void }) {
  const { t, lang } = useI18n()
  return (
    <>
      <div className="grid">
        <div className="card">
          <h3>{t('Учетная запись')}</h3>
          <p><span className="muted">{t('Логин')}:</span> <strong>{me.username}</strong></p>
          <p><span className="muted">{t('Роль')}:</span> {t(ROLE_LABEL[me.role])}</p>
          <p><span className="muted">{t('Последний вход')}:</span> {fmtDate(me.last_login_at, lang)}</p>
        </div>
        <TwoFACard me={me} onMe={onMe} />
      </div>
      <UiModeCard />
      <PasswordCard />
      <SessionsCard />
    </>
  )
}

/** Вид интерфейса: полный (инженер ИБ) или простой. Права не меняются: их задает роль. */
export function UiModeCard() {
  const { t } = useI18n()
  const { mode, busy, error, change } = useUiModeSwitch()
  const options: [typeof mode, string, string][] = [
    ['full', t('Полный - для инженера ИБ'),
      t('Все разделы и подробности: сканы, события, каталог уязвимостей, CVSS, EPSS, пакеты, доказательства.')],
    ['simple', t('Простой'),
      t('Главное: что плохо и что сделать. Обзор, объекты, находки и отчеты, технические подробности свернуты.')],
  ]
  return (
    <div className="card ui-mode-card">
      <h3>{t('Вид интерфейса')}</h3>
      <div className="ui-mode-options" role="radiogroup" aria-label={t('Вид интерфейса')}>
        {options.map(([id, label, hint]) => (
          <label key={id} className={mode === id ? 'ui-mode-option ui-mode-option-active' : 'ui-mode-option'}>
            <input type="radio" name="ui-mode" value={id} checked={mode === id} disabled={busy}
              onChange={() => { void change(id) }} />
            <span>
              <strong>{label}</strong>
              <span className="muted small">{hint}</span>
            </span>
          </label>
        ))}
      </div>
      <p className="muted small">{t('Вид меняет только то, что показано. Права доступа задает роль, они не меняются. Переключить можно и в меню шестеренки.')}</p>
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}

function TwoFACard({ me, onMe }: { me: Me; onMe: (me: Me) => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [open, setOpen] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function disable() {
    if (!confirm(t('Отключить двухфакторную аутентификацию?'))) return
    setError(null)
    try {
      onMe(await run(twofaDisable))
    } catch (err) {
      setError(errorText(err, t) || null)
    }
  }

  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Двухфакторная аутентификация')}</h3>
        {me.totp_enabled
          ? <span className="pill pill-ok">{t('включена')}</span>
          : <span className="pill pill-warn">{t('выключена')}</span>}
      </div>
      <p className="muted small">
        {t('Код из приложения спрашивается при каждом входе и перед чувствительными действиями.')}
      </p>
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        {me.totp_enabled
          ? <button className="ghost danger" onClick={disable}>{t('Отключить 2FA')}</button>
          : <button onClick={() => setOpen(true)}>{t('Включить 2FA')}</button>}
      </div>
      {open && (
        <TwoFAModal onClose={() => setOpen(false)} onDone={(m) => { setOpen(false); onMe(m) }} />
      )}
    </div>
  )
}

function PasswordCard() {
  const { t } = useI18n()
  // при включенной 2FA бэкенд просит подтверждение (пароль и код), потом смена повторяется
  const { run } = useElevation()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [ok, setOk] = useState(false)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setOk(false)
    if (next !== repeat) {
      setError(t('Новые пароли не совпадают'))
      return
    }
    setBusy(true)
    try {
      await run(() => changePassword(current, next))
      setOk(true)
      setCurrent('')
      setNext('')
      setRepeat('')
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="card">
      <h3>{t('Смена пароля')}</h3>
      <form className="form-stack" onSubmit={submit}>
        <div className="form-row">
          <label>
            {t('Текущий пароль')}
            <input type="password" autoComplete="current-password" value={current}
              onChange={(e) => setCurrent(e.target.value)} required />
          </label>
          <label>
            {t('Новый пароль')}
            <input type="password" autoComplete="new-password" minLength={10} value={next}
              onChange={(e) => setNext(e.target.value)} required />
          </label>
          <label>
            {t('Повторите новый пароль')}
            <input type="password" autoComplete="new-password" minLength={10} value={repeat}
              onChange={(e) => setRepeat(e.target.value)} required />
          </label>
        </div>
        <p className="muted small">{t('Не короче 10 символов. После смены все другие сессии будут закрыты.')}</p>
        {error && <p role="alert" className="form-error">{error}</p>}
        {ok && <p className="form-ok">{t('Пароль изменен, другие сессии закрыты')}</p>}
        <div className="actions">
          <button type="submit" disabled={busy}>{t('Сменить пароль')}</button>
        </div>
      </form>
    </div>
  )
}

function SessionsCard() {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<SessionRow[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    listSessions().then(setRows).catch((err) => setError(errorText(err, t)))
  }, [t])

  useEffect(load, [load])

  async function act(fn: () => Promise<void>) {
    setError(null)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  const others = rows?.filter((r) => !r.current).length ?? 0
  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Активные сессии')}</h3>
        <button className="ghost small-btn" disabled={!others}
          onClick={() => act(revokeOtherSessions)}>
          {t('Завершить все, кроме текущей')}
        </button>
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows === null ? (
        <p className="muted">{t('Загрузка…')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>{t('Устройство')}</th>
                <th>IP</th>
                <th>{t('Начало')}</th>
                <th>{t('Активность')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td title={r.user_agent}>
                    {shortAgent(r.user_agent)}{' '}
                    {r.current && <span className="pill pill-ok">{t('текущая')}</span>}
                  </td>
                  <td className="mono nowrap">{r.ip}</td>
                  <td className="nowrap">{fmtDate(r.created_at, lang)}</td>
                  <td className="nowrap">{fmtDate(r.last_seen_at, lang)}</td>
                  <td>
                    <div className="cell-actions">
                      {!r.current && (
                        <button className="ghost danger small-btn" onClick={() => act(() => revokeSession(r.id))}>
                          {t('Завершить')}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
