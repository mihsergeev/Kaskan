import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  createUser,
  deleteUser,
  getUiModeDefault,
  listUsers,
  putUiModeDefault,
  resetUser2fa,
  resetUserPassword,
  updateUser,
  type Me,
  type Role,
  type UiMode,
  type User,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { Menu } from '../../Menu'
import { Modal } from '../../Modal'
import { ROLES, ROLE_HINT, ROLE_LABEL } from '../../roles'
import { uiModeOf } from '../../uiMode'

/** Вид интерфейса в списке и формах: полный - для инженера ИБ, простой - для остальных. */
const UI_MODES: [UiMode, string][] = [['full', 'полный'], ['simple', 'простой']]

export function UsersTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [users, setUsers] = useState<User[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [resetFor, setResetFor] = useState<User | null>(null)
  // вид интерфейса для новых пользователей (настройка панели); null - еще не загрузился
  const [defMode, setDefMode] = useState<UiMode | null>(null)

  const load = useCallback(() => {
    listUsers().then(setUsers).catch((err) => setError(errorText(err, t)))
  }, [t])

  useEffect(load, [load])
  useEffect(() => { getUiModeDefault().then((r) => setDefMode(r.ui_mode)).catch(() => {}) }, [])

  async function saveDefault(mode: UiMode) {
    setError(null)
    try {
      setDefMode((await putUiModeDefault(mode)).ui_mode)
    } catch (err) {
      setError(errorText(err, t) || null)
    }
  }

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    try {
      await run(fn)
      load()
    } catch (err) {
      setError(errorText(err, t) || null)
    }
  }

  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Пользователи')}</h3>
        <button onClick={() => setCreating(true)}>{t('Добавить пользователя')}</button>
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      {users === null ? (
        <p className="muted">{t('Загрузка…')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>{t('Логин')}</th>
                <th>{t('Роль')}</th>
                <th>{t('Вид интерфейса')}</th>
                <th>{t('Статус')}</th>
                <th>2FA</th>
                <th>{t('Последний вход')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = u.id === me.id
                return (
                  <tr key={u.id}>
                    <td>
                      <strong>{u.username}</strong>{' '}
                      {self && <span className="pill">{t('это вы')}</span>}
                    </td>
                    <td>
                      {self ? t(ROLE_LABEL[u.role]) : (
                        <select value={u.role} aria-label={t('Роль')}
                          onChange={(e) => act(() => updateUser(u.id, { role: e.target.value as Role }))}>
                          {ROLES.map((r) => <option key={r} value={r}>{t(ROLE_LABEL[r])}</option>)}
                        </select>
                      )}
                    </td>
                    <td>
                      {self ? <a href="#/settings/profile">{t(UI_MODES.find(([m]) => m === uiModeOf(u))![1])}</a> : (
                        <select value={uiModeOf(u)} aria-label={t('Вид интерфейса')}
                          onChange={(e) => act(() => updateUser(u.id, { ui_mode: e.target.value as UiMode }))}>
                          {UI_MODES.map(([m, l]) => <option key={m} value={m}>{t(l)}</option>)}
                        </select>
                      )}
                    </td>
                    <td>
                      {u.disabled
                        ? <span className="pill pill-danger">{t('отключен')}</span>
                        : <span className="pill pill-ok">{t('активен')}</span>}
                    </td>
                    <td>{u.totp_enabled ? t('да') : <span className="muted">{t('нет')}</span>}</td>
                    <td className="nowrap">{fmtDate(u.last_login_at, lang)}</td>
                    <td>
                      <div className="cell-actions">
                        {!self && (
                          <Menu
                            className="ghost small-btn"
                            label={t('Действия') + ' ▾'}
                            items={[
                              { label: t('Сбросить пароль'), onClick: () => setResetFor(u) },
                              {
                                label: t('Сбросить 2FA'),
                                disabled: !u.totp_enabled,
                                onClick: () => act(() => resetUser2fa(u.id)),
                              },
                              {
                                label: u.disabled ? t('Включить') : t('Отключить'),
                                onClick: () => act(() => updateUser(u.id, { disabled: !u.disabled })),
                              },
                              { divider: true },
                              {
                                label: t('Удалить'),
                                danger: true,
                                onClick: () => {
                                  if (confirm(t('Удалить пользователя {name}?', { name: u.username }))) {
                                    act(() => deleteUser(u.id))
                                  }
                                },
                              },
                            ]}
                          />
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small" style={{ marginTop: '0.75rem' }}>
        {ROLES.map((r) => `${t(ROLE_LABEL[r])}: ${t(ROLE_HINT[r])}`).join(' · ')}
      </p>
      {defMode && (
        <div className="ui-mode-default">
          <label>
            {t('Вид интерфейса для новых пользователей')}
            <select value={defMode} onChange={(e) => { void saveDefault(e.target.value as UiMode) }}>
              {UI_MODES.map(([m, l]) => <option key={m} value={m}>{t(l)}</option>)}
            </select>
          </label>
          <p className="muted small">
            {t('Простой вид прячет разделы и подробности для специалиста, права задает роль. Существующих пользователей настройка не меняет.')}
          </p>
        </div>
      )}
      {creating && <CreateUserModal defMode={defMode ?? 'full'} onClose={() => setCreating(false)}
        onDone={() => { setCreating(false); load() }} />}
      {resetFor && <ResetPasswordModal user={resetFor} onClose={() => setResetFor(null)} />}
    </div>
  )
}

function CreateUserModal({ defMode, onClose, onDone }: { defMode: UiMode; onClose: () => void; onDone: () => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [username, setUsername] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [mode, setMode] = useState<UiMode>(defMode)
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await run(() => createUser(username.trim(), role, password, mode))
      onDone()
    } catch (err) {
      setError(errorText(err, t) || null)
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Новый пользователь')} onClose={onClose}>
      <form className="form-stack" onSubmit={submit}>
        <label>
          {t('Логин')}
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required
            pattern="[A-Za-z0-9][A-Za-z0-9._\-]{1,63}" title={t('Латиница, цифры, точка, дефис, подчеркивание')} />
        </label>
        <label>
          {t('Роль')}
          <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => <option key={r} value={r}>{t(ROLE_LABEL[r])}</option>)}
          </select>
        </label>
        <label>
          {t('Вид интерфейса')}
          <select value={mode} onChange={(e) => setMode(e.target.value as UiMode)}>
            {UI_MODES.map(([m, l]) => <option key={m} value={m}>{t(l)}</option>)}
          </select>
        </label>
        <label>
          {t('Временный пароль')}
          <input type="password" autoComplete="new-password" minLength={10} value={password}
            onChange={(e) => setPassword(e.target.value)} required />
        </label>
        <p className="muted small">{t('Передайте пароль пользователю отдельно, он сменит его в профиле.')}</p>
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
          <button type="submit" disabled={busy}>{t('Создать')}</button>
        </div>
      </form>
    </Modal>
  )
}

function ResetPasswordModal({ user, onClose }: { user: User; onClose: () => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await run(() => resetUserPassword(user.id, password))
      onClose()
    } catch (err) {
      setError(errorText(err, t) || null)
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Новый пароль для {name}', { name: user.username })} onClose={onClose}>
      <form className="form-stack" onSubmit={submit}>
        <label>
          {t('Временный пароль')}
          <input type="password" autoComplete="new-password" minLength={10} value={password}
            onChange={(e) => setPassword(e.target.value)} autoFocus required />
        </label>
        <p className="muted small">{t('Все сессии пользователя будут закрыты.')}</p>
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
          <button type="submit" disabled={busy}>{t('Сохранить')}</button>
        </div>
      </form>
    </Modal>
  )
}
