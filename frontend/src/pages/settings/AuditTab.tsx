import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { listAudit, type AuditRow } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { latestOnly } from '../../latest'

const PAGE = 100

// Человекочитаемые названия событий. Неизвестное событие показывается как есть.
const ACTION_LABEL: Record<string, string> = {
  login_ok: 'Вход',
  login_fail: 'Неудачный вход',
  login_2fa_fail: 'Неверный код 2FA при входе',
  login_lockout: 'Блокировка входа после перебора',
  login_blocked: 'Вход заблокирован',
  totp_lockout: 'Блокировка кодов 2FA после перебора',
  totp_blocked: 'Код 2FA отклонен: блокировка',
  admin_reset: 'Аварийный сброс администратора',
  notify_channel_test: 'Тест канала оповещений',
  notify_channel_discover: 'Поиск чатов Telegram',
  logout: 'Выход',
  elevate: 'Подтверждение пароля',
  elevate_fail: 'Неудачное подтверждение пароля',
  password_change: 'Смена пароля',
  password_change_fail: 'Неудачная смена пароля',
  session_revoke: 'Завершение сессии',
  session_revoke_others: 'Завершение других сессий',
  '2fa_setup': 'Начата настройка 2FA',
  '2fa_enable': '2FA включена',
  '2fa_disable': '2FA отключена',
  user_create: 'Создан пользователь',
  user_update: 'Изменен пользователь',
  user_password_reset: 'Сброшен пароль пользователя',
  user_2fa_reset: 'Сброшена 2FA пользователя',
  user_delete: 'Удален пользователь',
  panel_errors_resolve: 'Ошибки панели разобраны',
  panel_errors_reopen: 'Ошибки панели возвращены в неразобранные',
  branding_set: 'Изменен логотип организации',
  branding_clear: 'Удален логотип организации',
  branding_reset: 'Сброшено оформление',
  branding_company_set: 'Изменено название организации',
}

export function AuditTab() {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<AuditRow[] | null>(null)
  const [more, setMore] = useState(false)
  const [username, setUsername] = useState('')
  const [action, setAction] = useState('')
  const [error, setError] = useState<string | null>(null)
  // применяется только ответ последнего запроса: смена фильтра отменяет и прежний поиск, и «показать еще»
  const [start] = useState(latestOnly)

  const load = useCallback(
    (before?: number) => {
      setError(null)
      // новый фильтр: прежние строки убираем сразу, иначе «показать еще» дописал бы к ним строки нового
      if (!before) setRows(null)
      const isLatest = start()
      listAudit({ limit: PAGE, before_id: before, username: username.trim(), action })
        .then((page) => {
          if (!isLatest()) return
          setRows((prev) => (before && prev ? [...prev, ...page] : page))
          setMore(page.length === PAGE)
        })
        .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
    },
    [username, action, t, start],
  )

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => load(), [action])

  function filter(e: FormEvent) {
    e.preventDefault()
    load()
  }

  return (
    <div className="card">
      <h3>{t('Журнал действий')}</h3>
      <form className="toolbar" onSubmit={filter}>
        <label>
          {t('Пользователь')}
          <input value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label>
          {t('Событие')}
          <select value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="">{t('Все')}</option>
            {Object.entries(ACTION_LABEL).map(([k, v]) => <option key={k} value={k}>{t(v)}</option>)}
          </select>
        </label>
        <button type="submit" className="ghost">{t('Показать')}</button>
      </form>
      {error && <p role="alert" className="form-error">{error}</p>}
      {rows === null ? (
        <p className="muted">{t('Загрузка…')}</p>
      ) : rows.length === 0 ? (
        <p className="muted">{t('Записей нет')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>{t('Время')}</th>
                <th>{t('Пользователь')}</th>
                <th>{t('Событие')}</th>
                <th>{t('Цель')}</th>
                <th>IP</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="nowrap">{fmtDate(r.ts, lang)}</td>
                  <td>{r.username || '—'}</td>
                  <td>
                    {ACTION_LABEL[r.action] ? t(ACTION_LABEL[r.action]) : <code>{r.action}</code>}
                    {r.detail && <span className="muted small"> · {r.detail}</span>}
                  </td>
                  <td>{r.target || '—'}</td>
                  <td className="mono nowrap">{r.ip || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {more && rows && (
        <div className="actions">
          <button className="ghost" onClick={() => load(rows[rows.length - 1].id)}>{t('Показать еще')}</button>
        </div>
      )}
    </div>
  )
}
