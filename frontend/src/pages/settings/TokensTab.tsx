import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { createToken, listTokens, revokeToken, type ApiTokenRow, type Me } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { ago, within } from '../../system'
import { CopyBox } from '../assets/HostPanel'

const SCOPES: [string, string][] = [
  ['read', 'Чтение: отчеты, выгрузки, объекты, находки, уязвимости и события, только GET. Настройки, пользователи и секреты подключений закрыты.'],
  ['ci', 'Для сборки: отправка SBOM образа на проверку и получение результата. Больше ничего.'],
]

const DAY = 86_400_000

/** API-токены для скриптов и CI. Выпуск требует подтверждения пароля, сам токен показывается один раз. */
export function TokensTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [rows, setRows] = useState<ApiTokenRow[] | null>(null)
  const [form, setForm] = useState(false)
  const [name, setName] = useState('')
  const [scope, setScope] = useState('read')
  const [days, setDays] = useState('90')
  const [created, setCreated] = useState<{ token: string; name: string; scope: string } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    listTokens().then(setRows).catch((err) => setError(errorText(err, t)))
  }, [t])
  useEffect(load, [load])

  const scopes = SCOPES.filter(([id]) => id !== 'ci' || me.role !== 'viewer')

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const res = await run(() => createToken(name.trim(), [scope], days === 'none' ? null : Number(days)))
      setCreated({ token: res.token, name: res.item.name, scope })
      setForm(false)
      setName('')
      load()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  async function revoke(r: ApiTokenRow) {
    if (!confirm(t('Отозвать токен {name}? Скрипты с ним перестанут работать.', { name: r.name }))) return
    try {
      await revokeToken(r.id)
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  const origin = window.location.origin
  const example = created?.scope === 'ci'
    ? `curl -H "Authorization: Bearer ${created.token}" --data-binary @sbom.json "${origin}/api/ci/sbom?project=shop-api"`
    : `curl -H "Authorization: Bearer ${created?.token ?? ''}" "${origin}/api/findings?status=open"`
  const now = Date.now()

  return (
    <>
      <div className="settings-head">
        <div>
          <h2>{t('API-токены')}</h2>
          <p className="muted small">
            {t('Для скриптов и CI: чтение отчетов и находок или отправка SBOM из сборки. Токен ничего не меняет в панели и не открывает настройки. Запрос с токеном: заголовок Authorization: Bearer <токен>.')}
          </p>
        </div>
        {!form && <button type="button" onClick={() => { setForm(true); setCreated(null) }}>{t('Новый токен')}</button>}
      </div>

      {form && (
        <form className="card token-form" onSubmit={submit}>
          <h3>{t('Новый токен')}</h3>
          <div className="token-form-row">
            <label>{t('Название')}
              <input value={name} maxLength={64} required autoFocus placeholder="gitlab-ci shop-api" onChange={(e) => setName(e.target.value)} />
            </label>
            <label>{t('Срок')}
              <select value={days} onChange={(e) => setDays(e.target.value)}>
                <option value="30">{t('30 дней')}</option>
                <option value="90">{t('90 дней')}</option>
                <option value="365">{t('1 год')}</option>
                <option value="none">{t('без срока')}</option>
              </select>
            </label>
          </div>
          <div className="scope-cards" role="radiogroup" aria-label={t('Права')}>
            {scopes.map(([id, text]) => (
              <button key={id} type="button" role="radio" aria-checked={scope === id}
                className={scope === id ? 'scope-card scope-card-active' : 'scope-card'} onClick={() => setScope(id)}>
                <strong className="mono">{id}</strong>
                <span className="small">{t(text)}</span>
              </button>
            ))}
          </div>
          {error && <p role="alert" className="form-error">{error}</p>}
          <div className="actions">
            <button type="submit" disabled={busy || !name.trim()}>{t('Создать')}</button>
            <button type="button" className="ghost" onClick={() => { setForm(false); setError(null) }}>{t('Отмена')}</button>
          </div>
        </form>
      )}

      {created && (
        <div className="card token-created">
          <h3>{t('Токен {name} создан', { name: created.name })}</h3>
          <p className="small">{t('Скопируйте его сейчас: панель хранит только хэш и показать токен еще раз не сможет.')}</p>
          <CopyBox text={created.token} secret={created.token} />
          <p className="small muted">{t('Пример запроса:')}</p>
          <CopyBox text={example} secret={created.token} />
          <div className="actions">
            <button type="button" className="ghost" onClick={() => setCreated(null)}>{t('Я сохранил токен')}</button>
          </div>
        </div>
      )}

      {!form && error && <p role="alert" className="form-error">{error}</p>}

      <div className="card">
        {rows === null ? (
          <p className="muted">{t('Загрузка…')}</p>
        ) : rows.length === 0 ? (
          <p className="muted">{t('Токенов пока нет.')}</p>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>{t('Название')}</th><th>{t('Права')}</th><th>{t('Последнее использование')}</th><th>{t('Истекает')}</th><th /></tr></thead>
              <tbody>
                {rows.map((r) => {
                  const soon = r.expires_at !== null && new Date(r.expires_at).getTime() - now < 7 * DAY
                  return (
                    <tr key={r.id}>
                      <td>
                        <strong>{r.name}</strong>
                        <div className="muted small mono">{r.prefix}…{me.role === 'admin' && r.username !== me.username ? ` · ${r.username}` : ''}</div>
                      </td>
                      <td>{r.scopes.map((s) => <span key={s} className="pill mono">{s}</span>)}</td>
                      <td className="small">
                        {r.last_used_at
                          ? <span title={fmtDate(r.last_used_at, lang)}>{ago(r.last_used_at, t, now)}{r.last_used_ip ? <span className="mono muted"> · {r.last_used_ip}</span> : null}</span>
                          : <span className="muted">{t('еще не использовался')}</span>}
                      </td>
                      <td className={soon ? 'small nowrap token-soon' : 'small nowrap'} title={r.expires_at ? fmtDate(r.expires_at, lang) : undefined}>
                        {r.expires_at ? within(r.expires_at, t, now) : t('без срока')}
                      </td>
                      <td className="actions-cell"><button type="button" className="ghost danger small-btn" onClick={() => revoke(r)}>{t('Отозвать')}</button></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <p className="muted small">
        {t('Токены отзываются сами, когда владельцу меняют пароль или роль, отключают учетку или сбрасывают 2FA. Отозванный токен перестает работать сразу: интеграция, которая им пользуется, сломается.')}
      </p>
    </>
  )
}
