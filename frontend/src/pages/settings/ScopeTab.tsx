import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  createScopeRule, deleteScopeRule, getDeepWindow, getScanParallel, listScopeRules, setDeepWindow, setScanParallel,
  type Me, type ScopeRule,
} from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'

/** Форма ручного правила (только админ). */
function ScopeRuleForm({ onAdded }: { onAdded: (rule: ScopeRule) => void }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [kind, setKind] = useState<ScopeRule['kind']>('cidr')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function add(e: FormEvent) {
    e.preventDefault()
    const trimmedValue = value.trim()
    if (busy || !trimmedValue) return
    setBusy(true)
    setError(null)
    try {
      const rule = await run(() => createScopeRule(kind, trimmedValue, note.trim()))
      setValue('')
      setNote('')
      onAdded(rule)
    } catch (err) {
      setError(errorText(err, t) || null)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="toolbar" aria-label={t('Добавить правило')} aria-busy={busy} onSubmit={add}>
      <label>
        {t('Тип')}
        <select value={kind} disabled={busy} onChange={(e) => setKind(e.target.value as ScopeRule['kind'])}>
          <option value="cidr">{t('Подсеть')}</option>
          <option value="domain">{t('Домен')}</option>
        </select>
      </label>
      <label>
        {kind === 'cidr' ? t('Подсеть (CIDR)') : t('Домен с поддоменами')}
        <input value={value} onChange={(e) => setValue(e.target.value)} required disabled={busy} maxLength={255}
          placeholder={kind === 'cidr' ? '192.0.2.0/24' : 'example.invalid'} autoComplete="off" spellCheck={false} />
      </label>
      <label style={{ flex: 1 }}>
        {t('Комментарий')}
        <input value={note} onChange={(e) => setNote(e.target.value)} disabled={busy} maxLength={255} />
      </label>
      <button type="submit" disabled={busy || !value.trim()}>{busy ? t('Добавляем…') : t('Добавить')}</button>
      {error && <p className="form-error" role="alert" style={{ flexBasis: '100%' }}>{error}</p>}
    </form>
  )
}

/** Ручные правила допуска: редкий случай поверх разрешений объектов (подсеть для обнаружения и т.п.). */
export function ScopeTab({ me }: { me: Me }) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const isAdmin = me.role === 'admin'
  const [rules, setRules] = useState<ScopeRule[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    listScopeRules().then(setRules).catch((err) => setError(errorText(err, t)))
  }, [t])
  useEffect(load, [load])

  function reload() {
    setError(null)
    load()
  }

  async function remove(r: ScopeRule) {
    if (!confirm(t('Удалить правило {value}?', { value: r.value }))) return
    setError(null)
    try {
      await run(() => deleteScopeRule(r.id))
      load()
    } catch (err) {
      setError(errorText(err, t) || null)
    }
  }

  return (
    <div className="card">
      <h3>{t('Ручные правила')}</h3>
      <p className="muted small">
        {t('Обычно они не нужны: активные проверки разрешаются на карточке объекта. Правило разрешает их для всех объектов в подсети или домене, например подсеть для обнаружения хостов. Правило CIDR разрешает и внутренние адреса, доменное - только публичные адреса домена и поддоменов. Служебные адреса (localhost, link-local, метаданные облака) запрещены всегда.')}
      </p>
      {isAdmin && <ScopeRuleForm onAdded={reload} />}
      {error && <p role="alert" className="form-error">{error}</p>}
      {rules === null ? <p className="muted">{t('Загрузка…')}</p> : rules.length === 0 ? (
        <p className="muted">{t('Правила пока не добавлены.')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>{t('Правило')}</th><th>{t('Комментарий')}</th><th>{t('Добавил')}</th><th /></tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td><span className="muted small">{r.kind === 'cidr' ? t('подсеть') : t('домен')}</span> <span className="mono">{r.value}</span></td>
                  <td>{r.note || '—'}</td>
                  <td className="small">{r.created_by} · {fmtDate(r.created_at, lang)}</td>
                  <td>
                    {isAdmin && (
                      <div className="cell-actions">
                        <button className="ghost danger small-btn" onClick={() => remove(r)}>{t('Удалить')}</button>
                      </div>
                    )}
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

/** Окно глубокого скана: вне его глубокие задачи ждут в очереди. */
export function DeepWindowCard({ me }: { me: Me }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [value, setValue] = useState('')
  const [saved, setSaved] = useState('')
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    getDeepWindow().then((w) => { setValue(w.window); setSaved(w.window) }).catch(() => {})
  }, [])

  async function save(e: FormEvent) {
    e.preventDefault()
    setError(null)
    try {
      const w = await run(() => setDeepWindow(value.trim()))
      setSaved(w.window)
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  return (
    <div className="card">
      <h3>{t('Окно глубокого скана')}</h3>
      <p className="muted small">
        {t('Глубокий профиль внешнего скана нагружает цель сильнее (порты 1-1024 и расширенный список, больше точек TLS и HTTP, дольше Nuclei). Такие задачи сканер берет только в это окно; остальные проверки идут как обычно. Время - UTC, окно может переходить через полночь. Если сбор по SSH идет с того же адреса, что и сканер, OpenSSH 9.8+ может на несколько минут перестать пускать этот адрес после глубокого скана (PerSourcePenalties) - добавьте адрес сканера в PerSourcePenaltyExemptList.')}
      </p>
      {me.role === 'admin' ? (
        <form className="toolbar" onSubmit={save}>
          <input value={value} onChange={(e) => setValue(e.target.value)} placeholder="01:00-05:00" aria-label={t('Окно глубокого скана')} maxLength={11} />
          <button type="submit" disabled={value === saved}>{t('Сохранить')}</button>
        </form>
      ) : <p className="mono">{saved} UTC</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}

const PARALLEL_CHOICES = [1, 2, 3, 4, 5]

/** Сколько проверок сканер выполняет одновременно. Сканер узнает новое значение со следующим запросом задачи. */
export function ScanParallelCard({ me }: { me: Me }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [saved, setSaved] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    getScanParallel().then((v) => setSaved(v.value)).catch(() => {})
  }, [])

  async function choose(value: number) {
    if (value === saved || busy) return
    setBusy(true)
    setError(null)
    try {
      const v = await run(() => setScanParallel(value))
      setSaved(v.value)
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="card">
      <h3>{t('Одновременные проверки')}</h3>
      <p className="muted small">
        {t('Сколько задач сканер выполняет одновременно. Две проверки одного объекта одновременно не идут. Каждый внешний скан занимает до 1 ГБ памяти и заметную долю процессора: на сервере с 2 CPU и 8 ГБ оставьте 1-2, больше - если у сервера есть запас и лимит памяти сканера (KASKAN_MEM_SCANNER) поднят. Новое значение сканер узнает со следующим запросом задачи, уже идущие проверки не прерываются.')}
      </p>
      {me.role === 'admin' ? (
        <div className="segmented" role="radiogroup" aria-label={t('Одновременные проверки')}>
          {PARALLEL_CHOICES.map((n) => (
            <button key={n} type="button" role="radio" aria-checked={saved === n} disabled={busy || saved === null}
              className={saved === n ? 'seg seg-active' : 'seg'} onClick={() => void choose(n)}>
              {n}
            </button>
          ))}
        </div>
      ) : <p className="mono">{saved ?? '-'}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}
