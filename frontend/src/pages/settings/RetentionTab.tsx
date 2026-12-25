import { useEffect, useState } from 'react'
import { getRetention, setRetention, type Retention, type RetentionKey } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { fmtSize } from '../../system'

const LABELS: Record<RetentionKey, [string, string]> = {
  jobs: ['Завершенные задачи сканов', 'С результатами. Последняя задача каждого вида у объекта остается.'],
  finding_events: ['История находок', 'Когда находка появилась, исправилась, кто менял статус.'],
  alerts: ['События оповещений', 'Лента событий и то, что уходило в каналы.'],
  audit_log: ['Журнал действий', 'Не меньше года.'],
  host_snapshots: ['Старые снимки серверов', 'Их и так не больше 10 на сервер; последний снимок остается всегда.'],
  fixed_findings: ['Исправленные находки', 'Пропадут из отчетов, а вернувшаяся проблема заведется заново, без своей истории.'],
}

const DAYS: Record<number, string> = {
  0: 'Хранить всегда',
  30: '30 дней',
  90: '90 дней',
  180: '180 дней',
  365: '1 год',
  730: '2 года',
  1095: '3 года',
}

const REFERENCES: Record<string, string> = {
  vulns: 'CVE: описания, оценки, KEV, EPSS, эксплойты',
  osv_advisories: 'Бюллетени OSV',
  osv_affected: 'Уязвимые версии пакетов OSV',
}

/** Сроки хранения истории: ночная чистка по категориям. Только админ, изменение - с паролем. */
export function RetentionTab() {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [data, setData] = useState<Retention | null>(null)
  const [draft, setDraft] = useState<Partial<Record<RetentionKey, number>>>({})
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    getRetention().then(setData).catch((err) => setError(errorText(err, t)))
  }, [t])

  if (!data) {
    return <div className="card">{error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Загрузка…')}</p>}</div>
  }

  const changed = data.categories.filter((c) => draft[c.key] !== undefined && draft[c.key] !== c.days)
  const dayLabel = (d: number) => t(DAYS[d] ?? '{n} дн.', { n: d })

  async function save() {
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      const next = await run(() => setRetention(Object.fromEntries(changed.map((c) => [c.key, draft[c.key]]))))
      setData(next)
      setDraft({})
      setSaved(true)
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <div className="card">
        <h3>{t('Сроки хранения истории')}</h3>
        <p className="small">
          {t('Раз в сутки ночью панель удаляет записи старше выбранного срока, небольшими пачками. Удаленное не вернуть, только из бэкапа.')}
        </p>
        <p className="small muted">
          {data.last_run_at
            ? t('Последняя чистка: {date}', { date: fmtDate(data.last_run_at, lang) })
            : t('Чистки еще не было')}
          {data.unfinished.length > 0 && <> · {t('не все успели удалить, остаток уйдет следующей ночью')}</>}
        </p>
        <div className="table-wrap">
          <table className="data retention-table">
            <thead>
              <tr>
                <th>{t('Что хранится')}</th>
                <th>{t('Хранить')}</th>
                <th>{t('Записей')}</th>
                <th>{t('Место')}</th>
                <th title={t('Сколько записей старше срока сейчас')}>{t('К удалению')}</th>
                <th title={t('Сколько удалила последняя чистка')}>{t('Удалено')}</th>
              </tr>
            </thead>
            <tbody>
              {data.categories.map((c) => {
                const [label, hint] = LABELS[c.key] ?? [c.key, '']
                const value = draft[c.key] ?? c.days
                return (
                  <tr key={c.key}>
                    <td>
                      <div>{t(label)}</div>
                      {hint && <div className="small muted">{t(hint)}</div>}
                    </td>
                    <td>
                      <select value={value} aria-label={t(label)}
                        onChange={(e) => { setSaved(false); setDraft({ ...draft, [c.key]: Number(e.target.value) }) }}>
                        {c.choices.map((d) => (
                          <option key={d} value={d}>
                            {d === c.default ? t('{label} *', { label: dayLabel(d) }) : dayLabel(d)}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="nowrap">{c.rows.toLocaleString(lang)}</td>
                    <td className="nowrap">{fmtSize(c.size)}</td>
                    <td className="nowrap">{c.days ? c.expired.toLocaleString(lang) : '—'}</td>
                    <td className="nowrap">{c.deleted === null ? '—' : c.deleted.toLocaleString(lang)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
        <p className="small muted">
          {t('* - срок по умолчанию.')}{' '}
          {t('Место - размер таблицы вместе с индексами; у исправленных находок - их доля в таблице находок. После чистки база не уменьшается сразу: освободившееся место занимают новые записи.')}
        </p>
        {error && <p role="alert" className="form-error">{error}</p>}
        <div className="actions">
          {saved && <span className="muted small">{t('Сроки сохранены')}</span>}
          <button type="button" disabled={busy || changed.length === 0} onClick={() => void save()}>
            {busy ? t('Сохранение…') : t('Сохранить')}
          </button>
        </div>
      </div>

      <div className="card">
        <h3>{t('Справочники уязвимостей')}</h3>
        <p className="small">
          {t('Это копии баз источников (CVE List, NVD, OSV и других): они обновляются сами, и их чистка здесь не настраивается.')}
        </p>
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{t('Справочник')}</th><th>{t('Записей, примерно')}</th><th>{t('Место')}</th></tr></thead>
            <tbody>
              {data.references.map((r) => (
                <tr key={r.table}>
                  <td>
                    <div>{REFERENCES[r.table] ? t(REFERENCES[r.table]) : r.table}</div>
                    <div className="small muted mono">{r.table}</div>
                  </td>
                  <td className="nowrap">{r.rows.toLocaleString(lang)}</td>
                  <td className="nowrap">{fmtSize(r.size)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  )
}
