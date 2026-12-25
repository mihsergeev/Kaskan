import { useState, type FormEvent } from 'react'
import { ApiError, setVendorFix, type FindingDetail, type VendorDecision } from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'

// «Исправлено поставщиком» (backend/app/vendor_fix.py): решение оператора с доказательством,
// привязанное к установленной сборке. Тексты решения - ввод людей: только текст, ссылка - только http(s).

// без пробелов, кавычек, угловых скобок и обратной косой (как backend/app/vendor_fix.check_url)
const HTTP = /^https?:\/\/[^\s\x22<>\\^\x60{|}]+$/i

function EvidenceLink({ href }: { href: string }) {
  if (!HTTP.test(href)) return <span className="mono small break">{href}</span>
  return <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="break">{href}</a>
}

export function VendorFixView({ d }: { d: VendorDecision }) {
  const { t, lang } = useI18n()
  return (
    <section className="fm-ubuntu ok" aria-label={t('Исправлено поставщиком')}>
      <p className="fm-ubuntu-head">
        {t('Исправлено поставщиком')} · {d.by} · {fmtDate(d.at, lang)}
      </p>
      <p className="fm-text break">{d.reason}</p>
      <ul className="fm-ubuntu-copies">
        {d.url && <li className="ok"><span className="muted small">{t('Ссылка')}: </span><EvidenceLink href={d.url} /></li>}
        {d.artifact && <li className="ok"><span className="muted small">{t('Артефакт')}: </span><span className="mono break">{d.artifact}</span></li>}
        {d.copies.map((c, i) => (
          <li key={i} className={c.integrity === 'changed' ? 'bad' : 'ok'}>
            <span className="mono break">{c.path || `${c.package ?? ''} ${c.version ?? ''}`}</span>
            {c.path && c.package && <span className="muted small"> · {t('владелец {pkg} {v}', { pkg: c.package, v: c.version ?? '' })}</span>}
            {c.path && !c.package && c.sha256 && <span className="muted small"> · SHA-256 <span className="mono" title={c.sha256}>{c.sha256.slice(0, 12)}…</span></span>}
            {c.integrity === 'changed' && <div className="small">{t('файлы пакета на сервере отличаются от пакета: решение принято с этой пометкой')}</div>}
          </li>
        ))}
      </ul>
      <p className="small muted">{t('Решение снимется само, если на сервере сменится версия пакета или SHA-256 файла, изменятся файлы пакета или появится другая копия.')}</p>
    </section>
  )
}

export function VendorFixForm({ f, onDone, onCancel }: {
  f: FindingDetail
  onDone: (f: FindingDetail, applied: number) => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const [reason, setReason] = useState('')
  const [url, setUrl] = useState('')
  const [artifact, setArtifact] = useState('')
  const [all, setAll] = useState(false)
  const [ack, setAck] = useState(false)
  // файлы deb-пакета копии отличаются от пакета: решение - только с явной пометкой. У пакета ОС
  // копий в карточке нет - о них сообщает отказ сервера (file_changed)
  const [askAck, setAskAck] = useState(false)
  const changed = (f.copies ?? []).filter((c) => c.integrity === 'changed')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const others = f.same_package_open ?? 0

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    const link = url.trim()
    if (!link && !artifact.trim()) {
      setError(t('Нужна ссылка или артефакт (имя патча).'))
      return
    }
    if (link && !HTTP.test(link)) {
      setError(t('Ссылка не похожа на адрес http(s)://хост/путь.'))
      return
    }
    setBusy(true)
    try {
      const r = await setVendorFix(f.id, { reason: reason.trim(), url: link, artifact: artifact.trim(), same_package: all, accept_changed: ack })
      onDone(r.finding, r.applied)
    } catch (err) {
      if (err instanceof ApiError && err.reason === 'file_changed') setAskAck(true)
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="form-stack decision fm-pad" onSubmit={submit}>
      <p className="small muted">
        {t('Для случаев, когда исправление есть в сборке поставщика (патч в исходном пакете), а записи о нем в базах нет. Решение привязано к установленной версии пакета и снимется само, если она сменится.')}
        {' '}{t('Копия без deb-пакета (бинарник, venv) привязывается к SHA-256 файла.')}
      </p>
      <label>
        {t('Обоснование')}
        <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={3} maxLength={1000} required autoFocus
          placeholder={t('Например: патч есть в debian/patches пакета этой версии')} />
      </label>
      <label>
        {t('Ссылка (http или https)')}
        <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} maxLength={500} inputMode="url"
          placeholder="https://" />
      </label>
      <label>
        {t('Артефакт (имя патча)')}
        <input value={artifact} onChange={(e) => setArtifact(e.target.value)} maxLength={200} className="mono" />
      </label>
      {(changed.length > 0 || askAck) && (
        <label className="check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} required />
          {t('Файлы пакета на сервере отличаются от пакета ({paths}). Решение относится к этой измененной копии и снимется, если файлы изменятся снова.', { paths: changed.map((c) => c.path).join(', ') || f.package })}
        </label>
      )}
      {others > 0 && (
        <label className="check">
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
          {t('То же для других открытых уязвимостей этого пакета на объекте ({n})', { n: others })}
        </label>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        <button type="button" className="ghost" onClick={onCancel}>{t('Отмена')}</button>
        <button type="submit" disabled={busy}>{t('Сохранить')}</button>
      </div>
    </form>
  )
}
