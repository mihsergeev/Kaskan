import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { getFinding, setFindingStatus, type FindingDetail, type Me } from '../../api'
import { errorText } from '../../errors'
import { fmtDate, inputDay } from '../../format'
import { useI18n } from '../../i18n'
import {
  ENGINE_LABEL, FINDING_STATUS_LABEL, PRIORITY_CLASS, PRIORITY_HINT, SEVERITY_LABEL, SOURCE_LABEL, findingText, isOldKernel, isPackageSource,
} from '../../labels'
import { SeverityMark } from '../../glyphs'
import { Modal } from '../../Modal'
import { CopyBox } from '../assets/HostPanel'
import { FindingGuide } from './FindingGuide'
import { K8sMitigationView } from './K8sMitigation'
import { CopyRow, GoProvenanceView } from './Provenance'
import { RelatedFindings } from './SharedPlace'
import { UbuntuBasisView } from './UbuntuBasis'
import { VendorFixForm, VendorFixView } from './VendorFix'
import { VulnModal } from '../vulns/VulnModal'
import { VulnScore } from '../vulns/VulnsPage'
import { ForSpecialist, useUiMode } from '../../uiMode'

const EVENT_LABEL: Record<string, string> = {
  opened: 'обнаружена',
  fixed: 'исправлена (не найдена сканом)',
  reopened: 'найдена снова',
  moved: 'место изменилось (адрес CDN)',
  accept_expired: 'истек срок принятого риска',
}

type Section = 'evidence' | 'details' | 'related' | 'desc' | 'refs' | 'history'

/** Ссылка только на http(s): адреса приходят от инструментов и из шаблонов. */
function SafeLink({ href }: { href: string }) {
  if (!/^https?:\/\//i.test(href)) return <span className="mono small">{href}</span>
  return <a href={href} target="_blank" rel="noopener noreferrer nofollow" className="break">{href}</a>
}

/** Команда обновления для пакета ОС на сервере. Образы и пакеты языков
 * обновляются пересборкой, для них команды нет. */
function upgradeCommand(f: FindingDetail): string {
  if (f.source === 'pkg' && isOldKernel(f)) {
    return f.location.startsWith('deb:') ? 'sudo apt-get autoremove --purge' : 'sudo dnf remove --oldinstallonly'
  }
  if (f.source !== 'pkg' || !f.fix_version) return ''
  if (f.location.startsWith('deb:')) return 'sudo apt update && sudo apt upgrade'
  if (f.location.startsWith('apk:')) return 'sudo apk update && sudo apk upgrade'
  return ''
}

function Metric({ label, value, note, tone }: { label: string; value: ReactNode; note?: ReactNode; tone?: string }) {
  return (
    <div className={`fm-metric${tone ? ` ${tone}` : ''}`}>
      <span className="fm-metric-label">{label}</span>
      <span className="fm-metric-value">{value}</span>
      {note && <span className="fm-metric-note">{note}</span>}
    </div>
  )
}

export function FindingModal({ id, me, onClose, onChanged }: {
  id: number
  me: Me
  onClose: () => void
  onChanged: () => void
}) {
  const { t, lang } = useI18n()
  // простой вид: вместо CVSS, EPSS и KEV - одна строка «насколько опасно», подробности свернуты
  const { simple } = useUiMode()
  const canEdit = me.role !== 'viewer'
  const [f, setF] = useState<FindingDetail | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [mode, setMode] = useState<'accepted' | 'false_positive' | 'vendor_fix' | null>(null)
  const [applied, setApplied] = useState<number | null>(null)
  const [note, setNote] = useState('')
  const [until, setUntil] = useState('')
  const [busy, setBusy] = useState(false)
  const [vuln, setVuln] = useState<string | null>(null)
  const [open, setOpen] = useState<Section | '' | null>(null)
  // та же проблема на другом объекте открывается в этой же карточке (блок «На других объектах»)
  const [cur, setCur] = useState(id)

  useEffect(() => {
    // ответ по прежней карточке, пришедший после перехода к другой, не подменяет ее: кнопки
    // статуса меняют cur, и с чужими подробностями на экране решение ушло бы не той находке
    let live = true
    getFinding(cur).then((d) => { if (live) setF(d) }).catch((err) => { if (live) setError(errorText(err, t)) })
    return () => { live = false }
  }, [cur, t])

  function openRelated(next: number) {
    setF(null)
    setError(null)
    setMode(null)
    setApplied(null)
    setOpen(null)
    setCur(next)
  }

  async function change(status: 'open' | 'accepted' | 'false_positive', e?: FormEvent) {
    e?.preventDefault()
    if (busy) return
    // одни пробелы - не причина: бэкенд отклонил бы их как note_required
    if (status === 'false_positive' && !note.trim()) {
      setError(t('Напишите, почему это ложное срабатывание'))
      return
    }
    setError(null)
    setBusy(true)
    try {
      const untilIso = status === 'accepted' && until ? new Date(`${until}T23:59:59`).toISOString() : null
      setF(await setFindingStatus(cur, status, note.trim(), untilIso))
      setMode(null)
      setApplied(null)
      setNote('')
      onChanged()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  const eventLabel = (kind: string) => {
    if (EVENT_LABEL[kind]) return t(EVENT_LABEL[kind])
    const m = /^status:(\w+)->(\w+)$/.exec(kind)
    if (m) {
      const to = m[2] as keyof typeof FINDING_STATUS_LABEL
      return t('статус: {s}', { s: t(FINDING_STATUS_LABEL[to] ?? to) })
    }
    return kind
  }

  if (!f) {
    return (
      <Modal title={t('Находка')} onClose={onClose} wide>
        {error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Загрузка…')}</p>}
      </Modal>
    )
  }

  const isPkg = isPackageSource(f.source)
  const [title, remediation] = findingText(f, f.remediation, t)
  const tone = isPkg && f.priority ? PRIORITY_CLASS[f.priority] : `sev-${f.severity}`
  const sourceLabel = SOURCE_LABEL[f.source] ? t(SOURCE_LABEL[f.source]) : f.source

  // оценки CVE: худшая из связанных уязвимостей
  const cvss = f.cvss ?? f.vulns.reduce<number | null>((m, v) => (v.cvss_score !== null && (m === null || v.cvss_score > m) ? v.cvss_score : m), null)
  const epss = f.vulns.reduce<number | null>((m, v) => (v.epss !== null && (m === null || v.epss > m) ? v.epss : m), null)
  const kev = f.vulns.some((v) => v.kev)
  const exploit = f.vulns.some((v) => v.exploit_count > 0)
  const hasCve = f.cves.length > 0

  let dueNote: ReactNode = null
  if (isPkg && f.due_at && f.status === 'open') {
    const hours = Math.round((new Date(f.due_at).getTime() - Date.now()) / 3_600_000)
    const left = Math.abs(hours) < 72 ? t('{n} ч', { n: Math.abs(hours) }) : t('{n} дн.', { n: Math.round(Math.abs(hours) / 24) })
    dueNote = hours < 0
      ? t('просрочено на {left}', { left })
      : t('до {date}, осталось {left}', { date: fmtDate(f.due_at, lang), left })
  }

  // решение Ubuntu: основание показывает UbuntuBasisView, команда обновления не нужна
  const byUbuntu = f.status === 'not_affected' && f.status_by === 'Ubuntu' && !!f.basis
  // «исправлено поставщиком»: решение оператора с доказательством (VendorFix.tsx)
  const byVendor = f.status === 'not_affected' && f.decision?.kind === 'vendor_fix'
  const closed = byUbuntu || byVendor
  const command = closed ? '' : upgradeCommand(f)
  // решение возможно для уязвимости пакета сервера, открытой или решенной человеком
  const related = f.related ?? []
  const samePlace = related.filter((x) => x.why === 'place' && x.status === 'open').length
  const vendorAllowed = f.source === 'pkg' && (f.status === 'open' || f.status === 'accepted' || f.status === 'false_positive')
  const sections: [Section, string, string][] = [
    // у пакетов строка улик повторяет версии и движки из блоков ниже
    ...(f.evidence && !isPkg ? [['evidence', t('Что найдено'), ''] as [Section, string, string]] : []),
    ['details', t('Подробности'), isPkg ? t('объект, пакет, движки, даты') : t('объект, источник, даты')],
    ...(related.length ? [['related', t('На других объектах'), String(related.length)] as [Section, string, string]] : []),
    ...(f.description ? [['desc', t('Описание'), ''] as [Section, string, string]] : []),
    ...(f.references.length ? [['refs', t('Ссылки'), String(f.references.length)] as [Section, string, string]] : []),
    ['history', t('История'), String(f.events.length)],
  ]
  // в простом виде разделы под «Подробнее для специалиста» и сами не раскрываются
  const current = open ?? (simple ? '' : f.evidence && !isPkg ? 'evidence' : 'details')

  return (
    <Modal title={title} onClose={onClose} size="xl" bare>
      <div className={`fm-bar ${tone}`} />
      <header className="fm-head">
        <div className="fm-title">
          <span className="fm-eyebrow">{sourceLabel} · {f.asset_name}</span>
          <h2>
            {isPkg ? (<>
              <span className="fm-id">{f.rule_id}</span>
              <span className="fm-sub">{t('в пакете {pkg}', { pkg: f.package || f.location })}</span>
            </>) : <span className="fm-name">{title}</span>}
          </h2>
        </div>
        <div className="fm-head-side">
          <span className={f.status === 'open' ? 'pill pill-warn' : f.status === 'fixed' || closed ? 'pill pill-ok' : 'pill'}>
            {byVendor ? t('исправлено поставщиком')
              : byUbuntu && f.basis?.kind === 'fixed' ? t('исправлено Ubuntu') : t(FINDING_STATUS_LABEL[f.status])}
          </span>
          <button type="button" className="ghost icon-btn" aria-label={t('Закрыть')} onClick={onClose}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
          </button>
        </div>
      </header>

      {byVendor && f.decision && <VendorFixView d={f.decision} />}
      {applied !== null && applied > 1 && (
        <p className="fm-status-note">{t('Решение применено к уязвимостям пакета: {n}', { n: applied })}</p>
      )}
      {f.basis && <UbuntuBasisView basis={f.basis} />}
      {samePlace > 0 && (
        <p className="fm-status-note" data-same-place="">
          {t('Та же служба {place} открыта еще на объектах: {n}. Одно исправление закроет находку везде.',
            { place: f.location, n: samePlace })}{' '}
          <button type="button" className="link" onClick={() => setOpen('related')}>{t('показать')}</button>
        </p>
      )}
      {(f.copies?.length ?? 0) > 0 && <GoProvenanceView copies={f.copies ?? []} />}
      {f.mitigation && <K8sMitigationView m={f.mitigation} />}
      {(f.status === 'accepted' || f.status === 'false_positive' || (f.status === 'not_affected' && !closed)) && f.status_note && (
        <p className="fm-status-note">
          {f.status_by}: {f.status_note}
          {f.accepted_until && <> · {t('до {date}', { date: fmtDate(f.accepted_until, lang) })}</>}
        </p>
      )}

      <div className="fm-metrics">
        {isPkg ? (
          <Metric label={t('Приоритет')} tone={tone} value={f.priority || '—'}
            note={dueNote ?? (f.priority ? t(PRIORITY_HINT[f.priority]).split(' · ').pop() : null)} />
        ) : (
          <Metric label={t('Критичность')} tone={tone}
            value={<><SeverityMark level={f.severity} size={16} decorative className="fm-sev-mark" />{t(SEVERITY_LABEL[f.severity])}</>}
            note={f.location ? <span className="mono break">{f.location}</span> : null} />
        )}
        {simple && hasCve && (
          <Metric label={t('Насколько опасно')} tone={kev ? 'sev-critical' : exploit ? 'sev-high' : undefined}
            value={kev ? t('уже атакуют') : exploit ? t('есть готовый эксплойт') : t('атак не видно')}
            note={kev ? t('уязвимость используют в реальных атаках') : exploit ? t('атаку может повторить любой')
              : t('но исправить все равно нужно в срок')} />
        )}
        {!simple && (hasCve || cvss !== null) && (
          <Metric label="CVSS" value={cvss !== null ? cvss.toFixed(1) : '—'}
            note={cvss !== null ? t(SEVERITY_LABEL[f.severity]).toLowerCase() : t('без оценки')} />
        )}
        {!simple && hasCve && (
          <Metric label="EPSS" tone={epss !== null && epss >= 0.1 ? 'sev-high' : undefined}
            value={epss !== null ? `${(epss * 100).toFixed(0)}%` : '—'} note={t('шанс атаки за 30 дней')} />
        )}
        {!simple && hasCve && (
          <Metric label="KEV" tone={kev ? 'sev-critical' : 'sev-info'} value={kev ? t('да') : t('нет')}
            note={kev ? t('эксплуатируется в атаках') : exploit ? t('есть публичный эксплойт') : t('атак не зафиксировано')} />
        )}
      </div>

      {!isPkg && <FindingGuide f={f} remediation={remediation} />}
      {isPkg && !closed && (remediation || f.package_version) && (
        <section className="fm-todo">
          <h3>{t('Что сделать')}</h3>
          {isPkg && f.package_version && (
            <div className="fm-versions">
              <span className="fm-ver fm-ver-bad">{f.package} {f.package_version}</span>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6" /></svg>
              {f.fix_version
                ? <span className="fm-ver fm-ver-ok">{f.fix_version}</span>
                : <span className="fm-ver">{t('исправления нет')}</span>}
            </div>
          )}
          {command && <CopyBox text={command} />}
          {remediation && <p className="fm-todo-note break">{remediation}</p>}
          {command && <p className="fm-todo-note muted">{t('Команда обновит все пакеты сервера, включая этот.')}</p>}
        </section>
      )}

      <ForSpecialist className="fm-pad">
      <div className="fm-sections">
        {sections.map(([key, label, hint]) => {
          const on = current === key
          return (
            <div key={key} className="fm-section">
              <button type="button" className="fm-section-btn" aria-expanded={on} onClick={() => setOpen(on ? '' : key)}>
                <span>{label}{hint && <span className="fm-section-hint">{hint}</span>}</span>
                <svg className={on ? 'fm-chev open' : 'fm-chev'} width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg>
              </button>
              {on && key === 'evidence' && (
                <pre className="evidence">{f.source === 'testssl' ? `${f.rule_id.slice('testssl.'.length)}: ${f.evidence}` : f.evidence}</pre>
              )}
              {on && key === 'details' && (
                <dl className="kv fm-kv">
                  <dt>{t('Объект')}</dt><dd>{f.asset_name}</dd>
                  {isPkg ? (<>
                    <dt>{t('Пакет')}</dt><dd className="mono break">{f.package} {f.package_version}</dd>
                    {(f.copies?.length ?? 0) > 0 ? (
                      <><dt>{t('Где')}</dt><dd>{f.copies?.map((c) => <CopyRow key={c.path} c={c} />)}</dd></>
                    ) : (f.paths?.length ?? 0) > 0 && (
                      <><dt>{t('Где')}</dt><dd>{f.paths?.map((p) => <div key={p} className="mono small break">{p}</div>)}</dd></>
                    )}
                    <dt>{t('Кто нашел')}</dt>
                    <dd>
                      {f.engines.map((e) => ENGINE_LABEL[e] ?? e).join(', ')}
                      {f.needs_review && <div className="form-error small">{t('Нашел только один движок из нескольких: стоит проверить вручную')}</div>}
                      {f.exposed && <div className="small">{t('Служба пакета слушает на всех интерфейсах')}</div>}
                    </dd>
                  </>) : (
                    <><dt>{t('Где')}</dt><dd className="mono break">{f.location || '—'}</dd></>
                  )}
                  <dt>{t('Источник')}</dt><dd>{sourceLabel} · <code>{f.rule_id}</code></dd>
                  <dt>{t('Впервые')}</dt><dd>{fmtDate(f.first_seen_at, lang)}</dd>
                  <dt>{t('Последний раз')}</dt><dd>{fmtDate(f.last_seen_at, lang)}</dd>
                  {f.fixed_at && <><dt>{t('Исправлена')}</dt><dd>{fmtDate(f.fixed_at, lang)}</dd></>}
                  {hasCve && (
                    <><dt>CVE</dt><dd>{f.cves.map((c) => {
                      const brief = f.vulns.find((v) => v.id === c)
                      return (
                        <div key={c} className="cve-row">
                          <button className="link mono" onClick={() => setVuln(c)}>{c}</button>{' '}
                          {brief && <VulnScore v={brief} />}
                        </div>
                      )
                    })}</dd></>
                  )}
                </dl>
              )}
              {on && key === 'related' && <RelatedFindings items={related} onOpen={openRelated} />}
              {on && key === 'desc' && <p className="fm-text break">{f.description}</p>}
              {on && key === 'refs' && (
                <ul className="refs fm-list">{f.references.map((r) => <li key={r}><SafeLink href={r} /></li>)}</ul>
              )}
              {on && key === 'history' && (
                <ul className="events fm-list">
                  {f.events.map((e, i) => (
                    <li key={i}>
                      <span className="muted small mono">{fmtDate(e.ts, lang)}</span> {eventLabel(e.kind)}
                      {e.username && <span className="muted"> · {e.username}</span>}
                      {e.job_id && <span className="muted small"> · {t('задача #{id}', { id: e.job_id })}</span>}
                      {e.note && e.kind.startsWith('status:') && <div className="small muted">{e.note}</div>}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )
        })}
      </div>
      </ForSpecialist>

      {error && <p role="alert" className="form-error fm-pad">{error}</p>}
      {canEdit && mode === 'vendor_fix' && (
        <VendorFixForm f={f} onCancel={() => setMode(null)} onDone={(next, n) => {
          setF(next)
          setApplied(n)
          setMode(null)
          onChanged()
        }} />
      )}
      {canEdit && mode && mode !== 'vendor_fix' && (
        <form className="form-stack decision fm-pad" onSubmit={(e) => change(mode, e)}>
          <label>
            {mode === 'accepted' ? t('Почему риск принимается (необязательно)') : t('Почему это ложное срабатывание')}
            <textarea value={note} onChange={(e) => setNote(e.target.value)} rows={2} maxLength={1000}
              required={mode === 'false_positive'} autoFocus />
          </label>
          {mode === 'accepted' && (
            <label>
              {t('До какой даты (пусто - бессрочно)')}
              <input type="date" value={until} min={inputDay()} onChange={(e) => setUntil(e.target.value)} />
            </label>
          )}
          <div className="actions">
            <button type="button" className="ghost" onClick={() => setMode(null)}>{t('Отмена')}</button>
            <button type="submit" disabled={busy}>{busy ? t('Сохранение…') : t('Сохранить')}</button>
          </div>
        </form>
      )}
      {vuln && <VulnModal id={vuln} onClose={() => setVuln(null)} />}
      <footer className="fm-foot">
        <div className="fm-foot-left">
          {canEdit && !mode && (f.status === 'open' || f.status === 'fixed') && (
            <>
              <button className="ghost" onClick={() => setMode('accepted')}>{t('Принять риск')}</button>
              <button className="ghost" onClick={() => setMode('false_positive')}>{t('Ложное срабатывание')}</button>
            </>
          )}
          {canEdit && !mode && vendorAllowed && (
            <button className="ghost" onClick={() => setMode('vendor_fix')}>{t('Исправлено поставщиком')}</button>
          )}
          {canEdit && !mode && (f.status === 'accepted' || f.status === 'false_positive') && (
            <button className="ghost" disabled={busy} onClick={() => change('open')}>{t('Снова открыть')}</button>
          )}
          {canEdit && !mode && byVendor && (
            <button className="ghost" disabled={busy} onClick={() => change('open')}>{t('Снять решение')}</button>
          )}
        </div>
        <button onClick={onClose}>{t('Закрыть')}</button>
      </footer>
    </Modal>
  )
}
