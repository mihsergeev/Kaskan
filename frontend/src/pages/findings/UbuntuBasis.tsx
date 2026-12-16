import type { ReactNode } from 'react'
import type { UbuntuBasis as Basis, UbuntuCopy } from '../../api'
import { useI18n } from '../../i18n'
import { integrityText } from './Provenance'

// Основание решения Ubuntu (backend/app/match/ubuntu.py): какие копии компонента проверены и что
// по ним сказала Canonical. Тексты от сервера - данные сканов: только текст, ссылки - только https.

const JUSTIFICATION: Record<string, string> = {
  vulnerable_code_not_present: 'уязвимого кода нет в этой сборке',
  component_not_present: 'компонента нет в этой сборке',
  vulnerable_code_not_in_execute_path: 'уязвимый код не выполняется',
  vulnerable_code_cannot_be_controlled_by_adversary: 'уязвимый код недоступен атакующему',
  inline_mitigations_already_exist: 'в сборке есть защита от уязвимости',
}

function advisoryHref(advisory: string, cve: string): string {
  if (/^USN-[0-9]+-[0-9]+$/.test(advisory)) return `https://ubuntu.com/security/notices/${advisory}`
  return /^CVE-[0-9]{4}-[0-9]+$/.test(cve) ? `https://ubuntu.com/security/${cve}` : ''
}

function AdvisoryLink({ advisory, cve }: { advisory?: string; cve: string }) {
  const { t } = useI18n()
  const href = advisoryHref(advisory ?? '', cve)
  if (!href) return null
  const label = advisory && advisory.startsWith('USN-') ? advisory : t('карточка {cve} у Canonical', { cve })
  return <a href={href} target="_blank" rel="noopener noreferrer nofollow">{label}</a>
}

function copyText(c: UbuntuCopy, t: (s: string, v?: Record<string, string | number>) => string): string {
  const why = c.reason ?? ''
  switch (c.verdict) {
    case 'fixed':
      return t('исправлено Ubuntu с версии {v}', { v: c.fixed ?? '' })
    case 'not_affected':
      return t('не затронуто по решению Canonical: {why}', { why: JUSTIFICATION[why] ? t(JUSTIFICATION[why]) : why || '—' })
    case 'meta':
      return t('метапакет: бюллетень относится к исходному пакету {src}', { src: c.target ?? '' })
    case 'pending':
      return t('Canonical еще оценивает (Needs evaluation)')
    case 'vulnerable':
      if (why.startsWith('conflicting')) return t('записи Canonical противоречат друг другу')
      if (c.fixed) return t('уязвима: исправление с версии {v}', { v: c.fixed })
      if (c.status === 'affected') return t('уязвима: Canonical - Vulnerable, исправления нет')
      return t('уязвима')
    default:
      if (why.startsWith('file differs from the package')) return t('файлы пакета на сервере отличаются от пакета: решение Canonical к этой копии не применяется')
      if (why === 'file is not from a deb package') return t('файл не из deb-пакета (pip, venv, сборка приложения)')
      if (why.startsWith('snapshot has no file owners')) return t('в снимке нет владельца файла: нужен сбор новым агентом')
      if (why.startsWith('no Canonical record for source')) return t('нет решения Canonical для исходного пакета {src}', { src: c.source ?? '' })
      if (why.startsWith('installed revision is not an Ubuntu build')) return t('установлена не сборка Ubuntu: исправление не подтверждено')
      return t('решения Canonical нет')
  }
}

const RESOLVED = new Set(['fixed', 'not_affected', 'meta'])

export function UbuntuBasisView({ basis }: { basis: Basis }) {
  const { t } = useI18n()
  const first = basis.copies[0]
  const release = `Ubuntu ${basis.release}`
  let head: ReactNode
  if (basis.resolved && first && basis.copies.length === 1) {
    const pkg = t('установлен пакет {pkg} версии {v}', { pkg: first.package ?? '', v: first.version ?? '' })
    if (basis.kind === 'fixed') {
      head = <>{t('Исправлено Ubuntu')} · {basis.release} · {pkg} · {t('исправление с версии {v}', { v: first.fixed ?? '' })}</>
    } else if (basis.kind === 'not_affected') {
      const why = first.reason ?? ''
      head = <>{t('Не затронуто по решению Canonical')} · {basis.release} · {pkg} · {JUSTIFICATION[why] ? t(JUSTIFICATION[why]) : why}</>
    } else {
      const via = first.via?.[0]
      head = <>{t('Метапакет-переключатель')} · {basis.release} · {t('пакет {pkg} собран из {src}, бюллетень относится к исходному {target}', { pkg: first.package ?? '', src: first.source ?? '', target: first.target ?? '' })}
        {via && <> · {t('установлен {pkg} {v}', { pkg: via.package ?? '', v: via.version ?? '' })}{via.fixed && <> · {t('исправление с версии {v}', { v: via.fixed })}</>}</>}</>
    }
  } else if (basis.resolved) {
    head = <>{t('Все копии исправлены Ubuntu или не затронуты')} · {release}</>
  } else {
    head = <>{t('Решение Ubuntu не закрывает находку')} · {release}</>
  }
  const link = first?.advisory || basis.copies.find((c) => c.advisory)?.advisory
  // целостность копий с владельцем: старый снимок или лимит сверки - «не проверена»
  const owned = basis.copies.filter((c) => c.package)
  const unchecked = owned.some((c) => c.integrity !== 'ok' && c.integrity !== 'changed')
  const integrity = owned.length === 0 ? '' : owned.some((c) => c.integrity === 'changed') ? ''
    : unchecked ? integrityText(undefined, t) : integrityText('ok', t)
  const href = advisoryHref(link ?? '', basis.cve)
  return (
    <section className={`fm-ubuntu${basis.resolved ? ' ok' : ''}`} aria-label={t('Решение Ubuntu')}>
      <p className="fm-ubuntu-head">
        {head}
        {href && <>{' · '}<AdvisoryLink advisory={link} cve={basis.cve} /></>}
        {basis.alias && <span className="muted small"> · {t('{id} = {cve} по алиасу OSV', { id: basis.alias, cve: basis.cve })}</span>}
        {integrity && <span className="muted small"> · {integrity}</span>}
      </p>
      {(basis.copies.length > 1 || !basis.resolved) && (
        <ul className="fm-ubuntu-copies">
          {basis.copies.map((c, i) => (
            <li key={i} className={RESOLVED.has(c.verdict) ? 'ok' : 'bad'}>
              <span className="mono break">{c.path || `${c.package ?? ''} ${c.version ?? ''}`}</span>
              {c.path && c.package && <span className="muted small"> · {t('владелец {pkg} {v}', { pkg: c.package, v: c.version ?? '' })}</span>}
              <div className="small">{copyText(c, t)}{c.advisory && <> · <AdvisoryLink advisory={c.advisory} cve={basis.cve} /></>}</div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
