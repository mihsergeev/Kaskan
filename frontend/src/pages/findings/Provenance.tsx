import type { FindingCopy, GoBuildView } from '../../api'
import { useI18n } from '../../i18n'

// Целостность и происхождение установленных копий (backend/app/provenance.py). Данные - самоотчет
// агента: только текст, без ссылок. Находку они не закрывают и версию сопоставления не меняют.

type T = (s: string, v?: Record<string, string | number>) => string

function short(sha: string): string {
  return sha.length > 16 ? `${sha.slice(0, 12)}…${sha.slice(-4)}` : sha
}

/** Целостность deb-пакета копии одной строкой. */
export function integrityText(integrity: string | undefined, t: T): string {
  if (integrity === 'ok') return t('файлы пакета совпадают с md5sums dpkg')
  if (integrity === 'changed') return t('файлы пакета на сервере отличаются от пакета')
  return t('целостность не проверена')
}

function Sha({ sha }: { sha: string }) {
  return <span className="muted small">SHA-256 <span className="mono" title={sha} aria-label={sha}>{short(sha)}</span></span>
}

/** Строка копии в «Подробностях»: путь, владелец, целостность, SHA-256. */
export function CopyRow({ c }: { c: FindingCopy }) {
  const { t } = useI18n()
  return (
    <div className="fm-copy">
      <div className="mono small break">{c.path}</div>
      <div className="small">
        {c.package
          ? <span className={c.integrity === 'changed' ? 'form-error' : 'muted'}>
              {t('владелец {pkg} {v}', { pkg: c.package, v: c.version ?? '' })} · {integrityText(c.integrity, t)}
            </span>
          : <span className="muted">{t('не из deb-пакета')}</span>}
        {c.sha256 && <> · <Sha sha={c.sha256} /></>}
      </div>
      {c.integrity === 'changed' && (c.changed?.length ?? 0) > 0 && (
        <div className="small muted">
          {t('изменены: {files}', { files: (c.changed ?? []).join(', ') })}
          {(c.changed_count ?? 0) > (c.changed?.length ?? 0) && <> {t('и еще {n}', { n: (c.changed_count ?? 0) - (c.changed?.length ?? 0) })}</>}
        </div>
      )}
    </div>
  )
}

/** Тег по ревизии из proxy.golang.org: что ответил прокси и затронут ли тег по бюллетеню. */
function revNotes(g: GoBuildView, t: T): string[] {
  const r = g.rev
  if (!r) return []
  const rev = (r.revision ?? g.revision ?? '').slice(0, 12)
  if (r.status === 'off') return [t('запрос тегов у прокси Go выключен (KASKAN_GOPROXY=off или источник go_tags в настройках): сверьте ревизию {rev} вручную', { rev })]
  if (r.status === 'pending') return [t('тег по ревизии запрошен у proxy.golang.org: ответ появится в карточке в течение нескольких минут')]
  if (r.status === 'untagged') return [t('ревизия {rev} не помечена тегом выпуска (proxy.golang.org)', { rev })]
  if (r.status === 'unknown') return [t('proxy.golang.org не знает ревизию {rev}: форк или неопубликованный коммит', { rev })]
  if (r.status === 'error') return [t('тег по ревизии не определен: {error}', { error: r.error ?? '' })]
  const out = [t('ревизия {rev} - тег {tag} по proxy.golang.org (справка: на сопоставление не влияет)', { rev, tag: r.version ?? '' })]
  if (r.affected === false) {
    out.push(t('по диапазонам бюллетеня {tag} не затронут{fixed}', {
      tag: r.version ?? '', fixed: r.fixed?.length ? t(' (исправлено в {v})', { v: r.fixed.join(', ') }) : '',
    }))
  } else if (r.affected === true) {
    out.push(t('по диапазонам бюллетеня {tag} тоже затронут', { tag: r.version ?? '' }))
  } else {
    out.push(t('диапазонов бюллетеня для сверки тега нет'))
  }
  out.push(g.dirty
    ? t('сборка dirty: тег описывает только исходники коммита, решение - вручную через «Исправлено поставщиком»')
    : t('находку закрывает только решение «Исправлено поставщиком» с проверкой сборки'))
  return out
}

function goNotes(g: GoBuildView, t: T): string[] {
  const out: string[] = []
  if (g.tag) out.push(t('по исходникам это {tag} (справка: на сопоставление не влияет)', { tag: g.tag }))
  if (g.dirty) out.push(t('собран из измененных исходников (dirty): выводы для чистого тега на него не переносятся'))
  if (g.notes?.includes('pseudo') && g.rev?.status !== 'tag') {
    out.push(g.rev
      ? t('версия в находке - псевдоверсия основного модуля, а не выпуск: сверьте ревизию вручную')
      : t('версия в находке - псевдоверсия основного модуля, а не выпуск: какой это тег, панель не определяет, сверьте ревизию вручную'))
  }
  out.push(...revNotes(g, t))
  if (g.notes?.includes('pseudo_revision_mismatch')) out.push(t('псевдоверсия и vcs.revision указывают на разные коммиты'))
  if (g.notes?.includes('no_vcs')) out.push(t('в бинарнике нет сведений о VCS'))
  return out
}

/** Происхождение Go-бинарников находки go-module. */
export function GoProvenanceView({ copies }: { copies: FindingCopy[] }) {
  const { t } = useI18n()
  const bins = copies.filter((c) => c.go)
  if (!bins.length) return null
  return (
    <section className="fm-ubuntu" aria-label={t('Происхождение бинарника')}>
      <p className="fm-ubuntu-head">{t('Происхождение бинарника')} · <span className="muted small">{t('данные агента из ELF, не подписанная аттестация: находка остается видимой')}</span></p>
      <ul className="fm-ubuntu-copies">
        {bins.map((c) => {
          const g = c.go as GoBuildView
          const rev = g.revision ? g.revision.slice(0, 12) : ''
          const from = `${g.module ?? '?'}@${rev || g.version || '?'}`
          return (
            <li key={c.path} className={g.dirty ? 'bad' : 'ok'}>
              <div>
                {t('бинарник')} <span className="mono break">{c.path}</span>
                {c.sha256 && <> · <Sha sha={c.sha256} /></>}
              </div>
              <div className="small">
                {t('собран из')} <span className="mono break">{from}</span>
                {' · '}{g.dirty ? t('dirty (изменения не в коммите)') : g.modified === false ? t('чистая сборка') : t('чистота сборки неизвестна')}
                {g.go_version && <span className="muted"> · {g.go_version}</span>}
                {g.time && <span className="muted"> · {g.time}</span>}
              </div>
              {goNotes(g, t).map((n) => <div key={n} className="small muted">{n}</div>)}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
