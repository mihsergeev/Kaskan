import { useEffect, useState } from 'react'
import { getAsset, type FindingDetail } from '../../api'
import { loadGuide, type Guide } from '../../guides'
import { useI18n } from '../../i18n'
import { CopyBox } from '../assets/HostPanel'
import { tabListKeys } from '../../ui'

const TAB_KEY = 'kaskan.guideTab'

function savedTab(): string {
  try {
    return localStorage.getItem(TAB_KEY) ?? ''
  } catch {
    return ''
  }
}

/** Имя сайта объекта: команды проверки идут по имени, а не по IP из места находки. */
function siteHostOf(kind: string, target: string): string {
  if (kind !== 'site') return ''
  try {
    return new URL(/^[a-z]+:\/\//i.test(target) ? target : `https://${target}`).hostname
  } catch {
    return ''
  }
}

/** «Что сделать» для находки проверки: что это, чем грозит, шаги, конфиги и команда проверки.
 * Пока справочник грузится (или для правила его нет), показывается короткая рекомендация. */
export function FindingGuide({ f, remediation }: { f: FindingDetail; remediation: string }) {
  const { t, lang } = useI18n()
  const [guide, setGuide] = useState<Guide | null | undefined>(undefined)
  const [tab, setTab] = useState(savedTab)

  useEffect(() => {
    let alive = true
    getAsset(f.asset_id)
      .then((a) => siteHostOf(a.kind, a.target))
      .catch(() => '')
      .then((host) => loadGuide(f.rule_id, f.location, lang, host))
      .then((g) => { if (alive) setGuide(g) })
      .catch(() => { if (alive) setGuide(null) })
    return () => { alive = false }
  }, [f.asset_id, f.rule_id, f.location, lang])

  if (!guide) {
    if (!remediation) return null
    return (
      <section className="fm-todo">
        <h3>{t('Что сделать')}</h3>
        <p className="fm-todo-note break">{remediation}</p>
      </section>
    )
  }

  const active = guide.snippets.find((s) => s.label === tab) ?? guide.snippets[0]
  function pick(label: string) {
    setTab(label)
    try {
      localStorage.setItem(TAB_KEY, label)
    } catch {
      // без хранилища вкладка просто не запомнится
    }
  }
  // своя рекомендация шаблона Nuclei на английском - в дополнение к справочнику (и у активных проверок DAST)
  const toolAdvice = (f.source === 'nuclei' || f.source === 'dast') && f.remediation.trim() ? f.remediation.trim() : ''

  return (
    <section className="fm-todo fm-guide">
      <div className="fm-guide-block">
        <h3>{t('Что это')}</h3>
        <p>{guide.what}</p>
      </div>
      <div className="fm-guide-block">
        <h3>{t('Чем грозит')}</h3>
        <p>{guide.risk}</p>
      </div>
      <div className="fm-guide-block">
        <h3>{t('Как исправить')}</h3>
        <ol className="fm-steps">
          {guide.steps.map((s) => <li key={s}>{s}</li>)}
        </ol>
        {guide.note && <p className="fm-guide-note">{guide.note}</p>}
        {toolAdvice && <p className="fm-todo-note muted break">{t('Рекомендация шаблона Nuclei')}: {toolAdvice}</p>}
      </div>
      {active && (
        <div className="fm-guide-block">
          {guide.snippets.length > 1 ? (
            <div className="segmented fm-snippet-tabs" role="tablist" aria-label={t('Пример настройки')} onKeyDown={tabListKeys}>
              {guide.snippets.map((s) => (
                <button key={s.label} type="button" role="tab" aria-selected={s.label === active.label}
                  tabIndex={s.label === active.label ? 0 : -1}
                  className={s.label === active.label ? 'seg seg-active' : 'seg'} onClick={() => pick(s.label)}>
                  {s.label}
                </button>
              ))}
            </div>
          ) : <h3>{t('Пример настройки')}: {active.label}</h3>}
          <CopyBox text={active.code} pre />
        </div>
      )}
      {guide.verify && (
        <div className="fm-guide-block">
          <h3>{t('Как проверить')}</h3>
          <CopyBox text={guide.verify} pre />
          <p className="fm-todo-note muted">{t('После исправления запустите проверку объекта снова: находка закроется сама.')}</p>
        </div>
      )}
    </section>
  )
}
