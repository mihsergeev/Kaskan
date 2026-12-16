import { useI18n } from '../i18n'

type Props = {
  title: string
  stage: number
  text: string
  icon: string
}

/** Раздел, который появится на следующих этапах: честно говорим, когда и что в нем будет. */
export function StubPage({ title, stage, text, icon }: Props) {
  const { t } = useI18n()
  return (
    <section>
      <div className="page-title">
        <h1>{t(title)}</h1>
        <span className="stage-pill">{t('Этап {n}', { n: stage })}</span>
      </div>
      <div className="card empty">
        <div className="empty-icon" aria-hidden="true">{icon}</div>
        <h2>{t('Раздел в разработке')}</h2>
        <p className="muted">{t(text)}</p>
      </div>
    </section>
  )
}
