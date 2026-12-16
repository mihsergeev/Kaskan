// Герой-сводка обзора: кольцо оценки, вердикт как в HTML-отчете и одна фраза о главном.
// Цифры и вердикт берутся из предпросмотра первой страницы отчета (/api/reports/preview),
// поэтому обзор и отчет не расходятся.
import { reportUrl, type ReportPreview } from '../api'
import { Icon, IconChip, type IconName, type Tone } from '../icons'
import { useI18n } from '../i18n'
import { HelpLink } from '../help/HelpLink'
import './OverviewPage.css'

type Verdict = ReportPreview['verdict']

const VERDICT: Record<Verdict, { label: string; tone: Tone; icon: IconName }> = {
  critical: { label: 'Критично', tone: 'danger', icon: 'alert' },
  attention: { label: 'Нужно внимание', tone: 'high', icon: 'alert' },
  ok: { label: 'Все в порядке', tone: 'ok', icon: 'shieldCheck' },
  nodata: { label: 'Нет данных', tone: 'neutral', icon: 'shield' },
}

/** Цвет кольца по оценке: A-B хорошо, C средне, D высокий риск, E критично. */
function gradeTone(grade: string): Tone {
  return grade === 'A' || grade === 'B' ? 'ok' : grade === 'C' ? 'medium' : grade === 'D' ? 'high' : 'danger'
}

const R = 76
const C = 2 * Math.PI * R

/** Кольцо оценки защищенности: доля = балл / 100. Без балла - пунктир без цифры. */
function ScoreRing({ score, grade }: { score: number | null; grade: string }) {
  const { t } = useI18n()
  if (score === null) {
    return (
      <svg className="ov-ring ov-ring-empty" viewBox="0 0 180 180" role="img" aria-label={t('Оценка защищенности: нет данных')}>
        <circle className="ov-ring-track" cx="90" cy="90" r={R} />
        <text className="ov-ring-score" x="90" y="98" textAnchor="middle">—</text>
        <text className="ov-ring-grade" x="90" y="126" textAnchor="middle">{t('без оценки')}</text>
      </svg>
    )
  }
  const share = Math.max(0, Math.min(100, score)) / 100
  return (
    <svg className={`ov-ring tone-${gradeTone(grade)}`} viewBox="0 0 180 180" role="img"
      aria-label={t('Оценка защищенности {n} из 100, {g}', { n: score, g: grade })}>
      <circle className="ov-ring-track" cx="90" cy="90" r={R} />
      {share > 0 && (
        <circle className="ov-ring-value" cx="90" cy="90" r={R} strokeDasharray={`${(share * C).toFixed(1)} ${C.toFixed(1)}`}
          transform="rotate(-90 90 90)" />
      )}
      <text className="ov-ring-score" x="90" y="98" textAnchor="middle">{score}</text>
      <text className="ov-ring-grade" x="90" y="126" textAnchor="middle">{t('оценка {g}', { g: grade })}</text>
    </svg>
  )
}

// узор диафрагмы: три окружности, шесть лепестков и шестиугольное отверстие (как в логотипе)
const PATTERN = (() => {
  const pt = (r: number, deg: number) => {
    const a = (deg * Math.PI) / 180
    return `${(210 + r * Math.cos(a)).toFixed(1)} ${(210 + r * Math.sin(a)).toFixed(1)}`
  }
  const blades = Array.from({ length: 6 }, (_, i) => `M${pt(200, i * 60 - 90)} L${pt(78, i * 60 + 10)}`).join(' ')
  const hole = Array.from({ length: 6 }, (_, i) => `${i ? 'L' : 'M'}${pt(78, i * 60 + 10)}`).join(' ') + 'Z'
  return `${blades} ${hole}`
})()

function Aperture() {
  return (
    <svg className="ov-hero-pattern" viewBox="0 0 420 420" aria-hidden="true" focusable="false">
      <circle cx="210" cy="210" r="200" />
      <circle cx="210" cy="210" r="150" />
      <circle cx="210" cy="210" r="104" />
      <path d={PATTERN} />
    </svg>
  )
}

/** Заголовок героя: сколько срочного и просроченного. Срочно - находки (критичные и P1, как в карточке
 * объекта), в скобках - сколько задач они составляют: одна задача «обновить ядро» - это сотни CVE. */
function headline(urgent: number, tasks: number, overdue: number, t: ReturnType<typeof useI18n>['t']): string {
  if (urgent > 0 && overdue > 0) return t('Срочно: {u} (задач: {k}), просрочено: {o}', { u: urgent, k: tasks, o: overdue })
  if (urgent > 0) return t('Срочно: {u} (задач: {k}), просроченного нет', { u: urgent, k: tasks })
  if (overdue > 0) return t('Срочного нет, просрочено: {o}', { o: overdue })
  return t('Срочного и просроченного нет')
}

export function OverviewHero({ data, assets, onGo }: {
  /** null - еще загружается */
  data: ReportPreview | null
  /** число объектов из списка обзора (null - не загружено) */
  assets: number | null
  onGo: (view: string, id?: number) => void
}) {
  const { t, lang } = useI18n()

  if (data === null) {
    return (
      <section className="card ov-hero ov-hero-loading" aria-busy="true" aria-label={t('Сводка')}>
        <Aperture />
        <div className="ov-hero-ring"><svg className="ov-ring ov-ring-empty" viewBox="0 0 180 180" aria-hidden="true">
          <circle className="ov-ring-track" cx="90" cy="90" r={R} /></svg></div>
        <div className="ov-hero-body"><p className="muted">{t('Загрузка…')}</p></div>
      </section>
    )
  }

  const v = VERDICT[data.verdict]
  const badge = (
    <span className={`ov-verdict tone-${v.tone}`}><Icon name={v.icon} size={14} />{t(v.label)}</span>
  )

  // нет объектов или ни проверок, ни находок, ни оценки: понятное пустое состояние без кольца
  if (data.verdict === 'nodata') {
    const none = (assets ?? data.assets) === 0
    return (
      <section className="card ov-hero ov-hero-nodata" aria-labelledby="ov-hero-title">
        <Aperture />
        <div className="ov-hero-ring"><IconChip name="shield" tone="neutral" size="lg" /></div>
        <div className="ov-hero-body">
          <div className="ov-hero-kicker">{badge}<HelpLink section="score" name={t('Оценка')} /></div>
          <h2 id="ov-hero-title" className="ov-hero-title">{t('Оценки пока нет')}</h2>
          <p className="ov-hero-text">
            {none
              ? t('Добавьте объект и запустите проверку: здесь появятся оценка защищенности, срочные задачи и объект с наибольшим риском.')
              : t('Объекты еще не проверялись. После первой проверки здесь появятся оценка защищенности и срочные задачи.')}
          </p>
        </div>
      </section>
    )
  }

  const top = data.risk[0]
  const openTasks = () => {
    if (top) window.location.hash = `/assets/${top.id}/tasks`
    else onGo('findings')
  }
  return (
    <section className={`card ov-hero ov-hero-${data.verdict}`} aria-labelledby="ov-hero-title">
      <Aperture />
      <div className="ov-hero-ring"><ScoreRing score={data.score} grade={data.grade} /></div>
      <div className="ov-hero-body">
        <div className="ov-hero-kicker">{badge}<HelpLink section="score" name={t('Оценка')} /></div>
        <h2 id="ov-hero-title" className="ov-hero-title">{headline(data.urgent, data.urgent_tasks, data.overdue, t)}</h2>
        <p className="ov-hero-text">
          {top ? <>
            {t('Больше всего риска:')} <strong className="break">{top.asset}</strong>
            {' '}{t('(срочных: {u}, важных: {i}).', { u: top.urgent, i: top.important })}
          </> : data.score !== null && data.score < 75
            ? t('Срочных и важных находок нет, оценку снижают настройки серверов.')
            : t('Ни на одном объекте нет срочных и важных находок.')}
        </p>
        <div className="ov-hero-actions">
          <button type="button" onClick={openTasks}>{t('Открыть задачи')}</button>
          <a className="button ghost" href={reportUrl('all', null, lang)} download>{t('Отчет')}</a>
        </div>
      </div>
    </section>
  )
}
