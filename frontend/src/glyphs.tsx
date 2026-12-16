// Пиктограммы важности и оценки. Важность различается не только цветом, но и формой
// (для тех, кто плохо различает цвета): критическая - ромб, высокая - треугольник,
// средняя - квадрат, низкая - круг, инфо - кольцо.
import type { ReactNode } from 'react'
import type { Severity } from './api'
import { useI18n } from './i18n'
import { SEVERITIES, SEVERITY_LABEL } from './labels'
import './glyphs.css'

const SHAPES: Record<Severity, ReactNode> = {
  critical: <path d="M6 .6 11.4 6 6 11.4.6 6z" />,
  high: <path d="M6 1.1 11.5 10.9H.5z" />,
  medium: <rect x="1.4" y="1.4" width="9.2" height="9.2" rx="2" />,
  low: <circle cx="6" cy="6" r="4.6" />,
  info: <circle cx="6" cy="6" r="3.9" fill="none" stroke="currentColor" strokeWidth="1.9" />,
}

/** Фигура важности. Без подписи текст для экранного диктора все равно есть. */
export function SeverityMark({ level, size = 12, label, count, className, decorative }: {
  level: Severity
  size?: number
  /** только фигура: название уже написано рядом (плашка, заголовок) */
  decorative?: boolean
  /** показать название рядом с фигурой */
  label?: boolean
  /** число рядом с фигурой (счетчик находок) */
  count?: number
  className?: string
}) {
  const { t } = useI18n()
  const name = t(SEVERITY_LABEL[level])
  const spoken = count === undefined ? name : `${name}: ${count}`
  const shape = (
    <svg className="sev-mark-shape" width={size} height={size} viewBox="0 0 12 12" fill="currentColor"
      aria-hidden="true" focusable="false">{SHAPES[level]}</svg>
  )
  if (decorative) return <span className={`sev-mark sev-${level}${className ? ` ${className}` : ''}`}>{shape}</span>
  if (!label && count === undefined) {
    return <span className={`sev-mark sev-${level}${className ? ` ${className}` : ''}`} title={name}>
      {shape}<span className="visually-hidden">{name}</span></span>
  }
  return (
    <span className={`sev-mark sev-${level}${className ? ` ${className}` : ''}`} title={label ? undefined : spoken}>
      {label ? (
        // фигура не отрывается от названия, а «· 2» на узком экране может уйти на следующую строку
        <span className="sev-mark-text"><span className="sev-mark-name">{shape}{name}</span>{count !== undefined && <> · {count}</>}</span>
      ) : <>
        {shape}
        <span className="sev-mark-count" aria-hidden="true">{count}</span>
        <span className="visually-hidden">{spoken}</span>
      </>}
    </span>
  )
}

/** Легенда форм: одна строка, без info. */
export function SeverityLegend({ className }: { className?: string }) {
  const { t } = useI18n()
  return (
    <ul className={`sev-legend${className ? ` ${className}` : ''}`} aria-label={t('Обозначения важности')}>
      {SEVERITIES.filter((s) => s !== 'info').map((s) => (
        <li key={s}><SeverityMark level={s} size={11} label /></li>
      ))}
    </ul>
  )
}

function gradeTone(grade: string): 'good' | 'mid' | 'bad' | 'none' {
  if (grade === 'A' || grade === 'B') return 'good'
  if (grade === 'C') return 'mid'
  return grade ? 'bad' : 'none'
}

/** Оценка защищенности в шестиграннике цвета уровня; без оценки - пунктирный контур. */
export function GradeHex({ grade, score, size = 40 }: { grade: string; score?: number | null; size?: number }) {
  const { t } = useI18n()
  const tone = gradeTone(grade)
  const text = tone === 'none' ? t('Без оценки')
    : score != null ? t('Оценка {g}, {n} из 100', { g: grade, n: score }) : t('Оценка {g}', { g: grade })
  return (
    <svg className={`grade-hex grade-hex-${tone}`} width={size} height={Math.round(size * 54 / 48)} viewBox="0 0 48 54"
      role="img" aria-label={text}>
      <title>{text}</title>
      <path d="M24 2l21 12v26L24 52 3 40V14z" />
      <text x="24" y="33.5" textAnchor="middle">{tone === 'none' ? '–' : grade}</text>
    </svg>
  )
}
