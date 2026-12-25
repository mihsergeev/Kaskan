import type { KeyboardEvent, MouseEvent } from 'react'
import type { Criticality, JobStatus, Severity } from './api'
import { SeverityMark } from './glyphs'
import { useI18n } from './i18n'
import { CRIT_LABEL, SCOPE_HINT_LABEL, SEVERITIES, SEVERITY_LABEL, STATUS_LABEL } from './labels'

const STATUS_CLASS: Record<JobStatus, string> = {
  queued: 'pill',
  running: 'pill pill-info',
  succeeded: 'pill pill-ok',
  failed: 'pill pill-danger',
  cancelled: 'pill',
}

export function StatusPill({ status }: { status: JobStatus | null | undefined }) {
  const { t } = useI18n()
  if (!status) return <span className="muted">—</span>
  return <span className={STATUS_CLASS[status]}>{t(STATUS_LABEL[status])}</span>
}

export function CritPill({ value }: { value: Criticality }) {
  const { t } = useI18n()
  return <span className={`pill crit-${value}`}>{t(CRIT_LABEL[value])}</span>
}

export function ScopePill({ hint }: { hint: string }) {
  const { t } = useI18n()
  const cls = hint === 'none' ? 'pill pill-warn' : 'pill pill-ok'
  return <span className={cls}>{t(SCOPE_HINT_LABEL[hint] ?? hint)}</span>
}

export function Progress({ value }: { value: number }) {
  return (
    <span className="progress" role="progressbar" aria-valuenow={value} aria-valuemin={0} aria-valuemax={100}>
      <span className="progress-bar" style={{ width: `${Math.max(2, Math.min(100, value))}%` }} />
    </span>
  )
}

/** Находка или событие ниже порога показа объекта (или объект на паузе): видно только по просьбе, в каналы не уходит. */
export function MutedPill({ title }: { title?: string }) {
  const { t } = useI18n()
  return <span className="pill pill-muted" title={title ?? t('Ниже порога показа объекта или объект на паузе: в списках и сводках не видно')}>{t('скрыто')}</span>
}

export function SeverityPill({ value }: { value: Severity }) {
  const { t } = useI18n()
  return <span className={`pill sev sev-${value}`}><SeverityMark level={value} size={10} decorative />{t(SEVERITY_LABEL[value])}</span>
}

/** Компактные счетчики открытых находок по критичности: 2 · 5 · 1. */
export function FindingCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const items = SEVERITIES.filter((s) => s !== 'info' && (counts[s] ?? 0) > 0)
  if (items.length === 0) return <span className="muted">—</span>
  return (
    <span className="sev-counts">
      {items.map((s) => (
        <SeverityMark key={s} level={s} count={counts[s]} />
      ))}
    </span>
  )
}

/** Номер задачи в таблице: ссылка #/scans/{id}. Обычный клик открывает окно задачи на месте (onOpen), клик
 *  с Ctrl, Shift или средней кнопкой - в новой вкладке, как у любой ссылки. Строка таблицы тоже открывает
 *  задачу кликом, но до строки не добраться с клавиатуры. */
export function JobLink({ id, onOpen }: { id: number; onOpen: (id: number) => void }) {
  const { t } = useI18n()
  function click(e: MouseEvent<HTMLAnchorElement>) {
    e.stopPropagation()
    if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    onOpen(id)
  }
  return <a href={`#/scans/${id}`} className="mono" onClick={click} title={t('Открыть задачу #{id}', { id })}>{id}</a>
}

/** Список не загрузился: текст ошибки и «Повторить» вместо вечной «Загрузки…». */
export function LoadFailed({ error, onRetry }: { error: string; onRetry: () => void }) {
  const { t } = useI18n()
  return (
    <p role="alert" className="form-error">
      {error}{' '}
      <button type="button" className="link" onClick={onRetry}>{t('Повторить')}</button>
    </p>
  )
}

/** Стрелки, Home и End в списке вкладок (role="tablist"): фокус на соседнюю вкладку и ее выбор. Вешается на
 *  сам список: onKeyDown={tabListKeys}. */
export function tabListKeys(e: KeyboardEvent<HTMLElement>) {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return
  const list = e.currentTarget
  const tabs = [...list.querySelectorAll<HTMLElement>('[role="tab"]')]
    .filter((el) => el.closest('[role="tablist"]') === list && !el.hasAttribute('disabled'))
  const at = tabs.findIndex((el) => el === document.activeElement)
  if (at < 0 || tabs.length < 2) return
  e.preventDefault()
  const next = e.key === 'Home' ? 0 : e.key === 'End' ? tabs.length - 1
    : (at + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length
  tabs[next].focus()
  tabs[next].click()
}
