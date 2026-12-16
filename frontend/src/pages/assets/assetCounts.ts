// Чистые функции для списка объектов и карточки объекта панели (тесты: scripts/asset-counts.test.mjs).
import type { AssetVuln, Priority, Severity } from '../../api'

const LEVELS: Severity[] = ['critical', 'high', 'medium', 'low']
const PRIOS: Priority[] = ['P1', 'P2', 'P3', 'P4']

export type FindingsCell = {
  /** важности находок сканов и конфигурации, от критичной */
  levels: Severity[]
  total: number
  /** уязвимости пакетов (сервер и образы) по приоритетам */
  packages: number
  p1: number
  p2: number
}

/** Колонка «Находки» списка объектов: находки сканов по важности и отдельно уязвимости пакетов.
 *  Без второй части сервер, у которого есть только пакеты (коллектор, объект панели), выглядел «чистым». */
export function findingsCell(findings: Partial<Record<Severity, number>>,
  packages: Partial<Record<Priority, number>> | undefined): FindingsCell {
  const levels = LEVELS.filter((s) => (findings[s] ?? 0) > 0)
  const total = levels.reduce((n, s) => n + (findings[s] ?? 0), 0)
  const pkg = packages ?? {}
  return {
    levels, total,
    packages: PRIOS.reduce((n, p) => n + (pkg[p] ?? 0), 0),
    p1: pkg.P1 ?? 0,
    p2: pkg.P2 ?? 0,
  }
}

/** Подсказка к баллу защищенности в списке объектов и карточке: это настройки, а не уязвимости. */
export const HARDENING_HINT = 'Балл защищенности настроек сервера (SSH, sysctl, учетки, права файлов) в духе CIS Benchmarks. Уязвимости пакетов в него не входят.'

export type FixCell = {
  /** к исправлению: уязвимости пакетов P1 и P2, находки сканов критичные и высокие (как «срочно» и «важно» панели) */
  fix: number
  /** P1 и критичные */
  urgent: number
  /** P2 и высокие */
  important: number
  /** цвет по худшему: danger - есть P1 или критичные, warn - только P2 или высокие, none - исправлять нечего */
  tone: 'danger' | 'warn' | 'none'
  /** уязвимости пакетов по приоритетам (без приоритета - P4, как в счетчиках API) */
  prios: Record<Priority, number>
  /** изменение «к исправлению» за неделю; null - сравнить не с чем (объекта тогда не было) */
  delta: number | null
}

/** Главная цифра строки сервера: что реально надо закрыть. P3, P4 и решенное (принятый риск, ложное, закрыто
 *  Ubuntu или поставщиком) сюда не входят: API отдает только открытые, решенные - со своим статусом. */
export function fixCell(findings: Partial<Record<Severity, number>>,
  packages: Partial<Record<Priority, number>> | undefined, prev?: number | null): FixCell {
  const pkg = packages ?? {}
  const prios = { P1: pkg.P1 ?? 0, P2: pkg.P2 ?? 0, P3: pkg.P3 ?? 0, P4: pkg.P4 ?? 0 }
  const urgent = prios.P1 + (findings.critical ?? 0)
  const important = prios.P2 + (findings.high ?? 0)
  const fix = urgent + important
  return {
    fix, urgent, important, prios,
    tone: urgent > 0 ? 'danger' : important > 0 ? 'warn' : 'none',
    delta: prev == null ? null : fix - prev,
  }
}

/** Склонения: «1 задача», «2 задачи», «5 задач» (format.ts pluralKey). */
export const TASK_FORMS = ['{n} задача', '{n} задачи', '{n} задач'] as const
export const VULN_FORMS = ['{n} уязвимость P1/P2', '{n} уязвимости P1/P2', '{n} уязвимостей P1/P2'] as const
/** У сайта и подсети «к исправлению» - находки сканов по важности, а не уязвимости пакетов. */
export const FINDING_FORMS = ['{n} критичная или высокая находка', '{n} критичные или высокие находки',
  '{n} критичных или высоких находок'] as const

/** Чем подписать число под задачами: у сайта и подсети - находки сканов, у остальных - уязвимости P1/P2
 *  (как backend fix_tasks.vulns_word). */
export function fixForms(kind: string): readonly [string, string, string] {
  return kind === 'site' || kind === 'network' ? FINDING_FORMS : VULN_FORMS
}

export type TaskCell = {
  /** задачи к исправлению: то, что делать руками (одно обновление закрывает много уязвимостей) */
  tasks: number
  /** цвет по худшему уровню задач: danger - срочные (P1, критичные), warn - важные, none - задач нет */
  tone: 'danger' | 'warn' | 'none'
}

/** Главная цифра строки сервера: задачи к исправлению. null - API их не отдал (до 0.11.0): показывать уязвимости. */
export function taskCell(vuln: AssetVuln | null | undefined): TaskCell | null {
  if (!vuln || typeof vuln.tasks !== 'number') return null
  const tone = vuln.tasks === 0 ? 'none' : vuln.tasks_level === 0 ? 'danger' : 'warn'
  return { tasks: vuln.tasks, tone }
}

type Component = { status: string; generated_at: string; received_at: string }

/** Плитка «Компоненты» объекта панели: сколько компонентов с SBOM и дата самого свежего SBOM. */
export function panelSummary(components: Component[]): { ok: number; total: number; sbomAt: string | null } {
  const ok = components.filter((c) => c.status === 'ok')
  let sbomAt: string | null = null
  for (const c of ok) {
    const at = c.generated_at || c.received_at
    if (at && !Number.isNaN(Date.parse(at)) && (sbomAt === null || Date.parse(at) > Date.parse(sbomAt))) sbomAt = at
  }
  return { ok: ok.length, total: components.length, sbomAt }
}
