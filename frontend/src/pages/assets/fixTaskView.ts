// Задачи к исправлению (backend app/fix_tasks.py) для карточки «Что сделать» на «Обзоре» объекта и переход
// к задаче на вкладке «Задачи». Чистые функции без React: их проверяет npm test (scripts/fix-task-view.test.mjs).
import type { AssetFixTask, AssetTask, AssetTasks, FixTaskTier } from '../../api'

export type FixBrief = {
  task: AssetFixTask
  /** самая срочная группа задачи: уровень (P1, критичная...) и значок, как на вкладке */
  lead: AssetTask | null
  /** группы задачи (для мест у задачи из одной группы) */
  groups: AssetTask[]
  /** самый ранний срок среди групп и сколько просрочено во всех */
  due: string | null
  overdue: number
}

/** Группы задачи по ключам: у «ограничить доступ» бывает две группы с одним ключом (пакеты сервера и образа). */
export function taskGroups(task: AssetFixTask, groups: AssetTask[]): AssetTask[] {
  return groups.filter((g) => task.groups.includes(g.key))
}

/** Важность и срок задачи - по самой срочной группе и самому раннему сроку (как в карточке задачи). */
export function fixBrief(task: AssetFixTask, all: AssetTask[]): FixBrief {
  const groups = taskGroups(task, all)
  const lead = groups.reduce<AssetTask | null>((best, g) => (best === null || g.level < best.level ? g : best), null)
  const dues = groups.map((g) => g.due_at).filter((d): d is string => Boolean(d))
  const due = dues.reduce<string | null>((best, d) => (best === null || Date.parse(d) < Date.parse(best) ? d : best), null)
  return { task, lead, groups, due, overdue: groups.reduce((n, g) => n + g.overdue, 0) }
}

/** Первые limit задач к исправлению по номеру для «Что сделать» на «Обзоре»; ниже уровня (P3/P4) - не берем. */
export function topFixTasks(data: AssetTasks | null, limit: number): FixBrief[] {
  if (!data) return []
  return data.fix_tasks
    .filter((f) => f.counted)
    .sort((a, b) => (a.number ?? Infinity) - (b.number ?? Infinity))
    .slice(0, limit)
    .map((f) => fixBrief(f, data.tasks))
}

/** Ступень задачи; старый API без tier - по counted и уровню (уровень 2 - P3 и средние). */
export function tierOf(f: AssetFixTask): FixTaskTier {
  return f.tier ?? (f.counted ? 'fix' : f.level <= 2 ? 'plan' : 'low')
}

export type LaterTier = { tier: Exclude<FixTaskTier, 'fix'>; briefs: FixBrief[]; total: number }

/** Задачи вне счета для «Что сделать» на «Обзоре», когда к исправлению ничего нет: по ступеням «запланировать»
 *  и «низкий приоритет», в каждой - первые limit в порядке вкладки «Задачи»; пустых ступеней нет. */
export function laterFixTasks(data: AssetTasks | null, limit: number): LaterTier[] {
  if (!data) return []
  const tiers: LaterTier['tier'][] = ['plan', 'low']
  return tiers.map((tier) => {
    const rows = data.fix_tasks.filter((f) => !f.counted && tierOf(f) === tier)
    return { tier, total: rows.length, briefs: rows.slice(0, limit).map((f) => fixBrief(f, data.tasks)) }
  }).filter((x) => x.total > 0)
}

/** Задача, которую открыть на вкладке «Задачи»: по ключу задачи или по ключу группы внутри нее. */
export function ownerOf(fixTasks: AssetFixTask[], key: string | null): string | null {
  if (!key) return null
  return (fixTasks.find((f) => f.key === key) ?? fixTasks.find((f) => f.groups.includes(key)))?.key ?? null
}
