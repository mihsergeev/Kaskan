// «Поверхность атаки»: фильтры, какие имена можно добавить объектами и выбор строк.
// Без React и переводов, чтобы проверять в npm test (scripts/surface-view.test.mjs).
// Поддомены сайта и имена из маршрутов кластера сами не сканируются: админ отмечает имена и добавляет
// их объектами-сайтами.
import type { SurfaceDnsState, SurfaceName, SurfaceNotPublic } from '../../api'

export type SurfaceFilter = 'all' | 'addable' | 'in_panel' | 'unresolved' | 'not_public'

/** Не больше стольких имен за одно добавление (ограничение POST .../surface/add). */
export const MAX_ADD = 50

export const SURFACE_FILTERS: readonly [SurfaceFilter, string][] = [
  ['all', 'Все'],
  ['addable', 'Можно добавить'],
  ['in_panel', 'Уже в панели'],
  ['unresolved', 'Не резолвятся'],
  ['not_public', 'Непубличные'],
]

/** Фильтры вкладки: «Непубличные» - только у кластера (у имен из журналов сертификатов их не бывает). */
export function surfaceFilters(cluster: boolean): readonly [SurfaceFilter, string][] {
  return cluster ? SURFACE_FILTERS : SURFACE_FILTERS.filter(([id]) => id !== 'not_public')
}

/** Почему имя кластера не предлагается объектом (not_public). */
export const NOT_PUBLIC_TEXT: Record<Exclude<SurfaceNotPublic, ''>, string> = {
  wildcard: 'шаблон имени',
  ip: 'IP-адрес',
  internal: 'внутреннее имя',
}

export const NOT_PUBLIC_HINT: Record<Exclude<SurfaceNotPublic, ''>, string> = {
  wildcard: 'Шаблон *.домен: конкретные имена в нем неизвестны, добавьте нужные формой объекта.',
  ip: 'В маршруте указан адрес, а не имя: такой объект добавляют формой с IP.',
  internal: 'Зарезервированная или внутренняя зона (.test, .local, .cluster.local, имя без точки): снаружи его не проверить.',
}

/** Метки состояний без адреса: адреса и CNAME показываются как есть. */
export const DNS_STATE_TEXT: Record<Exclude<SurfaceDnsState, 'public'>, string> = {
  private: 'внутренний адрес',
  forbidden: 'служебный адрес',
  none: 'не резолвится',
  error: 'DNS не ответил',
}

export const DNS_STATE_HINT: Record<Exclude<SurfaceDnsState, 'public'>, string> = {
  private: 'Имя указывает на частный адрес: снаружи его не проверить.',
  forbidden: 'Имя указывает на служебный адрес (loopback, link-local и подобные): сканировать его нельзя.',
  none: 'У имени нет записей A и AAAA.',
  error: 'DNS-сервер не ответил, повторите проверку позже.',
}

/** Почему имя не добавлено (skipped[].reason ответа POST .../surface/add). */
export const SKIP_REASON_TEXT: Record<string, string> = {
  not_in_surface: 'нет в списке имен этого объекта',
  exists: 'уже есть в панели',
  internal: 'указывает на внутренний адрес',
  forbidden: 'указывает на служебный адрес',
  no_address: 'не резолвится в публичный адрес',
  invalid: 'некорректное имя',
  not_public: 'непубличное имя',
}

/** Можно добавить объектом: публичное имя, резолвится в публичный адрес и в панели такого объекта еще нет. */
export function canAddName(n: SurfaceName): boolean {
  return n.dns?.state === 'public' && !n.asset && !n.not_public
}

export function isNotPublic(n: SurfaceName): boolean {
  return !!n.not_public
}

/** Время последнего снимка с маршрутами: самое свежее last_seen_at среди имен кластера (0 - их нет). */
export function latestClusterSeen(names: readonly SurfaceName[]): number {
  let latest = 0
  for (const x of names) if (x.source === 'k8s') latest = Math.max(latest, Date.parse(x.last_seen_at) || 0)
  return latest
}

/** Имя кластера, которого нет в последнем снимке (маршрут удален): last_seen_at раньше latestClusterSeen. */
export function goneFromCluster(n: SurfaceName, latest: number): boolean {
  return n.source === 'k8s' && Date.parse(n.last_seen_at) < latest
}

export function isUnresolved(n: SurfaceName): boolean {
  return n.dns?.state === 'none' || n.dns?.state === 'error'
}

export function matchesFilter(n: SurfaceName, filter: SurfaceFilter): boolean {
  if (filter === 'addable') return canAddName(n)
  if (filter === 'in_panel') return n.asset !== null && n.asset !== undefined
  if (filter === 'unresolved') return isUnresolved(n)
  if (filter === 'not_public') return isNotPublic(n)
  return true
}

export function filterNames(names: readonly SurfaceName[], filter: SurfaceFilter): SurfaceName[] {
  return names.filter((n) => matchesFilter(n, filter))
}

export function filterCounts(names: readonly SurfaceName[]): Record<SurfaceFilter, number> {
  const out: Record<SurfaceFilter, number> = { all: 0, addable: 0, in_panel: 0, unresolved: 0, not_public: 0 }
  for (const n of names) {
    for (const [f] of SURFACE_FILTERS) if (matchesFilter(n, f)) out[f]++
  }
  return out
}

/** Выбор после обновления списка: остаются только имена, которые все еще можно добавить. */
export function pruneSelection(selected: ReadonlySet<string>, names: readonly SurfaceName[]): Set<string> {
  const ok = new Set(names.filter(canAddName).map((n) => n.name))
  return new Set([...selected].filter((name) => ok.has(name)))
}

/** «Выбрать все доступные» в текущем фильтре: включить или снять все добавляемые строки. */
export function toggleAll(selected: ReadonlySet<string>, rows: readonly SurfaceName[], on: boolean): Set<string> {
  const next = new Set(selected)
  for (const n of rows) {
    if (!canAddName(n)) continue
    if (on) next.add(n.name)
    else next.delete(n.name)
  }
  return next
}

/** Последняя проверка DNS по всем именам: для подписи «DNS проверен ...». */
export function lastResolved(names: readonly SurfaceName[]): string | null {
  let best: string | null = null
  for (const n of names) {
    if (n.resolved_at && (best === null || Date.parse(n.resolved_at) > Date.parse(best))) best = n.resolved_at
  }
  return best
}

/** Скан созданного объекта: "queued" или "skipped:<причина>". */
export function scanState(scan: string | undefined): { queued: boolean; reason: string } | null {
  if (!scan) return null
  if (scan === 'queued') return { queued: true, reason: '' }
  return { queued: false, reason: scan.startsWith('skipped:') ? scan.slice('skipped:'.length) : scan }
}
