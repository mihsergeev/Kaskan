// Где лежат пакеты и что обновлять: приложение по пути из SBOM или образ с контейнерами (backend
// app/pkg_where.py). Чистые функции без React: их проверяет npm test (scripts/pkg-where.test.mjs).
import type { PkgWhere, PlaceKind, UpdateItem } from '../../api'
import type { IconName } from '../../icons'

/** Значок места: кластер для дистрибутивов Kubernetes, бинарник, проект, контейнер, библиотека. */
export function placeIcon(kind: PlaceKind | string, hint = ''): IconName {
  if (hint === 'distro') return 'cluster'
  if (kind === 'image') return 'container'
  if (kind === 'binary') return 'cpu'
  if (kind === 'project') return 'folder'
  return 'package'
}

/** Подпись вида места (ключи перевода). */
export const PLACE_KIND_LABEL: Record<PlaceKind, string> = {
  binary: 'бинарник',
  library: 'библиотека',
  project: 'проект',
  image: 'образ',
}

/** Места одного приложения вместе: k0s с бинарниками containerd и runc - одна строка. */
export type WhereGroup = {
  key: string
  kind: PlaceKind
  app: string
  hint: string
  parts: string[]
  paths: string[]
  os_packages: string[]
  containers: string[]
  compose: string[]
}

const add = (to: string[], v: string) => { if (v && !to.includes(v)) to.push(v) }

export function groupWhere(where: PkgWhere[]): WhereGroup[] {
  const out = new Map<string, WhereGroup>()
  for (const w of where) {
    let g = out.get(w.key)
    if (!g) {
      g = { key: w.key, kind: w.kind, app: w.app, hint: w.hint, parts: [], paths: [], os_packages: [], containers: [], compose: [] }
      out.set(w.key, g)
    }
    add(g.parts, w.part)
    add(g.paths, w.path)
    for (const x of w.os_packages) add(g.os_packages, x)
    for (const x of w.containers) add(g.containers, x)
    for (const x of w.compose) add(g.compose, x)
  }
  return [...out.values()]
}

const OS_TYPES = new Set(['deb', 'apk', 'rpm', 'snap', 'os'])
/** Фильтр «Пакеты ОС» и «путь неизвестен» (пакет языка без пути в SBOM). */
export const FILTER_OS = '@os'
export const FILTER_NOWHERE = '@none'

export type AppOption = { key: string; label: string; kind: PlaceKind | 'os' | 'none'; count: number }

function appKeys(i: UpdateItem): string[] {
  if (OS_TYPES.has(i.type)) return [FILTER_OS]
  const keys = [...new Set(i.where.map((w) => w.key))]
  return keys.length > 0 ? keys : [FILTER_NOWHERE]
}

/** Приложения, образы и пакеты ОС для фильтра «Что обновить»: больше всего пакетов - первыми. */
export function updateApps(items: UpdateItem[]): AppOption[] {
  const out = new Map<string, AppOption>()
  for (const i of items) {
    for (const key of appKeys(i)) {
      const w = i.where.find((x) => x.key === key)
      const opt = out.get(key) ?? {
        key,
        label: w ? w.app : '',
        kind: key === FILTER_OS ? 'os' : key === FILTER_NOWHERE ? 'none' : (w?.kind ?? 'binary'),
        count: 0,
      }
      opt.count += 1
      out.set(key, opt)
    }
  }
  const rank = (o: AppOption) => (o.kind === 'os' ? 2 : o.kind === 'none' ? 3 : o.kind === 'image' ? 1 : 0)
  return [...out.values()].sort((a, b) => rank(a) - rank(b) || b.count - a.count || a.label.localeCompare(b.label))
}

/** Пакеты одного приложения (образа, пакеты ОС); '' - все. */
export function filterUpdates(items: UpdateItem[], key: string): UpdateItem[] {
  if (!key) return items
  return items.filter((i) => appKeys(i).includes(key))
}

/** Строки общей задачи зависимостей по месту: с одинаковым первым местом - вместе, без места - в конце. */
export function itemsByWhere<T extends { where: string[] }>(items: T[]): { where: string; items: T[] }[] {
  const out = new Map<string, T[]>()
  for (const i of items) {
    const k = i.where[0] ?? ''
    out.set(k, [...(out.get(k) ?? []), i])
  }
  return [...out.entries()].sort(([a], [b]) => (a === '' ? 1 : 0) - (b === '' ? 1 : 0))
    .map(([where, rows]) => ({ where, items: rows }))
}

/** Список с хвостом «+N»: первые limit значений через запятую. */
export function shortList(values: string[], limit = 3): string {
  const shown = values.slice(0, limit).join(', ')
  return values.length > limit ? `${shown} +${values.length - limit}` : shown
}
