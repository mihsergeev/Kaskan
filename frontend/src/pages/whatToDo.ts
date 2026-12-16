// Блок «Что сделать» обзора (VulnPicture.tsx): две вкладки по данным GET /api/overview/vulns.
// «Что сделать» - строки actions (одно действие на нескольких объектах) группами «Срочно» и «Важно»,
// «По объектам» - таблица by_asset: объекты x виды задач. Чистые функции без React: их проверяет npm test
// (scripts/what-to-do.test.mjs).
import type { FixTaskKind, FixTaskRow, VulnAssetTasks } from '../api'

/** Уровень задачи: 0 - срочно (P1, критичные), 1 - важно (P2, высокие). */
export const URGENT = 0
/** Сколько строк «Важно» видно сразу, остальные - под «Еще N». */
export const IMPORTANT_SHOWN = 6
/** Сколько объектов видно сразу на вкладке «По объектам». */
export const ASSETS_SHOWN = 15

/** На скольких объектах действие: названные в ответе и «еще». */
export function rowAssets(r: FixTaskRow): number {
  return r.assets.length + r.more_assets
}

/** Порядок строк: срочные первыми, в уровне - на большем числе объектов, затем больше P1+P2 (как на сервере). */
export function sortRows(rows: readonly FixTaskRow[]): FixTaskRow[] {
  return [...rows].sort((a, b) => a.level - b.level || rowAssets(b) - rowAssets(a)
    || (b.p1 + b.p2) - (a.p1 + a.p2) || b.p1 - a.p1 || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
}

/** Группы «Срочно» и «Важно», каждая в порядке sortRows. */
export function groupRows(rows: readonly FixTaskRow[]): { urgent: FixTaskRow[]; important: FixTaskRow[] } {
  const sorted = sortRows(rows)
  return { urgent: sorted.filter((r) => r.level <= URGENT), important: sorted.filter((r) => r.level > URGENT) }
}

/** Как назвать состав строки в свернутой ссылке: «42 образа», «6 путей»; parts - просто «что входит». */
export type ItemsWord = 'images' | 'paths' | 'binaries' | 'packages' | 'parts'

export function itemsWord(kind: FixTaskKind): ItemsWord {
  if (kind === 'images' || kind === 'panel') return 'images'
  if (kind === 'stale') return 'paths'
  if (kind === 'app') return 'binaries'
  if (kind === 'lang') return 'packages'
  return 'parts'
}

/** Сколько всего в составе строки: показанные и «еще». */
export function rowItems(r: FixTaskRow): number {
  return r.items.length + r.items_more
}

/** Столбцы «По объектам» и виды задач в них. Компоненты панели (panel) - в «Приложениях»: это обновление
 *  самой Kaskan одним действием, а не образы, которые администратор пересобирает сам. */
export const COLUMNS = [
  { key: 'os', kinds: ['os'] },
  { key: 'images', kinds: ['images'] },
  { key: 'apps', kinds: ['app', 'winapp', 'msapp', 'lang', 'panel'] },
  { key: 'cleanup', kinds: ['stale', 'oldkernel'] },
  { key: 'svc', kinds: ['svc'] },
  { key: 'rule', kinds: ['rule'] },
  { key: 'mitigate', kinds: ['mitigate'] },
] as const satisfies readonly { key: string; kinds: readonly FixTaskKind[] }[]

export type ColumnKey = (typeof COLUMNS)[number]['key']
/** Клетка: сколько задач этого вида на объекте и самая срочная из них. */
export type Cell = { n: number; level: number }
export type MatrixRow = { id: number; name: string; cells: Partial<Record<ColumnKey, Cell>>; total: number; urgent: number }

/** Строки таблицы «По объектам»: виды задач собраны в столбцы, больше срочных - первыми, затем больше всего.
 *  Столбцы без единой задачи не показываются. */
export function matrix(byAsset: readonly VulnAssetTasks[]): { columns: ColumnKey[]; rows: MatrixRow[] } {
  const used = new Set<ColumnKey>()
  const rows = byAsset.filter((a) => a.total > 0).map((a) => {
    const cells: Partial<Record<ColumnKey, Cell>> = {}
    for (const col of COLUMNS) {
      for (const kind of col.kinds) {
        const got = a.kinds[kind]
        if (!got || got.n <= 0) continue
        const c = cells[col.key] ?? { n: 0, level: got.level }
        c.n += got.n
        c.level = Math.min(c.level, got.level)
        cells[col.key] = c
        used.add(col.key)
      }
    }
    return { id: a.id, name: a.name, cells, total: a.total, urgent: a.urgent }
  })
  rows.sort((a, b) => b.urgent - a.urgent || b.total - a.total || a.name.localeCompare(b.name) || a.id - b.id)
  return { columns: COLUMNS.map((c) => c.key).filter((k) => used.has(k)), rows }
}

/** Выбранная вкладка блока - в localStorage браузера (без него - «Что сделать»). */
export type WhatView = 'actions' | 'assets'
export const VIEW_KEY = 'kaskan_whattodo_view'

/** localStorage, если браузер его дает (в приватном режиме и песочнице обращение может бросить). */
export function browserStorage(): Storage | null {
  try {
    return globalThis.localStorage ?? null
  } catch {
    return null
  }
}

export function readView(store: Pick<Storage, 'getItem'> | null | undefined): WhatView {
  try {
    return store?.getItem(VIEW_KEY) === 'assets' ? 'assets' : 'actions'
  } catch {
    return 'actions'
  }
}

export function saveView(store: Pick<Storage, 'setItem'> | null | undefined, view: WhatView): void {
  try {
    store?.setItem(VIEW_KEY, view)
  } catch {
    // приватный режим или запрет хранилища: вкладка просто не запомнится
  }
}
