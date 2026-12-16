// Одна проблема общей службы (backend/app/shared_place.py): сайты на одном IP и порту дают одинаковые
// находки службы (svc, testssl, ssh, ports). Находки остаются у каждого объекта, а список сводит строки
// с одним shared_key и статусом в одну. Чистые функции без React: их проверяет npm test
// (scripts/shared-place.test.mjs).
import type { Finding, RelatedFinding } from '../../api'

/** Строка списка: первая находка группы и все находки группы из текущего списка (с ней самой). */
export type FindingRow = { f: Finding; members: Finding[] }

/** Строки списка. group=false - по строке на находку; иначе находки одной службы с одним статусом -
 *  одна строка на месте первой (порядок списка сохраняется). */
export function groupShared(rows: readonly Finding[], group: boolean): FindingRow[] {
  const out: FindingRow[] = []
  const byKey = new Map<string, FindingRow>()
  for (const f of rows) {
    const key = group && f.shared_key ? `${f.shared_key}|${f.status}` : ''
    const row = key ? byKey.get(key) : undefined
    if (row) {
      row.members.push(f)
      continue
    }
    const fresh = { f, members: [f] }
    if (key) byKey.set(key, fresh)
    out.push(fresh)
  }
  return out
}

/** Сколько строк свернуто: находок в списке минус строк. */
export function collapsedCount(rows: readonly FindingRow[]): number {
  return rows.reduce((n, r) => n + r.members.length - 1, 0)
}

/** Другие объекты с той же открытой находкой для подписи строки: названные имена и «еще N».
 *  Объекты, чьи находки уже в этой строке (группа), не повторяются в подписи. */
export function sharedNames(row: FindingRow, shown = 3): { names: string[]; more: number; total: number } {
  const f = row.f
  const total = f.shared_count ?? 0
  const inRow = new Set(row.members.map((m) => m.asset_id))
  const named = (f.shared_assets ?? []).filter((a) => !inRow.has(a.id)).map((a) => a.name)
  const outside = Math.max(0, total - (row.members.length - 1))
  const names = named.slice(0, Math.min(shown, outside))
  return { names, more: Math.max(0, outside - names.length), total }
}

/** Связанные находки карточки по виду связи: place, host, site - в этом порядке, пустые не показываются. */
export function relatedGroups(items: readonly RelatedFinding[] | undefined): [RelatedFinding['why'], RelatedFinding[]][] {
  const order: RelatedFinding['why'][] = ['place', 'host', 'site']
  return order.map((why) => [why, (items ?? []).filter((x) => x.why === why)] as [RelatedFinding['why'], RelatedFinding[]])
    .filter(([, list]) => list.length > 0)
}
