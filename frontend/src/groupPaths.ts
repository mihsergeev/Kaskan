import type { Group } from './api'

/** Breadcrumbs distinguish nested groups in compact selectors. */
export function groupPathLabels(groups: Group[]): Map<number, string> {
  const byId = new Map(groups.map(group => [group.id, group]))
  const labels = new Map<number, string>()
  for (const group of groups) {
    const branch: Group[] = []
    const visited = new Set<number>()
    let current: Group | undefined = group
    while (current && !labels.has(current.id) && !visited.has(current.id)) {
      branch.push(current)
      visited.add(current.id)
      current = current.parent_id == null ? undefined : byId.get(current.parent_id)
    }
    let path = current ? labels.get(current.id) : ''
    for (const item of branch.reverse()) {
      path = path ? `${path} / ${item.name}` : item.name
      labels.set(item.id, path)
    }
  }
  return new Map([...labels].sort((a, b) => a[1].localeCompare(b[1])))
}
