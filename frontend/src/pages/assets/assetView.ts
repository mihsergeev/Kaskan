import { useEffect, useState } from 'react'
import type { AssetKind, Group } from '../../api'
import type { IconName } from '../../icons'

/** Значок типа объекта из общего набора иконок. */
export const KIND_ICON: Record<AssetKind, IconName> = { site: 'globe', host: 'server', network: 'network', cluster: 'cluster' }

type GroupBranches = Map<number | null, Group[]>

export function groupBranches(groups: Group[]): GroupBranches {
  const branches: GroupBranches = new Map()
  for (const group of groups) {
    const parentId = group.parent_id ?? null
    const siblings = branches.get(parentId)
    if (siblings) siblings.push(group)
    else branches.set(parentId, [group])
  }
  return branches
}

export function branchIds(branches: GroupBranches, roots: Iterable<number>): Set<number> {
  const ids = new Set(roots)
  for (const id of ids) {
    for (const child of branches.get(id) ?? []) ids.add(child.id)
  }
  return ids
}

type Preferences = {
  collapsed: Set<number>
  hiddenGroups: Set<number>
  hiddenAssets: Set<number>
  /** серверы, у которых раскрыта строка «Сайты на сервере» */
  openSites: Set<number>
}

function restoreIds(value: unknown): Set<number> {
  return new Set(Array.isArray(value) ? value.filter((id) => Number.isSafeInteger(id) && id > 0) : [])
}

function loadPreferences(key: string): Preferences {
  let saved: Partial<Record<keyof Preferences, unknown>> | null = null
  try {
    saved = JSON.parse(localStorage.getItem(key) ?? 'null')
  } catch {
    // The registry works without local storage.
  }
  return {
    collapsed: restoreIds(saved?.collapsed),
    hiddenGroups: restoreIds(saved?.hiddenGroups),
    hiddenAssets: restoreIds(saved?.hiddenAssets),
    openSites: restoreIds(saved?.openSites),
  }
}

export function useAssetViewPreferences(account: string) {
  const key = `kaskan_asset_view:${account}`
  const [preferences, setPreferences] = useState(() => loadPreferences(key))

  useEffect(() => {
    const { collapsed, hiddenGroups, hiddenAssets, openSites } = preferences
    try {
      localStorage.setItem(key, JSON.stringify({
        collapsed: [...collapsed], hiddenGroups: [...hiddenGroups], hiddenAssets: [...hiddenAssets], openSites: [...openSites],
      }))
    } catch {
      // Keep the preferences in memory if storage is unavailable.
    }
  }, [key, preferences])

  function toggle(field: keyof Preferences, id: number) {
    setPreferences((previous) => {
      const ids = new Set(previous[field])
      if (!ids.delete(id)) ids.add(id)
      return { ...previous, [field]: ids }
    })
  }

  function expand(ids: Iterable<number>) {
    setPreferences((previous) => {
      const collapsed = new Set(previous.collapsed)
      for (const id of ids) collapsed.delete(id)
      return { ...previous, collapsed }
    })
  }

  return { ...preferences, toggle, expand }
}
