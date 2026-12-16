import type { DragEvent, ReactNode } from 'react'
import type { Group } from '../../api'
import { useI18n } from '../../i18n'
import { Menu, type MenuItem } from '../../Menu'

export type GroupFilter = number | 'all' | 'ungrouped'
export type GroupDrop = {
  target: GroupFilter | undefined
  pending: boolean
  startGroup: (event: DragEvent, group: Group) => void
  stop: () => void
  over: (event: DragEvent, target: GroupFilter) => void
  leave: (event: DragEvent, target: GroupFilter) => void
  drop: (event: DragEvent, target: GroupFilter) => void
}

type TreeProps = {
  branches: Map<number | null, Group[]>
  paths: ReadonlyMap<number, string>
  hidden: ReadonlySet<number>
  collapsed: ReadonlySet<number>
  selected: GroupFilter
  drop?: GroupDrop
  onSelect: (filter: GroupFilter) => void
  onToggle: (group: Group) => void
  actions: (group: Group) => MenuItem[]
  /** число у группы: объектов выбранного типа непосредственно в ней (по умолчанию - всех) */
  countOf?: (group: Group) => number
}

export function AssetGroupTree(props: TreeProps) {
  const { t } = useI18n()
  const { selected, onSelect, drop } = props
  return (
    <nav className="asset-group-tree" data-group-tree="" aria-label={t('Группы')}>
      <h2>{t('Группы')}</h2>
      <ul className="asset-group-list">
        <GroupItem id="all" label={t('Все группы')} selected={selected === 'all'} onSelect={onSelect} drop={drop} />
        <GroupItem id="ungrouped" label={t('Без группы')} selected={selected === 'ungrouped'} onSelect={onSelect} drop={drop} />
        <GroupBranches parent={null} tree={props} />
      </ul>
    </nav>
  )
}

function GroupBranches({ parent, tree }: { parent: number | null; tree: TreeProps }) {
  const { t } = useI18n()
  return (tree.branches.get(parent) ?? []).filter((group) => !tree.hidden.has(group.id)).map((group) => {
    const hasChildren = tree.branches.get(group.id)?.some((child) => !tree.hidden.has(child.id)) ?? false
    const expanded = !tree.collapsed.has(group.id)
    const path = tree.paths.get(group.id) ?? group.name
    return (
      <GroupItem key={group.id} id={group.id} label={group.name} path={path} selected={tree.selected === group.id}
        onSelect={tree.onSelect} drop={tree.drop} count={tree.countOf ? tree.countOf(group) : group.asset_count} actions={tree.actions(group)}
        onDragStart={tree.drop && ((event) => tree.drop?.startGroup(event, group))}
        toggle={hasChildren && (
          <button type="button" className="asset-group-toggle" data-group-toggle=""
            aria-expanded={expanded} aria-label={expanded ? t('Свернуть') : t('Развернуть')}
            onClick={() => tree.onToggle(group)}>
            <span aria-hidden="true">{expanded ? '▾' : '▸'}</span>
          </button>
        )}>
        {hasChildren && expanded && (
          <ul className="asset-group-list">
            <GroupBranches parent={group.id} tree={tree} />
          </ul>
        )}
      </GroupItem>
    )
  })
}

function GroupItem({ id, label, path, selected, onSelect, toggle, count, actions, drop, onDragStart, children }: {
  id: GroupFilter
  label: string
  path?: string
  selected: boolean
  onSelect: TreeProps['onSelect']
  toggle?: ReactNode
  count?: number
  actions?: MenuItem[]
  drop?: GroupDrop
  onDragStart?: (event: DragEvent) => void
  children?: ReactNode
}) {
  const { t } = useI18n()
  const highlight = drop?.target === id
  return (
    <li data-group-id={id}>
      <div className={`asset-group-row${selected ? ' asset-group-selected' : ''}${highlight ? ' asset-drop-target' : ''}`}
        onDragOver={drop && ((event) => drop.over(event, id))}
        onDragLeave={drop && ((event) => drop.leave(event, id))}
        onDrop={drop && ((event) => drop.drop(event, id))}>
        {typeof id === 'number' && (toggle || <span className="asset-group-toggle-spacer" />)}
        <button type="button" className="asset-group-select" data-group-select="" aria-pressed={selected}
          data-group-drag={onDragStart && ''} draggable={!!onDragStart && !drop?.pending}
          onDragStart={onDragStart} onDragEnd={onDragStart && drop?.stop}
          title={onDragStart ? (path ?? label) + ' · ' + t('Перетащить группу') : path}
          onClick={() => onSelect(id)}>{label}</button>
        {count !== undefined && (
          <span className="asset-group-count muted small" title={t('Объектов непосредственно в группе: {n}', { n: count })}>{count}</span>
        )}
        {actions && (
          <Menu className="asset-row-menu" title={t('Действия')} label={<span aria-hidden="true">⋯</span>} items={actions} />
        )}
      </div>
      {children}
    </li>
  )
}
