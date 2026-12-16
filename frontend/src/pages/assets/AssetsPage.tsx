import { useEffect, useMemo, useRef, useState, type DragEvent } from 'react'
import { bulkAssets, createGroup, deleteGroup, hardeningSummary, listAssets, listGroups, moveGroup, updateAsset, type Asset, type Group, type HardeningSummaryRow, type Me } from '../../api'
import { HelpLink } from '../../help/HelpLink'
import { errorText } from '../../errors'
import { groupPathLabels } from '../../groupPaths'
import { useI18n } from '../../i18n'
import { SeverityLegend } from '../../glyphs'
import { EmptyState } from '../../illustrations'
import { AssetForm } from './AssetForm'
import { agentNeedsUpdate, updateFilterFromHash } from './agentBuild'
import { agentNeedFromFacts } from './agentNeed'
import { AssetSelectionBar, BulkDeleteDialog } from './AssetBulk'
import { AssetGroupDialog, HiddenAssetsDialog, type GroupAction } from './AssetGroupDialogs'
import { AssetGroupTree, type GroupDrop, type GroupFilter } from './AssetGroupTree'
import { AssetTypeTable } from './AssetTypeTable'
import { ADD_LABEL, AssetTypeTabs, TypeEmpty } from './AssetTypeViews'
import { assetTab, daysLeft, defaultTab, tabCounts, tabFromHash, tabHash, type AssetTab } from './assetTypes'
import { branchIds, groupBranches, useAssetViewPreferences } from './assetView'
import { GroupShowDialog, LEVEL_LABEL } from './ShowThreshold'
import './AssetsPage.css'

const registryDragType = 'application/x-kaskan-registry-item'

type DragSource = { id: number; parentId: number | null } & (
  | { kind: 'asset' }
  // перетаскивание одной из выделенных строк переносит все выделенные
  | { kind: 'assets'; ids: number[]; groups: ReadonlySet<number | null> }
  | { kind: 'group'; subtree: ReadonlySet<number> }
)

function acceptsDrop(source: DragSource, target: GroupFilter) {
  if (source.kind === 'assets') {
    const groups = [...source.groups]
    if (typeof target === 'number') return groups.some((id) => id !== target)
    return target === 'ungrouped' && groups.some((id) => id !== null)
  }
  if (typeof target === 'number') {
    return source.parentId !== target && (source.kind === 'asset' || !source.subtree.has(target))
  }
  return source.parentId !== null && target === (source.kind === 'asset' ? 'ungrouped' : 'all')
}

type AssetsPageProps = { me: Me; onOpen: (id: number) => void }

export function AssetsPage(props: AssetsPageProps) {
  const account = `${props.me.id}:${encodeURIComponent(props.me.username)}`
  return <AssetRegistry key={account} account={account} {...props} />
}

function AssetRegistry({ account, me, onOpen }: AssetsPageProps & { account: string }) {
  const { t } = useI18n()
  const canEdit = me.role !== 'viewer'
  const prefs = useAssetViewPreferences(account)
  const [result, setResult] = useState<{ key: string; rows?: Asset[]; error?: string } | null>(null)
  const [groupResult, setGroupResult] = useState<Group[] | null>(null)
  const [q, setQ] = useState('')
  // вкладка по типу из адреса (#/assets?type=site); без параметра - первая непустая
  const [urlTab, setUrlTab] = useState<AssetTab | null>(() => tabFromHash(window.location.hash))
  // быстрый фильтр вкладки: серверы без агента, сайты с TLS меньше 30 дней
  const [quick, setQuick] = useState(false)
  // серверы, где агент ждет обновления или без самообновления (#/assets?type=host&agent=update - ссылка с обзора)
  const [updates, setUpdates] = useState(() => updateFilterFromHash(window.location.hash))
  const [group, setGroup] = useState<GroupFilter>('all')
  const [groupError, setGroupError] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [action, setAction] = useState<GroupAction | null>(null)
  const [showHidden, setShowHidden] = useState(false)
  const [showGroup, setShowGroup] = useState<Group | null>(null)
  const [hard, setHard] = useState<Map<number, HardeningSummaryRow>>(new Map())
  const [dropTarget, setDropTarget] = useState<GroupDrop['target']>()
  const [dropPending, setDropPending] = useState(false)
  const dragSource = useRef<DragSource | null>(null)
  // выделение привязано к фильтру: при смене группы, поиска или типа оно пропадает
  const [picked, setPicked] = useState<{ key: string; ids: ReadonlySet<number> }>({ key: '', ids: new Set() })
  const [deleting, setDeleting] = useState<Asset[] | null>(null)

  const [revision, setRevision] = useState(0)
  const reload = () => setRevision((value) => value + 1)

  const groups = useMemo(() => groupResult ?? [], [groupResult])
  const branches = useMemo(() => groupBranches(groups), [groups])
  const paths = useMemo(() => groupPathLabels(groups), [groups])
  const hiddenBranchIds = useMemo(() => branchIds(branches, prefs.hiddenGroups), [branches, prefs.hiddenGroups])
  const selected = typeof group === 'number' && (!paths.has(group) || hiddenBranchIds.has(group)) ? 'all' : group
  const query = q.trim()
  const requestKey = JSON.stringify([query, selected])
  const display = result?.key === requestKey ? result : null
  const waitingForGroups = prefs.hiddenGroups.size > 0 && groupResult === null
  const visible = (waitingForGroups ? undefined : display?.rows)?.filter((asset) => !prefs.hiddenAssets.has(asset.id) &&
    (asset.group_id === null || !hiddenBranchIds.has(asset.group_id)))
  const counts = useMemo(() => (visible ? tabCounts(visible) : null), [visible])
  const tab: AssetTab | null = urlTab ?? (counts ? defaultTab(counts) : null)
  const now = Date.now()
  const quickOn = quick && (tab === 'host' || tab === 'site')
  const updatesOn = updates && tab === 'host'
  const updateCount = tab === 'host' ? visible?.filter(agentNeedsUpdate).length ?? 0 : 0
  const assets = tab === null ? undefined : visible?.filter((asset) => assetTab(asset) === tab &&
    (!updatesOn || agentNeedsUpdate(asset)) && (!quickOn ||
    (tab === 'host' ? agentNeedFromFacts(asset) === 'none' : (daysLeft(asset.facts?.tls_not_after, now) ?? Infinity) < 30)))
  const byId = useMemo(() => new Map((display?.rows ?? []).map((asset) => [asset.id, asset])), [display])
  // выделение привязано к фильтру и вкладке: при их смене оно пропадает
  const pickKey = JSON.stringify([requestKey, tab, quickOn, updatesOn])
  // выделены только видимые строки: скрытое или исчезшее после обновления в действие не попадет
  const selection = canEdit && assets && picked.key === pickKey ? assets.filter((asset) => picked.ids.has(asset.id)) : []
  const selectedIds = new Set(selection.map((asset) => asset.id))
  const allSelected = !!assets?.length && selection.length === assets.length

  useEffect(() => {
    const onHash = () => {
      setUrlTab(tabFromHash(window.location.hash))
      setUpdates(updateFilterFromHash(window.location.hash))
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  function selectTab(next: AssetTab) {
    setUrlTab(next)
    setQuick(false)
    setUpdates(false)
    window.location.hash = tabHash(next)
  }

  useEffect(() => {
    let current = true
    listGroups().then((items) => {
      if (current) { setGroupResult(items); setGroupError(null) }
    }).catch((err) => { if (current) setGroupError(errorText(err, t)) })
    hardeningSummary().then((rows) => {
      if (current) setHard(new Map(rows.map((row) => [row.asset_id, row])))
    }).catch(() => {})
    return () => { current = false }
  }, [revision, t])

  useEffect(() => {
    let current = true
    const timer = window.setTimeout(() => {
      listAssets({ q: query, group_id: typeof selected === 'number' ? selected : undefined,
        ungrouped: selected === 'ungrouped' ? true : undefined })
        .then((rows) => { if (current) setResult({ key: requestKey, rows }) })
        .catch((err) => { if (current) setResult({ key: requestKey, error: errorText(err, t) }) })
    }, query ? 180 : 0)
    return () => { current = false; window.clearTimeout(timer) }
  }, [query, selected, requestKey, revision, t])

  function expandAncestors(parentId: number | null) {
    const parentById = new Map(groups.map((item) => [item.id, item.parent_id]))
    const parents = new Set<number>()
    while (parentId !== null && !parents.has(parentId)) {
      parents.add(parentId)
      parentId = parentById.get(parentId) ?? null
    }
    if (parents.size) prefs.expand(parents)
  }

  function setGroupHidden(item: Group) {
    if (typeof group === 'number' && branchIds(branches, [item.id]).has(group)) setGroup('all')
    prefs.toggle('hiddenGroups', item.id)
  }

  async function removeGroup(item: Group) {
    if (!confirm(t('Удалить группу {name}? Вложенные группы и объекты перейдут на уровень выше.',
      { name: paths.get(item.id) ?? item.name }))) return
    setActionError(null)
    try {
      await deleteGroup(item.id)
      setGroup((current) => current === item.id ? item.parent_id ?? 'all' : current)
      reload()
    } catch (err) {
      setActionError(errorText(err, t))
    }
  }

  function toggleSelected(id: number) {
    setPicked((current) => {
      const ids = new Set(current.key === pickKey ? current.ids : [])
      if (!ids.delete(id)) ids.add(id)
      return { key: pickKey, ids }
    })
  }

  function selectAll(on: boolean) {
    setPicked({ key: pickKey, ids: new Set(on ? assets?.map((asset) => asset.id) : []) })
  }

  function clearSelection() {
    setPicked({ key: '', ids: new Set() })
  }

  function startBulkMove() {
    const owners = new Set(selection.map((asset) => asset.group_id))
    setAction({ kind: 'moveAssets', ids: selection.map((asset) => asset.id), label: t('Выбрано: {n}', { n: selection.length }),
      parentId: owners.size === 1 ? [...owners][0] : null, mixed: owners.size > 1 })
  }

  async function moveSelected(ids: number[], destination: number | null) {
    await bulkAssets(ids, 'move', destination)
    clearSelection()
    reload()
  }

  async function deleteSelected(ids: number[]) {
    await bulkAssets(ids, 'delete')
    clearSelection()
    reload()
  }

  async function moveAsset(id: number, destination: number | null) {
    await updateAsset(id, destination === null ? { clear_group: true } : { group_id: destination })
    reload()
  }

  async function changeGroupParent(id: number, destination: number | null) {
    await moveGroup(id, destination)
    expandAncestors(destination)
    reload()
  }

  async function saveAction(item: GroupAction, name: string, destination: number | null) {
    setActionError(null)
    if (item.kind === 'moveAsset') {
      await moveAsset(item.id, destination)
    } else if (item.kind === 'moveAssets') {
      await moveSelected(item.ids, destination)
    } else if (item.kind === 'moveGroup') {
      await changeGroupParent(item.id, destination)
    } else {
      await createGroup(name, destination)
      expandAncestors(destination)
      reload()
    }
  }

  function startDrag(event: DragEvent, source: DragSource) {
    if (!canEdit || dropPending) return
    event.dataTransfer.setData(registryDragType, `${source.kind}:${source.id}`)
    event.dataTransfer.effectAllowed = 'move'
    dragSource.current = source
  }

  function stopDrag() {
    dragSource.current = null
    setDropTarget(undefined)
  }

  const drop: GroupDrop | undefined = canEdit ? {
    target: dropTarget,
    pending: dropPending,
    startGroup(event, item) {
      startDrag(event, { kind: 'group', id: item.id, parentId: item.parent_id ?? null, subtree: branchIds(branches, [item.id]) })
    },
    stop: stopDrag,
    over(event, target) {
      if (!dragSource.current || !acceptsDrop(dragSource.current, target) || dropPending) return
      event.preventDefault()
      event.dataTransfer.dropEffect = 'move'
      setDropTarget(target)
    },
    leave(event, destination) {
      if (event.relatedTarget instanceof Node && event.currentTarget.contains(event.relatedTarget)) return
      setDropTarget((target) => target === destination ? undefined : target)
    },
    async drop(event, target) {
      const source = dragSource.current
      if (!source) return
      event.preventDefault()
      stopDrag()
      if (!acceptsDrop(source, target) || dropPending ||
        event.dataTransfer.getData(registryDragType) !== `${source.kind}:${source.id}`) return
      const destination = typeof target === 'number' ? target : null
      setActionError(null)
      setDropPending(true)
      try {
        if (source.kind === 'asset') await moveAsset(source.id, destination)
        else if (source.kind === 'assets') await moveSelected(source.ids, destination)
        else await changeGroupParent(source.id, destination)
      } catch (err) {
        setActionError(errorText(err, t))
      } finally {
        setDropPending(false)
      }
    },
  } : undefined

  // фильтр что-то спрятал: поиск, группа, быстрый фильтр или скрытые объекты
  const filtered = Boolean(query || selected !== 'all' || quickOn || updatesOn || (display?.rows?.length && !visible?.length))
  // пустой реестр без выбранной вкладки: тип формы подбирается по адресу, как на обзоре
  const emptyRegistry = !urlTab && counts !== null && Object.values(counts).every((n) => n === 0)
  const addKind = tab && tab !== 'panel' && !emptyRegistry ? tab : undefined

  return (
    <section>
      <div className="page-title">
        <span className="title-help"><h1>{t('Объекты')} {visible && <span className="registry-count">{visible.length}</span>}</h1><HelpLink section="assets" name={t('Объекты')} /></span>
        <div className="actions asset-registry-actions">
          <button type="button" className="ghost" onClick={() => setShowHidden(true)}>{t('Скрытые')}</button>
          {canEdit && <>
            <button type="button" className="ghost" onClick={() => setAction({ kind: 'create', parentId: null })}>{t('Новая группа')}</button>
            <button type="button" onClick={() => setAdding(true)}>{t(addKind ? ADD_LABEL[addKind] : 'Добавить объект')}</button>
          </>}
        </div>
      </div>
      {visible?.length !== 0 || filtered ? (
        <AssetTypeTabs tab={tab} counts={counts} onSelect={selectTab} loading={!counts} />
      ) : null}
      <div className="asset-registry-layout">
        <AssetGroupTree branches={branches} paths={paths} hidden={prefs.hiddenGroups} collapsed={prefs.collapsed}
          selected={selected} drop={drop} onSelect={setGroup} onToggle={(item) => prefs.toggle('collapsed', item.id)}
          countOf={tab && groups.some((g) => g.kind_counts) ? (item) => item.kind_counts?.[tab] ?? 0 : undefined}
          actions={(item) => [
            ...(canEdit ? [
              { label: t('Новая подгруппа'), onClick: () => setAction({ kind: 'create', parentId: item.id }) },
              { label: t('Переместить группу'), disabled: dropPending, onClick: () => setAction({ kind: 'moveGroup', id: item.id,
                label: paths.get(item.id) ?? item.name, parentId: item.parent_id ?? null }) },
              { label: t('Что показывать'), note: item.show ? t(LEVEL_LABEL[item.show.level]) : undefined,
                onClick: () => setShowGroup(item) },
            ] : []),
            { label: t('Скрыть'), onClick: () => setGroupHidden(item) },
            ...(canEdit ? [{ divider: true }, { label: t('Удалить'), danger: true, onClick: () => { void removeGroup(item) } }] : []),
          ]} />
        <div className="asset-registry-content">
          <div className="registry-filters">
            <input type="search" maxLength={100} aria-label={t('Поиск')} placeholder={t('Имя или адрес')}
              value={q} onChange={(e) => setQ(e.target.value)} />
            {(tab === 'host' || tab === 'site') && (
              <button type="button" className={`filter-chip${quickOn ? ' filter-chip-on' : ''}`} aria-pressed={quickOn}
                onClick={() => setQuick((on) => !on)}>
                {t(tab === 'host' ? 'Без агента' : 'TLS меньше 30 дней')}
              </button>
            )}
            {tab === 'host' && (updateCount > 0 || updatesOn) && (
              <button type="button" className={`filter-chip${updatesOn ? ' filter-chip-on' : ''}`} aria-pressed={updatesOn}
                title={t('Агент ждет обновления, самообновления нет или обновление откатилось')}
                onClick={() => setUpdates((on) => !on)}>
                {t('Агент: обновление ({n})', { n: updateCount })}
              </button>
            )}
            {typeof selected === 'number' && <span className="muted small asset-registry-path">{paths.get(selected)}</span>}
            <SeverityLegend className="registry-legend" />
          </div>
          {(groupError || actionError) && <p className="form-error" role="alert">{actionError ?? groupError}</p>}
          {selection.length > 0 && (
            <AssetSelectionBar count={selection.length} disabled={dropPending} onMove={startBulkMove}
              onDelete={() => setDeleting(selection)} onClear={clearSelection} />
          )}
          {display?.error ? (
            <EmptyState kind="error" role="alert" title={t('Не удалось загрузить список')} text={display.error}
              actions={<button type="button" className="ghost" onClick={reload}>{t('Повторить')}</button>} />
          ) : groupError && waitingForGroups ? null : assets === undefined || tab === null ? (
            <p className="muted" role="status">{t('Загрузка…')}</p>
          ) : visible?.length === 0 && !filtered ? (canEdit ? (
            <EmptyState kind="start" size="lg" kicker={t('Первые шаги')} title={t('Добавьте первый сервер или сайт')}
              text={t('Панель проверит порты, TLS и уязвимые пакеты и покажет, что исправить в первую очередь.')}
              actions={<button type="button" onClick={() => setAdding(true)}>{t('Добавить объект')}</button>} />
          ) : (
            <EmptyState kind="start" size="lg" kicker={t('Первые шаги')} title={t('Объектов пока нет')}
              text={t('Объекты добавляет оператор или администратор. Затем здесь будет видно, что проверено и что исправить.')} />
          )) : assets.length === 0 ? (filtered ? (
            <EmptyState kind="notFound" title={t('Ничего не найдено')}
              text={t('Под фильтр не попал ни один объект этого типа. Измените поиск или группу или выберите другую вкладку.')}
              actions={query || selected !== 'all' || quickOn || updatesOn ? (
                <button type="button" className="ghost" onClick={() => { setQ(''); setQuick(false); setUpdates(false); setGroup('all') }}>{t('Сбросить фильтр')}</button>
              ) : undefined} />
          ) : <TypeEmpty tab={tab} onAdd={canEdit ? () => setAdding(true) : undefined} />) : (
            <AssetTypeTable tab={tab} rows={assets} byId={byId} hard={hard} paths={paths} selectedIds={selectedIds} now={now}
              expanded={prefs.openSites} onExpand={(id) => prefs.toggle('openSites', id)} onOpen={onOpen}
              headLead={canEdit ? (
                <label className="asset-select" data-asset-select="">
                  <input type="checkbox" aria-label={t('Выбрать все видимые')} checked={allSelected}
                    ref={(input) => { if (input) input.indeterminate = selection.length > 0 && !allSelected }}
                    onChange={(e) => selectAll(e.target.checked)} />
                </label>
              ) : undefined}
              lead={canEdit ? (a) => <>
                <label className="asset-select" data-asset-select="">
                  <input type="checkbox" aria-label={t('Выбрать {name}', { name: a.name })}
                    checked={selectedIds.has(a.id)} onChange={() => toggleSelected(a.id)} />
                </label>
                <span className="asset-drag-handle" data-asset-drag="" draggable={!dropPending}
                  title={t(selectedIds.has(a.id) && selection.length > 1 ? 'Перетащить выделенные объекты в группу' :
                    'Перетащить объект в группу')} aria-hidden="true"
                  onDragStart={(event) => startDrag(event, selectedIds.has(a.id) && selection.length > 1
                    ? { kind: 'assets', id: a.id, parentId: a.group_id, ids: selection.map((item) => item.id),
                      groups: new Set(selection.map((item) => item.group_id)) }
                    : { kind: 'asset', id: a.id, parentId: a.group_id })}
                  onDragEnd={stopDrag}>⠿</span>
              </> : undefined}
              menu={(a) => [
                ...(canEdit ? [{ label: t('Переместить объект'), disabled: dropPending || !groups.length,
                  onClick: () => setAction({ kind: 'moveAsset', id: a.id, label: a.name, parentId: a.group_id }) }] : []),
                { label: t('Скрыть'), onClick: () => prefs.toggle('hiddenAssets', a.id) },
              ]} />
          )}
        </div>
      </div>
      {canEdit && adding && (
        <AssetForm groups={groups} onClose={() => setAdding(false)} onBatchDone={reload} role={me.role} kind={addKind}
          onExisting={(id) => { setAdding(false); onOpen(id) }}
          onSaved={(a) => { setAdding(false); onOpen(a.id) }} />
      )}
      {canEdit && action && (
        <AssetGroupDialog action={action} paths={paths}
          excluded={action.kind === 'moveGroup' ? branchIds(branches, [action.id]) : new Set()}
          onClose={() => setAction(null)} onSave={saveAction} />
      )}
      {canEdit && showGroup && (
        <GroupShowDialog group={showGroup} groups={groups} onClose={() => setShowGroup(null)}
          onSaved={() => { setShowGroup(null); reload() }} />
      )}
      {canEdit && deleting && (
        <BulkDeleteDialog assets={deleting} onClose={() => setDeleting(null)}
          onConfirm={() => deleteSelected(deleting.map((asset) => asset.id))} />
      )}
      {showHidden && (
        <HiddenAssetsDialog paths={paths} hiddenGroups={prefs.hiddenGroups} hiddenAssets={prefs.hiddenAssets}
          knownAssets={display?.rows}
          onRestoreGroup={(id) => {
            prefs.toggle('hiddenGroups', id)
            expandAncestors(groups.find((item) => item.id === id)?.parent_id ?? null)
          }}
          onRestoreAsset={(id) => prefs.toggle('hiddenAssets', id)} onClose={() => setShowHidden(false)} />
      )}
    </section>
  )
}
