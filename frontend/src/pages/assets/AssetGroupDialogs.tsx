import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { getAsset, type Asset } from '../../api'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { Modal } from '../../Modal'

export type GroupAction =
  | { kind: 'create'; parentId: number | null }
  | { kind: 'moveGroup'; id: number; label: string; parentId: number | null }
  | { kind: 'moveAsset'; id: number; label: string; parentId: number | null }
  /** выделенные объекты; mixed - они в разных группах, любой выбор что-то меняет */
  | { kind: 'moveAssets'; ids: number[]; label: string; parentId: number | null; mixed: boolean }

export function AssetGroupDialog({ action, paths, excluded, onClose, onSave }: {
  action: GroupAction
  paths: ReadonlyMap<number, string>
  excluded: ReadonlySet<number>
  onClose: () => void
  onSave: (action: GroupAction, name: string, destination: number | null) => Promise<void>
}) {
  const { t, lang } = useI18n()
  const [name, setName] = useState('')
  const [destination, setDestination] = useState(action.parentId)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const creating = action.kind === 'create'
  const movingAsset = action.kind === 'moveAsset' || action.kind === 'moveAssets'
  const title = creating ? t(action.parentId === null ? 'Новая группа' : 'Новая подгруппа') :
    t(action.kind === 'moveAssets' ? 'Переместить объекты' : movingAsset ? 'Переместить объект' : 'Переместить группу')
  const options = useMemo(() => [...paths].filter(([id]) => !excluded.has(id))
    .sort((a, b) => a[1].localeCompare(b[1], lang)), [paths, excluded, lang])
  const unchanged = creating ? !name.trim() : action.parentId === destination && !(action.kind === 'moveAssets' && action.mixed)

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy || unchanged) return
    setBusy(true)
    setError(null)
    try {
      await onSave(action, name.trim(), destination)
      onClose()
    } catch (err) {
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  return (
    <Modal title={title} onClose={() => { if (!busy) onClose() }}>
      <form className="asset-group-form" onSubmit={submit}>
        {creating ? (
          <label>
            {t('Название')}
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required autoFocus disabled={busy} />
          </label>
        ) : <p className="asset-group-subject">{action.label}</p>}
        <label>
          {t(movingAsset ? 'Группа' : 'Родительская группа')}
          <select value={destination ?? ''} onChange={(e) => setDestination(e.target.value ? Number(e.target.value) : null)}
            autoFocus={!creating} disabled={busy}>
            <option value="">{t(movingAsset ? 'Без группы' : 'В корне')}</option>
            {options.map(([id, path]) => <option key={id} value={id}>{path}</option>)}
          </select>
        </label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose} disabled={busy}>{t('Отмена')}</button>
          <button type="submit" disabled={busy || unchanged}>{t(creating ? 'Добавить' : 'Переместить')}</button>
        </div>
      </form>
    </Modal>
  )
}

export function HiddenAssetsDialog({ paths, hiddenGroups, hiddenAssets, knownAssets, onRestoreGroup, onRestoreAsset, onClose }: {
  paths: ReadonlyMap<number, string>
  hiddenGroups: ReadonlySet<number>
  hiddenAssets: ReadonlySet<number>
  knownAssets?: Asset[]
  onRestoreGroup: (id: number) => void
  onRestoreAsset: (id: number) => void
  onClose: () => void
}) {
  const { t } = useI18n()
  const [lookup] = useState(() => {
    const known = new Map((knownAssets ?? []).filter((asset) => hiddenAssets.has(asset.id)).map((asset) => [asset.id, asset]))
    return { known, missingIds: [...hiddenAssets].filter((id) => !known.has(id)) }
  })
  const [assets, setAssets] = useState(lookup.known)

  useEffect(() => {
    let current = true
    let next = 0
    async function loadNames() {
      while (current && next < lookup.missingIds.length) {
        const id = lookup.missingIds[next++]
        try {
          const asset = await getAsset(id)
          if (current) setAssets((previous) => new Map(previous).set(id, asset))
        } catch {
          // Entries can still be restored by ID after deletion or a request error.
        }
      }
    }
    for (let worker = 0; worker < Math.min(4, lookup.missingIds.length); worker++) void loadNames()
    return () => { current = false }
  }, [lookup])

  return (
    <Modal title={t('Скрытые')} onClose={onClose}>
      {!hiddenGroups.size && !hiddenAssets.size && <p className="muted">{t('Нет скрытых групп и объектов')}</p>}
      {!!hiddenGroups.size && (
        <div className="hidden-assets-section">
          <h3>{t('Группы')}</h3>
          <ul className="hidden-assets-list">
            {[...hiddenGroups].map((id) => (
              <li key={id} data-hidden-group={id}>
                <span>{paths.get(id) ?? t('Группа {id}', { id })}</span>
                <button type="button" className="ghost small-btn" onClick={() => onRestoreGroup(id)}>{t('Вернуть')}</button>
              </li>
            ))}
          </ul>
        </div>
      )}
      {!!hiddenAssets.size && (
        <div className="hidden-assets-section">
          <h3>{t('Объекты')}</h3>
          <ul className="hidden-assets-list">
            {[...hiddenAssets].map((id) => {
              const asset = assets.get(id)
              return (
                <li key={id} data-hidden-asset={id}>
                  <div>
                    {asset?.name ?? t('Объект {id}', { id })}
                    {asset && asset.name !== asset.target && asset.system !== 'panel' && <div className="muted small mono">{asset.target}</div>}
                  </div>
                  <button type="button" className="ghost small-btn" onClick={() => onRestoreAsset(id)}>{t('Вернуть')}</button>
                </li>
              )
            })}
          </ul>
        </div>
      )}
      <div className="actions">
        <button type="button" className="ghost" onClick={onClose} autoFocus>{t('Закрыть')}</button>
      </div>
    </Modal>
  )
}
