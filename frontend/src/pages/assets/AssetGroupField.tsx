import { useEffect, useId, useMemo, useState, type KeyboardEvent } from 'react'
import type { Asset, AssetGroupInput, Group } from '../../api'
import { groupPathLabels } from '../../groupPaths'
import { useI18n } from '../../i18n'
import './AssetGroupField.css'

type Selection = { id: number } | { text: string }
type GroupChange = AssetGroupInput & { clear_group?: boolean }

function groupChange(draft: Selection | undefined, paths: Map<number, string>, editing: boolean): GroupChange {
  if (!draft) return {}
  if ('id' in draft) return { group_id: draft.id }
  const name = draft.text.trim()
  if (!name) return editing ? { clear_group: true } : {}
  const exact = [...paths].filter(([, path]) => path === name)
  return exact.length === 1 ? { group_id: exact[0][0] } : { group_name: name }
}

export function useAssetGroupField(groups: Group[], asset?: Asset) {
  const paths = useMemo(() => groupPathLabels(groups), [groups])
  const [draft, setDraft] = useState<Selection>()
  const value = draft ?? (asset?.group_id == null ? { text: '' } : { id: asset.group_id })
  const change = groupChange(draft, paths, !!asset)
  const invalid = Array.from(change.group_name ?? '').length > 64
  return { change, field: { paths, value, onChange: setDraft, invalid } }
}

type Props = {
  paths: Map<number, string>
  value: Selection
  onChange: (value: Selection) => void
  invalid: boolean
  disabled: boolean
}

export function AssetGroupField({ paths, value, onChange, invalid, disabled }: Props) {
  const { t } = useI18n()
  const id = useId()
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState<number>()
  const selected = 'id' in value ? value.id : undefined
  const text = 'text' in value ? value.text : paths.get(value.id) ?? t('Группа {id}', { id: value.id })
  const query = 'text' in value ? value.text.trim().toLowerCase() : ''
  const options = useMemo(() => [...paths].filter(([, path]) => path.toLowerCase().includes(query)), [paths, query])
  const expanded = open && options.length > 0 && !disabled
  const activeIndex = options.findIndex(([groupId]) => groupId === active)
  const activeId = expanded && activeIndex >= 0 ? `${id}-${active}` : undefined

  useEffect(() => {
    if (activeId) document.getElementById(activeId)?.scrollIntoView({ block: 'nearest' })
  }, [activeId])

  function close() {
    setOpen(false)
    setActive(undefined)
  }

  function choose(groupId: number) {
    onChange({ id: groupId })
    close()
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) return
    if (event.key === 'Escape' && expanded) {
      event.preventDefault()
      event.stopPropagation()
      close()
    } else if (event.key === 'Enter') {
      if (expanded && active !== undefined && activeIndex >= 0) {
        event.preventDefault()
        choose(active)
      } else {
        close()
      }
    } else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && options.length) {
      event.preventDefault()
      setOpen(true)
      const step = event.key === 'ArrowDown' ? 1 : -1
      const next = activeIndex < 0 && step < 0 ? options.length - 1 : activeIndex + step
      setActive(options[Math.max(0, Math.min(next, options.length - 1))][0])
    }
  }

  return (
    <div className="asset-group-field">
      <label id={`${id}-label`} htmlFor={id}>{t('Группа')}</label>
      <input id={id} role="combobox" aria-autocomplete="list" aria-expanded={expanded}
        aria-controls={expanded ? `${id}-options` : undefined} aria-activedescendant={activeId}
        aria-invalid={invalid || undefined} aria-describedby={invalid ? `${id}-error` : undefined}
        placeholder={t('Выберите группу или введите название')} autoComplete="off" disabled={disabled}
        value={text} onChange={(event) => { onChange({ text: event.target.value }); setOpen(true); setActive(undefined) }}
        onFocus={() => setOpen(true)} onClick={() => setOpen(true)} onBlur={close} onKeyDown={onKeyDown} />
      {expanded && (
        <ul id={`${id}-options`} className="asset-group-options" role="listbox" aria-labelledby={`${id}-label`}>
          {options.map(([groupId, path]) => (
            <li id={`${id}-${groupId}`} key={groupId} role="option" aria-selected={groupId === (active ?? selected)}
              onMouseDown={(event) => event.preventDefault()} onClick={() => choose(groupId)}>{path}</li>
          ))}
        </ul>
      )}
      {invalid && <p id={`${id}-error`} className="form-error">{t('Название группы должно быть не длиннее 64 символов.')}</p>}
    </div>
  )
}
