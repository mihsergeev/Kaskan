import { useState } from 'react'
import type { Asset } from '../../api'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { Modal } from '../../Modal'

const NAMES_SHOWN = 5

/** Панель над таблицей объектов: что выделено и что с этим сделать. */
export function AssetSelectionBar({ count, disabled, onMove, onDelete, onClear }: {
  count: number
  disabled: boolean
  onMove: () => void
  onDelete: () => void
  onClear: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="asset-bulk-bar" role="region" aria-label={t('Выделенные объекты')} data-asset-bulk-bar="">
      <strong className="asset-bulk-count" aria-live="polite">{t('Выбрано: {n}', { n: count })}</strong>
      <div className="asset-bulk-actions">
        <button type="button" className="ghost small-btn" onClick={onMove} disabled={disabled}>{t('Переместить в группу…')}</button>
        <button type="button" className="ghost danger small-btn" onClick={onDelete} disabled={disabled}>{t('Удалить')}</button>
        <button type="button" className="ghost small-btn" onClick={onClear}>{t('Снять выделение')}</button>
      </div>
    </div>
  )
}

/** Подтверждение массового удаления: сколько, какие и что пропадет вместе с ними. */
export function BulkDeleteDialog({ assets, onClose, onConfirm }: {
  assets: Asset[]
  onClose: () => void
  onConfirm: () => Promise<void>
}) {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const rest = assets.length - NAMES_SHOWN

  async function confirm() {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      await onConfirm()
      onClose()
    } catch (err) {
      setError(errorText(err, t))
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Удалить объекты')} onClose={() => { if (!busy) onClose() }}>
      <div className="asset-bulk-delete">
        <p>{t('Будет удалено объектов: {n}.', { n: assets.length })}</p>
        <ul className="asset-bulk-names">
          {assets.slice(0, NAMES_SHOWN).map((asset) => (
            <li key={asset.id}>
              {asset.name}
              {asset.name !== asset.target && asset.system !== 'panel' && <span className="muted small mono"> {asset.target}</span>}
            </li>
          ))}
          {rest > 0 && <li className="muted">{t('и еще {n}', { n: rest })}</li>}
        </ul>
        <p className="asset-bulk-warning" role="note">
          {t('Удаление необратимо: вместе с объектами удалятся их находки, история проверок и расписания.')}
        </p>
        {error && <p className="form-error" role="alert">{error}</p>}
        <div className="actions">
          <button type="button" className="ghost" onClick={onClose} disabled={busy} autoFocus>{t('Отмена')}</button>
          <button type="button" className="danger-solid" onClick={() => { void confirm() }} disabled={busy}>
            {t('Удалить: {n}', { n: assets.length })}
          </button>
        </div>
      </div>
    </Modal>
  )
}
