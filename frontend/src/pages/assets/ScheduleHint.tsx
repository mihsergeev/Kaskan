// Предложение внешних проверок по расписанию после подключения агента (app/schedule_hint.py).
// Агент видит сервер изнутри, внешний скан - что реально открыто из интернета, поэтому после
// первого отчета агента карточка предлагает пассивную проверку раз в сутки и стандартную раз
// в неделю (ночью, с разбросом по объектам). Отказ запоминается для объекта.
import { useCallback, useEffect, useState } from 'react'
import {
  applyScheduleHint,
  dismissScheduleHint,
  getScheduleHint,
  type Asset,
  type ScheduleHint,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { IconChip } from '../../icons'
import { reasonText } from '../../labels'
import { ApproveButton, approvalNeeded } from './ScanApproval'
import { firstRuns, hintOffer } from './scheduleOffer'

/** Плашка на «Обзоре» карточки сервера с подключенным агентом. Показывается тому, кто может
 *  создавать расписания (оператор и выше). */
export function ScheduleHintBanner({ asset, isAdmin, refresh, onChanged, onSettings }: {
  asset: Asset
  isAdmin: boolean
  refresh: number
  onChanged: (a?: Asset) => void
  onSettings: () => void
}) {
  const { t, lang } = useI18n()
  const [hint, setHint] = useState<ScheduleHint | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [revision, setRevision] = useState(0)

  useEffect(() => {
    let current = true
    getScheduleHint(asset.id).then((h) => { if (current) setHint(h) }).catch(() => {})
    return () => { current = false }
  }, [asset.id, asset.scan_approved, asset.allow_internal, refresh, revision])

  const act = useCallback(async (apply: boolean) => {
    setBusy(true)
    setError(null)
    try {
      if (apply) {
        await applyScheduleHint(asset.id)
        setDone(true)
      } else {
        setHint(await dismissScheduleHint(asset.id))
      }
      onChanged()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }, [asset.id, onChanged, t])

  if (done) {
    return (
      <div className="agent-banner agent-banner-soft" role="status">
        <IconChip name="check" tone="ok" />
        <div className="agent-banner-body">
          <strong>{t('Внешние проверки добавлены в расписание.')}</strong>{' '}
          <span className="muted">{t('Изменить или выключить их можно в настройках объекта.')}</span>
        </div>
        <div className="actions agent-banner-actions">
          <button type="button" className="ghost small-btn" onClick={onSettings}>{t('Настройки')}</button>
          <button type="button" className="link small" onClick={() => setDone(false)}>{t('Скрыть')}</button>
        </div>
      </div>
    )
  }
  const offer = hintOffer(hint)
  if (!hint || !offer) return null
  const runs = firstRuns(hint)
  const needed = offer === 'passive' ? approvalNeeded(asset, hint.active_reason) : null
  return (
    <div className="agent-banner" role="status">
      <IconChip name="radar" tone="info" />
      <div className="agent-banner-body">
        <strong>{t('Агент подключен.')}</strong>{' '}
        <span className="muted">{offer === 'both'
          ? t('Добавить внешние проверки по расписанию? Пассивная раз в сутки и стандартная раз в неделю: агент видит сервер изнутри, а внешний скан - что реально открыто из интернета.')
          : t('Добавить внешнюю проверку по расписанию? Пассивная раз в сутки: агент видит сервер изнутри, а внешний скан - что реально открыто из интернета.')}</span>
        <span className="muted small agent-banner-note">
          {runs.passive && t('Пассивная - каждую ночь, первая {at}.', { at: fmtDate(runs.passive, lang) })}
          {runs.standard && <> {t('Стандартная - в ночь на воскресенье, первая {at}.', { at: fmtDate(runs.standard, lang) })}</>}
        </span>
        {offer === 'passive' && (
          <span className="small agent-banner-note">
            {needed ? t('Стандартная станет доступна после разрешения активных проверок.')
              : reasonText(hint.active_reason, t) || t('Стандартная станет доступна после разрешения активных проверок.')}
            {isAdmin && needed && <>{' '}
              <ApproveButton asset={asset} internal={needed === 'internal'}
                onApproved={(a) => { onChanged(a); setRevision((n) => n + 1) }} />
            </>}
          </span>
        )}
        {error && <span role="alert" className="form-error agent-banner-note">{error}</span>}
      </div>
      <div className="actions agent-banner-actions">
        <button type="button" disabled={busy} onClick={() => void act(true)}>{t('Добавить расписание')}</button>
        <button type="button" className="ghost" disabled={busy} onClick={() => void act(false)}>{t('Не нужно')}</button>
      </div>
    </div>
  )
}

/** Галочка на последнем шаге мастера подключения агента («агент подключен, первый отчет получен»).
 *  Выбор применяется кнопкой «Готово»: галочка - создать расписание, без нее - «Не нужно». */
export type HintChoice = { offer: 'both' | 'passive'; checked: boolean }

export function useWizardHint(assetId: number, reported: boolean) {
  const [hint, setHint] = useState<ScheduleHint | null>(null)
  const [checked, setChecked] = useState(true)
  useEffect(() => {
    if (!reported) return
    let current = true
    getScheduleHint(assetId).then((h) => { if (current) setHint(h) }).catch(() => {})
    return () => { current = false }
  }, [assetId, reported])
  const offer = hintOffer(hint)
  const choice: HintChoice | null = offer ? { offer, checked } : null
  /** Применить выбор. Бросает ошибку API - окно остается открытым с текстом ошибки. */
  const commit = useCallback(async () => {
    if (!offer) return
    if (checked) await applyScheduleHint(assetId)
    else await dismissScheduleHint(assetId)
  }, [assetId, offer, checked])
  return { choice, setChecked, commit }
}

export function WizardHintCheck({ choice, onChange }: { choice: HintChoice; onChange: (v: boolean) => void }) {
  const { t } = useI18n()
  return (
    <label className="check connect-hint">
      <input type="checkbox" checked={choice.checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {choice.offer === 'both'
          ? t('Добавить внешние проверки по расписанию (пассивная раз в сутки, стандартная раз в неделю)')
          : t('Добавить внешнюю проверку по расписанию (пассивная раз в сутки)')}
        <span className="muted small agent-banner-note">
          {t('Агент видит сервер изнутри, внешний скан - что реально открыто из интернета. Запуск ночью.')}
          {choice.offer === 'passive' && <> {t('Стандартная станет доступна после разрешения активных проверок.')}</>}
        </span>
      </span>
    </label>
  )
}
