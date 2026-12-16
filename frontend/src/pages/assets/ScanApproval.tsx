import { useState } from 'react'
import { approveScans, setActiveTests, type Asset } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'

type Flags = Pick<Asset, 'scan_approved' | 'allow_internal'>

/** Какое разрешение снимет отказ: approve - активные проверки, internal - вместе с внутренней сетью.
 *  null - разрешение тут не поможет или уже выдано (кнопка не должна повторяться по кругу). */
export function approvalNeeded(flags: Flags, reason: string): 'approve' | 'internal' | null {
  if (['internal_not_allowed', 'private_not_in_scope'].includes(reason)) {
    return flags.scan_approved && flags.allow_internal ? null : 'internal'
  }
  if (['not_approved', 'not_verified', 'network_not_in_scope'].includes(reason)) {
    return flags.scan_approved ? null : 'approve'
  }
  return null
}

/** Кнопка администратора «Разрешить проверки» (или «... внутренней сети»). */
export function ApproveButton({ asset, internal, onApproved }: {
  asset: Asset
  internal: boolean
  onApproved: (a: Asset) => void
}) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function approve() {
    setBusy(true)
    setError(null)
    try {
      onApproved(await run(() => approveScans(asset.id, internal)))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return <>
    <button type="button" className="small-btn" onClick={() => void approve()} disabled={busy}>
      {busy ? t('Разрешаем…') : internal ? t('Разрешить проверки внутренней сети') : t('Разрешить проверки')}
    </button>
    {error && <p role="alert" className="form-error">{error}</p>}
  </>
}

/** Активные проверки веб-приложения (DAST) у сайта и сервера: включает и выключает админ.
 *  Включить можно, только если объект одобрен или владение подтверждено (иначе переключатель неактивен). */
export function ActiveTests({ asset, isAdmin, onChanged }: {
  asset: Asset
  isAdmin: boolean
  onChanged: (a: Asset) => void
}) {
  const { t, lang } = useI18n()
  const { run } = useElevation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const on = asset.active_tests ?? false
  const eligible = asset.scan_approved || !!asset.verified_at
  if (asset.kind !== 'site' && asset.kind !== 'host') return null

  async function toggle(enabled: boolean) {
    if (enabled && !confirm(t('Включить активные проверки (DAST) для {name}? Запросы сканера похожи на атаку: их увидят WAF и журналы.', { name: asset.name }))) return
    setBusy(true)
    setError(null)
    try {
      onChanged(await run(() => setActiveTests(asset.id, enabled)))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  const hint = !eligible && !on
    ? t('Включить можно после одобрения объекта или подтверждения владения.')
    : !isAdmin ? t('Включает и выключает администратор.') : ''
  return (
    <div className="active-tests">
      <label className="check" title={hint || undefined}>
        <input type="checkbox" role="switch" checked={on} disabled={!isAdmin || busy || (!on && !eligible)}
          onChange={(e) => void toggle(e.target.checked)} />
        {t('Активные проверки (DAST)')}
      </label>
      <p className="muted small">{t('Сканер обходит сайт GET-запросами и отправляет в параметры адресов проверочные строки SQL-инъекций, XSS, обхода путей, открытых редиректов и инъекций команд. Формы не отправляются, ссылки выхода и удаления пропускаются. Запросы похожи на атаку: их увидят WAF и журналы. Включайте только для своих систем.')}</p>
      {on && (
        <p className="small">
          {t('Включил {by}, {date}.', { by: asset.active_tests_by ?? '', date: asset.active_tests_at ? fmtDate(asset.active_tests_at, lang) : '—' })}
          {' '}{t('Выполняются во внешнем скане стандартного и глубокого профиля.')}
        </p>
      )}
      {hint && <p className="muted small">{hint}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}
