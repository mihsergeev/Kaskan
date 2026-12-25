import { useState } from 'react'
import { ApiError, approveScans, setActiveTests, verifyAsset, type Asset, type VerifyInfo } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { CopyBox } from './HostPanel'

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

/** Подтверждение действует 180 дней (backend app/verify.py VERIFY_TTL), потом его повторяют той же кнопкой. */
const VERIFY_TTL_MS = 180 * 86_400_000

type VerifyMethod = 'dns' | 'http'

/** Подтверждение владения: TXT-запись или файл .well-known с токеном объекта и кнопка «Проверить». Оно открывает
 *  активные проверки без разрешения администратора (серверу по имени - только веб-порты). Проверяют оператор и
 *  администратор (backend POST /api/assets/{id}/verify, OperatorDep), остальные видят только состояние. */
export function VerifyOwnership({ asset, verify, canVerify, onVerified }: {
  asset: Asset
  verify: VerifyInfo
  canVerify: boolean
  onVerified: (a: Asset) => void
}) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState<VerifyMethod | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  if (asset.kind === 'network') return null
  const at = asset.verified_at ? Date.parse(asset.verified_at) : NaN
  const verified = !Number.isNaN(at) && (asset.verified_method === 'dns' || asset.verified_method === 'http')
  const expired = verified && Date.now() - at > VERIFY_TTL_MS
  const dnsName = verify.dns_name
  const urls = verify.http_urls ?? []
  if (!dnsName && urls.length === 0) return null

  async function check(method: VerifyMethod) {
    setBusy(method)
    setError(null)
    setDone(false)
    try {
      onVerified(await verifyAsset(asset.id, method))
      setDone(true)
    } catch (err) {
      // токен не найден: что именно искать, зависит от способа
      if (err instanceof ApiError && err.code === 'verify_failed' && err.reason === 'token_not_found') {
        setError(method === 'dns'
          ? t('TXT-запись с токеном не найдена. Новая запись видна не сразу: подождите, пока обновится DNS, и проверьте снова.')
          : t('Файл открылся, но токена в нем нет.'))
      } else {
        setError(errorText(err, t))
      }
    } finally {
      setBusy(null)
    }
  }

  const method = asset.verified_method === 'dns' ? t('TXT-запись') : t('файл .well-known')
  return (
    <details className="verify-ownership" open={!verified || expired || undefined}>
      <summary>
        <strong>{t('Подтверждение владения')}</strong>{' · '}
        {!verified ? <span className="muted">{t('не подтверждено')}</span>
          : expired ? <span className="fact-warn">{t('истекло')}</span>
            : <span className="fact-ok">{t('подтверждено')}</span>}
      </summary>
      {verified && (
        <p className="small">
          {t('Подтверждено: {how}, {date}.', { how: method, date: fmtDate(asset.verified_at, lang) })}
          {expired && <> {t('Подтверждение старше 180 дней и больше не действует: проверьте еще раз.')}</>}
        </p>
      )}
      <p className="muted small">
        {t('Подтверждение открывает активные проверки без разрешения администратора и действует 180 дней. Выберите один способ.')}
        {asset.kind === 'host' && dnsName && <> {t('Серверу по имени оно открывает только веб-порты.')}</>}
      </p>
      {dnsName && (
        <div className="verify-way">
          <p className="small">
            {t('DNS: добавьте TXT-запись на {name} или на {alt}:', { name: dnsName, alt: `_kaskan-verify.${dnsName}` })}
          </p>
          <CopyBox text={verify.dns_value} />
          {canVerify && (
            <button type="button" className="ghost small-btn" disabled={busy !== null} onClick={() => void check('dns')}>
              {busy === 'dns' ? t('Проверяем…') : t('Проверить TXT-запись')}
            </button>
          )}
        </div>
      )}
      {urls.length > 0 && (
        <div className="verify-way">
          <p className="small">{t('Файл: разместите текст токена в файле по адресу:')}</p>
          <ul className="small mono break">{urls.map((u) => <li key={u}>{u}</li>)}</ul>
          <CopyBox text={verify.token} />
          <p className="muted small">{t('Панель проверяет адреса по порядку, без переходов по переадресации. Нужен ответ 200 с токеном в первых 1024 байтах.')}</p>
          {canVerify && (
            <button type="button" className="ghost small-btn" disabled={busy !== null} onClick={() => void check('http')}>
              {busy === 'http' ? t('Проверяем…') : t('Проверить файл')}
            </button>
          )}
        </div>
      )}
      {!canVerify && <p className="muted small">{t('Проверить подтверждение может оператор или администратор.')}</p>}
      {done && <p role="status" className="form-ok small">{t('Владение подтверждено.')}</p>}
      {error && <p role="alert" className="form-error small">{error}</p>}
    </details>
  )
}
