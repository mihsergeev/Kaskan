// Неполное сопоставление сервера: баннер в шапке карточки и значок в списке объектов (matchIssue.ts).
import type { Asset } from '../../api'
import { fmtDate } from '../../format'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import { engineIssue, errorsLine, errorsTitle } from './matchIssue'

/** Баннер карточки: движки сервера упали - заметно; сбой только у образов контейнеров - мягче. */
export function MatchBanner({ asset, onOpen }: { asset: Asset; onOpen?: () => void }) {
  const { t, lang } = useI18n()
  const mi = asset.facts?.match_issue
  if (!mi || (mi.engines.length === 0 && mi.images.length === 0)) return null
  const hard = mi.engines.length > 0
  const errors = hard ? mi.engines : mi.images
  const since = hard ? mi.since : mi.images_since
  const head = hard ? t('Сопоставление неполное: {what}', { what: errorsLine(mi.engines) })
    : t('Образы контейнеров проверены не полностью: {what}', { what: errorsLine(mi.images) })
  const text = [
    since ? t('Сбой с {date}.', { date: fmtDate(since, lang) }) : '',
    hard ? t('Находки пакетов сервера не закрываются автоматически, пока движок не отработает.')
      : t('Находки образов не закрываются автоматически, пока движок не отработает.'),
    hard && mi.retries > 0 ? t('Повторов: {n}.', { n: mi.retries }) : '',
    hard && mi.images.length > 0 ? t('Ошибки образов: {n}.', { n: mi.images.length }) : '',
  ].filter(Boolean).join(' ')
  return (
    <div className={hard ? 'show-banner match-banner match-banner-bad' : 'show-banner show-banner-pause match-banner'}
      role={hard ? 'alert' : 'status'}>
      <Icon name="alert" size={20} className="show-banner-icon" />
      <div className="show-banner-body" title={errorsTitle(hard ? [...mi.engines, ...mi.images] : errors)}>
        <strong>{head}</strong>{' '}
        <span className="muted">{text}</span>
      </div>
      {onOpen && <div className="actions show-banner-actions">
        <button type="button" className="ghost small-btn" onClick={onOpen}>{t('Уязвимости пакетов')}</button>
      </div>}
    </div>
  )
}

/** Значок в списке объектов: сопоставление сервера неполное (сбой одних образов - только в карточке). */
export function MatchMark({ asset }: { asset: Asset }) {
  const { t, lang } = useI18n()
  const mi = engineIssue(asset)
  if (!mi) return null
  const title = [
    t('Сопоставление неполное: {what}', { what: errorsLine(mi.engines) }),
    mi.since ? t('Сбой с {date}.', { date: fmtDate(mi.since, lang) }) : '',
    t('Находки пакетов сервера не закрываются автоматически, пока движок не отработает.'),
  ].filter(Boolean).join(' ')
  return (
    <a className="pill pill-danger match-mark" href={`#/assets/${asset.id}/packages`} title={title}>
      <Icon name="alert" size={12} />{t('сопоставление неполное')}
    </a>
  )
}
