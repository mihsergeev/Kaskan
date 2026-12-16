// Неполное сопоставление сервера (backend/app/match/health.py): движок упал, находки не закрываются сами.
// Тексты для баннера карточки, значка в списке и строки на обзоре. Чистые функции без React.
import type { Asset, MatchError, MatchIssue } from '../../api'
import { ENGINE_LABEL } from '../../labels'

/** Имя движка: trivy -> Trivy, у образа «nginx:1.25/trivy» -> «nginx:1.25 (Trivy)». */
export function engineName(key: string): string {
  const cut = key.lastIndexOf('/')
  if (cut < 0) return ENGINE_LABEL[key] ?? key
  const engine = key.slice(cut + 1)
  return `${key.slice(0, cut)} (${ENGINE_LABEL[engine] ?? engine})`
}

/** «Trivy - multiple types of OS packages...»; несколько - через точку с запятой. */
export function errorsLine(errors: MatchError[], limit = 2): string {
  const head = errors.slice(0, limit).map((e) => `${engineName(e.key)} - ${e.short || e.error}`).join('; ')
  return errors.length > limit ? `${head}; +${errors.length - limit}` : head
}

/** Полные тексты ошибок для подсказки. */
export function errorsTitle(errors: MatchError[]): string {
  return errors.map((e) => `${engineName(e.key)}: ${e.error}`).join('\n')
}

/** Сбой движков сервера (не только образов): красный признак и счетчик на обзоре. */
export function engineIssue(asset: Pick<Asset, 'facts'>): MatchIssue | null {
  const mi = asset.facts?.match_issue
  return mi && mi.engines.length > 0 ? mi : null
}

/** Серверы с неполным сопоставлением из-за движков сервера. */
export function incompleteAssets<T extends Pick<Asset, 'facts'>>(assets: T[]): T[] {
  return assets.filter((a) => engineIssue(a) !== null)
}
