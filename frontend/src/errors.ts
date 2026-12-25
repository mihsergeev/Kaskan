import { ApiError } from './api'
import { apiErrorText } from './errorCodes'
import { REASON_TEXT } from './labels'

export { ERROR_TEXT } from './errorCodes'

/** Отмена подтверждения пароля: ошибкой для пользователя это не считается. */
export class ElevationCancelled extends Error {}

export function errorText(err: unknown, t: (s: string, p?: Record<string, string | number>) => string): string {
  if (err instanceof ElevationCancelled) return ''
  if (err instanceof ApiError) return apiErrorText(err.status, err.code, err.reason, t, REASON_TEXT)
  return t('Неизвестная ошибка')
}
