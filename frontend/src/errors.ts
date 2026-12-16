import { ApiError } from './api'
import { REASON_TEXT } from './labels'

/** Отмена подтверждения пароля: ошибкой для пользователя это не считается. */
export class ElevationCancelled extends Error {}

// Коды ошибок бэкенда (backend/app/errors.py) -> русский текст. Текст потом
// проходит через t(), английский перевод лежит в i18n.tsx.
export const ERROR_TEXT: Record<string, string> = {
  network: 'Нет связи с панелью',
  csrf: 'Запрос отклонен защитой от подделки, обновите страницу',
  too_large: 'Запрос слишком большой',
  validation: 'Проверьте заполнение полей',
  unauthorized: 'Сессия закончилась, войдите заново',
  forbidden: 'Недостаточно прав',
  elevation_required: 'Нужно подтвердить пароль',
  channel_secret_required: 'Адрес канала изменился: введите пароль, токен или секрет заново',
  search_timeout: 'Поиск по описаниям занял слишком много времени, уточните запрос',
  invalid_credentials: 'Неверный логин или пароль',
  '2fa_required': 'Нужен код из приложения',
  '2fa_invalid': 'Неверный или уже использованный код',
  rate_limited: 'Слишком много неудачных попыток, подождите несколько минут',
  wrong_password: 'Неверный пароль',
  wrong_code: 'Неверный или уже использованный код',
  conflict: 'Данные изменились, повторите действие',
  not_found: 'Не найдено',
  user_exists: 'Такой пользователь уже есть',
  last_admin: 'Нельзя оставить панель без активного администратора',
  self_action: 'Это действие нельзя выполнить над своей учетной записью',
  weak_password: 'Пароль слишком простой или совпадает с логином',
  '2fa_already_enabled': '2FA уже включена',
  '2fa_not_enabled': '2FA не включена',
  '2fa_setup_missing': 'Сначала начните настройку 2FA',
  bad_target: 'Некорректная цель',
  asset_exists: 'Такой объект уже есть',
  group_exists: 'Такая группа уже есть',
  group_cycle: 'Нельзя переместить группу в саму себя или в ее подгруппу',
  out_of_scope: 'Активные проверки не разрешены',
  already_active: 'Проверка этого объекта уже в очереди или выполняется',
  scans_paused: 'Сканы остановлены, сначала возобновите их',
  not_active: 'Задача уже завершена',
  not_waiting: 'Задача не ждет окна глубокого скана.',
  run_now_admin_only: 'Глубокий скан вне ночного окна запускает только администратор',
  bad_rule: 'Некорректное правило',
  rule_exists: 'Такое правило уже есть',
  collector_unavailable: 'Коллектор недоступен',
  not_a_host: 'Подключать коллектор можно только к серверу',
  system_asset: 'Это объект самой панели: удалить его, сменить адрес, подключить коллектор или запустить скан нельзя',
  selfcheck_disabled: 'Самопроверка выключена в настройках панели (KASKAN_SELFCHECK)',
  bad_panel_url: 'Адрес панели должен быть https (http - только localhost)',
  bad_from: 'Неверный список адресов: IP или подсети через запятую',
  bad_report: 'Отчет не принят',
  bad_request: 'Некорректный запрос',
  bad_retention: 'Такой срок хранения не предусмотрен',
  bad_branding: 'Оформление не сохранено',
  bad_evidence: 'Решение «исправлено поставщиком» не сохранено',
  active_tests_denied: 'Активные проверки (DAST) не включены',
}

export function errorText(err: unknown, t: (s: string) => string): string {
  if (err instanceof ElevationCancelled) return ''
  if (err instanceof ApiError) {
    const known = ERROR_TEXT[err.code]
    const why = err.reason && REASON_TEXT[err.reason] ? t(REASON_TEXT[err.reason]) : err.reason
    if (known) return why ? `${t(known)}. ${why}` : t(known)
    return t('Ошибка {code}').replace('{code}', err.code)
  }
  return t('Неизвестная ошибка')
}
