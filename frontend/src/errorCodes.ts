// Коды ошибок бэкенда (backend/app/errors.py) -> русский текст. Текст потом проходит через t(), английский
// перевод лежит в i18n.en.ts. Без React и импортов значений, чтобы проверять в npm test
// (scripts/build-info.test.mjs): тексты причин (labels.ts REASON_TEXT) передает вызывающий.
export const ERROR_TEXT: Record<string, string> = {
  network: 'Нет связи с панелью',
  csrf: 'Запрос отклонен защитой от подделки, обновите страницу',
  too_large: 'Запрос слишком большой',
  upload_busy: 'Панель сейчас принимает другие отчеты, повторите через минуту',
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
  bad_profile: 'Глубокий профиль - только у внешнего скана',
  note_required: 'Напишите причину: у ложного срабатывания она обязательна',
  bad_date: 'Дата уже прошла: выберите сегодняшнюю или будущую',
  verify_failed: 'Владение не подтверждено',
  scanner_disabled: 'Сканер не подключен к панели',
  bad_name: 'Некорректное имя',
  bad_sections: 'Неизвестный раздел отчета',
  bad_sources: 'Неверный список адресов сервера: IP или подсети не шире /16 через запятую',
  // ответ без кода от прокси перед бэкендом (nginx): файл больше client_max_body_size
  http_413: 'Файл слишком большой: панель его не приняла',
  http_429: 'Слишком много запросов, подождите немного и повторите',
}

type Tr = (s: string, p?: Record<string, string | number>) => string

const joined = (text: string, why: string) => (why ? `${text.replace(/\.$/, '')}. ${why}` : text)
// код и причина приходят с сервера: ключи вроде constructor не должны находить свойства прототипа
const own = (dict: Record<string, string>, key: string) => (key && Object.hasOwn(dict, key) ? dict[key] : '')

/** Текст ошибки API для пользователя. Известный код (или код, у которого есть текст причины в reasons,
 *  например too_many_channels) - его текст и причина; ответ 5xx без своего кода (прокси, сбой) - «сервер
 *  недоступен, повторите»; остальное - общий текст с кодом в скобках, чтобы его можно было сообщить. */
export function apiErrorText(status: number, code: string, reason: string, t: Tr, reasons: Record<string, string>): string {
  const why = own(reasons, reason) ? t(own(reasons, reason)) : reason
  const known = own(ERROR_TEXT, code) || own(reasons, code)
  if (known) return joined(t(known), why)
  if (status >= 500) return t('Сервер панели временно недоступен, повторите через минуту ({code})', { code })
  return joined(t('Не удалось выполнить действие ({code})', { code }), why)
}
