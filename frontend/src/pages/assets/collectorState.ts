// Состояние подключения сервера словами: плитка «Данные», окно «Проверить сейчас»,
// карточка «Сбор данных», значок в списке объектов и строка на обзоре.
// Код и тон считает бэкенд (app/collector/status.py), здесь только тексты и подсказки.
import type { HostConnection } from '../../api'
import { agoText } from '../../format'
import type { Lang } from '../../i18n'
import { reasonText } from '../../labels'

type T = (s: string, p?: Record<string, string | number>) => string

export type StateTone = 'ok' | 'warn' | 'bad' | 'muted'

/** Служба агента на сервере (backend/app/collector/install.sh). */
export const AGENT_SERVICE = 'kaskan-agent'

/** Состояния, о которых список объектов и обзор предупреждают значком. */
export const PROBLEM_STATES = ['silent', 'no_report', 'interrupted', 'error', 'stale']
/** Агент молчит или не прислал отчет: строка «Агенты без связи» на обзоре. */
export const SILENT_STATES = ['silent', 'no_report', 'interrupted']

/** Длительность: «9 мин», «2 ч», «3 дн». */
export function spanText(ms: number, t: T): string {
  const min = Math.max(1, Math.floor(ms / 60_000))
  if (min < 120) return t('{n} мин', { n: min })
  const h = Math.floor(min / 60)
  if (h < 48) return t('{n} ч', { n: h })
  return t('{n} дн', { n: Math.floor(h / 24) })
}

/** Время события: «17:29» сегодня, иначе «24.11 17:29». */
export function timeText(iso: string | null | undefined, lang: Lang, now = Date.now()): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const locale = lang === 'en' ? 'en-GB' : 'ru-RU'
  const time = d.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' })
  if (new Date(now).toDateString() === d.toDateString()) return time
  return d.toLocaleDateString(locale, { day: '2-digit', month: '2-digit' }) + ' ' + time
}

const since = (iso: string | null | undefined, now: number) => (iso ? now - Date.parse(iso) : 0)

/** Короткая строка состояния по коду: значок в списке и обзор (данные объекта без подробностей). */
export function shortStateText(code: string, sinceIso: string | null | undefined, t: T, now = Date.now()): string {
  switch (code) {
    case 'silent': return sinceIso ? t('нет связи {span}', { span: spanText(since(sinceIso, now), t) }) : t('нет связи')
    case 'no_report': return sinceIso ? t('нет отчета {span}', { span: spanText(since(sinceIso, now), t) }) : t('нет отчета')
    case 'interrupted': return t('сбор прерван')
    case 'error': return t('ошибка сбора')
    case 'stale': return t('давно не собирали')
    case 'late': return t('опрос задерживается')
    case 'collecting': return t('собирает')
    default: return ''
  }
}

export type StateView = { tone: StateTone; text: string; hint: string }

/** Состояние подключения словами и подсказка, что делать. */
export function connStateView(c: HostConnection, t: T, lang: Lang, now = Date.now()): StateView {
  // старая панель без вычисляемого состояния: строку не показываем вовсе
  if (!c.state) return { tone: 'muted', text: '', hint: '' }
  const tone = (c.state_tone || 'muted') as StateTone
  const span = spanText(since(c.state_since, now), t)
  const pollMin = Math.max(1, Math.round((c.poll_seconds || 300) / 60))
  // помощник в кластере - тот же агент, только в поде: и подсказки про kubectl, а не systemctl
  const cluster = c.mode === 'cluster'
  const restart = cluster
    ? t('Проверьте под помощника: kubectl -n kaskan get pods и kubectl -n kaskan logs deploy/kaskan-agent. Если пода нет, примените манифест заново.')
    : t('Проверьте службу агента на сервере: systemctl status {svc}. Если сервер перезагружали или обновляли ядро, убедитесь, что он загрузился и служба запущена (sudo systemctl restart {svc}). Журнал: journalctl -u {svc} -n 50.',
      { svc: AGENT_SERVICE })
  const err = c.last_error.startsWith('ip_denied:')
    ? t('панель не пускает адрес {ip}', { ip: c.last_error.slice('ip_denied:'.length) })
    : reasonText(c.last_error, t)
  switch (c.state) {
    case 'online':
      return { tone, text: cluster ? t('помощник на связи · опрос {ago}', { ago: agoText(c.state_since, t, now) })
        : t('агент на связи · опрос {ago}', { ago: agoText(c.state_since, t, now) }), hint: '' }
    case 'late':
      return { tone, text: t('опрос задерживается · последний {ago}', { ago: agoText(c.state_since, t, now) }),
        hint: cluster ? restart
          : t('Агент опрашивает панель раз в {n} мин. Если опроса не будет еще несколько минут, проверьте службу: systemctl status {svc}.', { n: pollMin, svc: AGENT_SERVICE }) }
    case 'collecting':
      return { tone, text: t('собирает с {time}', { time: timeText(c.state_since, lang, now) }), hint: '' }
    case 'no_report':
      return { tone, text: t('команду получил в {time}, отчета нет {span}', { time: timeText(c.state_since, lang, now), span }),
        hint: cluster ? t('Если отчета нет и дальше, посмотрите журнал помощника: kubectl -n kaskan logs deploy/kaskan-agent. Панель повторит команду через 30 минут.')
          : t('Сбор обычно занимает около минуты. Если отчета нет и дальше, посмотрите журнал агента: journalctl -u {svc} -n 50. Панель повторит команду через 30 минут.', { svc: AGENT_SERVICE }) }
    case 'interrupted':
      // команду повторяли (агент выходил на связь новым процессом или 30 минут без отчета), отчета так и нет
      return { tone, text: t('сбор прерван: команду повторяли, отчета нет {span}', { span }),
        hint: cluster ? t('Сбор обрывается: помощник перезапускался посреди сбора, и повтор не помог. Журнал: kubectl -n kaskan logs deploy/kaskan-agent. Соберите заново кнопкой «Проверить сейчас».')
          : t('Сбор обрывается: служба агента перезапускалась посреди сбора, и повтор не помог. Журнал агента: journalctl -u {svc} -n 50. Соберите заново кнопкой «Проверить сейчас».', { svc: AGENT_SERVICE }) }
    case 'silent': {
      const after = c.collect_started_at && c.state_since && Math.abs(Date.parse(c.collect_started_at) - Date.parse(c.state_since)) < 60_000
      return { tone, text: c.state_since
        ? (after ? t('не выходит на связь {span}, пропал после команды собирать', { span }) : t('не выходит на связь {span}', { span }))
        : t('не выходит на связь'), hint: restart }
    }
    case 'error':
      return { tone, text: c.mode === 'ssh' ? t('ошибка сбора: {e}', { e: err }) : t('ошибка: {e}', { e: err }),
        hint: c.mode === 'ssh'
          ? t('Панель не смогла собрать данные по SSH: проверьте, что сервер доступен и учетка kaskan-audit на месте.')
          : c.last_error.startsWith('ip_denied:') ? t('Разрешите адрес в настройках подключения или проверьте, через какой адрес сервер выходит в интернет.')
            : c.last_error.startsWith('cluster_busy:') ? t('Прежний под помощника еще на связи. Если помощник переехал на узел с другим адресом выхода, регистрация пройдет сама, когда прежний под перестанет опрашивать панель.') : '' }
    case 'requested':
      return { tone, text: t('сбор запрошен {time}', { time: timeText(c.state_since, lang, now) }), hint: '' }
    case 'stale':
      return { tone, text: c.state_since ? t('давно не собирали: {span}', { span }) : t('отчетов еще не было'),
        hint: t('Сбор по расписанию давно не проходил: проверьте, что сервер доступен по SSH и сканы не остановлены.') }
    case 'ok':
      return { tone, text: c.state_since ? t('сбор без ошибок · {ago}', { ago: agoText(c.state_since, t, now) }) : t('ждем первый сбор'), hint: '' }
    case 'pending':
      return { tone, text: t('ждет установки'), hint: '' }
    case 'not_installed':
      return { tone, text: t('не установлен: токен истек'), hint: t('Получите команду установки заново в настройках объекта.') }
    case 'done':
      return { tone, text: t('разовый сбор выполнен'), hint: '' }
    default:
      return { tone: 'muted', text: t('отключен'), hint: '' }
  }
}
