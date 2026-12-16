// Сборка агента и обновление: строка в «Сборе данных» карточки, значок «обновление» в списке
// объектов, сводка на обзоре и быстрый фильтр «Ждут обновления».
//
// Состояние считает бэкенд (backend/app/collector/agent_build.py), здесь - только слова,
// команды и подсчет. Панель не может приказать агенту обновиться: он ставит сборку сам своим
// таймером (на Windows - задачей планировщика kaskan-agent-update от SYSTEM) с проверкой подписи.
// Поэтому «Обновить сейчас» - команда для самого сервера, своя у Linux и у Windows.
//
// Модуль без JSX: его проверяет node --test (scripts/agent-build.test.mjs).
import type { Asset, HostConnection } from '../../api'

type T = (s: string, p?: Record<string, string | number>) => string

const AGENT_BIN = '/usr/local/libexec/kaskan/kaskan-agent'
/** Проверить и поставить обновление сейчас тем же путем, что таймер (служба update --auto). */
export const UPDATE_NOW_COMMAND = 'sudo systemctl start kaskan-agent-update.service'
/** Разовое обновление руками: ставит и сборку, которая раньше откатилась, и при выключенном самообновлении. */
export const MANUAL_UPDATE_COMMAND = `sudo ${AGENT_BIN} update`
export const AUTO_UPDATE_ON_COMMAND = `sudo ${AGENT_BIN} auto-update on`
/** Windows: запустить задачу самообновления сейчас (от SYSTEM, как по расписанию). */
export const WIN_UPDATE_NOW_COMMAND = 'schtasks /Run /TN kaskan-agent-update'
const WIN_AGENT_EXE = '& "C:\\Program Files\\Kaskan\\kaskan-agent.exe"'
export const WIN_MANUAL_UPDATE_COMMAND = `${WIN_AGENT_EXE} update`
export const WIN_AUTO_UPDATE_ON_COMMAND = `${WIN_AGENT_EXE} auto-update on`
/** Таймер kaskan-agent-update.timer: раз в 6 часов плюс случайная задержка до часа (install.sh); у задачи
 *  Windows то же расписание (collector/install_common.go, updateTaskXML). */
export const TIMER_MAX_MS = 7 * 3600_000
/** Адрес списка серверов с фильтром «Ждут обновления». */
export const UPDATE_FILTER_HASH = '#/assets?type=host&agent=update'

/** Метка сборки: первые 8 знаков SHA-256. */
export function shortBuild(sha: string | null | undefined): string {
  return (sha ?? '').slice(0, 8)
}

/** Дата выпуска коротко: «27.11» (en - «27/11»). Неверная дата - пусто. */
export function shortDate(iso: string | null | undefined, lang: 'ru' | 'en' = 'ru'): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const dd = String(d.getUTCDate()).padStart(2, '0')
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0')
  return lang === 'en' ? `${dd}/${mm}` : `${dd}.${mm}`
}

/** До какого времени агент примерно обновится сам: последняя проверка таймером + 7 часов.
 *  Проверки не было или она давно (таймер не сработал вовремя) - null: «в течение 7 часов». */
export function selfUpdateBy(checked: string | null | undefined, now = Date.now()): number | null {
  if (!checked) return null
  const at = Date.parse(checked)
  if (Number.isNaN(at)) return null
  const by = at + TIMER_MAX_MS
  return by > now ? by : null
}

type ConnLike = Pick<HostConnection, 'mode' | 'status' | 'agent_version' | 'auto_update' | 'update_version'
  | 'update_from' | 'available_version'> & Partial<Pick<HostConnection, 'build' | 'build_released' | 'build_state'
  | 'agent_state' | 'available_build' | 'available_released' | 'update_checked' | 'arch'>>

/** Команды обновления для сервера агента: Linux (sudo) или Windows (PowerShell от администратора). */
function updateCommands(c: ConnLike, t: T) {
  if ((c.arch ?? '').startsWith('windows-')) {
    return {
      now: WIN_UPDATE_NOW_COMMAND, manual: WIN_MANUAL_UPDATE_COMMAND, autoOn: WIN_AUTO_UPDATE_ON_COMMAND,
      nowLabel: t('Обновить сейчас: агент команд от панели не принимает, выполните на сервере в PowerShell от имени администратора'),
      onceLabel: t('Обновить один раз, в PowerShell от имени администратора на сервере:'),
      retryLabel: t('Повторить руками, в PowerShell от имени администратора на сервере:'),
      log: t('По расписанию эта сборка больше не ставится. Причина - в журнале Windows «Приложение», источник kaskan-agent'),
    }
  }
  return {
    now: UPDATE_NOW_COMMAND, manual: MANUAL_UPDATE_COMMAND, autoOn: AUTO_UPDATE_ON_COMMAND,
    nowLabel: t('Обновить сейчас: агент команд от панели не принимает, выполните на сервере'),
    onceLabel: t('Обновить один раз, на сервере:'),
    retryLabel: t('Повторить руками, на сервере:'),
    log: t('По таймеру эта сборка больше не ставится. Причина - в журнале: journalctl -u kaskan-agent'),
  }
}

/** «v1.0.0 · сборка 3a25fac6 (27.11)»: версия и сборка агента для заголовка подключения. */
export function buildLabel(c: ConnLike, t: T, lang: 'ru' | 'en' = 'ru'): string {
  const parts = c.agent_version ? [`v${c.agent_version}`] : []
  const b = shortBuild(c.build)
  if (b) {
    const date = shortDate(c.build_released, lang)
    parts.push(date ? t('сборка {build} ({date})', { build: b, date }) : t('сборка {build}', { build: b }))
  }
  return parts.join(' · ')
}

export type BuildTone = 'ok' | 'warn' | 'bad' | 'muted'

export type BuildView = {
  tone: BuildTone
  text: string
  hint: string
  /** команда для сервера и подпись к ней; пусто - команды нет */
  command: string
  commandLabel: string
  /** кнопка, которая показывает команду */
  commandButton: string
  /** нужна переустановка агента (нет таймера самообновления): кнопка мастера «Подключить агент» */
  reinstall: boolean
}

/** Что доступно: «новая сборка 1a2b3c4d от 27.11» или «версия v0.12.0». */
function availableText(c: ConnLike, t: T, lang: 'ru' | 'en'): string {
  if (c.build_state === 'version') return t('доступна версия v{version}', { version: c.available_version || '?' })
  if (c.build_state === 'build') {
    const date = shortDate(c.available_released, lang)
    const build = shortBuild(c.available_build)
    return date ? t('доступна новая сборка {build} от {date}', { build, date }) : t('доступна новая сборка {build}', { build })
  }
  return ''
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

/** Строка состояния обновления агента в «Сборе данных». null - показывать нечего. */
export function agentBuildView(c: ConnLike, t: T, lang: 'ru' | 'en' = 'ru', now = Date.now(),
  timeText: (ms: number) => string = (ms) => new Date(ms).toISOString().slice(11, 16)): BuildView | null {
  if (c.mode !== 'agent' || c.status !== 'active' || !c.agent_state) return null
  const avail = availableText(c, t, lang)
  const cmd = updateCommands(c, t)
  const none = { hint: '', command: '', commandLabel: '', commandButton: '', reinstall: false }
  switch (c.agent_state) {
    case 'latest':
      return { ...none, tone: 'ok', text: t('Последняя сборка') }
    case 'build':
    case 'version': {
      const by = selfUpdateBy(c.update_checked, now)
      const when = by !== null ? t('обновится сам примерно до {time}', { time: timeText(by) })
        : t('обновится сам в течение 7 часов')
      return { ...none, tone: 'warn', text: `${cap(avail)}: ${when}`, command: cmd.now,
        commandButton: t('Обновить сейчас'), commandLabel: cmd.nowLabel }
    }
    case 'unknown':
      return { ...none, tone: 'muted', text: t('Сборку агент не сообщает: он собран до этой возможности'),
        hint: c.auto_update ? t('Самообновление включено: агент сам поставит сборку, которую раздает панель.') : '' }
    case 'no_timer':
      return { ...none, tone: 'warn', reinstall: true,
        text: avail ? t('Самообновление не установлено, {avail}', { avail })
          : t('Самообновление не установлено: агент поставлен до него и сам не обновится'),
        hint: t('Переустановите агент командой из панели: установщик поставит таймер самообновления, прежнее подключение заменится новым.') }
    case 'manual':
      // Windows без задачи самообновления (агент поставлен до нее): повторная команда установки ставит и задачу
      return { ...none, tone: 'warn', reinstall: true,
        text: avail ? t('{avail}: повторите команду установки на сервере', { avail: cap(avail) })
          : t('Доступна новая сборка: повторите команду установки на сервере'),
        hint: t('У агента Windows нет задачи самообновления: он поставлен до нее. Выполните на сервере команду установки из панели - она поставит и задачу, прежнее подключение заменится новым.') }
    case 'disabled':
      return { ...none, tone: avail ? 'warn' : 'muted',
        text: avail ? t('Самообновление выключено владельцем сервера, {avail}', { avail })
          : t('Самообновление выключено владельцем сервера'),
        hint: t('Включить: {command}', { command: cmd.autoOn }),
        command: avail ? cmd.manual : '',
        commandButton: avail ? t('Обновить один раз') : '',
        commandLabel: avail ? cmd.onceLabel : '' }
    case 'rolled_back':
      return { ...none, tone: 'bad',
        text: t('Обновление до v{version} не запустилось и откатилось на v{from}', {
          version: c.update_version || '?', from: c.update_from || c.agent_version || '?' }),
        hint: cmd.log,
        command: cmd.manual, commandButton: t('Повторить руками'),
        commandLabel: cmd.retryLabel }
    default:
      return null
  }
}

type FactsLike = Pick<Asset, 'kind' | 'system' | 'facts'>

/** Значок «обновление» в списке: сборка устарела, самообновления нет или обновление откатилось. */
export function agentNeedsUpdate(a: FactsLike): boolean {
  const f = a.facts
  if (a.kind !== 'host' || a.system || f?.agent !== 'active') return false
  return !!f.agent_outdated || f.agent_update === 'no_timer' || f.agent_update === 'rolled_back'
}

/** Подсказка к значку «обновление». */
export function agentUpdateTitle(a: FactsLike, t: T): string {
  switch (a.facts?.agent_update) {
    case 'no_timer': return t('Самообновление агента не установлено: переустановите агент')
    case 'rolled_back': return t('Обновление агента откатилось')
    case 'manual': return t('Доступна новая сборка агента: повторите команду установки на сервере')
    case 'disabled': return t('Доступна новая сборка агента, самообновление выключено владельцем сервера')
    case 'version': return t('Доступна новая версия агента: он обновится сам')
    default: return t('Доступна новая сборка агента: он обновится сам')
  }
}

export type BuildSummary = { agents: number; latest: number; waiting: number; noAuto: number; unknown: number }

/** Сводка по агентам на связи: на последней сборке, ждут обновления, без самообновления. */
export function agentBuildSummary(assets: readonly FactsLike[]): BuildSummary {
  const s: BuildSummary = { agents: 0, latest: 0, waiting: 0, noAuto: 0, unknown: 0 }
  for (const a of assets) {
    const f = a.facts
    if (a.kind !== 'host' || a.system || f?.agent !== 'active' || !f.agent_update) continue
    s.agents++
    if (f.agent_update === 'no_timer' || f.agent_update === 'disabled') s.noAuto++
    else if (f.agent_outdated || f.agent_update === 'rolled_back') s.waiting++
    else if (f.agent_update === 'latest') s.latest++
    else s.unknown++
  }
  return s
}

/** Фильтр списка из адреса: #/assets?type=host&agent=update. */
export function updateFilterFromHash(hash: string): boolean {
  const query = hash.split('?')[1]
  return !!query && new URLSearchParams(query).get('agent') === 'update'
}
