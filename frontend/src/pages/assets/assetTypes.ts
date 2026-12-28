// Вкладки списка объектов по типу и чистые функции их колонок и индикаторов
// (тесты: scripts/asset-types.test.mjs). Без React и браузера: только данные.
import type { Asset, AssetKind, Priority, Severity } from '../../api'

/** Вкладка списка: тип объекта или объект самой панели (отдельно справа). */
export type AssetTab = AssetKind | 'panel'

/** Порядок вкладок слева направо; панель - отдельно. */
export const TYPE_TABS: readonly AssetKind[] = ['host', 'site', 'network', 'cluster']
export const ALL_TABS: readonly AssetTab[] = [...TYPE_TABS, 'panel']

export function assetTab(a: Pick<Asset, 'kind' | 'system'>): AssetTab {
  return a.system === 'panel' ? 'panel' : a.kind
}

export function isTab(value: unknown): value is AssetTab {
  return typeof value === 'string' && (ALL_TABS as readonly string[]).includes(value)
}

export function tabCounts(rows: readonly Pick<Asset, 'kind' | 'system'>[]): Record<AssetTab, number> {
  const out: Record<AssetTab, number> = { host: 0, site: 0, network: 0, cluster: 0, panel: 0 }
  for (const a of rows) out[assetTab(a)] += 1
  return out
}

/** Вкладка без параметра в адресе: первая непустая, иначе панель, иначе серверы. */
export function defaultTab(counts: Record<AssetTab, number>): AssetTab {
  return TYPE_TABS.find((k) => counts[k] > 0) ?? (counts.panel > 0 ? 'panel' : 'host')
}

/** Тип из адреса: #/assets?type=site. Неизвестное значение - как без параметра. */
export function tabFromHash(hash: string): AssetTab | null {
  const query = hash.split('?')[1]
  if (!query) return null
  const value = new URLSearchParams(query).get('type')
  return isTab(value) ? value : null
}

export function tabHash(tab: AssetTab): string {
  return `/assets?type=${tab}`
}

/** Колонки вкладки. opt - необязательная: если таблице не хватает ширины, прячутся по одной, сначала 1, потом 2
 *  и 3 (fitColumns); в карточке телефона видны все. */
export type ColumnId =
  | 'object' | 'system' | 'collect' | 'findings' | 'containers' | 'exposed' | 'grade' | 'check'
  | 'tls' | 'domain' | 'names' | 'headers'
  | 'hosts' | 'nodes' | 'pods'
export type Column = { id: ColumnId; opt?: 1 | 2 | 3 }

const COLUMNS: Record<AssetTab, Column[]> = {
  host: [{ id: 'object' }, { id: 'system' }, { id: 'collect' }, { id: 'findings' }, { id: 'containers', opt: 1 },
    { id: 'exposed', opt: 2 }, { id: 'grade' }, { id: 'check', opt: 3 }],
  site: [{ id: 'object' }, { id: 'tls' }, { id: 'domain' }, { id: 'names', opt: 1 }, { id: 'headers', opt: 2 },
    { id: 'findings' }, { id: 'check', opt: 3 }],
  network: [{ id: 'object' }, { id: 'hosts' }, { id: 'findings' }, { id: 'check' }],
  cluster: [{ id: 'object' }, { id: 'nodes' }, { id: 'pods' }, { id: 'findings' }, { id: 'check' }],
  panel: [{ id: 'object' }, { id: 'findings' }, { id: 'check' }],
}

/** Простой вид интерфейса (uiMode.tsx): объект, система, находки и последняя проверка; сбор, контейнеры,
 *  открытые порты, оценка настроек, TLS, DNS и заголовки - для специалиста (они в карточке объекта). */
const SIMPLE_COLUMNS: ReadonlySet<ColumnId> = new Set<ColumnId>(['object', 'system', 'findings', 'check'])

export function columnsFor(tab: AssetTab, simple = false): Column[] {
  return simple ? COLUMNS[tab].filter((c) => SIMPLE_COLUMNS.has(c.id)) : COLUMNS[tab]
}

/** Ширина окна, где строки становятся карточками (AssetsPage.css). */
export const CARDS_MAX = 760

/** Наименьшая ширина колонки объекта, rem: при ней имя хоста переносится по точкам в 1-2 строки, а не по куску
 *  в строке. У сайта под именем еще сервер и «через caddy на 443», ему нужно больше. */
export const OBJECT_MIN_REM: Record<AssetTab, number> = { host: 17.5, site: 19, network: 16, cluster: 16, panel: 16 }

/** Сколько уровней необязательных колонок спрятано (0 - видны все, 1 - без opt 1, 2 - без opt 1 и 2 ...) и какая
 *  ширина таблицы была нужна, чтобы показать каждый уровень (need[0] - уровень 1; 0 - еще не мерили). */
export type ColumnFit = { hide: number; need: readonly number[] }
export const FIT_ALL: ColumnFit = { hide: 0, need: [] }

/** Самый глубокий уровень необязательных колонок вкладки. */
export function maxHide(tab: AssetTab, simple = false): number {
  return Math.max(0, ...columnsFor(tab, simple).map((c) => c.opt ?? 0))
}

/** Следующий шаг подбора колонок по замеру. Ширины в таблице по содержимому (AssetsPage.css), поэтому решает замер,
 *  а не оценка: required - ширина таблицы с текущими колонками, если колонке объекта дать хотя бы ее минимум,
 *  avail - место под таблицу. Не влезает - прячется следующий уровень и запоминается, сколько ему было нужно;
 *  места стало столько - уровень возвращается (если данные с тех пор стали шире, следующий замер спрячет его снова,
 *  уже с новой шириной, так что раскладка не качается). Тот же объект - ничего не поменялось. */
export function fitColumns(fit: ColumnFit, required: number, avail: number, deepest: number): ColumnFit {
  if (required > avail + 1 && fit.hide < deepest) {
    const need = [...fit.need]
    need[fit.hide] = required
    return { hide: fit.hide + 1, need }
  }
  const back = fit.need[fit.hide - 1] ?? 0
  if (fit.hide > 0 && back > 0 && back <= avail) return { hide: fit.hide - 1, need: fit.need }
  return fit
}

/** Колонки, которые рисуются: в карточках телефона - все, иначе без спрятанных уровней. Лишние не рисуются вовсе:
 *  спрятанные стилями ячейки ломали раскладку таблицы. */
export function visibleColumns(tab: AssetTab, windowWidth: number, hide: number, simple = false): Column[] {
  const cols = columnsFor(tab, simple)
  if (windowWidth <= CARDS_MAX || !hide) return cols
  return cols.filter((c) => !c.opt || c.opt > hide)
}

const DAY = 86_400_000

/** Дней до даты (вниз), null - даты нет или она не разбирается. */
export function daysLeft(iso: string | null | undefined, now: number): number | null {
  if (!iso) return null
  const at = Date.parse(iso)
  return Number.isNaN(at) ? null : Math.floor((at - now) / DAY)
}

export type ExpiryLevel = 'ok' | 'warn' | 'bad' | 'expired' | 'none'

/** Индикатор срока: зеленый, желтый меньше 30 дней, красный меньше 7, истек. fill - доля кольца (90 дней - полное). */
export function expiryGauge(iso: string | null | undefined, now: number): { level: ExpiryLevel; days: number | null; fill: number } {
  const days = daysLeft(iso, now)
  if (days === null) return { level: 'none', days: null, fill: 0 }
  const level: ExpiryLevel = days < 0 ? 'expired' : days < 7 ? 'bad' : days < 30 ? 'warn' : 'ok'
  return { level, days, fill: Math.max(0, Math.min(1, days / 90)) }
}

/** Заголовки безопасности главной страницы, которые видит скан (backend app/job_facts.py SEC_HEADERS). */
export const SEC_HEADERS = ['strict-transport-security', 'content-security-policy', 'x-frame-options',
  'x-content-type-options'] as const

/** «N из M» и чего не хватает; null - данных нет (скана с веб-ответом не было). */
export function headersScore(present: readonly string[] | null | undefined): { n: number; m: number; missing: string[] } | null {
  if (!Array.isArray(present)) return null
  const have = new Set(present)
  const missing = SEC_HEADERS.filter((h) => !have.has(h))
  return { n: SEC_HEADERS.length - missing.length, m: SEC_HEADERS.length, missing }
}

const BAR_LEVELS: Severity[] = ['critical', 'high', 'medium', 'low']

/** Мини-гистограмма находок по важности: высота столбика 0..1 (корень - чтобы 2 и 300 оба были видны). */
export function severityBars(findings: Partial<Record<Severity, number>>): { level: Severity; count: number; height: number }[] {
  const counts = BAR_LEVELS.map((level) => ({ level, count: Math.max(0, findings[level] ?? 0) }))
  const max = Math.max(0, ...counts.map((c) => c.count))
  return counts.map((c) => ({ ...c, height: max ? Math.sqrt(c.count / max) : 0 }))
}

/** «Срочно» - как в карточке и обзоре: критичные находки сканов и уязвимости пакетов P1. */
export function urgentCount(findings: Partial<Record<Severity, number>>, packages: Partial<Record<Priority, number>>): number {
  return (findings.critical ?? 0) + (packages.P1 ?? 0)
}

/** Сколько портов показывает строка таблицы: с «+N» это 6 фишек, по 3 в строку ячейки (.port-chips
 *  в AssetTypeViews.css) - не больше 2 строк. */
export const PORTS_SHOWN = 5

/** Открытые порты для строки: первые limit по возрастанию и сколько еще. */
export function portsLine(ports: readonly number[] | null | undefined, limit = PORTS_SHOWN): { shown: number[]; more: number } | null {
  if (!Array.isArray(ports)) return null
  const sorted = [...new Set(ports)].sort((a, b) => a - b)
  return { shown: sorted.slice(0, limit), more: Math.max(0, sorted.length - limit) }
}

/** Имя хоста или ядро кусками для переноса: разрыв только после этих знаков (между кусками рисуется <wbr>),
 *  посреди слова строка не рвется. Знак остается в конце куска: «d1-», «appdev.», «example.», «test». */
export function breakParts(text: string, after = '.-/_'): string[] {
  const parts: string[] = []
  let start = 0
  for (let i = 0; i < text.length - 1; i++) {
    if (after.includes(text[i]) && !after.includes(text[i + 1])) {
      parts.push(text.slice(start, i + 1))
      start = i + 1
    }
  }
  if (start < text.length) parts.push(text.slice(start))
  return parts
}
