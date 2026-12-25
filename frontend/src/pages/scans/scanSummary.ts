// «Как проверяли» на экране результата внешнего скана: время этапов, неполные проверки, отбор шаблонов
// Nuclei, почта домена и продуктовые проверки. Без React и переводов, чтобы проверять в npm test
// (scripts/scan-summary.test.mjs). Результат приходит от сканера и содержит данные объекта: все поля
// проверяются по типу, строки дальше выводятся только как текст.
import type { DiscoveryResult, ScanMail } from '../../api'

const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined)
const str = (v: unknown): string => (typeof v === 'string' ? v : '')
const strs = (v: unknown, max = 50): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '').slice(0, max) : [])
const obj = (v: unknown): Record<string, unknown> | undefined =>
  (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : undefined)

export type StageTime = { stage: string; seconds: number }

/** Этапы по времени: самые долгие сверху, этапы короче секунды не показываются. */
export function stageTimes(timings: unknown): StageTime[] {
  const rows: StageTime[] = []
  for (const [stage, value] of Object.entries(obj(timings) ?? {})) {
    const seconds = num(value)
    if (seconds !== undefined && seconds >= 1) rows.push({ stage, seconds: Math.round(seconds) })
  }
  return rows.sort((a, b) => b.seconds - a.seconds || a.stage.localeCompare(b.stage))
}

/** Длительность частями: {h, m, s}. */
export function durationParts(seconds: number): { h: number; m: number; s: number } {
  const total = Math.max(0, Math.round(seconds))
  return { h: Math.floor(total / 3600), m: Math.floor((total % 3600) / 60), s: total % 60 }
}

// Какие источники находок дает этап (scanner external.py): раз этап был, источник должен оказаться
// в coverage. Нет - прошлые находки по нему бэкенд не закрывает.
const STAGE_SOURCES: [string, string[]][] = [
  ['dns mail', ['dns', 'mail', 'mta_sts']],
  ['dns takeover', ['takeover']],
  ['dns axfr', ['dns_axfr']],
  ['ports', ['ports']],
  ['services', ['service']],
  ['bitrix', ['bitrix']],
  ['onec', ['onec']],
  ['edge', ['edge']],
  ['apidocs', ['apidocs']],
  ['ssh-audit', ['ssh']],
  ['testssl', ['testssl']],
  ['nuclei panels', ['nuclei_panels']],
  ['nuclei tech', ['nuclei_tech']],
  ['nuclei http', ['nuclei']],
  ['web crawl', ['webcrawl']],
  ['web storage', ['storage']],
  ['nuclei expose', ['nuclei_expose']],
  ['nuclei network', ['nuclei_network']],
  ['dast', ['dast']],
  ['web wayback', ['wayback']],
  ['web jsapi', ['jsapi']],
]

/** Этап, к которому относится источник: по нему подписывается источник без своего названия. */
export function sourceStage(source: string): string | undefined {
  return STAGE_SOURCES.find(([, sources]) => sources.includes(source))?.[0]
}

// Строка errors -> источник: «nuclei http: timeout», «testssl 192.0.2.1:443: ...», «ports: time limit ...»
const ERROR_SOURCES: [RegExp, string[]][] = [
  [/^dns mail:/, ['mail']],
  [/^ports:/, ['ports']],
  [/^\S+: \d+ ports accept connections/, ['service']],
  [/^ssh-audit /, ['ssh']],
  [/^testssl /, ['testssl']],
  [/^nuclei panels:/, ['nuclei_panels']],
  [/^nuclei tech:/, ['nuclei_tech']],
  [/^nuclei http:/, ['nuclei']],
  [/^nuclei expose:/, ['nuclei_expose']],
  [/^nuclei network:/, ['nuclei_network']],
  [/^dast /, ['dast']],
  [/^web storage:/, ['storage']],
  [/^web wayback:/, ['wayback']],
  [/^web jsapi:/, ['jsapi']],
]

const TIMEOUT = /time limit|timeout|timed out|no time left/i

export type GapReason = 'timeout' | 'failed' | 'partial'
export type CoverageGap = { source: string; reason: GapReason }

/** Источники, которые на этом скане должны были пройти, но прошли не полностью, и почему.
 *  Ожидаемые источники берутся по этапам из timings: у старых результатов без timings - пусто. */
export function coverageGaps(result: Pick<DiscoveryResult, 'profile' | 'timings' | 'coverage' | 'errors'>): CoverageGap[] {
  const ran = new Set(Object.keys(obj(result.timings) ?? {}))
  if (ran.size === 0) return []
  const covered = new Set(strs(result.coverage, 200))
  const errors = strs(result.errors, 200)
  const expected: string[] = []
  for (const [stage, sources] of STAGE_SOURCES) {
    if (!ran.has(stage)) continue
    for (const source of sources) {
      // политику MTA-STS пассивный профиль не запрашивает: без нее источник и не должен пройти
      if (source === 'mta_sts' && result.profile === 'passive') continue
      if (!expected.includes(source)) expected.push(source)
    }
  }
  return expected.filter((source) => !covered.has(source)).map((source) => {
    const own = errors.filter((e) => ERROR_SOURCES.some(([re, sources]) => sources.includes(source) && re.test(e)))
    const reason: GapReason = own.length === 0 ? 'partial' : own.some((e) => TIMEOUT.test(e)) ? 'timeout' : 'failed'
    return { source, reason }
  })
}

// Семейства продуктов из отбора шаблонов (scanner tools.NUCLEI_FAMILIES): как пишет их производитель
const FAMILY_NAMES: Record<string, string> = {
  wordpress: 'WordPress',
  grafana: 'Grafana',
  zabbix: 'Zabbix',
  gradio: 'Gradio',
  gitlab: 'GitLab',
  joomla: 'Joomla',
  akamai: 'Akamai',
}

export function familyName(family: string): string {
  return FAMILY_NAMES[family] ?? family
}

export type NucleiRun = { targets?: number; skipped: string[]; templates?: number; requests?: number }
export type NucleiView = {
  mode: 'selected' | 'deep' | 'incomplete' | 'full'
  probes?: number
  runs: NucleiRun[]
  templates?: number
  requests?: number
  /** Семейства, пропущенные на всех целях (одним списком для сводной строки). */
  skipped: string[]
}

/** Отбор шаблонов основного прогона nuclei http. null - в результате сводки нет (старый скан или без веба). */
export function nucleiView(nuclei: unknown): NucleiView | null {
  const n = obj(nuclei)
  if (!n) return null
  const runs: NucleiRun[] = (Array.isArray(n.runs) ? n.runs : []).slice(0, 20).flatMap((raw) => {
    const r = obj(raw)
    if (!r) return []
    return [{ targets: num(r.targets), skipped: strs(r.skipped).map(familyName), templates: num(r.templates), requests: num(r.requests) }]
  })
  const known = (key: 'templates' | 'requests') => runs.map((r) => r[key]).filter((v): v is number => v !== undefined)
  const reason = str(n.reason)
  const mode = n.selection === true ? 'selected' : reason === 'deep' ? 'deep' : reason === 'detection incomplete' ? 'incomplete' : 'full'
  // прогоны идут по разным целям одним набором шаблонов за вычетом семейств: шаблонов - самый большой
  // набор, запросов - сумма
  const templates = known('templates').length > 0 ? Math.max(...known('templates')) : undefined
  const requests = known('requests').length > 0 ? known('requests').reduce((a, b) => a + b, 0) : undefined
  const skipped = runs.length === 0 ? [] : runs.map((r) => r.skipped).reduce((acc, list) => acc.filter((f) => list.includes(f)))
  return { mode, probes: num(n.probes), runs, templates, requests, skipped }
}

export type DkimKey = { selector: string; key: string; revoked: boolean; testing: boolean; error: string }
export type MailView = {
  mx: string[]
  nullMx: boolean
  spfLookups?: number
  dmarc: { policy: string; from: string; inherited: boolean } | null
  /** null - DKIM не проверялся (имя без почты), [] - распространенные селекторы не найдены. */
  dkim: DkimKey[] | null
  mtaSts: { mode: string; maxAge?: number; policy: string } | null
  dnsQueries?: number
  dnsErrors: string[]
}

/** Почта домена; null - скан был не по имени (у адреса почты нет). */
export function mailView(mail: ScanMail | undefined | null): MailView | null {
  const m = obj(mail)
  if (!m) return null
  const dmarc = obj(m.dmarc)
  const sts = obj(m.mta_sts)
  const dkim = Array.isArray(m.dkim)
    ? m.dkim.slice(0, 30).flatMap((raw) => {
      const k = obj(raw)
      const selector = k && str(k.selector)
      return k && selector ? [{ selector, key: str(k.key), revoked: k.revoked === true, testing: k.testing === true, error: str(k.error) }] : []
    })
    : null
  return {
    mx: strs(m.mx, 10),
    nullMx: m.null_mx === true,
    spfLookups: num(m.spf_lookups),
    dmarc: dmarc && str(dmarc.from) ? { policy: str(dmarc.policy), from: str(dmarc.from), inherited: dmarc.inherited === true } : null,
    dkim,
    mtaSts: sts ? { mode: str(sts.mode), maxAge: num(sts.max_age), policy: str(sts.policy) } : null,
    dnsQueries: num(m.dns_queries),
    dnsErrors: strs(m.dns_errors, 5),
  }
}

// api - что нашла проверка документации API на порту (источник apidocs): строка на документ или эндпоинт
export type ApiHit =
  | { kind: 'openapi'; path: string; spec: string; version: string; paths?: number; operations?: number; write?: number; noauth?: number }
  | { kind: 'graphql'; path: string; introspection: boolean; types: number; mutations: number }
  | { kind: 'actuator'; path: string; endpoints: string[] }
  | { kind: 'debug'; framework: string; patterns: number }
export type StorageState = 'open' | 'closed' | 'missing' | 'unknown'
export type ProductHit = {
  where: string
  text: string[]
  checked: boolean
  admin?: boolean
  /** Облачное хранилище: ответ на GET списка файлов и сколько имен на первой странице. */
  state?: StorageState
  keys?: number
  api?: ApiHit
}
export type ProductView = { source: 'bitrix' | 'onec' | 'edge' | 'storage' | 'apidocs'; hits: ProductHit[]; complete: boolean }

// Провайдеры облачных хранилищ (scanner storage.py PROVIDERS): как пишет их производитель
const STORAGE_PROVIDERS: Record<string, string> = {
  aws: 'Amazon S3',
  yandex: 'Yandex Object Storage',
  vk: 'VK Cloud',
  selectel: 'Selectel',
  timeweb: 'Timeweb Cloud',
  gcs: 'Google Cloud Storage',
  azure: 'Azure Blob Storage',
  digitalocean: 'DigitalOcean Spaces',
}
const STORAGE_STATES: StorageState[] = ['open', 'closed', 'missing', 'unknown']

/** Проверенные бакеты (result.storage.items): открытые и несуществующие первыми. */
export function storageHits(storage: unknown): ProductHit[] {
  const s = obj(storage)
  const order: Record<StorageState, number> = { open: 0, missing: 1, unknown: 2, closed: 3 }
  const hits = (Array.isArray(s?.items) ? s.items : []).slice(0, 40).flatMap((raw): ProductHit[] => {
    const item = obj(raw)
    const url = str(item?.url)
    if (!item || !url) return []
    const rawState = str(item.state)
    const state = STORAGE_STATES.find((x) => x === rawState) ?? 'unknown'
    const provider = str(item.provider)
    return [{ where: url, text: provider ? [STORAGE_PROVIDERS[provider] ?? provider] : [], checked: true, state, keys: num(item.keys) }]
  })
  return hits.sort((a, b) => order[a.state ?? 'unknown'] - order[b.state ?? 'unknown'])
}

const where = (ip: string, port: number) => (ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`)

/** Продуктовые проверки: только те, где продукт найден или проверка прошла не полностью. */
export function productViews(result: Pick<DiscoveryResult, 'hosts' | 'bitrix' | 'onec' | 'edge' | 'storage' | 'apidocs'>): ProductView[] {
  const hits: Record<ProductView['source'], ProductHit[]> = { bitrix: [], onec: [], edge: [], storage: storageHits(result.storage), apidocs: [] }
  for (const host of Array.isArray(result.hosts) ? result.hosts : []) {
    const ip = str(obj(host)?.ip)
    for (const raw of Array.isArray(host?.open_ports) ? host.open_ports : []) {
      const p = obj(raw)
      const port = num(p?.port)
      if (!p || port === undefined) continue
      const at = where(ip, port)
      const bx = obj(p.bitrix)
      if (bx?.detected === true) hits.bitrix.push({ where: at, text: [], checked: bx.checked !== false })
      const oc = obj(p.onec)
      const bases = strs(oc?.bases, 20)
      if (oc && bases.length > 0) hits.onec.push({ where: at, text: bases, checked: oc.checked !== false })
      for (const rawEdge of Array.isArray(p.edge) ? p.edge.slice(0, 10) : []) {
        const e = obj(rawEdge)
        const name = str(e?.name) || str(e?.product)
        if (!e || !name) continue
        const version = str(e.version)
        hits.edge.push({ where: at, text: [version ? `${name} ${version}` : name], checked: true, admin: e.admin === true })
      }
      for (const rawApi of Array.isArray(p.apidocs) ? p.apidocs.slice(0, 10) : []) {
        const api = apiHit(rawApi)
        if (api) hits.apidocs.push({ where: at, text: [], checked: true, api })
      }
    }
  }
  const out: ProductView[] = []
  for (const source of ['bitrix', 'onec', 'edge', 'storage', 'apidocs'] as const) {
    const run = obj(result[source])
    const complete = run?.complete !== false
    if (hits[source].length > 0 || (run && !complete)) out.push({ source, hits: hits[source], complete })
  }
  return out
}

/** Запись проверки документации API (hosts[].open_ports[].apidocs[]): данные от объекта, только числа и строки. */
export function apiHit(raw: unknown): ApiHit | undefined {
  const a = obj(raw)
  const path = str(a?.path).slice(0, 200)
  switch (a?.kind) {
    case 'openapi':
      if (!path) return undefined
      return { kind: 'openapi', path, spec: str(a.spec) === 'swagger' ? 'swagger' : 'openapi', version: str(a.version).slice(0, 20),
        paths: num(a.paths), operations: num(a.operations), write: num(a.write), noauth: num(a.noauth) }
    case 'graphql':
      if (!path) return undefined
      return { kind: 'graphql', path, introspection: a.introspection === true, types: num(a.types) ?? 0, mutations: num(a.mutations) ?? 0 }
    case 'actuator':
      if (!path) return undefined
      return { kind: 'actuator', path, endpoints: strs(a.endpoints, 30).map((e) => e.slice(0, 60)) }
    case 'debug': {
      const framework = str(a.framework)
      if (framework !== 'django' && framework !== 'rails') return undefined
      return { kind: 'debug', framework, patterns: num(a.patterns) ?? 0 }
    }
    default:
      return undefined
  }
}

// Старые адреса из веб-архива (result.wayback): что ответил архив и что из него подтвердилось на сайте
export type WaybackKind = 'dump' | 'archive' | 'key' | 'env' | 'config' | 'vcs' | 'log' | 'service' | 'admin' | 'api'
export type WaybackItem = { url: string; kind: WaybackKind; found: boolean }
/** Откуда список адресов: ответ web.archive.org, кэш прошлого ответа (7 дней), запасной Common Crawl. */
export type WaybackOrigin = 'archive' | 'cache' | 'commoncrawl' | ''
export type WaybackView = {
  host: string
  origin: WaybackOrigin
  /** cache: когда архив ответил (ISO). */
  cachedAt: string
  /** commoncrawl: почему не архив (текст сканера) и индекс Common Crawl. */
  archiveError: string
  index: string
  archived: number
  truncated: boolean
  candidates: number
  checked: number
  live: number
  js: number
  params: number
  requests: number
  /** Архив не ответил: текст ошибки сканера («archive time limit», «archive answered 503»). */
  error: string
  complete: boolean
  items: WaybackItem[]
}
const WAYBACK_KINDS: WaybackKind[] = ['dump', 'archive', 'key', 'env', 'config', 'vcs', 'log', 'service', 'admin', 'api']
const WAYBACK_ORIGINS: WaybackOrigin[] = ['archive', 'cache', 'commoncrawl']

/** Этап веб-архива: только числа и проверенные строки; адреса - текст, найденные первыми. */
export function waybackView(wayback: unknown): WaybackView | null {
  const w = obj(wayback)
  if (!w) return null
  const items = (Array.isArray(w.items) ? w.items : []).slice(0, 40).flatMap((raw): WaybackItem[] => {
    const item = obj(raw)
    const url = str(item?.url).slice(0, 300)
    const kind = WAYBACK_KINDS.find((k) => k === item?.kind)
    if (!item || !url || !kind) return []
    return [{ url, kind, found: item.state === 'found' }]
  })
  return {
    host: str(w.host).slice(0, 253),
    origin: WAYBACK_ORIGINS.find((o) => o === w.origin) ?? '',
    cachedAt: str(w.cached_at).slice(0, 40),
    archiveError: str(w.archive_error).slice(0, 200),
    index: str(w.index).slice(0, 40),
    archived: num(w.archived) ?? 0,
    truncated: w.truncated === true,
    candidates: num(w.candidates) ?? 0,
    checked: num(w.checked) ?? 0,
    live: num(w.live) ?? 0,
    js: num(w.js) ?? 0,
    params: num(w.params) ?? 0,
    requests: num(w.requests) ?? 0,
    error: str(w.error).slice(0, 200),
    complete: w.complete === true,
    items: items.sort((a, b) => Number(b.found) - Number(a.found)),
  }
}

// Пути API из JS-файлов сайта (result.jsapi): сколько путей нашли в коде, что ответили; адреса - текст
export type JsapiState = 'found' | 'auth' | 'empty' | 'other'
export type JsapiItem = { url: string; state: JsapiState; status?: number }
export type JsapiView = {
  ports: number
  files: number
  paths: number
  candidates: number
  checked: number
  auth: number
  found: number
  requests: number
  complete: boolean
  items: JsapiItem[]
}
const JSAPI_STATES: JsapiState[] = ['found', 'auth', 'empty', 'other']

/** Этап путей API: числа и проверенные адреса, найденные первыми, потом закрытые входом. */
export function jsapiView(jsapi: unknown): JsapiView | null {
  const j = obj(jsapi)
  if (!j) return null
  const items = (Array.isArray(j.items) ? j.items : []).slice(0, 40).flatMap((raw): JsapiItem[] => {
    const item = obj(raw)
    const url = str(item?.url).slice(0, 300)
    const state = JSAPI_STATES.find((s) => s === item?.state)
    if (!item || !url || !state) return []
    return [{ url, state, status: num(item.status) }]
  })
  return {
    ports: num(j.ports) ?? 0,
    files: num(j.files) ?? 0,
    paths: num(j.paths) ?? 0,
    candidates: num(j.candidates) ?? 0,
    checked: num(j.checked) ?? 0,
    auth: num(j.auth) ?? 0,
    found: num(j.found) ?? 0,
    requests: num(j.requests) ?? 0,
    complete: j.complete === true,
    items: items.sort((a, b) => JSAPI_STATES.indexOf(a.state) - JSAPI_STATES.indexOf(b.state)),
  }
}

export type ScanLimits = {
  /** сервер по имени, допущенный только подтверждением владения: проверены одни веб-порты (scanner external.py) */
  webOnly: boolean
  /** адреса без маршрута от сканера (обычно IPv6 при выключенном IPv6 в сети сканера): не проверялись */
  skippedIps: string[]
  /** находки сверх предела отброшены (findings.cap/fit): сколько и каких источников */
  dropped: number
  droppedSources: string[]
  /** итог не влезал в предел размера: тексты находок сокращены (findings.fit, последний сокращенный ключ) */
  trimmed: boolean
}

/** Что скан сознательно не проверил или урезал. null - ограничений не было. */
export function scanLimits(result: unknown): ScanLimits | null {
  const r = obj(result)
  if (!r) return null
  const cut = obj(r.truncated)
  const limits: ScanLimits = {
    webOnly: r.web_only === true,
    skippedIps: strs(r.skipped_ips, 64).map((ip) => ip.slice(0, 64)),
    dropped: num(cut?.dropped) ?? 0,
    droppedSources: strs(cut?.sources, 20),
    trimmed: str(r.trimmed) !== '',
  }
  return limits.webOnly || limits.skippedIps.length > 0 || limits.dropped > 0 || limits.trimmed ? limits : null
}
