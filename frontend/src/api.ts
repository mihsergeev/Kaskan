// Клиент API. Сессия живет в httpOnly-куке, токен скрипту недоступен.
// Каждый изменяющий запрос несет X-Kaskan-Request: без него бэкенд отвечает
// 403 csrf.
import { list, shapeAsset, shapeExposure, shapeHardening, shapeSelfcheck, shapeTasks, shapeUpdates } from './apiShape'

export type Role = 'admin' | 'operator' | 'viewer'
/** Вид интерфейса (uiMode.tsx): только представление, права задает роль */
export type UiMode = 'full' | 'simple'

export type Me = {
  id: number
  username: string
  role: Role
  disabled: boolean
  totp_enabled: boolean
  created_at: string
  last_login_at: string | null
  elevated_until: string | null
  session_ip?: string
  /** нет у старого сервера - полный вид */
  ui_mode?: UiMode
}

export type User = Omit<Me, 'elevated_until' | 'session_ip'>

export type SessionRow = {
  id: number
  ip: string
  user_agent: string
  created_at: string
  last_seen_at: string
  current: boolean
}

export type AuditRow = {
  id: number
  ts: string
  username: string
  action: string
  target: string
  detail: string
  ip: string
}

/** build - сборка бэкенда (backend/app/buildinfo.py); у интерфейса своя, buildInfo.ts. */
export type Health = { status: 'ok' | 'degraded'; version: string; build?: string; db: 'ok' | 'down' }

export class ApiError extends Error {
  status: number
  code: string
  reason: string
  existingAssetId?: number
  constructor(status: number, code: string, reason = '') {
    super(code)
    this.status = status
    this.code = code
    this.reason = reason
  }
}

export const UNAUTHORIZED_EVENT = 'kaskan:unauthorized'

/** Страница панели (адрес после #) для журнала ошибок. В заголовке допустим только ASCII, а в
 *  адресе бывает кириллица из поиска: кодируем, а при сбое кодирования шлем «/». */
export function currentPage(): string {
  try {
    return encodeURI(window.location.hash.slice(1, 200) || '/').slice(0, 300)
  } catch {
    return '/'
  }
}

// Фоновые запросы несут X-Kaskan-Background: бэкенд проверяет ими сессию, но не продлевает
// ее (backend/app/sessions.py). Иначе опросы по таймеру держали открытую вкладку в панели до
// абсолютного срока сессии, и выход по бездействию не срабатывал. Помечаются опросы очереди,
// счетчика событий и сводки системы (BACKGROUND), а также любой запрос, если вкладка скрыта
// или человек ничего не делал на странице последнюю минуту: такой запрос пришел от таймера.
// Запрос по клику или вводу идет без пометки и продлевает сессию, как раньше.
const BACKGROUND: Record<string, string> = { 'X-Kaskan-Background': '1' }
const ACTIVE_MS = 60_000
let lastInput = Date.now()
if (typeof window !== 'undefined') {
  for (const e of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove'] as const) {
    window.addEventListener(e, () => { lastInput = Date.now() }, { passive: true, capture: true })
  }
}

function idleRequest(): boolean {
  return (typeof document !== 'undefined' && document.hidden) || Date.now() - lastInput > ACTIVE_MS
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, {
      ...init,
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-Kaskan-Request': '1',
        // страница, с которой запрос: попадает в журнал ошибок панели, если запрос упадет
        'X-Kaskan-Page': currentPage(),
        ...(idleRequest() ? BACKGROUND : {}),
        // заголовки в клиенте всегда передаются простым объектом
        ...(init.headers as Record<string, string> | undefined),
      },
    })
  } catch {
    throw new ApiError(0, 'network')
  }
  if (res.status === 204) return undefined as T
  const body = await res.json().catch(() => null)
  if (!res.ok) {
    const detail = body?.detail
    // detail: строка-код или {code, reason}; список - ошибка валидации полей
    let code = res.status === 422 ? 'validation' : `http_${res.status}`
    let reason = ''
    if (typeof detail === 'string') code = detail
    else if (detail && typeof detail === 'object' && !Array.isArray(detail) && typeof detail.code === 'string') {
      code = detail.code
      reason = typeof detail.reason === 'string' ? detail.reason : ''
    }
    if (res.status === 401 && code === 'unauthorized') {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    }
    const error = new ApiError(res.status, code, reason)
    if (res.status === 409 && code === 'asset_exists') {
      const id = Number(res.headers.get('X-Kaskan-Existing-Asset-Id'))
      if (Number.isSafeInteger(id) && id > 0) error.existingAssetId = id
    }
    throw error
  }
  return body as T
}

const post = <T>(path: string, body?: unknown) =>
  api<T>(path, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) })

export const health = () => api<Health>('/api/health')
export const me = () => api<Me>('/api/auth/me')
export const login = (username: string, password: string, otp: string | null) =>
  post<Me>('/api/auth/login', { username, password, otp })
export const logout = () => post<void>('/api/auth/logout')
export const elevate = (password: string, otp: string | null) =>
  post<{ elevated_until: string }>('/api/auth/elevate', { password, otp })
export const changePassword = (current_password: string, new_password: string) =>
  post<void>('/api/auth/password', { current_password, new_password })
export const listSessions = () => api<SessionRow[]>('/api/auth/sessions')
export const revokeSession = (id: number) =>
  api<void>(`/api/auth/sessions/${id}`, { method: 'DELETE' })
export const revokeOtherSessions = () => post<void>('/api/auth/sessions/revoke-others')
export const twofaSetup = () =>
  post<{ secret: string; otpauth_uri: string }>('/api/auth/2fa/setup')
export const twofaEnable = (otp: string) => post<Me>('/api/auth/2fa/enable', { otp })
export const twofaDisable = () => post<Me>('/api/auth/2fa/disable')
export const setUiMode = (ui_mode: UiMode) =>
  api<Me>('/api/auth/ui-mode', { method: 'PUT', body: JSON.stringify({ ui_mode }) })

export const listUsers = () => api<User[]>('/api/users')
export const createUser = (username: string, role: Role, password: string, ui_mode?: UiMode) =>
  post<User>('/api/users', { username, role, password, ui_mode })
export const updateUser = (id: number, patch: { role?: Role; disabled?: boolean; ui_mode?: UiMode }) =>
  api<User>(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify(patch) })
export const resetUserPassword = (id: number, password: string) =>
  post<void>(`/api/users/${id}/password`, { password })
export const resetUser2fa = (id: number) => post<User>(`/api/users/${id}/reset-2fa`)
export const deleteUser = (id: number) => api<void>(`/api/users/${id}`, { method: 'DELETE' })
/** вид интерфейса для новых пользователей (настройка панели, только админ) */
export const getUiModeDefault = () => api<{ ui_mode: UiMode }>('/api/settings/ui-mode-default')
export const putUiModeDefault = (ui_mode: UiMode) =>
  api<{ ui_mode: UiMode }>('/api/settings/ui-mode-default', { method: 'PUT', body: JSON.stringify({ ui_mode }) })

export const listAudit = (params: { limit?: number; before_id?: number; username?: string; action?: string }) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== '') q.set(k, String(v))
  }
  return api<AuditRow[]>(`/api/audit?${q}`)
}

// ================================================================ этап 1
export type AssetKind = 'site' | 'host' | 'network' | 'cluster'
export type Criticality = 'critical' | 'high' | 'medium' | 'low'
export type Profile = 'passive' | 'standard' | 'deep'
export type JobStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled'
export type JobKind = 'discovery' | 'external' | 'collect' | 'k8s'

export type Group = {
  id: number
  name: string
  description: string
  asset_count: number
  /** объектов непосредственно в группе по вкладкам списка: host, site, network, cluster, panel */
  kind_counts?: Partial<Record<string, number>>
  parent_id: number | null
  /** свое значение порога показа (null - наследует от родителя или общий порог) */
  show?: ShowValue | null
}

export type AssetGroupInput = { group_id?: number | null; group_name?: string }

export type Asset = {
  id: number
  name: string
  kind: AssetKind
  target: string
  criticality: Criticality
  group_id: number | null
  tags: string[]
  owner: string
  notes: string
  created_by: string
  created_at: string
  updated_at: string
  last_job_at: string | null
  /** допуск к активным проверкам без DNS: none - ждет разрешения администратора */
  scope_hint: 'approved' | 'rule' | 'verified' | 'none'
  scan_approved: boolean
  scan_approved_by: string
  scan_approved_at: string | null
  /** разрешена и внутренняя сеть (вместе с scan_approved) */
  allow_internal: boolean
  /** подтверждено владение (dns или http); без подтверждения - пусто */
  verified_method?: string
  verified_at?: string | null
  /** активные проверки веб-приложения (DAST): включил админ, кто и когда */
  active_tests?: boolean
  active_tests_by?: string
  active_tests_at?: string | null
  /** частный IP или подсеть; имя проверяется при запуске */
  internal: boolean
  last_job_status: JobStatus | null
  last_job_kind: JobKind | null
  last_job_profile: Profile | null
  findings: Partial<Record<Severity, number>>
  packages: Partial<Record<Priority, number>>
  /** порог показа: что видно сейчас и откуда; findings и packages уже без скрытого */
  show: AssetShow
  /** сколько открытых находок скрыто порогом или паузой */
  muted_open: number
  /** подсказка «к исправлению»: на разборе, закрыто Ubuntu/поставщиком, «к исправлению» 7 дней назад */
  vuln?: AssetVuln | null
  /** что на объекте по уже собранным данным: бейджи в списке объектов */
  facts?: AssetFacts
  /** системный объект: panel - сама панель (самопроверка), удалить и сканировать нельзя */
  system?: '' | 'panel'
}

export type AssetVuln = {
  /** открытые уязвимости пакетов на разборе (нашел один движок из нескольких), входят в свой приоритет */
  review: number
  /** закрыто решением Ubuntu, VEX или «исправлено поставщиком» */
  vendor_closed: number
  /** «к исправлению» 7 дней назад; null - объекта тогда не было */
  fix_prev: number | null
  /** задачи к исправлению (backend app/fix_tasks.py) и худший их уровень: 0 - срочно, 1 - важно; нет в ответах до 0.11.0 */
  tasks?: number
  tasks_level?: number | null
}

export type AssetFacts = {
  /** активные способы сбора: agent, ssh, once (разовый), cluster (помощник в кластере), api (доступ к API кластера) */
  collector: ('agent' | 'ssh' | 'once' | 'cluster' | 'api')[]
  /** состояние сбора: самое тревожное из действующих подключений сервера */
  collector_state?: { connection_id: number; mode: string; code: ConnState; tone: 'ok' | 'warn' | 'bad' | 'muted'; since: string | null } | null
  /** агент сервера: active - подключен, pending - команда выдана, агент еще не пришел, none - нет;
   *  '' - не сервер или объект самой панели (pages/assets/agentNeed.ts) */
  agent?: '' | 'active' | 'pending' | 'none'
  /** сборка агента сервера (backend/app/collector/agent_build.py): состояние одной строкой и отстал ли он */
  agent_update?: AgentState
  agent_outdated?: boolean
  containers: number | null
  tls_not_after: string | null
  /** имена в журналах сертификатов (сайт) */
  cert_names: number | null
  hosts_up: number | null
  pods: number | null
  /** страна по публичному адресу объекта (офлайн-таблица на сервере): ISO-код или '' */
  country?: string
  /** ОС из последнего снимка сервера: ID из os-release и полное имя */
  os_id?: string
  os_name?: string
  /** ядро сервера */
  kernel?: string
  /** открытые снаружи порты по последнему скану; null - скана портов не было */
  open_ports?: number[] | null
  /** сайт: срок регистрации домена (RDAP) */
  domain_expires_at?: string | null
  /** сайт: новые имена в журналах сертификатов за 30 дней */
  cert_names_new?: number | null
  /** сайт: какие заголовки безопасности отдала главная страница; null - нет данных */
  sec_headers?: string[] | null
  /** кластер: узлы */
  nodes?: number | null
  /** сервер: веб-порты и кто на них (контейнер или процесс) */
  web?: { port: number; name: string; origin: string }[]
  /** связь сайт - сервер: у сайта - серверы, где он работает, у сервера - его сайты */
  runs_on?: SiteLink[]
  sites?: SiteLink[]
  /** сервер: последнее сопоставление неполное из-за ошибки движка, находки не закрываются сами
   *  (backend/app/match/health.py); ожидание загрузки OSV сюда не входит */
  match_issue?: MatchIssue | null
}

/** Ошибка движка сопоставления: key - osv, grype, trivy; у образа - «образ/движок». short - суть одной строкой. */
export type MatchError = { key: string; error: string; short: string }
export type MatchIssue = {
  engines: MatchError[]
  images: MatchError[]
  /** с какого сопоставления подряд падают движки сервера (у образов - images_since) */
  since: string | null
  images_since: string | null
  matched_at: string | null
  retries: number
}

/** Другой конец связи сайт - сервер и через что работает сайт: «через caddy на 443». */
export type SiteLink = {
  id: number
  name: string
  target: string
  via: string
  port: number | null
  /** у ссылки на сайт: ближайший срок TLS */
  tls_not_after: string | null
}

/** Порог показа: all - все, medium/high/critical - не ниже уровня, pause - ничего. */
export type ShowLevel = 'all' | 'medium' | 'high' | 'critical' | 'pause'
export type ShowThreshold = Exclude<ShowLevel, 'pause'>
export type ShowSource = 'own' | 'group' | 'global'
/** Свое значение объекта или группы. until: null - пока не снимут. */
export type ShowValue = { level: ShowLevel; until: string | null; reason: string; by: string; at: string | null }
export type AssetShow = ShowValue & {
  source: ShowSource
  group_id: number | null
  group_name: string
  /** что действовало бы без своего значения объекта */
  inherited: ShowLevel
  inherited_source: Exclude<ShowSource, 'own'>
  inherited_group_name: string
  inherited_until: string | null
}
export type ShowInput = { level: ShowLevel; until: string | null; reason: string }
export type ShowSettings = { level: ShowThreshold; kev: boolean }
/** Сколько открытых находок будет видно на каждом уровне. */
export type ShowPreview = { total: number; levels: Record<ShowThreshold, number>; levels_no_kev: Record<ShowThreshold, number> | null }
export type ShowOverride = ShowValue & {
  kind: 'group' | 'asset'
  id: number
  name: string
  asset_kind: AssetKind | ''
  group_name: string
  asset_count: number
}

export type AssetInput = AssetGroupInput & {
  name: string
  kind: AssetKind
  target: string
  criticality: Criticality
  tags: string[]
  owner: string
  notes: string
}

/** Как подтвердить владение (backend schemas.VerifyInfo): TXT-запись на имени и файл .well-known с токеном. */
export type VerifyInfo = {
  token: string
  /** имя для TXT-записи; null - цель задана IP-адресом, подтверждение через DNS невозможно */
  dns_name: string | null
  /** значение TXT-записи: kaskan-verify=<токен> */
  dns_value: string
  /** адреса файла /.well-known/kaskan-verify.txt по порядку проверки */
  http_urls: string[]
}

export type ScopeCheck = {
  profile: Profile
  allowed: boolean
  reason: string
  ips: string[]
  /** как подтвердить владение; необязательное - ответ другой сборки не должен ронять карточку */
  verify?: VerifyInfo
}

export type Job = {
  id: number
  asset_id: number
  asset_name: string
  schedule_id: number | null
  kind: string
  profile: Profile
  status: JobStatus
  requested_by: string
  runner: string
  cancel_requested: boolean
  skip_window: boolean
  progress: number
  message: string
  error: string
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export type JobDetail = Job & { targets: { ips: string[] } | null; result: DiscoveryResult | null }

export type HttpInfo = {
  status?: number | null
  headers?: Record<string, string>
  title?: string
  error?: string
  tls?: {
    subject?: string
    issuer?: string
    not_before?: string
    not_after?: string
    san?: string[]
    self_signed?: boolean
    version?: string
    valid?: boolean
    error?: string
  }
}

// Сводки продуктовых проверок на порту (внешний скан): данные от объекта, выводятся только как текст
export type ScanPort = {
  port: number
  service: string
  banner?: string
  http?: HttpInfo
  bitrix?: { detected?: boolean; checked?: boolean }
  onec?: { bases?: string[]; checked?: boolean }
  edge?: { product?: string; name?: string; version?: string; admin?: boolean }[]
  // S3-совместимое хранилище на порту (MinIO, Ceph...): listing - корень отдает список
  storage?: { product?: string; listing?: boolean }
  // документация API и служебные эндпоинты (scanner apidocs.py inventory): kind openapi | graphql | actuator | debug
  apidocs?: Record<string, unknown>[]
}

/** Почта домена (scanner mail.py, result.mail): есть только у скана по имени. */
export type ScanMail = {
  mx?: string[]
  null_mx?: boolean
  spf?: number
  spf_lookups?: number
  dmarc?: { policy?: string; from?: string; inherited?: boolean }
  dkim?: { selector?: string; key?: string; revoked?: boolean; testing?: boolean; error?: string }[]
  mta_sts?: { record?: boolean; mode?: string; max_age?: number; policy?: string }
  dns_queries?: number
  dns_errors?: string[]
}

/** Продуктовая проверка внешнего скана (bitrix, onec, edge, apidocs): портов, запросов, прошла ли целиком. */
export type ScanProductRun = { ports?: number; requests?: number; complete?: boolean }

export type DiscoveryResult = {
  profile: Profile
  dns: Record<string, string[]>
  ptr: Record<string, string[]>
  hosts: { ip: string; open_ports: ScanPort[] }[]
  summary?: { hosts_up: number | null; open_ports: number | null }
  // сравнение с прошлым успешным сканом того же вида (этап 8)
  port_diff?: { opened: [string, number][]; closed: [string, number][] }
  // внешний скан (этап 2)
  subdomains?: string[]
  tls?: Record<string, { grade: string }>
  coverage?: string[]
  errors?: string[]
  tools?: Record<string, string>
  findings_stats?: { new?: number; updated?: number; reopened?: number; fixed?: number; invalid?: number; skipped?: number }
  // ограничения скана (scanner external.py, discovery.py, findings.py): только веб-порты, адреса без маршрута,
  // отброшенные сверх предела находки, сокращенные тексты находок
  web_only?: boolean
  skipped_ips?: string[]
  truncated?: { dropped?: number; sources?: string[]; why?: string }
  trimmed?: string
  // активные проверки веб-приложения (DAST): есть, только если они были включены в задаче
  active?: { pages?: number; urls?: number; fuzzed?: number; skipped?: string[]; error?: string }
  // как проверяли (внешний скан): секунды по этапам, отбор шаблонов Nuclei, почта, продуктовые проверки
  timings?: Record<string, number>
  nuclei_http?: {
    selection?: boolean
    reason?: string
    probes?: number
    runs?: { targets?: number; skipped?: string[]; templates?: number; requests?: number; total?: number }[]
  }
  mail?: ScanMail
  bitrix?: ScanProductRun
  onec?: ScanProductRun
  edge?: ScanProductRun
  // облачные хранилища из ссылок сайта: проверенные бакеты (адрес, провайдер, ответ), прошла ли проверка целиком
  storage?: {
    found?: number
    checked?: number
    requests?: number
    complete?: boolean
    items?: { url?: string; provider?: string; state?: string; keys?: number; code?: string }[]
  }
  apidocs?: ScanProductRun
  // старые адреса сайта из веб-архива (scanner wayback.py Stage.info): числа, адреса из архива - недоверенный текст
  wayback?: {
    host?: string
    origin?: string
    cached_at?: string
    archive_error?: string
    index?: string
    archived?: number
    rows?: number
    truncated?: boolean
    seconds?: number
    candidates?: number
    checked?: number
    live?: number
    js?: number
    params?: number
    requests?: number
    error?: string
    complete?: boolean
    items?: { url?: string; kind?: string; state?: string; status?: number | null }[]
  }
  // пути API из JS-файлов сайта (scanner jsapi.py Stage.info): числа, адреса - недоверенный текст
  jsapi?: {
    ports?: number
    files?: number
    paths?: number
    candidates?: number
    checked?: number
    auth?: number
    found?: number
    requests?: number
    complete?: boolean
    items?: { url?: string; state?: string; status?: number | null }[]
  }
}

/** parallel - сколько задач сканер выполняет одновременно (настройка панели) */
export type QueueState = { paused: boolean; queued: number; running: number; parallel: number }

export type Schedule = {
  id: number
  asset_id: number
  asset_name: string
  kind: string
  profile: Profile
  interval_minutes: number
  enabled: boolean
  next_run_at: string
  last_run_at: string | null
  last_status: string
  created_by: string
}

export type ScopeRule = { id: number; kind: 'cidr' | 'domain'; value: string; note: string; created_by: string; created_at: string }

const patch = <T>(path: string, body: unknown) => api<T>(path, { method: 'PATCH', body: JSON.stringify(body) })
const del = (path: string) => api<void>(path, { method: 'DELETE' })

export const listGroups = () => api<Group[]>('/api/groups')
export const createGroup = (name: string, parentId: number | null = null) => post<Group>('/api/groups', { name, parent_id: parentId })
export const moveGroup = (id: number, parentId: number | null) => patch<Group>(`/api/groups/${id}`, { parent_id: parentId })
export const deleteGroup = (id: number) => del(`/api/groups/${id}`)

export const listAssets = (params: { q?: string; kind?: string; group_id?: number; ungrouped?: boolean; tag?: string } = {}) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v))
  return api<Asset[]>(`/api/assets?${q}`).then((rows) => list(rows).map(shapeAsset))
}
export const getAsset = (id: number) => api<Asset>(`/api/assets/${id}`).then(shapeAsset)

/** Самопроверка: SBOM компонентов панели и связанные объекты (сервер и адрес панели). */
export type SelfcheckComponent = {
  name: string
  services: string[]
  /** build - запечен в образ бэкенда, fetch - у nginx, push - присылает сканер, db, runtime - сборки коллектора */
  source: string
  status: 'ok' | 'missing'
  packages: number
  generated_at: string
  received_at: string
  checked_at: string
  error: string
}
export type SelfcheckLinked = { id: number; name: string; target: string }
export type Selfcheck = {
  enabled: boolean
  asset_id: number | null
  version: string
  snapshot_at: string | null
  matched_at: string | null
  pending: boolean
  error: string
  components: SelfcheckComponent[]
  host: SelfcheckLinked | null
  site: SelfcheckLinked | null
  panel_url: string
}
export const getSelfcheck = () => api<Selfcheck>('/api/selfcheck').then(shapeSelfcheck)
export const runSelfcheck = () => post<Selfcheck>('/api/selfcheck/run').then(shapeSelfcheck)
export const linkSelfcheck = (kind: 'host' | 'site', name: string) =>
  post<{ asset_id: number; created: boolean }>(`/api/selfcheck/${kind}`, { url: window.location.origin, name })
export const createAsset = (body: AssetInput & { allow_internal?: boolean }) => post<Asset>('/api/assets', body)
export const updateAsset = (id: number, body: Partial<AssetInput> & { clear_group?: boolean; allow_internal?: boolean }) =>
  patch<Asset>(`/api/assets/${id}`, body)
/** Разрешить активные проверки объекта (только админ); allow_internal - и внутреннюю сеть. */
export const approveScans = (id: number, allowInternal: boolean) =>
  post<Asset>(`/api/assets/${id}/scan-approval`, { allow_internal: allowInternal })
export const revokeScans = (id: number) => api<Asset>(`/api/assets/${id}/scan-approval`, { method: 'DELETE' })
/** Включить или выключить активные проверки веб-приложения (DAST, только админ, сайт и сервер). */
export const setActiveTests = (id: number, enabled: boolean) =>
  post<Asset>(`/api/assets/${id}/active-tests`, { enabled }).then(shapeAsset)
export type TargetCheck = { target: string; internal: boolean; forbidden: boolean; error: string }
/** Какие цели во внутренней сети (имя - по свежему DNS). Только админ, до 200 за раз. */
export const checkTargets = (items: { kind: AssetKind; target: string }[]) =>
  post<{ items: TargetCheck[] }>('/api/assets/target-check', { items }).then((r) => r.items)
export const deleteAsset = (id: number) => del(`/api/assets/${id}`)
/** Массово: удалить или перенести в группу (null - «Без группы»). Все или ничего. */
export const bulkAssets = (ids: number[], action: 'delete' | 'move', groupId: number | null = null) =>
  post<{ affected: number }>('/api/assets/bulk', action === 'move' ? { ids, action, group_id: groupId } : { ids, action })
export const setAssetShow = (id: number, body: ShowInput) =>
  api<Asset>(`/api/assets/${id}/show`, { method: 'PUT', body: JSON.stringify(body) })
export const clearAssetShow = (id: number) => api<Asset>(`/api/assets/${id}/show`, { method: 'DELETE' })
export const assetShowPreview = (id: number) => api<ShowPreview>(`/api/assets/${id}/show/preview`)
export const setGroupShow = (id: number, body: ShowInput) =>
  api<Group>(`/api/groups/${id}/show`, { method: 'PUT', body: JSON.stringify(body) })
export const clearGroupShow = (id: number) => api<Group>(`/api/groups/${id}/show`, { method: 'DELETE' })
export const groupShowPreview = (id: number) => api<ShowPreview>(`/api/groups/${id}/show/preview`)
export const getShowSettings = () => api<ShowSettings>('/api/show-settings')
export const saveShowSettings = (body: ShowSettings) =>
  api<ShowSettings>('/api/show-settings', { method: 'PUT', body: JSON.stringify(body) })
export const showSettingsPreview = () => api<ShowPreview>('/api/show-settings/preview')
export const listShowOverrides = () => api<ShowOverride[]>('/api/show-overrides')
export const checkScope = (id: number, profile: Profile = 'standard') =>
  api<ScopeCheck>(`/api/assets/${id}/scope?profile=${profile}`)
/** Подтвердить владение: панель ищет токен в TXT-записи (dns) или в файле .well-known (http). Оператор и админ. */
export const verifyAsset = (id: number, method: 'dns' | 'http') =>
  post<Asset>(`/api/assets/${id}/verify`, { method }).then(shapeAsset)

/** runNow - глубокий скан сразу, не дожидаясь ночного окна (только админ) */
export const runJob = (assetId: number, profile: Profile, kind: JobKind = 'external', runNow = false) =>
  post<Job>(`/api/assets/${assetId}/jobs`, runNow ? { kind, profile, run_now: true } : { kind, profile })
export const listJobs = (params: { asset_id?: number; status?: string; limit?: number } = {}) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v))
  return api<Job[]>(`/api/jobs?${q}`)
}
export const getJob = (id: number) => api<JobDetail>(`/api/jobs/${id}`)
export const cancelJob = (id: number) => post<Job>(`/api/jobs/${id}/cancel`)
export const runJobNow = (id: number) => post<Job>(`/api/jobs/${id}/run-now`)
export const queueState = () => api<QueueState>('/api/jobs/state', { headers: BACKGROUND })
export const stopAll = () => post<QueueState>('/api/jobs/stop-all')
export const resumeScans = () => post<QueueState>('/api/jobs/resume')

export const listSchedules = (assetId?: number) =>
  api<Schedule[]>(`/api/schedules${assetId ? `?asset_id=${assetId}` : ''}`)
export const createSchedule = (asset_id: number, profile: Profile, interval_minutes: number, kind: JobKind = 'external') =>
  post<Schedule>('/api/schedules', { asset_id, kind, profile, interval_minutes })
export const updateSchedule = (id: number, body: { enabled?: boolean; profile?: Profile; interval_minutes?: number }) =>
  patch<Schedule>(`/api/schedules/${id}`, body)
export const deleteSchedule = (id: number) => del(`/api/schedules/${id}`)

/** Предложение внешних проверок по расписанию после первого отчета агента (app/schedule_hint.py). */
export type ScheduleHintItem = { kind: string; profile: Profile; interval_minutes: number; next_run_at: string; exists: boolean }
export type ScheduleHint = {
  show: boolean
  /** почему не показывается: dismissed, has_schedules, no_agent, not_host */
  why: string
  active_allowed: boolean
  /** почему активные проверки не разрешены (код отказа области) */
  active_reason: string
  /** ночное окно UTC, в котором разбросаны запуски */
  window: string
  items: ScheduleHintItem[]
}
export const getScheduleHint = (assetId: number) => api<ScheduleHint>(`/api/assets/${assetId}/schedules/recommended`)
export const applyScheduleHint = (assetId: number) => post<Schedule[]>(`/api/assets/${assetId}/schedules/recommended`)
export const dismissScheduleHint = (assetId: number) =>
  post<ScheduleHint>(`/api/assets/${assetId}/schedules/recommended/dismiss`)

export const listScopeRules = () => api<ScopeRule[]>('/api/scope-rules')
export const createScopeRule = (kind: 'cidr' | 'domain', value: string, note: string) =>
  post<ScopeRule>('/api/scope-rules', { kind, value, note })
export const deleteScopeRule = (id: number) => del(`/api/scope-rules/${id}`)

// ================================================================ этап 2
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingStatus = 'open' | 'fixed' | 'accepted' | 'false_positive' | 'not_affected'

export type Finding = {
  id: number
  asset_id: number
  asset_name: string
  source: string
  rule_id: string
  title: string
  severity: Severity
  status: FindingStatus
  location: string
  cves: string[]
  cvss: number | null
  first_seen_at: string
  last_seen_at: string
  fixed_at: string | null
  accepted_until: string | null
  // уязвимости пакетов (source = "pkg")
  priority: Priority | ''
  due_at: string | null
  package: string
  package_version: string
  fix_version: string
  engines: string[]
  needs_review: boolean
  exposed: boolean
  // скрыта порогом показа или паузой объекта (приходит в списке с muted=true)
  muted?: boolean
  // общая служба (backend/app/shared_place.py, только в списке): та же открытая находка того же места
  // IP:порт еще у shared_count объектов, первые по имени - shared_assets; shared_key - общий ключ строк
  shared_key?: string
  shared_count?: number
  shared_assets?: { id: number; name: string }[]
}

// та же проблема на другом объекте (backend/app/shared_place.related): place - та же находка того же
// места IP:порт, host - та же CVE на сервере, где работает сайт, site - та же CVE на сайте этого сервера
export type RelatedFinding = {
  id: number
  asset_id: number
  asset_name: string
  asset_kind: string
  status: FindingStatus
  severity: Severity
  title: string
  location: string
  why: 'place' | 'host' | 'site'
}

export type Priority = 'P1' | 'P2' | 'P3' | 'P4'

export type FindingDetail = Finding & {
  evidence: string
  description: string
  remediation: string
  references: string[]
  last_job_id: number | null
  status_note: string
  status_by: string
  // основание решения Ubuntu (копии компонента и статус Canonical); null - решения нет
  basis?: UbuntuBasis | null
  // пакет языка: пути копий из SBOM (у открытой находки с решением Ubuntu - только уязвимые)
  paths?: string[]
  // те же копии подробно: deb-владелец, целостность пакета, SHA-256 файла, у go-module - сборка бинарника
  copies?: FindingCopy[]
  // смягчение настройкой для CVE Kubernetes без исправления (backend/app/k8s_mitigation.py): справка
  mitigation?: K8sMitigation | null
  // решение оператора «исправлено поставщиком»; null - решения нет
  decision?: VendorDecision | null
  // другие открытые уязвимости того же пакета на объекте
  same_package_open?: number
  // та же проблема на других объектах
  related?: RelatedFinding[]
  events: { ts: string; kind: string; username: string; note: string; job_id: number | null }[]
  vulns: VulnBrief[]
}

// сборка Go-бинарника из его ELF (backend/app/provenance.go_view): самоотчет агента
export type GoBuildView = {
  path?: string
  sha256?: string
  module?: string
  package?: string
  version?: string
  go_version?: string
  vcs?: string
  revision?: string
  time?: string
  modified?: boolean
  dirty: boolean
  pseudo?: boolean
  self: boolean
  tag?: string
  notes?: string[]
  // тег выпуска по ревизии из proxy.golang.org (backend/app/go_tags.py): справка, находку не закрывает
  rev?: GoRevisionView
}

// pending - запрос в очереди; tag - коммит помечен тегом version; untagged - тега нет;
// unknown - прокси не знает ревизию; error - сбой запроса; off - запрос выключен (KASKAN_GOPROXY=off или
// источник go_tags выключен), в очередь не ставили. affected - по диапазонам бюллетеня
export type GoRevisionView = {
  status: 'pending' | 'tag' | 'untagged' | 'unknown' | 'error' | 'off'
  // ревизия запроса (первые 12 знаков): vcs.revision или хэш из псевдоверсии
  revision?: string
  version?: string
  ref?: string
  error?: string
  checked_at?: string
  affected?: boolean
  advisories?: string[]
  fixed?: string[]
}

// feature gate, который защищает от CVE Kubernetes без исправления кода. verdict: locked - закреплен в
// нужном положении с locked_since; default - нужное положение по умолчанию, флагом можно изменить;
// before - защиты по умолчанию нет; dirty - сборка из измененных исходников; unknown - версия не разобрана;
// other_component - версия найдена в другом компоненте (по имени бинарника), gate работает в gate_components.
// applies: true - копия в нужном компоненте, false - все копии не там, null - компонент не определить
export type K8sMitigation = {
  cve: string
  gate: string
  protective: boolean
  version: string
  default_since: string
  locked_since: string
  verdict: 'locked' | 'default' | 'before' | 'dirty' | 'unknown' | 'other_component'
  gate_components?: string[]
  components?: string[]
  applies?: boolean | null
  paths?: string[]
  needs_review?: boolean
}

// копия пакета языка на сервере; integrity: ok | changed | unknown, нет поля - не проверялась
export type FindingCopy = {
  path: string
  package?: string
  version?: string
  integrity?: string
  sha256?: string
  changed?: string[]
  changed_count?: number
  go?: GoBuildView
}

export type UbuntuCopy = {
  path?: string
  package?: string
  version?: string
  source?: string
  source_version?: string
  verdict: 'fixed' | 'not_affected' | 'meta' | 'vulnerable' | 'pending' | 'unknown'
  fixed?: string
  status?: string
  advisory?: string
  reason?: string
  target?: string
  via?: UbuntuCopy[]
  integrity?: string
}

export type UbuntuBasis = {
  v: number
  resolved: boolean
  kind: string
  release: string
  cve: string
  alias?: string
  url?: string
  note?: string
  copies: UbuntuCopy[]
  open_paths?: string[]
}

// копия компонента, к сборке которой привязано решение: путь и deb-владелец (пакет языка)
// или бинарный пакет ОС и его версия
// или путь и SHA-256 файла (копия без deb-владельца); integrity - целостность пакета на момент решения
export type VendorCopy = { path?: string; package?: string; version?: string; sha256?: string; integrity?: string }

export type VendorDecision = {
  v: number
  kind: 'vendor_fix'
  reason: string
  url?: string
  artifact?: string
  copies: VendorCopy[]
  // оператор явно отметил, что файлы пакета копии отличаются от пакета
  accept_changed?: boolean
  by: string
  at: string
}

export type FindingSummary = {
  open: Record<Severity, number>
  accepted: number
  false_positive: number
  fixed_30d: number
  // не затронуто: VEX компонентов самой панели и решения Ubuntu
  not_affected: number
  packages: Partial<Record<Priority, number>>
  packages_overdue: number
  packages_review: number
  // открытые находки, скрытые порогом показа или паузой (в счетчики выше не входят)
  muted: number
}

export type FindingQuery = {
  status?: string
  severity?: string
  asset_id?: number
  source?: string
  exclude_source?: string
  kind?: 'findings' | 'packages'
  priority?: string
  needs_review?: boolean
  overdue?: boolean
  sort?: 'severity' | 'priority'
  q?: string
  muted?: boolean
  limit?: number
  offset?: number
}

export const listFindings = (params: FindingQuery = {}) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v))
  return api<Finding[]>(`/api/findings?${q}`)
}
export const findingSummary = (assetId?: number) =>
  api<FindingSummary>(`/api/findings/summary${assetId ? `?asset_id=${assetId}` : ''}`)
export const getFinding = (id: number) => api<FindingDetail>(`/api/findings/${id}`)
export const setFindingStatus = (id: number, status: 'open' | 'accepted' | 'false_positive', note: string,
  accepted_until: string | null) => post<FindingDetail>(`/api/findings/${id}/status`, { status, note, accepted_until })
export const setVendorFix = (id: number, body: {
  reason: string; url: string; artifact: string; same_package: boolean; accept_changed: boolean
}) =>
  post<{ applied: number; finding: FindingDetail }>(`/api/findings/${id}/vendor-fix`, body)

// ================================================================ этап 3
export type Vuln = {
  id: string
  state: string
  published: string | null
  title: string
  description: string
  cvss_score: number | null
  cvss_version: string
  severity: string
  kev: boolean
  epss: number | null
  epss_percentile: number | null
  exploit_count: number
  first_seen_at: string
}

export type Exploit = { source: string; id: string; name?: string; url?: string; verified?: boolean; rank?: number | null }

export type VulnDetail = Vuln & {
  modified: string | null
  cvss_vector: string
  cvss_source: string
  cwes: string[]
  references: string[]
  affected: { vendor: string; product: string; versions: string[] }[]
  assigner: string
  nvd_status: string
  kev_added: string | null
  kev_due: string | null
  kev_ransomware: boolean
  kev_name: string
  exploits: Exploit[]
  sources: string[]
  osv: { id: string; ecosystem: string; packages: string[]; affected: { package: string; ecosystem: string; fixed: string[] }[]; summary: string; modified: string | null }[]
  assets: { finding_id: number; asset_id: number; asset_name: string; status: string; location: string; muted: boolean }[]
  /** находки с этой CVE, скрытые порогом показа или паузой (в assets не входят) */
  muted: number
}

export type VulnStats = { total: number; kev: number; with_exploits: number; critical: number; new_24h: number; in_use: number }

export type VulnBrief = { id: string; cvss_score: number | null; severity: string; kev: boolean; epss: number | null; exploit_count: number }

export type Feed = {
  name: string
  enabled: boolean
  status: string
  last_run_at: string | null
  last_success_at: string | null
  last_error: string
  last_items: number
  duration_ms: number
  next_run_at: string | null
  interval_minutes: number
  /** сырой курсор источника - для подсказки; разобранные из него дата данных и версия */
  cursor: string
  /** «YYYY-MM-DD», если у источника только день, иначе ISO-время */
  data_date: string
  version: string
  /** всего в базе: записей или, при total_bytes, байт (базы Trivy и Grype); null - еще не считали */
  total: number | null
  total_bytes: boolean
  /** last_items - только изменения за проход (CVE List, NVD, OSV), а не весь каталог */
  delta: boolean
}

export const listVulns = (
  params: { q?: string; kev?: boolean; exploit?: boolean; in_use?: boolean; severity?: string; period?: string; sort?: string; limit?: number; offset?: number } = {},
  signal?: AbortSignal,
) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '' && v !== false) q.set(k, String(v))
  return api<Vuln[]>(`/api/vulns?${q}`, { signal })
}
export const vulnStats = (signal?: AbortSignal) => api<VulnStats>('/api/vulns/stats', { signal })
export const getVuln = (id: string) => api<VulnDetail>(`/api/vulns/${encodeURIComponent(id)}`)
export const listFeeds = () => api<Feed[]>('/api/feeds')
export const runFeed = (name: string) => post<void>(`/api/feeds/${encodeURIComponent(name)}/run`)
export const setFeedEnabled = (name: string, enabled: boolean) =>
  patch<Feed>(`/api/feeds/${encodeURIComponent(name)}`, { enabled })

// ================================================================ этап 4: коллектор
export type ConnectionMode = 'ssh' | 'agent' | 'once'
/** способ подключения вместе с помощником в кластере (только у объекта «Кластер») */
export type AnyConnectionMode = ConnectionMode | 'cluster'
export type ConnectionStatus = 'pending' | 'active' | 'done' | 'expired' | 'revoked'

export type HostConnection = {
  id: number
  asset_id: number
  mode: AnyConnectionMode
  status: ConnectionStatus
  hostname: string
  remote_ip: string
  agent_version: string
  ssh_user: string
  ssh_port: number
  ssh_from: string
  source_ips: string
  host_keys: string[]
  ttl_minutes: number | null
  expires_at: string | null
  interval_minutes: number
  collect_requested_at: string | null
  last_seen_at: string | null
  last_report_at: string | null
  last_error: string
  installed_at: string | null
  created_by: string
  created_at: string
  enroll_expires_at: string | null
  uninstall_command: string
  /** помощник в кластере: команда обновления (новый под берет свежую подписанную сборку) */
  restart_command?: string
  /** вычисляемое состояние (backend/app/collector/status.py) */
  state: ConnState
  state_tone: 'ok' | 'warn' | 'bad' | 'muted'
  state_since: string | null
  /** когда агент получил команду собирать */
  collect_started_at: string | null
  /** когда ждать следующий опрос агента */
  next_poll_at: string | null
  poll_seconds: number
  /** самообновление включено в /etc/kaskan/agent.conf; null - агент не сообщает */
  auto_update: boolean | null
  /** версия подписанных сборок панели, если она новее коллектора на сервере */
  available_version: string
  /** итог последней попытки самообновления: ok, rolled_back, failed, pending или пусто */
  update_status: '' | 'ok' | 'rolled_back' | 'failed' | 'pending'
  update_version: string
  update_from: string
  update_at: string | null
  update_error: string
  /** сборка агента: SHA-256 бинарника, архитектура, дата выпуска сборки, последняя проверка таймером */
  build?: string
  arch?: string
  build_released?: string | null
  update_checked?: string | null
  /** последняя ли сборка (backend/app/collector/agent_build.py) и что показать одной строкой */
  build_state?: AgentBuildState
  agent_state?: AgentState
  /** что раздает панель, если агент отстал: первые 12 знаков SHA-256 и дата выпуска */
  available_build?: string
  available_released?: string
}

/** Сборка агента: latest - последняя, build - доступна новая сборка той же версии, version - новая
 *  версия, unknown - агент не сообщает сборку; '' - не агент или панель не раздает сборки. */
export type AgentBuildState = '' | 'latest' | 'build' | 'version' | 'unknown'
/** Что показать про обновление агента: сборка или, важнее, откат, нет таймера, выключено владельцем. */
export type AgentState = AgentBuildState | 'rolled_back' | 'no_timer' | 'disabled' | 'manual'

/** Состояние подключения: агент - online, late, collecting, no_report, interrupted, silent, error;
 * SSH - ok, requested, error, stale; установка - pending, not_installed; разовый - done; off - отключено. */
export type ConnState = 'online' | 'late' | 'collecting' | 'no_report' | 'interrupted' | 'silent' | 'error' | 'ok' | 'requested'
  | 'stale' | 'pending' | 'not_installed' | 'done' | 'off'

// command - быстрый способ (скрипт с панели), verified_command - установщик из релиза на GitHub
export type ConnectionCreated = {
  connection: HostConnection
  token: string
  command: string
  verified_command?: string
  /** быстрый способ без токена в команде: shell спрашивает токен без эха, в историю попадает только команда;
   *  пусто - старая панель или помощник в кластере */
  prompt_command?: string
  /** проверенный способ без токена в команде: токен спрашивается после сверки SHA256SUMS; пусто - старая панель */
  verified_prompt_command?: string
  /** установка агента Windows одной командой PowerShell для всех версий, токен внутри; пусто - на панели нет
   *  сборки для Windows (и у режимов, кроме agent) */
  windows_command?: string
  expires_at: string
  /** помощник в кластере: манифест для kubectl apply (command - он же через heredoc) */
  manifest?: string
}

export type ConnectionInput = {
  mode: AnyConnectionMode
  panel_url: string
  ttl_minutes?: number | null
  ssh_port?: number
  // не передан - панель подставит адреса из настроек коллектора
  ssh_from?: string
  interval_minutes?: number
  source_ips?: string
}

export type CollectorInfo = {
  available: boolean
  error: string
  version: string
  released: string
  fingerprint: string
  ssh_public_key: string
  poll_seconds: number
  enroll_minutes: number
  ip_check?: boolean
  // адреса, с которых панель ходит по SSH: from= по умолчанию; пусто - не заданы
  ssh_from?: string
  // отпечатки ключей подписи из релиза; ключ этой панели - один из них
  release_fingerprints?: string[]
  key_published?: boolean
  release_version?: string
  release_url?: string
  // сборка для Windows Server 2008 R2 SP1 - 2012 R2: версия и SHA-256 exe; пусто - сборки нет
  legacy_version?: string
  legacy_sha256?: string
}

export type SnapshotMeta = {
  id: number
  asset_id: number
  connection_id: number | null
  job_id: number | null
  mode: string
  collected_at: string
  received_at: string
  agent_version: string
  hostname: string
  os_id: string
  os_version: string
  package_count: number
  sbom_components: number
  size_bytes: number
  has_sbom: boolean
}

export type HostAccount = { name: string; uid: number; shell: string; login: boolean; password: string }
export type HostListener = { proto: string; address: string; port: number; pid: number; process: string; user: string }
export type HostKey = { user: string; file: string; type: string; fingerprint: string; comment: string; options: string[] }

export type HostReport = {
  schema: number
  agent: { version: string; mode: string; euid: number }
  collected_at: string
  duration_ms: number
  host: {
    hostname: string
    os: { id: string; version_id: string; pretty_name: string; version_codename: string }
    kernel: { release: string; version: string; installed: string[]; livepatch: boolean }
    arch: string
    uptime_s: number
    virtualization: string
    cpu: { model: string; cores: number; microcode: string }
    cpu_vulnerabilities: Record<string, string>
    reboot_required: boolean
    reboot_packages: string[]
    apparmor: string
    selinux: string
    sysctl: Record<string, string>
    mounts: { path: string; fstype: string; options: string }[]
    memory_total_mb: number
    timezone: string
    auto_updates: string
    package_managers: string[]
    /** узел Kubernetes: k0s, k3s, rke2, microk8s, kubeadm, kubelet; нет - не узел */
    kubernetes?: string
    /** адреса интерфейсов (новые агенты) */
    addresses?: string[]
  }
  listening: HostListener[]
  services: string[]
  ssh: { present: boolean; version: string; config: Record<string, string>; error: string }
  users: {
    accounts: HostAccount[]
    uid0: string[]
    empty_password: string[]
    sudo_nopasswd: { file: string; rule: string }[]
    privileged_groups: Record<string, string[]>
    authorized_keys: HostKey[]
  }
  firewall: { active: boolean; backend: string; input_policy: string; rules: number; ufw: string; firewalld: string }
  docker: HostDocker
  sbom_stats: { format: string; components: number; by_type: Record<string, number>; duration_ms: number; error: string; skipped?: string[] } | null
  errors: string[]
  /** агент Windows (host.os.id = windows); у Linux - нет */
  windows?: HostWindows | null
}

/** Сведения Windows из отчета агента. security: true, false, unknown или число строкой. */
export type HostWindows = {
  edition_id: string
  /** ProductName из реестра как есть (на Windows 11 - «Windows 10 Pro»); показывается pretty_name */
  product_name_raw?: string
  installation_type: string
  display_version: string
  build: number
  ubr: number
  /** «10.0» или «6.1» - «6.3» (Server 2008 R2 - 2012 R2); нет в отчетах агента до этой версии */
  version?: string
  /** версия ntoskrnl.exe у Windows 6.x, где нет UBR */
  kernel_build?: string
  hotfixes: { id: string; installed_on: string }[]
  last_update_at: string
  features: string[]
  security: Record<string, string>
  /** продукты Microsoft поверх ОС (Exchange, SQL Server, .NET, Office); нет у агентов до сбора продуктов */
  products?: MSProduct[] | null
}

/** Продукт Microsoft из отчета агента; error - найден, но версия не прочитана (не собрано) */
export type MSProduct = {
  kind: string
  name: string
  version: string
  base: string
  instance: string
  edition: string
  arch: string
  source: string
  error: string
}

export type DockerDaemon = {
  storage_driver: string
  cgroup_version: string
  security_options: string[]
  live_restore: boolean
  rootless: boolean
  userns_remap: boolean
  insecure_registries: string[]
  tcp_hosts: string[]
  tls_verify: boolean
  iptables: boolean
  no_new_privileges: boolean
  icc: boolean
  swarm: string
}

export type DockerContainer = {
  id: string
  name: string
  image: string
  image_id: string
  state: string
  privileged: boolean
  cap_add: string[]
  network_mode: string
  pid_mode: string
  user: string
  readonly_rootfs: boolean
  security_opt: string[]
  devices: string[]
  mounts: { type: string; source: string; destination: string; rw: boolean }[]
  ports: { host_ip: string; host_port: number; container_port: number; proto: string }[]
  restart: string
  compose_project: string
}

export type DockerImage = {
  image_id: string
  image: string
  containers: string[]
  // queued - SBOM отложен агентом до следующих сборов (предел за сбор): не сбой, error - пояснение
  stats: { components: number; by_type: Record<string, number>; duration_ms: number; error: string; queued?: boolean } | null
  // агент не строил SBOM: панель уже знала свежий SBOM образа; sbom_at - когда он собран
  sbom_cached?: boolean
  sbom_at?: string | null
  // containerd - образ контейнеров Kubernetes (containers - namespace/pod/container), иначе Docker
  runtime?: string
}

export type HostDocker = {
  present: boolean
  version: string
  daemon?: DockerDaemon | null
  containers?: DockerContainer[]
  images?: DockerImage[]
}

export type HostState = { snapshot: SnapshotMeta; report: HostReport }

export type HostPackage = {
  origin: string
  type: string
  name: string
  version: string
  arch: string
  source: string
  source_version: string
  purl: string
  location: string
}

export type PackagePage = { total: number; items: HostPackage[]; types: Record<string, number> }

export const collectorInfo = () => api<CollectorInfo>('/api/collector/info')
export const setCollectorSshFrom = (ssh_from: string) =>
  api<{ ssh_from: string }>('/api/collector/ssh-from', { method: 'PUT', body: JSON.stringify({ ssh_from }) })
export const listConnections = (assetId: number, signal?: AbortSignal) =>
  api<HostConnection[]>(`/api/assets/${assetId}/connections`, { signal })
export const createConnection = (assetId: number, body: ConnectionInput) =>
  post<ConnectionCreated>(`/api/assets/${assetId}/connections`, body)
export const reissueToken = (id: number, panel_url: string) =>
  post<ConnectionCreated>(`/api/connections/${id}/token`, { panel_url })
export const collectNow = (id: number) => post<HostConnection>(`/api/connections/${id}/collect`)
export const setConnectionSources = (id: number, source_ips: string) =>
  api<HostConnection>(`/api/connections/${id}/sources`, { method: 'PUT', body: JSON.stringify({ source_ips }) })
export const updateConnection = (id: number, interval_minutes: number) =>
  patch<HostConnection>(`/api/connections/${id}`, { interval_minutes })
export const deleteConnection = (id: number) => api<HostConnection>(`/api/connections/${id}`, { method: 'DELETE' })

/** Узел проверки (Настройки -> Узлы проверки): kaskan-agent probe на чужом адресе. */
export type ProbeNode = {
  id: number
  name: string
  status: 'pending' | 'active'
  state: 'pending' | 'not_installed' | 'online' | 'checking' | 'late' | 'silent' | 'error'
  state_tone: 'ok' | 'warn' | 'bad' | 'muted'
  remote_ip: string
  hostname: string
  version: string
  build: string
  arch: string
  released: string | null
  build_state: string
  agent_state: string
  available_version: string
  auto_update: boolean | null
  update_status: string
  update_error: string
  last_seen_at: string | null
  last_report_at: string | null
  last_error: string
  installed_at: string | null
  created_by: string
  created_at: string
  enroll_expires_at: string | null
  servers: number
  open_ports: number
  uninstall_command: string
}
export type ProbeNodes = {
  nodes: ProbeNode[]
  interval_hours: number
  poll_seconds: number
  enroll_minutes: number
  available: boolean
  error: string
}
export type ProbeNodeCreated = { node: ProbeNode; token: string; command: string; verified_command: string; expires_at: string }
export const probeNodes = () =>
  api<ProbeNodes>(`/api/probe-nodes?panel_url=${encodeURIComponent(window.location.origin)}`)
export const createProbeNode = (name: string) =>
  post<ProbeNodeCreated>('/api/probe-nodes', { name, panel_url: window.location.origin })
export const reissueProbeToken = (id: number) =>
  post<ProbeNodeCreated>(`/api/probe-nodes/${id}/token`, { panel_url: window.location.origin })
export const deleteProbeNode = (id: number) => api<void>(`/api/probe-nodes/${id}`, { method: 'DELETE' })
export const setProbeInterval = (interval_hours: number) =>
  api<{ interval_hours: number }>('/api/probe-nodes/settings', { method: 'PUT', body: JSON.stringify({ interval_hours }) })
export const hostState = (assetId: number) => api<HostState | null>(`/api/assets/${assetId}/host`)
export const listSnapshots = (assetId: number) => api<SnapshotMeta[]>(`/api/assets/${assetId}/snapshots`)
export const listPackages = (assetId: number, params: { q?: string; type?: string; limit?: number; offset?: number } = {}) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v))
  return api<PackagePage>(`/api/assets/${assetId}/packages?${q}`)
}
export const sbomUrl = (snapshotId: number) => `/api/snapshots/${snapshotId}/sbom`
export const uploadReport = (assetId: number, file: Blob) =>
  api<{ accepted: boolean; snapshot_id: number; packages: number }>(`/api/assets/${assetId}/report`, {
    method: 'POST',
    body: file,
    headers: { 'Content-Type': 'application/gzip' },
  })

// ================================================================ этап 5: сопоставление
export type MatchState = {
  matched_at: string | null
  snapshot_id: number | null
  duration_ms: number
  engines: Record<string, number>
  errors: Record<string, string>
  needs_review: number
  trivy_db: string
  grype_db: string
  pending: boolean
  /** ключи errors, которые не сбой, а ожидание: нет SBOM, выпуск ОС еще грузится в OSV */
  waiting?: string[]
  /** сопоставление неполное: с какого момента подряд падают движки сервера */
  failing_since?: string | null
  /** находки сверх предела: самые несрочные не записаны и не закрываются (пакеты сервера и образы отдельно) */
  dropped?: number
  limit?: number
  image_dropped?: number
  image_limit?: number
}

export type UpdateItem = {
  type: string
  package: string
  installed: string
  target: string
  vulns: number
  without_fix: number
  kev: number
  priority: Priority | ''
  due_at: string | null
  exposed: boolean
  binaries: string[]
  locations: string[]
  command: string
  restart: boolean
  /** пакеты старых неработающих ядер: сборки (6.8.0-100), их удаляют, а не обновляют */
  old_kernels?: string[]  // нет в ответах до 0.11.0
  /** где лежит пакет языка (приложение, которое обновлять) или образ с контейнерами */
  where: PkgWhere[]  // нет в ответах до 0.11.0
}

/** Вид места пакета: бинарник (Go, Rust), библиотека или окружение, проект, образ контейнера. */
export type PlaceKind = 'binary' | 'library' | 'project' | 'image'
/** Где лежит пакет: приложение по пути из SBOM (backend app/pkg_where.py) или образ. */
export type PkgWhere = {
  kind: PlaceKind
  /** ключ приложения: одинаковый у всех путей одного приложения (k0s, /srv/shop) */
  key: string
  app: string
  /** бинарник внутри приложения: containerd у k0s */
  part: string
  path: string
  /** как обновлять: distro | kaskan | snap | ospkg | env | syspy | project | npm_global | app | path */
  hint: string
  os_packages: string[]
  containers: string[]
  compose: string[]
}

export type Updates = { match: MatchState; items: UpdateItem[]; commands: Record<string, string> }

export const assetUpdates = (assetId: number) => api<Updates>(`/api/assets/${assetId}/updates`).then(shapeUpdates)

// ================================================================ карточка объекта: задачи и что видно снаружи
/** Раздел задачи для фильтра на вкладке «Задачи». */
export type TaskCategory = 'containers' | 'packages' | 'network' | 'access' | 'rules'
/** Задача - группа находок, та же, что в HTML-отчете (backend app/tasks.py). Тексты уже на языке запроса. */
export type AssetTask = {
  key: string
  /** mitigate - опасное без исправления (KEV, эксплойт при открытой службе): «ограничьте доступ» */
  kind: 'rule' | 'kernel' | 'oldkernel' | 'os' | 'winapp' | 'msapp' | 'lang' | 'mitigate' | 'image'
  category: TaskCategory
  level: number
  severity: Severity | ''
  priority: Priority | ''
  count: number
  due_at: string | null
  overdue: number
  title: string
  why: string
  fix: string
  code: string
  where: string[]
  containers: number
  packages: number
  cves: number
  kernel: boolean
  image: string
  /** строка на пакет: примеры CVE и сколько их всего у пакета; where - бинарники приложения или приложения */
  items: { package: string; version: string; fix: string; cves: string[]; total: number; where: string[] }[]
  finding_ids: number[]
  /** зависимости приложения или образ: где лежат пакеты (нет в ответах до 0.11.0) */
  place: TaskPlace | null
  /** что именно найдено по местам группы находок сканов (backend tasks.Evidence); [] - только места (where) */
  evidence: TaskEvidence[]
}
/** Улика находки в одном месте: заголовок с версией, уязвимая служба, слабые шифры, нет заголовка, текст. */
export type TaskEvidence = {
  kind: 'header' | 'service' | 'ciphers' | 'missing' | 'text' | 'place' | 'lib'
  /** адрес: host:port или URL */
  where: string
  /** header - имя заголовка, service и lib - продукт или библиотека, missing - какого заголовка нет */
  name: string
  /** header - значение, service - версия */
  value: string
  /** service: версия с исправлением, "" - не известна */
  fix: string
  /** service: самые серьезные CVE и сколько их всего */
  cves: string[]
  total: number
  /** ciphers: наборы шифров */
  items: string[]
  text: string
  /** service: версия скрыта, «вероятно затронута» */
  likely: boolean
  /** service: версия скрыта, value - последняя известная от этой даты, не подтверждена ("" - нет) */
  seen?: string
}
/** Где лежат пакеты задачи: приложение (зависимости в его бинарниках или проекте) или образ с контейнерами. */
export type TaskPlace = {
  kind: PlaceKind
  app: string
  hint: string
  parts: string[]
  paths: string[]
  os_packages: string[]
  containers: string[]
  compose: string[]
}
export type AssetTaskStats = {
  urgent: number
  urgent_due: string | null
  important: number
  important_due: string | null
  findings: number
  packages: number
  packages_p1: number
  packages_p2: number
}
/** Что можно сделать с пакетом без исправления уже сейчас: удалить лишний (extra) или закрыть службу (exposed). */
export type WaitHint = {
  kind: 'extra' | 'exposed'
  rule: '' | 'qemu' | 'build' | 'dev' | 'vm_firmware' | 'vm_firmware_meta' | 'busybox' | 'busybox_extras' | 'legacy_net'
  text: string
  note: string
  code: string
}
/** Статус поставщика: ждем (affected), не будет исправлять (wont_fix, deferred), выпуск без поддержки (eol),
 *  сторонняя сборка пакета ОС - решение дистрибутива не применимо (third_party, раздел foreign). */
export type WaitSection = 'waiting' | 'vendor' | 'eol' | 'foreign'
export type WaitItem = {
  package: string
  version: string
  cves: string[]
  total: number
  state: 'affected' | 'wont_fix' | 'deferred' | 'eol' | 'third_party'
  section: WaitSection
  exposed: boolean
  hints: WaitHint[]
}
/** «Ждем исправления»: пакеты без исправления - не задачи, без срока и вне счетчиков (backend app/tasks.py). */
export type AssetWaiting = {
  key: string
  title: string
  note: string
  count: number
  cves: number
  packages: number
  items: WaitItem[]
  finding_ids: number[]
}
/** Вид задачи к исправлению (backend app/fix_tasks.py): что администратор делает руками. */
export type FixTaskKind = 'os' | 'winapp' | 'msapp' | 'panel' | 'images' | 'svc' | 'app' | 'lang' | 'stale' | 'oldkernel' | 'rule' | 'mitigate'
/** Раздел задачи к исправлению: обновления, уборка, настройки, без исправления. */
export type FixTaskSection = 'updates' | 'cleanup' | 'settings' | 'nofix'
/** Задача к исправлению: одна или несколько групп (AssetTask) одним действием. */
export type FixTaskTier = 'fix' | 'plan' | 'low'
export type AssetFixTask = {
  /** номер среди задач к исправлению; null - ниже этого уровня (P3/P4), вне счета */
  number: number | null
  key: string
  kind: FixTaskKind
  section: FixTaskSection
  category: TaskCategory
  level: number
  counted: boolean
  /** fix - к исправлению, plan - запланировать (P3 и средние), low - низкий приоритет (P4 и ниже); у старого
   *  API нет - тогда по counted и level */
  tier?: FixTaskTier
  title: string
  /** как сделать; у задачи из одной группы пусто - подробности в группе */
  fix: string
  code: string
  /** что внутри коротко: образы, старые копии, «ядро Linux», приложения из пакетов ОС */
  items: string[]
  kernel: boolean
  /** ключи групп (AssetTask.key) этой задачи */
  groups: string[]
  count: number
  cves: number
}
export type AssetTasks = {
  tasks: AssetTask[]
  /** задачи к исправлению с номерами, затем ниже уровня «к исправлению»; группы tasks - внутри них */
  fix_tasks: AssetFixTask[]
  stats: AssetTaskStats
  muted: number
  waiting: AssetWaiting | null
}
export const assetTasks = (assetId: number, lang: string) =>
  api<AssetTasks>(`/api/assets/${assetId}/tasks?lang=${lang === 'en' ? 'en' : 'ru'}`).then(shapeTasks)
export type TaskStatusInput = {
  key: string
  finding_ids: number[]
  status: 'accepted' | 'false_positive'
  note: string
  accepted_until: string | null
}
export const setTaskStatus = (assetId: number, body: TaskStatusInput) =>
  post<{ changed: number }>(`/api/assets/${assetId}/tasks/status`, body)

/** listening - слушает на всех интерфейсах, а что видно снаружи, не подтверждено; nat - то же за NAT,
 * но на адресе выхода порт открыт (похоже на проброс). */
export type PortVerdict = 'extra' | 'accepted' | 'issues' | 'danger' | 'expected' | 'unusual' | 'closed' | 'limited'
  | 'listening' | 'nat'
/** Доступность порта по правилам фаервола глазами агента; '' - данных нет (старый агент). */
export type FirewallAccess = 'open' | 'allowlist' | 'filtered' | 'docker_bypass' | 'unknown' | ''
/** Тип службы по справочнику (backend/app/exposure.py), '' - неизвестно. */
export type ServiceKind = 'web' | 'ssh' | 'proxy' | 'monitoring' | 'admin' | 'db' | 'docker' | 'k8s' | 'mail' | 'dns'
  | 'vpn' | 'files' | 'remote' | 'queue' | 'other' | ''
export type ExposedPort = {
  ip: string
  port: number
  proto: string
  service: string
  /** служба по скану: продукт и версия (nginx 1.18.0), иначе заголовок Server или баннер */
  product: string
  /** как определена служба по скану: заголовок, баннер, сертификат; '' - не определена */
  product_how?: string
  verdict: PortVerdict
  findings: number
  accepted_until: string | null
  rules: string[]
  /** кто слушает: контейнер Docker, сокет systemd, процесс; '' - только скан */
  origin: 'docker' | 'systemd' | 'process' | ''
  process: string
  container: string
  image: string
  container_port: number
  compose: string
  unit: string
  name: string
  kind: ServiceKind
  risk: 'public' | 'check' | 'danger' | ''
  /** по скану снаружи: open - доступен, closed - не достучался, unscanned - скан порт не проверял, '' - скана не было */
  outside: 'open' | 'closed' | 'unscanned' | ''
  /** владелец отметил порт нужным снаружи */
  wanted: boolean
  /** по правилам фаервола сервера (агент) */
  firewall: FirewallAccess
  /** для allowlist: адреса и подсети, которым порт открыт, и сколько не вошло */
  allow: string[]
  allow_more: number
  /** mesh/VPN, через которые порт открыт дополнительно (tailscale0) */
  ifaces: string[]
  /** docker | nat - соединение уходит DNAT-ом */
  via: 'docker' | 'nat' | ''
  /** почему «не ясно» */
  fw_reason: string
  /** итог «Снаружи»: правила фаервола с поправкой на скан; '' - по скану, как раньше */
  reach: FirewallAccess
  /** allowlisted - панель в белом списке, скан неточен; likely - вероятно; mismatch - скан расходится
   * с правилами; upstream - правила пускают, а скан не достучался (фаервол снаружи сервера) */
  scan_note: 'allowlisted' | 'likely' | 'mismatch' | 'upstream' | ''
  /** адрес выхода сканера панели среди разрешенных для порта */
  panel_allowed: boolean
  /** узлы проверки: основной результат с узла (open | closed | filtered | ''), чей, когда, за сколько мс */
  probe: ProbeState | ''
  probe_node: string
  probe_at: string | null
  probe_ms: number | null
  /** адрес узла в белом списке порта: его «открыт» не доказательство */
  probe_allowed: boolean
  /** mismatch - правила закрывают, а узел достучался; upstream - правила пускают, узел не достучался */
  probe_note: 'mismatch' | 'upstream' | ''
  /** результаты всех узлов по порту */
  probes: PortProbe[]
  /** веб-сервер узнан сканом, а версию не показывает */
  version_hidden: boolean
  /** CDN перед службой (Cloudflare...): скан видит его край, а не сервер владельца */
  cdn: string
  /** сервер за NAT, а на адресе выхода этот порт открыт (скан или узел проверки) */
  nat_open: boolean
}
/** Служба на открытом порту в итоге скана. */
export type ScanService = {
  ip: string
  port: number
  service: string
  product: string
  version: string
  version_hidden: boolean
  cdn: string
}
/** Итог последнего скана портов: профиль, сколько портов проверено (null - неизвестно), все ли
 * (complete false - кончилось время скана), сколько открыто и что опознано (more - не вошло в список). */
export type ScanSummary = {
  kind: string
  profile: Profile | ''
  at: string | null
  checked: number | null
  complete: boolean
  open: number
  services: ScanService[]
  more: number
}
export type ProbeState = 'open' | 'closed' | 'filtered' | 'error'
export type PortProbe = { node: string; ip: string; state: ProbeState; at: string; ms: number | null; allowed: boolean }
/** source: scan - есть скан портов снаружи, host - только данные сервера, '' - нет данных. */
export type AssetExposure = {
  source: 'scan' | 'host' | ''
  /** в списке есть службы по данным сервера */
  host: boolean
  at: string | null
  job_id: number | null
  profile: Profile | ''
  ports: ExposedPort[]
  /** лишние и опасные снаружи */
  extra: number
  /** доступно из интернета: по правилам фаервола, без них - по скану */
  reachable: number
  /** агент прислал итог фаервола по портам */
  firewall: boolean
  /** адреса выхода сканера панели и откуда они: настройка KASKAN_SCAN_EGRESS или адрес панели */
  egress: string[]
  egress_source: 'setting' | 'panel_url' | ''
  /** узлы проверки на связи и когда узел последний раз проверял этот сервер */
  nodes: number
  probe_at: string | null
  /** итог последнего скана портов; null - скана не было */
  scan: ScanSummary | null
  /** где сервер: public - свой публичный адрес, nat - за NAT, private - внутренняя сеть, '' - не известно */
  place: ExposurePlace
  /** адреса сервера по снимку */
  addresses: string[]
  /** за NAT: адрес выхода в интернет (с него приходит агент) */
  nat_ip: string
  /** скан проверял не адрес сервера (шлюз NAT): его порты серверу не приписаны */
  scan_foreign: boolean
  /** ОС по снимку - для команд «Как закрыть» */
  os: 'windows' | 'linux' | ''
}
export type ExposurePlace = 'public' | 'nat' | 'private' | ''
export const assetExposure = (assetId: number) => api<AssetExposure>(`/api/assets/${assetId}/exposure`).then(shapeExposure)
/** «Нужен снаружи»: отметить порт ожидаемым для объекта или снять отметку. */
export const setExpectedPort = (assetId: number, body: { proto: string; port: number; expected: boolean }) =>
  api<AssetExposure>(`/api/assets/${assetId}/exposure/expected`, { method: 'PUT', body: JSON.stringify(body) }).then(shapeExposure)

// ================================================================ этап 6: Kubernetes
export type ClusterAccess = {
  configured: boolean
  subject: string
  token_fp: string
  ca: string
  interval_minutes: number
  created_by: string
  created_at: string | null
  last_ok_at: string | null
  last_error: string
}

export type K8sContainer = { name: string; image: string; privileged: boolean; caps_add: string[] }
export type K8sPod = {
  namespace: string
  name: string
  owner: string
  node: string
  phase: string
  host_network: boolean
  host_pid: boolean
  host_ipc: boolean
  containers: K8sContainer[]
  volumes: { name: string; host_path: string; read_only: boolean }[]
}
export type K8sSubject = { kind: string; name: string; namespace: string }
export type K8sBinding = { namespace: string; name: string; role: string; role_kind: string; subjects: K8sSubject[] }

export type ClusterReport = {
  version: { git_version: string; platform: string }
  nodes: { name: string; kubelet_version: string; os_image: string; kernel: string; runtime: string; roles: string[] }[]
  namespaces: { name: string }[]
  pods: K8sPod[]
  network_policies: { namespace: string; name: string }[]
  cluster_role_bindings: K8sBinding[]
  role_bindings: K8sBinding[]
  cluster_roles: { name: string }[]
  /** маршруты приложений: только имена хостов (в старых снимках полей нет) */
  ingresses?: K8sRoute[]
  http_routes?: K8sRoute[]
  errors: string[]
}
export type K8sRoute = { namespace: string; name: string; hosts: string[] }

export type ClusterState = { collected_at: string; report: ClusterReport }

export type K8sRbac = {
  yaml: string
  commands: string[]
  /** обновить только ClusterRole до текущих прав: agent - помощник в кластере, api - учетка панели */
  role_update?: { agent?: string; api?: string }
  /** "<вид>: forbidden" в снимке по этим видам - роль в кластере старше текущих прав */
  newer_kinds?: string[]
}
export const k8sRbac = () => api<K8sRbac>('/api/k8s/rbac')
export const getClusterAccess = (assetId: number) => api<ClusterAccess>(`/api/assets/${assetId}/cluster-access`)
export const setClusterAccess = (assetId: number, body: { token: string; ca_pem: string; interval_minutes: number }) =>
  api<ClusterAccess>(`/api/assets/${assetId}/cluster-access`, {
    method: 'PUT',
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
  })
export const deleteClusterAccess = (assetId: number) =>
  api<ClusterAccess>(`/api/assets/${assetId}/cluster-access`, { method: 'DELETE' })
export const clusterCollect = (assetId: number) => post<{ job_id: number }>(`/api/assets/${assetId}/cluster-collect`)
export const clusterState = (assetId: number) => api<ClusterState | null>(`/api/assets/${assetId}/cluster`)

// ================================================================ этап 7: защищенность
export type L10n = { ru: string; en: string }
export type HardeningCheckDef = { id: string; category: string; weight: number; title: L10n; why: L10n; fix: L10n }
export type HardeningCatalog = { version: number; categories: { id: string; title: L10n }[]; checks: HardeningCheckDef[] }
export type HardeningStatus = 'pass' | 'fail' | 'na' | 'unknown'
export type HardeningCategory = {
  id: string
  score: number | null
  grade: string
  pass: number
  fail: number
  na: number
  unknown: number
  waived: number
}
export type HardeningWaiver = { note: string; created_by: string; created_at: string }
export type HardeningResult = { id: string; status: HardeningStatus; evidence: string; waiver: HardeningWaiver | null }
export type AssetHardening = {
  score: number | null
  grade: string
  categories: HardeningCategory[]
  counts: Record<string, number>
  computed_at: string
  collected_at: string | null
  checks: HardeningResult[]
  history: { at: string; score: number | null }[]
}
export type HardeningSummaryRow = {
  asset_id: number
  name: string
  kind: AssetKind
  score: number | null
  grade: string
  failed: number
  collected_at: string | null
}

let catalogCache: Promise<HardeningCatalog> | null = null
export const hardeningCatalog = () => {
  catalogCache ??= api<HardeningCatalog>('/api/hardening/catalog').catch((err) => {
    catalogCache = null
    throw err
  })
  return catalogCache
}
export const assetHardening = (assetId: number) => api<AssetHardening | null>(`/api/assets/${assetId}/hardening`).then(shapeHardening)
export const setHardeningWaiver = (assetId: number, checkId: string, note: string) =>
  api<HardeningWaiver>(`/api/assets/${assetId}/hardening/waivers/${encodeURIComponent(checkId)}`, {
    method: 'PUT',
    body: JSON.stringify({ note }),
  })
export const deleteHardeningWaiver = (assetId: number, checkId: string) =>
  api<void>(`/api/assets/${assetId}/hardening/waivers/${encodeURIComponent(checkId)}`, { method: 'DELETE' })
export const hardeningSummary = () => api<HardeningSummaryRow[]>('/api/hardening/summary')

// ================================================================ этап 8: события и оповещения
export type AlertKind = 'finding_new' | 'vulns_new' | 'port_opened' | 'port_closed' | 'listener_new' | 'hardening_drop'
  | 'cve_radar' | 'kev_added' | 'subdomain_new' | 'domain_expiring' | 'backup' | 'hot_cve' | 'agent_silent'
  | 'fix_available' | 'match_incomplete' | 'cluster_app_new'
export type AlertRow = {
  id: number
  kind: AlertKind
  severity: Severity
  asset_id: number | null
  asset_name: string
  text_ru: string
  text_en: string
  link: string
  details: Record<string, unknown>
  // скрыто порогом показа или паузой объекта: событие не рассылалось
  muted?: boolean
  created_at: string
}
export type AlertQuery = { asset_id?: number; kind?: string; severity?: string; before_id?: number; limit?: number }
export const listAlerts = (params: AlertQuery = {}) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') q.set(k, String(v))
  return api<AlertRow[]>(`/api/alerts?${q}`)
}

/** Новые для учетки события: отметка «прочитано» хранится на сервере. now - время сервера. */
export type AlertsUnseen = { count: number; seen_at: string; now: string }
export const alertsUnseen = () => api<AlertsUnseen>('/api/alerts/unseen-count', { headers: BACKGROUND })
export const markAlertsSeen = (until?: string) =>
  post<AlertsUnseen>('/api/alerts/seen', until ? { until } : {})

export type HotItem = {
  id: string
  title: string
  product: string
  software: string
  cvss_score: number | null
  severity: string
  kev: boolean
  kev_added: string | null
  kev_ransomware: boolean
  epss: number | null
  exploit_count: number
  published: string | null
  assets: number
  reasons: string[]
}
export type HotList = { items: HotItem[]; hidden: number; window_days: number }
export const hotAlerts = () => api<HotList>('/api/alerts/hot')
export const hideHot = (id: string) => post<void>(`/api/alerts/hot/${encodeURIComponent(id)}/hide`)
export const unhideHot = () => post<void>('/api/alerts/hot/unhide')

export type ChannelType = 'telegram' | 'email' | 'webhook'
/** smart - срочное (высокая и критическая важность) сразу, остальное сводкой; instant - все сразу; digest - все сводкой */
export type ChannelMode = 'smart' | 'instant' | 'digest'
export type NotifyChannel = {
  id: number
  name: string
  type: ChannelType
  enabled: boolean
  config: Record<string, unknown>
  min_severity: Severity
  kinds: AlertKind[]
  /** KEV: mine - только CVE с объектов панели, all - все новые записи; «не присылать» - kev_added нет в kinds */
  kev_scope: 'mine' | 'all'
  mode: ChannelMode
  digest_hour: number
  language: 'ru' | 'en'
  last_ok_at: string | null
  last_error: string
  pending_action: '' | 'test' | 'discover'
  discovered: { id: string; title: string; type: string }[]
  created_by: string
  created_at: string
}
export type ChannelInput = {
  name?: string
  type?: ChannelType
  config?: Record<string, unknown>
  enabled?: boolean
  min_severity?: Severity
  kinds?: AlertKind[]
  kev_scope?: 'mine' | 'all'
  mode?: ChannelMode
  digest_hour?: number
  language?: 'ru' | 'en'
}
export type Delivery = { id: number; alert_id: number | null; kind: string; status: string; error: string; created_at: string }
export const listChannels = () => api<NotifyChannel[]>('/api/notify/channels')
export const createChannel = (body: ChannelInput) => post<NotifyChannel>('/api/notify/channels', body)
export const updateChannel = (id: number, body: ChannelInput) => patch<NotifyChannel>(`/api/notify/channels/${id}`, body)
export const deleteChannel = (id: number) => api<void>(`/api/notify/channels/${id}`, { method: 'DELETE' })
export const channelAction = (id: number, action: 'test' | 'discover') =>
  post<NotifyChannel>(`/api/notify/channels/${id}/${action}`)
export const channelDeliveries = (id: number) => api<Delivery[]>(`/api/notify/channels/${id}/deliveries`)

export type WatchTermRow = { id: number; term: string; created_by: string; created_at: string }
export const listWatch = () => api<WatchTermRow[]>('/api/notify/watch')
export const addWatch = (term: string) => post<WatchTermRow>('/api/notify/watch', { term })
export const deleteWatch = (id: number) => api<void>(`/api/notify/watch/${id}`, { method: 'DELETE' })

export type Surface = {
  /** site - имена из журналов сертификатов, cluster - из маршрутов кластера (Ingress, HTTPRoute) */
  asset_kind?: string
  domain: string | null
  expires_at: string | null
  registrar: string
  checked_at: string | null
  error: string
  names: SurfaceName[]
  /** вошедший - администратор: может добавлять имена объектами-сайтами */
  can_add: boolean
}
/** Куда резолвится имя. Адреса - только у public (до 4); private, forbidden, none, error - без адресов. */
export type SurfaceDnsState = 'public' | 'private' | 'forbidden' | 'none' | 'error'
export type SurfaceDns = { state: SurfaceDnsState; addresses: string[]; cname: string }
export type SurfaceName = {
  name: string
  first_seen_at: string
  last_seen_at: string
  /** null - еще не проверялось */
  dns: SurfaceDns | null
  resolved_at: string | null
  /** имя уже есть объектом в панели */
  asset: { id: number; name: string } | null
  /** ct - журналы сертификатов, k8s - маршруты кластера */
  source?: 'ct' | 'k8s'
  /** k8s: первое по алфавиту пространство имен и до 5 маршрутов "HTTPRoute ns/name" */
  namespace?: string
  routes?: string[]
  /** непубличное имя кластера: не резолвится и не добавляется; '' - публичное */
  not_public?: SurfaceNotPublic
}
export type SurfaceNotPublic = '' | 'wildcard' | 'ip' | 'internal'
export type SurfaceSkipReason = 'not_in_surface' | 'exists' | 'internal' | 'forbidden' | 'no_address' | 'invalid'
  | 'not_public'
export type SurfaceAddResult = {
  /** scan: "queued" или "skipped:<причина>" */
  created: { name: string; id: number; scan?: string }[]
  skipped: { name: string; reason: SurfaceSkipReason | string }[]
}
export const assetSurface = (assetId: number) => api<Surface>(`/api/assets/${assetId}/surface`)
/** Резолвит все имена сейчас (оператор и выше); чаще раза в 60 с - 429. */
export const surfaceResolve = (assetId: number) => post<Surface>(`/api/assets/${assetId}/surface/resolve`)
/** Добавляет имена объектами-сайтами (только админ), 1..50 за раз. */
export const surfaceAdd = (assetId: number, names: string[], scan: boolean) =>
  post<SurfaceAddResult>(`/api/assets/${assetId}/surface/add`, { names, scan })

// ================================================================ этап 9: отчеты и интеграции
export type ApiTokenRow = {
  id: number
  name: string
  prefix: string
  scopes: string[]
  username: string
  expires_at: string | null
  last_used_at: string | null
  last_used_ip?: string
  created_at: string
}
export const listTokens = () => api<ApiTokenRow[]>('/api/tokens')
export const createToken = (name: string, scopes: string[], expires_days: number | null) =>
  post<{ token: string; item: ApiTokenRow }>('/api/tokens', { name, scopes, expires_days })
export const revokeToken = (id: number) => api<void>(`/api/tokens/${id}`, { method: 'DELETE' })

export type CiCheckRow = {
  id: number
  project: string
  ref: string
  fail_on: string
  format: string
  components: number
  status: 'queued' | 'running' | 'done' | 'failed'
  verdict: '' | 'ok' | 'stop'
  result: { total?: number; counts?: Record<string, number>; blocking?: number; top?: { id: string; package: string; version: string; fix: string; priority: string; kev: boolean }[] }
  error: string
  requested_by: string
  created_at: string
  finished_at: string | null
}
export const listCiChecks = () => api<CiCheckRow[]>('/api/ci/checks?limit=50')

export const getDeepWindow = () => api<{ window: string }>('/api/settings/deep-window')
export const setDeepWindow = (window: string) =>
  api<{ window: string }>('/api/settings/deep-window', { method: 'PUT', body: JSON.stringify({ window }) })
export const getScanParallel = () => api<{ value: number }>('/api/settings/scan-parallel')
export const setScanParallel = (value: number) =>
  api<{ value: number }>('/api/settings/scan-parallel', { method: 'PUT', body: JSON.stringify({ value }) })

export type ReportScope = 'all' | 'group' | 'asset'
export type ReportAudience = 'exec' | 'ops' | 'audit'
export type ReportSection = 'summary' | 'top' | 'details' | 'tasks' | 'fixed' | 'accepted'
const scopeQuery = (scope: ReportScope, id: number | null) => `scope=${scope}${id !== null ? `&id=${id}` : ''}`
/** Без аудитории - отчет для команды эксплуатации с ее разделами (как у ссылки «Отчет» на карточке объекта). */
export const reportUrl = (scope: ReportScope, id: number | null, lang: string, audience?: ReportAudience,
  sections?: ReportSection[]) =>
  `/api/reports/html?${scopeQuery(scope, id)}&lang=${lang}${audience ? `&audience=${audience}` : ''}`
  + `${sections ? `&sections=${sections.join(',')}` : ''}`
export const exportUrl = (format: string, scope: ReportScope, id: number | null, kind: string, status: string) =>
  `/api/exports/findings?format=${format}&${scopeQuery(scope, id)}&kind=${kind}&status=${status}`
/** «Передать ИИ»: задание для ИИ-агента в Markdown (задачи с командами исправления и проверки). */
export const aiBriefUrl = (scope: ReportScope, id: number | null, lang: string) =>
  `/api/reports/ai-brief?${scopeQuery(scope, id)}&lang=${lang}`
/** Тот же файл текстом - для копирования в буфер. */
export async function aiBriefText(scope: ReportScope, id: number | null, lang: string): Promise<string> {
  let res: Response
  try {
    res = await fetch(aiBriefUrl(scope, id, lang), {
      credentials: 'same-origin',
      headers: { 'X-Kaskan-Request': '1', 'X-Kaskan-Page': currentPage() },
    })
  } catch {
    throw new ApiError(0, 'network')
  }
  if (!res.ok) throw new ApiError(res.status, `http_${res.status}`)
  return res.text()
}

// строка «Что сделать»: задача к исправлению (backend app/fix_tasks.py) на одном или нескольких объектах;
// поля с ? - с 0.11.0
export type ReportTask = {
  number?: number
  level: number
  label: string
  // тип самой срочной группы задачи, как у задач объекта: значок строки «Что сделать» на обзоре
  kind: AssetTask['kind']
  category: TaskCategory
  key: string
  // вид задачи к исправлению
  task?: FixTaskKind
  title: string
  fix: string
  // команда-подсказка: панель ее не выполняет
  code?: string
  // что внутри: образы, пути, «ядро Linux», приложения
  items?: string[]
  items_more?: number
  amount: string
  where: { id: number; asset: string; address: string }[]
  more: number
  due: string | null
  overdue: boolean
}
// первая страница HTML-отчета: те же цифры и тексты, что в файле (на языке отчета)
export type ReportPreview = {
  scope: ReportScope
  scope_name: string
  generated_at: string
  truncated: boolean
  assets: number
  score: number | null
  grade: string
  score_prev: number | null
  verdict: 'critical' | 'attention' | 'ok' | 'nodata'
  verdict_text: string
  critical: number
  p1: number
  overdue: number
  // срочные находки (критичные и P1) и сколько задач они составляют
  urgent: number
  urgent_tasks: number
  important: number
  urgent_prev: number | null
  important_prev: number | null
  sla: number | null
  kev: number
  highlights: { strong: string; text: string }[]
  tasks: ReportTask[]
  // еще строк «Что сделать» и задач к исправлению всего (на каждом объекте свои); с 0.11.0
  tasks_more?: number
  fix_tasks?: number
  risk: { id: number; asset: string; address: string; urgent: number; important: number }[]
  rows: { tasks: number; findings: number; packages: number; fixed: number; accepted: number; waivers: number }
  fixed_total: number
  new_total: number
  // найдено при первой проверке объектов, добавленных за период
  first_total: number
  accepted_total: number
  history_days: number
  // объекты области, у которых что-то скрыто порогом показа или паузой: скрытое в отчет не входит
  muted: { asset: string; level: ShowLevel; source: ShowSource; group: string; until: string | null; hidden: number }[]
}
export const reportPreview = (scope: ReportScope, id: number | null, lang: string) =>
  api<ReportPreview>(`/api/reports/preview?${scopeQuery(scope, id)}&lang=${lang}`)

export type ExportPreview = {
  columns: string[]
  rows: Record<string, string | number | string[] | null>[]
  total: number
  limited: boolean
  // в области больше объектов, чем входит в выгрузку: выгружены первые 20 000 по имени (поле новое)
  truncated?: boolean
}
export const exportPreview = (scope: ReportScope, id: number | null, kind: string, status: string) =>
  api<ExportPreview>(`/api/exports/preview?${scopeQuery(scope, id)}&kind=${kind}&status=${status}`)

// ================================================================ обзор: ряды по дням
export type Trends = {
  days: string[]
  assets: number[]
  new_findings_high: number[]
  new_packages_urgent: number[]
  // новые срочные находки: критичные и P1, как плитка «Срочно» карточки объекта
  new_urgent: number[]
  new_cves: number[]
}
export const overviewTrends = (days = 14) => api<Trends>(`/api/overview/trends?days=${days}`)

/** Общая картина уязвимостей обзора (backend/app/vuln_overview.py). */
export type VulnOverview = {
  counts: {
    /** P1, P2, критичные и высокие: urgent + important; fix_packages - из них уязвимостей пакетов */
    fix_now: number
    urgent: number
    important: number
    fix_packages: number
    /** P3 и средние; plan_packages - из них уязвимостей пакетов */
    plan: number
    plan_packages: number
    /** P4 и низкие; low_packages - из них уязвимостей пакетов */
    low: number
    low_packages: number
    review: number
    vendor_closed: number
  }
  /** задачи к исправлению: всего (на каждом объекте свои) и на скольких объектах */
  tasks: number
  task_assets: number
  /** плитки «Запланировать» и «Низкий приоритет»: задачи вне счета (AssetFixTask.tier plan и low) - сколько,
   *  на скольких объектах и сколько в них находок; до них API отдавал только число уязвимостей */
  plan_tasks?: number
  plan_task_assets?: number
  plan_task_findings?: number
  low_tasks?: number
  low_task_assets?: number
  low_task_findings?: number
  /** плитка «Просрочено»: задачи с уязвимостями пакетов, у которых вышел срок исправления */
  overdue_tasks?: number
  overdue_task_assets?: number
  /** «Что сделать»: одна задача на нескольких объектах - одна строка */
  actions: FixTaskRow[]
  actions_more: number
  /** «По объектам»: задачи к исправлению каждого объекта по видам, больше срочных - первыми */
  by_asset?: VulnAssetTasks[]
  days: string[]
  /** «к исправлению» на конец каждого дня UTC, сегодня последним */
  fix: number[]
  /** объектов больше max_assets: посчитаны первые max_assets */
  truncated: boolean
  max_assets: number
}

export type FixTaskRow = {
  key: string
  kind: FixTaskKind
  section: FixTaskSection
  title: string
  /** у приложения: как обновлять (distro, kaskan, env, project, app, path) */
  hint: string
  /** что внутри: образы, пути старых копий, бинарники приложения, приложения из пакетов ОС, пакеты */
  items: string[]
  items_more: number
  /** пакеты ОС: в задаче есть ядро, нужна перезагрузка */
  kernel: boolean
  level: number
  assets: { id: number; name: string; closes: number }[]
  more_assets: number
  /** закроет находок: p1 - P1 и критичных, p2 - P2 и высоких */
  p1: number
  p2: number
  total: number
}
/** Объект в «По объектам»: сколько задач каждого вида и самая срочная (0 - срочно, 1 - важно). */
export type VulnAssetTasks = {
  id: number
  name: string
  kinds: Partial<Record<FixTaskKind, { n: number; level: number }>>
  total: number
  /** из них срочных */
  urgent: number
}
export const overviewVulns = (lang: string, signal?: AbortSignal) =>
  api<VulnOverview>(`/api/overview/vulns?lang=${lang === 'en' ? 'en' : 'ru'}`, { signal })

// ---------------------------------------------------------------- бэкапы базы
export type BackupStatus = {
  configured: boolean
  at: string | null
  ok: boolean
  file: string
  size: number
  detail: string
  keep: number
  offsite: string
  stale: boolean
  max_age_hours: number
  files: { name: string; size: number; mtime: string }[]
}
export const backupStatus = () => api<BackupStatus>('/api/system/backup')

// ---------------------------------------------------------------- сводка «Система»
export type FeedHealth = {
  name: string
  interval_minutes: number
  enabled: boolean
  status: string
  last_run_at: string | null
  last_success_at: string | null
  last_error: string
}
export type SystemStatus = {
  now: string
  version: string
  database: { version: string; size: number; migration: string; latency_ms: number }
  queue: { queued: number; running: number; paused: boolean; oldest_queued_at: string | null; scanner_seen_at: string | null }
  feeds: FeedHealth[]
  collector: { available: boolean; error: string; version: string; active: number; failing: number }
  notify: {
    channels: number
    enabled: number
    failing: { id: number; name: string; type: string; fail_count: number; last_error: string; last_ok_at: string | null }[]
  }
  backup: {
    configured: boolean
    at: string | null
    ok: boolean
    size: number
    detail: string
    keep: number
    copies: number
    offsite: string
    stale: boolean
    max_age_hours: number
  }
  errors: { open: number; by_source: Record<string, number>; day: number }
  db_roles?: {
    applied: boolean
    error: string
    owner: string
    services: { service: string; role: string; env: string; configured: boolean; connected_as: string[] }[]
    // бэкенд: суперпользователь, пока не задан KASKAN_DB_PASSWORD_APP (нет у бэкенда до роли kaskan_app)
    backend?: { role: string; env: string; connected_as: string; superuser: boolean }
  }
}
export const systemStatus = () => api<SystemStatus>('/api/system/status', { headers: BACKGROUND })

export type PanelErrorSource = 'api' | 'backend' | 'feeds' | 'matcher' | 'notifier' | 'scanner' | 'interface'
export type PanelErrorRow = {
  id: number
  source: PanelErrorSource
  action: string
  message: string
  detail: string
  status: number | null
  username: string
  page: string
  version: string
  count: number
  first_at: string
  last_at: string
  resolved: boolean
  resolved_at: string | null
  resolved_by: string
  reopened: boolean
  /** сборка: у ошибки интерфейса - вкладки, у остальных - бэкенда; '' - неизвестна */
  build?: string
  /** ошибка из вкладки, открытой до выката */
  stale?: boolean
}
export type PanelErrorList = {
  items: PanelErrorRow[]
  more: boolean
  counts: { open: number; by_source: Record<string, number>; day: number }
  keep_days: number
}
export const listPanelErrors = (p: { state: 'open' | 'resolved' | 'all'; source?: string; q?: string }) => {
  const qs = new URLSearchParams({ state: p.state, source: p.source ?? '', q: p.q ?? '' })
  return api<PanelErrorList>(`/api/panel-errors?${qs}`)
}
export const resolvePanelErrors = (ids: number[], resolved = true) =>
  post<{ changed: number }>('/api/panel-errors/resolve', { ids, resolved })
export const reportFrontError = (e: {
  kind: 'error' | 'rejection' | 'render'
  message: string
  stack: string
  page: string
  /** сборка вкладки и та, что сервер раздает сейчас (buildWatch.tsx) */
  build: string
  latest: string
}) =>
  post<{ recorded: boolean }>('/api/panel-errors/front', e)

// ---------------------------------------------------------------- сроки хранения истории
export type RetentionKey = 'jobs' | 'finding_events' | 'alerts' | 'audit_log' | 'host_snapshots' | 'fixed_findings'
export type RetentionCategory = {
  key: RetentionKey
  days: number
  default: number
  choices: number[]
  rows: number
  size: number
  expired: number
  deleted: number | null
}
export type Retention = {
  categories: RetentionCategory[]
  last_run_at: string | null
  unfinished: string[]
  references: { table: string; rows: number; size: number }[]
}
export const getRetention = () => api<Retention>('/api/settings/retention')
export const setRetention = (days: Partial<Record<RetentionKey, number>>) =>
  api<Retention>('/api/settings/retention', { method: 'PUT', body: JSON.stringify({ days }) })

// ================================================================ поиск (Ctrl K)
// paused - объект на паузе: он находится, его находки - нет
export type SearchAsset = { id: number; name: string; kind: AssetKind; target: string; tags: string[]; paused: boolean; system?: string }
export type SearchVuln = {
  id: string
  title: string
  severity: string
  cvss_score: number | null
  kev: boolean
  published: string | null
}
export type SearchFinding = Pick<Finding, 'id' | 'asset_id' | 'asset_name' | 'source' | 'rule_id' | 'title' | 'severity'
  | 'location' | 'package' | 'package_version' | 'fix_version' | 'muted'>
export type SearchResult = {
  q: string
  assets: SearchAsset[]
  vulns: SearchVuln[]
  findings: SearchFinding[]
  more: ('assets' | 'vulns' | 'findings')[]
}
export const search = (q: string, signal?: AbortSignal) =>
  api<SearchResult>(`/api/search?${new URLSearchParams({ q })}`, { signal })

// ---------------------------------------------------------------- оформление

/** Логотип организации и название во вкладке (backend/app/api/branding.py). Читается без входа. */
export type Branding = {
  logo: boolean
  dark_logo: boolean
  title: string
  company_name: string
  plate: 'auto' | 'always' | 'never'
  version: number
}
export type BrandingIn = {
  data?: string
  dark?: string
  dark_remove?: boolean
  plate: Branding['plate']
  title: string
}
export const getBranding = () => api<Branding>('/api/branding')
export const putBranding = (body: BrandingIn) =>
  api<Branding>('/api/branding', { method: 'PUT', body: JSON.stringify(body) })
export const deleteBranding = (everything = false) =>
  api<Branding>(`/api/branding${everything ? '?everything=true' : ''}`, { method: 'DELETE' })
export const putCompanyName = (company_name: string) =>
  api<Branding>('/api/branding/company-name', { method: 'PUT', body: JSON.stringify({ company_name }) })
/** Адрес картинки с версией: после замены браузер заберет новый файл, а не свой кэш. */
export const brandingLogoUrl = (version: number, dark = false) =>
  `/api/branding/${dark ? 'logo-dark' : 'logo'}?v=${version}`
