// Справочник находок: что это, чем грозит, как исправить, примеры конфигов.
// Тексты лежат в JSON (ru/en) и грузятся отдельным чанком только при открытии
// карточки; конфиги и команды общие для обоих языков (snippets.json).

export type Guide = {
  key: string
  title: string
  what: string
  risk: string
  steps: string[]
  note?: string
  snippets: { label: string; code: string }[]
  verify: string
}

type GuideText = { title: string; what: string; risk: string; steps: string[]; note?: string }
type GuideCode = { snippets: { label: string; code: string }[]; verify: string }

// testssl: много идентификаторов с одной сутью
const TESTSSL: Record<string, string> = {
  SSLv2: 'legacy_ssl', SSLv3: 'legacy_ssl', POODLE_SSL: 'legacy_ssl',
  TLS1: 'old_tls', TLS1_1: 'old_tls',
  BEAST: 'beast', BEAST_CBC_TLS1: 'beast', BEAST_CBC_SSL3: 'beast',
  LUCKY13: 'cbc', cipherlist_OBSOLETED: 'cbc', cipherlist_AVERAGE: 'cbc',
  SWEET32: '3des', cipherlist_3DES_IDEA: '3des',
  cipherlist_NULL: 'weak_ciphers', cipherlist_aNULL: 'weak_ciphers', cipherlist_EXPORT: 'weak_ciphers',
  cipherlist_LOW: 'weak_ciphers', FREAK: 'weak_ciphers',
  RC4: 'rc4',
  LOGJAM: 'weak_dh', 'LOGJAM-common_primes': 'weak_dh',
  DROWN: 'drown', DROWN_hint: 'drown',
  ROBOT: 'robot',
  fallback_SCSV: 'fallback_scsv',
  heartbleed: 'openssl_bug', CCS: 'openssl_bug', ticketbleed: 'openssl_bug', opossum: 'openssl_bug',
  secure_renego: 'renego', secure_client_renego: 'renego',
  CRIME_TLS: 'crime',
  winshock: 'winshock',
}

// Nuclei: шаблонов тысячи, раздел выбирается по имени шаблона (первое совпадение)
const NUCLEI: [RegExp, string][] = [
  [/crlf/, 'crlf'],
  [/takeover/, 'takeover'],
  [/(^|[-_.])(git|svn|hg|bzr)([-_.]|$)|\.git/, 'vcs'],
  [/phpinfo/, 'phpinfo'],
  [/xss/, 'xss'],
  [/sqli|sql-injection/, 'sqli'],
  [/lfi|traversal|file-read|local-file/, 'lfi'],
  [/ssrf/, 'ssrf'],
  [/open-?redirect|redirect/, 'open_redirect'],
  [/cors/, 'cors'],
  [/swagger|openapi|graphql|graphiql|api-docs/, 'api_docs'],
  [/^cve-\d{4}-\d+/, 'cve'],
  [/env|backup|dump|config|\.bak|\.sql|log-file|exposure|exposed|disclosure|listing/, 'exposed_file'],
  [/panel|login|dashboard|console|admin/, 'panel'],
  [/tls|ssl|cipher|cert/, 'tls'],
  [/spf|dmarc|dkim|axfr|zone-transfer|dns/, 'dns'],
  [/header|cookie|csp|hsts|x-frame|clickjack/, 'headers'],
  [/ftp|telnet|smtp|anonymous|unauth|rsync|vnc|rdp|mongodb|mysql|postgres|redis|memcache/, 'service'],
  [/detect|version|tech|fingerprint|favicon/, 'detect'],
]

// 1С-Битрикс: проверка (bitrix.<проверка>) -> раздел группы, как BITRIX_GROUPS в backend/app/guides.py
export const BITRIX_GROUPS: Record<string, string> = {
  'bitrix.restore_php': 'bitrix.scripts',
  'bitrix.bitrixsetup': 'bitrix.scripts',
  'bitrix.dbconn_exposed': 'bitrix.files',
  'bitrix.settings_exposed': 'bitrix.files',
  'bitrix.backup_listing': 'bitrix.files',
  'bitrix.upload_listing': 'bitrix.files',
  'bitrix.log_exposed': 'bitrix.files',
  'bitrix.admin_exposed': 'bitrix.admin',
  'bitrix.vote_module': 'bitrix.modules',
  'bitrix.html_editor': 'bitrix.modules',
}

// 1С:Предприятие: проверка (onec.<проверка>) -> раздел группы, как ONEC_GROUPS в backend/app/guides.py
export const ONEC_GROUPS: Record<string, string> = {
  'onec.webclient': 'onec.publication',
  'onec.users_list': 'onec.publication',
  'onec.basic_http': 'onec.publication',
  'onec.odata_open': 'onec.interfaces',
  'onec.odata_published': 'onec.interfaces',
  'onec.services': 'onec.interfaces',
  'onec.vrd_exposed': 'onec.vrd',
  'onec.cluster_ports': 'onec.cluster',
}

// Документация API и служебные эндпоинты: правило (apidocs.<проверка>) -> раздел группы, как APIDOCS_GROUPS в
// backend/app/guides.py
export const APIDOCS_GROUPS: Record<string, string> = {
  'apidocs.openapi': 'apidocs.docs',
  'apidocs.openapi_noauth': 'apidocs.docs',
  'apidocs.openapi_internal': 'apidocs.docs',
  'apidocs.graphql_introspection': 'apidocs.graphql',
  'apidocs.actuator': 'apidocs.actuator',
  'apidocs.actuator_env': 'apidocs.actuator',
  'apidocs.debug_django': 'apidocs.debug',
  'apidocs.debug_rails': 'apidocs.debug',
}

/** Ключ раздела справочника для правила находки. */
export function guideKey(ruleId: string): string {
  if (ruleId.startsWith('exposure.public_port.')) return 'exposure.public_port'
  if (ruleId.startsWith('exposure.mgmt_service.')) return 'exposure.mgmt_service'
  // страницы входа в панели управления (шаблоны nuclei, источник nuclei_panels) и CORS своей проверки -
  // те же разделы, что у находок Nuclei
  if (ruleId.startsWith('panel.')) return 'nuclei.panel'
  if (ruleId === 'http.cors_reflect') return 'nuclei.cors'
  // открытые файлы, API и секреты сайта: web.<группа>.<шаблон nuclei или тип ключа> - раздел группы
  // (web.api, web.secret...), web.sourcemap - как есть
  const web = /^web\.([a-z]+)\./.exec(ruleId)
  if (web) return `web.${web[1]}`
  if (BITRIX_GROUPS[ruleId]) return BITRIX_GROUPS[ruleId]
  if (ONEC_GROUPS[ruleId]) return ONEC_GROUPS[ruleId]
  // пограничные устройства и почта: edge.admin.<продукт>, edge.eol.<продукт> - раздел группы
  const edge = /^edge\.(admin|eol)\./.exec(ruleId)
  if (edge) return `edge.${edge[1]}`
  if (APIDOCS_GROUPS[ruleId]) return APIDOCS_GROUPS[ruleId]
  // старые адреса из веб-архива: wayback.<группа>.<вид> - раздел группы, как rule_key в backend/app/guides.py
  const wayback = /^wayback\.([a-z]+)\./.exec(ruleId)
  if (wayback) return `wayback.${wayback[1]}`
  // пути API из JS-файлов сайта: jsapi.open.<вид> - один раздел, как rule_key в backend/app/guides.py
  if (ruleId.startsWith('jsapi.open.')) return 'jsapi.open'
  if (ruleId.startsWith('svc.likely.')) return 'svc.likely'
  if (ruleId.startsWith('svc.')) return 'svc.update'
  if (ruleId.startsWith('weblib.')) return 'weblib.update' // JS-библиотеки сайта (weblib.<CVE или GHSA>)
  if (ruleId.startsWith('tech.')) return 'tech.update' // CMS, плагины WordPress, веб-приложения (tech.<CVE>)
  if (ruleId.startsWith('http.version_disclosure.')) {
    return ruleId === 'http.version_disclosure.x-powered-by' ? ruleId : 'http.version_disclosure'
  }
  if (ruleId.startsWith('testssl.')) {
    const id = ruleId.slice('testssl.'.length)
    return `testssl.${TESTSSL[id] ?? '_generic'}`
  }
  if (ruleId.startsWith('nuclei.')) {
    const id = ruleId.slice('nuclei.'.length).toLowerCase()
    const hit = NUCLEI.find(([re]) => re.test(id))
    return `nuclei.${hit ? hit[1] : '_generic'}`
  }
  return ruleId
}

type Pack = { text: Record<string, GuideText>; code: Record<string, GuideCode> }
const packs: Partial<Record<string, Promise<Pack>>> = {}

function loadPack(lang: string): Promise<Pack> {
  const key = lang === 'en' ? 'en' : 'ru'
  packs[key] ??= Promise.all([
    key === 'en' ? import('./en.json') : import('./ru.json'),
    import('./snippets.json'),
  ]).then(([text, code]) => ({
    text: text.default as Record<string, GuideText>,
    code: code.default as Record<string, GuideCode>,
  }))
  return packs[key]
}

/** Адрес находки для подстановки в тексты и команды: {host} {port} {url} {location},
 * для сервера и кластера - {container} {image} {namespace} {pod}.
 * siteHost - имя сайта объекта: testssl и другие проверки пишут место по IP, а проверять
 * вручную нужно по имени (SNI и виртуальный хост). */
export function placeholders(location: string, siteHost = ''): Record<string, string> {
  const loc = location.split('|').pop() ?? location
  let host = ''
  let port = ''
  let scheme = ''
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(loc)) {
      const u = new URL(loc)
      scheme = u.protocol.replace(':', '')
      host = u.hostname.replace(/^\[|\]$/g, '')
      port = u.port || (scheme === 'https' ? '443' : scheme === 'http' ? '80' : '')
    } else {
      const m = /^\[?([^\]]+?)\]?:(\d+)$/.exec(loc)
      if (m) {
        host = m[1]
        port = m[2]
      } else {
        host = loc
      }
    }
  } catch {
    host = loc
  }
  if (!scheme) scheme = port === '80' ? 'http' : 'https'
  if (siteHost && /^[\d.:]+$/.test(host)) host = siteHost
  const hostPart = host.includes(':') ? `[${host}]` : host
  const defaultPort = (scheme === 'https' && port === '443') || (scheme === 'http' && port === '80')
  // находки с сервера и из кластера: container:имя, image:имя, pod:ns/имя[/контейнер], namespace:ns
  const kv = /^(container|image|pod|namespace):(.+)$/.exec(location)
  const pod = kv?.[1] === 'pod' ? kv[2].split('/') : []
  return {
    host: host || 'example.com',
    port: port || '443',
    url: `${scheme}://${hostPart || 'example.com'}${port && !defaultPort ? `:${port}` : ''}`,
    location: loc || `${scheme}://${hostPart}`,
    container: kv?.[1] === 'container' ? kv[2] : '<container>',
    image: kv?.[1] === 'image' ? kv[2] : '<image>',
    namespace: kv?.[1] === 'namespace' ? kv[2] : pod[0] || '<namespace>',
    pod: pod[1] || '<pod>',
  }
}

export function fill(text: string, values: Record<string, string>): string {
  return text.replace(/\{(host|port|url|location|container|image|namespace|pod)\}/g, (_, k: string) => values[k] ?? '')
}

/** Раздел справочника для находки или null, если для правила его нет. */
export async function loadGuide(ruleId: string, location: string, lang: string, siteHost = ''): Promise<Guide | null> {
  const key = guideKey(ruleId)
  const pack = await loadPack(lang)
  const text = pack.text[key]
  if (!text) return null
  const code = pack.code[key] ?? { snippets: [], verify: '' }
  const values = placeholders(location, siteHost)
  return {
    key,
    title: fill(text.title, values),
    what: fill(text.what, values),
    risk: fill(text.risk, values),
    steps: text.steps.map((step) => fill(step, values)),
    note: text.note === undefined ? undefined : fill(text.note, values),
    snippets: code.snippets.map((s) => ({ label: s.label, code: fill(s.code, values) })),
    verify: fill(code.verify, values),
  }
}
