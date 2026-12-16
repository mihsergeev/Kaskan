// «Что видно из интернета»: группы строк, какие действия доступны и подсказка «Как закрыть».
// Без React и переводов, чтобы проверять в npm test (scripts/exposure-view.test.mjs).
// Подсказки только показывают команды: панель ничего не выполняет на серверах.
import type { AssetExposure, ExposedPort, PortVerdict, ScanSummary } from '../../api'

/** inside - слушает на всех интерфейсах, а что видно снаружи, не подтверждено (не «наружу»). */
export type ExposureGroup = 'danger' | 'check' | 'expected' | 'inside' | 'closed'

/** Порядок групп в карточке: сначала опасное, потом то, что стоит проверить. */
export const EXPOSURE_GROUPS: readonly ExposureGroup[] = ['danger', 'check', 'expected', 'inside', 'closed']

export const GROUP_OF: Record<PortVerdict, ExposureGroup> = {
  extra: 'danger',
  danger: 'danger',
  issues: 'check',
  unusual: 'check',
  accepted: 'expected',
  expected: 'expected',
  closed: 'closed',
  // по правилам фаервола открыт только белому списку: «закрыт, кроме адресов»
  limited: 'closed',
  // снаружи не подтверждено: отдельно и спокойно
  listening: 'inside',
  // за NAT, а на адресе выхода порт открыт: похоже на проброс, стоит проверить
  nat: 'check',
}

/** Адрес выхода (NAT), если последний скан проверял его, а не сервер; иначе ''. */
export const natScanIp = (e: AssetExposure | null): string => (e?.scan_foreign && e.place === 'nat' ? e.nat_ip : '')

/** Снаружи не подтверждено: не в «Открыто наружу», не в «лишних» и не «опасно». */
export const unconfirmed = (p: ExposedPort): boolean => p.verdict === 'listening' || p.verdict === 'nat'

/** «Открыто наружу» в плитке: все, кроме закрытого и не подтвержденного снаружи. */
export function openCount(ports: readonly ExposedPort[]): number {
  return ports.filter((p) => p.verdict !== 'closed' && !unconfirmed(p)).length
}

export function groupPorts(ports: readonly ExposedPort[]): Record<ExposureGroup, ExposedPort[]> {
  const out: Record<ExposureGroup, ExposedPort[]> = { danger: [], check: [], expected: [], inside: [], closed: [] }
  for (const p of ports) out[GROUP_OF[p.verdict] ?? 'check'].push(p)
  return out
}

/** «Нужен снаружи» - для опасных по справочнику и нестандартных; снять отметку - у отмеченных.
 * Лишнее по находке скана (extra) принимается как риск в задаче, а не здесь. */
export function canMark(p: ExposedPort): boolean {
  return p.wanted || p.verdict === 'danger' || p.verdict === 'unusual'
}

/** «Как закрыть» - для того, что снаружи лишнее, опасное или под вопросом; для не подтвержденного
 * снаружи - совет «Как ограничить», если служба по справочнику опасна или под вопросом, или за NAT
 * порт открыт на адресе выхода. */
export function canClose(p: ExposedPort): boolean {
  if (p.wanted) return false
  if (p.verdict === 'nat') return true
  if (p.verdict === 'listening') return p.risk === 'danger' || p.risk === 'check'
  return p.verdict === 'extra' || p.verdict === 'danger' || p.verdict === 'unusual'
}

/** ОС сервера для команд: из снимка (exposure.os); без снимка - Linux, как раньше. */
export type HelpOs = AssetExposure['os']

export type CloseHelp = {
  /** docker - опубликовать на 127.0.0.1, socket - сокет systemd, service - фаервол и адрес службы,
   * windows - правила фаервола Windows (PowerShell) */
  way: 'docker' | 'socket' | 'service' | 'windows'
  /** фрагмент настройки и файл, где он живет ('' - нет) */
  file: string
  config: string
  /** команды по одной на строку */
  commands: string[]
  /** агент мониторинга: открыть только серверу мониторинга */
  monitoring: boolean
  /** Windows: удаленный доступ (RDP, WinRM) - не блокировать, а сузить разрешающие правила */
  restrict?: boolean
}

// как заставить известную службу слушать только 127.0.0.1
const BIND: Record<string, [string, (port: number) => string]> = {
  PostgreSQL: ['postgresql.conf', () => "listen_addresses = 'localhost'"],
  MySQL: ['mysqld.cnf', () => 'bind-address = 127.0.0.1'],
  MariaDB: ['50-server.cnf', () => 'bind-address = 127.0.0.1'],
  Redis: ['redis.conf', () => 'bind 127.0.0.1 -::1'],
  Valkey: ['valkey.conf', () => 'bind 127.0.0.1 -::1'],
  MongoDB: ['mongod.conf', () => 'net:\n  bindIp: 127.0.0.1'],
  Memcached: ['/etc/memcached.conf', () => '-l 127.0.0.1'],
  Elasticsearch: ['elasticsearch.yml', () => 'network.host: 127.0.0.1'],
  Squid: ['squid.conf', (port) => `http_port 127.0.0.1:${port}`],
  'Docker API': ['/etc/docker/daemon.json', () => '"hosts": ["unix:///var/run/docker.sock"]'],
}

const proto = (p: ExposedPort) => (p.proto === 'udp' ? 'udp' : 'tcp')

// порты удаленного управления Windows: блокирующее правило отрежет и самого администратора
const WIN_REMOTE = new Set([3389, 5985, 5986, 22])

/** Команды PowerShell для фаервола Windows: найти разрешающие правила по порту, затем закрыть порт
 * правилом Block (оно важнее Allow) или сузить адреса разрешающих правил: для удаленного доступа
 * (иначе отрежет и администратора), мониторинга и того, что снаружи не подтверждено (во внутренней
 * сети служба нужна, например SMB и RPC в домене). */
function windowsHelp(p: ExposedPort, port: number): CloseHelp {
  const P = proto(p).toUpperCase()
  const rules = `Get-NetFirewallPortFilter -Protocol ${P} | Where-Object LocalPort -eq ${port} | Get-NetFirewallRule`
    + ` | Where-Object { $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }`
  const monitoring = p.kind === 'monitoring'
  const restrict = !monitoring && (p.kind === 'remote' || WIN_REMOTE.has(port) || unconfirmed(p))
  const commands = [`${rules} | Format-Table Name, DisplayName, Profile`]
  if (monitoring || restrict) {
    commands.push(`${rules} | Set-NetFirewallRule -RemoteAddress ${monitoring ? 'MONITORING_IP' : 'LocalSubnet'}`)
  } else {
    commands.push(`New-NetFirewallRule -DisplayName 'Block ${P} ${port}' -Direction Inbound -Protocol ${P}`
      + ` -LocalPort ${port} -Action Block`)
  }
  return { way: 'windows', file: '', config: '', commands, monitoring, restrict }
}

export function closeHelp(p: ExposedPort, os: HelpOs = ''): CloseHelp {
  const port = Math.trunc(p.port)
  if (os === 'windows') return windowsHelp(p, port)
  if (p.origin === 'docker') {
    // опубликованный порт Docker ufw не закрывает: правила Docker в iptables идут раньше
    const inner = p.container_port > 0 ? Math.trunc(p.container_port) : port
    const suffix = proto(p) === 'udp' ? '/udp' : ''
    return {
      way: 'docker',
      file: 'docker-compose.yml',
      config: `ports:\n  - "127.0.0.1:${port}:${inner}${suffix}"`,
      commands: ['docker compose up -d'],
      monitoring: false,
    }
  }
  const deny = [`sudo ufw delete allow ${port}/${proto(p)}`, `sudo ufw deny ${port}/${proto(p)}`]
  const monitoring = p.kind === 'monitoring'
  const firewall = monitoring
    ? [`sudo ufw allow from MONITORING_IP to any port ${port} proto ${proto(p)}`, ...deny]
    : deny
  if (p.origin === 'systemd') {
    const unit = /^[\w@.-]+\.socket$/.test(p.unit) ? p.unit : 'NAME.socket'
    return {
      way: 'socket',
      file: `sudo systemctl edit ${unit}`,
      config: `[Socket]\nListenStream=\nListenStream=127.0.0.1:${port}`,
      commands: [`sudo systemctl restart ${unit}`, ...firewall],
      monitoring,
    }
  }
  const bind = BIND[p.name]
  return {
    way: 'service',
    file: bind ? bind[0] : '',
    config: bind ? bind[1](port) : '',
    commands: firewall,
    monitoring,
  }
}

/** Сколько строк в группах: для заголовка «9 служб · 1 опасно · 7 проверить · 1 ожидаемо». */
export function groupCounts(ports: readonly ExposedPort[]): Record<ExposureGroup, number> {
  const g = groupPorts(ports)
  return {
    danger: g.danger.length, check: g.check.length, expected: g.expected.length, inside: g.inside.length,
    closed: g.closed.length,
  }
}

/** Фильтр таблицы: все строки или одна группа. */
export type ExposureFilter = 'all' | ExposureGroup

/** Какие капсулы фильтра показать: «Слушает» и «Закрыто» - только если такие порты есть. */
export function exposureFilters(counts: Record<ExposureGroup, number>): ExposureFilter[] {
  return ['all', 'danger', 'check', 'expected', ...(counts.inside > 0 ? ['inside' as const] : []),
    ...(counts.closed > 0 ? ['closed' as const] : [])]
}

/** Ключ строки: один порт может быть открыт на нескольких адресах. */
export const portKey = (p: ExposedPort): string => `${p.ip}|${p.proto}|${p.port}`

const RANK: Record<ExposureGroup, number> = { danger: 0, check: 1, expected: 2, inside: 3, closed: 4 }

/** Порядок строк: опасно -> проверить -> ожидаемо -> слушает -> закрыто, внутри группы по порту. */
export function sortPorts(ports: readonly ExposedPort[]): ExposedPort[] {
  const rank = (p: ExposedPort) => RANK[GROUP_OF[p.verdict] ?? 'check']
  return [...ports].sort((a, b) => rank(a) - rank(b) || a.port - b.port
    || a.proto.localeCompare(b.proto) || a.ip.localeCompare(b.ip))
}

/** «Все» - порты, которые видны или могут быть видны снаружи: без «Только слушает» (не подтверждено снаружи,
 *  у них своя капсула; в «Что видно из интернета» они только сбивали с толку - рабочая панель, 14.12). */
export function filterPorts(ports: readonly ExposedPort[], filter: ExposureFilter): ExposedPort[] {
  return filter === 'all' ? ports.filter((p) => GROUP_OF[p.verdict] !== 'inside')
    : ports.filter((p) => (GROUP_OF[p.verdict] ?? 'check') === filter)
}

/** Строка, выбранная в таблице: прежняя, если она осталась в списке, иначе первая опасная, иначе первая. */
export function pickPort(sorted: readonly ExposedPort[], key: string | null): ExposedPort | null {
  return sorted.find((p) => portKey(p) === key)
    ?? sorted.find((p) => GROUP_OF[p.verdict] === 'danger')
    ?? sorted[0] ?? null
}

/** Доступен ли порт из интернета: по итогу фаервола (открыт всем, Docker в обход ufw),
 * без него (старый агент) - по скану снаружи. */
export function isReachable(p: ExposedPort, source: '' | 'scan' | 'host'): boolean {
  // правила пускают всех, но что интернет доходит до сервера, не подтверждено (за NAT, адреса не известны)
  if (unconfirmed(p)) return false
  if (p.reach) return p.reach === 'open' || p.reach === 'docker_bypass'
  return outsideState(p, source) === 'open'
}

/** Счетчик «снаружи доступно N из M». */
export function reachableCount(ports: readonly ExposedPort[], source: '' | 'scan' | 'host'): number {
  return ports.filter((p) => isReachable(p, source)).length
}

/** Сколько адресов в белом списке порта, включая не вошедшие в ответ. */
export const allowTotal = (p: ExposedPort): number => (p.allow?.length ?? 0) + Math.max(0, p.allow_more ?? 0)

/** Результат скана рядом с итогом фаервола: только если итог есть и скан этот порт проверял. */
export function scanBeside(p: ExposedPort, source: '' | 'scan' | 'host'): 'open' | 'closed' | '' {
  if (!p.reach) return ''
  const s = outsideState(p, source)
  return s === 'open' || s === 'closed' ? s : ''
}

/** Порты сервера, которые последний скан не проверял и про которые нет итога фаервола. */
export function unscannedCount(ports: readonly ExposedPort[]): number {
  return ports.filter((p) => p.outside === 'unscanned' && p.proto === 'tcp' && !p.reach).length
}

/** Что по скану снаружи. Старый ответ API без поля outside: порт из скана (без данных сервера) открыт. */
export function outsideState(p: ExposedPort, source: '' | 'scan' | 'host'): ExposedPort['outside'] {
  if (p.outside) return p.outside
  if (source !== 'scan' || p.origin) return ''
  return p.verdict === 'closed' ? 'closed' : 'open'
}

/** Служба в итоге скана для строки «открыто 2 (80 http, 443 https · nginx, версия скрыта)»:
 * text - «443 https · nginx 1.25.3», «версия скрыта» и CDN карточка добавляет с переводом. */
export type ScanServiceLabel = { text: string; hidden: boolean; cdn: string }

export function scanServiceLabels(scan: ScanSummary, multiIp = false): ScanServiceLabel[] {
  return scan.services.map((x) => {
    const product = [x.product, x.version].filter(Boolean).join(' ')
    const where = multiIp && x.ip ? `${x.ip}:${x.port}` : String(x.port)
    return {
      text: [`${where} ${x.service || '?'}`, product].filter(Boolean).join(' · '),
      hidden: !!x.product && !x.version && x.version_hidden,
      cdn: x.cdn,
    }
  })
}

/** Сколько адресов в итоге скана: при нескольких перед портом пишется адрес. */
export const scanIps = (scan: ScanSummary): number => new Set(scan.services.map((x) => x.ip)).size
