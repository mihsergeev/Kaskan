import { useId, useRef, useState } from 'react'
import {
  setExpectedPort, type AssetExposure, type ExposedPort, type PortVerdict, type ScanSummary, type ServiceKind,
} from '../../api'
import { lookup } from '../../apiShape'
import { errorText } from '../../errors'
import { fmtDate, fmtDay, pluralKey } from '../../format'
import { useI18n } from '../../i18n'
import { Icon, IconChip, type IconName, type Tone } from '../../icons'
import { EmptyState } from '../../illustrations'
import { CopyBox } from './HostPanel'
import {
  allowTotal, canClose, canMark, closeHelp, exposureFilters, filterPorts, groupCounts, outsideState, pickPort, portKey,
  reachableCount, scanBeside, scanIps, scanServiceLabels, sortPorts, unconfirmed, unscannedCount, natScanIp, GROUP_OF,
  type ExposureFilter, type HelpOs,
} from './exposureView'
import { HelpLink } from '../../help/HelpLink'
import { FINDINGS_FORMS } from './ShowThreshold'
import './ExposureCard.css'

type T = (s: string, p?: Record<string, string | number>) => string
type Source = AssetExposure['source']

const KIND: Record<Exclude<ServiceKind, ''>, [string, IconName]> = {
  web: ['веб', 'globe'],
  ssh: ['SSH', 'terminal'],
  proxy: ['прокси', 'proxy'],
  monitoring: ['мониторинг', 'activity'],
  admin: ['панель управления', 'gauge'],
  db: ['база данных', 'database'],
  docker: ['Docker API', 'container'],
  k8s: ['Kubernetes', 'cluster'],
  mail: ['почта', 'mail'],
  dns: ['DNS', 'network'],
  vpn: ['VPN', 'lock'],
  files: ['файлы', 'folder'],
  remote: ['удаленный доступ', 'monitor'],
  queue: ['очередь сообщений', 'list'],
  other: ['служба', 'plug'],
}

const VERDICT: Record<PortVerdict, [string, Tone]> = {
  extra: ['лишнее', 'danger'],
  danger: ['опасно', 'danger'],
  issues: ['есть находки', 'medium'],
  unusual: ['проверить', 'medium'],
  accepted: ['принятый риск', 'neutral'],
  expected: ['ожидаемо', 'ok'],
  closed: ['закрыто', 'neutral'],
  limited: ['по списку', 'neutral'],
  listening: ['слушает', 'neutral'],
  nat: ['проброс?', 'medium'],
}

/** Капсулы фильтра: подпись и цвет точки. */
const FILTER: Record<ExposureFilter, [string, Tone | null]> = {
  all: ['Все', null],
  danger: ['Опасно', 'danger'],
  check: ['Проверить', 'medium'],
  expected: ['Ожидаемо', 'ok'],
  inside: ['Только слушает', 'neutral'],
  closed: ['Закрыто', 'neutral'],
}

const verdictOf = (p: ExposedPort): [string, Tone] => {
  if (p.wanted && p.verdict === 'expected') return ['нужен снаружи', 'ok']
  // снаружи не подтверждено: по опасной или спорной службе - совет по настройке, а не тревога
  if (p.verdict === 'listening' && (p.risk === 'danger' || p.risk === 'check')) return ['совет', 'neutral']
  return lookup(VERDICT, p.verdict, VERDICT.unusual)
}

const kindOf = (p: ExposedPort): [string, IconName] => (p.kind && KIND[p.kind]) || ['неизвестная служба', 'plug']

/** Совет по службе, которая слушает на всех интерфейсах, а снаружи не проверялась. */
function adviceText(p: ExposedPort, t: T): string {
  if (p.risk === 'danger') {
    if (p.kind === 'docker') return t('Совет: Docker API на всех интерфейсах - это полный доступ к серверу для всех, кто до него достучится. Пусть слушает только сокет или 127.0.0.1.')
    return t('Совет: такую службу в интернете ищут и перебирают боты. Пусть она слушает только нужный адрес или фаервол пускает к ней только свои сети - тогда случайный проброс или публичный адрес ее не откроют.')
  }
  if (p.risk === 'check') return t('Совет: проверьте, кому нужна эта служба, и ограничьте ее фаерволом своими сетями.')
  return ''
}

/** Почему такая оценка: короткое пояснение в панели деталей. */
function hint(p: ExposedPort, e: AssetExposure, t: T, lang: 'ru' | 'en'): string {
  if (p.verdict === 'nat') {
    return t('Сервер за NAT, а на адресе выхода {ip} этот порт открыт. Если шлюз пробрасывает его на этот сервер, служба видна из интернета. Проверьте правило проброса на шлюзе.', { ip: e.nat_ip })
  }
  if (p.verdict === 'listening') {
    const base = e.place === 'nat'
      ? t('Слушает на всех интерфейсах. Сервер за NAT ({ip}): из интернета порт виден, только если шлюз его пробрасывает, а этого панель не знает.', { ip: e.nat_ip })
      : t('Слушает на всех интерфейсах, снаружи не проверялось: доступен ли порт из интернета, не известно.')
    return [base, adviceText(p, t)].filter(Boolean).join(' ')
  }
  if (p.wanted) return t('отмечен нужным снаружи')
  switch (p.verdict) {
    case 'extra': return t('панель считает, что порт не должен быть открыт наружу')
    case 'accepted': return p.accepted_until ? t('риск принят до {date}', { date: fmtDay(p.accepted_until, lang) }) : t('риск принят бессрочно')
    case 'issues': return t('находок на порту: {n}', { n: p.findings })
    case 'limited': return t('по правилам фаервола порт открыт только адресам из белого списка')
    case 'closed':
      if (p.probe_note === 'upstream') return t('правила сервера пускают всех, но узел проверки не достучался: порт закрыт снаружи сервера')
      if (p.scan_note === 'upstream') return t('правила сервера пускают всех, но скан снаружи не достучался: порт закрыт снаружи сервера')
      if (probeProof(p) && !p.firewall) return t('узел проверки не достучался до порта')
      if (p.reach === 'filtered') return t('фаервол сервера не пускает к порту никого из интернета')
      return t('сканер панели не достучался: похоже, порт закрыт фаерволом')
    case 'danger':
      if (p.kind === 'docker') return t('Docker API снаружи - это полный доступ к серверу')
      if (p.kind === 'admin') return t('панель управления лучше закрыть или пускать только через VPN')
      return t('такие службы в интернете ищут и перебирают боты')
    case 'unusual':
      if (p.kind === 'monitoring') return t('агент мониторинга: нужен только серверу мониторинга')
      if (p.kind === 'proxy') return t('открытый прокси: проверьте, что нужен пароль или список адресов')
      return t('нестандартный порт: нужен ли он снаружи?')
    default: return t('обычная публичная служба')
  }
}

/** Результат узла - доказательство: кроме «открыт» с узла, который сам в белом списке порта. */
const probeProof = (p: ExposedPort): boolean => !!p.probe && !(p.probe_allowed && p.probe === 'open')

const PROBE_STATE: Record<string, string> = { open: 'открыт', closed: 'закрыт', filtered: 'фильтруется', error: 'ошибка проверки' }

/** Строка узла под итогом «Снаружи»: «с узла probe-de: открыт · узел в списке». */
function probeText(p: ExposedPort, t: T): string {
  const main = p.probe || (p.probes.length > 0 ? p.probes[0].state : '')
  if (!main) return ''
  const node = p.probe ? p.probe_node : p.probes[0].node
  const base = t('с узла {node}: {state}', { node, state: t(PROBE_STATE[main] ?? main) })
  const note = p.probe_allowed ? t('узел в списке') : p.probe_note === 'mismatch' ? t('расходится с правилами') : ''
  return [base, note].filter(Boolean).join(' · ')
}

/** Колонка «Снаружи»: итог по узлам проверки и правилам фаервола; без них (старый агент) - по скану.
 * Не подтвержденное снаружи - «не проверялось» или «за NAT», даже если правила пускают всех. */
function outsideText(p: ExposedPort, e: AssetExposure, t: T): [string, string] {
  const source: Source = e.source
  if (p.verdict === 'nat') return [t('открыт на адресе NAT'), 'exp-out-limited']
  if (unconfirmed(p)) {
    if (e.place === 'nat') return [t('за NAT, не известно'), 'exp-out-none']
    if (p.reach === 'open' || p.reach === 'docker_bypass') return [t('правила пускают всех, снаружи не проверялось'), 'exp-out-none']
    return [t('не проверялось'), 'exp-out-none']
  }
  switch (p.reach) {
    case 'open': return [p.firewall === 'open' ? t('открыт всем') : t('доступен'), 'exp-out-open']
    case 'docker_bypass': return [t('Docker в обход ufw'), 'exp-out-open']
    case 'allowlist': return [t('только с адресов ({n})', { n: allowTotal(p) }), 'exp-out-limited']
    case 'filtered': return [p.scan_note === 'upstream' || p.probe_note === 'upstream' ? t('закрыт снаружи сервера')
      : p.firewall === 'filtered' ? t('закрыт фаерволом') : t('закрыт'), 'exp-out-closed']
    case 'unknown': return [t('не ясно'), 'exp-out-none']
  }
  const state = outsideState(p, source)
  if (state === 'open') return [t('доступен'), 'exp-out-open']
  if (state === 'closed') return [t('закрыт'), 'exp-out-closed']
  if (state === 'unscanned') return [p.proto === 'udp' ? t('UDP не проверяется') : t('не проверялся'), 'exp-out-none']
  return [t('не проверялось'), 'exp-out-none']
}

/** Мелкая строка под итогом: что увидел скан и что с ним не так. */
function scanText(p: ExposedPort, source: Source, t: T): string {
  const s = scanBeside(p, source)
  if (!s) return ''
  const base = s === 'open' ? t('скан: открыт') : t('скан: закрыт')
  const note = p.scan_note === 'allowlisted' ? t('панель в списке')
    : p.scan_note === 'likely' ? t('похоже, панель в списке')
      : p.scan_note === 'mismatch' ? t('расходится с правилами') : ''
  return [base, note].filter(Boolean).join(' · ')
}

/** Пояснения к итогу фаервола и узлов проверки в панели порта. */
function FirewallNotes({ p, exposure }: { p: ExposedPort; exposure: AssetExposure }) {
  const { t } = useI18n()
  const egress = exposure.egress.join(', ')
  const notes: string[] = []
  if (p.probe_allowed) {
    notes.push(t('Адрес узла {node} в белом списке этого порта: его «открыт» не значит, что порт открыт для остальных. Такой результат - не доказательство.', { node: p.probe_node }))
  }
  if (p.probe_note === 'mismatch') {
    notes.push(t('Узел {node} достучался, хотя по правилам сервера порт для него закрыт: похоже, часть правил агент не разобрал. «Снаружи» - по узлу.', { node: p.probe_node }))
  } else if (p.probe_note === 'upstream') {
    notes.push(t('Правила сервера пускают всех, но узел {node} не достучался: похоже, порт закрывает фаервол провайдера или сети. Если его снимут, порт будет открыт всем.', { node: p.probe_node }))
  }
  if (p.proto === 'udp' && exposure.nodes > 0) notes.push(t('UDP с узла не проверяется.'))
  if (p.scan_note === 'allowlisted') {
    notes.push(t('Адрес сканера панели ({egress}) в белом списке этого порта: скан видит порт открытым, а для остальных он закрыт. Внешний скан этого порта неточен, итог - по правилам фаервола.', { egress }))
  } else if (p.scan_note === 'likely') {
    notes.push(exposure.egress.length > 0
      ? t('Скан достучался, хотя порт открыт только белому списку, а адреса панели ({egress}) в показанной части списка нет. Похоже, сканер выходит с другого адреса: задайте KASKAN_SCAN_EGRESS.', { egress })
      : t('Скан достучался, хотя порт открыт только белому списку: похоже, адрес панели в нем. Адрес выхода сканера неизвестен - задайте KASKAN_SCAN_EGRESS или KASKAN_PANEL_URL.'))
  } else if (p.scan_note === 'mismatch') {
    notes.push(t('Скан расходится с правилами сервера: по ним порт закрыт для адреса панели, а скан достучался. Возможно, часть правил агент не разобрал, поэтому оценка - по скану.'))
  } else if (p.scan_note === 'upstream' && p.probe_note !== 'upstream') {
    notes.push(t('Похоже, порт закрывает фаервол провайдера или сети. Если его снимут, порт будет открыт всем.'))
  }
  if (p.reach === 'docker_bypass') {
    notes.push(t('Порт опубликован Docker: соединения идут через FORWARD и правила Docker, запрет в ufw на них не действует.'))
  }
  if (p.via === 'docker' && p.reach === 'allowlist') {
    notes.push(t('Порт опубликован Docker, белый список задан в цепочке DOCKER-USER.'))
  }
  if (p.reach === 'unknown' && p.fw_reason) {
    notes.push(t('Правила фаервола не разобрать: {reason}.', { reason: p.fw_reason }))
  }
  if (p.ifaces.length > 0) {
    notes.push(t('Через {ifaces} порт тоже открыт: это сеть mesh/VPN, а не интернет.', { ifaces: p.ifaces.join(', ') }))
  }
  if (notes.length === 0 && p.probes.length < 2) return null
  return (
    <div className="exp-fw-notes">
      {notes.map((n) => <p key={n} className="exp-why">{n}</p>)}
      {p.probes.length > 1 && <ProbeList p={p} />}
    </div>
  )
}

/** Результаты всех узлов по порту, когда узлов больше одного. */
function ProbeList({ p }: { p: ExposedPort }) {
  const { t, lang } = useI18n()
  return (
    <ul className="exp-probes small">
      {p.probes.map((x) => (
        <li key={x.node + '|' + x.ip}>
          {t('с узла {node}: {state}', { node: x.node, state: t(PROBE_STATE[x.state] ?? x.state) })}
          {x.allowed ? ' · ' + t('узел в списке') : ''}
          <span className="muted"> · {fmtDay(x.at, lang)}</span>
        </li>
      ))}
    </ul>
  )
}

/** «Как закрыть» для белого списка: порт уже закрыт, кроме этих адресов. */
function AllowList({ p }: { p: ExposedPort }) {
  const { t } = useI18n()
  return (
    <div className="exp-close">
      <h5>{t('Как закрыть')}</h5>
      <p className="exp-why">{t('Уже закрыт для всех, кроме адресов:')}</p>
      <ul className="exp-allow mono small">
        {p.allow.map((a) => <li key={a}>{a}</li>)}
        {p.allow_more > 0 && <li className="muted">{t('и еще {n}', { n: p.allow_more })}</li>}
      </ul>
      <p className="muted small">{t('Лишние адреса уберите из правил фаервола сервера. Панель ничего на сервере не меняет.')}</p>
    </div>
  )
}

const SCAN_HEAD: Record<string, string> = {
  passive: 'Пассивный скан',
  standard: 'Стандартный скан',
  deep: 'Глубокий скан',
}

/** Итог последнего скана портов одной строкой: «Глубокий скан 01.12.2026, 21:35: проверено 65 535 портов,
 *  открыто 2 (80 http, 443 https · nginx, версия скрыта)». Не все порты (кончилось время) - так и сказано.
 *  natIp - скан проверял адрес выхода сервера за NAT, а не сам сервер: так и подписано. */
export function scanLineText(scan: ScanSummary, t: T, lang: 'ru' | 'en', natIp = ''): string {
  const head = (scan.kind === 'external' && scan.profile ? t(SCAN_HEAD[scan.profile] ?? 'Скан портов') : t('Скан портов'))
    + (natIp ? ' ' + t('адреса выхода (NAT) {ip}', { ip: natIp }) : '')
  const when = scan.at ? ' ' + fmtDate(scan.at, lang) : ''
  const checked = scan.checked === null ? t('сколько портов проверено, неизвестно')
    : t(pluralKey(scan.checked, lang, ['проверен {n} порт', 'проверено {n} порта', 'проверено {n} портов']),
      { n: scan.checked.toLocaleString(lang === 'en' ? 'en-GB' : 'ru-RU') })
      + (scan.complete ? '' : ' (' + t('не все: кончилось время скана') + ')')
  const labels = scanServiceLabels(scan, scanIps(scan) > 1).map((x) => x.text
    + (x.hidden ? ', ' + t('версия скрыта') : '') + (x.cdn ? ' · ' + t('{name} (CDN)', { name: x.cdn }) : ''))
  if (scan.more > 0) labels.push(t('и еще {n}', { n: scan.more }))
  const opened = t('открыто {n}', { n: scan.open }) + (labels.length > 0 ? ` (${labels.join(', ')})` : '')
  return `${head}${when}: ${checked}, ${opened}`
}

/** «Что сделать» без задач к исправлению, когда скан снаружи был: что проверено и сколько находок ниже
 *  уровня «к исправлению» (ссылка на вкладку «Задачи»). */
export function ScanClear({ scan, findings, natIp = '', onTasks }: {
  scan: ScanSummary
  findings: number
  natIp?: string
  onTasks: () => void
}) {
  const { t, lang } = useI18n()
  return (
    <EmptyState kind="allClear" size="sm" title={t('Задач к исправлению нет')} text={scanLineText(scan, t, lang, natIp) + '.'}
      actions={findings > 0 ? (
        <button type="button" className="link small" onClick={onTasks}>
          {t('Ниже уровня «к исправлению»: {what} - на вкладке «Задачи»',
            { what: t(pluralKey(findings, lang, FINDINGS_FORMS), { n: findings }) })}
        </button>
      ) : <span className="muted small">{t('Других находок нет.')}</span>} />
  )
}

/** Продукт по скану с пометками: версия скрыта, перед службой CDN. */
function scanProduct(p: ExposedPort, t: T): string {
  if (!p.product) return ''
  return p.product + (p.version_hidden ? ', ' + t('версия скрыта') : '') + (p.cdn ? ' · ' + t('{name} (CDN)', { name: p.cdn }) : '')
}

/** Название: контейнер, служба systemd, процесс или служба по скану. */
function serviceName(p: ExposedPort, t: T): string {
  if (p.origin === 'docker') return p.container || p.name || t('контейнер Docker')
  if (p.origin === 'systemd') return p.name || t('служба systemd')
  if (p.origin === 'process') return p.name || p.process
  return p.name || p.service || p.product || '—'
}

/** Колонка «Образ / процесс»: образ контейнера, юнит systemd, процесс или продукт по скану. */
function sourceText(p: ExposedPort, t: T): string {
  if (p.origin === 'docker') return p.image || 'docker-proxy'
  if (p.origin === 'systemd') return p.unit || t('сокет-активация')
  if (p.origin === 'process') return p.process
  return p.product && p.product !== serviceName(p, t) ? scanProduct(p, t) : ''
}

/** Плитка «Слушает»: в блок попадают службы на всех интерфейсах; порт только из скана - по его адресу. */
function listenText(p: ExposedPort, e: AssetExposure, t: T): string {
  if (p.origin || e.source === 'host') return t('все интерфейсы')
  if (!e.host) return t('нет данных сервера')
  return p.ip || '—'
}

function CloseHint({ p, os }: { p: ExposedPort; os: HelpOs }) {
  const { t } = useI18n()
  const h = closeHelp(p, os)
  return (
    <div className="exp-help">
      {h.way === 'windows' ? <>
        <p>{t('В PowerShell от имени администратора найдите правила фаервола Windows, которые пускают к порту:')}</p>
        <CopyBox pre text={h.commands[0]} />
        <p>{h.monitoring ? t('Пусть они пускают только сервер мониторинга (вместо MONITORING_IP - его адрес):')
          : h.restrict ? t('Пусть они пускают только локальную подсеть (вместо LocalSubnet можно перечислить свои сети через запятую):')
            : t('Закройте порт блокирующим правилом: оно важнее разрешающих.')}</p>
        <CopyBox pre text={h.commands.slice(1).join('\n')} />
        {h.restrict && !h.monitoring && <p className="muted small">{t('Блокировать порт целиком не стоит: если вы сами подключаетесь через него или он нужен в сети, это отрежет и вас.')}</p>}
      </> : h.way === 'docker' ? <>
        <p>{t('Опубликуйте порт только на 127.0.0.1 в {file}', { file: p.compose ? `docker-compose.yml (${p.compose})` : h.file })}:</p>
        <CopyBox pre text={h.config} />
        <p>{t('Затем пересоздайте контейнер:')}</p>
        <CopyBox pre text={h.commands.join('\n')} />
        <p className="muted small">{t('ufw опубликованные порты Docker не закрывает: Docker пишет свои правила iptables раньше правил ufw.')}</p>
      </> : h.way === 'socket' ? <>
        <p>{t('Пусть сокет слушает только 127.0.0.1:')}</p>
        <CopyBox pre text={h.file} />
        <CopyBox pre text={h.config} />
        <p>{t('Затем перезапустите сокет или закройте порт фаерволом:')}</p>
        <CopyBox pre text={h.commands.join('\n')} />
      </> : <>
        {h.config && <>
          <p>{t('Пусть служба слушает только 127.0.0.1, в {file}:', { file: h.file })}</p>
          <CopyBox pre text={h.config} />
        </>}
        <p>{h.monitoring ? t('Или откройте порт только серверу мониторинга (вместо MONITORING_IP - его адрес):')
          : h.config ? t('Или закройте порт фаерволом:') : t('Закройте порт фаерволом или настройте службу слушать только 127.0.0.1:')}</p>
        <CopyBox pre text={h.commands.join('\n')} />
      </>}
      <p className="muted small">{t('Панель ничего не меняет на сервере: команды выполняете вы. После изменения проверьте снаружи еще раз.')}</p>
    </div>
  )
}

/** Панель деталей выбранного порта: откуда он, что видно снаружи, почему так оценен и как закрыть. */
function PortDetails({ p, exposure, id, assetId, canEdit, showIp, onTasks, onChanged }: {
  p: ExposedPort
  exposure: AssetExposure
  id: string
  assetId: number
  canEdit: boolean
  showIp: boolean
  onTasks?: () => void
  onChanged: (e: AssetExposure) => void
}) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [label, tone] = verdictOf(p)
  const [kindLabel, icon] = kindOf(p)
  const [outLabel, outClass] = outsideText(p, exposure, t)
  const state = outsideState(p, exposure.source)
  const scan = scanText(p, exposure.source, t)
  const probe = probeText(p, t)
  const mark = canEdit && canMark(p)
  const close = canClose(p)
  const risk = onTasks !== undefined && (p.findings > 0 || p.verdict === 'extra')
  const meta = [
    sourceText(p, t),
    p.origin === 'docker' && p.container_port > 0 ? t('порт {n} в контейнере', { n: p.container_port }) : '',
    showIp ? p.ip : '',
    p.proto || 'tcp',
  ].filter(Boolean).join(' · ')

  async function toggle() {
    setBusy(true)
    setError(null)
    try {
      onChanged(await setExpectedPort(assetId, { proto: p.proto, port: p.port, expected: !p.wanted }))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section id={id} className={`exp-detail tone-${tone}`} aria-label={t('Порт {port}', { port: p.port })}>
      <div className="exp-detail-head">
        <IconChip name={icon} tone={tone} size="lg" />
        <div className="exp-detail-name">
          <span className="exp-detail-port mono">{p.port}</span>
          <b className="break">{serviceName(p, t)}</b>
          <span className={`exp-verdict tone-${tone}`}>{t(label)}</span>
        </div>
        <div className="exp-detail-meta mono small">{meta}</div>
      </div>
      <dl className="exp-tiles">
        <div>
          <dt>{t('Слушает')}</dt>
          <dd className="break">{listenText(p, exposure, t)}</dd>
        </div>
        <div>
          <dt>{t('Снаружи')}</dt>
          <dd className={outClass}>{outLabel}
            {!p.reach && (state === 'open' || state === 'closed') && exposure.at
              && <span className="muted small"> · {t('скан {date}', { date: fmtDay(exposure.at, lang) })}</span>}
            {probe && <span className="exp-scan">{[probe, p.probe_at ? fmtDay(p.probe_at, lang) : ''].filter(Boolean).join(' · ')}</span>}
            {scan && <span className="exp-scan">{[scan, exposure.at ? fmtDay(exposure.at, lang) : ''].filter(Boolean).join(' · ')}</span>}
          </dd>
        </div>
        <div>
          <dt>{t('Тип')}</dt>
          <dd>{t(kindLabel)}</dd>
        </div>
        {p.product_how && (
          <div>
            <dt>{t('Служба по скану')}</dt>
            <dd className="break">{scanProduct(p, t)}
              <span className="exp-scan mono">{t('как определено: {how}', { how: p.product_how })}</span>
            </dd>
          </div>
        )}
      </dl>
      <p className="exp-why">{hint(p, exposure, t, lang)}</p>
      <FirewallNotes p={p} exposure={exposure} />
      {p.reach === 'allowlist' && !p.wanted && <AllowList p={p} />}
      {close && (
        <div className="exp-close">
          <h5>{unconfirmed(p) ? t('Как ограничить') : t('Как закрыть')}</h5>
          <CloseHint p={p} os={exposure.os} />
        </div>
      )}
      {(mark || risk) && (
        <div className="exp-detail-actions">
          {mark && <button type="button" className="ghost small-btn" disabled={busy} onClick={() => void toggle()}
            title={p.wanted ? undefined : t('Порт нужен снаружи: не считать его лишним для этого объекта')}>
            {p.wanted ? t('Снять отметку') : t('Нужен снаружи')}
          </button>}
          {risk && <button type="button" className="ghost small-btn" onClick={onTasks}
            title={t('Находка скана на этом порту: риск принимают в ее задаче')}>{t('Принять риск')}</button>}
        </div>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
    </section>
  )
}

/** Сервер за NAT: адрес выхода - не его адрес, скан и узлы по нему проверяют шлюз. */
function NatNote({ exposure }: { exposure: AssetExposure }) {
  const { t } = useI18n()
  const own = exposure.addresses.join(', ')
  return (
    <p className="exp-note">
      {t('Сервер за NAT: на его интерфейсах только внутренние адреса ({own}), в интернет он выходит через {ip}. Видно ли службу из интернета, зависит от пробросов на шлюзе, а их панель не знает.', { own, ip: exposure.nat_ip })}
      {' '}{exposure.scan_foreign
        ? t('Скан снаружи проверял адрес выхода, то есть шлюз: его порты серверу не приписаны, совпавшие помечены «проброс?».')
        : t('Скан адреса {ip} проверит шлюз, а не сервер: совпавшие порты будут помечены «проброс?».', { ip: exposure.nat_ip })}
    </p>
  )
}

/** Что видно из интернета: службы сервера и порты скана снаружи - таблица с фильтром и панель выбранного порта. */
export function ExposureCard({ exposure, assetId, canEdit = false, onScan, onTasks, onChanged }: {
  exposure: AssetExposure | null
  assetId?: number
  canEdit?: boolean
  /** открыть окно проверки снаружи (с объяснением, если активные проверки не разрешены) */
  onScan?: () => void
  onTasks?: () => void
  onChanged?: (e: AssetExposure) => void
}) {
  const { t, lang } = useI18n()
  const [filter, setFilter] = useState<ExposureFilter>('all')
  const [picked, setPicked] = useState<string | null>(null)
  // снаружи ничего не подтверждено: службы «Только слушает» свернуты, разворачивает человек
  const [showInside, setShowInside] = useState(false)
  const detailId = useId()
  const tableRef = useRef<HTMLDivElement>(null)
  const ports = exposure?.ports ?? []
  const counts = groupCounts(ports)
  const visible = ports.length - counts.inside
  const onlyInside = visible === 0 && counts.inside > 0
  const shown = sortPorts(filterPorts(ports, onlyInside ? 'inside' : filter))
  const selected = pickPort(shown, picked)
  const source = exposure?.source ?? ''
  const open = reachableCount(ports, source)
  const unscanned = unscannedCount(ports)
  const showIp = new Set(ports.map((p) => p.ip).filter(Boolean)).size > 1
  const editable = canEdit && assetId !== undefined && onChanged !== undefined
  const total = exposure?.host || source === 'host'
    ? t(pluralKey(ports.length, lang, ['{n} служба', '{n} службы', '{n} служб']), { n: ports.length })
    : t(pluralKey(ports.length, lang, ['{n} порт', '{n} порта', '{n} портов']), { n: ports.length })
  const summary = !exposure?.source ? '' : [
    onlyInside ? '' : ports.length > 0 ? total : '',
    // дата скана - в строке итога скана под заголовком
    source === 'scan' && exposure.scan ? '' : source === 'scan' && exposure.at ? t('скан снаружи {date}', { date: fmtDate(exposure.at, lang) })
      : exposure.probe_at ? '' : t('снаружи не проверялось'),
    exposure.probe_at ? t('узел проверки {date}', { date: fmtDate(exposure.probe_at, lang) }) : '',
    exposure.place === 'nat' ? t('сервер за NAT') : '',
  ].filter(Boolean).join(' · ')
  const natIp = natScanIp(exposure)

  /** Выбор строки; если панель под таблицей и не видна, прокрутить к ней. */
  function pick(p: ExposedPort) {
    setPicked(portKey(p))
    requestAnimationFrame(() => {
      const panel = document.getElementById(detailId)
      const table = tableRef.current
      if (!panel || !table) return
      const r = panel.getBoundingClientRect()
      if (r.top >= table.getBoundingClientRect().bottom - 1 && r.top > window.innerHeight - 120) {
        panel.scrollIntoView({ block: 'start', behavior: 'smooth' })
      }
    })
  }

  return (
    <div className="card exposure-card">
      <div className="card-head exp-head">
        <div className="exp-head-text">
          <h3 className="card-title-icon"><Icon name="globe" />{t('Что видно из интернета')}<HelpLink section="exposure" name={t('Что видно из интернета')} /></h3>
          {summary && <span className="muted small">{summary}</span>}
        </div>
        {exposure !== null && onScan && (
          <button type="button" className="ghost small-btn" onClick={onScan}>
            {source === 'scan' ? t('Проверить снова') : t('Проверить снаружи')}
          </button>
        )}
      </div>
      {exposure?.scan && <p className="exp-scanline small">{scanLineText(exposure.scan, t, lang, natIp)}</p>}
      {exposure?.place === 'nat' && <NatNote exposure={exposure} />}
      {exposure === null ? <p className="muted">{t('Загрузка…')}</p> : !exposure.source ? (
        <p className="muted">{t('Скана портов снаружи еще не было.')}</p>
      ) : ports.length === 0 ? (
        <p className="muted">{exposure.source === 'scan' ? t('Открытых портов не найдено.') : t('Служб на всех интерфейсах нет.')}</p>
      ) : onlyInside && !showInside ? (
        <div className="exp-note">
          <p>{t('Из интернета ничего не подтверждено: снаружи сервер не проверялся. Службы, которые слушают на всех интерфейсах, видны только агенту внутри сервера - это не значит, что они доступны из интернета.')}</p>
          <button type="button" className="ghost small-btn" onClick={() => setShowInside(true)}>
            {t('Службы на всех интерфейсах: {n}', { n: counts.inside })}
          </button>
        </div>
      ) : (
        <>
          {!onlyInside && <div className="exp-filters">
            <div className="exp-pills" role="radiogroup" aria-label={t('Какие порты показать')}>
              {exposureFilters(counts).map((f) => {
                const [label, tone] = FILTER[f]
                return (
                  <button key={f} type="button" role="radio" aria-checked={filter === f}
                    className={filter === f ? 'exp-pill exp-pill-on' : 'exp-pill'} onClick={() => setFilter(f)}>
                    {tone && <span className={`exp-dot tone-${tone}`} aria-hidden="true" />}
                    {t(label)} <span className="exp-pill-n">{f === 'all' ? visible : counts[f]}</span>
                  </button>
                )
              })}
            </div>
            {(source === 'scan' || exposure.firewall || exposure.probe_at) && <span className="muted small">{t('снаружи доступно {n} из {total}', { n: open, total: ports.length })}</span>}
          </div>}
          {onlyInside ? (
            <p className="exp-note">{t('Слушают на всех интерфейсах, снаружи не подтверждено: оценка - совет по настройке, а не открытый порт.')}
              {' '}<button type="button" className="link" onClick={() => setShowInside(false)}>{t('Свернуть')}</button></p>
          ) : exposure.source === 'host' && exposure.probe_at ? (
            <p className="exp-note">{t('Скана с адреса панели не было: «Снаружи» - по узлам проверки, а где их результата нет - по правилам фаервола сервера.')}</p>
          ) : exposure.source === 'host' && exposure.place !== 'nat' ? (
            <p className="exp-note">{exposure.firewall
              ? t('Снаружи не проверялось: «Снаружи» - по правилам фаервола сервера, которые прочитал агент. Скан снаружи покажет, что видно с адреса панели.')
              : t('Снаружи не проверялось: это службы, которые по данным сервера слушают на всех интерфейсах. Агент видит, что слушает, а скан снаружи - что реально открыто.')}</p>
          ) : unscanned > 0 && exposure.host && (
            <p className="exp-note">{t('Последний скан проверял не все порты сервера: без проверки - {n}. Новый внешний скан проверит и их.', { n: unscanned })}</p>
          )}
          <div className="exp-body">
            <div className="exp-table-wrap" ref={tableRef}>
              {shown.length === 0 ? <p className="muted exp-empty">{t('В этой группе портов нет.')}</p> : (
                <table className="exp-table">
                  <thead>
                    <tr>
                      <th className="exp-c-dot"><span className="exp-sr">{t('Оценка')}</span></th>
                      <th className="exp-c-port">{t('Порт')}</th>
                      <th className="exp-c-svc">{t('Служба')}</th>
                      <th className="exp-c-src">{t('Образ / процесс')}</th>
                      <th className="exp-c-out">{t('Снаружи')}</th>
                      <th className="exp-c-verdict">{t('Оценка')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((p) => {
                      const key = portKey(p)
                      const on = selected !== null && portKey(selected) === key
                      const [label, tone] = verdictOf(p)
                      const [outLabel, outClass] = outsideText(p, exposure, t)
                      const src = sourceText(p, t)
                      const name = serviceName(p, t)
                      const danger = GROUP_OF[p.verdict] === 'danger'
                      return (
                        <tr key={key} className={['exp-tr', danger ? 'exp-tr-danger' : '', on ? 'exp-tr-on' : ''].filter(Boolean).join(' ')}
                          onClick={() => pick(p)}>
                          <td className="exp-c-dot"><span className={`exp-dot tone-${tone}`} aria-hidden="true" /></td>
                          <td className="exp-c-port">
                            <button type="button" className="exp-pick mono" aria-pressed={on} aria-controls={detailId}
                              aria-label={t('Порт {port}: {name}', { port: p.port, name })}
                              onClick={(e) => { e.stopPropagation(); pick(p) }}>
                              {p.port}{p.proto !== 'tcp' && <span className="exp-proto">{p.proto}</span>}
                            </button>
                          </td>
                          <td className="exp-c-svc">
                            <b className="exp-ellipsis" title={name}>{name}</b>
                            <span className="exp-kind small muted">{t(kindOf(p)[0])}{showIp && p.ip ? ` · ${p.ip}` : ''}</span>
                          </td>
                          <td className="exp-c-src mono small"><span className="exp-ellipsis" title={src || undefined}>{src || '—'}</span></td>
                          <td className="exp-c-out small">
                            <span className={outClass}>{outLabel}</span>
                            {probeText(p, t) && <span className="exp-scan">{probeText(p, t)}</span>}
                            {scanText(p, source, t) && <span className="exp-scan">{scanText(p, source, t)}</span>}
                          </td>
                          <td className="exp-c-verdict"><span className={`exp-verdict tone-${tone}`}>{t(label)}</span></td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )}
            </div>
            {selected && (
              <PortDetails key={portKey(selected)} p={selected} exposure={exposure} id={detailId} assetId={assetId ?? 0}
                canEdit={editable} showIp={showIp} onTasks={onTasks} onChanged={(e) => onChanged?.(e)} />
            )}
          </div>
        </>
      )}
    </div>
  )
}
