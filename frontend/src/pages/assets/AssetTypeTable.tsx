// Таблица одной вкладки списка объектов: свои колонки у каждого типа (assetTypes.ts columnsFor).
// На телефоне строки становятся карточками: подпись колонки берется из data-label (AssetsPage.css).
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react'
import type { Asset, HardeningSummaryRow, SiteLink } from '../../api'
import { CountryFlag } from '../../CountryFlag'
import { fmtDate, pluralKey } from '../../format'
import { GradeHex, SeverityMark } from '../../glyphs'
import { useI18n } from '../../i18n'
import { Icon } from '../../icons'
import { Menu, type MenuItem } from '../../Menu'
import { OsIcon } from '../../OsIcon'
import { StatusPill } from '../../ui'
import {
  findingsCell, fixCell, fixForms, HARDENING_HINT, TASK_FORMS, taskCell, VULN_FORMS, type FixCell, type TaskCell,
} from './assetCounts'
import { AssetBadges } from './AssetBadges'
import { MatchMark } from './MatchIssue'
import { engineIssue } from './matchIssue'
import { Breakable, CollectCell, ExpiryRing, HeadersDots, SeverityBars, TypeChip, viaText } from './AssetTypeViews'
import {
  CARDS_MAX, FIT_ALL, fitColumns, maxHide, OBJECT_MIN_REM, portsLine, visibleColumns, type AssetTab, type Column,
  type ColumnFit, type ColumnId,
} from './assetTypes'
import { ShowBadge } from './ShowThreshold'
import { PanelPill } from './SelfCheck'
import { useUiMode } from '../../uiMode'

const HEAD: Record<ColumnId, string> = {
  object: 'Объект', system: 'ОС и ядро', collect: 'Сбор', findings: 'Находки', containers: 'Контейнеры',
  exposed: 'Наружу', grade: 'Настройки', check: 'Последняя проверка', tls: 'TLS до', domain: 'Домен до',
  names: 'Имена в журналах', headers: 'Заголовки', hosts: 'Ответили хосты', nodes: 'Узлы', pods: 'Поды',
}
const OBJECT_HEAD: Record<AssetTab, string> = {
  host: 'Сервер', site: 'Сайт', network: 'Подсеть', cluster: 'Кластер', panel: 'Объект',
}

const colClass = (c: Column) => `col-${c.id}${c.opt ? ' col-opt' : ''}`

/** Ширина окна: на телефоне строки - карточки со всеми колонками. */
function useWidth(): number {
  const [width, setWidth] = useState(() => window.innerWidth)
  useEffect(() => {
    const onResize = () => setWidth(window.innerWidth)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])
  return width
}

/** Ширина места под таблицу. Ширина обертки не зависит от колонок (содержимое ее не растягивает), поэтому
 *  перерисовка не качается туда-обратно. Мерится до отрисовки. */
function useBoxWidth(ref: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(0)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const measure = () => setWidth(el.clientWidth)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [ref])
  return width
}

/** Какие необязательные колонки рисовать: по замеру отрисованной таблицы (assetTypes.ts fitColumns). Замер и
 *  перерисовка - до показа кадра, лишние колонки не мелькают. Другие строки (фильтр, поиск) - подбор заново. */
function useColumnFit(tab: AssetTab, rows: Asset[], box: RefObject<HTMLDivElement | null>): Column[] {
  const { simple } = useUiMode()
  const windowWidth = useWidth()
  const avail = useBoxWidth(box)
  const sig = `${tab}:${simple ? 's' : 'f'}:${rows.map((a) => a.id).join(',')}`
  const [state, setState] = useState<{ sig: string; fit: ColumnFit }>({ sig, fit: FIT_ALL })
  const fit = state.sig === sig ? state.fit : FIT_ALL
  if (state.sig !== sig) setState({ sig, fit: FIT_ALL })
  const cols = visibleColumns(tab, windowWidth, fit.hide, simple)
  useLayoutEffect(() => {
    const el = box.current
    const table = el?.querySelector('table')
    const object = table?.querySelector('th.col-object')
    if (!el || !table || !object || windowWidth <= CARDS_MAX || !avail) return
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16
    const tableWidth = table.getBoundingClientRect().width
    const objectWidth = object.getBoundingClientRect().width
    // таблица шире места - колонка объекта уже сжата до своего минимума по содержимому
    const objectNeed = Math.max(OBJECT_MIN_REM[tab] * rem, tableWidth > el.clientWidth + 1 ? objectWidth : 0)
    const required = tableWidth - objectWidth + objectNeed
    setState((old) => {
      const next = fitColumns(old.fit, required, el.clientWidth, maxHide(tab, simple))
      return next === old.fit ? old : { sig: old.sig, fit: next }
    })
  }, [tab, sig, avail, windowWidth, fit.hide, box, simple])
  return cols
}

type Props = {
  tab: AssetTab
  rows: Asset[]
  /** все загруженные объекты: вложенные строки сайтов сервера берут из них находки */
  byId: ReadonlyMap<number, Asset>
  hard: ReadonlyMap<number, HardeningSummaryRow>
  paths: ReadonlyMap<number, string>
  selectedIds: ReadonlySet<number>
  /** чекбокс «выбрать все» в шапке (только у тех, кто может менять) */
  headLead?: ReactNode
  /** чекбокс и ручка перетаскивания строки */
  lead?: (a: Asset) => ReactNode
  menu: (a: Asset) => MenuItem[]
  expanded: ReadonlySet<number>
  onExpand: (id: number) => void
  onOpen: (id: number) => void
  now: number
}

export function AssetTypeTable(props: Props) {
  const { t } = useI18n()
  const { tab, rows } = props
  const box = useRef<HTMLDivElement>(null)
  const cols = useColumnFit(tab, rows, box)
  return (
    <div ref={box} className={`registry asset-registry-table asset-type-table asset-type-${tab}`}>
      <table className="data clickable">
        <thead><tr>
          {cols.map((c) => (
            <th key={c.id} className={colClass(c)}>
              {c.id === 'object' ? <span className="registry-object">{props.headLead}{t(OBJECT_HEAD[tab])}</span>
                : t(c.id === 'check' && tab === 'site' ? 'Последний скан' : HEAD[c.id])}
            </th>
          ))}
          <th className="asset-registry-action" aria-label={t('Действия')} />
        </tr></thead>
        <tbody>
          {rows.map((a) => <Row key={a.id} asset={a} cols={cols} {...props} />)}
        </tbody>
      </table>
    </div>
  )
}

function Row({ asset: a, cols, ...p }: Omit<Props, 'rows' | 'headLead'> & { asset: Asset; cols: Column[] }) {
  const { t } = useI18n()
  const f = a.facts
  const sites = f?.sites ?? []
  const open = p.expanded.has(a.id)
  const cell = (c: Column, label: string, body: ReactNode) => (
    <td key={c.id} className={colClass(c)} data-label={label}>{body}</td>
  )
  return (
    <>
      <tr data-asset-id={a.id} className={p.selectedIds.has(a.id) ? 'asset-row-selected' : undefined}
        onClick={(e) => {
          if (!(e.target as Element).closest('a, button, .menu-wrap, [data-asset-drag], [data-asset-select]')) p.onOpen(a.id)
        }}>
        {cols.map((c) => {
          const label = t(c.id === 'check' && p.tab === 'site' ? 'Последний скан' : HEAD[c.id])
          return cell(c, label, c.id === 'object'
            ? <ObjectCell asset={a} {...p} open={open} sites={sites} />
            : <Value id={c.id} asset={a} hard={p.hard} now={p.now} />)
        })}
        <td className="asset-registry-action">
          <Menu className="asset-row-menu" title={t('Действия')} label={<span aria-hidden="true">⋯</span>} items={p.menu(a)} />
        </td>
      </tr>
      {open && sites.length > 0 && (
        <tr className="asset-sites-row" data-sites-of={a.id}>
          <td colSpan={cols.length + 1}>
            <ul className="asset-site-links" aria-label={t('Сайты на сервере {name}', { name: a.name })}>
              {sites.map((s) => <NestedSite key={s.id} link={s} site={p.byId.get(s.id)} now={p.now} />)}
            </ul>
          </td>
        </tr>
      )}
    </>
  )
}

function ObjectCell({ asset: a, lead, paths, open, sites, onExpand, tab }: Omit<Props, 'rows' | 'headLead'> & {
  asset: Asset; open: boolean; sites: SiteLink[]
}) {
  const { t } = useI18n()
  const f = a.facts
  // адрес не повторяет имя: у сайта https://bakery.example.com и bakery.example.com - одно и то же
  const bare = a.target.replace(/^https?:\/\//, '').replace(/\/$/, '')
  const sameTarget = a.name === a.target || a.name === a.target + '/' || a.name === bare
  const path = a.group_id === null ? undefined : paths.get(a.group_id)
  const runsOn = f?.runs_on ?? []
  return (
    <div className="registry-object">
      {lead?.(a)}
      <span className="registry-kind"><TypeChip tab={tab} /></span>
      <div className="registry-object-text">
        {/* имя переносится только после . - / _, полностью - в подсказке */}
        <span className="registry-name">
          <a href={`#/assets/${a.id}`} title={a.name}><Breakable text={a.name} /></a><ShowBadge asset={a} />
        </span>
        {tab === 'panel' ? <span className="small muted"><PanelPill /></span> : (
          // ОС, флаг, адрес и группа - одной строкой под именем
          <span className="small muted registry-sub">
            {tab === 'host' && <OsIcon osId={f?.os_id} osName={f?.os_name} />}
            <CountryFlag code={f?.country} />
            {!sameTarget && <span className="mono registry-target"><Breakable text={a.target} /></span>}
            {path && <span className="asset-registry-path" title={path}><Icon name="folder" size={12} />{path}</span>}
          </span>
        )}
        {tab === 'site' && runsOn.length > 0 && (
          <span className="small registry-runs-on">
            <Icon name="server" size={13} />
            {runsOn.map((h, i) => (
              <span key={h.id}>{i > 0 && ', '}<a href={`#/assets/${h.id}`} title={h.name}><Breakable text={h.name} /></a></span>
            ))}
            {runsOn[0].via && <span className="muted"> · {viaText(runsOn[0], t)}</span>}
          </span>
        )}
        {tab === 'panel' && path && <span className="small muted asset-registry-path">{path}</span>}
        {tab === 'panel' && <AssetBadges asset={a} />}
        {tab === 'host' && sites.length > 0 && (
          <button type="button" className="link small asset-sites-toggle" aria-expanded={open}
            onClick={() => onExpand(a.id)}>
            <Icon name="globe" size={13} />
            {t('Сайты на сервере: {n}', { n: sites.length })}
            <span aria-hidden="true" className="asset-sites-caret">{open ? '▾' : '▸'}</span>
          </button>
        )}
      </div>
    </div>
  )
}

function Value({ id, asset: a, hard, now }: { id: ColumnId; asset: Asset; hard: Props['hard']; now: number }) {
  const { t, lang } = useI18n()
  const f = a.facts
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  switch (id) {
    case 'system':
      // ядро целиком, перенос только по дефисам; полностью - и в подсказке
      return f?.os_name ? <span className="os-cell">
        <span className="os-name">{f.os_name}</span>
        {f.kernel && <span className="small muted mono kernel" title={f.kernel}><Breakable text={f.kernel} after="-" /></span>}
      </span> : <span className="muted">{t('Нет данных')}</span>
    case 'collect':
      return <CollectCell asset={a} now={now} />
    case 'containers':
      return f?.containers ? <span className="cell-icon"><Icon name="container" size={14} />{f.containers}</span>
        : <span className="muted">{f?.containers === 0 ? '0' : '—'}</span>
    case 'exposed': {
      const line = portsLine(f?.open_ports)
      if (!line) return <span className="muted">{t('Нет данных')}</span>
      if (!line.shown.length) return <span className="muted">{t('ничего')}</span>
      return <span className="port-chips" title={[...new Set(f?.open_ports ?? [])].sort((x, y) => x - y).join(', ')}>
        {line.shown.map((port) => <span key={port} className="port-chip">{port}</span>)}
        {line.more > 0 && <span className="port-chip port-chip-more">+{line.more}</span>}
      </span>
    }
    case 'grade': {
      // балл защищенности настроек (CIS), не уязвимости: тише цифры «к исправлению»
      const score = hard.get(a.id)
      if (!score?.grade || score.score == null) return <span className="muted">—</span>
      return <a className="registry-score" href={`#/assets/${a.id}/hardening`} title={t(HARDENING_HINT)}>
        <GradeHex grade={score.grade} score={score.score} size={20} />
        <span className="registry-score-num" aria-hidden="true">{score.grade} {score.score}</span>
      </a>
    }
    case 'findings':
      return a.kind === 'host' && a.system !== 'panel' ? <HostFindings asset={a} /> : <Findings asset={a} />
    case 'tls':
      return <ExpiryRing iso={f?.tls_not_after} now={now} kind="tls" />
    case 'domain':
      return <ExpiryRing iso={f?.domain_expires_at} now={now} kind="domain" />
    case 'names':
      return f?.cert_names ? <span className="names-cell">
        <span>{many(f.cert_names, ['{n} имя', '{n} имени', '{n} имен'])}</span>
        {(f.cert_names_new ?? 0) > 0 && <span className="pill names-new" title={t('Появились за последние 30 дней')}>
          {t('+{n} новых', { n: f.cert_names_new ?? 0 })}</span>}
      </span> : <span className="muted">{t('Нет данных')}</span>
    case 'headers':
      return <HeadersDots present={f?.sec_headers} />
    case 'hosts':
      return f?.hosts_up != null ? <span className="cell-icon"><Icon name="server" size={14} />{f.hosts_up}</span>
        : <span className="muted">{t('Нет данных')}</span>
    case 'nodes':
      return f?.nodes != null ? <span className="cell-icon"><Icon name="cluster" size={14} />{f.nodes}</span>
        : <span className="muted">{t('Нет данных')}</span>
    case 'pods':
      return f?.pods != null ? <span className="cell-icon"><Icon name="container" size={14} />{f.pods}</span>
        : <span className="muted">{t('Нет данных')}</span>
    case 'check':
      return <>
        {a.last_job_status === 'succeeded' && a.last_job_profile === 'passive' &&
          (a.last_job_kind === 'external' || a.last_job_kind === 'discovery') ? (
          <span className="small">{t('Пассивный сбор завершен')}</span>
        ) : a.last_job_status ? <StatusPill status={a.last_job_status} /> :
          <span className="muted">{a.last_job_at ? t('Нет данных') : t('Еще не проверяли')}</span>}
        {a.last_job_at && <span className="small muted">{fmtDate(a.last_job_at, lang)}</span>}
      </>
    default:
      return null
  }
}

type T = ReturnType<typeof useI18n>['t']

/** Подсказка к «к исправлению»: все остальное, что есть у объекта, - ничего не спрятано. */
function fixTitle(a: Asset, cell: FixCell, t: T): string {
  const f = a.findings
  const v = a.vuln
  const tasks = taskCell(v)
  return [
    tasks ? t('Задачи к исправлению: {n} - то, что делать руками: одно обновление закрывает много уязвимостей', { n: tasks.tasks }) : '',
    t('К исправлению: {n} - уязвимости пакетов P1 и P2, находки сканов критичные и высокие', { n: cell.fix }),
    t('Уязвимости пакетов: P1 {a} · P2 {b} · P3 {c} · P4 {d}',
      { a: cell.prios.P1, b: cell.prios.P2, c: cell.prios.P3, d: cell.prios.P4 }),
    v ? t('На разборе (нашел один движок из нескольких): {n}', { n: v.review }) : '',
    v ? t('Закрыто Ubuntu или поставщиком: {n}', { n: v.vendor_closed }) : '',
    t('Находки сканов: критичные {a} · высокие {b} · средние {c} · низкие {d}',
      { a: f.critical ?? 0, b: f.high ?? 0, c: f.medium ?? 0, d: f.low ?? 0 }),
    v?.fix_prev != null ? t('К исправлению 7 дней назад: {n}', { n: v.fix_prev }) : '',
    a.muted_open > 0 ? t('Скрыто порогом показа: {n}', { n: a.muted_open }) : '',
  ].filter(Boolean).join('\n')
}

/** Изменение «к исправлению» за неделю: рост - тревожно, снижение - хорошо. */
function FixTrend({ delta: d }: { delta: number | null }) {
  const { t } = useI18n()
  if (d == null || d === 0) return null
  return (
    <span className={`small fix-trend ${d > 0 ? 'fix-trend-up' : 'fix-trend-down'}`}
      aria-label={d > 0 ? t('за неделю больше на {n}', { n: d }) : t('за неделю меньше на {n}', { n: -d })}>
      <span aria-hidden="true">{d > 0 ? '↑' : '↓'}{Math.abs(d)}</span>
    </span>
  )
}

/** Главная цифра: задачи к исправлению (цвет по худшему), под ними мелко - уязвимости P1/P2 (у сайта - критичные
 *  и высокие находки, forms) и стрелка за неделю. Без задач в ответе API (до 0.11.0) - «к исправлению: N», как раньше. */
function FixLine({ cell, tasks, forms = VULN_FORMS }: {
  cell: FixCell
  tasks: TaskCell | null
  forms?: readonly [string, string, string]
}) {
  const { t, lang } = useI18n()
  const many = (n: number, f: readonly [string, string, string]) => t(pluralKey(n, lang, f), { n })
  if (tasks && tasks.tasks > 0) {
    return (
      <span className="fix-line fix-stack">
        <span className={`pill fix-pill ${tasks.tone === 'danger' ? 'pill-danger' : 'pill-warn'}`}>
          {many(tasks.tasks, TASK_FORMS)}</span>
        <span className="fix-vulns">
          <span className="small muted">{many(cell.fix, forms)}</span>
          <FixTrend delta={cell.delta} />
        </span>
      </span>
    )
  }
  return (
    <span className="fix-line">
      {cell.fix > 0
        ? <span className={`pill fix-pill ${cell.tone === 'danger' ? 'pill-danger' : 'pill-warn'}`}>
          {t('к исправлению: {n}', { n: cell.fix })}</span>
        : <span className="small muted">{t('к исправлению нет')}</span>}
      <FixTrend delta={cell.delta} />
    </span>
  )
}

/** Сервер: главное - сколько задач к исправлению; гистограмма находок сканов рядом, остальное в подсказке. */
function HostFindings({ asset: a }: { asset: Asset }) {
  const { t } = useI18n()
  const { total, packages } = findingsCell(a.findings, a.packages)
  const cell = fixCell(a.findings, a.packages, a.vuln?.fix_prev)
  const tasks = taskCell(a.vuln)
  if (!total && !packages) {
    const seen = a.last_job_status === 'succeeded' || Boolean(a.facts?.os_name)
    const none = seen ? <span className="host-findings-text" title={fixTitle(a, cell, t)}><FixLine cell={cell} tasks={tasks} /></span>
      : <span className="muted">{t('Нет данных')}</span>
    // сопоставление неполное: «нет» может значить «не проверено»
    return engineIssue(a) ? <span className="host-findings-text">{none}<MatchMark asset={a} /></span> : none
  }
  return (
    <span className="host-findings" title={fixTitle(a, cell, t)}>
      <SeverityBars findings={a.findings} />
      <span className="host-findings-text">
        <FixLine cell={cell} tasks={tasks} />
        <MatchMark asset={a} />
      </span>
    </span>
  )
}

/** Сайт, подсеть, кластер, панель: находки сканов по важности и, как у сервера, задачи к исправлению (правила
 *  сканов, образы, компоненты панели); под ними мелко - критичные и высокие находки сайта или уязвимости P1/P2. */
function Findings({ asset: a }: { asset: Asset }) {
  const { t } = useI18n()
  const { levels, total, packages } = findingsCell(a.findings, a.packages)
  const cell = fixCell(a.findings, a.packages, a.vuln?.fix_prev)
  const tasks = taskCell(a.vuln)
  return <>
    {levels.length ? <>
      <span className="registry-tally">
        {levels.map((level, i) => <SeverityMark key={level} level={level} count={a.findings[level]} label={i === 0} />)}
      </span>
      <span className="small muted">{t('Всего: {n}', { n: total })}</span>
    </> : packages === 0 && !tasks?.tasks && <span className="muted">{a.last_job_status === 'succeeded' ? '0' : t('Нет данных')}</span>}
    {(tasks ? tasks.tasks > 0 || packages > 0 : packages > 0 || cell.fix > 0) && (
      <span className="registry-pkg small" title={fixTitle(a, cell, t)}>
        <FixLine cell={cell} tasks={tasks} forms={fixForms(a.kind)} />
      </span>
    )}
  </>
}

/** Вложенная строка сайта под сервером: через что работает, срок TLS, находки (если сайт в списке). */
function NestedSite({ link, site, now }: { link: SiteLink; site?: Asset; now: number }) {
  const { t } = useI18n()
  const levels = site ? findingsCell(site.findings, site.packages).levels : []
  return (
    <li className="asset-site-link">
      <TypeChip tab="site" />
      <span className="asset-site-name">
        <a href={`#/assets/${link.id}`}>{link.name}</a>
        <span className="small muted">{[t('сайт'), viaText(link, t)].filter(Boolean).join(' · ')}</span>
      </span>
      <ExpiryRing iso={site?.facts?.tls_not_after ?? link.tls_not_after} now={now} kind="tls" />
      <span className="registry-tally">
        {site ? (levels.length ? levels.map((level) => <SeverityMark key={level} level={level} count={site.findings[level]} />)
          : <span className="small muted">{site.last_job_status === 'succeeded' ? t('находок нет') : t('Нет данных')}</span>) : null}
      </span>
    </li>
  )
}
