import { useCallback, useEffect, useState } from 'react'
import {
  getDeepWindow,
  ApiError,
  reportUrl,
  assetExposure,
  assetHardening,
  assetTasks,
  cancelJob,
  checkScope,
  collectNow,
  collectorInfo,
  createSchedule,
  deleteAsset,
  deleteSchedule,
  getAsset,
  hostState,
  listConnections,
  listFindings,
  listGroups,
  listJobs,
  listSchedules,
  revokeScans,
  runJob,
  updateSchedule,
  type Asset,
  type AssetExposure,
  type AssetHardening,
  type AssetTasks,
  type CollectorInfo,
  type Finding,
  type Group,
  type HostConnection,
  type HostState,
  type Job,
  type JobKind,
  type Me,
  type Profile,
  type Schedule,
  type ScopeCheck,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDate } from '../../format'
import { groupPathLabels } from '../../groupPaths'
import { useI18n } from '../../i18n'
import { latestOnly } from '../../latest'
import { Icon, type IconName } from '../../icons'
import { INTERVALS, JOB_KIND_LABEL, KIND_LABEL, PROFILE_LABEL, jobKindText, jobOutcomeText, reasonText } from '../../labels'
import { JobLink, LoadFailed, Progress, ScopePill, StatusPill, tabListKeys } from '../../ui'
import { FindingModal } from '../findings/FindingModal'
import { FindingsTable } from '../findings/FindingsPage'
import { DeepWait, useDeepWindow, waitsForWindow } from '../scans/deepWindow'
import { JobModal } from '../scans/JobResult'
import { AiBriefMenu } from '../reports/AiBrief'
import { Modal } from '../../Modal'
import { CountryFlag } from '../../CountryFlag'
import { OsIcon } from '../../OsIcon'
import { AssetForm, KindIcon } from './AssetForm'
import { ClusterPanel } from './ClusterPanel'
import { KubeHint } from './KubeHint'
import { AlertList } from '../alerts/AlertsPage'
import { HardeningCard } from './HardeningCard'
import { SurfaceCard } from './SurfaceCard'
import { SiteLinksCard } from './AssetTypeViews'
import { ConnStateLine, ConnectWizard, Containers, HostPanel, SnapshotCard, uptimeText } from './HostPanel'
import { AgentBanner } from './AgentCta'
import { ScheduleHintBanner } from './ScheduleHint'
import { agentNeed } from './agentNeed'
import { connStateView, spanText, timeText } from './collectorState'
import { PackageVulnsCard } from '../findings/PackageVulns'
import { AssetShowDialog, ShowBanner, showButtonLabel } from './ShowThreshold'
import { HelpLink } from '../../help/HelpLink'
import { ActiveTests, ApproveButton, approvalNeeded, VerifyOwnership } from './ScanApproval'
import { LaterTasks, NoTasks, TaskBrief, TasksTab, type ResultState } from './AssetTasks'
import { laterFixTasks, topFixTasks } from './fixTaskView'
import { EmptyState } from '../../illustrations'
import { ScanClear, scanLineText } from './ExposureCard'
import { natScanIp } from './exposureView'
import { MatchBanner } from './MatchIssue'
import { ExposureCard, InfoCard, RecentEvents, ScanDataCard, ScanRows, ScoreCard, StatStrip, activeCollector } from './AssetOverview'
import { PanelPill, SelfCheckCard } from './SelfCheck'
import './AssetDetail.css'
import { pollVisible } from '../../poll'
import { ForSpecialist, useUiMode } from '../../uiMode'

type Tab = 'overview' | 'tasks' | 'packages' | 'hardening' | 'containers' | 'snapshot' | 'cluster' | 'surface' | 'history' | 'settings'
const TAB_IDS: Tab[] = ['overview', 'tasks', 'packages', 'hardening', 'containers', 'snapshot', 'cluster', 'surface', 'history', 'settings']
const TAB_LABEL: Record<Tab, string> = {
  overview: 'Обзор',
  tasks: 'Задачи',
  packages: 'Пакеты',
  hardening: 'Защищенность',
  containers: 'Контейнеры',
  snapshot: 'Снимок',
  cluster: 'Кластер',
  surface: 'Поверхность атаки',
  history: 'История',
  settings: 'Настройки',
}
const TAB_ICON: Record<Tab, IconName> = {
  overview: 'grid',
  tasks: 'list',
  packages: 'package',
  hardening: 'shield',
  containers: 'container',
  snapshot: 'camera',
  cluster: 'cluster',
  surface: 'globe',
  history: 'history',
  settings: 'gear',
}
const TOP_TASKS = 4
/** Вкладки простого вида (uiMode.tsx): что сделать и настройки объекта; остальные - под «Для специалиста». */
const SIMPLE_TABS: ReadonlySet<Tab> = new Set<Tab>(['overview', 'tasks', 'settings'])

/** #/assets/12/connect: открыть карточку сразу на мастере подключения агента (значок «без агента», обзор). */
function connectFromHash(): boolean {
  return window.location.hash.replace(/^#\/?/, '').split('/')[2] === 'connect'
}

/** Мастер подключения: agent - сразу команда агента, choose - выбор способа, pending - команда ожидающей установки. */
type Wizard = { start: 'agent' | 'choose'; pending?: HostConnection }

/** Вкладка из адреса: #/assets/12/tasks. */
function tabFromHash(): Tab {
  const part = window.location.hash.replace(/^#\/?/, '').split('/')[2] as Tab | undefined
  return part && TAB_IDS.includes(part) ? part : 'overview'
}

/** Пока у объекта идет проверка, следим за ней; закончилась - обновляем карточку. */
function useJobWatch(assetId: number, refresh: number, onDone: () => void) {
  const [active, setActive] = useState(false)
  const check = useCallback(() => {
    listJobs({ asset_id: assetId, limit: 5 })
      .then((rows) => setActive(rows.some((j) => j.status === 'queued' || j.status === 'running')))
      .catch(() => {})
  }, [assetId])
  useEffect(check, [check, refresh])
  const [wasActive, setWasActive] = useState(false)
  useEffect(() => {
    if (!active) return
    return pollVisible(check, 4000)
  }, [active, check])
  useEffect(() => {
    if (wasActive && !active) onDone()
    setWasActive(active)
  }, [active, wasActive, onDone])
}

export function AssetDetail({ id, me, onBack }: { id: number; me: Me; onBack: () => void }) {
  const { t, lang } = useI18n()
  const canEdit = me.role !== 'viewer'
  // подключения сервера выдает администратор (API подключений - AdminDep)
  const canConnect = me.role === 'admin'
  const [asset, setAsset] = useState<Asset | null>(null)
  const [groups, setGroups] = useState<Group[]>([])
  const [error, setError] = useState<string | null>(null)
  // 'ports' - «Проверить снаружи» из блока «Что видно из интернета»: сразу профиль со сканом портов
  const [checking, setChecking] = useState<boolean | 'ports'>(false)
  const [editing, setEditing] = useState(false)
  const [muting, setMuting] = useState(false)
  const [showHidden, setShowHidden] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const [tab, setTab] = useState<Tab>(tabFromHash)
  const [openTask, setOpenTask] = useState<string | null>(null)
  const [tasks, setTasks] = useState<AssetTasks | null>(null)
  const [tasksError, setTasksError] = useState<string | null>(null)
  const [hardening, setHardening] = useState<AssetHardening | null | undefined>(undefined)
  const [exposure, setExposure] = useState<AssetExposure | null>(null)
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [state, setState] = useState<HostState | null>(null)
  const [conns, setConns] = useState<HostConnection[]>([])
  const [connsReady, setConnsReady] = useState(false)
  const [kit, setKit] = useState<CollectorInfo | null>(null)
  const [wizard, setWizard] = useState<Wizard | null>(null)
  const [connectAsked, setConnectAsked] = useState(connectFromHash)
  const bump = useCallback(() => setRefresh((n) => n + 1), [])
  const { simple } = useUiMode()
  // простой вид: вкладки для специалиста раскрываются кнопкой (и сами, если открыта одна из них)
  const [expertTabs, setExpertTabs] = useState(false)
  const kind = asset?.kind
  // объект самой панели (самопроверка): сервер без коллектора и сканов, данные - SBOM компонентов
  const panel = asset?.system === 'panel'

  useEffect(() => {
    let current = true
    getAsset(id).then((a) => { if (current) setAsset(a) }).catch((err) => { if (current) setError(errorText(err, t)) })
    listGroups().then((rows) => { if (current) setGroups(rows) }).catch(() => {})
    assetExposure(id).then((v) => { if (current) setExposure(v) }).catch(() => {})
    listSchedules(id).then((v) => { if (current) setSchedules(v) }).catch(() => {})
    return () => { current = false }
  }, [id, t, refresh])
  useEffect(() => {
    let current = true
    assetTasks(id, lang).then((v) => { if (current) { setTasks(v); setTasksError(null) } })
      .catch((err) => { if (current) setTasksError(errorText(err, t)) })
    return () => { current = false }
  }, [id, lang, t, refresh])
  useEffect(() => {
    if ((kind !== 'host' && kind !== 'cluster') || panel) return
    let current = true
    assetHardening(id).then((v) => { if (current) setHardening(v) }).catch(() => { if (current) setHardening(null) })
    if (kind === 'host') {
      hostState(id).then((v) => { if (current) setState(v) }).catch(() => {})
      listConnections(id).then((v) => { if (current) { setConns(v); setConnsReady(true) } }).catch(() => {})
    }
    return () => { current = false }
  }, [id, kind, panel, refresh])
  useEffect(() => {
    if (kind !== 'host' || panel || !canConnect) return
    let current = true
    collectorInfo().then((v) => { if (current) setKit(v) }).catch(() => {})
    return () => { current = false }
  }, [kind, panel, canConnect])
  // сбор с сервера запрошен: ждем новый снимок и обновляем карточку. Окно «Проверить сейчас» открыто или
  // агент молчит - раз в 12 секунд (в окне видно, забрал ли агент команду), иначе - раз в 5
  const collecting = conns.some((c) => c.status === 'active' && c.collect_requested_at)
  const slow = checking || conns.some((c) => c.status === 'active' && c.state === 'silent')
  useEffect(() => {
    if (!collecting && !checking) return
    return pollVisible(() => {
      listConnections(id).then((rows) => {
        setConns(rows)
        if (collecting && !rows.some((c) => c.status === 'active' && c.collect_requested_at)) bump()
      }).catch(() => {})
    }, slow ? 12_000 : 5000)
  }, [collecting, checking, slow, id, bump])
  useJobWatch(id, refresh, bump)

  // агент нужен серверу без действующего агента; пока подключения не загружены, призыв не показываем
  const need = asset && connsReady ? agentNeed(asset, conns) : 'na'
  const pendingAgent = need === 'pending' ? conns.find((c) => c.mode === 'agent' && c.status === 'pending') : undefined
  // kit - сведения о сборках коллектора: без них мастер не открыть
  const ready = kit !== null && kit.available
  const unavailable = kit && !kit.available ? t('Сборки коллектора не настроены: подключить агент пока нельзя.') : ''
  const connect = useCallback(() => setWizard({ start: 'agent' }), [])
  const showPending = useCallback(() => { if (pendingAgent) setWizard({ start: 'choose', pending: pendingAgent }) }, [pendingAgent])

  // пришли по ссылке #/assets/12/connect: мастер агента или команда ожидающей установки
  useEffect(() => {
    if (!connectAsked) return
    const settled = asset !== null && (asset.kind !== 'host' || panel || !canConnect || (connsReady && kit !== null))
    if (!settled) return
    setConnectAsked(false)
    window.history.replaceState(null, '', `#/assets/${id}`)
    if (!ready) return
    if (need === 'none' || need === 'ssh') connect()
    else if (need === 'pending') showPending()
  }, [connectAsked, asset, panel, canConnect, connsReady, kit, ready, need, id, connect, showPending])

  useEffect(() => {
    const onHash = () => setTab(tabFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const go = useCallback((next: Tab, task: string | null = null) => {
    setOpenTask(task)
    setTab(next)
    window.location.hash = `/assets/${id}${next === 'overview' ? '' : `/${next}`}`
  }, [id])

  async function remove() {
    if (!asset || !confirm(t('Удалить объект {name}? История проверок и расписания тоже удалятся.', { name: asset.name }))) return
    try {
      await deleteAsset(asset.id)
      onBack()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  if (!asset) {
    return (
      <section>
        <button className="ghost small-btn" onClick={onBack}>← {t('Объекты')}</button>
        {error ? <p role="alert" className="form-error">{error}</p> : <p className="muted">{t('Загрузка…')}</p>}
      </section>
    )
  }

  const host = asset.kind === 'host'
  const group = asset.group_id == null ? undefined : groupPathLabels(groups).get(asset.group_id)
  const report = state?.report
  const containers = report?.docker.present ? report.docker.containers ?? [] : []
  const collector = activeCollector(conns)
  // last_job_at ставится по завершении задачи: без него и без снимка результатов еще нет
  const results: ResultState = asset.last_job_at || state ? 'checked'
    : asset.last_job_status === 'queued' || asset.last_job_status === 'running' ? 'running' : 'none'

  const tabs: Tab[] = ['overview', 'tasks']
  if (panel) tabs.push('packages')
  else if (host) tabs.push('packages', 'hardening')
  // образы Kubernetes на containerd бывают и на сервере без Docker
  if (host && (containers.length > 0 || (report?.docker.images ?? []).length > 0)) tabs.push('containers')
  if (host && state) tabs.push('snapshot')
  // поверхность атаки кластера - имена приложений из маршрутов (Ingress, HTTPRoute) его снимка
  if (asset.kind === 'cluster') tabs.push('cluster', 'hardening', 'surface')
  if (asset.kind === 'site') tabs.push('surface')
  tabs.push('history', 'settings')
  const current: Tab = tabs.includes(tab) ? tab : 'overview'
  const expertCount = tabs.filter((x) => !SIMPLE_TABS.has(x)).length
  const showExpert = !simple || expertTabs || !SIMPLE_TABS.has(current)
  const shownTabs = showExpert ? tabs : tabs.filter((x) => SIMPLE_TABS.has(x))
  const count: Partial<Record<Tab, number>> = {
    tasks: tasks?.fix_tasks.filter((f) => f.counted).length,
    packages: tasks?.stats.packages,
    hardening: hardening?.counts.fail,
    containers: containers.length,
  }

  // время работы на сейчас: в снимке - на момент сбора
  const uptime = report && report.host.uptime_s > 0
    ? report.host.uptime_s + Math.max(0, (Date.now() - Date.parse(state.snapshot.collected_at)) / 1000)
    : 0
  const hostname = report?.host.hostname ?? ''
  const os = report ? report.host.os.pretty_name || `${report.host.os.id} ${report.host.os.version_id}`.trim() : ''

  const dataCard = panel ? <SelfCheckCard me={me} refresh={refresh} onChanged={bump} /> : host ? (
    <HostPanel assetId={id} me={me} refresh={refresh} onChanged={bump} variant="summary"
      onOpenSnapshot={() => go('snapshot')} onSettings={() => go('settings')}>
      <ScanRows asset={asset} exposure={exposure} />
    </HostPanel>
  ) : <ScanDataCard asset={asset} exposure={exposure} schedules={schedules} onSettings={() => go('settings')} />
  // сбор данных и проверки - подробности для специалиста: в простом виде свернуты
  const dataShown = simple ? <ForSpecialist label={t('Сбор данных и проверки - подробнее')}>{dataCard}</ForSpecialist> : dataCard
  const info = <InfoCard asset={asset} group={group} state={state} canEdit={canEdit} onEdit={() => setEditing(true)} />
  // «Что сделать» на «Обзоре»: первые задачи к исправлению по номеру, как на вкладке «Задачи»
  const top = topFixTasks(tasks, TOP_TASKS)
  // к исправлению ничего: что осталось вне счета, по 4 задачи на ступень
  const later = top.length === 0 ? laterFixTasks(tasks, TOP_TASKS) : []
  // «Передать ИИ» - это задачи объекта и смягчения («Ждем исправления»): загрузились и пусто - кнопки нет
  const noBrief = tasks !== null && tasks.tasks.length === 0 && tasks.fix_tasks.length === 0 && !tasks.waiting
  // свое значение порога показа (без него кнопка - просто «Что показывать»)
  const ownShow = asset.show?.source === 'own'
  const paused = asset.show?.level === 'pause'

  return (
    <section className="asset-page">
      <button className="ghost small-btn" onClick={onBack}>← {t('Объекты')}</button>
      <div className="asset-head">
        <div className="asset-head-main">
          <div className="asset-title">
            <span className="kind-icon">{panel ? <Icon name="shieldCheck" size={22} /> : <KindIcon kind={asset.kind} />}</span>
            <h1 className="break">{asset.name}</h1>
            {panel ? <PanelPill /> : <ScopePill hint={asset.scope_hint} />}
            {group && <span className="pill">{t('группа: {g}', { g: group })}</span>}
            <HelpLink section="asset-card" name={t('Карточка объекта')} />
          </div>
          <div className="asset-facts-line">
            {!host && <span>{t(KIND_LABEL[asset.kind])}</span>}
            {panel ? <span>{t('Компоненты панели: образы, библиотеки и сборки коллектора')}</span>
              : <span className="mono asset-target break"><CountryFlag code={asset.facts?.country} />{asset.target}</span>}
            {!panel && exposure?.place === 'nat' && (
              <span className="pill" title={t('Сервер за NAT: в интернет он выходит через {ip}, а на его интерфейсах только внутренние адреса. Скан по адресу выхода проверяет шлюз, а не сервер.', { ip: exposure.nat_ip })}>
                {asset.target === exposure.nat_ip ? t('адрес выхода (NAT)') : t('за NAT')}
                {exposure.addresses[0] ? ' · ' + t('внутри {ip}', { ip: exposure.addresses[0] }) : ''}
              </span>
            )}
            {hostname && hostname !== asset.target && !asset.target.startsWith(`${hostname}.`) && <span className="mono break">{hostname}</span>}
            {os && <span><OsIcon osId={report?.host.os.id} osName={os} />{os}{!simple && report?.host.kernel.release && <> · {t('ядро {k}', { k: report.host.kernel.release })}</>}</span>}
            {uptime > 0 && <span>{t('работает {u}', { u: uptimeText(uptime, t) })}</span>}
          </div>
        </div>
        <div className="actions asset-head-actions">
          <a className="button ghost" href={reportUrl('asset', asset.id, lang)} download>{t('Отчет')}</a>
          {/* задание для ИИ - это задачи объекта: задач нет - и давать ему нечего */}
          {!noBrief && <AiBriefMenu scope="asset" id={asset.id} />}
          {/* порог показа - тонкая настройка: в простом виде кнопка видна, только если свой порог уже задан */}
          {(canEdit || ownShow) && (!simple || ownShow) && <button type="button"
            className={ownShow ? `ghost show-head-btn${paused ? ' show-head-pause' : ''}` : 'ghost'}
            onClick={() => setMuting(true)} disabled={!canEdit}
            title={t('Какие находки объекта показывать в списках, отчетах и оповещениях')}>
            <Icon name={ownShow && paused ? 'pause' : 'filter'} size={16} />
            {showButtonLabel(asset, t, lang)}
          </button>}
          {canEdit && !panel && <button className={canConnect && ready && need === 'none' ? 'ghost' : undefined}
            onClick={() => setChecking(true)}>{t('Проверить сейчас')}</button>}
          {canConnect && ready && need === 'none' && (
            <button type="button" className="agent-head-btn" onClick={connect}
              title={t('Агент собирает пакеты, ядро, контейнеры и настройки изнутри сервера и только читает')}>
              <Icon name="activity" size={16} />{t('Подключить агент')}
            </button>
          )}
          {canConnect && ready && need === 'pending' && (
            <button type="button" className="ghost" onClick={showPending}
              title={t('Команда установки выдана, агент еще не вышел на связь')}>
              <Icon name="clock" size={16} />{t('Ждем агента · показать команду')}
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      <ShowBanner asset={asset} canEdit={canEdit} onEdit={() => setMuting(true)}
        onShowHidden={() => { setShowHidden(true); go('tasks') }}
        onChanged={(a) => { setAsset(a); bump() }} />
      <MatchBanner asset={asset} onOpen={tabs.includes('packages') && current !== 'packages' ? () => go('packages') : undefined} />
      <StatStrip asset={asset} tasks={tasks} hardening={hardening} exposure={exposure} conns={conns} schedules={schedules}
        agent={need} onConnect={canConnect && ready ? connect : undefined} />

      <nav className="asset-tabs" role="tablist" aria-label={t('Разделы объекта')} onKeyDown={tabListKeys}>
        {shownTabs.map((x) => (
          <button key={x} type="button" role="tab" aria-selected={current === x} tabIndex={current === x ? 0 : -1}
            className={current === x ? 'tab tab-active' : 'tab'} onClick={() => go(x)}>
            <Icon name={TAB_ICON[x]} size={17} />
            {t(TAB_LABEL[x])}
            {count[x] ? <span className="tab-count">{count[x]}</span> : null}
          </button>
        ))}
        {simple && expertCount > 0 && SIMPLE_TABS.has(current) && (
          <button type="button" className="tab tab-more" aria-expanded={expertTabs} onClick={() => setExpertTabs(!expertTabs)}
            title={t('Пакеты, защищенность, снимок, история и другое')}>
            {expertTabs ? t('Скрыть вкладки специалиста') : t('Для специалиста ({n})', { n: expertCount })}
          </button>
        )}
      </nav>

      {/* мягкое предложение перейти с SSH на агент - для специалиста */}
      {current === 'overview' && !(simple && need === 'ssh') && <AgentBanner need={need} canConnect={canConnect} ready={ready} unavailable={unavailable}
        onConnect={connect} onOther={() => setWizard({ start: 'choose' })} onShow={showPending} />}
      {current === 'overview' && !simple && host && !panel && report?.host.kubernetes && (
        <KubeHint asset={asset} distro={report.host.kubernetes} isAdmin={me.role === 'admin'} />
      )}
      {current === 'overview' && !simple && canEdit && need === 'agent' && (
        <ScheduleHintBanner asset={asset} isAdmin={me.role === 'admin'} refresh={refresh} onSettings={() => go('settings')}
          onChanged={(a) => { if (a) setAsset(a); bump() }} />
      )}
      {current === 'overview' && (
        <div className="asset-split">
          <div className="asset-main">
            <div className="card">
              <div className="card-head">
                <h3 className="card-title-icon"><Icon name="list" />{t('Что сделать')}<HelpLink section="tasks" name={t('Что сделать')} /></h3>
                {tasks && tasks.tasks.length > 0 && (
                  <button type="button" className="link small" onClick={() => go('tasks')}>
                    {t('все задачи ({n})', { n: tasks.fix_tasks.length })}
                  </button>
                )}
              </div>
              {tasksError ? <p role="alert" className="form-error">{tasksError}</p> : tasks === null ? <p className="muted">{t('Загрузка…')}</p>
                : top.length === 0 && later.length > 0 ? (
                  // есть только задачи ниже уровня «к исправлению» (P3 и ниже): не щит «все чисто», а их список
                  <LaterTasks tiers={later} total={tasks.fix_tasks.length}
                    scan={exposure?.scan ? scanLineText(exposure.scan, t, lang, natScanIp(exposure)) + '.' : ''}
                    onOpen={(key) => go('tasks', key)} onAll={() => go('tasks')} />
                )
                : top.length === 0 && exposure?.scan ? (
                  // скан снаружи был: что проверено и что найдено ниже уровня «к исправлению»
                  <ScanClear scan={exposure.scan} findings={tasks.stats.findings} onTasks={() => go('tasks')}
                    natIp={natScanIp(exposure)} />
                )
                : top.length === 0 ? <NoTasks results={results} size="sm" onCheck={canEdit && !panel ? () => setChecking(true) : undefined} />
                  : top.map((b) => <TaskBrief key={b.task.key} brief={b} onOpen={() => go('tasks', b.task.key)} />)}
            </div>
            {!panel && <ForSpecialist label={t('Что видно из интернета - подробнее')}>
              <ExposureCard exposure={exposure} assetId={asset.id} canEdit={canEdit} onChanged={setExposure}
                onScan={canEdit ? () => setChecking('ports') : undefined} onTasks={() => go('tasks')} />
            </ForSpecialist>}
          </div>
          <aside className="asset-aside">
            {info}
            <SiteLinksCard asset={asset} />
            {dataShown}
            {!simple && <RecentEvents assetId={asset.id} refresh={refresh} onAll={() => go('history')} />}
          </aside>
        </div>
      )}
      {current === 'tasks' && (
        <TasksTab assetId={asset.id} me={me} data={tasks} error={tasksError} openKey={openTask} results={results} onChanged={bump}
          onRecheck={canEdit && !panel ? () => setChecking(true) : undefined}
          onExposure={panel ? undefined : () => go('overview')}
          list={<AssetFindings assetId={asset.id} me={me} refresh={refresh} onChanged={bump} hidden={asset.muted_open}
            showHidden={showHidden} setShowHidden={setShowHidden} />}
          aside={<><ScoreCard hardening={hardening} tasks={tasks} />{info}{dataShown}</>} />
      )}
      {current === 'packages' && <PackageVulnsCard assetId={id} me={me} refresh={refresh} onData={noop}
        connected={panel || collector !== null} onConnect={canEdit && !panel ? () => go('settings') : undefined} />}
      {current === 'hardening' && <HardeningCard assetId={id} me={me} refresh={refresh} host={host} />}
      {current === 'containers' && report && (
        <div className="card"><h3>{t('Контейнеры')}</h3><Containers report={report} /></div>
      )}
      {current === 'snapshot' && state && <SnapshotCard state={state} assetId={id} />}
      {current === 'cluster' && <ClusterPanel assetId={id} assetName={asset.name} me={me} refresh={refresh} onChanged={bump} />}
      {current === 'surface' && <SurfaceCard assetId={id} me={me} refresh={refresh} />}
      {current === 'history' && <>
        <div className="card">
          <div className="card-head"><h3>{t('События')}</h3></div>
          <AlertList key={refresh} assetId={asset.id} onOpen={(link) => { window.location.hash = link.replace(/^#/, '') }} />
        </div>
        <JobsCard assetId={asset.id} canEdit={canEdit} isAdmin={me.role === 'admin'} refresh={refresh} onDone={bump} />
      </>}
      {current === 'settings' && <>
        {panel && <SelfCheckCard me={me} refresh={refresh} onChanged={bump} />}
        {host && !panel && <HostPanel assetId={id} me={me} refresh={refresh} onChanged={bump}
          onOpenSnapshot={state ? () => go('snapshot') : undefined} />}
        {!panel && <SchedulesCard assetId={asset.id} canEdit={canEdit} refresh={refresh} />}
        {!panel && <ApprovalCard asset={asset} isAdmin={me.role === 'admin'} canVerify={canEdit} refresh={refresh}
          onChanged={(a) => { setAsset(a); bump() }} />}
        {canEdit && (
          <div className="card">
            <h3>{t('Объект')}</h3>
            <p className="muted small">{panel
              ? t('Название, критичность, ответственный, группа и теги. Объект самой панели нельзя удалить: бэкенд создаст его снова.')
              : t('Название, адрес, критичность, ответственный, группа и теги.')}</p>
            <div className="actions">
              <button className="ghost" onClick={() => setEditing(true)}>{t('Изменить')}</button>
              {!panel && <button className="ghost danger" onClick={remove}>{t('Удалить объект')}</button>}
            </div>
          </div>
        )}
      </>}

      {checking && <Modal title={t('Проверить сейчас')} onClose={() => setChecking(false)}>
        {collector && collector.conn.mode !== 'once' && (
          <CollectNow conn={collector.conn} onDone={(c) => { setConns((rows) => rows.map((r) => (r.id === c.id ? c : r))) }} />
        )}
        <RunCard asset={asset} role={me.role} onChanged={bump} inDialog start={checking === 'ports' ? 'standard' : undefined} />
        <div className="actions"><button className="ghost" onClick={() => setChecking(false)}>{t('Закрыть')}</button></div>
      </Modal>}
      {wizard && kit && <ConnectWizard assetId={asset.id} info={kit} start={wizard.start} pending={wizard.pending}
        onClose={() => { setWizard(null); bump() }} onCreated={bump} />}
      {muting && <AssetShowDialog asset={asset} onClose={() => setMuting(false)}
        onSaved={(a) => { setMuting(false); setAsset(a); bump() }} />}
      {editing && (
        <AssetForm asset={asset} groups={groups} onClose={() => setEditing(false)}
          onSaved={(a) => { setEditing(false); setAsset(a); bump() }} />
      )}
    </section>
  )
}

const noop = () => {}

/** Сбор с сервера по запросу: коллектор только читает, панель лишь просит его собрать отчет раньше срока.
 * Пока окно открыто, карточка опрашивает подключения раз в 12 секунд, а здесь видно, где запрос:
 * запрошено -> агент забрал команду -> собирает -> отчет получен. */
function CollectNow({ conn, onDone }: { conn: HostConnection; onDone: (c: HostConnection) => void }) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // момент своего запроса: после отчета панель сбрасывает collect_requested_at, а показать «отчет получен» нужно
  const [asked, setAsked] = useState<string | null>(conn.collect_requested_at)
  async function run() {
    setBusy(true)
    setError(null)
    try {
      const c = await collectNow(conn.id)
      setAsked(c.collect_requested_at)
      onDone(c)
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }
  const req = asked ?? conn.collect_requested_at
  const reqMs = req ? Date.parse(req) : NaN
  const after = (iso: string | null) => Boolean(iso && req && Date.parse(iso) >= reqMs)
  const reported = after(conn.last_report_at)
  const pending = Boolean(req) && !reported
  const view = connStateView(conn, t, lang)
  return (
    <div className="collect-now">
      <h3>{t('Сбор с сервера')}</h3>
      <p className="muted small">{t('Пакеты, порты и настройки изнутри сервера: коллектор пришлет отчет раньше расписания.')}</p>
      {req ? <CollectSteps conn={conn} requested={req} taken={after(conn.collect_started_at)} reported={reported} />
        : <ConnStateLine conn={conn} />}
      {req && pending && view.hint && conn.state !== 'collecting' && <p className="muted small break">{view.hint}</p>}
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        <button type="button" disabled={busy || pending} onClick={() => void run()}>
          {pending ? t('сбор запрошен') : t('Собрать сейчас')}
        </button>
      </div>
      <h3>{t('Скан снаружи')}</h3>
    </div>
  )
}

type StepState = 'done' | 'now' | 'wait' | 'fail'

/** Шаги запроса сбора и строка о том, чего ждем. */
function CollectSteps({ conn, requested, taken, reported }: {
  conn: HostConnection
  requested: string
  taken: boolean
  reported: boolean
}) {
  const { t, lang } = useI18n()
  const now = Date.now()
  const agent = conn.mode === 'agent'
  const stuck = conn.state === 'silent' || conn.state === 'no_report' || conn.state === 'interrupted' || conn.state === 'error'
  const pollMin = Math.max(1, Math.round(conn.poll_seconds / 60))
  const steps: [string, StepState, string][] = [[t('запрошено'), 'done', timeText(requested, lang, now)]]
  if (agent) {
    steps.push([t('агент забрал команду'), taken ? 'done' : stuck ? 'fail' : 'now',
      taken ? timeText(conn.collect_started_at, lang, now) : ''])
    steps.push([t('собирает'), reported ? 'done' : !taken ? 'wait' : conn.state === 'collecting' ? 'now' : 'fail', ''])
  }
  const last: StepState = reported ? 'done' : !agent && conn.state === 'error' ? 'fail' : agent && !taken ? 'wait' : 'now'
  steps.push([t('отчет получен'), last, reported ? timeText(conn.last_report_at, lang, now) : ''])

  let line: string
  let tone = 'muted'
  if (reported) {
    line = t('Отчет получен {time}: данные карточки обновлены.', { time: timeText(conn.last_report_at, lang, now) })
    tone = 'ok'
  } else if (!agent) {
    line = conn.state === 'error' ? connStateView(conn, t, lang).text : t('Панель подключится к серверу по SSH: задача в очереди сканов.')
    tone = conn.state === 'error' ? 'bad' : 'muted'
  } else if (!taken && conn.state === 'silent') {
    line = t('Агент молчит {span}: команду заберет, когда выйдет на связь.',
      { span: spanText(now - Date.parse(conn.state_since ?? requested), t) })
    tone = 'bad'
  } else if (!taken) {
    const next = conn.next_poll_at && Date.parse(conn.next_poll_at) > now ? timeText(conn.next_poll_at, lang, now) : ''
    line = next
      ? t('Агент еще не забрал команду: опрос раз в {n} мин, следующий около {time}.', { n: pollMin, time: next })
      : t('Агент еще не забрал команду: опрос раз в {n} мин.', { n: pollMin })
  } else if (conn.state === 'collecting') {
    line = t('Агент собирает данные с {time}, обычно это около минуты.', { time: timeText(conn.collect_started_at, lang, now) })
  } else if (conn.state === 'interrupted') {
    line = t('Сбор прерван: команду повторяли, последний раз агент получил ее в {time}, отчета нет {span}.', {
      time: timeText(conn.collect_started_at, lang, now),
      span: spanText(now - Date.parse(conn.collect_started_at ?? requested), t),
    })
    tone = conn.state_tone
  } else if (conn.state === 'no_report' || conn.state === 'silent') {
    line = t('Команду получил в {time}, отчета нет {span}.', {
      time: timeText(conn.collect_started_at, lang, now),
      span: spanText(now - Date.parse(conn.collect_started_at ?? requested), t),
    })
    tone = conn.state_tone
  } else {
    const v = connStateView(conn, t, lang)
    line = v.text
    tone = v.tone
  }
  return <>
    <ol className="collect-steps" aria-label={t('Ход сбора')}>
      {steps.map(([label, st, time]) => (
        <li key={label} className={`collect-step step-${st}`}>
          <span className="step-mark" aria-hidden="true">{st === 'done' ? <Icon name="check" size={12} /> : st === 'fail' ? '!' : ''}</span>
          <span>{label}{time && <span className="muted"> · {time}</span>}</span>
        </li>
      ))}
    </ol>
    <p role="status" className={`small conn-state tone-${tone}`}>{line}</p>
  </>
}

type RunKind = 'external' | 'discovery'
type RunScope = { key: string } & (
  { status: 'allowed' } | { status: 'denied'; reason: string } | { status: 'error'; error: unknown }
)

function RunCard({ asset, role, onChanged, inDialog = false, start }: {
  asset: Asset
  role: Me['role']
  onChanged: () => void
  inDialog?: boolean
  /** профиль при открытии: standard - нужен скан портов («Проверить снаружи») */
  start?: Profile
}) {
  const { t } = useI18n()
  const canEdit = role !== 'viewer'
  const [profile, setProfile] = useState<Profile>(start ?? (asset.scope_hint === 'none' ? 'passive' : 'standard'))
  const [kind, setKind] = useState<RunKind>('external')
  // глубокий скан: сразу или в ночное окно. Обходит окно только админ (окно задает он же),
  // оператору выбор не показывается - его глубокий скан ждет окна
  const [deepNow, setDeepNow] = useState(true)
  const deepSpan = useDeepWindow()
  const canSkipWindow = role === 'admin'
  const runNow = profile === 'deep' && canSkipWindow && deepNow
  const [scope, setScope] = useState<RunScope | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [msg, setMsg] = useState<{ key: string; ok: boolean; text: string } | null>(null)
  // ответ на «Разрешить проверки»: свежие флаги, пока карточка не перезагрузила объект
  const [approved, setApproved] = useState<Asset | null>(null)
  const flags = approved?.id === asset.id && approved.target === asset.target ? approved : asset
  const [busy, setBusy] = useState(false)
  const scopeKey = JSON.stringify([asset.id, asset.kind, asset.target, asset.scope_hint, flags.scan_approved,
    flags.allow_internal, kind, profile, attempt])
  const currentScope = scope?.key === scopeKey ? scope : null
  // админ разрешает проверки одной кнопкой. Если разрешение уже есть, а отказ остался
  // (например, имя стало указывать на служебный адрес), кнопка не помогла бы: показываем причину
  const needed = profile !== 'passive' && currentScope?.status === 'denied' ? approvalNeeded(flags, currentScope.reason) : null
  const canApprove = role === 'admin' && needed !== null

  useEffect(() => {
    if (!canEdit) return
    let current = true
    checkScope(asset.id, profile).then((decision) => {
      if (!current) return
      if (decision?.profile !== profile || typeof decision.allowed !== 'boolean') {
        throw new Error('Invalid scan scope response')
      }
      setScope(decision.allowed
        ? { key: scopeKey, status: 'allowed' }
        : { key: scopeKey, status: 'denied', reason: decision.reason })
    }).catch((error: unknown) => {
      if (current) setScope({ key: scopeKey, status: 'error', error })
    })
    return () => { current = false }
  }, [asset.id, canEdit, profile, scopeKey])

  function choose(nextKind: RunKind, nextProfile: Profile) {
    if (nextKind === kind && nextProfile === profile) return
    setMsg(null)
    setScope(null)
    setKind(nextKind)
    setProfile(nextProfile)
  }

  function recheck() {
    setMsg(null)
    setAttempt((n) => n + 1)
  }

  function onApproved(a: Asset) {
    setApproved(a)
    recheck()
    onChanged()
  }

  async function run() {
    if (!canEdit || busy || currentScope?.status !== 'allowed') return
    setBusy(true)
    setMsg(null)
    try {
      const job = await runJob(asset.id, profile, kind, runNow)
      let text = t('Задача #{id} поставлена в очередь', { id: job.id })
      if (runNow) {
        text += '. ' + t('Глубокий скан начнется без ожидания окна, как только у сканера будет свободное место.')
      } else if (profile === 'deep') {
        // глубокий скан ждет окна: без этой строки задача выглядит зависшей в очереди
        const w = await getDeepWindow().catch(() => null)
        if (w) text += '. ' + t('Сканер возьмет ее в окно глубокого скана {window} UTC.', { window: w.window })
      }
      setMsg({ key: scopeKey, ok: true, text })
      onChanged()
    } catch (err) {
      if (err instanceof ApiError && err.code === 'out_of_scope') {
        setScope({ key: scopeKey, status: 'denied', reason: err.reason })
      } else {
        setMsg({ key: scopeKey, ok: false, text: errorText(err, t) })
      }
    } finally {
      setBusy(false)
    }
  }

  const passiveNames = kind === 'external' && (asset.kind === 'site' || asset.kind === 'cluster')
  let hint: string
  if (profile === 'passive') {
    hint = asset.kind === 'network'
      ? t('Пассивный профиль не собирает данные по адресам подсети.')
      : t('DNS-записи для домена или PTR для IP-адреса.')
    if (passiveNames) hint += ' ' + t('Внешняя проверка домена также использует журналы сертификатов.')
    hint += ' ' + t('Пассивная проверка выполняется без прямых запросов к объекту.')
  } else if (profile === 'deep') {
    hint = canSkipWindow
      ? t('Расширенный список портов и больше проверок, до 4 часов. Нагружает объект сильнее стандартной.')
      : t('Расширенный список портов и больше проверок. Задача выполняется в настроенное окно глубокого сканирования.')
  } else {
    hint = kind === 'discovery'
      ? t('DNS, распространенные порты, баннеры, HTTP и TLS.')
      : t('Порты, сервисы, HTTP, TLS и поиск находок.')
  }

  return (
    <div className={inDialog ? undefined : 'card'}>
      {!inDialog && <h3>{t('Проверка')}</h3>}
      {canEdit ? (
        <>
          <div className="segmented" role="radiogroup" aria-label={t('Вид проверки')} style={{ marginBottom: '0.5rem' }}>
            {(['external', 'discovery'] as const).map((k) => (
              <button key={k} type="button" role="radio" aria-checked={kind === k}
                className={kind === k ? 'seg seg-active' : 'seg'} disabled={busy}
                onClick={() => choose(k, k === 'discovery' && profile === 'deep' ? 'standard' : profile)}>
                {t(JOB_KIND_LABEL[k])}
              </button>
            ))}
          </div>
          <div className="segmented" role="radiogroup" aria-label={t('Профиль')}>
            {((kind === 'external' ? ['passive', 'standard', 'deep'] : ['passive', 'standard']) as Profile[]).map((p) => (
              <button key={p} type="button" role="radio" aria-checked={profile === p}
                className={profile === p ? 'seg seg-active' : 'seg'} disabled={busy} onClick={() => choose(kind, p)}>
                {t(PROFILE_LABEL[p])}
              </button>
            ))}
          </div>
          <p className="muted small">{hint}</p>
          {profile === 'deep' && canSkipWindow && (
            <>
              <div className="segmented" role="radiogroup" aria-label={t('Когда запустить')}>
                {([true, false] as const).map((now) => (
                  <button key={String(now)} type="button" role="radio" aria-checked={deepNow === now}
                    className={deepNow === now ? 'seg seg-active' : 'seg'} disabled={busy} onClick={() => setDeepNow(now)}>
                    {now ? t('Сразу') : t('В ночное окно')}
                  </button>
                ))}
              </div>
              <p className="muted small">
                {deepNow
                  ? t('Скан начнется без ожидания окна глубокого сканирования.')
                  : deepSpan
                    ? t('Сканер возьмет задачу в окно глубокого скана {window} UTC.', { window: deepSpan })
                    : t('Сканер возьмет задачу в окно глубокого скана.')}
              </p>
            </>
          )}
          {!currentScope && <p role="status" className="muted small">{t('Проверяем доступ…')}</p>}
          {currentScope?.status === 'allowed' && profile !== 'passive' && (
            <p role="status" className="muted small">{t('Активные проверки разрешены.')}</p>
          )}
          {currentScope?.status === 'denied' && (canApprove ? (
            <div className="scope-add">
              <span>{needed === 'internal' ? t('Адрес во внутренней сети.') : t('Активные проверки еще не разрешены.')}</span>
              <ApproveButton asset={asset} internal={needed === 'internal'} onApproved={onApproved} />
            </div>
          ) : <p role="alert" className="form-error"><ScopeDenial reason={currentScope.reason} waiting={needed} /></p>)}
          {currentScope?.status === 'error' && <p role="alert" className="form-error">
            {t('Не удалось проверить доступ.')} {errorText(currentScope.error, t)}
          </p>}
          {msg?.key === scopeKey && <p role={msg.ok ? 'status' : 'alert'} className={msg.ok ? 'form-ok' : 'form-error'}>{msg.text}</p>}
          <div className="actions">
            {currentScope?.status === 'error' && (
              <button type="button" className="ghost" onClick={recheck} disabled={busy}>{t('Проверить доступ снова')}</button>
            )}
            <button type="button" onClick={run} disabled={busy || currentScope?.status !== 'allowed'}>{t('Запустить')}</button>
          </div>
        </>
      ) : (
        <p className="muted small">{t('Запускать проверки может оператор или администратор.')}</p>
      )}
    </div>
  )
}

/** Причина отказа. waiting - отказ снимет разрешение администратора (оператору: «ждут разрешения»). */
function ScopeDenial({ reason, waiting = null }: { reason: string; waiting?: 'approve' | 'internal' | null }) {
  const { t } = useI18n()
  if (waiting) {
    return <>
      {waiting === 'internal' && <>{t('Адрес во внутренней сети.')} </>}
      {t('Активные проверки ждут разрешения администратора.')}
    </>
  }
  return <>{reasonText(reason, t) || t('Профиль запрещен для этого объекта.')}</>
}

function AssetFindings({ assetId, me, refresh, onChanged, hidden, showHidden: showMuted, setShowHidden: setShowMuted }: {
  assetId: number
  me: Me
  refresh: number
  onChanged: () => void
  /** сколько открытых находок скрыто порогом показа или паузой */
  hidden: number
  /** показывать и скрытые (плашка порога включает это ссылкой «Показать скрытые») */
  showHidden: boolean
  setShowHidden: (v: boolean) => void
}) {
  const { t } = useI18n()
  const [rows, setRows] = useState<Finding[] | null>(null)
  const [open, setOpen] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  // «показать скрытые» переключают быстрее, чем отвечает сервер: применяем только последний ответ
  const [start] = useState(latestOnly)
  const load = useCallback(() => {
    const isLatest = start()
    listFindings({ asset_id: assetId, status: 'open', limit: 500, kind: 'findings', muted: showMuted || undefined })
      .then((items) => { if (isLatest()) { setRows(items); setError(null) } })
      .catch((err) => { if (isLatest()) setError(errorText(err, t)) })
  }, [assetId, showMuted, t, start])
  useEffect(load, [load, refresh])
  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Открытые находки')}</h3>
        {rows && rows.length > 0 && <span className="muted small">{rows.length}</span>}
      </div>
      <p className="muted small">{t('Находки сканов и сервера без группировки. Уязвимости пакетов - на вкладке «Пакеты».')}</p>
      {(hidden > 0 || showMuted) && <label className="check small">
        <input type="checkbox" checked={showMuted} onChange={(e) => setShowMuted(e.target.checked)} />
        {t('показать скрытые порогом ({n})', { n: hidden })}
      </label>}
      {error ? <LoadFailed error={error} onRetry={load} /> : rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (
        <EmptyState kind="allClear" size="sm" title={t('Открытых находок нет')}
          text={t('Новые находки появятся здесь после следующей проверки.')} />
      ) : (
        <FindingsTable rows={rows} onOpen={setOpen} showAsset={false} />
      )}
      {open !== null && <FindingModal id={open} me={me} onClose={() => setOpen(null)} onChanged={onChanged} />}
    </div>
  )
}

/** Вкладка «Настройки»: разрешены ли активные проверки, кто разрешил; админ выдает и снимает разрешение. */
function ApprovalCard({ asset, isAdmin, canVerify, refresh, onChanged }: {
  asset: Asset
  isAdmin: boolean
  /** подтвердить владение могут оператор и админ */
  canVerify: boolean
  refresh: number
  onChanged: (a: Asset) => void
}) {
  const { t, lang } = useI18n()
  const [scope, setScope] = useState<ScopeCheck | null>(null)
  const [scopeError, setScopeError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let current = true
    checkScope(asset.id)
      .then((value) => { if (current) { setScope(value); setScopeError(null) } })
      .catch((err) => { if (current) { setScope(null); setScopeError(errorText(err, t)) } })
    return () => { current = false }
  }, [asset.id, asset.target, asset.scan_approved, asset.allow_internal, asset.verified_at, refresh, attempt, t])

  async function revoke() {
    if (!confirm(t('Снять разрешение на активные проверки {name}? Пассивные проверки продолжатся.', { name: asset.name }))) return
    setBusy(true)
    setError(null)
    try {
      onChanged(await revokeScans(asset.id))
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  const needed = scope && !scope.allowed ? approvalNeeded(asset, scope.reason) : null
  return (
    <div className="card">
      <div className="card-head">
        <h3>{t('Активные проверки')}</h3>
        {scope && (scope.allowed
          ? <span className="pill pill-ok">{t('разрешены')}</span>
          : <span className="pill pill-warn">{t('только пассивные')}</span>)}
      </div>
      {asset.scan_approved ? (
        <p className="small">
          {t('Разрешил {by}, {date}.', { by: asset.scan_approved_by, date: asset.scan_approved_at ? fmtDate(asset.scan_approved_at, lang) : '—' })}
          {asset.allow_internal && <> {t('Включая внутреннюю сеть.')}</>}
        </p>
      ) : null}
      {!scope ? (scopeError ? <LoadFailed error={scopeError} onRetry={() => setAttempt((n) => n + 1)} />
        : <p className="muted">{t('Загрузка…')}</p>) : scope.allowed ? (
        <p className="muted small">
          {t('Адреса для проверки сейчас')}: <span className="mono">{scope.ips.slice(0, 12).join(', ')}{scope.ips.length > 12 ? ' …' : ''}</span>
        </p>
      ) : <p><ScopeDenial reason={scope.reason} waiting={needed} /></p>}
      {error && <p role="alert" className="form-error">{error}</p>}
      {isAdmin && (
        <div className="actions">
          {needed && <ApproveButton asset={asset} internal={needed === 'internal'} onApproved={onChanged} />}
          {asset.scan_approved && (
            <button type="button" className="ghost danger small-btn" disabled={busy} onClick={() => void revoke()}>
              {t('Снять разрешение')}
            </button>
          )}
          <a className="small" href="#/settings/advanced">{t('Ручные правила')}</a>
        </div>
      )}
      {scope?.verify && <VerifyOwnership asset={asset} verify={scope.verify} canVerify={canVerify} onVerified={onChanged} />}
      <ActiveTests asset={asset} isAdmin={isAdmin} onChanged={onChanged} />
    </div>
  )
}

function JobsCard({ assetId, canEdit, isAdmin, refresh, onDone }: {
  assetId: number
  canEdit: boolean
  isAdmin: boolean
  refresh: number
  onDone: () => void
}) {
  const { t, lang } = useI18n()
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [open, setOpen] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const deepSpan = useDeepWindow()

  const load = useCallback(() => {
    listJobs({ asset_id: assetId, limit: 20 })
      .then((rows) => { setJobs(rows); setError(null) })
      .catch((err) => setError(errorText(err, t)))
  }, [assetId, t])

  function cancel(id: number) {
    setError(null)
    cancelJob(id).then(load).catch((err) => setError(errorText(err, t)))
  }

  useEffect(load, [load, refresh])
  const active = jobs?.some((j) => j.status === 'queued' || j.status === 'running') ?? false
  const [wasActive, setWasActive] = useState(false)
  useEffect(() => {
    if (!active) return
    return pollVisible(load, 3000)
  }, [active, load])
  // задача завершилась - обновляем находки и сведения об объекте
  useEffect(() => {
    if (wasActive && !active) onDone()
    setWasActive(active)
  }, [active, wasActive, onDone])

  return (
    <div className="card">
      <h3>{t('История проверок')}</h3>
      {error && jobs !== null && <p role="alert" className="form-error">{error}</p>}
      {jobs === null ? (error ? <LoadFailed error={error} onRetry={load} /> : <p className="muted">{t('Загрузка…')}</p>) : jobs.length === 0 ? (
        <p className="muted">{t('Проверок еще не было')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data clickable">
            <thead>
              <tr><th>#</th><th>{t('Профиль')}</th><th>{t('Статус')}</th><th>{t('Создана')}</th><th>{t('Итог')}</th><th /></tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id} onClick={() => setOpen(j.id)}>
                  <td><JobLink id={j.id} onOpen={setOpen} /></td>
                  <td>{jobKindText(j.kind, j.profile, t)}{j.requested_by === 'scheduler' && <span className="muted small"> · {t('по расписанию')}</span>}</td>
                  <td className="nowrap">
                    <StatusPill status={j.status} />{' '}
                    {j.status === 'running' && <Progress value={j.progress} />}
                  </td>
                  <td className="nowrap">{fmtDate(j.created_at, lang)}</td>
                  <td className="small">
                    {waitsForWindow(j, deepSpan) || (j.skip_window && j.status === 'queued')
                      ? <DeepWait job={j} span={deepSpan} isAdmin={isAdmin} compact onStarted={load} />
                      : jobOutcomeText(j, t)}
                  </td>
                  <td>
                    {canEdit && (j.status === 'queued' || j.status === 'running') && !j.cancel_requested && (
                      <button className="ghost danger small-btn"
                        onClick={(e) => { e.stopPropagation(); cancel(j.id) }}>
                        {t('Отменить')}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {open !== null && <JobModal jobId={open} isAdmin={isAdmin} onClose={() => { setOpen(null); load() }} />}
    </div>
  )
}

function SchedulesCard({ assetId, canEdit, refresh }: { assetId: number; canEdit: boolean; refresh: number }) {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<Schedule[]>([])
  const [interval, setIntervalMin] = useState(1440)
  const [profile, setProfile] = useState<Profile>('standard')
  const [kind, setKind] = useState<JobKind>('external')
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(() => {
    listSchedules(assetId).then(setRows).catch(() => {})
  }, [assetId])
  useEffect(load, [load, refresh])

  async function act(fn: () => Promise<unknown>) {
    setError(null)
    try {
      await fn()
      load()
    } catch (err) {
      setError(errorText(err, t))
    }
  }

  const intervalLabel = (m: number) => {
    const known = INTERVALS.find(([v]) => v === m)
    return known ? t(known[1]) : t('каждые {n} мин', { n: m })
  }

  return (
    <div className="card">
      <h3>{t('Расписание')}</h3>
      {rows.length === 0 ? (
        <p className="muted">{t('Регулярных проверок нет')}</p>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>{t('Проверка')}</th><th>{t('Как часто')}</th><th>{t('Следующий запуск')}</th><th>{t('Последний')}</th><th /></tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <td>{t(JOB_KIND_LABEL[s.kind as JobKind] ?? s.kind)} · {t(PROFILE_LABEL[s.profile])}</td>
                  <td>{intervalLabel(s.interval_minutes)}</td>
                  <td className="nowrap">{s.enabled ? fmtDate(s.next_run_at, lang) : <span className="muted">{t('выключено')}</span>}</td>
                  <td className="small">
                    {s.last_run_at ? fmtDate(s.last_run_at, lang) : '—'}
                    {s.last_status && s.last_status !== 'ok' && <div className="form-error">{reasonText(s.last_status, t)}</div>}
                  </td>
                  <td>
                    {canEdit && (
                      <div className="cell-actions">
                        <button className="ghost small-btn" onClick={() => act(() => updateSchedule(s.id, { enabled: !s.enabled }))}>
                          {s.enabled ? t('Выключить') : t('Включить')}
                        </button>
                        <button className="ghost danger small-btn" onClick={() => act(() => deleteSchedule(s.id))}>{t('Удалить')}</button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {canEdit && (
        <div className="toolbar" style={{ marginTop: '1rem' }}>
          <label>
            {t('Проверка')}
            <select value={kind} onChange={(e) => setKind(e.target.value as JobKind)}>
              <option value="external">{t(JOB_KIND_LABEL.external)}</option>
              <option value="discovery">{t(JOB_KIND_LABEL.discovery)}</option>
            </select>
          </label>
          <label>
            {t('Профиль')}
            <select value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
              <option value="passive">{t(PROFILE_LABEL.passive)}</option>
              <option value="standard">{t(PROFILE_LABEL.standard)}</option>
              {kind === 'external' && <option value="deep">{t(PROFILE_LABEL.deep)}</option>}
            </select>
          </label>
          <label>
            {t('Как часто')}
            <select value={interval} onChange={(e) => setIntervalMin(Number(e.target.value))}>
              {INTERVALS.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}
            </select>
          </label>
          <button className="ghost" onClick={() => act(() => createSchedule(assetId, profile, interval, kind))}>{t('Добавить расписание')}</button>
        </div>
      )}
      {error && <p role="alert" className="form-error">{error}</p>}
    </div>
  )
}
