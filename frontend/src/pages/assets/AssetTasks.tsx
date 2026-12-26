import { useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  listFindings,
  setTaskStatus,
  type AssetFixTask,
  type AssetTask,
  type AssetTasks,
  type AssetWaiting,
  type Finding,
  type FixTaskSection,
  type FixTaskTier,
  type Me,
  type TaskCategory,
} from '../../api'
import { errorText } from '../../errors'
import { fmtDay, pluralKey } from '../../format'
import { useI18n } from '../../i18n'
import { HelpLink } from '../../help/HelpLink'
import { IconChip } from '../../icons'
import { EmptyState } from '../../illustrations'
import { Modal } from '../../Modal'
import { SeverityPill } from '../../ui'
import { FindingModal } from '../findings/FindingModal'
import { FindingsTable } from '../findings/FindingsPage'
import { PackageVulnTable, PriorityPill } from '../findings/PackageVulns'
import { PlaceBlock, PlaceLine } from '../findings/PlaceView'
import { itemsByWhere } from '../findings/pkgWhere'
import { CopyBox } from './HostPanel'
import { TaskChip } from './taskChip'
import { VULN_FORMS } from './assetCounts'
import { fixBrief, ownerOf, tierOf, type FixBrief, type LaterTier } from './fixTaskView'
import { WAIT_SECTION_TEXT, WAIT_STATE_LABEL, actionable, waitSections, type WaitGroup } from './waitingView'
import { evidenceLines } from './evidenceView'

type T = (s: string, p?: Record<string, string | number>) => string
export type TaskFilter = 'all' | TaskCategory

export const CATEGORY_LABEL: Record<TaskCategory, string> = {
  containers: 'Контейнеры',
  packages: 'Пакеты',
  network: 'Сеть',
  access: 'Доступ',
  rules: 'Правила',
}
const CATEGORIES: TaskCategory[] = ['containers', 'packages', 'network', 'access', 'rules']

const isPackageTask = (task: AssetTask) => task.kind !== 'rule'

/** Разделы задач к исправлению, по порядку. */
const SECTION_LABEL: Record<FixTaskSection, string> = {
  updates: 'Обновления',
  cleanup: 'Уборка',
  settings: 'Настройки',
  nofix: 'Без исправления',
}
const FIX_TASK_FORMS = ['{n} задача к исправлению', '{n} задачи к исправлению', '{n} задач к исправлению'] as const
/** Задачи вне счета - под теми же названиями, что плитки общей картины обзора (backend fix_tasks.FixTask.tier). */
const TIER_LABEL: Record<Exclude<FixTaskTier, 'fix'>, string> = {
  plan: 'Запланировать: P3 и средние, в счет не входят',
  low: 'Низкий приоритет: P4 и ниже, в счет не входят',
}

const ITEMS_SHOWN = 6

/** Важность задачи: приоритет у пакетов, критичность у находок. */
export function TaskLevel({ task }: { task: AssetTask }) {
  if (isPackageTask(task)) return <PriorityPill value={task.priority} />
  return task.severity ? <SeverityPill value={task.severity} /> : <span className="muted">—</span>
}

function dueText(task: Pick<AssetTask, 'due_at' | 'overdue'>, t: T, lang: 'ru' | 'en'): string {
  if (!task.due_at) return ''
  return task.overdue > 0
    ? t('просрочено: {d}', { d: fmtDay(task.due_at, lang) })
    : t('до {date}', { date: fmtDay(task.due_at, lang) })
}

/** Короткая сводка задачи: сколько мест, находок, CVE. */
function taskSummary(task: AssetTask, t: T): string {
  if (isPackageTask(task)) {
    const parts = [t('CVE: {n}', { n: task.cves })]
    if (task.packages) parts.push(t('пакетов: {n}', { n: task.packages }))
    return parts.join(' · ')
  }
  if (task.containers > 1) return t('контейнеров: {n} · находок: {m}', { n: task.containers, m: task.count })
  return t('находок: {n}', { n: task.count })
}

/** Места задачи чипами: контейнеры, порты, пакеты «было → станет». */
function WhereChips({ task, limit }: { task: AssetTask; limit: number }) {
  const chips = isPackageTask(task)
    ? (task.kind === 'image' ? [task.image] : task.items.map((i) => i.fix ? `${i.package} ${i.version} → ${i.fix}` : `${i.package} ${i.version}`))
    : task.where
  const unique = [...new Set(chips.filter(Boolean))]
  if (unique.length === 0) return null
  return (
    <div className="task-where">
      {unique.slice(0, limit).map((w) => <span key={w} className="mono break">{w}</span>)}
      {unique.length > limit && <span>+{unique.length - limit}</span>}
    </div>
  )
}

const EVIDENCE_SHOWN = 20

/** «Что найдено»: по каждому месту группы адрес и улика (заголовок с версией, служба с CVE, шифры), у службы - что
 *  сделать. Данные скана - только текст. */
function EvidenceList({ task }: { task: AssetTask }) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  const lines = evidenceLines(task.evidence, t)
  if (lines.length === 0) return null
  const shown = all ? lines : lines.slice(0, EVIDENCE_SHOWN)
  return (
    <section className="task-sec task-evidence">
      <h4 className="task-sec-title">{t('Что найдено')}</h4>
      <ul>
        {shown.map((l) => (
          <li key={`${l.where}|${l.what}|${l.action}`}>
            <span className="task-ev-where mono break">{l.where}</span>
            {l.what && <span className="task-ev-what break">{l.what}</span>}
            {l.action && <span className="task-ev-action"><span className="muted">{t('Что сделать:')}</span> {l.action}</span>}
          </li>
        ))}
      </ul>
      {lines.length > EVIDENCE_SHOWN && <button type="button" className="ghost small-btn" onClick={() => setAll(!all)}>
        {all ? t('Свернуть') : t('Показать все ({n})', { n: lines.length })}
      </button>}
    </section>
  )
}

const BRIEF_ITEMS = 4

/** Строка «Что сделать» на вкладке «Обзор»: задача к исправлению с номером, уровень и срок - по ее самой срочной
 *  группе, что внутри - чипами (как на вкладке «Задачи»); у задачи из одной группы - места этой группы. */
export function TaskBrief({ brief, onOpen }: { brief: FixBrief; onOpen: () => void }) {
  const { t, lang } = useI18n()
  const { task, lead, groups, due, overdue } = brief
  const single = groups.length === 1 && !task.fix ? groups[0] : null
  const chips = task.items.slice(0, BRIEF_ITEMS)
  return (
    <button type="button" className="task-brief" onClick={onOpen} data-fix-task={task.key}>
      <TaskChip kind={lead?.kind ?? 'rule'} category={task.category} taskKey={lead?.key ?? task.key} level={task.level}
        place={lead?.place} />
      <span className="task-brief-level">{lead && <TaskLevel task={lead} />}</span>
      <span className="task-brief-main">
        <strong className="break">{task.number}. {task.title}</strong>
        {chips.length > 0 ? (
          <span className="task-where">
            {chips.map((x) => <span key={x} className="break">{x}</span>)}
            {task.items.length > chips.length && <span>+{task.items.length - chips.length}</span>}
          </span>
        ) : single && <>
          {single.place && <PlaceLine place={single.place} />}
          <WhereChips task={single} limit={BRIEF_ITEMS} />
        </>}
      </span>
      <span className={overdue > 0 ? 'small form-error nowrap' : 'small muted nowrap'}>
        {dueText({ due_at: due, overdue }, t, lang)}</span>
    </button>
  )
}

const LATER_TITLE: Record<LaterTier['tier'], string> = { plan: 'Запланировать', low: 'Низкий приоритет' }

/** «Что сделать» на «Обзоре», когда к исправлению ничего нет, а задачи вне счета есть: это не «все чисто», а список
 *  того, что осталось, по ступеням «запланировать» и «низкий приоритет». Клик - задача на вкладке «Задачи». */
export function LaterTasks({ tiers, total, scan, onOpen, onAll }: {
  tiers: LaterTier[]
  /** всего задач объекта */
  total: number
  /** строка про последний скан портов ("" - скана не было) */
  scan: string
  onOpen: (key: string) => void
  onAll: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="later-tasks">
      <p>{t('Срочного и важного нет. Осталось запланировать:')}</p>
      {tiers.map((g) => (
        <div key={g.tier} className="later-tier">
          <h4 className="fix-section fix-section-later">{t(LATER_TITLE[g.tier])} <span className="muted small">{g.total}</span></h4>
          {g.briefs.map((b) => <LaterBrief key={b.task.key} brief={b} onOpen={() => onOpen(b.task.key)} />)}
          {g.total > g.briefs.length && <span className="muted small">{t('и еще {n}', { n: g.total - g.briefs.length })}</span>}
        </div>
      ))}
      <button type="button" className="link small" onClick={onAll}>{t('все задачи ({n})', { n: total })}</button>
      {scan && <p className="muted small">{scan}</p>}
    </div>
  )
}

/** Строка задачи вне счета: важность, название и число находок. */
function LaterBrief({ brief, onOpen }: { brief: FixBrief; onOpen: () => void }) {
  const { t } = useI18n()
  const { task, lead } = brief
  return (
    <button type="button" className="task-brief" onClick={onOpen} data-fix-task={task.key}>
      <TaskChip kind={lead?.kind ?? 'rule'} category={task.category} taskKey={lead?.key ?? task.key} level={task.level}
        place={lead?.place} />
      <span className="task-brief-level">{lead && <TaskLevel task={lead} />}</span>
      <span className="task-brief-main"><strong className="break">{task.title}</strong></span>
      <span className="small muted nowrap">{t('находок: {n}', { n: task.count })}</span>
    </button>
  )
}

/** Есть ли у объекта результаты: проверен, идет первая проверка или еще не проверяли. */
export type ResultState = 'checked' | 'running' | 'none'

/** Задач нет: все чисто, первая проверка идет или проверок еще не было. */
export function NoTasks({ results, size = 'md', onCheck }: { results: ResultState; size?: 'sm' | 'md'; onCheck?: () => void }) {
  const { t } = useI18n()
  if (results === 'running') {
    return <EmptyState kind="scanning" size={size} role="status" title={t('Идет первая проверка')}
      text={t('Задачи появятся здесь, когда она закончится.')} />
  }
  if (results === 'none') {
    return <EmptyState kind="noData" size={size} title={t('Пока нет результатов')}
      text={t('Запустите первую проверку: панель покажет, что исправить.')}
      actions={onCheck ? <button type="button" className="ghost small-btn" onClick={onCheck}>{t('Выбрать проверку')}</button> : undefined} />
  }
  return <EmptyState kind="allClear" size={size} title={t('Открытых находок нет')}
    text={t('Задачи появятся здесь, если проверка что-то найдет.')} />
}

/** Вкладка «Задачи»: находки объекта, сведенные в задачи к исправлению - то, что делать руками (backend
 *  app/fix_tasks.py). Внутри задачи - группы, те же, что в HTML-отчете: пакеты, CVE, команды, «Принять риск». */
export function TasksTab({ assetId, me, data, error, openKey, results, onChanged, onRecheck, onExposure, list, aside }: {
  assetId: number
  me: Me
  data: AssetTasks | null
  error: string | null
  results: ResultState
  /** группа (AssetTask.key), раскрытая при переходе с «Обзора» */
  openKey: string | null
  onChanged: () => void
  onRecheck?: () => void
  /** к блоку «Что видно из интернета» на «Обзоре» */
  onExposure?: () => void
  /** список находок без группировки (со скрытыми порогом) */
  list: ReactNode
  aside: ReactNode
}) {
  const { t, lang } = useI18n()
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const [filter, setFilter] = useState<TaskFilter>('all')
  const fixTasks = useMemo(() => data?.fix_tasks ?? [], [data])
  const [open, setOpen] = useState<string | null>(() => ownerOf(fixTasks, openKey))
  const [mode, setMode] = useState<'tasks' | 'list'>('tasks')
  const counts = useMemo(() => {
    const out: Record<TaskCategory, number> = { containers: 0, packages: 0, network: 0, access: 0, rules: 0 }
    for (const f of fixTasks) out[f.category] += 1
    return out
  }, [fixTasks])
  // переход с «Обзора» к задаче или к группе: раскрыть задачу (в которую группа входит) и показать ее
  useEffect(() => {
    const key = ownerOf(fixTasks, openKey)
    if (!key) return
    setOpen(key)
    requestAnimationFrame(() => document.querySelector(`.fix-task[data-fix-task="${CSS.escape(key)}"]`)
      ?.scrollIntoView({ block: 'start' }))
  }, [openKey, fixTasks])

  const shown = fixTasks.filter((f) => filter === 'all' || f.category === filter)
  const counted = fixTasks.filter((f) => f.counted).length
  const vulns = data ? data.stats.urgent + data.stats.important : 0
  return (
    <div className="asset-split">
      <div className="asset-main">
        <div className="tasks-head">
          {data && data.tasks.length > 0 && (
            <div className="fix-tasks-title">
              <h3>{counted > 0 ? many(counted, FIX_TASK_FORMS) : t('Задач к исправлению нет')}</h3>
              <span className="muted small">
                {[vulns > 0 ? many(vulns, VULN_FORMS) : '',
                  t('находок: {n}', { n: data.tasks.reduce((s, task) => s + task.count, 0) }),
                  data.muted > 0 ? t('скрыто порогом: {n}', { n: data.muted }) : ''].filter(Boolean).join(' · ')}
              </span>
            </div>
          )}
          <div className="segmented" role="radiogroup" aria-label={t('Вид')}>
            {([['tasks', 'Задачами'], ['list', 'Списком']] as const).map(([m, label]) => (
              <button key={m} type="button" role="radio" aria-checked={mode === m}
                className={mode === m ? 'seg seg-active' : 'seg'} onClick={() => setMode(m)}>{t(label)}</button>
            ))}
          </div>
        </div>
        {mode === 'list' ? list : (<>
          <div className="chip-filters" role="radiogroup" aria-label={t('Фильтр задач')}>
            <button type="button" role="radio" aria-checked={filter === 'all'} className={filter === 'all' ? 'on' : undefined}
              onClick={() => setFilter('all')}>{t('Все')} {data ? fixTasks.length : ''}</button>
            {CATEGORIES.filter((c) => counts[c] > 0 || filter === c).map((c) => (
              <button key={c} type="button" role="radio" aria-checked={filter === c} className={filter === c ? 'on' : undefined}
                onClick={() => setFilter(c)}>{t(CATEGORY_LABEL[c])} {counts[c]}</button>
            ))}
          </div>
          {error ? <p role="alert" className="form-error">{error}</p> : data === null ? <p className="muted">{t('Загрузка…')}</p>
            : shown.length === 0 ? (
              <div className="card">
                {fixTasks.length > 0 ? <p className="muted">{t('В этом разделе задач нет.')}</p>
                  : data.waiting ? <EmptyState kind="allClear" title={t('Задач нет')}
                    text={t('Все, что осталось, ждет исправления от вендора: сроков нет, панель сообщит, когда исправления выйдут.')} />
                    : <NoTasks results={results} onCheck={onRecheck} />}
              </div>
            ) : shown.map((f, i) => {
              // к исправлению - по разделам, вне счета - «Запланировать» и «Низкий приоритет», как плитки обзора
              const sectionOf = (x: AssetFixTask) => {
                const tier = tierOf(x)
                return tier === 'fix' ? x.section : tier
              }
              const section = sectionOf(f)
              const prev = shown[i - 1]
              const head = !prev || sectionOf(prev) !== section
              const tier = tierOf(f)
              return (
                <div key={f.key} className="fix-task-wrap">
                  {head && (
                    <h4 className={tier === 'fix' ? 'fix-section' : 'fix-section fix-section-later'}>
                      {tier === 'fix' ? t(SECTION_LABEL[f.section]) : t(TIER_LABEL[tier])}
                    </h4>
                  )}
                  {/* группы по ключу: у «ограничить доступ» бывает две с одним ключом (пакеты сервера и образа) */}
                  <FixTaskCard fx={f} groups={data.tasks.filter((g) => f.groups.includes(g.key))}
                    assetId={assetId} me={me} open={open === f.key} openKey={openKey}
                    onToggle={() => setOpen(open === f.key ? null : f.key)} onChanged={onChanged} onRecheck={onRecheck} />
                </div>
              )
            })}
          {data?.waiting && (filter === 'all' || filter === 'packages') && (
            <WaitingBlock data={data.waiting} assetId={assetId} me={me} onChanged={onChanged} onExposure={onExposure} />
          )}
        </>)}
      </div>
      <aside className="asset-aside">{aside}</aside>
    </div>
  )
}

/** Задача к исправлению: номер, что сделать и как; внутри - ее группы со всеми подробностями. Задача из одной
 *  группы (приложение, правило) раскрывается сразу подробностями группы. */
function FixTaskCard({ fx, groups, assetId, me, open, openKey, onToggle, onChanged, onRecheck }: {
  fx: AssetFixTask
  groups: AssetTask[]
  assetId: number
  me: Me
  open: boolean
  openKey: string | null
  onToggle: () => void
  onChanged: () => void
  onRecheck?: () => void
}) {
  const { t, lang } = useI18n()
  const [inner, setInner] = useState<string | null>(openKey && fx.groups.includes(openKey) ? openKey : null)
  useEffect(() => { if (openKey && fx.groups.includes(openKey)) setInner(openKey) }, [openKey, fx.groups])
  // важность и срок - по самой срочной группе и самому раннему сроку
  const { lead, due, overdue } = fixBrief(fx, groups)
  const single = groups.length === 1 && !fx.fix ? groups[0] : null
  const chips = fx.items.slice(0, ITEMS_SHOWN)
  const summary = single ? taskSummary(single, t) : fx.kind === 'rule' ? '' : t('CVE: {n}', { n: fx.cves })
  return (
    <section className={open ? 'task-card fix-task task-open' : 'task-card fix-task'} data-fix-task={fx.key}>
      <button type="button" className="task-card-head fix-task-head" aria-expanded={open} onClick={onToggle}>
        <span className={`fix-num fix-num-${fx.counted ? Math.min(fx.level, 1) : 'later'}`}>{fx.number ?? '·'}</span>
        <span className="task-brief-main">
          <strong className="break">{fx.title}</strong>
          {summary && <span className="small muted">{summary}</span>}
          {chips.length > 0 && (
            <span className="task-where">
              {chips.map((x) => <span key={x} className="break">{x}</span>)}
              {fx.items.length > chips.length && <span>+{fx.items.length - chips.length}</span>}
            </span>
          )}
        </span>
        <span className="fix-task-side">
          {lead && <TaskLevel task={lead} />}
          {due && <span className={overdue > 0 ? 'small form-error nowrap' : 'small muted nowrap'}>
            {dueText({ due_at: due, overdue }, t, lang)}</span>}
        </span>
        <span className="task-arrow" aria-hidden="true">{open ? '▾' : '▸'}</span>
      </button>
      {open && (single ? <TaskBody task={single} assetId={assetId} me={me} onChanged={onChanged} onRecheck={onRecheck} /> : (
        <div className="task-card-body">
          {fx.fix && <p><span className="muted">{t('Как сделать.')}</span> {fx.fix}</p>}
          {fx.code && <CopyBox text={fx.code} pre />}
          {fx.code && <p className="muted small">{t('Команды - только подсказка: панель их не выполняет, запускайте сами на сервере.')}</p>}
          {fx.items.length > ITEMS_SHOWN && (
            <div className="task-where">{fx.items.map((x) => <span key={x} className="mono break">{x}</span>)}</div>
          )}
          <p className="muted small">{t('Из чего состоит задача: подробности, находки и «Принять риск» - по каждой части.')}</p>
          <div className="fix-task-groups">
            {groups.map((g, i) => (
              <TaskCard key={`${g.key}:${i}`} task={g} assetId={assetId} me={me} open={inner === g.key}
                onToggle={() => setInner(inner === g.key ? null : g.key)} onChanged={onChanged} onRecheck={onRecheck} />
            ))}
          </div>
        </div>
      ))}
    </section>
  )
}

function TaskCard({ task, assetId, me, open, onToggle, onChanged, onRecheck }: {
  task: AssetTask
  assetId: number
  me: Me
  open: boolean
  onToggle: () => void
  onChanged: () => void
  onRecheck?: () => void
}) {
  const { t, lang } = useI18n()
  return (
    <section className={open ? 'task-card task-open' : 'task-card'}>
      <button type="button" className="task-card-head" aria-expanded={open} onClick={onToggle}>
        <span className="task-brief-level"><TaskLevel task={task} /></span>
        <span className="task-brief-main">
          <strong className="break">{task.title}</strong>
          <span className="small muted">{taskSummary(task, t)}</span>
        </span>
        <span className={task.overdue > 0 ? 'small form-error nowrap' : 'small muted nowrap'}>{dueText(task, t, lang)}</span>
        <span className="task-arrow" aria-hidden="true">{open ? '▾' : '▸'}</span>
      </button>
      {open && <TaskBody task={task} assetId={assetId} me={me} onChanged={onChanged} onRecheck={onRecheck} />}
    </section>
  )
}

/** Подробности группы: пакеты «было -> станет» и где лежат, почему важно, как исправить, «Принять риск», находки. */
function TaskBody({ task, assetId, me, onChanged, onRecheck }: {
  task: AssetTask
  assetId: number
  me: Me
  onChanged: () => void
  onRecheck?: () => void
}) {
  const { t } = useI18n()
  const canEdit = me.role !== 'viewer'
  const [accepting, setAccepting] = useState(false)
  const [showFindings, setShowFindings] = useState(false)
  const [allItems, setAllItems] = useState(false)
  const items = allItems ? task.items : task.items.slice(0, 20)
  const withWhere = items.some((i) => i.where.length > 0)
  // общая задача зависимостей: строки по приложению; у задачи приложения - колонка с его бинарниками
  const sections = withWhere && !task.place ? itemsByWhere(items) : [{ where: '', items }]
  return (
    <>
      <div className="task-card-body">
        {task.place && <PlaceBlock place={task.place} />}
        {isPackageTask(task) && task.items.length > 0 ? (
          <>
            <div className="table-wrap">
              <table className="data task-pkgs">
                <thead><tr>
                  <th>{t('Пакет')}</th><th>{t('Было')}</th><th>{t('Станет')}</th><th>CVE</th>
                  {withWhere && <th>{task.place ? t('В бинарниках') : t('Где')}</th>}
                </tr></thead>
                <tbody>
                  {sections.map((sec) => [
                    sections.length > 1 && (
                      <tr key={`g:${sec.where}`} className="where-group"><td colSpan={5}>{sec.where || t('Путь неизвестен')}</td></tr>
                    ),
                    ...sec.items.map((i) => (
                      <tr key={`${i.package}|${i.version}|${i.fix}`}>
                        <td className="mono break task-pkg-name">{i.package}</td>
                        <td className="mono small break" data-label={t('Было')}>{i.version || '—'}</td>
                        <td className="mono small break" data-label={t('Станет')}>{i.fix || t('нет исправления')}</td>
                        <td className="mono small break" data-label="CVE">{i.cves.join(' ')}{i.total > i.cves.length ? ` +${i.total - i.cves.length}` : ''}</td>
                        {withWhere && <td className="small break" data-label={task.place ? t('В бинарниках') : t('Где')}>{i.where.join(', ') || '—'}</td>}
                      </tr>
                    )),
                  ])}
                </tbody>
              </table>
            </div>
            {task.items.length > 20 && <button type="button" className="ghost small-btn" onClick={() => setAllItems(!allItems)}>
              {allItems ? t('Свернуть') : t('Показать все ({n})', { n: task.items.length })}
            </button>}
          </>
        ) : (task.evidence ?? []).length > 0 ? <EvidenceList task={task} /> : <WhereChips task={task} limit={30} />}
        {task.why && <section className="task-sec"><h4 className="task-sec-title">{t('Почему важно')}</h4><p>{task.why}</p></section>}
        {task.fix && <section className="task-sec"><h4 className="task-sec-title">{t('Как исправить')}</h4><p>{task.fix}</p></section>}
        {task.code && <CopyBox text={task.code} pre />}
        {task.code && <p className="muted small">{t('Команды - только подсказка: панель их не выполняет, запускайте сами на сервере.')}</p>}
        <div className="task-actions">
          {canEdit && <button type="button" className="ghost small-btn" onClick={() => setAccepting(true)}>{t('Принять риск')}</button>}
          {canEdit && onRecheck && <button type="button" className="ghost small-btn" onClick={onRecheck}>{t('Проверить снова')}</button>}
          <button type="button" className="ghost small-btn" onClick={() => setShowFindings(true)}>
            {t('Находки группы ({n})', { n: task.finding_ids.length })}
          </button>
        </div>
      </div>
      {accepting && <AcceptDialog task={task} assetId={assetId} onClose={() => setAccepting(false)}
        onDone={() => { setAccepting(false); onChanged() }} />}
      {showFindings && <GroupFindings task={task} assetId={assetId} me={me} onClose={() => setShowFindings(false)}
        onChanged={onChanged} />}
    </>
  )
}

/** «Ждем исправления»: пакеты без исправления - не задача, без срока. Свернут; внутри - что можно сделать сейчас. */
function WaitingBlock({ data, assetId, me, onChanged, onExposure }: {
  data: AssetWaiting
  assetId: number
  me: Me
  onChanged: () => void
  onExposure?: () => void
}) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [accepting, setAccepting] = useState(false)
  const [showFindings, setShowFindings] = useState(false)
  const now = actionable(data.items)
  const canEdit = me.role !== 'viewer'
  // для «Принять риск» и списка находок - как задача пакетов
  const asTask = { key: data.key, title: data.title, finding_ids: data.finding_ids, kind: 'os' } as AssetTask
  const hint = [now.extra > 0 ? t('можно удалить: {n}', { n: now.extra }) : '',
    now.exposed > 0 ? t('открыто наружу: {n}', { n: now.exposed }) : ''].filter(Boolean).join(' · ')
  return (
    <section className={open ? 'wait-card task-open' : 'wait-card'}>
      <div className="wait-head-row">
        <button type="button" className="task-card-head" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span className="task-brief-level"><IconChip name="clock" tone="neutral" size="sm" /></span>
          <span className="task-brief-main">
            <strong className="break">{data.title}</strong>
            <span className="small muted">{data.note}</span>
          </span>
          <span className="small muted nowrap">{hint}</span>
          <span className="task-arrow" aria-hidden="true">{open ? '▾' : '▸'}</span>
        </button>
        <HelpLink section="waiting" name={t('Ждем исправления')} />
      </div>
      {open && (
        <div className="task-card-body">
          <p className="muted small">{t('Обновлять пока не на что, поэтому это не задача: срока нет, в «Срочно» и «Важно» не входит. Когда исправление выйдет, пакет станет обычной задачей обновления, а панель пришлет событие «Вышло исправление».')}</p>
          {waitSections(data.items).map((g) => <WaitSectionView key={g.id} group={g} onExposure={onExposure} />)}
          <div className="task-actions">
            {canEdit && <button type="button" className="ghost small-btn" onClick={() => setAccepting(true)}>{t('Принять риск')}</button>}
            <button type="button" className="ghost small-btn" onClick={() => setShowFindings(true)}>
              {t('Находки группы ({n})', { n: data.finding_ids.length })}
            </button>
          </div>
        </div>
      )}
      {accepting && <AcceptDialog task={asTask} assetId={assetId} onClose={() => setAccepting(false)}
        onDone={() => { setAccepting(false); onChanged() }} />}
      {showFindings && <GroupFindings task={asTask} assetId={assetId} me={me} onClose={() => setShowFindings(false)}
        onChanged={onChanged} />}
    </section>
  )
}

function WaitSectionView({ group, onExposure }: { group: WaitGroup; onExposure?: () => void }) {
  const { t } = useI18n()
  const [open, setOpen] = useState(group.open)
  const [all, setAll] = useState(false)
  const text = WAIT_SECTION_TEXT[group.id]
  const rows = all ? group.items : group.items.slice(0, 20)
  return (
    <div className="wait-section">
      <button type="button" className="wait-section-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="task-arrow" aria-hidden="true">{open ? '▾' : '▸'}</span>
        <strong>{t(text.title)}</strong>
        <span className="small muted">{t('пакетов: {n} · CVE: {m}', { n: group.items.length, m: group.cves })}</span>
      </button>
      {open && <>
        {text.note && <p className="muted small">{t(text.note)}</p>}
        <ul className="wait-list">
          {rows.map((i) => (
            <li key={`${i.package}|${i.state}`} className="wait-item">
              <div className="wait-item-head">
                <span className="mono break">{i.package}</span>
                <span className="mono small muted break">{i.version}</span>
                <span className="small muted">{t('CVE: {n}', { n: i.total })}</span>
                {group.id !== 'waiting' && <span className="small muted">{t(WAIT_STATE_LABEL[i.state])}</span>}
                <span className="mono small muted break">{i.cves.join(' ')}{i.total > i.cves.length ? ` +${i.total - i.cves.length}` : ''}</span>
              </div>
              {i.hints.map((h) => (
                <div key={h.kind} className={`wait-hint wait-hint-${h.kind}`}>
                  <p className="small">
                    {h.text}
                    {h.kind === 'exposed' && onExposure && <> <button type="button" className="link small" onClick={onExposure}>{t('Что видно из интернета')}</button></>}
                  </p>
                  {h.code && <CopyBox text={h.code} pre />}
                  {h.note && <p className="muted small">{h.note}</p>}
                </div>
              ))}
            </li>
          ))}
        </ul>
        {group.items.length > 20 && <button type="button" className="ghost small-btn" onClick={() => setAll(!all)}>
          {all ? t('Свернуть') : t('Показать все ({n})', { n: group.items.length })}
        </button>}
      </>}
    </div>
  )
}

const ACCEPT_DAYS: [number | null, string][] = [[30, '30 дней'], [90, '90 дней'], [180, '180 дней'], [null, 'Бессрочно']]

/** «Принять риск» по задаче: статус «риск принят» для всех находок группы, которые сейчас видны. */
function AcceptDialog({ task, assetId, onClose, onDone }: {
  task: AssetTask
  assetId: number
  onClose: () => void
  onDone: () => void
}) {
  const { t } = useI18n()
  const [note, setNote] = useState('')
  const [days, setDays] = useState<number | null>(90)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function save() {
    setBusy(true)
    setError(null)
    try {
      await setTaskStatus(assetId, {
        key: task.key, finding_ids: task.finding_ids, status: 'accepted', note: note.trim(),
        accepted_until: days === null ? null : new Date(Date.now() + days * 86_400_000).toISOString(),
      })
      onDone()
    } catch (err) {
      setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Принять риск')} onClose={onClose}>
      <p className="break"><strong>{task.title}</strong></p>
      <p className="muted small">{t('Все находки задачи ({n}) получат статус «риск принят» и уйдут из задач и сводок. Когда срок выйдет, они откроются снова.', { n: task.finding_ids.length })}</p>
      <div className="form-stack">
        <label>
          {t('Причина (необязательно)')}
          <textarea value={note} maxLength={1000} rows={3} onChange={(e) => setNote(e.target.value)}
            placeholder={t('например, порт закрыт внешним фаерволом')} />
        </label>
        <label>
          {t('На какой срок')}
          <select value={days ?? ''} onChange={(e) => setDays(e.target.value ? Number(e.target.value) : null)}>
            {ACCEPT_DAYS.map(([v, label]) => <option key={label} value={v ?? ''}>{t(label)}</option>)}
          </select>
        </label>
      </div>
      {error && <p role="alert" className="form-error">{error}</p>}
      <div className="actions">
        <button type="button" className="ghost" onClick={onClose}>{t('Отмена')}</button>
        <button type="button" onClick={() => void save()} disabled={busy}>{t('Принять риск')}</button>
      </div>
    </Modal>
  )
}

/** Находки группы списком: карточка каждой открывается как в разделе «Находки». */
function GroupFindings({ task, assetId, me, onClose, onChanged }: {
  task: AssetTask
  assetId: number
  me: Me
  onClose: () => void
  onChanged: () => void
}) {
  const { t } = useI18n()
  const [rows, setRows] = useState<Finding[] | null>(null)
  const [open, setOpen] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const pkg = isPackageTask(task)
  useEffect(() => {
    const ids = new Set(task.finding_ids)
    let live = true
    listFindings({ asset_id: assetId, status: 'open', kind: pkg ? 'packages' : 'findings', sort: pkg ? 'priority' : 'severity', limit: 1000 })
      .then((all) => { if (live) setRows(all.filter((f) => ids.has(f.id))) })
      .catch((err) => { if (live) setError(errorText(err, t)) })
    return () => { live = false }
  }, [assetId, task.finding_ids, pkg, t])
  return (
    <Modal title={task.title} onClose={onClose} size="xl">
      {error ? <p role="alert" className="form-error">{error}</p> : rows === null ? <p className="muted">{t('Загрузка…')}</p> : rows.length === 0 ? (
        <p className="muted">{t('Открытых находок в группе больше нет.')}</p>
      ) : pkg ? <PackageVulnTable rows={rows} onOpen={setOpen} showAsset={false} />
        : <FindingsTable rows={rows} onOpen={setOpen} showAsset={false} />}
      {rows !== null && rows.length < task.finding_ids.length && (
        <p className="muted small">{t('Показано {n} из {m}: полный список - в разделе «Находки».', { n: rows.length, m: task.finding_ids.length })}</p>
      )}
      <div className="actions"><button type="button" className="ghost" onClick={onClose}>{t('Закрыть')}</button></div>
      {open !== null && <FindingModal id={open} me={me} onClose={() => setOpen(null)} onChanged={onChanged} />}
    </Modal>
  )
}
