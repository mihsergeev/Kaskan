// Обзор: общая картина уязвимостей по всем объектам (GET /api/overview/vulns, backend/app/vuln_overview.py).
// Главное - задачи к исправлению (backend/app/fix_tasks.py): то, что администратор делает руками, а число
// уязвимостей P1/P2 - рядом мелко. «Запланировать» и «Низкий приоритет» - тоже задачи: вне счета «к исправлению»
// (P3 и средние, P4 и ниже), как раздел ниже «к исправлению» на вкладке «Задачи» объекта. Что на разборе и что
// закрыто поставщиком - отдельными плитками. «Что сделать» - две вкладки: действия по срочности (одно и то же действие на нескольких объектах -
// одна строка) и таблица «По объектам» (whatToDo.ts). Решенные находки (принятый риск, ложные, закрытые Ubuntu
// или поставщиком) в счет не входят.
import { useState } from 'react'
import type { FixTaskRow, VulnOverview } from '../api'
import { pluralKey } from '../format'
import { TASK_FORMS, VULN_FORMS } from './assets/assetCounts'
import { useI18n } from '../i18n'
import { Icon } from '../icons'
import { tabListKeys } from '../ui'
import { useUiMode } from '../uiMode'
import {
  ASSETS_SHOWN, browserStorage, groupRows, IMPORTANT_SHOWN, itemsWord, matrix, readView, rowAssets, rowItems,
  saveView, URGENT, type ColumnKey, type ItemsWord, type WhatView,
} from './whatToDo'
import './OverviewPage.css'

type T = ReturnType<typeof useI18n>['t']

/** Сколько объектов назвать в строке действия, остальные - «+N». */
const ASSETS_NAMED = 3

const ON_ASSETS = ['на {n} объекте', 'на {n} объектах', 'на {n} объектах'] as const
const ACTIONS = ['{n} действие', '{n} действия', '{n} действий'] as const
/** Уязвимости в задачах «запланировать» и «низкий приоритет» - любой важности, не только P1/P2. */
const PLAIN_VULN_FORMS = ['{n} уязвимость', '{n} уязвимости', '{n} уязвимостей'] as const
/** Свернутый состав строки: «42 образа», «6 путей»; у пакетов ОС и прочих - «что входит». */
const ITEMS_FORMS: Record<Exclude<ItemsWord, 'parts'>, readonly [string, string, string]> = {
  images: ['{n} образ', '{n} образа', '{n} образов'],
  paths: ['{n} путь', '{n} пути', '{n} путей'],
  binaries: ['{n} бинарник', '{n} бинарника', '{n} бинарников'],
  packages: ['{n} пакет', '{n} пакета', '{n} пакетов'],
}
const COLUMN_LABEL: Record<ColumnKey, string> = {
  os: 'Пакеты ОС',
  images: 'Образы',
  apps: 'Приложения',
  cleanup: 'Уборка',
  svc: 'Службы',
  rule: 'Настройки',
  mitigate: 'Нет исправления',
}

const KIND_LABEL: Record<FixTaskRow['kind'], string> = {
  os: 'пакеты ОС и приложения, поставленные пакетами ОС',
  panel: 'компоненты панели',
  images: 'образы контейнеров',
  svc: 'службы, доступные из интернета: обновить до исправленной версии',
  app: 'приложение со вшитыми зависимостями',
  winapp: 'программы Windows: установщик производителя или winget',
  msapp: 'продукты Microsoft: SU Exchange, GDR или CU SQL Server, среда .NET',
  lang: 'зависимости без известного приложения - см. «Пакеты» сервера',
  stale: 'похоже на старые копии после обновления или отката',
  oldkernel: 'пакеты неработающих ядер',
  rule: 'настройка',
  mitigate: 'исправленной версии нет: закрыть доступ к службе или принять риск',
}

function Trend({ values }: { values: number[] }) {
  const max = Math.max(1, ...values)
  const step = values.length > 1 ? 96 / (values.length - 1) : 96
  const points = values.map((v, i) => `${(i * step).toFixed(1)},${(25 - (v / max) * 22).toFixed(1)}`).join(' ')
  return (
    <svg className="spark vp-spark" width="96" height="28" viewBox="0 0 96 28" aria-hidden="true">
      <polyline points={points} fill="none" stroke="var(--sev-high)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  )
}

/** Часть счетчика со своей ссылкой: уязвимости пакетов или находки сканов. */
type Part = { label: string; href: string }

/** Счетчик из уязвимостей пакетов и находок сканов: у них разные списки, поэтому ссылка - на список, где те же
 *  находки. Есть и те и другие - две ссылки со своими числами, иначе вся плитка ведет в единственный список. */
function split(total: number, packages: number, pkgHref: string, scanHref: string, t: T): { href: string; parts: Part[] } {
  const scans = Math.max(0, total - packages)
  if (scans === 0) return { href: pkgHref, parts: [] }
  if (packages === 0) return { href: scanHref, parts: [] }
  return {
    href: '',
    parts: [{ label: t('пакеты: {n}', { n: packages }), href: pkgHref },
      { label: t('сканы: {n}', { n: scans }), href: scanHref }],
  }
}

const TREND_TITLE_FORMS = ['К исправлению на конец каждого дня за {n} день, с текущим приоритетом',
  'К исправлению на конец каждого дня за {n} дня, с текущим приоритетом',
  'К исправлению на конец каждого дня за {n} дней, с текущим приоритетом'] as const
const TREND_SAME_FORMS = ['за {n} день без изменений', 'за {n} дня без изменений', 'за {n} дней без изменений'] as const
const TREND_UP_FORMS = ['за {n} день: +{d}', 'за {n} дня: +{d}', 'за {n} дней: +{d}'] as const
const TREND_DOWN_FORMS = ['за {n} день: −{d}', 'за {n} дня: −{d}', 'за {n} дней: −{d}'] as const

export function VulnPicture({ data }: { data: VulnOverview }) {
  const { simple } = useUiMode()
  if (simple) return <SimpleWhatToDo data={data} />
  return <FullPicture data={data} />
}

/** Простой вид: только список действий «Срочно» и «Важно», без счетчиков приоритетов и таблицы по объектам. */
function SimpleWhatToDo({ data }: { data: VulnOverview }) {
  const { t } = useI18n()
  const empty = data.actions.length === 0 && data.actions_more === 0
  return (
    <section className="card ov-panel vp vp-simple" aria-labelledby="vp-title">
      <div className="card-head">
        <h2 id="vp-title" className="card-title-icon"><Icon name="list" />{t('Что сделать')}</h2>
        {!empty && <span className="muted small">{t('сначала срочное, затем важное')}</span>}
      </div>
      {empty ? <p className="muted small">{t('Задач к исправлению нет.')}</p> : (
        <>
          <Actions rows={data.actions} />
          {data.actions_more > 0 && (
            <p className="muted small">{t('Еще задач: {n} - на вкладке «Задачи» объектов.', { n: data.actions_more })}</p>
          )}
        </>
      )}
    </section>
  )
}

function FullPicture({ data }: { data: VulnOverview }) {
  const { t, lang } = useI18n()
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const c = data.counts
  const first = data.fix[0] ?? 0
  const last = data.fix[data.fix.length - 1] ?? 0
  const delta = last - first
  // «за 1 день», «за 3 дня», «за 14 дней»: n - дней в ряду
  const days = (forms: readonly [string, string, string], d?: number) =>
    t(pluralKey(data.fix.length, lang, forms), { n: data.fix.length, d: d ?? 0 })
  // задачи к исправлению; до 0.11.0 API их не отдавал - тогда число уязвимостей, как раньше
  const tasks = typeof data.tasks === 'number'
  // задачи вне счета: «запланировать» и «низкий приоритет»; старый API - число уязвимостей, как раньше
  const below = (n: number | undefined, assets: number | undefined, findings: number | undefined, fallback: string) =>
    typeof n === 'number'
      ? { value: many(n, TASK_FORMS), note: [many(assets ?? 0, ON_ASSETS), many(findings ?? 0, PLAIN_VULN_FORMS)].join(' · '),
        title: t('Задачи вне счета «к исправлению». Что закроют задачи «Исправить сейчас», здесь второй раз не считается, а ссылки ведут ко всем таким находкам.') }
      : { value: undefined, note: fallback, title: undefined }
  const plan = below(data.plan_tasks, data.plan_task_assets, data.plan_task_findings, t('P3 и средние'))
  const low = below(data.low_tasks, data.low_task_assets, data.low_task_findings, t('P4 и низкие'))
  const counters: {
    key: string; label: string; value: number | string; note: string; href: string; tone: string; parts?: Part[]; title?: string
  }[] = [
    { key: 'fix', label: t('Исправить сейчас'), value: tasks ? many(data.tasks, TASK_FORMS) : c.fix_now,
      ...split(c.fix_now, c.fix_packages, '#/findings/fix', '#/findings/high', t),
      tone: c.urgent > 0 ? 'bad' : c.important > 0 ? 'warn' : 'ok',
      note: tasks ? [many(data.task_assets, ON_ASSETS), many(c.fix_now, VULN_FORMS)].join(' · ')
        : t('P1 и критичные: {a} · P2 и высокие: {b}', { a: c.urgent, b: c.important }) },
    { key: 'plan', label: t('Запланировать'), value: plan.value ?? c.plan, title: plan.title,
      ...split(c.plan, c.plan_packages, '#/findings/p3', '#/findings/medium', t), tone: 'muted', note: plan.note },
    { key: 'low', label: t('Низкий приоритет'), value: low.value ?? c.low, title: low.title,
      ...split(c.low, c.low_packages, '#/findings/p4', '#/findings/low', t), tone: 'muted', note: low.note },
    { key: 'review', label: t('На разборе'), value: c.review, href: '#/findings/review', tone: 'muted',
      note: t('нашел один движок из нескольких') },
    { key: 'vendor', label: t('Закрыто Ubuntu или поставщиком'), value: c.vendor_closed, href: '#/findings/vendor',
      tone: 'muted', note: t('сейчас, всего') },
  ]
  return (
    <section className="card ov-panel vp" aria-labelledby="vp-title">
      <div className="card-head">
        <h2 id="vp-title" className="card-title-icon"><Icon name="package" />{t('Общая картина уязвимостей')}</h2>
        <span className="muted small vp-trend" title={days(TREND_TITLE_FORMS)}>
          {data.fix.length > 1 && <Trend values={data.fix} />}
          {delta === 0 ? days(TREND_SAME_FORMS) : delta > 0 ? days(TREND_UP_FORMS, delta) : days(TREND_DOWN_FORMS, -delta)}
        </span>
      </div>
      <p className="muted small vp-lead">
        {t('По всем объектам: открытые находки без принятых рисков, ложных и закрытых Ubuntu или поставщиком. На разборе - входят в свой приоритет.')}
      </p>
      <ul className="vp-counters">
        {counters.map((k) => (
          <li key={k.key}>
            {k.parts && k.parts.length > 0 ? (
              <div className={`vp-counter vp-${k.key}`}>
                <span className="vp-counter-label">{k.label}</span>
                <span className={`vp-counter-value tone-${k.tone}`}>{k.value}</span>
                <span className="vp-counter-note small muted" title={k.title}>{k.note}</span>
                <span className="vp-counter-parts small">
                  {k.parts.map((p, i) => (
                    <span key={p.href}>{i > 0 && ' · '}<a href={p.href}>{p.label}</a></span>
                  ))}
                </span>
              </div>
            ) : (
              <a className={`vp-counter vp-counter-link vp-${k.key}`} href={k.href} title={k.title}>
                <span className="vp-counter-label">{k.label}</span>
                <span className={`vp-counter-value tone-${k.tone}`}>{k.value}</span>
                <span className="vp-counter-note small muted">{k.note}</span>
              </a>
            )}
          </li>
        ))}
      </ul>
      {data.truncated && (
        <p className="muted small vp-truncated">
          {t('Объектов больше {n}: счетчики и «что сделать» - по первым {n}.', { n: data.max_assets })}
        </p>
      )}

      <WhatToDo data={data} />
    </section>
  )
}

/** Блок «Что сделать»: вкладки «Что сделать» (действия по срочности) и «По объектам»; выбор - в localStorage. */
function WhatToDo({ data }: { data: VulnOverview }) {
  const { t, lang } = useI18n()
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const [view, setView] = useState<WhatView>(() => readView(browserStorage()))
  const pick = (v: WhatView) => {
    setView(v)
    saveView(browserStorage(), v)
  }
  const tabs: [WhatView, string][] = [['actions', 'Что сделать'], ['assets', 'По объектам']]
  const empty = data.actions.length === 0 && data.actions_more === 0
  return (
    <div className="vp-what">
      <div className="vp-what-head">
        <h3 className="vp-sub" id="vp-what-title">{t('Что сделать')}</h3>
        {!empty && (
          <div className="segmented" role="tablist" aria-labelledby="vp-what-title" onKeyDown={tabListKeys}>
            {tabs.map(([v, label]) => (
              <button key={v} type="button" role="tab" id={`vp-tab-${v}`} aria-selected={view === v} tabIndex={view === v ? 0 : -1}
                aria-controls="vp-what-panel" className={view === v ? 'seg seg-active' : 'seg'} onClick={() => pick(v)}>
                {t(label)}
              </button>
            ))}
          </div>
        )}
      </div>
      {empty ? (
        <p className="muted small">{t('Задач к исправлению нет.')}</p>
      ) : (
        <div id="vp-what-panel" role="tabpanel" aria-labelledby={`vp-tab-${view}`}>
          {view === 'assets' ? <ByAsset data={data} /> : (
            <>
              <p className="muted small vp-what-lead">
                {many(data.actions.length + data.actions_more, ACTIONS)} {many(data.task_assets, ON_ASSETS)}
                {' · '}{t('одно действие на нескольких объектах - одна строка')}
              </p>
              <Actions rows={data.actions} />
              {data.actions_more > 0 && (
                <p className="muted small">{t('Еще задач: {n} - на вкладке «Задачи» объектов.', { n: data.actions_more })}</p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

/** «Что сделать»: группы «Срочно» и «Важно»; в «Важно» сразу видно IMPORTANT_SHOWN строк, остальные - по кнопке. */
function Actions({ rows }: { rows: FixTaskRow[] }) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  const { urgent, important } = groupRows(rows)
  const shown = all ? important : important.slice(0, IMPORTANT_SHOWN)
  const hidden = important.length - shown.length
  return (
    <>
      {urgent.length > 0 && (
        <>
          <h4 className="vp-group">{t('Срочно · {n}', { n: urgent.length })}</h4>
          <ol className="vp-actions">{urgent.map((a) => <ActionRow key={a.key} a={a} />)}</ol>
        </>
      )}
      {important.length > 0 && (
        <>
          <h4 className="vp-group">{t('Важно · {n}', { n: important.length })}</h4>
          <ol className="vp-actions">{shown.map((a) => <ActionRow key={a.key} a={a} />)}</ol>
          {hidden > 0 && (
            <button type="button" className="link small vp-more" onClick={() => setAll(true)}>
              {t('Еще {n} - показать', { n: hidden })}
            </button>
          )}
        </>
      )}
    </>
  )
}

/** Строка действия: срочность, название, вид и справочно уязвимости, свернутый состав, первые объекты. */
function ActionRow({ a }: { a: FixTaskRow }) {
  const { t, lang } = useI18n()
  const { simple } = useUiMode()
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const [open, setOpen] = useState(false)
  const urgent = a.level <= URGENT
  const named = a.assets.slice(0, ASSETS_NAMED)
  const rest = rowAssets(a) - named.length
  const restNames = [a.assets.slice(named.length).map((s) => s.name).join(', '),
    a.more_assets > 0 ? t('и еще {n}', { n: a.more_assets }) : ''].filter(Boolean).join(' ')
  const n = rowItems(a)
  const word = itemsWord(a.kind)
  const kind = a.kind === 'os' && a.kernel ? t('ядро, пакеты ОС и приложения, поставленные пакетами ОС') : t(KIND_LABEL[a.kind])
  // у находок сканов (настройки, службы) - находки, у остальных - уязвимости P1/P2; справочно, мелко
  const vulns = a.kind === 'rule' || a.kind === 'svc' ? t('находок: {n}', { n: a.p1 + a.p2 }) : many(a.p1 + a.p2, VULN_FORMS)
  return (
    <li className="vp-action">
      <span className={`vp-level vp-level-${urgent ? 0 : 1}`}
        title={t('Закроет находок к исправлению: {n} (всего находок в задаче: {m})', { n: a.p1 + a.p2, m: a.total })}>
        {urgent ? t('Срочно') : t('Важно')}
      </span>
      <span className="vp-action-main">
        <strong className="break">{a.title}</strong>
        {/* число уязвимостей P1/P2 - для специалиста; в простом виде только что это за работа */}
        <span className="small muted break">{simple ? kind : `${kind} · ${vulns}`}</span>
        {n > 0 && (
          <span>
            <button type="button" className="link small vp-items-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
              {word === 'parts' ? t('что входит') : many(n, ITEMS_FORMS[word])}
            </button>
          </span>
        )}
        {open && n > 0 && (
          <span className="vp-chips">
            {a.items.map((x) => <span key={x} className="vp-chip mono" title={x}>{x}</span>)}
            {a.items_more > 0 && <span className="vp-chip">+{a.items_more}</span>}
          </span>
        )}
      </span>
      <span className="vp-action-where small">
        {named.map((s) => (
          <a key={s.id} className="vp-asset" href={`#/assets/${s.id}/tasks`}
            title={t('Закроет находок к исправлению на этом объекте: {n}', { n: s.closes })}>{s.name}</a>
        ))}
        {rest > 0 && <span className="vp-asset vp-asset-more" title={restNames}>+{rest}</span>}
      </span>
    </li>
  )
}

/** «По объектам»: объекты x виды задач, в клетке - число задач, цвет - самая срочная. Вкладка «Задачи» объекта
 *  фильтра по разделу из адреса не принимает, поэтому клетка ведет на вкладку целиком. */
function ByAsset({ data }: { data: VulnOverview }) {
  const { t, lang } = useI18n()
  const many = (n: number, forms: readonly [string, string, string]) => t(pluralKey(n, lang, forms), { n })
  const [all, setAll] = useState(false)
  const { columns, rows } = matrix(data.by_asset ?? [])
  const shown = all ? rows : rows.slice(0, ASSETS_SHOWN)
  const hidden = rows.length - shown.length
  if (rows.length === 0) return <p className="muted small">{t('Задач к исправлению нет.')}</p>
  return (
    <>
      <p className="muted small vp-what-lead">
        {t('Число в клетке - сколько задач этого вида на объекте, цвет - самая срочная из них. Клик - вкладка «Задачи» объекта.')}
      </p>
      <div className="vp-matrix-wrap">
        <table className="data vp-matrix">
          <thead>
            <tr>
              <th scope="col">{t('Объект')}</th>
              {columns.map((c) => <th key={c} scope="col">{t(COLUMN_LABEL[c])}</th>)}
              <th scope="col">{t('Всего')}</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((r) => {
              const href = `#/assets/${r.id}/tasks`
              return (
                <tr key={r.id}>
                  <th scope="row"><a href={href} title={r.name}>{r.name}</a></th>
                  {columns.map((c) => {
                    const cell = r.cells[c]
                    if (!cell) return <td key={c}><span className="vp-cell-empty" aria-hidden="true">·</span></td>
                    const urgent = cell.level <= URGENT
                    const level = urgent ? t('срочно') : t('важно')
                    return (
                      <td key={c}>
                        <a className={`vp-cell vp-level-${urgent ? 0 : 1}`} href={href}
                          title={`${t(COLUMN_LABEL[c])}: ${many(cell.n, TASK_FORMS)}, ${level}`}>
                          {cell.n}
                        </a>
                      </td>
                    )
                  })}
                  <td className="vp-total">
                    {r.total}
                    {r.urgent > 0 && <span className="muted small"> {t('(срочно {n})', { n: r.urgent })}</span>}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {hidden > 0 && (
        <button type="button" className="link small vp-more" onClick={() => setAll(true)}>
          {t('Еще {n} - показать', { n: hidden })}
        </button>
      )}
    </>
  )
}
