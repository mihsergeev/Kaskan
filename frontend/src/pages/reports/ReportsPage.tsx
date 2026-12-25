import { useEffect, useState } from 'react'
import { HelpLink } from '../../help/HelpLink'
import {
  exportPreview,
  exportUrl,
  aiBriefUrl,
  listAssets,
  listCiChecks,
  listGroups,
  reportPreview,
  reportUrl,
  type Asset,
  type CiCheckRow,
  type ExportPreview,
  type Group,
  type ReportAudience,
  type ReportPreview,
  type ReportScope,
  type ReportSection,
} from '../../api'
import { fmtDate } from '../../format'
import { groupPathLabels } from '../../groupPaths'
import { useI18n } from '../../i18n'
import { EmptyState } from '../../illustrations'
import { CopyBox } from '../assets/HostPanel'
import { copyAiBrief } from './AiBrief'
import './ReportsPage.css'

type Format = 'html' | 'csv' | 'json' | 'sarif' | 'ai'

const SECTIONS: ReportSection[] = ['summary', 'top', 'details', 'tasks', 'fixed', 'accepted']

// аудитория задает разделы по умолчанию (как AUDIENCES в backend/app/reports/html.py)
const AUDIENCES: { id: ReportAudience; title: string; hint: string; tag: string; sections: ReportSection[] }[] = [
  {
    id: 'exec', title: 'Руководство', tag: 'Для руководства', sections: ['summary', 'top', 'details'],
    hint: 'Резюме и короткий паспорт каждого объекта, без команд',
  },
  {
    id: 'ops', title: 'Команда эксплуатации', tag: 'Для команды эксплуатации',
    sections: ['summary', 'top', 'details', 'tasks'],
    hint: 'Резюме, паспорта объектов и задачи с командами исправления',
  },
  {
    id: 'audit', title: 'Аудитор', tag: 'Для аудитора', sections: ['summary', 'top', 'details', 'tasks', 'fixed', 'accepted'],
    hint: 'Все то же, плюс исправленное за период, принятые риски и исключения',
  },
]

const SECTION_LABEL: Record<ReportSection, string> = {
  summary: 'Резюме: вывод, оценка, главное за месяц, объекты',
  top: 'Что сделать и до какого срока',
  details: 'Паспорта объектов',
  tasks: 'Техническое приложение: задачи и находки',
  fixed: 'Исправленное за период',
  accepted: 'Принятые риски и исключения',
}

const FORMATS: { id: Format; hint: string; label?: string }[] = [
  { id: 'html', hint: 'Один файл, открывается офлайн, печать в PDF.' },
  { id: 'csv', hint: 'Таблица находок, формулы в ячейках обезврежены.' },
  { id: 'json', hint: 'Для скриптов: те же поля, что в API.' },
  { id: 'sarif', hint: 'Для систем анализа кода (SARIF 2.1.0).' },
  {
    id: 'ai', label: 'Для ИИ (Markdown)',
    hint: 'Задание для ИИ-агента с доступом к серверу: задачи по срочности, команды исправления и проверки, правила безопасности. Скрытое порогом показа не входит.',
  },
]

// что внутри задания для ИИ (backend/app/reports/ai_brief.py)
const AI_PARTS = [
  'Правила для агента: ничего не перезагружать без человека, бэкап конфигов, по одному шагу с проверкой, отчет по каждой задаче.',
  'Паспорт объекта: адрес, ОС и ядра, способ сбора, контейнеры, открытые порты.',
  'Задачи P1-P4 как во вкладке «Задачи»: пакеты «было -> станет», CVE и KEV, команда исправления и команда проверки.',
  'Исключено: принятые риски, ложные срабатывания и скрытое порогом - только числом и списком «не трогать».',
  'YAML front-matter с числом задач по приоритетам - для автоматизации.',
]

const EXPORT_COLUMNS = ['asset', 'severity', 'priority', 'title', 'location']

/** Оценка числа страниц при печати: первая страница, каждый паспорт и каждое приложение - с новой страницы. */
function estimatePages(p: ReportPreview, secs: Set<ReportSection>, brief: boolean): number {
  let pages = 1
  if (secs.has('details')) pages += Math.ceil(p.assets * (brief ? 1 : 1.3))
  if (secs.has('tasks')) {
    pages += Math.ceil(0.3 + p.rows.tasks / 5)
    pages += Math.ceil(p.assets * 0.3 + (p.rows.findings + p.rows.packages) / 22)
  }
  if (secs.has('fixed')) pages += Math.ceil(0.25 + Math.min(p.rows.fixed, brief ? 10 : p.rows.fixed) / 28)
  if (secs.has('accepted')) pages += Math.ceil(0.3 + (p.rows.accepted + p.rows.waivers) / 24)
  return Math.max(pages, 1)
}

const LEVEL_CLASS = ['sev-critical', 'sev-high', 'sev-medium', 'sev-low', 'sev-info']

function gradeTone(grade: string): string {
  if (grade === 'A' || grade === 'B') return 'good'
  if (grade === 'C') return 'mid'
  return grade ? 'bad' : 'none'
}

function ScopePicker({ scope, setScope, id, setId, groups, assets }: {
  scope: ReportScope
  setScope: (s: ReportScope) => void
  id: number | null
  setId: (n: number | null) => void
  groups: Group[]
  assets: Asset[]
}) {
  const { t } = useI18n()
  return (
    <>
      <label>
        {t('Область')}
        <select value={scope} onChange={(e) => { setScope(e.target.value as ReportScope); setId(null) }}>
          <option value="all">{t('Все объекты')}</option>
          <option value="group" disabled={groups.length === 0}>{t('Группа')}</option>
          <option value="asset">{t('Один объект')}</option>
        </select>
      </label>
      {scope === 'group' && (
        <label className="grow">
          {t('Группа')}
          <select value={id ?? ''} onChange={(e) => setId(e.target.value ? Number(e.target.value) : null)}>
            <option value="">—</option>
            {Array.from(groupPathLabels(groups), ([id, path]) => <option key={id} value={id}>{path}</option>)}
          </select>
        </label>
      )}
      {scope === 'asset' && (
        <label className="grow">
          {t('Объект')}
          <select value={id ?? ''} onChange={(e) => setId(e.target.value ? Number(e.target.value) : null)}>
            <option value="">—</option>
            {assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
      )}
    </>
  )
}

/** Первая страница отчета на светлом листе: цифры и тексты из /api/reports/preview на языке отчета. */
function Sheet({ p, audience, secs }: { p: ReportPreview; audience: ReportAudience; secs: Set<ReportSection> }) {
  const { t, lang } = useI18n()
  const brief = audience === 'exec'
  const tag = AUDIENCES.find((a) => a.id === audience)?.tag ?? ''
  const scopeName = p.scope === 'all' ? t('Все объекты')
    : p.scope === 'group' ? t('Группа: {name}', { name: p.scope_name }) : t('Объект: {name}', { name: p.scope_name })
  const peak = Math.max(1, ...p.risk.map((r) => r.urgent + r.important))
  const later = SECTIONS.filter((s) => secs.has(s) && s !== 'summary' && s !== 'top')
  const delta = p.score !== null && p.score_prev !== null ? p.score - p.score_prev : null
  // объекты под общим порогом - одной фразой, свои значения и паузы - по именам
  const common = p.muted.filter((m) => m.source === 'global')
  const kpis: [string, string, string, string][] = [
    ['Срочно (P1 и критичные)', String(p.urgent), p.urgent ? 'bad' : '',
      p.urgent_prev !== null ? t('было {n}', { n: p.urgent_prev }) : ''],
    ['Важные (P2 и высокие)', String(p.important), p.important ? 'warn' : '',
      p.important_prev !== null ? t('было {n}', { n: p.important_prev }) : ''],
    ['В срок по SLA', p.sla !== null ? `${p.sla}%` : '—', p.overdue ? 'warn' : '',
      p.sla !== null ? t('просрочено: {n}', { n: p.overdue }) : t('сроков нет')],
    ['Атакуются в мире (KEV)', String(p.kev), p.kev ? 'bad' : '', t('на ваших объектах')],
  ]
  const where = (x: ReportPreview['tasks'][number]) =>
    x.where.map((w) => (w.address ? `${w.asset} (${w.address})` : w.asset)).join(', ')
    + (x.more > 0 ? ' ' + t('и еще {n}', { n: x.more }) : '')
    + (x.due ? ' · ' + t(x.overdue ? 'просрочено с {d}' : 'до {d}', { d: fmtDate(x.due, lang) }) : '')
  return (
    <article className="rep-sheet" aria-label={t('Предпросмотр первой страницы отчета')}>
      <header className="rep-sheet-head">
        <div>
          <div className="rep-sheet-brand">Kaskan</div>
          <h3>{secs.has('summary') ? p.verdict_text : t('Отчет о защищенности')}</h3>
          <div className="rep-sheet-meta">
            <span className="rep-sheet-tag">{t(tag)}</span>
            <span>{scopeName} · {fmtDate(p.generated_at, lang)}</span>
          </div>
        </div>
        {secs.has('summary') && (
          <div className="rep-sheet-grade">
            <span className={'rep-grade rep-grade-' + gradeTone(p.grade)}>{p.grade || '—'}</span>
            <span className="rep-sheet-small">{p.score !== null ? t('{n} из 100', { n: p.score }) : t('Без оценки')}</span>
            {delta !== null && (
              <span className={'rep-sheet-small' + (delta > 0 ? ' rep-up' : delta < 0 ? ' rep-down' : '')}>
                {delta === 0 ? t('без изменений за месяц')
                  : t('{d} за месяц (было {p})', { d: (delta > 0 ? '+' : '') + delta, p: p.score_prev ?? 0 })}
              </span>
            )}
          </div>
        )}
      </header>

      {p.muted.length > 0 && (
        <p className="rep-sheet-small">
          {t('Порог показа или пауза скрывают часть находок: {list}. Скрытое в отчет не войдет.', {
            list: [
              ...p.muted.filter((m) => m.source !== 'global').map((m) => m.level === 'pause'
                ? t('{asset} (пауза)', { asset: m.asset }) : t('{asset} (скрыто {n})', { asset: m.asset, n: m.hidden })),
              ...(common.length ? [t('общий порог: скрыто {n} у объектов: {k}', {
                n: common.reduce((sum, m) => sum + m.hidden, 0), k: common.length })] : []),
            ].join(', '),
          })}
        </p>
      )}

      {secs.has('summary') && (
        <section>
          <h4>{t('Главное за месяц')}</h4>
          <ol className="rep-sheet-main">
            {p.highlights.map((h, i) => <li key={i}>{h.strong && <b>{h.strong}</b>}{h.text}</li>)}
          </ol>
        </section>
      )}

      {secs.has('summary') && (
        <div className="rep-sheet-kpis">
          {kpis.map(([label, value, tone, sub]) => (
            <div key={label} className={'rep-sheet-kpi' + (tone ? ' rep-tone-' + tone : '')}>
              <span>{t(label)}</span><b>{value}</b>{sub && <span>{sub}</span>}
            </div>
          ))}
        </div>
      )}

      {secs.has('top') && (
        <section>
          <h4>{t('Что сделать и до какого срока')}</h4>
          {p.tasks.length === 0 ? <p className="rep-sheet-small">{t('Срочных и важных задач нет.')}</p> : (
            <ol className="rep-sheet-top">
              {p.tasks.map((x, i) => (
                <li key={i}>
                  <span className={`pill sev ${LEVEL_CLASS[Math.min(x.level, 4)]}`}>{x.label}</span>
                  <span className="rep-sheet-top-text">
                    <span className="rep-sheet-top-title">{x.title}{x.amount ? ` · ${x.amount}` : ''}</span>
                    <span className="rep-sheet-small">{where(x)}</span>
                  </span>
                </li>
              ))}
            </ol>
          )}
        </section>
      )}

      {secs.has('summary') && p.risk.length > 0 && (
        <section>
          <h4>{t('Объекты')}</h4>
          <ul className="rep-sheet-risk">
            {p.risk.map((r) => (
              <li key={r.asset}>
                <span className="rep-sheet-risk-name" title={r.address ? `${r.asset} · ${r.address}` : r.asset}>
                  {r.asset}{r.address && <span className="rep-sheet-small"> · {r.address}</span>}
                </span>
                <span className="rep-sheet-bar" role="img"
                  aria-label={t('срочных: {u}, важных: {i}', { u: r.urgent, i: r.important })}>
                  <i className="rep-bar-u" style={{ width: `${(100 * r.urgent) / peak}%` }} />
                  <i className="rep-bar-i" style={{ width: `${(100 * r.important) / peak}%` }} />
                </span>
                <span className="rep-sheet-small">{r.urgent + r.important}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {!secs.has('summary') && !secs.has('top') && later.length > 0 && (
        <section>
          <h4>{t(SECTION_LABEL[later[0]])}</h4>
          <div className="rep-sheet-lines" aria-hidden="true"><i /><i /><i /><i /></div>
        </section>
      )}

      {later.length > 0 && (
        <p className="rep-sheet-small rep-sheet-next">
          {t('Дальше в отчете:')} {later.map((s) => t(SECTION_LABEL[s])
            + (s === 'details' ? ' (' + t(brief ? 'кратко' : 'полностью') + ')' : '')).join(' · ')}
        </p>
      )}

      <footer className="rep-sheet-foot">
        {t('Страница 1 · ~{n} стр. при печати', { n: estimatePages(p, secs, brief) })}
      </footer>
    </article>
  )
}

function ExportTable({ data, format }: { data: ExportPreview; format: Format }) {
  const { t } = useI18n()
  const cell = (v: ExportPreview['rows'][number][string]) => (Array.isArray(v) ? v.join(' ') : v === null ? '' : String(v))
  return (
    <div className="card rep-export">
      <div className="card-head">
        <h3>{t('Первые строки выгрузки')}</h3>
        <span className="muted small">{t('Строк: {n}', { n: data.total })}{data.limited ? ' · ' + t('выгрузка ограничена 100 000 строк') : ''}{data.truncated ? ' · ' + t('в выгрузку вошли первые 20 000 объектов области') : ''}</span>
      </div>
      {data.rows.length === 0 ? (
        <EmptyState kind="notFound" size="sm" title={t('Ничего не найдено')} text={t('Под выбранные условия ничего не попадает.')} />
      ) : (
        <div className="table-wrap">
          <table className="data rep-export-table">
            <thead><tr>{EXPORT_COLUMNS.map((c) => <th key={c} className="mono">{c}</th>)}</tr></thead>
            <tbody>
              {data.rows.map((r, i) => (
                <tr key={i}>{EXPORT_COLUMNS.map((c) => <td key={c} title={cell(r[c])}>{cell(r[c])}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted small">
        {format === 'sarif' ? t('В SARIF каждая строка - результат с правилом, уровнем и местом.')
          : t('Колонок в файле: {n}', { n: data.columns.length })}
      </p>
      {format !== 'sarif' && <p className="mono small rep-export-cols">{data.columns.join(', ')}</p>}
    </div>
  )
}

function AiParts() {
  const { t } = useI18n()
  return (
    <div className="card rep-ai">
      <div className="card-head"><h3>{t('Задание для ИИ-агента')}</h3></div>
      <ul className="rep-ai-list">{AI_PARTS.map((p) => <li key={p}>{t(p)}</li>)}</ul>
      <p className="muted small">
        {t('Для группы или всех объектов - один файл: объекты по убыванию срочности, пока файл не больше ~70 КБ; что не вошло, перечислено в конце.')}
      </p>
      <p className="muted small">{t('Отдайте файл агенту (Claude Code, Codex и т.п.) с просьбой: «Исправь по этому файлу, соблюдая правила из него».')}</p>
    </div>
  )
}

function ReportBuilder({ groups, assets }: { groups: Group[]; assets: Asset[] }) {
  const { t, lang } = useI18n()
  const [audience, setAudience] = useState<ReportAudience>('exec')
  const [secs, setSecs] = useState<Set<ReportSection>>(() => new Set(AUDIENCES[0].sections))
  const [scope, setScope] = useState<ReportScope>('all')
  const [id, setId] = useState<number | null>(null)
  const [rlang, setRlang] = useState(lang)
  const [format, setFormat] = useState<Format>('html')
  const [kind, setKind] = useState('all')
  const [status, setStatus] = useState('open')
  const [showApi, setShowApi] = useState(false)
  const [copied, setCopied] = useState(false)
  // ответ предпросмотра хранится с ключом запроса: пока ключ не совпал, показывается загрузка
  const [preview, setPreview] = useState<{ key: string; report?: ReportPreview; rows?: ExportPreview; error?: boolean } | null>(null)
  const [attempt, setAttempt] = useState(0)

  const ready = scope === 'all' || id !== null
  const html = format === 'html'
  const ai = format === 'ai'
  const chosen = SECTIONS.filter((s) => secs.has(s))
  const url = html ? reportUrl(scope, id, rlang, audience, chosen)
    : ai ? aiBriefUrl(scope, id, rlang) : exportUrl(format, scope, id, kind, status)
  const canDownload = ready && (!html || chosen.length > 0)
  const key = html ? `r:${scope}:${id}:${rlang}` : `x:${scope}:${id}:${kind}:${status}`
  const [aiCopy, setAiCopy] = useState<'' | 'busy' | 'copied' | 'failed'>('')
  const copyAi = () => {
    setAiCopy('busy')
    copyAiBrief(scope, id, rlang).then(() => setAiCopy('copied')).catch(() => setAiCopy('failed'))
      .finally(() => setTimeout(() => setAiCopy(''), 2500))
  }

  useEffect(() => {
    if (!ready || ai) return
    let live = true
    const done = (v: { report?: ReportPreview; rows?: ExportPreview; error?: boolean }) => {
      if (live) setPreview({ key, ...v })
    }
    if (html) reportPreview(scope, id, rlang).then((report) => done({ report })).catch(() => done({ error: true }))
    else exportPreview(scope, id, kind, status).then((rows) => done({ rows })).catch(() => done({ error: true }))
    return () => { live = false }
  }, [key, ready, html, ai, scope, id, rlang, kind, status, attempt])

  const pickAudience = (a: (typeof AUDIENCES)[number]) => {
    setAudience(a.id)
    setSecs(new Set(a.sections))
  }
  const toggle = (s: ReportSection) => {
    const next = new Set(secs)
    if (next.has(s)) next.delete(s)
    else next.add(s)
    setSecs(next)
  }
  const fileName = html ? 'kaskan-report.html' : ai ? 'kaskan-ai-brief.md' : 'kaskan-findings.' + format
  const fmtLabel = ai ? 'MD' : format.toUpperCase()
  const curl = `curl -sS --fail-with-body -H "Authorization: Bearer $KASKAN_TOKEN" -o ${fileName} "${window.location.origin}${url}"`
  const copyApi = () => {
    setShowApi(true)
    navigator.clipboard?.writeText(curl).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }).catch(() => {})
  }
  const shown = preview && preview.key === key ? preview : null

  return (
    <div className="rep-layout">
      <form className="card rep-form" onSubmit={(e) => e.preventDefault()} aria-labelledby="rep-form-title">
        <div className="card-head"><h3 id="rep-form-title">{t('Новый отчет')}</h3></div>

        <fieldset className="rep-fieldset" disabled={!html}>
          <legend>{t('Для кого')}</legend>
          <div className="rep-audiences">
            {AUDIENCES.map((a) => (
              <label key={a.id} className={'rep-audience' + (audience === a.id ? ' rep-audience-active' : '')}>
                <input type="radio" name="rep-audience" value={a.id} checked={audience === a.id}
                  onChange={() => pickAudience(a)} />
                <span className="rep-audience-title">{t(a.title)}</span>
                <span className="rep-audience-hint">{t(a.hint)}</span>
              </label>
            ))}
          </div>
          {!html && <p className="muted small">{t('Аудитория и разделы относятся к HTML-отчету.')}</p>}
        </fieldset>

        <div className="form-row rep-row">
          <ScopePicker scope={scope} setScope={setScope} id={id} setId={setId} groups={groups} assets={assets} />
          {(html || ai) && (
            <label>
              {t('Язык')}
              <select value={rlang} onChange={(e) => setRlang(e.target.value as typeof lang)}>
                <option value="ru">{t('Русский')}</option>
                <option value="en">English</option>
              </select>
            </label>
          )}
        </div>

        {html ? (
          <fieldset className="rep-fieldset">
            <legend>{t('Разделы')}</legend>
            <div className="rep-sections">
              {SECTIONS.map((s) => (
                <label key={s} className="check rep-check">
                  <input type="checkbox" checked={secs.has(s)} onChange={() => toggle(s)} />
                  <span>
                    {t(SECTION_LABEL[s])}
                    {s === 'details' && <span className="muted small"> · {t(audience === 'exec' ? 'кратко' : 'полностью')}</span>}
                    {s === 'fixed' && <span className="muted small"> · {t('за {n} дней', { n: 30 })}</span>}
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
        ) : ai ? null : (
          <fieldset className="rep-fieldset">
            <legend>{t('Что выгрузить')}</legend>
            <div className="form-row rep-row">
              <label>
                {t('Что')}
                <select value={kind} onChange={(e) => setKind(e.target.value)}>
                  <option value="all">{t('Все')}</option>
                  <option value="findings">{t('Находки сканов и серверов')}</option>
                  <option value="packages">{t('Уязвимости пакетов')}</option>
                </select>
              </label>
              <label>
                {t('Статус')}
                <select value={status} onChange={(e) => setStatus(e.target.value)}>
                  <option value="open">{t('Открытые')}</option>
                  <option value="all">{t('Все')}</option>
                </select>
              </label>
            </div>
          </fieldset>
        )}

        <fieldset className="rep-fieldset">
          <legend>{t('Формат')}</legend>
          <div className="segmented rep-formats">
            {FORMATS.map((f) => (
              <label key={f.id} className={'seg' + (format === f.id ? ' seg-active' : '')}>
                <input type="radio" name="rep-format" value={f.id} checked={format === f.id}
                  onChange={() => setFormat(f.id)} />
                {f.label ? t(f.label) : f.id.toUpperCase()}
              </label>
            ))}
          </div>
          <p className="muted small rep-format-hint">{t(FORMATS.find((f) => f.id === format)?.hint ?? '')}</p>
        </fieldset>

        <div className="actions rep-actions">
          {!ready ? <span className="muted small">{t('Выберите группу или объект.')}</span>
            : !canDownload ? <span className="muted small">{t('Выберите хотя бы один раздел.')}</span> : null}
          <button type="button" className="ghost" onClick={copyApi} disabled={!canDownload}
            title={t('Команда curl для токена с правом «Чтение»')}>
            {copied ? t('Скопировано') : t('Ссылка для API')}
          </button>
          {ai && (
            <button type="button" className="ghost" onClick={copyAi} disabled={!canDownload || aiCopy === 'busy'}>
              {aiCopy === 'copied' ? t('Скопировано') : aiCopy === 'failed' ? t('Не удалось скопировать') : t('Скопировать в буфер')}
            </button>
          )}
          {canDownload ? (
            <a className="button rep-download" href={url} download>{t('Скачать · {f}', { f: fmtLabel })}</a>
          ) : <button type="button" disabled>{t('Скачать · {f}', { f: fmtLabel })}</button>}
        </div>
        {showApi && canDownload && (
          <div className="rep-api">
            <p className="muted small">
              {t('Для скрипта нужен токен с правом «Чтение» в переменной KASKAN_TOKEN.')} <a href="#/settings/tokens">{t('Открыть API-токены')}</a>
            </p>
            <CopyBox text={curl} />
          </div>
        )}
      </form>

      <div className="rep-preview" aria-live="polite" aria-busy={ready && !shown}>
        <div className="rep-preview-head muted small">
          {html ? t('Предпросмотр: первая страница, цифры на сейчас') : ai ? t('Что будет в файле')
            : t('Предпросмотр выгрузки')}
        </div>
        {ai ? <AiParts /> : !ready ? <p className="muted">{t('Выберите группу или объект.')}</p>
          : !shown ? <p className="muted">{t('Загрузка…')}</p>
            : shown.error ? (
              <EmptyState kind="error" size="sm" role="alert" title={t('Не удалось загрузить предпросмотр')}
                text={t('Панель не ответила. Попробуйте еще раз или измените условия.')}
                actions={<button type="button" className="ghost small-btn" onClick={() => { setPreview(null); setAttempt((n) => n + 1) }}>{t('Повторить')}</button>} />
            )
              : shown.report ? <Sheet p={shown.report} audience={audience} secs={secs} />
                : shown.rows ? <ExportTable data={shown.rows} format={format} /> : null}
      </div>
    </div>
  )
}

function CiCard() {
  const { t, lang } = useI18n()
  const [rows, setRows] = useState<CiCheckRow[] | null>(null)
  useEffect(() => {
    listCiChecks().then(setRows).catch(() => setRows([]))
  }, [])
  const origin = window.location.origin
  const example = `curl -sS --fail-with-body -H "Authorization: Bearer $KASKAN_TOKEN" -H "Content-Type: application/json" --data-binary @sbom.cdx.json "${origin}/api/ci/sbom?project=my-service&ref=$CI_COMMIT_SHA&fail_on=P2&wait=180"`
  return (
    <div className="card rep-ci">
      <div className="card-head"><h3>{t('Проверка сборки в CI')}</h3></div>
      <p className="muted small">
        {t('Сборка присылает SBOM, панель отвечает: 200 - можно выкатывать, 409 - стоп, 202 - еще проверяется. Нужен токен с правом «CI».')}
      </p>
      {rows === null ? <p className="muted small">{t('Загрузка…')}</p> : rows.length === 0 ? <p className="muted small">{t('Проверок еще не было.')}</p> : (
        <ul className="rep-ci-list" aria-label={t('Последние проверки')}>
          {rows.slice(0, 3).map((c) => (
            <li key={c.id}>
              <span className="rep-ci-project">
                <span className="mono">{c.project}</span>
                {c.ref && <span className="muted small mono"> {c.ref}</span>}
              </span>
              {c.status === 'done' ? (
                <span className={c.verdict === 'stop' ? 'pill pill-danger' : 'pill pill-ok'}>{c.verdict === 'stop' ? t('стоп') : t('можно')}</span>
              ) : c.status === 'failed' ? <span className="pill pill-warn" title={c.error}>{t('ошибка')}</span>
                : <span className="pill">{t('проверяется')}</span>}
              <span className="muted small nowrap">{fmtDate(c.created_at, lang)}</span>
            </li>
          ))}
        </ul>
      )}
      <details className="rep-ci-howto">
        <summary>{t('Команда для CI')}</summary>
        <p className="muted small">
          {t('SBOM в формате CycloneDX или SPDX (JSON). Стоп - если есть уязвимости приоритета fail_on и выше.')}
        </p>
        <CopyBox text={example} />
      </details>
    </div>
  )
}

export function ReportsPage() {
  const { t } = useI18n()
  const [groups, setGroups] = useState<Group[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  useEffect(() => {
    listGroups().then(setGroups).catch(() => {})
    listAssets().then(setAssets).catch(() => {})
  }, [])
  return (
    <section>
      <div className="page-title"><span className="title-help"><h1>{t('Отчеты')}</h1><HelpLink section="reports" name={t('Отчеты')} /></span></div>
      <ReportBuilder groups={groups} assets={assets} />
      <h2 className="rep-subtitle">{t('Интеграции')}</h2>
      <div className="rep-bottom">
        <CiCard />
        <p className="muted small rep-tokens">
          {t('Токены для скриптов и CI выпускаются в настройках.')} <a href="#/settings/tokens">{t('Открыть API-токены')}</a>
        </p>
      </div>
    </section>
  )
}
