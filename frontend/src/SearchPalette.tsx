import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { ApiError, search, type Me, type SearchResult, type Severity } from './api'
import { errorText } from './errors'
import { useI18n } from './i18n'
import { EmptyState } from './illustrations'
import { KIND_LABEL, SEVERITIES, findingText } from './labels'
import { SETTINGS_GROUPS } from './pages/SettingsPage'
import { SearchIcon } from './searchKeys'
import { MutedPill, SeverityPill } from './ui'

// Окно поиска (Ctrl K): разделы панели ищутся на месте, объекты, CVE и открытые находки -
// на сервере (GET /api/search). Стрелки выбирают строку, Enter открывает, Esc закрывает.

const DELAY_MS = 200
const MIN_SERVER = 2

type Group = 'sections' | 'assets' | 'vulns' | 'findings'

type Row = {
  key: string
  group: Group
  title: string
  sub: string
  mono?: boolean
  badge?: ReactNode
  hash: string
}

const GROUP_TITLE: Record<Group, string> = {
  sections: 'Разделы',
  assets: 'Объекты',
  vulns: 'Уязвимости',
  findings: 'Открытые находки',
}

function sevPill(value: string) {
  return SEVERITIES.includes(value as Severity) ? <SeverityPill value={value as Severity} /> : null
}

export function SearchPalette({ me, sections, onGo, onClose }: {
  me: Me
  /** пункты верхнего меню: [вид, подпись] */
  sections: [string, string][]
  onGo: (hash: string) => void
  onClose: () => void
}) {
  const { t } = useI18n()
  const uid = useId()
  const [q, setQ] = useState('')
  const [res, setRes] = useState<SearchResult | null>(null)
  const [failure, setFailure] = useState<{ q: string; text: string } | null>(null)
  const [cur, setCur] = useState(0)
  const dialog = useRef<HTMLDivElement>(null)
  const input = useRef<HTMLInputElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const query = q.trim().replace(/\s+/g, ' ')
  const remote = query.length >= MIN_SERVER

  // фокус - в поле; после закрытия возвращаем его туда, где он был
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null
    input.current?.focus()
    return () => before?.focus?.()
  }, [])

  // запрос с задержкой; устаревший отменяется, его ответ не показывается
  useEffect(() => {
    if (!remote) return
    const ctrl = new AbortController()
    const timer = window.setTimeout(() => {
      search(query, ctrl.signal)
        .then((r) => {
          if (ctrl.signal.aborted) return
          setRes(r)
          setFailure(null)
        })
        .catch((err) => {
          if (ctrl.signal.aborted || (err instanceof ApiError && err.status === 401)) return
          setFailure({ q: query, text: errorText(err, t) })
        })
    }, DELAY_MS)
    return () => {
      window.clearTimeout(timer)
      ctrl.abort()
    }
  }, [query, remote, t])

  const isAdmin = me.role === 'admin'
  const local = useMemo<Row[]>(() => {
    const all: (Row & { words: string })[] = [
      ...sections.map(([view, label]) => ({
        key: `s:${view}`, group: 'sections' as const, title: t(label), sub: t('Раздел'),
        hash: view === 'overview' ? '' : `/${view}`, words: [t(label), label].join(' '),
      })),
      ...SETTINGS_GROUPS.filter((g) => isAdmin || !g.admin).flatMap((g) => g.items
        .filter((i) => isAdmin || !i.admin)
        .map((i) => ({
          key: `st:${i.id}`, group: 'sections' as const, title: t(i.label), sub: t('Настройки') + ' · ' + t(g.title),
          hash: `/settings/${i.id}`, words: [t(i.label), i.label, t('Настройки'), 'Настройки'].join(' '),
        }))),
    ]
    // по началу слова, на языке интерфейса и по-русски: «проф», «токен», «настр»
    const norm = (s: string) => ' ' + s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
    const needle = norm(query)
    return all.filter((r) => needle === ' ' || norm(r.words).includes(needle))
  }, [sections, isAdmin, query, t])

  const shown = remote && res && res.q === query ? res : null
  const err = remote && failure?.q === query ? failure.text : ''
  const busy = remote && !shown && !err

  const rows = useMemo<Row[]>(() => {
    if (!shown) return local
    return [
      ...local,
      ...shown.assets.map((a) => ({
        key: `a:${a.id}`, group: 'assets' as const, title: a.name,
        // теги приходят с сервера: null у объекта без тегов не должен ронять поиск
        sub: [a.target, ...(Array.isArray(a.tags) ? a.tags : []).map((tag) => `#${tag}`)].join(' · '),
        // объект на паузе находится всегда: в его карточке паузу и снимают
        badge: <>{a.paused && <span className="pill pill-muted" title={t('Объект на паузе: находки и оповещения не показываются')}>{t('пауза')}</span>}<span className="pill">{t(a.system === 'panel' ? 'Эта панель' : KIND_LABEL[a.kind])}</span></>,
        hash: `/assets/${a.id}`,
      })),
      ...shown.vulns.map((v) => ({
        key: `v:${v.id}`, group: 'vulns' as const, title: v.id, mono: true,
        sub: v.title || (v.cvss_score !== null ? `CVSS ${v.cvss_score}` : ''),
        badge: <>{v.kev && <span className="pill pill-danger">KEV</span>}{sevPill(v.severity)}</>,
        hash: `/vulns/${v.id}`,
      })),
      ...shown.findings.map((f) => ({
        key: `f:${f.id}`, group: 'findings' as const, title: findingText(f, '', t)[0],
        sub: [f.asset_name, f.location].filter(Boolean).join(' · '), badge: <>{f.muted && <MutedPill />}{sevPill(f.severity)}</>,
        hash: `/findings/${f.id}`,
      })),
    ]
  }, [local, shown, t])

  // новый список - выбор на первой строке
  useEffect(() => setCur(0), [rows])
  useEffect(() => {
    list.current?.querySelector('.palette-item-active')?.scrollIntoView({ block: 'nearest' })
  }, [cur, rows])

  const open = (r: Row) => {
    onClose()
    onGo(r.hash)
  }

  function onKey(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key === 'Escape') {
      e.preventDefault()
      e.stopPropagation()
      onClose()
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (!rows.length) return
      const step = e.key === 'ArrowDown' ? 1 : -1
      setCur((c) => (c + step + rows.length) % rows.length)
    } else if ((e.key === 'Home' || e.key === 'End') && e.ctrlKey) {
      e.preventDefault()
      setCur(e.key === 'Home' ? 0 : Math.max(rows.length - 1, 0))
    } else if (e.key === 'Enter' && rows[cur]) {
      e.preventDefault()
      open(rows[cur])
    } else if (e.key === 'Tab') {
      // фокус не уходит из окна: поле ввода и кнопка закрытия
      const items = dialog.current?.querySelectorAll<HTMLElement>('input, button:not([tabindex="-1"])')
      if (!items?.length) return
      const first = items[0]
      const last = items[items.length - 1]
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault()
        first.focus()
      }
    }
  }

  const optionId = (i: number) => `${uid}-opt-${i}`
  const listId = `${uid}-list`
  const more = new Set(shown?.more ?? [])
  const groups = (['sections', 'assets', 'vulns', 'findings'] as Group[])
    .map((g) => ({ g, items: rows.map((r, i) => ({ r, i })).filter(({ r }) => r.group === g) }))
    .filter((x) => x.items.length > 0)
  const nothing = !!query && rows.length === 0 && (!remote || !!shown)

  return (
    <div className="modal-backdrop palette-backdrop" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose() }}>
      <div ref={dialog} className="card palette" role="dialog" aria-modal="true" aria-label={t('Поиск по панели')}
        onKeyDown={onKey}>
        <div className="palette-head">
          <span className="palette-icon"><SearchIcon /></span>
          <input
            ref={input}
            className="palette-input"
            type="text"
            enterKeyHint="search"
            value={q}
            maxLength={100}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('Объект, адрес, CVE, находка или раздел')}
            role="combobox"
            aria-label={t('Поиск по панели')}
            aria-expanded={rows.length > 0}
            aria-controls={listId}
            aria-autocomplete="list"
            aria-activedescendant={rows[cur] ? optionId(cur) : undefined}
            autoComplete="off"
            spellCheck={false}
          />
          <button type="button" className="ghost palette-close" onClick={onClose} aria-label={t('Закрыть')} title={t('Закрыть')}>
            Esc
          </button>
        </div>
        {/* клик по списку не уводит фокус из поля: стрелки и Enter продолжают работать */}
        <div ref={list} className="palette-results" onMouseDown={(e) => e.preventDefault()}>
          <div id={listId} role="listbox" aria-label={t('Результаты поиска')}>
          {groups.map(({ g, items }) => (
            <div key={g} role="group" aria-labelledby={`${uid}-${g}`} className="palette-group">
              <div className="palette-group-head" id={`${uid}-${g}`}>
                <span>{t(GROUP_TITLE[g])}</span>
                {more.has(g as 'assets' | 'vulns' | 'findings') && <span>{t('показаны первые {n}, уточните запрос', { n: items.length })}</span>}
              </div>
              {items.map(({ r, i }) => (
                <div key={r.key} id={optionId(i)} role="option" aria-selected={i === cur}
                  className={i === cur ? 'palette-item palette-item-active' : 'palette-item'}
                  onMouseMove={() => { if (i !== cur) setCur(i) }}
                  onClick={() => open(r)}>
                  <span className="palette-item-text">
                    <span className={r.mono ? 'palette-item-title mono' : 'palette-item-title'}>{r.title}</span>
                    {r.sub && <span className="palette-item-sub">{r.sub}</span>}
                  </span>
                  {r.badge && <span className="palette-item-badge">{r.badge}</span>}
                </div>
              ))}
            </div>
          ))}
          </div>
          <div aria-live="polite">
            {busy && <p className="palette-note muted small">{t('Ищем…')}</p>}
            {err && <p className="palette-note form-error">{err}</p>}
            {nothing && (
              <EmptyState kind="notFound" size="sm" heading="p" title={t('Ничего не нашлось')}
                text={t('Проверьте написание или ищите по адресу, CVE или названию находки.')} />
            )}
            {!!query && !remote && <p className="palette-note muted small">{t('Объекты, CVE и находки ищутся от двух символов.')}</p>}
          </div>
        </div>
        <div className="palette-foot muted small" aria-hidden="true">
          <span><kbd>↑</kbd><kbd>↓</kbd> {t('выбрать')}</span>
          <span><kbd>Enter</kbd> {t('открыть')}</span>
          <span><kbd>Esc</kbd> {t('закрыть')}</span>
        </div>
      </div>
    </div>
  )
}
