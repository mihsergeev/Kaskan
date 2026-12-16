// Справка для пользователя панели. Текст - markdown в guide.ru.md и guide.en.md (копия
// в docs/ репозитория), грузится отдельным чанком. Разметка разбирается в данные
// (markdown.ts) и выводится через React (Blocks.tsx): никакого innerHTML.
//   #/help          - центр справки: поиск, плитки разделов, подборки статей;
//   #/help/<id>     - раздел, статья или подзаголовок статьи (старые id тоже работают).
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import pkg from '../../package.json'
import { useI18n } from '../i18n'
import { Icon, IconChip } from '../icons'
import { EmptyState, Illustration } from '../illustrations'
import { Blocks, Cards, Inlines } from './Blocks'
import { DEFAULT_LOOK, HOME_ADMIN, HOME_NEW, HOME_POPULAR, HOME_QUICK, SECTION_LOOK, useGuide } from './guideData'
import { takeSearchFocus } from './HelpContext'
import { plainText, resolveTarget, searchGuide, type Article, type Guide, type Section } from './markdown'
import './help.css'

const look = (id: string) => SECTION_LOOK[id] ?? DEFAULT_LOOK

/** Название и адрес по id: раздел, статья или подзаголовок. */
function titleOf(guide: Guide, id: string): string | null {
  const target = resolveTarget(guide, id)
  if (!target) return null
  if (target.kind === 'section') return target.section.title
  if (target.anchor) return target.article.headings.find((h) => h.id === target.anchor)?.title ?? null
  return target.article.title
}

function isTyping(el: EventTarget | null): boolean {
  return el instanceof HTMLElement && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))
}

/** Поиск по всем статьям. «/» или «?» ставит в него фокус, стрелки выбирают результат. */
function HelpSearch({ guide, big }: { guide: Guide; big?: boolean }) {
  const { t } = useI18n()
  const [query, setQuery] = useState('')
  const [pos, setPos] = useState(0)
  const [open, setOpen] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const hits = useMemo(() => searchGuide(guide, query), [guide, query])

  useEffect(() => {
    if (takeSearchFocus()) input.current?.focus()
    function onKey(e: globalThis.KeyboardEvent) {
      if ((e.key !== '/' && e.key !== '?') || e.ctrlKey || e.metaKey || e.altKey || isTyping(e.target)) return
      if (document.querySelector('[aria-modal="true"]')) return
      e.preventDefault()
      input.current?.focus()
      input.current?.select()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const go = (i: number) => {
    const h = hits[i]
    if (!h) return
    window.location.hash = `/help/${h.anchor ?? h.article.id}`
    setOpen(false)
    setQuery('')
  }
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setPos((p) => Math.min(p + 1, hits.length - 1)) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setPos((p) => Math.max(p - 1, 0)) }
    else if (e.key === 'Enter') { e.preventDefault(); go(pos) }
    else if (e.key === 'Escape') { setQuery(''); setOpen(false); input.current?.blur() }
  }
  const showList = open && query.trim().length > 0
  const sectionTitle = (a: Article) => guide.sections.find((s) => s.id === a.sectionId)?.title ?? ''
  return (
    <div className={big ? 'help-search help-search-big' : 'help-search'}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOpen(false) }}>
      <label className="help-search-box">
        <Icon name="search" size={big ? 20 : 16} />
        <input ref={input} type="search" value={query} role="combobox" aria-expanded={showList}
          aria-controls="help-search-list" aria-autocomplete="list"
          aria-activedescendant={showList && hits[pos] ? `help-hit-${pos}` : undefined}
          onChange={(e) => { setQuery(e.target.value); setPos(0); setOpen(true) }} onFocus={() => setOpen(true)} onKeyDown={onKey}
          placeholder={big ? t('Как закрыть порт, что такое P1, почему агент молчит…') : t('Поиск по справке')}
          aria-label={t('Поиск по справке')} />
        <kbd className="help-kbd" aria-hidden="true">/</kbd>
      </label>
      {showList && (
        <div className="help-search-pop">
          {hits.length === 0 ? <p className="muted help-search-none" role="status">{t('Ничего не нашлось.')}</p> : (
            <ul id="help-search-list" role="listbox" aria-label={t('Результаты поиска')}>
              {hits.map((h, i) => {
                const lk = look(h.article.sectionId)
                const sub = h.anchor ? h.article.headings.find((x) => x.id === h.anchor)?.title : null
                return (
                  <li key={h.article.id} id={`help-hit-${i}`} role="option" aria-selected={i === pos}
                    className={i === pos ? 'help-hit help-hit-on' : 'help-hit'}
                    onMouseDown={(e) => e.preventDefault()} onClick={() => go(i)} onMouseEnter={() => setPos(i)}>
                    <IconChip name={lk.icon} tone={lk.tone} size="sm" />
                    <span className="help-hit-text">
                      <strong>{h.article.title}{sub ? ` › ${sub}` : ''}</strong>
                      <span className="help-hit-path">{sectionTitle(h.article)}</span>
                      {h.snippet && <span className="help-hit-snippet">{h.snippet}</span>}
                    </span>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}

function LinkList({ guide, ids, ordered }: { guide: Guide; ids: string[]; ordered?: boolean }) {
  const L = ordered ? 'ol' : 'ul'
  return (
    <L className={ordered ? 'help-pick help-pick-steps' : 'help-pick'}>
      {ids.map((id) => {
        const title = titleOf(guide, id)
        return title ? <li key={id}><a href={`#/help/${id}`}>{title}</a></li> : null
      })}
    </L>
  )
}

function HelpHome({ guide }: { guide: Guide }) {
  const { t } = useI18n()
  const [lead, ...rest] = guide.intro
  const version = pkg.version.split('.').slice(0, 2).join('.')
  return (
    <section className="help help-home">
      <header className="help-hero">
        <Illustration name="guide" size="lg" />
        <div className="help-hero-body">
          <h1>{t('Справка')}</h1>
          {lead?.kind === 'paragraph' && <p className="help-hero-lead"><Inlines items={lead.inline} /></p>}
          <HelpSearch guide={guide} big />
          <p className="help-popular">
            <span className="muted">{t('Часто ищут:')}</span>
            {HOME_POPULAR.map((id) => {
              const title = titleOf(guide, id)
              return title ? <a key={id} href={`#/help/${id}`}>{title}</a> : null
            })}
          </p>
        </div>
      </header>
      <div className="help-tiles">
        {guide.sections.map((s) => {
          const lk = look(s.id)
          return (
            <a key={s.id} href={`#/help/${s.id}`} className="help-tile">
              <IconChip name={lk.icon} tone={lk.tone} size="lg" />
              <strong>{s.title}</strong>
              <span className="help-tile-text"><Inlines items={s.summary} /></span>
              <span className="help-tile-count">{t('Статей: {n}', { n: s.articles.length })}</span>
            </a>
          )
        })}
      </div>
      <div className="help-picks">
        <section className="help-pick-card">
          <h2><IconChip name="rocket" tone="info" size="sm" />{t('Начать за 5 минут')}</h2>
          <LinkList guide={guide} ids={HOME_QUICK} ordered />
        </section>
        <section className="help-pick-card">
          <h2><IconChip name="lightbulb" tone="medium" size="sm" />{t('Новое в версии {v}', { v: version })}</h2>
          <LinkList guide={guide} ids={HOME_NEW} />
        </section>
        <section className="help-pick-card">
          <h2><IconChip name="shieldCheck" tone="violet" size="sm" />{t('Для администратора')}</h2>
          <LinkList guide={guide} ids={HOME_ADMIN} />
        </section>
      </div>
      {rest.length > 0 && <div className="help-intro-more"><Blocks blocks={rest} /></div>}
    </section>
  )
}

/** Дерево разделов слева: текущий раздел раскрыт, остальные - по нажатию. На телефоне - выпадающее. */
function HelpTree({ guide, sectionId, articleId }: { guide: Guide; sectionId: string; articleId: string | null }) {
  const { t } = useI18n()
  const [open, setOpen] = useState<Record<string, boolean>>({ [sectionId]: true })
  const [mobile, setMobile] = useState(false)
  useEffect(() => {
    setOpen((o) => ({ ...o, [sectionId]: true }))
    setMobile(false)
  }, [sectionId, articleId])
  const current = guide.articles.find((a) => a.id === articleId)
  return (
    <nav className="help-tree" aria-label={t('Разделы справки')}>
      <button type="button" className="ghost help-tree-toggle" aria-expanded={mobile} onClick={() => setMobile((v) => !v)}>
        <Icon name="book" size={16} />
        <span className="help-tree-toggle-text">{current?.title ?? guide.sections.find((s) => s.id === sectionId)?.title}</span>
        <Icon name="chevronDown" size={16} />
      </button>
      <ul className={mobile ? 'help-tree-list help-tree-open' : 'help-tree-list'}>
        <li><a href="#/help" className="help-tree-home"><Icon name="grid" size={16} />{t('Все разделы')}</a></li>
        {guide.sections.map((s) => {
          const lk = look(s.id)
          const expanded = !!open[s.id]
          return (
            <li key={s.id}>
              <button type="button" className={s.id === sectionId ? 'help-tree-sec help-tree-sec-on' : 'help-tree-sec'}
                aria-expanded={expanded} onClick={() => setOpen((o) => ({ ...o, [s.id]: !o[s.id] }))}>
                <span className={`help-tree-dot tone-${lk.tone}`}><Icon name={lk.icon} size={15} /></span>
                <span className="help-tree-sec-title">{s.title}</span>
                <Icon name={expanded ? 'chevronDown' : 'chevronRight'} size={14} className="help-tree-arrow" />
              </button>
              {expanded && (
                <ul>
                  {s.articles.map((a) => (
                    <li key={a.id}>
                      <a href={`#/help/${a.id}`} aria-current={a.id === articleId ? 'page' : undefined}
                        className={a.id === articleId ? 'help-tree-on' : undefined}>{a.title}</a>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          )
        })}
      </ul>
    </nav>
  )
}

function Crumbs({ section, article }: { section: Section; article?: Article }) {
  const { t } = useI18n()
  return (
    <nav className="help-crumbs" aria-label={t('Путь')}>
      <a href="#/help">{t('Справка')}</a>
      <Icon name="chevronRight" size={13} />
      {article ? <a href={`#/help/${section.id}`}>{section.title}</a> : <span aria-current="page">{section.title}</span>}
      {article && <span className="help-crumbs-time">· {t('читать {n} мин', { n: article.minutes })}</span>}
    </nav>
  )
}

function SectionView({ guide, section }: { guide: Guide; section: Section }) {
  const { t } = useI18n()
  const lk = look(section.id)
  return (
    <div className="help-doc">
      <HelpTree guide={guide} sectionId={section.id} articleId={null} />
      <div className="help-main">
        <Crumbs section={section} />
        <header className="help-head">
          <IconChip name={lk.icon} tone={lk.tone} size="lg" />
          <div>
            <h1>{section.title}</h1>
            <p className="help-lead"><Inlines items={section.summary} /></p>
          </div>
        </header>
        <ul className="help-article-cards">
          {section.articles.map((a) => (
            <li key={a.id}>
              <a href={`#/help/${a.id}`} className="help-article-card">
                <strong>{a.title}</strong>
                {a.lead && <span className="help-tile-text">{plainText(a.lead)}</span>}
                <span className="help-tile-count">{t('читать {n} мин', { n: a.minutes })}</span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

function ArticleView({ guide, article, anchor }: { guide: Guide; article: Article; anchor: string | null }) {
  const { t } = useI18n()
  const section = guide.sections.find((s) => s.id === article.sectionId)!
  const at = guide.articles.indexOf(article)
  const prev = guide.articles[at - 1]
  const next = guide.articles[at + 1]
  const [cards, ...body] = article.blocks[0]?.kind === 'cards' ? article.blocks : [null, ...article.blocks]
  const [here, setHere] = useState<string | null>(null)

  // прокрутка к подзаголовку из адреса, иначе - к началу статьи
  useEffect(() => {
    if (anchor) document.getElementById(`help-${anchor}`)?.scrollIntoView({ block: 'start' })
    else window.scrollTo(0, 0)
  }, [article, anchor])

  // «На этой странице»: подсвечиваем подзаголовок, до которого дочитали
  useEffect(() => {
    if (!article.headings.length || typeof IntersectionObserver === 'undefined') return
    const els = article.headings.map((h) => document.getElementById(`help-${h.id}`)).filter((e): e is HTMLElement => !!e)
    const io = new IntersectionObserver((entries) => {
      const seen = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)
      if (seen[0]) setHere(seen[0].target.id.replace(/^help-/, ''))
    }, { rootMargin: '0px 0px -70% 0px' })
    els.forEach((e) => io.observe(e))
    return () => io.disconnect()
  }, [article])

  return (
    <div className="help-doc">
      <HelpTree guide={guide} sectionId={section.id} articleId={article.id} />
      <article className="help-main help-article" aria-labelledby="help-article-title">
        <Crumbs section={section} article={article} />
        <h1 id="help-article-title">{article.title}</h1>
        {article.lead && <p className="help-lead"><Inlines items={article.lead} /></p>}
        {cards?.kind === 'cards' && <Cards items={cards.items} />}
        <div className="help-body"><Blocks blocks={body.filter((b) => b !== null)} /></div>
        <nav className="help-pager" aria-label={t('Соседние статьи')}>
          {prev ? (
            <a href={`#/help/${prev.id}`} className="help-pager-link">
              <span className="help-pager-dir"><Icon name="arrowLeft" size={14} />{t('Назад')}</span>
              <strong>{prev.title}</strong>
            </a>
          ) : <span />}
          {next && (
            <a href={`#/help/${next.id}`} className="help-pager-link help-pager-next">
              <span className="help-pager-dir">{t('Дальше')}<Icon name="arrowRight" size={14} /></span>
              <strong>{next.title}</strong>
            </a>
          )}
        </nav>
      </article>
      <aside className="help-aside" aria-label={t('На этой странице')}>
        {article.headings.length > 0 && (
          <>
            <p className="help-aside-title">{t('На этой странице')}</p>
            <ul>
              {article.headings.map((h) => (
                <li key={h.id}>
                  <a href={`#/help/${h.id}`} className={here === h.id ? 'help-aside-on' : undefined}>{h.title}</a>
                </li>
              ))}
            </ul>
          </>
        )}
        {article.related.length > 0 && (
          <>
            <p className="help-aside-title">{t('Связано')}</p>
            <ul>{article.related.map((r, i) => <li key={i}><Inlines items={r} /></li>)}</ul>
          </>
        )}
      </aside>
    </div>
  )
}

export function HelpPage({ section }: { section: string | null }) {
  const { t, lang } = useI18n()
  const guide = useGuide(lang)
  const target = guide && guide !== 'error' ? resolveTarget(guide, section) : null

  useEffect(() => {
    if (!section) window.scrollTo(0, 0)
  }, [section])

  if (guide === 'error') {
    return <EmptyState kind="error" title={t('Не удалось загрузить справку')} role="alert" />
  }
  if (!guide) return <p className="muted" role="status">{t('Загрузка…')}</p>
  if (!section) return <HelpHome guide={guide} />
  if (!target) {
    return (
      <section className="help">
        <EmptyState kind="notFound" title={t('Такой статьи нет')} text={t('Возможно, она переехала. Найдите ее поиском.')}
          actions={<a className="button" href="#/help">{t('Все разделы')}</a>} />
      </section>
    )
  }
  return (
    <section className="help">
      <div className="help-topsearch"><HelpSearch guide={guide} /></div>
      {target.kind === 'section'
        ? target.section.articles.length === 1
          ? <ArticleView guide={guide} article={target.section.articles[0]} anchor={null} />
          : <SectionView guide={guide} section={target.section} />
        : <ArticleView guide={guide} article={target.article} anchor={target.anchor} />}
    </section>
  )
}
