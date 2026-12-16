// Маленький разбор markdown для встроенной справки. Результат - данные (блоки и
// куски строки), а не HTML: страница справки выводит их через React, поэтому любой
// текст, в том числе похожий на теги, остается текстом. Сырой HTML не поддерживается.
// Служебные строки распознаются только целиком и по точному образцу:
//   <a id="..."></a>                - якорь следующего заголовка (на GitHub - обычный якорь);
//   <details> / <summary>...</summary> / </details> - сворачиваемый блок «Подробнее»;
// любая другая строка с тегами выводится как текст.
//
// Поддерживается:
//   # документ, ## раздел, ### статья, #### подзаголовок статьи;
//   абзацы; списки "- " и "1. " (продолжение пункта - строка с отступом);
//   таблицы "| a | b |" со строкой "|---|" после заголовка;
//   выноски "> [!NOTE]", "> [!TIP]", "> [!WARNING]" (как на GitHub; также note/tip/warn);
//   директивы на отдельной строке: {cards}, {related}, {figure:имя} - относятся к списку
//   сразу после них; {keywords: слова через запятую} - синонимы для поиска;
//   в строке: **жирный**, `код`, [ссылка](адрес), {badge:тон текст}, {kbd:клавиши},
//   {icon:имя}, {sev:уровень}.
// Ссылки - только на якорь справки (#id), на страницу панели (#/...) и на https://;
// любая другая ссылка, например javascript:, выводится простым текстом.
//
// Файл без импортов и только со стираемым синтаксисом TypeScript: тест
// scripts/markdown.test.mjs запускает его прямо в Node.

export type BadgeTone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'ok' | 'muted'
export type SevLevel = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type CalloutTone = 'note' | 'tip' | 'warn'

export type Inline =
  | { kind: 'text'; text: string }
  | { kind: 'strong'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'link'; text: string; href: string; external: boolean }
  | { kind: 'badge'; tone: BadgeTone; text: string }
  | { kind: 'kbd'; text: string }
  | { kind: 'icon'; name: string }
  | { kind: 'sev'; level: SevLevel }

export type Block =
  | { kind: 'heading'; level: 1 | 2 | 3 | 4; id: string; inline: Inline[] }
  | { kind: 'paragraph'; inline: Inline[] }
  | { kind: 'list'; ordered: boolean; items: Inline[][] }
  | { kind: 'table'; head: Inline[][]; rows: Inline[][][] }
  | { kind: 'callout'; tone: CalloutTone; blocks: Block[] }
  | { kind: 'details'; summary: Inline[]; blocks: Block[] }
  | { kind: 'cards'; items: Inline[][] }
  | { kind: 'related'; items: Inline[][] }
  | { kind: 'figure'; name: string; items: Inline[][] }
  | { kind: 'keywords'; text: string }

export type Heading = { id: string; title: string }

export type Article = {
  id: string
  title: string
  sectionId: string
  /** одна строка «о чем это» - первый абзац статьи */
  lead: Inline[] | null
  blocks: Block[]
  related: Inline[][]
  keywords: string
  /** подзаголовки (####) - «На этой странице» */
  headings: Heading[]
  minutes: number
  /** весь текст статьи как есть - для отрывков в поиске */
  text: string
}

export type Section = { id: string; title: string; summary: Inline[]; articles: Article[] }

export type Guide = { title: string; intro: Block[]; sections: Section[]; articles: Article[] }

export type Target =
  | { kind: 'section'; section: Section }
  | { kind: 'article'; article: Article; anchor: string | null }

const ANCHOR = /^<a id="([a-z0-9-]{1,40})"><\/a>$/
const HEADING = /^(#{1,4}) +(.+)$/
const BULLET = /^- +(.+)$/
const NUMBERED = /^\d{1,3}\. +(.+)$/
const TABLE_ROW = /^\|.*\|$/
const TABLE_RULE = /^:?-{3,}:?$/
const QUOTE = /^> ?(.*)$/
const CALLOUT = /^\[!(note|tip|warn|warning|important|caution)\]$/i
const DETAILS_OPEN = /^<details>$/
const DETAILS_CLOSE = /^<\/details>$/
const SUMMARY = /^<summary>([^<>]{1,160})<\/summary>$/
const DIRECTIVE = /^\{(cards|related)\}$/
const FIGURE = /^\{figure:([a-z0-9-]{1,30})\}$/
const KEYWORDS = /^\{keywords:([^{}]{0,500})\}$/
const INLINE = /`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)\s]+)\)|\{(badge|kbd|icon|sev):([^{}\n]{1,80})\}/g
const MAX_INPUT = 500_000
const MAX_DEPTH = 2

const TONES = new Set<string>(['critical', 'high', 'medium', 'low', 'info', 'ok', 'muted'])
const LEVELS = new Set<string>(['critical', 'high', 'medium', 'low', 'info'])

/** Безопасный адрес ссылки или null, если ссылку нужно показать простым текстом. */
export function safeHref(raw: string): { href: string; external: boolean } | null {
  const url = raw.trim()
  const anchor = /^#([a-z0-9-]{1,40})$/.exec(url)
  if (anchor) return { href: `#/help/${anchor[1]}`, external: false }
  if (/^#\/[A-Za-z0-9/_.-]{0,200}$/.test(url)) return { href: url, external: false }
  if (/^https:\/\/[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:[/?#][^\s"'<>\\`]{0,500})?$/.test(url)) {
    return { href: url, external: true }
  }
  return null
}

/** Свои вставки {badge:...}, {kbd:...}, {icon:...}, {sev:...}; неизвестное - null (останется текстом). */
function special(kind: string, arg: string): Inline | null {
  if (kind === 'kbd') {
    const text = arg.trim()
    return text && text.length <= 30 ? { kind: 'kbd', text } : null
  }
  if (kind === 'icon') return /^[A-Za-z]{2,24}$/.test(arg) ? { kind: 'icon', name: arg } : null
  if (kind === 'sev') return LEVELS.has(arg) ? { kind: 'sev', level: arg as SevLevel } : null
  const m = /^([a-z]{2,10}) (.+)$/.exec(arg)
  if (!m || !TONES.has(m[1])) return null
  return { kind: 'badge', tone: m[1] as BadgeTone, text: m[2].trim() }
}

export function parseInline(line: string): Inline[] {
  const out: Inline[] = []
  let last = 0
  const push = (item: Inline) => {
    const prev = out[out.length - 1]
    if (item.kind === 'text' && prev?.kind === 'text') prev.text += item.text
    else out.push(item)
  }
  for (const m of line.matchAll(INLINE)) {
    const at = m.index ?? 0
    if (at > last) push({ kind: 'text', text: line.slice(last, at) })
    if (m[1] !== undefined) push({ kind: 'code', text: m[1] })
    else if (m[2] !== undefined) push({ kind: 'strong', text: m[2] })
    else if (m[5] !== undefined) push(special(m[5], m[6]) ?? { kind: 'text', text: m[0] })
    else {
      const href = safeHref(m[4])
      push(href ? { kind: 'link', text: m[3], ...href } : { kind: 'text', text: m[3] })
    }
    last = at + m[0].length
  }
  if (last < line.length) push({ kind: 'text', text: line.slice(last) })
  return out
}

export function plainText(inline: Inline[]): string {
  return inline.map((i) => ('text' in i ? i.text : '')).join('')
}

export function blockText(b: Block): string {
  switch (b.kind) {
    case 'heading':
    case 'paragraph':
      return plainText(b.inline)
    case 'list':
    case 'cards':
    case 'related':
    case 'figure':
      return b.items.map(plainText).join(' ')
    case 'table':
      return [b.head, ...b.rows].map((r) => r.map(plainText).join(' ')).join(' ')
    case 'callout':
      return b.blocks.map(blockText).join(' ')
    case 'details':
      return [plainText(b.summary), ...b.blocks.map(blockText)].join(' ')
    case 'keywords':
      return b.text
  }
}

function cells(row: string): string[] {
  return row.slice(1, -1).split('|').map((c) => c.trim())
}

function calloutTone(word: string): CalloutTone {
  const w = word.toLowerCase()
  if (w === 'tip') return 'tip'
  if (w === 'note') return 'note'
  return 'warn'
}

type Holder = Extract<Block, { kind: 'cards' | 'related' | 'figure' }>

function parseLines(lines: string[], depth: number, auto: { n: number }): Block[] {
  const blocks: Block[] = []
  let para: string[] = []
  let list: { ordered: boolean; items: string[] } | null = null
  let table: string[] = []
  let anchor: string | null = null
  // директива {cards}/{related}/{figure:..} ждет список сразу после себя
  let holder: Holder | null = null

  const push = (b: Block) => {
    holder = null
    blocks.push(b)
  }
  const flush = () => {
    if (para.length) push({ kind: 'paragraph', inline: parseInline(para.join(' ')) })
    para = []
    if (list) {
      const items = list.items.map(parseInline)
      if (holder) {
        holder.items = items
        holder = null
      } else {
        blocks.push({ kind: 'list', ordered: list.ordered, items })
      }
    }
    list = null
    if (table.length) {
      const [head, rule, ...rows] = table.map(cells)
      if (rule && rule.every((c) => TABLE_RULE.test(c))) {
        const width = head.length
        const fit = (r: string[]) => Array.from({ length: width }, (_, i) => parseInline(r[i] ?? ''))
        push({ kind: 'table', head: fit(head), rows: rows.map(fit) })
      } else {
        // без строки-разделителя это не таблица: строки остаются обычным текстом
        for (const row of table) push({ kind: 'paragraph', inline: parseInline(row) })
      }
    }
    table = []
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trimEnd()
    const text = line.trim()
    if (!text) {
      // пустая строка не рвет связь директивы и ее списка
      const idle = !para.length && !list && !table.length
      const keep: Holder | null = holder
      flush()
      if (idle) holder = keep
      continue
    }
    if (TABLE_ROW.test(text)) {
      if (!table.length) flush()
      table.push(text)
      continue
    }
    if (table.length) flush()

    // выноска: подряд идущие строки "> ..."
    const q = QUOTE.exec(text)
    if (q && depth < MAX_DEPTH) {
      flush()
      const inner: string[] = []
      for (; i < lines.length; i++) {
        const m = QUOTE.exec(lines[i].trim())
        if (!m) break
        inner.push(m[1])
      }
      i -= 1
      const marker = CALLOUT.exec((inner[0] ?? '').trim())
      if (marker) inner.shift()
      push({ kind: 'callout', tone: marker ? calloutTone(marker[1]) : 'note', blocks: parseLines(inner, depth + 1, auto) })
      continue
    }

    // «Подробнее»: от <details> до первой </details>
    if (DETAILS_OPEN.test(text) && depth < MAX_DEPTH) {
      const end = lines.findIndex((l, j) => j > i && DETAILS_CLOSE.test(l.trim()))
      if (end > 0) {
        flush()
        const inner = lines.slice(i + 1, end)
        let summary: Inline[] = []
        const first = inner.findIndex((l) => l.trim() !== '')
        const s = first >= 0 ? SUMMARY.exec(inner[first].trim()) : null
        if (s) {
          summary = parseInline(s[1].trim())
          inner.splice(first, 1)
        }
        push({ kind: 'details', summary, blocks: parseLines(inner, depth + 1, auto) })
        i = end
        continue
      }
    }

    const a = ANCHOR.exec(text)
    if (a) {
      flush()
      anchor = a[1]
      continue
    }
    const d = DIRECTIVE.exec(text)
    const f = d ? null : FIGURE.exec(text)
    if (d || f) {
      flush()
      const block: Holder = d ? { kind: d[1] as 'cards' | 'related', items: [] } : { kind: 'figure', name: f![1], items: [] }
      push(block)
      holder = block
      continue
    }
    const k = KEYWORDS.exec(text)
    if (k) {
      flush()
      push({ kind: 'keywords', text: k[1].trim() })
      continue
    }
    const h = HEADING.exec(line)
    if (h) {
      flush()
      auto.n += 1
      push({ kind: 'heading', level: h[1].length as 1 | 2 | 3 | 4, id: anchor ?? `s${auto.n}`, inline: parseInline(h[2].trim()) })
      anchor = null
      continue
    }
    const bullet = BULLET.exec(line)
    const numbered = bullet ? null : NUMBERED.exec(line)
    const item = bullet ?? numbered
    if (item) {
      const ordered = numbered !== null
      if (para.length || (list && list.ordered !== ordered)) flush()
      list ??= { ordered, items: [] }
      list.items.push(item[1].trim())
      continue
    }
    // строка с отступом сразу после пункта - продолжение этого пункта
    if (list && /^\s{2,}/.test(line)) {
      list.items[list.items.length - 1] += ' ' + text
      continue
    }
    if (list) flush()
    para.push(text)
  }
  flush()
  return blocks
}

export function parseBlocks(source: string): Block[] {
  const lines = source.slice(0, MAX_INPUT).replace(/\r\n?/g, '\n').split('\n')
  return parseLines(lines, 0, { n: 0 })
}

function newArticle(id: string, title: string, sectionId: string): Article {
  return { id, title, sectionId, lead: null, blocks: [], related: [], keywords: '', headings: [], minutes: 1, text: '' }
}

/** Документ (#), вступление, разделы (##) со статьями (###) и подзаголовками (####). */
export function parseGuide(source: string): Guide {
  let title = ''
  const intro: Block[] = []
  const sections: Section[] = []
  const articles: Article[] = []
  let article: Article | null = null
  for (const b of parseBlocks(source)) {
    const section = sections[sections.length - 1]
    if (b.kind === 'heading' && b.level === 1) {
      if (!title) title = plainText(b.inline)
      continue
    }
    if (b.kind === 'heading' && b.level === 2) {
      sections.push({ id: b.id, title: plainText(b.inline), summary: [], articles: [] })
      article = null
      continue
    }
    if (b.kind === 'heading' && b.level === 3 && section) {
      article = newArticle(b.id, plainText(b.inline), section.id)
      section.articles.push(article)
      articles.push(article)
      continue
    }
    if (!section) {
      intro.push(b)
      continue
    }
    if (!article) {
      // абзац под названием раздела - его описание на плитке
      if (b.kind === 'paragraph' && !section.summary.length) section.summary = b.inline
      continue
    }
    if (b.kind === 'keywords') {
      article.keywords = [article.keywords, b.text].filter(Boolean).join(', ')
      continue
    }
    if (b.kind === 'related') {
      article.related.push(...b.items)
      continue
    }
    if (b.kind === 'paragraph' && !article.lead && !article.blocks.length) {
      article.lead = b.inline
      continue
    }
    if (b.kind === 'heading') article.headings.push({ id: b.id, title: plainText(b.inline) })
    article.blocks.push(b)
  }
  for (const a of articles) {
    a.text = [a.lead ? plainText(a.lead) : '', ...a.blocks.map(blockText)].join('\n')
    const words = a.text.split(/\s+/).filter(Boolean).length
    a.minutes = Math.max(1, Math.round(words / 160))
  }
  return { title, intro, sections, articles }
}

/** Что открыть по #/help/<id>: раздел, статью или подзаголовок внутри статьи. */
export function resolveTarget(guide: Guide, id: string | null): Target | null {
  if (!id) return null
  const section = guide.sections.find((s) => s.id === id)
  if (section) return { kind: 'section', section }
  for (const article of guide.articles) {
    if (article.id === id) return { kind: 'article', article, anchor: null }
    if (article.headings.some((h) => h.id === id)) return { kind: 'article', article, anchor: id }
  }
  return null
}

/** Блоки подзаголовка: от #### с этим id до следующего ####. */
export function headingBlocks(article: Article, anchor: string): Block[] {
  const start = article.blocks.findIndex((b) => b.kind === 'heading' && b.id === anchor)
  if (start < 0) return []
  const rest = article.blocks.slice(start + 1)
  const end = rest.findIndex((b) => b.kind === 'heading' && b.level <= 4)
  return end < 0 ? rest : rest.slice(0, end)
}

/** Короткий фрагмент статьи для боковой панели: начало без схем и первый подраздел. */
export function excerpt(article: Article, anchor: string | null, limit = 6): Block[] {
  if (anchor) return headingBlocks(article, anchor).slice(0, limit)
  const out: Block[] = []
  let headings = 0
  for (const b of article.blocks) {
    if (b.kind === 'figure' || b.kind === 'cards') continue
    if (b.kind === 'heading' && ++headings > 1) break
    out.push(b)
    if (out.length >= limit) break
  }
  return out
}

// ё и е при поиске не различаются (коды символов: в коде не должно быть кириллицы без перевода)
const YO = String.fromCharCode(0x451)
const YE = String.fromCharCode(0x435)

export function normalize(s: string): string {
  return s.toLowerCase().split(YO).join(YE)
}

export type Hit = { article: Article; score: number; anchor: string | null; snippet: string }

/** Поиск по статьям: все слова запроса должны встретиться в заголовке, синонимах или тексте. */
export function searchGuide(guide: Guide, query: string, limit = 12): Hit[] {
  const words = normalize(query).split(/[\s,.;:!?«»"()]+/).filter((w) => w.length > 0)
  if (!words.length) return []
  const hits: Hit[] = []
  for (const a of guide.articles) {
    const section = guide.sections.find((s) => s.id === a.sectionId)
    const title = normalize(a.title)
    const keys = normalize(a.keywords)
    const heads = a.headings.map((h) => ({ id: h.id, low: normalize(h.title) }))
    const text = normalize(a.text)
    const hay = [title, keys, normalize(section?.title ?? ''), text].join('\n')
    if (!words.every((w) => hay.includes(w))) continue
    let score = 0
    for (const w of words) {
      if (title.includes(w)) score += title.startsWith(w) ? 14 : 10
      else if (keys.includes(w)) score += 6
      else if (heads.some((h) => h.low.includes(w))) score += 4
      else score += 1
    }
    // подзаголовок, где совпало больше всего слов: туда и ведет результат
    let head: { id: string; n: number } | null = null
    for (const h of heads) {
      const n = words.filter((w) => h.low.includes(w)).length
      if (n > 0 && (!head || n > head.n)) head = { id: h.id, n }
    }
    const at = text.indexOf(words[0])
    let snippet = ''
    if (at >= 0) {
      const from = Math.max(0, at - 50)
      snippet = (from > 0 ? '…' : '') + a.text.slice(from, at + 110).replace(/\s+/g, ' ').trim() + '…'
    }
    hits.push({ article: a, score, anchor: head?.id ?? null, snippet })
  }
  return hits.sort((x, y) => y.score - x.score).slice(0, limit)
}
