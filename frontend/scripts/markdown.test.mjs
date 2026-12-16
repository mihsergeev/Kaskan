// Tests for the guide's markdown subset (src/help/markdown.ts). Node strips the
// TypeScript types itself, so no test framework is needed: npm test.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  excerpt, parseBlocks, parseGuide, parseInline, plainText, resolveTarget, safeHref, searchGuide,
} from '../src/help/markdown.ts'

const t = (s) => [{ kind: 'text', text: s }]

test('only help anchors, panel routes and https links are kept', () => {
  assert.deepEqual(safeHref('#findings'), { href: '#/help/findings', external: false })
  assert.deepEqual(safeHref('#/settings/notify'), { href: '#/settings/notify', external: false })
  assert.deepEqual(safeHref('https://example.invalid/a?b=1'), { href: 'https://example.invalid/a?b=1', external: true })
  for (const bad of [
    'javascript:alert(1)', 'JavaScript:alert(1)', ' javascript:alert(1)', 'data:text/html,<b>x</b>',
    'vbscript:x', 'http://example.invalid', '//example.invalid', 'https://example.invalid/"onmouseover="x',
    'https://example.invalid/<script>', '#/a b', '#<b>', 'https:/example.invalid', '/settings',
  ]) {
    assert.equal(safeHref(bad), null, bad)
  }
})

test('an unsafe link becomes plain text with its label', () => {
  assert.deepEqual(parseInline('see [here](javascript:alert(1)) now'), t('see here) now'))
  assert.deepEqual(parseInline('[ok](#scans)'), [{ kind: 'link', text: 'ok', href: '#/help/scans', external: false }])
})

test('HTML stays text', () => {
  const blocks = parseBlocks('<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>\n\n- <b>bold</b>')
  assert.deepEqual(blocks, [
    { kind: 'paragraph', inline: t('<script>alert(1)</script>') },
    { kind: 'paragraph', inline: t('<img src=x onerror=alert(1)>') },
    { kind: 'list', ordered: false, items: [t('<b>bold</b>')] },
  ])
  // похожая на якорь, но другая разметка - тоже просто текст
  assert.deepEqual(parseBlocks('<a id="x" onclick="y"></a>'), [{ kind: 'paragraph', inline: t('<a id="x" onclick="y"></a>') }])
  // details только целой строкой и без атрибутов; summary с тегами - текст
  assert.deepEqual(parseBlocks('<details open onclick="x">\n\nhi\n\n</details>'), [
    { kind: 'paragraph', inline: t('<details open onclick="x">') },
    { kind: 'paragraph', inline: t('hi') },
    { kind: 'paragraph', inline: t('</details>') },
  ])
  const d = parseBlocks('<details>\n<summary><b>x</b></summary>\n\nbody\n</details>')
  assert.equal(d[0].kind, 'details')
  assert.deepEqual(d[0].summary, [])
  assert.deepEqual(d[0].blocks[0], { kind: 'paragraph', inline: t('<summary><b>x</b></summary>') })
  // незакрытый details - обычный текст
  assert.deepEqual(parseBlocks('<details>\ntext'), [{ kind: 'paragraph', inline: t('<details> text') }])
})

test('inline marks', () => {
  assert.deepEqual(parseInline('a **b** `c<d>` e'), [
    { kind: 'text', text: 'a ' }, { kind: 'strong', text: 'b' }, { kind: 'text', text: ' ' },
    { kind: 'code', text: 'c<d>' }, { kind: 'text', text: ' e' },
  ])
})

test('badges, keys, icons and severity marks', () => {
  assert.deepEqual(parseInline('{badge:critical опасно} {kbd:Ctrl K}{icon:server}{sev:high}'), [
    { kind: 'badge', tone: 'critical', text: 'опасно' }, { kind: 'text', text: ' ' },
    { kind: 'kbd', text: 'Ctrl K' }, { kind: 'icon', name: 'server' }, { kind: 'sev', level: 'high' },
  ])
  // неизвестный тон, уровень или имя - литерал, ничего не теряется
  for (const raw of ['{badge:evil x}', '{badge:critical}', '{sev:huge}', '{icon:a b}', '{icon:<img>}', '{kbd: }', '{foo:bar}']) {
    assert.deepEqual(parseInline(raw), t(raw), raw)
  }
  // текст плашки с тегами остается текстом плашки (React выведет его как текст)
  assert.deepEqual(parseInline('{badge:ok <img src=x onerror=alert(1)>}'), [{ kind: 'badge', tone: 'ok', text: '<img src=x onerror=alert(1)>' }])
  assert.equal(plainText(parseInline('{icon:server}**Сервер** {badge:ok да}')), 'Сервер да')
})

test('blocks: headings with anchors, paragraphs, lists and continuation lines', () => {
  const md = '# Title\n\n<a id="start"></a>\n## Start\n\nline one\nline two\n\n- a\n  more\n- b\n\n1. x\n2. y\n### Sub\n#### Deep'
  assert.deepEqual(parseBlocks(md), [
    { kind: 'heading', level: 1, id: 's1', inline: t('Title') },
    { kind: 'heading', level: 2, id: 'start', inline: t('Start') },
    { kind: 'paragraph', inline: t('line one line two') },
    { kind: 'list', ordered: false, items: [t('a more'), t('b')] },
    { kind: 'list', ordered: true, items: [t('x'), t('y')] },
    { kind: 'heading', level: 3, id: 's3', inline: t('Sub') },
    { kind: 'heading', level: 4, id: 's4', inline: t('Deep') },
  ])
})

test('tables need a rule row, cells stay text', () => {
  assert.deepEqual(parseBlocks('| | A |\n|---|:---:|\n| x | <b>y</b> |\n| z |'), [
    { kind: 'table', head: [[], t('A')], rows: [[t('x'), t('<b>y</b>')], [t('z'), []]] },
  ])
  assert.deepEqual(parseBlocks('| a | b |\n| c | d |'), [
    { kind: 'paragraph', inline: t('| a | b |') },
    { kind: 'paragraph', inline: t('| c | d |') },
  ])
})

test('callouts: GitHub markers, plain quotes and nested content', () => {
  assert.deepEqual(parseBlocks('> [!TIP]\n> one\n> - a\n\n> [!warn]\n> two\n\n> plain'), [
    { kind: 'callout', tone: 'tip', blocks: [{ kind: 'paragraph', inline: t('one') }, { kind: 'list', ordered: false, items: [t('a')] }] },
    { kind: 'callout', tone: 'warn', blocks: [{ kind: 'paragraph', inline: t('two') }] },
    { kind: 'callout', tone: 'note', blocks: [{ kind: 'paragraph', inline: t('plain') }] },
  ])
  assert.equal(parseBlocks('> [!WARNING]\n> x')[0].tone, 'warn')
  assert.equal(parseBlocks('> [!NOTE]\n> x')[0].tone, 'note')
  // вложенность ограничена: глубже двух уровней цитата - текст
  const deep = parseBlocks('> > > x')
  assert.equal(deep[0].blocks[0].kind, 'callout')
  assert.deepEqual(deep[0].blocks[0].blocks, [{ kind: 'paragraph', inline: t('> x') }])
})

test('details with summary', () => {
  assert.deepEqual(parseBlocks('<details>\n<summary>More: **x**</summary>\n\n- a\n\n</details>\nafter'), [
    { kind: 'details', summary: [{ kind: 'text', text: 'More: ' }, { kind: 'strong', text: 'x' }],
      blocks: [{ kind: 'list', ordered: false, items: [t('a')] }] },
    { kind: 'paragraph', inline: t('after') },
  ])
})

test('directives take the list right after them', () => {
  assert.deepEqual(parseBlocks('{cards}\n- **A** - x\n\n{figure:asset-card}\n\n1. one\n\n{related}\n- [B](#b)\n\n{keywords: a, b}'), [
    { kind: 'cards', items: [[{ kind: 'strong', text: 'A' }, { kind: 'text', text: ' - x' }]] },
    { kind: 'figure', name: 'asset-card', items: [t('one')] },
    { kind: 'related', items: [[{ kind: 'link', text: 'B', href: '#/help/b', external: false }]] },
    { kind: 'keywords', text: 'a, b' },
  ])
  // директива без списка остается пустой, следующий текст - обычный абзац
  assert.deepEqual(parseBlocks('{cards}\ntext\n\n- a'), [
    { kind: 'cards', items: [] },
    { kind: 'paragraph', inline: t('text') },
    { kind: 'list', ordered: false, items: [t('a')] },
  ])
  assert.deepEqual(parseBlocks('{figure:<x>}'), [{ kind: 'paragraph', inline: t('{figure:<x>}') }])
})

const SAMPLE = [
  '# Guide', '', 'intro', '',
  '<a id="a"></a>', '## Alpha', '', 'About alpha.', '',
  '<a id="a1"></a>', '### First', '', '{keywords: synonym, ёлка}', '', 'Lead one.', '',
  '{cards}', '- x', '', 'body foo', '',
  '<a id="a1-sub"></a>', '#### Sub bar', '', 'under sub', '',
  '#### Other', '', 'tail', '',
  '{related}', '- [Second](#b1)', '',
  '<a id="b"></a>', '## Beta', '', 'About beta.', '',
  '<a id="b1"></a>', '### Second', '', 'Lead two baz.',
].join('\n')

test('guide: sections, articles, leads, keywords, related and targets', () => {
  const g = parseGuide(SAMPLE)
  assert.equal(g.title, 'Guide')
  assert.equal(g.intro.length, 1)
  assert.deepEqual(g.sections.map((s) => [s.id, s.articles.map((a) => a.id)]), [['a', ['a1']], ['b', ['b1']]])
  assert.deepEqual(g.sections[0].summary, t('About alpha.'))
  const a1 = g.articles[0]
  assert.deepEqual(a1.lead, t('Lead one.'))
  assert.equal(a1.keywords, 'synonym, ёлка')
  assert.deepEqual(a1.headings.map((h) => h.id), ['a1-sub', 's5'])
  assert.equal(a1.related.length, 1)
  assert.ok(!a1.blocks.some((b) => b.kind === 'related' || b.kind === 'keywords'))
  assert.equal(resolveTarget(g, 'a').kind, 'section')
  assert.deepEqual(resolveTarget(g, 'a1-sub'), { kind: 'article', article: a1, anchor: 'a1-sub' })
  assert.equal(resolveTarget(g, 'zzz'), null)
  assert.equal(resolveTarget(g, null), null)
  // фрагмент для панели: без карточек, до второго подзаголовка; по якорю - только подраздел
  assert.deepEqual(excerpt(a1, null).map((b) => b.kind), ['paragraph', 'heading', 'paragraph'])
  assert.deepEqual(excerpt(a1, 'a1-sub'), [{ kind: 'paragraph', inline: t('under sub') }])
})

test('guide search: words, synonyms, ё and ranking', () => {
  const g = parseGuide(SAMPLE)
  assert.deepEqual(searchGuide(g, 'SECOND').map((h) => h.article.id), ['b1'])
  assert.deepEqual(searchGuide(g, 'synonym').map((h) => h.article.id), ['a1'])
  assert.deepEqual(searchGuide(g, 'елка').map((h) => h.article.id), ['a1'])
  assert.deepEqual(searchGuide(g, 'foo baz'), [])
  assert.deepEqual(searchGuide(g, '  '), [])
  const [hit] = searchGuide(g, 'sub bar')
  assert.equal(hit.anchor, 'a1-sub')
  assert.match(hit.snippet, /bar/)
})

const ICONS = (() => {
  const src = readFileSync(new URL('../src/icons.tsx', import.meta.url), 'utf8')
  const body = src.slice(src.indexOf('const PATHS'), src.indexOf('} as const'))
  return new Set([...body.matchAll(/^\s+([A-Za-z]+):/gm)].map((m) => m[1]))
})()
const FIGURES = new Set(['asset-card', 'exposure', 'tasks', 'show', 'connect', 'overview'])

test('both guides have the same structure, safe links and known icons and figures', () => {
  const shapes = []
  for (const lang of ['ru', 'en']) {
    const src = readFileSync(new URL(`../src/help/guide.${lang}.md`, import.meta.url), 'utf8')
    const g = parseGuide(src)
    assert.ok(g.title && g.sections.length >= 10, lang)
    const ids = new Set([...g.sections.map((s) => s.id), ...g.articles.flatMap((a) => [a.id, ...a.headings.map((h) => h.id)])])
    assert.equal(ids.size, g.sections.length + g.articles.reduce((n, a) => n + 1 + a.headings.length, 0), `${lang}: duplicate ids`)
    shapes.push(g.sections.map((s) => [s.id, s.articles.map((a) => [a.id, a.headings.map((h) => h.id),
      a.blocks.filter((b) => b.kind === 'figure').map((b) => [b.name, b.items.length])])]))
    for (const s of g.sections) assert.ok(s.summary.length && s.articles.length, `${lang}: section ${s.id}`)
    for (const a of g.articles) {
      assert.ok(a.lead, `${lang}: ${a.id} has no lead`)
      const cards = a.blocks.find((b) => b.kind === 'cards')
      assert.ok(cards && cards.items.length >= 2 && cards.items.length <= 4, `${lang}: ${a.id} cards`)
    }
    // каждая ссылка вида [текст](адрес) в файле должна пройти фильтр и вести на существующий id
    for (const m of src.matchAll(/\[([^\]]+)\]\(([^)\s]+)\)/g)) {
      assert.ok(safeHref(m[2]), `${lang}: ${m[2]}`)
      const anchor = /^#([a-z0-9-]+)$/.exec(m[2])
      if (anchor) assert.ok(ids.has(anchor[1]), `${lang}: no target ${anchor[1]}`)
    }
    for (const m of src.matchAll(/\{icon:([A-Za-z]+)\}/g)) assert.ok(ICONS.has(m[1]), `${lang}: icon ${m[1]}`)
    for (const m of src.matchAll(/\{figure:([a-z0-9-]+)\}/g)) assert.ok(FIGURES.has(m[1]), `${lang}: figure ${m[1]}`)
    // плашки и вставки не должны молча превращаться в текст
    for (const m of src.matchAll(/\{(badge|kbd|icon|sev):[^{}\n]*\}/g)) {
      assert.notEqual(parseInline(m[0])[0].kind, 'text', `${lang}: ${m[0]}`)
    }
  }
  assert.deepEqual(shapes[0], shapes[1])
})

test('old help ids keep working', () => {
  const g = parseGuide(readFileSync(new URL('../src/help/guide.ru.md', import.meta.url), 'utf8'))
  for (const id of ['start', 'verify-installer', 'agent-status', 'agent-update', 'overview', 'assets', 'groups', 'bulk',
    'asset-card', 'show', 'check-now', 'schedules', 'agent-and-external', 'active-scans', 'selfcheck', 'findings', 'vulns',
    'scans', 'events', 'reports', 'settings', 'roles', 'security', 'requirements', 'faq']) {
    assert.ok(resolveTarget(g, id), id)
  }
})

test('a figure keeps its own legend when another list follows', () => {
  const blocks = parseBlocks('{figure:tasks}\n\n1. one\n2. two\n\n- other\n- more')
  assert.deepEqual(blocks, [
    { kind: 'figure', name: 'tasks', items: [t('one'), t('two')] },
    { kind: 'list', ordered: false, items: [t('other'), t('more')] },
  ])
})
