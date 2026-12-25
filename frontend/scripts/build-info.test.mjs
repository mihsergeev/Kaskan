// Tests for build ids (src/buildInfo.ts, scripts/build-id.ts), API shape guards (src/apiShape.ts) and API error
// texts (src/errorCodes.ts).
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { list, lookup, shapeAsset, shapeExposure, shapeTasks, shapeUpdates } from '../src/apiShape.ts'
import { BUILD, isStale, parseBuild, shortBuild, shouldAutoReload } from '../src/buildInfo.ts'
import { apiErrorText, ERROR_TEXT } from '../src/errorCodes.ts'
import { buildId } from './build-id.ts'

test('outside a Vite build the tab has no build id', () => {
  assert.equal(BUILD, '')
})

test('version.json is parsed strictly', () => {
  assert.equal(parseBuild({ build: '0a1b2c3d4e5f' }), '0a1b2c3d4e5f')
  // nginx served index.html, an old format or garbage: not a build
  for (const bad of [null, 'x', 42, {}, { build: 7 }, { build: '' }, { build: '<b>x</b>' }, { build: 'a'.repeat(33) }]) {
    assert.equal(parseBuild(bad), null)
  }
})

test('a tab is stale only when the server reports another build', () => {
  assert.equal(isStale('aaa', 'bbb'), true)
  assert.equal(isStale('aaa', 'aaa'), false)
  assert.equal(isStale('aaa', null), false)
  assert.equal(isStale('', 'bbb'), false)
  assert.equal(shortBuild('0a1b2c3d4e5f'), '0a1b2c3d')
})

test('navigation reloads a stale tab once per build and never over an open dialog', () => {
  const base = { stale: true, dialogOpen: false, latest: 'bbb', reloadedFor: null }
  assert.equal(shouldAutoReload(base), true)
  assert.equal(shouldAutoReload({ ...base, stale: false }), false)
  assert.equal(shouldAutoReload({ ...base, dialogOpen: true }), false)
  // already reloaded for this build and still stale (a cache on the way): banner only
  assert.equal(shouldAutoReload({ ...base, reloadedFor: 'bbb' }), false)
  assert.equal(shouldAutoReload({ ...base, reloadedFor: 'aaa' }), true)
})

test('build id follows the frontend sources, not line endings', () => {
  const root = mkdtempSync(join(tmpdir(), 'kaskan-build-'))
  try {
    mkdirSync(join(root, 'src'))
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = 1\n')
    writeFileSync(join(root, 'package-lock.json'), '{}\n')
    const first = buildId(root)
    assert.match(first, /^[0-9a-f]{12}$/)
    assert.equal(buildId(root), first)
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = 1\r\n')
    assert.equal(buildId(root), first)
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = 2\n')
    const second = buildId(root)
    writeFileSync(join(root, 'src', 'b.ts'), '')
    assert.equal(new Set([first, second, buildId(root)]).size, 3)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('missing lists from an older or newer API become empty lists', () => {
  assert.deepEqual(list(undefined), [])
  assert.deepEqual(list(null), [])
  assert.deepEqual(list([1]), [1])
  const asset = shapeAsset({ id: 1, facts: { containers: null } })
  assert.deepEqual(asset.tags, [])
  assert.deepEqual(asset.facts.collector, [])
  assert.equal(shapeAsset({ id: 2 }).facts, undefined)
  const exposure = shapeExposure({ source: 'scan', ports: [{ port: 22, verdict: 'danger' }] })
  assert.deepEqual(exposure.ports[0].rules, [])
  assert.deepEqual(shapeExposure({ source: '' }).ports, [])
  const tasks = shapeTasks({ tasks: [{ key: 'k', items: [{ package: 'p' }] }], stats: {}, muted: 0 })
  assert.deepEqual(tasks.tasks[0].where, [])
  assert.deepEqual(tasks.tasks[0].items[0].cves, [])
  const updates = shapeUpdates({ items: [{ package: 'p' }] })
  assert.deepEqual(updates.items[0].old_kernels, [])
  assert.deepEqual(updates.items[0].locations, [])
})

test('an unknown code from the API falls back instead of breaking destructuring', () => {
  // the crash behind "undefined is not iterable": an old tab met a verdict it did not know
  const VERDICT = { extra: ['extra', 'danger'], unusual: ['check', 'medium'] }
  const [label] = lookup(VERDICT, 'closed', VERDICT.unusual)
  assert.equal(label, 'check')
  assert.deepEqual(lookup(VERDICT, 'extra', VERDICT.unusual), ['extra', 'danger'])
  assert.deepEqual(lookup(VERDICT, 'constructor', VERDICT.unusual), VERDICT.unusual)
  assert.deepEqual(lookup(VERDICT, undefined, VERDICT.unusual), VERDICT.unusual)
})

// t() as in the interface: Russian text with {params} filled in
const tr = (s, p) => s.replace(/\{(\w+)\}/g, (_, k) => (p && k in p ? String(p[k]) : `{${k}}`))
const REASONS = { too_many_channels: 'Каналов не больше 20.', private_use_scope: 'Адрес во внутренней сети.' }

test('error codes the backend sends have their own text', () => {
  // review 25.12.2026: these reached the user raw
  for (const code of ['note_required', 'bad_date', 'verify_failed', 'scanner_disabled', 'bad_name', 'bad_sections', 'bad_sources']) {
    assert.ok(ERROR_TEXT[code], code)
    assert.equal(apiErrorText(400, code, '', tr, {}), ERROR_TEXT[code])
  }
})

test('a code known only as a reason text is shown by that text, a reason is appended', () => {
  assert.equal(apiErrorText(400, 'too_many_channels', '', tr, REASONS), 'Каналов не больше 20.')
  assert.equal(apiErrorText(400, 'verify_failed', 'private_use_scope', tr, REASONS),
    'Владение не подтверждено. Адрес во внутренней сети.')
  // a known text ending with a dot does not get a double one
  assert.equal(apiErrorText(409, 'not_waiting', 'x', tr, {}), 'Задача не ждет окна глубокого скана. x')
})

test('a body too large for the proxy and 5xx without a code get a general text', () => {
  assert.equal(apiErrorText(413, 'http_413', '', tr, {}), ERROR_TEXT.http_413)
  assert.match(apiErrorText(502, 'http_502', '', tr, {}), /временно недоступен.*\(http_502\)/)
  assert.match(apiErrorText(500, 'http_500', '', tr, {}), /\(http_500\)$/)
  // 503 with its own code keeps its text
  assert.equal(apiErrorText(503, 'collector_unavailable', '', tr, {}), ERROR_TEXT.collector_unavailable)
})

test('an unknown code is a readable sentence with the code in brackets', () => {
  assert.equal(apiErrorText(400, 'brand_new_code', '', tr, {}), 'Не удалось выполнить действие (brand_new_code)')
  assert.equal(apiErrorText(404, 'http_404', '', tr, {}), 'Не удалось выполнить действие (http_404)')
  assert.equal(apiErrorText(400, 'brand_new_code', 'why', tr, {}), 'Не удалось выполнить действие (brand_new_code). why')
  // prototype keys are not texts
  assert.equal(apiErrorText(400, 'constructor', '', tr, {}), 'Не удалось выполнить действие (constructor)')
})
