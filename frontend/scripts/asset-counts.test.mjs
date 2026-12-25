// Tests for the asset list counters and the panel object summary (src/pages/assets/assetCounts.ts) and plural
// forms (src/format.ts pluralKey).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { groupsAsTasks, shapeTasks } from '../src/apiShape.ts'
import { findingsCell, fixCell, panelSummary, taskCell } from '../src/pages/assets/assetCounts.ts'
import { pluralKey } from '../src/format.ts'

test('to fix: P1, P2, critical and high only; P3 and P4 stay out', () => {
  // 1679 package vulnerabilities, almost all P4: the row shows 3, not 1679
  const cell = fixCell({ critical: 0, high: 1, medium: 4 }, { P1: 0, P2: 2, P3: 40, P4: 1637 }, 5)
  assert.equal(cell.fix, 3)
  assert.equal(cell.tone, 'warn')
  assert.deepEqual(cell.prios, { P1: 0, P2: 2, P3: 40, P4: 1637 })
  assert.equal(cell.delta, -2)
})

test('to fix: color by the worst, no trend without history', () => {
  assert.equal(fixCell({ critical: 1 }, {}, null).tone, 'danger')
  assert.equal(fixCell({}, { P1: 1, P2: 3 }).urgent, 1)
  assert.equal(fixCell({}, { P1: 1, P2: 3 }).delta, null)
  const none = fixCell({ low: 2 }, { P3: 1, P4: 9 }, 0)
  assert.deepEqual([none.fix, none.tone, none.delta], [0, 'none', 0])
})

test('package vulnerabilities count even without scan findings', () => {
  // the panel object: 751 package vulnerabilities, no scans
  const cell = findingsCell({}, { P1: 2, P2: 2, P3: 300, P4: 447 })
  assert.deepEqual(cell, { levels: [], total: 0, packages: 751, p1: 2, p2: 2 })
})

test('scan findings by severity, info is not counted', () => {
  const cell = findingsCell({ info: 5, high: 2, critical: 1, medium: 0 }, undefined)
  assert.deepEqual(cell.levels, ['critical', 'high'])
  assert.equal(cell.total, 3)
  assert.equal(cell.packages, 0)
})

test('both parts together', () => {
  const cell = findingsCell({ low: 4 }, { P4: 10 })
  assert.deepEqual(cell, { levels: ['low'], total: 4, packages: 10, p1: 0, p2: 0 })
})

test('panel summary: components with SBOM and the newest SBOM date', () => {
  const s = panelSummary([
    { status: 'ok', generated_at: '2026-11-20T10:00:00Z', received_at: '' },
    { status: 'ok', generated_at: '', received_at: '2026-11-25T08:00:00Z' },
    { status: 'missing', generated_at: '2026-11-30T00:00:00Z', received_at: '' },
    { status: 'ok', generated_at: 'garbage', received_at: '' },
  ])
  assert.deepEqual(s, { ok: 3, total: 4, sbomAt: '2026-11-25T08:00:00Z' })
  assert.deepEqual(panelSummary([]), { ok: 0, total: 0, sbomAt: null })
})

test('tasks to fix: the main number, colored by the worst task level', () => {
  assert.deepEqual(taskCell({ review: 0, vendor_closed: 0, fix_prev: null, tasks: 9, tasks_level: 0 }), { tasks: 9, tone: 'danger' })
  assert.deepEqual(taskCell({ review: 0, vendor_closed: 0, fix_prev: 3, tasks: 2, tasks_level: 1 }), { tasks: 2, tone: 'warn' })
  assert.deepEqual(taskCell({ review: 0, vendor_closed: 0, fix_prev: 0, tasks: 0, tasks_level: null }), { tasks: 0, tone: 'none' })
  // API before 0.11.0: no tasks - the row falls back to the vulnerability count
  assert.equal(taskCell({ review: 0, vendor_closed: 0, fix_prev: 0 }), null)
  assert.equal(taskCell(null), null)
})

const group = (key, kind, level, extra = {}) => ({
  key, kind, category: kind === 'rule' ? 'network' : 'packages', level, severity: '', priority: '', count: 1,
  due_at: null, overdue: 0, title: key, why: '', fix: '', code: '', where: [], containers: 0, packages: 0, cves: 1,
  kernel: kind === 'kernel', image: '', items: [], finding_ids: [1], place: null, ...extra,
})

test('tasks tab without fix_tasks in the answer: every group is its own task, numbered', () => {
  const fx = groupsAsTasks([group('pkg:kernel', 'kernel', 0), group('tls.cert_expired', 'rule', 1), group('pkg:os', 'os', 2)])
  assert.deepEqual(fx.map((f) => [f.key, f.number, f.section, f.counted]), [
    ['pkg:kernel', 1, 'updates', true], ['tls.cert_expired', 2, 'settings', true], ['pkg:os', null, 'updates', false]])
  assert.deepEqual(fx[0].groups, ['pkg:kernel'])
  const shaped = shapeTasks({ tasks: [group('pkg:os', 'os', 1)], stats: {}, muted: 0, waiting: null })
  assert.equal(shaped.fix_tasks.length, 1)
  const kept = shapeTasks({ tasks: [], fix_tasks: [{ key: 'os', groups: null, items: undefined }], stats: {}, muted: 0, waiting: null })
  assert.deepEqual([kept.fix_tasks[0].groups, kept.fix_tasks[0].items], [[], []])
})

test('day counts are declined in Russian and pluralized in English', () => {
  // the overview trend and the "Hot" window used to say «за 1 дней», «Окно - 21 дней»
  const DAYS = ['за {n} день', 'за {n} дня', 'за {n} дней']
  const ru = (n) => pluralKey(n, 'ru', DAYS)
  assert.deepEqual([1, 2, 4, 5, 11, 12, 14, 21, 22, 25, 101, 111, 0].map(ru), [
    DAYS[0], DAYS[1], DAYS[1], DAYS[2], DAYS[2], DAYS[2], DAYS[2], DAYS[0], DAYS[1], DAYS[2], DAYS[0], DAYS[2], DAYS[2],
  ])
  assert.equal(pluralKey(1, 'en', DAYS), DAYS[0])
  assert.equal(pluralKey(2, 'en', DAYS), DAYS[2])
  assert.equal(pluralKey(21, 'en', DAYS), DAYS[2])
})
