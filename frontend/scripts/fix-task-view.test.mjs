// Tests for the "What to do" card on the asset Overview (src/pages/assets/fixTaskView.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fixBrief, laterFixTasks, ownerOf, tierOf, topFixTasks } from '../src/pages/assets/fixTaskView.ts'

const group = (key, level, extra = {}) => ({
  key, kind: 'rule', category: 'rules', level, severity: '', priority: '', count: 1, due_at: null, overdue: 0,
  title: key, why: '', fix: '', code: '', where: [], containers: 0, packages: 0, cves: 0, kernel: false, image: '',
  items: [], finding_ids: [], place: null, ...extra,
})
const fix = (key, number, groups, extra = {}) => ({
  number, key, kind: 'rule', section: 'settings', category: 'rules', level: 1, counted: number !== null, title: key,
  fix: '', code: '', items: [], kernel: false, groups, count: 1, cves: 0, ...extra,
})

const DATA = {
  tasks: [
    group('pkg:os', 1, { kind: 'os', priority: 'P2', due_at: '2026-12-10T00:00:00Z' }),
    group('pkg:kernel', 0, { kind: 'kernel', priority: 'P1', due_at: '2026-12-03T00:00:00Z', overdue: 2 }),
    group('image:nginx:1.25', 1, { kind: 'image', priority: 'P2' }),
    group('redis', 0, { severity: 'critical' }),
    group('tls', 1, { severity: 'high' }),
    group('ssh', 2, { severity: 'medium' }),
  ],
  fix_tasks: [
    fix('os', 1, ['pkg:os', 'pkg:kernel'], { kind: 'os', section: 'updates', level: 0, items: ['ядро Linux', 'пакеты ОС: 3'] }),
    fix('images', 2, ['image:nginx:1.25'], { kind: 'images', section: 'updates', items: ['nginx:1.25'] }),
    fix('rule:redis', 3, ['redis'], { level: 0 }),
    fix('rule:tls', 4, ['tls']),
    fix('rule:ssh', null, ['ssh'], { level: 2 }),
  ],
  stats: {}, muted: 0, waiting: null,
}

test('the card takes the first tasks to fix by number, never the P3/P4 ones', () => {
  assert.deepEqual(topFixTasks(DATA, 4).map((b) => b.task.key), ['os', 'images', 'rule:redis', 'rule:tls'])
  assert.deepEqual(topFixTasks(DATA, 2).map((b) => b.task.number), [1, 2])
  // the order follows the numbers, not the order of the response
  const shuffled = { ...DATA, fix_tasks: [...DATA.fix_tasks].reverse() }
  assert.deepEqual(topFixTasks(shuffled, 10).map((b) => b.task.key), ['os', 'images', 'rule:redis', 'rule:tls'])
  assert.deepEqual(topFixTasks({ ...DATA, fix_tasks: [DATA.fix_tasks[4]] }, 4), [])
  assert.deepEqual(topFixTasks(null, 4), [])
})

test('level and deadline come from the most urgent group and the earliest due date', () => {
  const os = fixBrief(DATA.fix_tasks[0], DATA.tasks)
  assert.equal(os.lead?.key, 'pkg:kernel')
  assert.equal(os.due, '2026-12-03T00:00:00Z')
  assert.equal(os.overdue, 2)
  assert.equal(os.groups.length, 2)
  const img = fixBrief(DATA.fix_tasks[1], DATA.tasks)
  assert.deepEqual([img.lead?.key, img.due, img.overdue], ['image:nginx:1.25', null, 0])
})

test('the Tasks tab opens a task by its own key or by the key of a group inside it', () => {
  assert.equal(ownerOf(DATA.fix_tasks, 'os'), 'os')
  assert.equal(ownerOf(DATA.fix_tasks, 'pkg:kernel'), 'os')
  assert.equal(ownerOf(DATA.fix_tasks, 'rule:redis'), 'rule:redis')
  assert.equal(ownerOf(DATA.fix_tasks, 'redis'), 'rule:redis')
  assert.equal(ownerOf(DATA.fix_tasks, 'missing'), null)
  assert.equal(ownerOf(DATA.fix_tasks, null), null)
})

test('nothing to fix now: later tasks by tier, in tab order, limited per tier', () => {
  const data = {
    tasks: [group('a', 2, { severity: 'medium' }), group('b', 3, { severity: 'low' }), group('c', 2), group('d', 2),
      group('e', 4, { severity: 'info' })],
    fix_tasks: [
      fix('rule:a', null, ['a'], { level: 2, tier: 'plan', count: 3 }),
      fix('rule:b', null, ['b'], { level: 3, tier: 'low' }),
      fix('rule:c', null, ['c'], { level: 2, tier: 'plan' }),
      fix('rule:d', null, ['d'], { level: 2 }), // old API without tier: level 2 - plan
      fix('rule:e', null, ['e'], { level: 4 }), // below - low
    ],
  }
  const got = laterFixTasks(data, 2)
  assert.deepEqual(got.map((g) => [g.tier, g.total, g.briefs.map((b) => b.task.key)]),
    [['plan', 3, ['rule:a', 'rule:c']], ['low', 2, ['rule:b', 'rule:e']]])
  assert.equal(got[0].briefs[0].lead.key, 'a')
  assert.deepEqual(laterFixTasks({ tasks: [], fix_tasks: [] }, 3), [])
  assert.deepEqual(laterFixTasks(null, 3), [])
  // tasks to fix now are not "later"
  assert.deepEqual(laterFixTasks(DATA, 5).map((g) => [g.tier, g.total]), [['plan', 1]])
  assert.equal(tierOf(fix('x', 1, [])), 'fix')
})
