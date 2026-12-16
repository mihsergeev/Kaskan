// Tests for the "What to do" block of the Overview (src/pages/whatToDo.ts): urgency groups and the asset matrix.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  groupRows, itemsWord, matrix, readView, rowAssets, rowItems, saveView, sortRows, VIEW_KEY,
} from '../src/pages/whatToDo.ts'

const asset = (id) => ({ id, name: `srv-${id}.example.invalid`, closes: 1 })
const row = (key, level, assets, p1, p2, extra = {}) => ({
  key, kind: 'rule', section: 'settings', title: key, hint: '', items: [], items_more: 0, kernel: false, level,
  assets: Array.from({ length: Math.min(assets, 3) }, (_, i) => asset(i + 1)), more_assets: Math.max(0, assets - 3),
  p1, p2, total: p1 + p2, ...extra,
})

test('rows: urgent first, then more assets, then more P1+P2', () => {
  const rows = [
    row('rule:a', 1, 7, 0, 54),
    row('os', 0, 6, 9, 1830),
    row('app:restic', 1, 1, 0, 49),
    row('images', 0, 7, 34, 1366),
    row('mitigate', 0, 2, 11, 0),
    row('stale', 1, 4, 0, 216),
    row('rule:b', 1, 7, 0, 6),
  ]
  assert.deepEqual(sortRows(rows).map((r) => r.key),
    ['images', 'os', 'mitigate', 'rule:a', 'rule:b', 'stale', 'app:restic'])
  const { urgent, important } = groupRows(rows)
  assert.deepEqual(urgent.map((r) => r.key), ['images', 'os', 'mitigate'])
  assert.deepEqual(important.map((r) => r.key), ['rule:a', 'rule:b', 'stale', 'app:restic'])
  // the input stays as it was
  assert.equal(rows[0].key, 'rule:a')
  // assets beyond the named ones count too
  assert.equal(rowAssets(row('x', 1, 25, 0, 1)), 25)
})

test('ties: P1 first, then the key, so the order is stable', () => {
  const rows = [row('rule:z', 1, 2, 0, 5), row('rule:y', 1, 2, 0, 5), row('rule:x', 1, 2, 1, 4)]
  assert.deepEqual(sortRows(rows).map((r) => r.key), ['rule:x', 'rule:y', 'rule:z'])
})

test('collapsed contents: images, paths, binaries, packages, otherwise "what is inside"', () => {
  assert.equal(itemsWord('images'), 'images')
  assert.equal(itemsWord('panel'), 'images')
  assert.equal(itemsWord('stale'), 'paths')
  assert.equal(itemsWord('app'), 'binaries')
  assert.equal(itemsWord('lang'), 'packages')
  assert.equal(itemsWord('os'), 'parts')
  assert.equal(itemsWord('svc'), 'parts')
  assert.equal(rowItems(row('images', 0, 1, 1, 0, { items: ['nginx:1.25', 'redis:7'], items_more: 40 })), 42)
})

const at = (id, name, kinds, total, urgent) => ({ id, name, kinds, total, urgent })

test('matrix: kinds go to their columns, the color is the most urgent, empty columns are hidden', () => {
  const { columns, rows } = matrix([
    at(1, 'node-b', { os: { n: 1, level: 1 }, app: { n: 2, level: 1 }, lang: { n: 1, level: 0 }, panel: { n: 1, level: 1 } }, 5, 1),
    at(2, 'node-a', { stale: { n: 1, level: 1 }, oldkernel: { n: 1, level: 0 }, svc: { n: 1, level: 1 } }, 3, 1),
    at(3, 'site', { rule: { n: 2, level: 0 }, mitigate: { n: 1, level: 0 } }, 3, 3),
    at(4, 'calm', {}, 0, 0),
  ])
  // no images anywhere - no column; order of the columns is fixed
  assert.deepEqual(columns, ['os', 'apps', 'cleanup', 'svc', 'rule', 'mitigate'])
  // more urgent first, then more tasks; an asset without tasks is not a row
  assert.deepEqual(rows.map((r) => r.id), [3, 1, 2])
  const b = rows[1]
  assert.deepEqual(b.cells, { os: { n: 1, level: 1 }, apps: { n: 4, level: 0 } })
  assert.deepEqual(rows[2].cells, { cleanup: { n: 2, level: 0 }, svc: { n: 1, level: 1 } })
  assert.deepEqual([b.total, b.urgent], [5, 1])
})

test('matrix: equal assets keep a stable order by name', () => {
  const { rows } = matrix([at(2, 'b', { os: { n: 1, level: 1 } }, 1, 0), at(1, 'a', { os: { n: 1, level: 1 } }, 1, 0)])
  assert.deepEqual(rows.map((r) => r.name), ['a', 'b'])
  assert.deepEqual(matrix([]), { columns: [], rows: [] })
})

test('the chosen tab is remembered, a broken storage falls back to "What to do"', () => {
  const box = new Map()
  const store = { getItem: (k) => box.get(k) ?? null, setItem: (k, v) => box.set(k, v) }
  assert.equal(readView(store), 'actions')
  saveView(store, 'assets')
  assert.equal(box.get(VIEW_KEY), 'assets')
  assert.equal(readView(store), 'assets')
  box.set(VIEW_KEY, 'junk')
  assert.equal(readView(store), 'actions')
  const broken = { getItem: () => { throw new Error('denied') }, setItem: () => { throw new Error('denied') } }
  assert.equal(readView(broken), 'actions')
  assert.doesNotThrow(() => saveView(broken, 'assets'))
  assert.equal(readView(null), 'actions')
})
