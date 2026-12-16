// Tests for the attack surface view helpers (src/pages/assets/surfaceView.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canAddName, filterCounts, filterNames, goneFromCluster, lastResolved, latestClusterSeen, MAX_ADD, pruneSelection,
  scanState, surfaceFilters, toggleAll,
} from '../src/pages/assets/surfaceView.ts'

const row = (name, state, over = {}) => ({
  name, first_seen_at: '2026-01-01T00:00:00Z', last_seen_at: '2026-01-02T00:00:00Z',
  dns: state === null ? null : { state, addresses: state === 'public' ? ['192.0.2.10'] : [], cname: '' },
  resolved_at: state === null ? null : '2026-01-03T00:00:00Z', asset: null, ...over,
})

const names = [
  row('a.example.invalid', 'public'),
  row('b.example.invalid', 'public', { asset: { id: 7, name: 'b.example.invalid' } }),
  row('c.example.invalid', 'private'),
  row('d.example.invalid', 'forbidden'),
  row('e.example.invalid', 'none'),
  row('f.example.invalid', 'error', { resolved_at: '2026-01-05T00:00:00Z' }),
  row('g.example.invalid', null),
  row('h.example.invalid', 'public'),
]

test('only public names that are not in the panel can be added', () => {
  assert.deepEqual(names.filter(canAddName).map((n) => n.name), ['a.example.invalid', 'h.example.invalid'])
})

test('filters and their counters agree', () => {
  assert.deepEqual(filterCounts(names), { all: 8, addable: 2, in_panel: 1, unresolved: 2, not_public: 0 })
  assert.deepEqual(filterNames(names, 'in_panel').map((n) => n.name), ['b.example.invalid'])
  assert.deepEqual(filterNames(names, 'unresolved').map((n) => n.name), ['e.example.invalid', 'f.example.invalid'])
  assert.equal(filterNames(names, 'all').length, names.length)
})

test('select all takes only addable rows and keeps the rest of the selection', () => {
  const on = toggleAll(new Set(['x.example.invalid']), names, true)
  assert.deepEqual([...on].sort(), ['a.example.invalid', 'h.example.invalid', 'x.example.invalid'])
  assert.deepEqual([...toggleAll(on, names, false)], ['x.example.invalid'])
})

test('selection drops names that are no longer addable after a refresh', () => {
  const after = names.map((n) => (n.name === 'a.example.invalid' ? { ...n, asset: { id: 9, name: n.name } } : n))
  assert.deepEqual([...pruneSelection(new Set(['a.example.invalid', 'h.example.invalid', 'gone.example.invalid']), after)],
    ['h.example.invalid'])
})

test('last DNS check, scan state and the add limit', () => {
  assert.equal(lastResolved(names), '2026-01-05T00:00:00Z')
  assert.equal(lastResolved([row('g.example.invalid', null)]), null)
  assert.deepEqual(scanState('queued'), { queued: true, reason: '' })
  assert.deepEqual(scanState('skipped:scans_paused'), { queued: false, reason: 'scans_paused' })
  assert.equal(scanState(undefined), null)
  assert.equal(MAX_ADD, 50)
})

test('cluster names: not public ones are never addable and have their own filter', () => {
  const k8s = (name, state, over = {}) => row(name, state, { source: 'k8s', namespace: 'shop-prod', routes: [], ...over })
  const cluster = [
    k8s('admin.shop.example.invalid', 'public'),
    // имя кластера с публичным адресом, но помеченное непубличным, не добавляется
    k8s('partners.sp-rehearsal.test', 'public', { not_public: 'internal' }),
    k8s('*.wild.example.invalid', null, { not_public: 'wildcard' }),
    k8s('old.shop.example.invalid', 'public', { last_seen_at: '2026-01-01T00:00:00Z' }),
  ]
  assert.deepEqual(cluster.filter(canAddName).map((n) => n.name), ['admin.shop.example.invalid', 'old.shop.example.invalid'])
  assert.deepEqual(filterNames(cluster, 'not_public').map((n) => n.name),
    ['partners.sp-rehearsal.test', '*.wild.example.invalid'])
  assert.equal(filterCounts(cluster).not_public, 2)
  assert.deepEqual([...toggleAll(new Set(), cluster, true)].sort(), ['admin.shop.example.invalid', 'old.shop.example.invalid'])
  // «Непубличные» - только у кластера
  assert.ok(surfaceFilters(true).some(([id]) => id === 'not_public'))
  assert.ok(!surfaceFilters(false).some(([id]) => id === 'not_public'))
  // пропало из последнего снимка - только имя кластера с более старым last_seen_at
  const latest = latestClusterSeen(cluster)
  assert.equal(latest, Date.parse('2026-01-02T00:00:00Z'))
  assert.deepEqual(cluster.filter((n) => goneFromCluster(n, latest)).map((n) => n.name), ['old.shop.example.invalid'])
  assert.equal(goneFromCluster(row('x.example.invalid', 'public', { last_seen_at: '2025-01-01T00:00:00Z' }), latest), false)
  assert.equal(latestClusterSeen(names), 0)
})
