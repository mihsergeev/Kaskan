// Tests for one problem of a shared service in the findings list (src/pages/findings/sharedPlace.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { collapsedCount, groupShared, relatedGroups, sharedNames } from '../src/pages/findings/sharedPlace.ts'

const f = (id, asset_id, extra = {}) => ({
  id, asset_id, asset_name: `site-${asset_id}.example.invalid`, status: 'open', shared_key: '', shared_count: 0,
  shared_assets: [], ...extra,
})
const shared = (id, asset_id, others, extra = {}) => f(id, asset_id, {
  shared_key: 'fp1', shared_count: others.length,
  shared_assets: others.map((a) => ({ id: a, name: `site-${a}.example.invalid` })), ...extra,
})

test('grouping: rows of one service collapse into the first, order kept', () => {
  const rows = [shared(1, 10, [11, 12]), f(2, 10), shared(3, 11, [10, 12]), shared(4, 12, [10, 11])]
  const out = groupShared(rows, true)
  assert.deepEqual(out.map((r) => [r.f.id, r.members.map((m) => m.id)]), [[1, [1, 3, 4]], [2, [2]]])
  assert.equal(collapsedCount(out), 2)
  // switched off - a row per finding
  assert.deepEqual(groupShared(rows, false).map((r) => r.f.id), [1, 2, 3, 4])
  assert.equal(collapsedCount(groupShared(rows, false)), 0)
})

test('grouping: a different status is a different row', () => {
  const rows = [shared(1, 10, [11]), shared(2, 11, [10], { status: 'accepted' })]
  assert.deepEqual(groupShared(rows, true).map((r) => r.f.id), [1, 2])
})

test('names: assets already in the row are not repeated, the rest is counted', () => {
  // ungrouped row on the asset page: all others are named
  const lone = { f: shared(1, 10, [11, 12, 13, 14, 15]), members: [] }
  lone.members = [lone.f]
  assert.deepEqual(sharedNames(lone), {
    names: ['site-11.example.invalid', 'site-12.example.invalid', 'site-13.example.invalid'], more: 2, total: 5,
  })
  // grouped row: 11 and 12 are in the row, 13 is not in this list (other filter or page)
  const [row] = groupShared([shared(1, 10, [11, 12, 13]), shared(2, 11, [10, 12, 13]), shared(3, 12, [10, 11, 13])], true)
  assert.deepEqual(sharedNames(row), { names: ['site-13.example.invalid'], more: 0, total: 3 })
  // everything is in the row: nothing to add
  const [all] = groupShared([shared(1, 10, [11]), shared(2, 11, [10])], true)
  assert.deepEqual(sharedNames(all), { names: [], more: 0, total: 1 })
  // older backend without the fields
  const old = { f: { id: 1, asset_id: 10, status: 'open' }, members: [] }
  old.members = [old.f]
  assert.deepEqual(sharedNames(old), { names: [], more: 0, total: 0 })
})

test('related: place, host, site in this order, empty kinds skipped', () => {
  const r = (id, why) => ({ id, why })
  assert.deepEqual(relatedGroups([r(1, 'site'), r(2, 'place'), r(3, 'place')]).map(([w, l]) => [w, l.map((x) => x.id)]),
    [['place', [2, 3]], ['site', [1]]])
  assert.deepEqual(relatedGroups(undefined), [])
})
