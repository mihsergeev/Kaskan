// Tests for the "add external checks on a schedule" offer (src/pages/assets/scheduleOffer.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { firstRuns, hintOffer } from '../src/pages/assets/scheduleOffer.ts'

const PASSIVE = { kind: 'external', profile: 'passive', interval_minutes: 1440, next_run_at: '2026-11-27T01:37:00Z', exists: false }
const STANDARD = { kind: 'external', profile: 'standard', interval_minutes: 10080, next_run_at: '2026-11-29T03:37:00Z', exists: false }

test('nothing to offer until the backend says so', () => {
  assert.equal(hintOffer(null), null)
  assert.equal(hintOffer(undefined), null)
  assert.equal(hintOffer({ show: false, items: [PASSIVE, STANDARD] }), null)
})

test('both checks when active checks are allowed', () => {
  assert.equal(hintOffer({ show: true, items: [PASSIVE, STANDARD] }), 'both')
})

test('only the passive check without the active-check approval', () => {
  assert.equal(hintOffer({ show: true, items: [PASSIVE] }), 'passive')
})

test('existing schedules are not offered again', () => {
  assert.equal(hintOffer({ show: true, items: [PASSIVE, { ...STANDARD, exists: true }] }), 'passive')
  assert.equal(hintOffer({ show: true, items: [{ ...PASSIVE, exists: true }, { ...STANDARD, exists: true }] }), null)
})

test('first runs come from the offered items', () => {
  assert.deepEqual(firstRuns({ show: true, items: [PASSIVE, STANDARD] }),
    { passive: PASSIVE.next_run_at, standard: STANDARD.next_run_at })
  assert.deepEqual(firstRuns({ show: true, items: [PASSIVE] }), { passive: PASSIVE.next_run_at, standard: null })
})
