// Tests for request ordering (src/latest.ts), background polling (src/poll.ts) and the stack of open
// dialogs (src/modalStack.ts).
import assert from 'node:assert/strict'
import { mock, test } from 'node:test'
import { latestOnly } from '../src/latest.ts'
import { isFinalError, pollVisible } from '../src/poll.ts'
import { isTopModal, popModal, pushModal } from '../src/modalStack.ts'

test('a slow answer to an older search does not overwrite the newer one', async () => {
  const start = latestOnly()
  let shown = null
  const answer = (value, ms) => new Promise((resolve) => setTimeout(() => resolve(value), ms))
  // "ope" is broad and slow, "openssl" is narrow and fast: answers come back out of order
  const broad = start()
  const p1 = answer('ope', 30).then((v) => { if (broad()) shown = v })
  const narrow = start()
  const p2 = answer('openssl', 5).then((v) => { if (narrow()) shown = v })
  await Promise.all([p1, p2])
  assert.equal(shown, 'openssl')
})

test('each counter is independent', () => {
  const a = latestOnly()
  const b = latestOnly()
  const first = a()
  b()
  assert.equal(first(), true)
  a()
  assert.equal(first(), false)
})

test('a "show more" page of the old filter is not appended after the filter changed', async () => {
  // the feed list: first page, then "show more"; the filter changes while "show more" is still loading
  const start = latestOnly()
  let rows = ['all-1', 'all-2']
  const answer = (value, ms) => new Promise((resolve) => setTimeout(() => resolve(value), ms))
  const more = start()
  const p1 = answer(['all-3'], 30).then((page) => { if (more()) rows = [...rows, ...page] })
  const fresh = start()
  const p2 = answer(['crit-1'], 5).then((page) => { if (fresh()) rows = page })
  await Promise.all([p1, p2])
  assert.deepEqual(rows, ['crit-1'])
})

function fakeDoc(state = 'visible') {
  const listeners = new Set()
  return {
    visibilityState: state,
    addEventListener: (_type, fn) => listeners.add(fn),
    removeEventListener: (_type, fn) => listeners.delete(fn),
    show(next) {
      this.visibilityState = next
      for (const fn of [...listeners]) fn()
    },
    listeners,
  }
}

test('polling pauses on a hidden tab and polls at once on return', () => {
  mock.timers.enable({ apis: ['setInterval'] })
  try {
    const doc = fakeDoc()
    let ticks = 0
    const stop = pollVisible(() => { ticks++ }, 1000, { doc })
    mock.timers.tick(3000)
    assert.equal(ticks, 3)
    doc.show('hidden')
    mock.timers.tick(10_000)
    assert.equal(ticks, 3, 'no requests while the tab is hidden')
    doc.show('visible')
    assert.equal(ticks, 4, 'one request right on return')
    mock.timers.tick(1000)
    assert.equal(ticks, 5)
    stop()
    mock.timers.tick(5000)
    assert.equal(ticks, 5)
    assert.equal(doc.listeners.size, 0)
  } finally {
    mock.timers.reset()
  }
})

test('polling started on a hidden tab waits for it to become visible', () => {
  mock.timers.enable({ apis: ['setInterval'] })
  try {
    const doc = fakeDoc('hidden')
    let ticks = 0
    const stop = pollVisible(() => { ticks++ }, 1000, { doc })
    mock.timers.tick(5000)
    assert.equal(ticks, 0)
    doc.show('visible')
    assert.equal(ticks, 1)
    stop()
  } finally {
    mock.timers.reset()
  }
})

test('polling with a deadline stops and reports the timeout once', () => {
  mock.timers.enable({ apis: ['setInterval'] })
  try {
    const doc = fakeDoc()
    let now = 0
    let ticks = 0
    let timeouts = 0
    pollVisible(() => { ticks++ }, 2000, { doc, maxMs: 120_000, now: () => now, onTimeout: () => { timeouts++ } })
    for (let i = 0; i < 100; i++) {
      now += 2000
      mock.timers.tick(2000)
    }
    assert.equal(ticks, 59, 'polls until the deadline only')
    assert.equal(timeouts, 1)
    // a return to the tab after the deadline does not restart polling
    doc.show('hidden')
    doc.show('visible')
    assert.equal(ticks, 59)
  } finally {
    mock.timers.reset()
  }
})

test('a 4xx answer ends polling, temporary errors do not', () => {
  for (const status of [400, 401, 403, 404, 410]) assert.equal(isFinalError({ status }), true, String(status))
  for (const status of [408, 429, 500, 502, 503]) assert.equal(isFinalError({ status }), false, String(status))
  assert.equal(isFinalError(new TypeError('Failed to fetch')), false)
  assert.equal(isFinalError(null), false)
})

test('Escape belongs to the topmost dialog only', () => {
  const finding = pushModal()
  assert.equal(isTopModal(finding), true)
  // the CVE card opens over the finding
  const cve = pushModal()
  assert.equal(isTopModal(cve), true)
  assert.equal(isTopModal(finding), false)
  popModal(cve)
  assert.equal(isTopModal(finding), true)
  popModal(finding)
  assert.equal(isTopModal(finding), false)
})

test('closing a lower dialog keeps the upper one on top', () => {
  const low = pushModal()
  const high = pushModal()
  popModal(low)
  assert.equal(isTopModal(high), true)
  popModal(high)
  popModal(high)
  assert.equal(isTopModal(high), false)
})
