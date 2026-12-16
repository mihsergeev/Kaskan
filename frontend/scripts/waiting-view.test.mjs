// Tests for the "Waiting for a vendor fix" block (src/pages/assets/waitingView.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { WAIT_SECTION_TEXT, WAIT_STATE_LABEL, actionable, waitSections } from '../src/pages/assets/waitingView.ts'

const item = (pkg, section, total, extra = {}) => ({
  package: pkg, version: '1.0-1', cves: [], total, state: 'affected', section, exposed: false, hints: [], ...extra,
})

test('sections keep the order, skip empty ones and open only the waiting one', () => {
  const groups = waitSections([item('rsync', 'eol', 2), item('qemu', 'waiting', 5), item('busybox', 'vendor', 1),
    item('unbound', 'waiting', 3)])
  assert.deepEqual(groups.map((g) => [g.id, g.items.length, g.cves, g.open]),
    [['waiting', 2, 8, true], ['vendor', 1, 1, false], ['eol', 1, 2, false]])
  // сторонняя сборка - последним разделом и свернута: это не «ждем исправления»
  assert.deepEqual(waitSections([item('nginx', 'foreign', 7, { state: 'third_party' }), item('qemu', 'waiting', 1)])
    .map((g) => [g.id, g.open]), [['waiting', true], ['foreign', false]])
  assert.deepEqual(waitSections([item('busybox', 'vendor', 1)]).map((g) => g.id), ['vendor'])
  assert.deepEqual(waitSections([]), [])
})

test('actionable counts unneeded packages and exposed services', () => {
  const extra = { kind: 'extra', rule: 'qemu', text: '', note: '', code: '' }
  const got = actionable([item('qemu', 'waiting', 1, { hints: [extra] }),
    item('unbound', 'waiting', 1, { exposed: true, hints: [{ ...extra, kind: 'exposed', rule: '' }] }),
    item('rsync', 'waiting', 1)])
  assert.deepEqual(got, { extra: 1, exposed: 1 })
})

test('every section and state has a label', () => {
  for (const id of ['waiting', 'vendor', 'eol', 'foreign']) assert.ok(WAIT_SECTION_TEXT[id].title, id)
  for (const s of ['affected', 'wont_fix', 'deferred', 'eol', 'third_party']) assert.ok(WAIT_STATE_LABEL[s], s)
})
