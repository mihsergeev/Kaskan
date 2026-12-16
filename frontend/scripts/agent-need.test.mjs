// Tests for the "connect the agent" call to action (src/pages/assets/agentNeed.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { agentNeed, agentNeedFromFacts, connectHash, withoutAgent } from '../src/pages/assets/agentNeed.ts'

const NOW = Date.parse('2026-11-25T12:00:00Z')
const SOON = '2026-11-25T13:00:00Z'
const PAST = '2026-11-25T11:00:00Z'
const server = { kind: 'host', system: '' }
const conn = (mode, status, enroll_expires_at = null) => ({ mode, status, enroll_expires_at })

test('a server without an active or pending agent needs one', () => {
  assert.equal(agentNeed(server, [], NOW), 'none')
  assert.equal(agentNeed(server, [conn('agent', 'revoked'), conn('once', 'done')], NOW), 'none')
  // the install token expired: the agent never arrived
  assert.equal(agentNeed(server, [conn('agent', 'pending', PAST)], NOW), 'none')
  assert.equal(agentNeed(server, [conn('agent', 'pending')], NOW), 'none')
})

test('an active agent wins over a pending install and SSH', () => {
  assert.equal(agentNeed(server, [conn('ssh', 'active'), conn('agent', 'active')], NOW), 'agent')
  assert.equal(agentNeed(server, [conn('agent', 'pending', SOON), conn('agent', 'active')], NOW), 'agent')
})

test('a pending install shows "waiting", SSH alone gets the soft offer', () => {
  assert.equal(agentNeed(server, [conn('agent', 'pending', SOON), conn('ssh', 'active')], NOW), 'pending')
  assert.equal(agentNeed(server, [conn('ssh', 'active'), conn('ssh', 'pending', SOON)], NOW), 'ssh')
})

test('only servers count, the panel object never does', () => {
  assert.equal(agentNeed({ kind: 'site', system: '' }, [], NOW), 'na')
  assert.equal(agentNeed({ kind: 'cluster' }, [], NOW), 'na')
  assert.equal(agentNeed({ kind: 'host', system: 'panel' }, [], NOW), 'na')
})

test('the list and the overview use the backend fact', () => {
  const facts = (agent, collector = []) => ({ ...server, facts: { agent, collector } })
  assert.equal(agentNeedFromFacts(facts('none')), 'none')
  assert.equal(agentNeedFromFacts(facts('none', ['ssh'])), 'ssh')
  assert.equal(agentNeedFromFacts(facts('pending')), 'pending')
  assert.equal(agentNeedFromFacts(facts('active', ['agent'])), 'agent')
  // an older panel without the fact, a site, the panel object
  assert.equal(agentNeedFromFacts({ ...server, facts: { collector: [] } }), 'na')
  assert.equal(agentNeedFromFacts(server), 'na')
  assert.equal(agentNeedFromFacts({ kind: 'site', system: '', facts: { agent: '', collector: [] } }), 'na')
  assert.equal(agentNeedFromFacts({ kind: 'host', system: 'panel', facts: { agent: 'none', collector: [] } }), 'na')
  const rows = [facts('none'), facts('none', ['ssh']), facts('pending'), facts('active', ['agent'])]
  assert.deepEqual(withoutAgent(rows), [rows[0]])
})

test('the card opens straight on the agent wizard', () => {
  assert.equal(connectHash(12), '#/assets/12/connect')
})
