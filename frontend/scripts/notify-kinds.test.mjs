// Tests for the channel "what to send" presets and summary (src/pages/settings/notifyKinds.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ALL_KINDS, KIND_GROUPS, KIND_HINT, PRESETS, applyPreset, belowThreshold, fromChannel, presetOf, summarize, toChannel,
} from '../src/pages/settings/notifyKinds.ts'

test('every alert kind is in exactly one group and has a hint', () => {
  assert.equal(new Set(ALL_KINDS).size, ALL_KINDS.length)
  assert.equal(ALL_KINDS.length, 16)
  for (const k of ALL_KINDS) assert.ok(KIND_HINT[k], k)
  assert.deepEqual(KIND_GROUPS.map((g) => g.id), ['assets', 'world', 'panel'])
})

test('urgent preset: high and up, hot, KEV only on my assets, no radar', () => {
  const out = toChannel(applyPreset('urgent'))
  assert.equal(out.min_severity, 'high')
  assert.equal(out.kev_scope, 'mine')
  assert.ok(out.kinds.includes('kev_added') && out.kinds.includes('hot_cve') && out.kinds.includes('finding_new'))
  assert.ok(!out.kinds.includes('cve_radar') && !out.kinds.includes('port_closed'))
  assert.ok(out.kinds.includes('agent_silent') && out.kinds.includes('match_incomplete'))
})

test('recommended preset is the default channel: all kinds, medium, KEV on my assets', () => {
  assert.deepEqual(toChannel(applyPreset('recommended')), { kinds: [], kev_scope: 'mine', min_severity: 'medium' })
  // an existing channel with empty kinds and the migrated kev_scope is shown as recommended
  assert.equal(presetOf(fromChannel([], 'mine', 'medium')), 'recommended')
  assert.equal(presetOf(fromChannel([], 'mine', 'high')), null)
})

test('all preset sends every KEV entry at any severity', () => {
  assert.deepEqual(toChannel(applyPreset('all')), { kinds: [], kev_scope: 'all', min_severity: 'info' })
  assert.equal(presetOf(fromChannel([], 'all', 'info')), 'all')
})

test('presets round-trip through the channel fields', () => {
  for (const p of PRESETS) {
    const out = toChannel(applyPreset(p.id))
    assert.equal(presetOf(fromChannel(out.kinds, out.kev_scope, out.min_severity)), p.id, p.id)
  }
})

test('KEV choice maps to kinds and kev_scope', () => {
  const sel = applyPreset('recommended')
  const off = toChannel({ ...sel, kev: 'off' })
  assert.ok(!off.kinds.includes('kev_added') && off.kinds.length === ALL_KINDS.length - 1)
  assert.equal(fromChannel(off.kinds, off.kev_scope, 'medium').kev, 'off')
  assert.equal(fromChannel(['kev_added'], 'all', 'medium').kev, 'all')
  assert.equal(fromChannel(['finding_new'], 'all', 'medium').kev, 'off')
  assert.equal(fromChannel([], undefined, 'medium').kev, 'mine')
})

test('nothing selected cannot be saved: empty kinds would mean all', () => {
  assert.equal(toChannel({ kinds: [], kev: 'off', minSev: 'medium' }), null)
  assert.deepEqual(toChannel({ kinds: [], kev: 'mine', minSev: 'medium' }),
    { kinds: ['kev_added'], kev_scope: 'mine', min_severity: 'medium' })
})

test('kinds that never reach the threshold are marked', () => {
  assert.ok(belowThreshold('port_closed', 'medium') && belowThreshold('subdomain_new', 'medium'))
  assert.ok(!belowThreshold('subdomain_new', 'low') && !belowThreshold('finding_new', 'critical'))
  // a new cluster application is medium: the recommended preset sends it, the urgent one does not
  assert.ok(!belowThreshold('cluster_app_new', 'medium') && belowThreshold('cluster_app_new', 'high'))
})

test('summary names the preset or lists the choice briefly', () => {
  assert.deepEqual(summarize(applyPreset('urgent')).map((p) => p.key), [PRESETS[0].label])
  const custom = summarize({ kinds: ['finding_new', 'port_opened', 'listener_new', 'hot_cve'], kev: 'mine', minSev: 'high' })
  assert.equal(custom[0].sev, 'high')
  assert.deepEqual(custom[1].kinds, ['finding_new', 'port_opened', 'listener_new'])
  assert.equal(custom.length, 4)
  // all asset kinds that can reach the threshold collapse into one part
  const assets = KIND_GROUPS[0].kinds.filter((k) => !belowThreshold(k, 'high'))
  const all = summarize({ kinds: assets, kev: 'all', minSev: 'high' })
  assert.equal(all.length, 3)
  assert.equal(all[1].kinds, undefined)
})
