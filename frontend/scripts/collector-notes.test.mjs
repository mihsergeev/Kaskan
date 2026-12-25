// Tests for collector messages split into calm notes and real warnings (src/pages/assets/collectorNotes.ts) and
// connection errors with an address (src/connError.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { CLUSTER_BUSY_TEXT, connErrorIp } from '../src/connError.ts'
import { splitCollectorErrors } from '../src/pages/assets/collectorNotes.ts'

// as the Windows agent 0.11 sent them (a production panel, Windows Server 2022, 14.12.2026)
const PRIV = "privileges: running as NT SERVICE\\kaskan-agent without administrator rights: owners of other services' processes are not collected"
const SBOM = 'sbom: not collected on Windows yet: installed programs are in packages'

test('by-design Windows messages are notes, not warnings', () => {
  const { notes, warnings } = splitCollectorErrors([PRIV, SBOM])
  assert.deepEqual(warnings, [])
  assert.equal(notes.length, 2)
  assert.match(notes[0], /так задумано/)
  assert.match(notes[1], /SBOM/)
})

test('real errors stay warnings as sent', () => {
  const real = [
    'updates: Get-HotFix: access denied',
    'privileges: running as CONTOSO\\svc-user without administrator rights: owners of other services\' processes are not collected',
    'privileges: running as uid 1000: shadow, sudoers and sshd -T need root',
    'sbom: syft: out of memory',
    'docker: permission denied',
  ]
  const { notes, warnings } = splitCollectorErrors([...real, SBOM, 'docker: containers on Windows are not collected yet'])
  assert.deepEqual(warnings, real)
  assert.equal(notes.length, 2)
})

test('empty and repeated', () => {
  assert.deepEqual(splitCollectorErrors(undefined), { notes: [], warnings: [] })
  assert.deepEqual(splitCollectorErrors(null), { notes: [], warnings: [] })
  assert.equal(splitCollectorErrors([SBOM, SBOM]).notes.length, 1)
})

test('an agent unit from an older install.sh is a note, not a warning', () => {
  const old = 'tmp: the service unit has no size-limited /tmp (installed by an older install.sh: reinstall the agent ' +
    'to update the unit): temporary files of SBOM are not size-limited'
  const { notes, warnings } = splitCollectorErrors([old, 'tmp: syft: no space left on device'])
  assert.equal(notes.length, 1)
  assert.deepEqual(warnings, ['tmp: syft: no space left on device'])
})

test('cluster_busy and ip_denied carry the address after the code', () => {
  // as api/collector.py writes it (tests/test_intake_hardening.py)
  assert.equal(connErrorIp('cluster_busy:198.51.100.9', 'cluster_busy'), '198.51.100.9')
  assert.equal(connErrorIp('ip_denied:2001:db8::1', 'ip_denied'), '2001:db8::1')
  assert.equal(connErrorIp('cluster_busy:198.51.100.9', 'ip_denied'), '')
  assert.equal(connErrorIp('cluster_busy', 'cluster_busy'), '')
  assert.equal(connErrorIp('cluster_busy:', 'cluster_busy'), '')
  assert.equal(connErrorIp('timeout', 'cluster_busy'), '')
  assert.equal(connErrorIp(undefined, 'cluster_busy'), '')
  assert.equal(connErrorIp(`cluster_busy:${'1'.repeat(200)}`, 'cluster_busy').length, 64)
  assert.match(CLUSTER_BUSY_TEXT, /\{ip\}/)
})
