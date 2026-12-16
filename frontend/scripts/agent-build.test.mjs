// Tests for the agent build and update view (src/pages/assets/agentBuild.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  AUTO_UPDATE_ON_COMMAND, MANUAL_UPDATE_COMMAND, UPDATE_FILTER_HASH, UPDATE_NOW_COMMAND, WIN_AUTO_UPDATE_ON_COMMAND,
  WIN_MANUAL_UPDATE_COMMAND, WIN_UPDATE_NOW_COMMAND, agentBuildSummary, agentBuildView, agentNeedsUpdate, buildLabel, selfUpdateBy, shortBuild, shortDate, updateFilterFromHash,
} from '../src/pages/assets/agentBuild.ts'

// the dictionary is not loaded: keys come back with their parameters filled in
const t = (s, p = {}) => s.replace(/\{(\w+)\}/g, (_, k) => String(p[k] ?? `{${k}}`))
const NOW = Date.parse('2026-11-27T12:00:00Z')
const SHA = '3a25fac6' + '0'.repeat(56)

const conn = (extra = {}) => ({
  mode: 'agent', status: 'active', agent_version: '0.11.0', auto_update: true, update_version: '', update_from: '',
  available_version: '', build: SHA, build_released: '2026-11-27T08:00:00Z', build_state: 'latest',
  agent_state: 'latest', available_build: '', available_released: '', update_checked: null, ...extra,
})

test('build label: version, short hash and release date', () => {
  assert.equal(shortBuild(SHA), '3a25fac6')
  assert.equal(shortDate('2026-11-27T08:00:00Z'), '27.11')
  assert.equal(shortDate('2026-11-27T08:00:00Z', 'en'), '27/11')
  assert.equal(shortDate('never'), '')
  assert.equal(buildLabel(conn(), t), 'v0.11.0 · сборка 3a25fac6 (27.11)')
  assert.equal(buildLabel(conn({ build_released: null }), t), 'v0.11.0 · сборка 3a25fac6')
  // old agent: version only
  assert.equal(buildLabel(conn({ build: '' }), t), 'v0.11.0')
})

test('latest build', () => {
  const v = agentBuildView(conn(), t, 'ru', NOW)
  assert.equal(v.tone, 'ok')
  assert.equal(v.text, 'Последняя сборка')
  assert.equal(v.command, '')
  assert.equal(v.reinstall, false)
})

test('a new build or version: updates itself, update-now command for the server', () => {
  const fmt = (ms) => new Date(ms).toISOString().slice(11, 16)
  const b = conn({ build_state: 'build', agent_state: 'build', available_build: '1a2b3c4d5e6f',
    available_released: '2026-11-27T10:00:00Z', update_checked: '2026-11-27T09:00:00Z' })
  const v = agentBuildView(b, t, 'ru', NOW, fmt)
  assert.equal(v.tone, 'warn')
  assert.equal(v.text, 'Доступна новая сборка 1a2b3c4d от 27.11: обновится сам примерно до 16:00')
  assert.equal(v.command, UPDATE_NOW_COMMAND)
  assert.equal(v.command, 'sudo systemctl start kaskan-agent-update.service')
  // the last timer check is too old or unknown: the generic window
  const old = agentBuildView({ ...b, update_checked: '2026-11-26T09:00:00Z' }, t, 'ru', NOW, fmt)
  assert.equal(old.text, 'Доступна новая сборка 1a2b3c4d от 27.11: обновится сам в течение 7 часов')
  const ver = agentBuildView(conn({ build_state: 'version', agent_state: 'version', available_version: '0.12.0' }), t, 'ru', NOW)
  assert.equal(ver.text, 'Доступна версия v0.12.0: обновится сам в течение 7 часов')
})

test('self-update timer window', () => {
  assert.equal(selfUpdateBy('2026-11-27T09:00:00Z', NOW), Date.parse('2026-11-27T16:00:00Z'))
  assert.equal(selfUpdateBy('2026-11-27T04:00:00Z', NOW), null)
  assert.equal(selfUpdateBy(null, NOW), null)
  assert.equal(selfUpdateBy('junk', NOW), null)
})

test('no timer: reinstall, no server command', () => {
  const v = agentBuildView(conn({ auto_update: null, agent_state: 'no_timer' }), t, 'ru', NOW)
  assert.equal(v.reinstall, true)
  assert.equal(v.command, '')
  assert.match(v.text, /^Самообновление не установлено/)
  const outdated = agentBuildView(conn({ auto_update: null, agent_state: 'no_timer', build_state: 'version',
    available_version: '0.12.0' }), t, 'ru', NOW)
  assert.equal(outdated.text, 'Самообновление не установлено, доступна версия v0.12.0')
})

test('turned off by the owner: manual one-off update only when outdated', () => {
  const off = agentBuildView(conn({ auto_update: false, agent_state: 'disabled' }), t, 'ru', NOW)
  assert.equal(off.tone, 'muted')
  assert.equal(off.command, '')
  assert.equal(off.hint, `Включить: ${AUTO_UPDATE_ON_COMMAND}`)
  const stale = agentBuildView(conn({ auto_update: false, agent_state: 'disabled', build_state: 'build',
    available_build: '1a2b3c4d5e6f' }), t, 'ru', NOW)
  assert.equal(stale.tone, 'warn')
  assert.equal(stale.command, MANUAL_UPDATE_COMMAND)
})

test('rolled back: retry by hand', () => {
  const v = agentBuildView(conn({ agent_state: 'rolled_back', build_state: 'build', update_version: '0.11.0',
    update_from: '0.11.0' }), t, 'ru', NOW)
  assert.equal(v.tone, 'bad')
  assert.equal(v.command, MANUAL_UPDATE_COMMAND)
  assert.equal(v.text, 'Обновление до v0.11.0 не запустилось и откатилось на v0.11.0')
})

test('Windows agent with the self-update task: PowerShell commands, Windows event log', () => {
  const win = (extra) => conn({ arch: 'windows-amd64', ...extra })
  const b = agentBuildView(win({ build_state: 'build', agent_state: 'build', available_build: '1a2b3c4d5e6f' }), t, 'ru', NOW)
  assert.equal(b.command, WIN_UPDATE_NOW_COMMAND)
  assert.equal(b.command, 'schtasks /Run /TN kaskan-agent-update')
  assert.match(b.commandLabel, /PowerShell от имени администратора/)
  const off = agentBuildView(win({ auto_update: false, agent_state: 'disabled', build_state: 'build',
    available_build: '1a2b3c4d5e6f' }), t, 'ru', NOW)
  assert.equal(off.hint, `Включить: ${WIN_AUTO_UPDATE_ON_COMMAND}`)
  assert.equal(off.command, WIN_MANUAL_UPDATE_COMMAND)
  assert.equal(WIN_MANUAL_UPDATE_COMMAND, '& "C:\\Program Files\\Kaskan\\kaskan-agent.exe" update')
  const rb = agentBuildView(win({ arch: 'windows-amd64-legacy', agent_state: 'rolled_back', build_state: 'build',
    update_version: '0.11.0', update_from: '0.11.0' }), t, 'ru', NOW)
  assert.equal(rb.command, WIN_MANUAL_UPDATE_COMMAND)
  assert.match(rb.hint, /журнале Windows «Приложение», источник kaskan-agent/)
  // without the task: the install command again, no server command
  const manual = agentBuildView(win({ auto_update: null, agent_state: 'manual', build_state: 'build',
    available_build: '1a2b3c4d5e6f' }), t, 'ru', NOW)
  assert.equal(manual.reinstall, true)
  assert.equal(manual.command, '')
  assert.match(manual.hint, /поставит и задачу/)
})

test('nothing to show for other modes, old panels and unknown builds are soft', () => {
  assert.equal(agentBuildView(conn({ mode: 'ssh' }), t, 'ru', NOW), null)
  assert.equal(agentBuildView(conn({ status: 'revoked' }), t, 'ru', NOW), null)
  assert.equal(agentBuildView(conn({ agent_state: undefined }), t, 'ru', NOW), null)
  assert.equal(agentBuildView(conn({ agent_state: '' }), t, 'ru', NOW), null)
  const unknown = agentBuildView(conn({ build: '', build_state: 'unknown', agent_state: 'unknown' }), t, 'ru', NOW)
  assert.equal(unknown.tone, 'muted')
  assert.equal(unknown.command, '')
})

const host = (agent_update, agent_outdated = false, agent = 'active') =>
  ({ kind: 'host', system: '', facts: { agent, agent_update, agent_outdated } })

test('list badge: outdated, no timer or rolled back', () => {
  assert.equal(agentNeedsUpdate(host('latest')), false)
  assert.equal(agentNeedsUpdate(host('unknown')), false)
  assert.equal(agentNeedsUpdate(host('disabled')), false)
  assert.equal(agentNeedsUpdate(host('build', true)), true)
  assert.equal(agentNeedsUpdate(host('disabled', true)), true)
  assert.equal(agentNeedsUpdate(host('no_timer')), true)
  assert.equal(agentNeedsUpdate(host('rolled_back', true)), true)
  // no active agent, not a server, the panel object
  assert.equal(agentNeedsUpdate(host('build', true, 'pending')), false)
  assert.equal(agentNeedsUpdate({ ...host('build', true), kind: 'site' }), false)
  assert.equal(agentNeedsUpdate({ ...host('build', true), system: 'panel' }), false)
})

test('overview summary buckets', () => {
  const s = agentBuildSummary([host('latest'), host('latest'), host('build', true), host('rolled_back', true),
    host('no_timer'), host('no_timer', true), host('disabled', true), host('unknown'), host(''), host('latest', false, 'none')])
  assert.deepEqual(s, { agents: 8, latest: 2, waiting: 2, noAuto: 3, unknown: 1 })
})

test('filter link', () => {
  assert.equal(updateFilterFromHash(UPDATE_FILTER_HASH), true)
  assert.equal(updateFilterFromHash('#/assets?type=host'), false)
  assert.equal(updateFilterFromHash('#/assets'), false)
})
