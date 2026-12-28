// Tests for the asset list tabs by type, their columns and row indicators (src/pages/assets/assetTypes.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assetTab, breakParts, columnsFor, defaultTab, FIT_ALL, fitColumns, maxHide, visibleColumns, expiryGauge, headersScore, portsLine,
  PORTS_SHOWN, severityBars, tabCounts, tabFromHash, tabHash, urgentCount,
} from '../src/pages/assets/assetTypes.ts'

const NOW = Date.parse('2026-11-26T12:00:00Z')
const DAY = 86_400_000
const at = (days) => new Date(NOW + days * DAY + 3_600_000).toISOString()

test('the panel object has its own tab', () => {
  assert.equal(assetTab({ kind: 'host', system: 'panel' }), 'panel')
  assert.equal(assetTab({ kind: 'host', system: '' }), 'host')
  assert.equal(assetTab({ kind: 'site' }), 'site')
})

test('default tab: first non-empty type, then the panel, then servers', () => {
  const rows = [{ kind: 'site' }, { kind: 'site' }, { kind: 'cluster' }, { kind: 'host', system: 'panel' }]
  const counts = tabCounts(rows)
  assert.deepEqual(counts, { host: 0, site: 2, network: 0, cluster: 1, panel: 1 })
  assert.equal(defaultTab(counts), 'site')
  assert.equal(defaultTab(tabCounts([{ kind: 'host', system: 'panel' }])), 'panel')
  assert.equal(defaultTab(tabCounts([])), 'host')
  assert.equal(defaultTab(tabCounts([{ kind: 'network' }, { kind: 'host' }])), 'host')
})

test('tab in the address', () => {
  assert.equal(tabFromHash('#/assets?type=site'), 'site')
  assert.equal(tabFromHash('#/assets?type=panel&x=1'), 'panel')
  // old links and junk open the default tab
  assert.equal(tabFromHash('#/assets'), null)
  assert.equal(tabFromHash('#/assets?type=router'), null)
  assert.equal(tabFromHash('#/assets?type='), null)
  assert.equal(tabHash('network'), '/assets?type=network')
})

test('columns by type', () => {
  const ids = (tab) => columnsFor(tab).map((c) => c.id)
  assert.deepEqual(ids('host'), ['object', 'system', 'collect', 'findings', 'containers', 'exposed', 'grade', 'check'])
  assert.deepEqual(ids('site'), ['object', 'tls', 'domain', 'names', 'headers', 'findings', 'check'])
  assert.deepEqual(ids('network'), ['object', 'hosts', 'findings', 'check'])
  assert.deepEqual(ids('cluster'), ['object', 'nodes', 'pods', 'findings', 'check'])
  assert.deepEqual(ids('panel'), ['object', 'findings', 'check'])
  // a site has no hardening grade: that column belongs to servers only
  assert.ok(!ids('site').includes('grade'))
  // the first column, findings and the TLS date are never hidden on a narrow screen
  for (const tab of ['host', 'site', 'network', 'cluster', 'panel']) {
    for (const c of columnsFor(tab)) if (['object', 'findings', 'tls'].includes(c.id)) assert.equal(c.opt, undefined)
  }
  // optional columns go one by one: containers, then exposed ports, then the last check
  assert.deepEqual(columnsFor('host').filter((c) => c.opt).map((c) => [c.id, c.opt]),
    [['containers', 1], ['exposed', 2], ['check', 3]])
  assert.deepEqual(columnsFor('site').filter((c) => c.opt).map((c) => [c.id, c.opt]),
    [['names', 1], ['headers', 2], ['check', 3]])
})

test('optional columns: hidden levels, all of them in phone cards', () => {
  const ids = (tab, hide, win = 1440) => visibleColumns(tab, win, hide).map((c) => c.id)
  assert.deepEqual(ids('host', 0), columnsFor('host').map((c) => c.id))
  assert.deepEqual(ids('host', 1), ['object', 'system', 'collect', 'findings', 'exposed', 'grade', 'check'])
  assert.deepEqual(ids('host', 2), ['object', 'system', 'collect', 'findings', 'grade', 'check'])
  assert.deepEqual(ids('host', 3), ['object', 'system', 'collect', 'findings', 'grade'])
  assert.deepEqual(ids('site', 1), ['object', 'tls', 'domain', 'headers', 'findings', 'check'])
  assert.deepEqual(ids('site', 3), ['object', 'tls', 'domain', 'findings'])
  assert.deepEqual(ids('host', 3, 375), columnsFor('host').map((c) => c.id))
  assert.deepEqual(ids('network', 3), ['object', 'hosts', 'findings', 'check'])
  assert.equal(maxHide('host'), 3)
  assert.equal(maxHide('site'), 3)
  assert.equal(maxHide('network'), 0)
  assert.equal(maxHide('panel'), 0)
})

test('simple view: only object, system, findings and last check; same order, phone cards too', () => {
  const ids = (tab, hide = 0, win = 1440) => visibleColumns(tab, win, hide, true).map((c) => c.id)
  assert.deepEqual(columnsFor('host', true).map((c) => c.id), ['object', 'system', 'findings', 'check'])
  assert.deepEqual(columnsFor('site', true).map((c) => c.id), ['object', 'findings', 'check'])
  assert.deepEqual(columnsFor('cluster', true).map((c) => c.id), ['object', 'findings', 'check'])
  assert.deepEqual(ids('host', 0, 375), ['object', 'system', 'findings', 'check'])
  assert.deepEqual(ids('host', 3), ['object', 'system', 'findings'])
  assert.equal(maxHide('host', true), 3)
  assert.equal(maxHide('network', true), 0)
  // полный вид не изменился
  assert.deepEqual(columnsFor('host', false), columnsFor('host'))
})

test('columns fit by measurement: hide what does not fit, bring it back when there is room', () => {
  // all columns need 1250 px, there are 1128: containers go, the width they needed is remembered
  let fit = fitColumns(FIT_ALL, 1250, 1128, 3)
  assert.deepEqual(fit, { hide: 1, need: [1250] })
  // without them 1100 px - fits, nothing changes (the same object: no re-render)
  assert.equal(fitColumns(fit, 1100, 1128, 3), fit)
  // a narrower window: exposed ports go, then the last check
  fit = fitColumns(fit, 1100, 900, 3)
  fit = fitColumns(fit, 950, 900, 3)
  assert.deepEqual(fit, { hide: 3, need: [1250, 1100, 950] })
  // nothing more to hide: the table scrolls instead of clipping
  assert.equal(fitColumns(fit, 850, 800, 3), fit)
  // wider again: back one level at a time, only when the remembered width fits
  assert.equal(fitColumns(fit, 850, 949, 3), fit)
  fit = fitColumns(fit, 850, 1000, 3)
  assert.equal(fit.hide, 2)
  fit = fitColumns(fit, 950, 1300, 3)
  fit = fitColumns(fit, 1100, 1300, 3)
  assert.equal(fit.hide, 0)
  // data got wider since the last measure: shown, measured, hidden again with the new width - no flapping
  const stale = { hide: 1, need: [1100] }
  const shown = fitColumns(stale, 980, 1120, 3)
  assert.equal(shown.hide, 0)
  const again = fitColumns(shown, 1300, 1120, 3)
  assert.deepEqual(again, { hide: 1, need: [1300] })
  assert.equal(fitColumns(again, 980, 1120, 3), again)
  // a tab without optional columns never hides anything
  assert.equal(fitColumns(FIT_ALL, 2000, 900, 0), FIT_ALL)
  // within a pixel of rounding - fits
  assert.equal(fitColumns(FIT_ALL, 1128.6, 1128, 3), FIT_ALL)
})

test('host names and kernels break only after dots and hyphens', () => {
  assert.deepEqual(breakParts('d1-appdev.backend.example.test'), ['d1-', 'appdev.', 'backend.', 'example.', 'test'])
  assert.deepEqual(breakParts('5.15.0-164-generic', '-'), ['5.15.0-', '164-', 'generic'])
  assert.equal(breakParts('5.15.0-164-generic', '-').join(''), '5.15.0-164-generic')
  // runs of separators and a trailing separator stay with their piece
  assert.deepEqual(breakParts('a--b..c.'), ['a--', 'b..', 'c.'])
  assert.deepEqual(breakParts('localhost'), ['localhost'])
  assert.deepEqual(breakParts(''), [])
  assert.deepEqual(breakParts('https://shop.example.invalid/'), ['https://', 'shop.', 'example.', 'invalid/'])
})

test('TLS gauge: green, yellow under 30 days, red under 7, expired', () => {
  assert.deepEqual(expiryGauge(at(120), NOW), { level: 'ok', days: 120, fill: 1 })
  assert.equal(expiryGauge(at(45), NOW).level, 'ok')
  assert.equal(expiryGauge(at(30), NOW).level, 'ok')
  assert.equal(expiryGauge(at(29), NOW).level, 'warn')
  assert.equal(expiryGauge(at(7), NOW).level, 'warn')
  assert.equal(expiryGauge(at(6), NOW).level, 'bad')
  assert.equal(expiryGauge(at(0), NOW).level, 'bad')
  const gone = expiryGauge(at(-3), NOW)
  assert.equal(gone.level, 'expired')
  assert.equal(gone.fill, 0)
  assert.equal(expiryGauge(at(45), NOW).fill, 0.5)
  assert.deepEqual(expiryGauge(null, NOW), { level: 'none', days: null, fill: 0 })
  assert.equal(expiryGauge('garbage', NOW).level, 'none')
})

test('security headers: N of M, missing, no data', () => {
  assert.deepEqual(headersScore(['strict-transport-security', 'x-frame-options']),
    { n: 2, m: 4, missing: ['content-security-policy', 'x-content-type-options'] })
  assert.equal(headersScore([]).n, 0)
  assert.equal(headersScore(null), null)
  assert.equal(headersScore(undefined), null)
})

test('findings histogram and urgent', () => {
  const bars = severityBars({ critical: 1, high: 4, low: 0, info: 9 })
  assert.deepEqual(bars.map((b) => [b.level, b.count]), [['critical', 1], ['high', 4], ['medium', 0], ['low', 0]])
  assert.equal(bars[1].height, 1)
  assert.equal(bars[0].height, 0.5)
  assert.ok(severityBars({}).every((b) => b.height === 0))
  assert.equal(urgentCount({ critical: 2, high: 9 }, { P1: 3, P2: 300 }), 5)
  assert.equal(urgentCount({}, {}), 0)
})

test('open ports line', () => {
  assert.deepEqual(portsLine([443, 22, 80, 443]), { shown: [22, 80, 443], more: 0 })
  assert.deepEqual(portsLine([1, 2, 3, 4, 5, 6], 4), { shown: [1, 2, 3, 4], more: 2 })
  assert.equal(portsLine(null), null)
  // a table row: 5 ports and «+N» - 6 chips, 3 per line, at most 2 lines
  const many = portsLine(Array.from({ length: 22 }, (_, i) => 1000 + i))
  assert.equal(many.shown.length, PORTS_SHOWN)
  assert.equal(many.more, 17)
})
