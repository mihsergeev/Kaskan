// Tests for the "What the internet sees" view helpers (src/pages/assets/exposureView.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  allowTotal, canClose, canMark, closeHelp, exposureFilters, filterPorts, groupCounts, groupPorts, isReachable,
  natScanIp, openCount, outsideState, pickPort, portKey, reachableCount, scanBeside, scanIps, scanServiceLabels,
  sortPorts, unconfirmed, unscannedCount,
} from '../src/pages/assets/exposureView.ts'

const port = (over) => ({
  ip: '', port: 8443, proto: 'tcp', service: '', product: '', verdict: 'unusual', findings: 0, accepted_until: null,
  rules: [], origin: '', process: '', container: '', image: '', container_port: 0, compose: '', unit: '', name: '',
  kind: '', risk: '', outside: '', wanted: false, firewall: '', allow: [], allow_more: 0, ifaces: [], via: '',
  fw_reason: '', reach: '', scan_note: '', panel_allowed: false, ...over,
})

test('rows are grouped: dangerous first, closed last', () => {
  const ports = ['extra', 'danger', 'issues', 'unusual', 'accepted', 'expected', 'closed', 'unusual']
    .map((verdict, i) => port({ port: 1000 + i, verdict }))
  const g = groupPorts(ports)
  assert.deepEqual(g.danger.map((p) => p.verdict), ['extra', 'danger'])
  assert.deepEqual(g.check.map((p) => p.port), [1002, 1003, 1007])
  assert.deepEqual(g.expected.map((p) => p.verdict), ['accepted', 'expected'])
  assert.deepEqual(groupCounts(ports), { danger: 2, check: 3, expected: 2, inside: 0, closed: 1 })
})

test('not confirmed from outside: a quiet group of its own, never open or extra', () => {
  // сервер за NAT: RDP и SMB слушают на всех интерфейсах, снаружи не проверялось; 443 - на адресе NAT открыт
  const ports = [
    port({ port: 3389, verdict: 'listening', risk: 'danger', kind: 'remote', reach: 'open', firewall: 'open' }),
    port({ port: 445, verdict: 'listening', risk: 'danger' }),
    port({ port: 5985, verdict: 'listening', risk: '' }),
    port({ port: 443, verdict: 'nat', risk: 'public', nat_open: true }),
    port({ port: 6379, verdict: 'danger', risk: 'danger' }),
  ]
  const g = groupPorts(ports)
  assert.deepEqual(g.inside.map((p) => p.port), [3389, 445, 5985])
  assert.deepEqual(g.check.map((p) => p.port), [443])
  assert.deepEqual(exposureFilters(groupCounts(ports)), ['all', 'danger', 'check', 'expected', 'inside'])
  // «Все» - без «Только слушает»: не подтвержденное снаружи в «Что видно из интернета» не смешивается (рабочая панель, 14.12)
  assert.ok(filterPorts(ports, 'all').every((p) => p.verdict !== 'listening'))
  assert.deepEqual(filterPorts(ports, 'inside').map((p) => p.port).sort(), [3389, 445, 5985].sort())
  // правила пускают всех, но это не «доступно из интернета»
  assert.ok(!isReachable(ports[0], 'host') && reachableCount(ports, 'host') === 0)
  assert.equal(openCount(ports), 1) // только подтвержденное: 6379
  assert.ok(unconfirmed(ports[3]) && !unconfirmed(ports[4]))
  assert.deepEqual(sortPorts(ports).map((p) => p.port), [6379, 443, 445, 3389, 5985])
  // совет по настройке - для опасных и спорных служб и для «проброс?»; не «Нужен снаружи»
  assert.ok(canClose(ports[0]) && canClose(ports[3]) && !canClose(ports[2]))
  assert.ok(!canMark(ports[0]))
  assert.equal(natScanIp({ scan_foreign: true, place: 'nat', nat_ip: '203.0.113.4' }), '203.0.113.4')
  assert.equal(natScanIp({ scan_foreign: false, place: 'nat', nat_ip: '203.0.113.4' }), '')
  assert.equal(natScanIp(null), '')
})

test('Windows: firewall commands in PowerShell, not ufw', () => {
  const smb = closeHelp(port({ origin: 'process', port: 445, name: 'SMB', kind: 'files', verdict: 'danger' }), 'windows')
  assert.equal(smb.way, 'windows')
  const all = smb.commands.join('\n')
  assert.ok(!all.includes('ufw') && !all.includes('sudo'))
  assert.ok(smb.commands[0].startsWith('Get-NetFirewallPortFilter -Protocol TCP | Where-Object LocalPort -eq 445'))
  assert.ok(smb.commands[0].endsWith('| Format-Table Name, DisplayName, Profile'))
  assert.equal(smb.commands[1],
    "New-NetFirewallRule -DisplayName 'Block TCP 445' -Direction Inbound -Protocol TCP -LocalPort 445 -Action Block")
  // RDP не блокируется целиком (отрежет администратора): разрешающие правила сужаются до своей подсети
  const rdp = closeHelp(port({ origin: 'process', port: 3389, kind: 'remote', verdict: 'danger' }), 'windows')
  assert.ok(rdp.restrict && rdp.commands[1].endsWith('| Set-NetFirewallRule -RemoteAddress LocalSubnet'))
  // не подтвержденное снаружи - тоже сужение, а не блок: внутри сети служба нужна
  const inside = closeHelp(port({ port: 135, verdict: 'listening', risk: 'danger' }), 'windows')
  assert.ok(inside.restrict && !inside.commands.join(' ').includes('-Action Block'))
  const zbx = closeHelp(port({ port: 10050, kind: 'monitoring', proto: 'udp' }), 'windows')
  assert.ok(zbx.monitoring && zbx.commands[1].endsWith('-RemoteAddress MONITORING_IP'))
  assert.ok(zbx.commands[0].includes('-Protocol UDP'))
  // Linux и неизвестная ОС - ufw, как раньше
  for (const os of ['linux', '', undefined]) {
    assert.deepEqual(closeHelp(port({ origin: 'process', port: 445 }), os).commands,
      ['sudo ufw delete allow 445/tcp', 'sudo ufw deny 445/tcp'])
  }
})

test('mark and close actions follow the verdict', () => {
  assert.ok(canMark(port({ verdict: 'danger' })) && canMark(port({ verdict: 'unusual' })))
  // a finding from the scan is accepted as a risk in its task, not marked here
  assert.ok(!canMark(port({ verdict: 'extra' })) && !canMark(port({ verdict: 'expected' })))
  assert.ok(canMark(port({ verdict: 'expected', wanted: true })))
  assert.ok(canClose(port({ verdict: 'extra' })) && canClose(port({ verdict: 'danger' })))
  assert.ok(!canClose(port({ verdict: 'expected' })) && !canClose(port({ verdict: 'closed' })))
  assert.ok(!canClose(port({ verdict: 'expected', wanted: true })))
})

test('a Docker port is closed by publishing it on 127.0.0.1, not with ufw', () => {
  const h = closeHelp(port({ origin: 'docker', port: 49100, container_port: 5432, container: 'db' }))
  assert.equal(h.way, 'docker')
  assert.equal(h.config, 'ports:\n  - "127.0.0.1:49100:5432"')
  assert.ok(!h.commands.join(' ').includes('ufw'))
  const udp = closeHelp(port({ origin: 'docker', port: 51820, proto: 'udp' }))
  assert.equal(udp.config, 'ports:\n  - "127.0.0.1:51820:51820/udp"')
})

test('a service gets a bind setting and firewall commands', () => {
  const pg = closeHelp(port({ origin: 'process', port: 5432, name: 'PostgreSQL', kind: 'db' }))
  assert.equal(pg.way, 'service')
  assert.equal(pg.config, "listen_addresses = 'localhost'")
  assert.deepEqual(pg.commands, ['sudo ufw delete allow 5432/tcp', 'sudo ufw deny 5432/tcp'])
  const zbx = closeHelp(port({ origin: 'process', port: 10050, name: 'Zabbix agent', kind: 'monitoring' }))
  assert.ok(zbx.monitoring && zbx.commands[0] === 'sudo ufw allow from MONITORING_IP to any port 10050 proto tcp')
  const sock = closeHelp(port({ origin: 'systemd', port: 2221, unit: 'ssh.socket' }))
  assert.equal(sock.way, 'socket')
  assert.equal(sock.file, 'sudo systemctl edit ssh.socket')
  assert.ok(sock.config.endsWith('ListenStream=127.0.0.1:2221'))
  // a unit name from the server is not pasted into a command as is
  assert.equal(closeHelp(port({ origin: 'systemd', unit: 'x; rm -rf /' })).file, 'sudo systemctl edit NAME.socket')
})

test('table rows: dangerous first, then review, expected, closed; by port inside a group', () => {
  const ports = [
    port({ port: 2221, verdict: 'expected' }), port({ port: 10050, verdict: 'unusual' }), port({ port: 3128, verdict: 'closed' }),
    port({ port: 6432, verdict: 'danger' }), port({ port: 443, verdict: 'issues' }), port({ port: 48080, verdict: 'extra' }),
    port({ port: 51820, verdict: 'accepted' }), port({ port: 443, verdict: 'issues', ip: '192.0.2.20' }),
  ]
  assert.deepEqual(sortPorts(ports).map((p) => `${p.port}${p.ip ? '@' + p.ip : ''}`),
    ['6432', '48080', '443', '443@192.0.2.20', '10050', '2221', '51820', '3128'])
  // the input stays as it was
  assert.equal(ports[0].port, 2221)
})

test('filter keeps one group, "all" keeps everything', () => {
  const ports = ['extra', 'danger', 'issues', 'unusual', 'accepted', 'expected', 'closed']
    .map((verdict, i) => port({ port: 1000 + i, verdict }))
  assert.equal(filterPorts(ports, 'all').length, 7)
  assert.deepEqual(filterPorts(ports, 'danger').map((p) => p.verdict), ['extra', 'danger'])
  assert.deepEqual(filterPorts(ports, 'check').map((p) => p.verdict), ['issues', 'unusual'])
  assert.deepEqual(filterPorts(ports, 'expected').map((p) => p.verdict), ['accepted', 'expected'])
  assert.deepEqual(filterPorts(ports, 'closed').map((p) => p.verdict), ['closed'])
  // the "Closed" pill only when such ports exist
  assert.deepEqual(exposureFilters(groupCounts(ports)), ['all', 'danger', 'check', 'expected', 'closed'])
  assert.deepEqual(exposureFilters(groupCounts(ports.slice(0, 6))), ['all', 'danger', 'check', 'expected'])
})

test('selected row: the picked one if listed, else the first dangerous, else the first', () => {
  const rows = sortPorts([port({ port: 443, verdict: 'issues' }), port({ port: 6432, verdict: 'danger' }),
    port({ port: 2221, verdict: 'expected' })])
  assert.equal(pickPort(rows, null).port, 6432)
  assert.equal(pickPort(rows, portKey(rows[2])).port, 2221)
  // a row that left the list (filter, mark) falls back to the default
  assert.equal(pickPort(rows, '|tcp|9999').port, 6432)
  const quiet = sortPorts([port({ port: 8443, verdict: 'expected' }), port({ port: 443, verdict: 'unusual' })])
  assert.equal(pickPort(quiet, null).port, 443)
  assert.equal(pickPort([], null), null)
  assert.notEqual(portKey(port({ ip: '192.0.2.10' })), portKey(port({ ip: '192.0.2.11' })))
})

test('outside state: from the API, or open for a scan-only port of an old response', () => {
  assert.equal(outsideState(port({ outside: 'unscanned', origin: 'docker' }), 'scan'), 'unscanned')
  assert.equal(outsideState(port({ outside: undefined, verdict: 'extra' }), 'scan'), 'open')
  assert.equal(outsideState(port({ outside: undefined, verdict: 'closed' }), 'scan'), 'closed')
  assert.equal(outsideState(port({ outside: '' }), 'host'), '')
  assert.equal(outsideState(port({ outside: '', origin: 'process' }), 'scan'), '')
})

test('firewall result: reachable means open to all or Docker bypassing ufw, else the scan', () => {
  const ports = [
    port({ port: 22, reach: 'allowlist', outside: 'open', scan_note: 'allowlisted', verdict: 'limited' }),
    port({ port: 443, reach: 'open', outside: 'open', verdict: 'expected' }),
    port({ port: 5432, reach: 'docker_bypass', outside: 'unscanned', verdict: 'danger' }),
    port({ port: 8443, reach: 'filtered', outside: 'closed', scan_note: 'upstream', verdict: 'closed' }),
    port({ port: 9000, reach: 'unknown', outside: 'open', verdict: 'unusual' }),
    // old agent: by the scan, as before
    port({ port: 6379, outside: 'open', verdict: 'danger' }),
    port({ port: 10050, outside: 'unscanned', verdict: 'unusual' }),
  ]
  assert.deepEqual(ports.filter((p) => isReachable(p, 'scan')).map((p) => p.port), [443, 5432, 6379])
  assert.equal(reachableCount(ports, 'scan'), 3)
  // without a scan the firewall result still counts
  assert.equal(reachableCount(ports.slice(0, 5), 'host'), 2)
  // only ports without a firewall result wait for a scan
  assert.equal(unscannedCount(ports), 1)
})

test('allowlisted and firewalled ports go to "Closed", the scan is shown beside', () => {
  const limited = port({ reach: 'allowlist', verdict: 'limited', allow: ['198.51.100.7', '203.0.113.0/28'], allow_more: 3,
    outside: 'open', scan_note: 'allowlisted' })
  assert.equal(groupCounts([limited]).closed, 1)
  assert.deepEqual(filterPorts([limited, port({ verdict: 'closed', reach: 'filtered' })], 'closed').length, 2)
  assert.ok(!canClose(limited) && !canMark(limited))
  assert.equal(allowTotal(limited), 5)
  assert.equal(scanBeside(limited, 'scan'), 'open')
  assert.equal(scanBeside(port({ reach: 'open', outside: 'unscanned' }), 'scan'), '')
  // no firewall result: the scan is the main value, nothing beside it
  assert.equal(scanBeside(port({ outside: 'open' }), 'scan'), '')
})

test('scan summary labels: port, service, product; hidden version and CDN are flagged', () => {
  const svc = (over) => ({ ip: '192.0.2.73', port: 80, service: 'http', product: '', version: '', version_hidden: false,
    cdn: '', ...over })
  const scan = { kind: 'external', profile: 'deep', at: null, checked: 65535, complete: true, open: 3, more: 0,
    services: [svc({}), svc({ port: 443, service: 'https', product: 'nginx', version_hidden: true, cdn: 'Cloudflare' }),
      svc({ port: 8080, service: '', product: 'nginx', version: '1.25.3' })] }
  assert.deepEqual(scanServiceLabels(scan), [
    { text: '80 http', hidden: false, cdn: '' },
    { text: '443 https · nginx', hidden: true, cdn: 'Cloudflare' },
    { text: '8080 ? · nginx 1.25.3', hidden: false, cdn: '' },
  ])
  assert.equal(scanIps(scan), 1)
  assert.equal(scanServiceLabels(scan, true)[0].text, '192.0.2.73:80 http')
})
