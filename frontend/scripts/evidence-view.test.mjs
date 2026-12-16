// Tests for "What was found" lines of a task (src/pages/assets/evidenceView.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { evidenceLine, evidenceLines, portOf } from '../src/pages/assets/evidenceView.ts'

const t = (s, p = {}) => s.replace(/\{(\w+)\}/g, (_, k) => (k in p ? String(p[k]) : `{${k}}`))
const ev = (kind, extra = {}) => ({
  kind, where: '192.0.2.10:443', name: '', value: '', fix: '', cves: [], total: 0, items: [], text: '', likely: false, ...extra,
})

test('header shows the name and the disclosed version', () => {
  const got = evidenceLine(ev('header', { where: 'http://example.invalid:80', name: 'Server', value: 'nginx/1.18.0' }), t)
  assert.deepEqual(got, { where: 'http://example.invalid:80', what: 'заголовок Server: nginx/1.18.0', action: '' })
})

test('service shows product, version, top CVEs, the fix and what to do', () => {
  const got = evidenceLine(ev('service', {
    where: '192.0.2.10:80', name: 'nginx', value: '1.18.0', fix: '1.20.1', cves: ['CVE-2021-23017', 'CVE-2025-0001'], total: 3,
  }), t)
  assert.equal(got.what, 'nginx 1.18.0 · CVE (3): CVE-2021-23017, CVE-2025-0001 +1 · исправлено в 1.20.1')
  assert.equal(got.action, 'обновите nginx с 1.18.0 до 1.20.1 или закройте порт 80 от интернета')
  const nofix = evidenceLine(ev('service', { where: '192.0.2.10:8080', name: 'Jetty', value: '9.4.1', cves: ['CVE-2025-0002'], total: 1 }), t)
  assert.match(nofix.action, /до версии с исправлением из бюллетеня или закройте порт 8080/)
  const hidden = evidenceLine(ev('service', { name: 'nginx', likely: true, cves: ['CVE-2025-0003'], total: 1 }), t)
  assert.match(hidden.what, /^nginx \(версия скрыта\)/)
  assert.match(hidden.action, /^проверьте установленную версию nginx/)
  // версия скрыта, последняя известная не подтверждена: не «обновите с ... до ...», а проверка на сервере
  const known = evidenceLine(ev('service', { name: 'nginx', value: '1.24.0', fix: '1.30.9', seen: '2026-12-14', cves: ['CVE-2025-0004'], total: 1 }), t)
  assert.match(known.what, /^nginx 1\.24\.0 \(версия скрыта, последняя известная от 2026-12-14, не подтверждена\)/)
  assert.match(known.action, /^проверьте установленную версию nginx/)
})

test('ciphers list the weak suites and keep the testssl text', () => {
  const got = evidenceLine(ev('ciphers', { items: ['ECDHE-RSA-AES128-SHA', 'AES256-SHA'], text: 'LUCKY13: potentially vulnerable' }), t)
  assert.equal(got.what, 'слабые наборы шифров (2): ECDHE-RSA-AES128-SHA, AES256-SHA · LUCKY13: potentially vulnerable')
})

test('missing header, plain text, bare place and repeats', () => {
  assert.equal(evidenceLine(ev('missing', { name: 'Content-Security-Policy' }), t).what, 'нет заголовка Content-Security-Policy')
  // data stays text: markup is not interpreted here (React escapes it)
  assert.equal(evidenceLine(ev('text', { text: '<b>x</b>   y' }), t).what, '<b>x</b> y')
  assert.equal(evidenceLine(ev('place'), t).what, '')
  const twice = [ev('missing', { name: 'X' }), ev('missing', { name: 'X' })]
  assert.equal(evidenceLines(twice, t).length, 1)
  assert.deepEqual(evidenceLines(undefined, t), [])
  assert.equal(portOf('192.0.2.10:443'), '443')
})

test('lib shows the library, CVEs, the fix and the file, and says to upgrade it (not to close the port)', () => {
  const got = evidenceLine(ev('lib', {
    name: 'jquery', value: '3.4.1', fix: '3.5.0', cves: ['CVE-2020-11022', 'CVE-2020-11023'], total: 2,
    text: 'https://example.invalid/js/jquery.min.js',
  }), t)
  assert.equal(got.what, 'jquery 3.4.1 · CVE (2): CVE-2020-11022, CVE-2020-11023 · исправлено в 3.5.0 · файл https://example.invalid/js/jquery.min.js')
  assert.equal(got.action, 'обновите jquery с 3.4.1 до 3.5.0 или новее')
  const nofix = evidenceLine(ev('lib', { name: 'lodash', value: '4.17.15', cves: ['GHSA-p6mc-m468-83gw'], total: 1 }), t)
  assert.equal(nofix.action, 'обновите lodash до версии с исправлением из бюллетеня')
})
