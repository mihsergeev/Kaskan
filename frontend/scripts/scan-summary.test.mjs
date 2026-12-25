// Tests for the "how it was checked" helpers of the external scan result (src/pages/scans/scanSummary.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  coverageGaps, durationParts, familyName, mailView, nucleiView, productViews, sourceStage, stageTimes, storageHits,
  waybackView, jsapiView, scanLimits,
} from '../src/pages/scans/scanSummary.ts'

const HOSTILE = '<img src=x onerror=alert(1)>'

test('stage times: longest first, sub-second and broken values dropped', () => {
  assert.deepEqual(stageTimes({ ports: 41, 'nuclei http': 300.4, dns: 0, testssl: 41, bad: 'x', neg: -3, inf: Infinity }), [
    { stage: 'nuclei http', seconds: 300 },
    { stage: 'ports', seconds: 41 },
    { stage: 'testssl', seconds: 41 },
  ])
  assert.deepEqual(stageTimes(undefined), [])
  assert.deepEqual(stageTimes([1, 2]), [])
  assert.deepEqual(durationParts(3725), { h: 1, m: 2, s: 5 })
  assert.deepEqual(durationParts(59.6), { h: 0, m: 1, s: 0 })
})

test('coverage gaps follow the stages that ran and name the reason', () => {
  const result = {
    profile: 'standard',
    timings: { dns: 1, 'dns mail': 2, ports: 480, services: 20, bitrix: 3, 'ssh-audit': 4, testssl: 90, 'nuclei http': 2400, 'nuclei network': 5 },
    coverage: ['dns', 'mail', 'mta_sts', 'service', 'http', 'tls_cert', 'ssh'],
    errors: ['ports: time limit 8 min, checked 900 ports on every address', 'testssl 192.0.2.10:443: tool exited 1',
      'nuclei http: timeout', 'nuclei network: timeout'],
  }
  assert.deepEqual(coverageGaps(result), [
    { source: 'ports', reason: 'timeout' },
    { source: 'bitrix', reason: 'partial' },
    { source: 'testssl', reason: 'failed' },
    { source: 'nuclei', reason: 'timeout' },
    { source: 'nuclei_network', reason: 'timeout' },
  ])
  // пассивный профиль политику MTA-STS не запрашивает: ее отсутствие в coverage - не пробел
  assert.deepEqual(coverageGaps({ profile: 'passive', timings: { 'dns mail': 1 }, coverage: ['dns', 'mail'], errors: [] }), [])
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'dns mail': 1 }, coverage: ['dns', 'mail'], errors: [] }),
    [{ source: 'mta_sts', reason: 'partial' }])
  // старый результат без timings: что ожидалось, неизвестно
  assert.deepEqual(coverageGaps({ profile: 'standard', coverage: [], errors: ['nuclei http: timeout'] }), [])
  assert.equal(sourceStage('nuclei_tech'), 'nuclei tech')
  assert.equal(sourceStage('unknown'), undefined)
})

test('nuclei selection: skipped families, totals and full-set reasons', () => {
  const one = nucleiView({ selection: true, reason: '', probes: 9, runs: [
    { targets: 2, skipped: ['grafana', 'wordpress', 'newfamily'], templates: 3100, requests: 1800, total: 1800 },
  ] })
  assert.equal(one.mode, 'selected')
  assert.deepEqual(one.skipped, ['Grafana', 'WordPress', 'newfamily'])
  assert.equal(one.templates, 3100)
  assert.equal(one.requests, 1800)
  assert.equal(one.probes, 9)

  const two = nucleiView({ selection: true, runs: [
    { targets: 1, skipped: ['grafana', 'wordpress'], templates: 3000, requests: 1000 },
    { targets: 3, skipped: ['grafana'], templates: 3400, requests: 2500 },
  ] })
  assert.deepEqual(two.skipped, ['Grafana'])
  assert.equal(two.templates, 3400)
  assert.equal(two.requests, 3500)

  assert.equal(nucleiView({ selection: false, reason: 'deep', runs: [{ targets: 1, skipped: [], templates: 9000 }] }).mode, 'deep')
  assert.equal(nucleiView({ selection: false, reason: 'detection incomplete', runs: [] }).mode, 'incomplete')
  assert.equal(nucleiView({ selection: false, reason: 'something else' }).mode, 'full')
  assert.equal(nucleiView({ selection: true, runs: [] }).templates, undefined)
  assert.equal(nucleiView(undefined), null)
  assert.equal(nucleiView('x'), null)
  assert.equal(familyName('gitlab'), 'GitLab')
})

test('mail view keeps scanned strings as they are and drops wrong types', () => {
  const view = mailView({
    mx: ['mx1.example.invalid', 7, HOSTILE], null_mx: false, spf: 1, spf_lookups: 3,
    dmarc: { policy: 'reject', from: '_dmarc.example.invalid', inherited: true },
    dkim: [{ selector: 'selector1', key: 'rsa 2048' }, { selector: 'old', revoked: true }, { key: 'rsa 1024' }, 'x'],
    mta_sts: { record: true, mode: 'enforce', max_age: 604800 },
    dns_queries: 31, dns_errors: [`${HOSTILE} TXT: SERVFAIL`],
  })
  assert.deepEqual(view.mx, ['mx1.example.invalid', HOSTILE])
  assert.deepEqual(view.dmarc, { policy: 'reject', from: '_dmarc.example.invalid', inherited: true })
  assert.deepEqual(view.dkim.map((k) => [k.selector, k.key, k.revoked]), [['selector1', 'rsa 2048', false], ['old', '', true]])
  assert.deepEqual(view.mtaSts, { mode: 'enforce', maxAge: 604800, policy: '' })
  assert.equal(view.spfLookups, 3)
  assert.equal(view.dnsQueries, 31)
  assert.deepEqual(view.dnsErrors, [`${HOSTILE} TXT: SERVFAIL`])
  // DKIM не проверялся (имя без почты) и проверялся без результата - разные случаи
  assert.equal(mailView({ mx: [] }).dkim, null)
  assert.deepEqual(mailView({ mx: ['mx.example.invalid'], dkim: [] }).dkim, [])
  assert.equal(mailView({ mx: [], dmarc: { policy: 'none' } }).dmarc, null)
  assert.equal(mailView(undefined), null)
})

test('product checks: only found products or incomplete checks', () => {
  const hosts = [
    { ip: '192.0.2.10', open_ports: [
      { port: 443, service: 'https', bitrix: { detected: true, signs: ['cookie BITRIX_SM_*'], checked: false },
        edge: [{ product: 'fortios', name: 'FortiGate', version: '7.2.4', admin: true }, { product: 'x' }, 'bad'] },
      { port: 80, service: 'http', onec: { bases: ['/', `/${HOSTILE}`], checked: true } },
      { port: 'x', service: 'http', bitrix: { detected: true } },
    ] },
    { ip: '192.0.2.11', open_ports: [{ port: 8443, service: 'https', edge: [{ name: 'Exchange Server 2019', version: '' }] }] },
  ]
  const views = productViews({ hosts, bitrix: { ports: 1, requests: 40, complete: false }, onec: { ports: 2, requests: 10, complete: true },
    edge: { ports: 2, requests: 6, complete: true } })
  assert.deepEqual(views.map((v) => [v.source, v.complete, v.hits.length]), [['bitrix', false, 1], ['onec', true, 1], ['edge', true, 3]])
  assert.deepEqual(views[0].hits[0], { where: '192.0.2.10:443', text: [], checked: false })
  assert.deepEqual(views[1].hits[0].text, ['/', `/${HOSTILE}`])
  assert.deepEqual(views[2].hits.map((h) => [h.where, h.text[0], h.admin]), [
    ['192.0.2.10:443', 'FortiGate 7.2.4', true], ['192.0.2.10:443', 'x', false], ['192.0.2.11:8443', 'Exchange Server 2019', false],
  ])
  // ничего не найдено, но проверка неполная - строка есть; полная и пустая - нет
  assert.deepEqual(productViews({ hosts: [], bitrix: { complete: false }, onec: { complete: true } }).map((v) => [v.source, v.hits.length]),
    [['bitrix', 0]])
  assert.deepEqual(productViews({ hosts: 'x' }), [])
})

test('cloud storage: checked buckets as hits, open and missing first, hostile values stay text', () => {
  const hits = storageHits({ complete: true, items: [
    { url: 'https://example-bucket.s3.amazonaws.com/', provider: 'aws', state: 'closed', keys: 0, code: 'AccessDenied' },
    { url: 'https://storage.googleapis.com/example-bucket', provider: 'gcs', state: 'open', keys: 100 },
    { url: 'https://www.example.invalid:9000/media', provider: 'MinIO', state: 'missing' },
    { url: HOSTILE, provider: HOSTILE, state: HOSTILE },
    { url: 5 }, 'x', null,
  ] })
  assert.deepEqual(hits.map((h) => [h.where, h.text, h.state, h.keys]), [
    ['https://storage.googleapis.com/example-bucket', ['Google Cloud Storage'], 'open', 100],
    ['https://www.example.invalid:9000/media', ['MinIO'], 'missing', undefined],
    [HOSTILE, [HOSTILE], 'unknown', undefined],
    ['https://example-bucket.s3.amazonaws.com/', ['Amazon S3'], 'closed', 0],
  ])
  assert.deepEqual(storageHits(undefined), [])
  // раздел есть, если бакеты нашлись или проверка прошла не полностью
  const views = productViews({ hosts: [], storage: { complete: false, items: [] } })
  assert.deepEqual(views, [{ source: 'storage', hits: [], complete: false }])
  assert.deepEqual(productViews({ hosts: [], storage: { complete: true, items: [] } }), [])
  assert.equal(sourceStage('storage'), 'web storage')
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web storage': 3 }, coverage: [], errors: ['web storage: time limit'] }),
    [{ source: 'storage', reason: 'timeout' }])
})

test('api documentation check: inventory rows from the scanner, hostile values stay data', () => {
  const hosts = [{ ip: '192.0.2.12', open_ports: [{ port: 443, service: 'https', apidocs: [
    { kind: 'openapi', path: `/v3/api-docs/${HOSTILE}`, spec: 'openapi', version: '3.0.3', paths: 4, operations: 7, write: 5, noauth: 2 },
    { kind: 'openapi', path: '/openapi.json', spec: 'x', version: '' },
    { kind: 'graphql', path: '/graphql', introspection: true, types: 3, mutations: 11 },
    { kind: 'graphql', path: '/api/graphql', introspection: 'yes', types: -1 },
    { kind: 'actuator', path: '/actuator', endpoints: ['health', 'env', 7, ''] },
    { kind: 'debug', framework: 'django', patterns: 3 },
    { kind: 'debug', framework: 'php' }, { kind: 'openapi' }, { kind: 'x', path: '/x' }, 'bad',
  ] }] }]
  const [view] = productViews({ hosts, apidocs: { ports: 1, requests: 21, complete: true } })
  assert.equal(view.source, 'apidocs')
  assert.equal(view.complete, true)
  assert.deepEqual(view.hits.map((h) => h.api), [
    { kind: 'openapi', path: `/v3/api-docs/${HOSTILE}`, spec: 'openapi', version: '3.0.3', paths: 4, operations: 7, write: 5, noauth: 2 },
    { kind: 'openapi', path: '/openapi.json', spec: 'openapi', version: '', paths: undefined, operations: undefined, write: undefined, noauth: undefined },
    { kind: 'graphql', path: '/graphql', introspection: true, types: 3, mutations: 11 },
    { kind: 'graphql', path: '/api/graphql', introspection: false, types: 0, mutations: 0 },
    { kind: 'actuator', path: '/actuator', endpoints: ['health', 'env'] },
    { kind: 'debug', framework: 'django', patterns: 3 },
  ])
  assert.ok(view.hits.every((h) => h.where === '192.0.2.12:443' && h.checked))
  // ничего не найдено, проверка неполная - строка есть; этап apidocs без источника в coverage - пробел покрытия
  assert.deepEqual(productViews({ hosts: [], apidocs: { complete: false } }).map((v) => [v.source, v.hits.length]), [['apidocs', 0]])
  assert.equal(sourceStage('apidocs'), 'apidocs')
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { apidocs: 3 }, coverage: [], errors: [] }),
    [{ source: 'apidocs', reason: 'partial' }])
})

test('web archive: counts and checked addresses, findings first, hostile values stay text', () => {
  const view = waybackView({
    host: 'www.example.invalid', archived: 1200, rows: 1300, truncated: true, seconds: 41.5, candidates: 25, checked: 25,
    live: 3, js: 4, params: 2, requests: 31, complete: true,
    items: [
      { url: `https://www.example.invalid:443/old-admin/${HOSTILE}`, kind: 'admin', state: 'live', status: 200 },
      { url: 'https://www.example.invalid:443/backup.sql', kind: 'dump', state: 'found', status: 200 },
      { url: 'https://www.example.invalid:443/x', kind: 'shell', state: 'found', status: 200 },
      { url: 42, kind: 'env', state: 'found' },
      'junk',
    ],
  })
  assert.deepEqual(view?.items, [
    { url: 'https://www.example.invalid:443/backup.sql', kind: 'dump', found: true },
    { url: `https://www.example.invalid:443/old-admin/${HOSTILE}`, kind: 'admin', found: false },
  ])
  assert.equal(view?.archived, 1200)
  assert.equal(view?.truncated, true)
  assert.equal(view?.requests, 31)
  assert.equal(view?.error, '')
  assert.equal(view?.origin, '')
  // откуда список: архив, кэш, Common Crawl; чужое значение - пусто, текст сканера - только текст
  const cc = waybackView({ origin: 'commoncrawl', archive_error: `archive answered 504 ${HOSTILE}`, index: 'CC-MAIN-2026-47' })
  assert.deepEqual([cc?.origin, cc?.archiveError, cc?.index], ['commoncrawl', `archive answered 504 ${HOSTILE}`, 'CC-MAIN-2026-47'])
  const cached = waybackView({ origin: 'cache', cached_at: '2026-12-08T10:00:00+00:00' })
  assert.deepEqual([cached?.origin, cached?.cachedAt], ['cache', '2026-12-08T10:00:00+00:00'])
  assert.equal(waybackView({ origin: 'ftp', cached_at: 42 })?.origin, '')
  assert.equal(waybackView({ origin: 'ftp', cached_at: 42 })?.cachedAt, '')
  assert.equal(waybackView(undefined), null)
  assert.equal(waybackView('x'), null)
  const broken = waybackView({ archived: -1, checked: 'many', items: 'x', error: 'archive answered 503', complete: false })
  assert.deepEqual([broken?.archived, broken?.checked, broken?.items, broken?.error, broken?.complete], [0, 0, [], 'archive answered 503', false])
  // этап был, источника нет в coverage: архив не ответил - сбой, не уложился - время
  assert.equal(sourceStage('wayback'), 'web wayback')
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web wayback': 60 }, coverage: [], errors: ['web wayback: archive answered 503'] }),
    [{ source: 'wayback', reason: 'failed' }])
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web wayback': 60 }, coverage: [], errors: ['web wayback: archive time limit'] }),
    [{ source: 'wayback', reason: 'timeout' }])
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web wayback': 60 }, coverage: ['wayback'], errors: [] }), [])
})

test('api paths from the site JavaScript: counts and checked paths, findings first, hostile values stay text', () => {
  const view = jsapiView({
    ports: 1, files: 4, paths: 9, candidates: 9, checked: 3, auth: 1, found: 1, requests: 5, complete: true,
    items: [
      { url: 'https://www.example.invalid:443/api/v1/me', state: 'auth', status: 401 },
      { url: `https://www.example.invalid:443/api/${HOSTILE}`, state: 'empty', status: 200 },
      { url: 'https://www.example.invalid:443/api/v1/users', state: 'found', status: 200 },
      { url: 'https://www.example.invalid:443/api/x', state: 'pwned', status: 200 },
      { url: 7, state: 'found' },
      'junk',
    ],
  })
  assert.deepEqual(view?.items, [
    { url: 'https://www.example.invalid:443/api/v1/users', state: 'found', status: 200 },
    { url: 'https://www.example.invalid:443/api/v1/me', state: 'auth', status: 401 },
    { url: `https://www.example.invalid:443/api/${HOSTILE}`, state: 'empty', status: 200 },
  ])
  assert.deepEqual([view?.files, view?.paths, view?.auth, view?.found, view?.requests, view?.complete], [4, 9, 1, 1, 5, true])
  assert.equal(jsapiView(undefined), null)
  assert.equal(jsapiView([]), null)
  const broken = jsapiView({ files: -1, checked: 'many', items: 'x', complete: 'yes' })
  assert.deepEqual([broken?.files, broken?.checked, broken?.items, broken?.complete], [0, 0, [], false])
  // этап был, источника нет в coverage: сбой этапа - failed, неполный обход - partial
  assert.equal(sourceStage('jsapi'), 'web jsapi')
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web jsapi': 12 }, coverage: [], errors: ['web jsapi: check failed (RuntimeError)'] }),
    [{ source: 'jsapi', reason: 'failed' }])
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web jsapi': 12 }, coverage: [], errors: [] }),
    [{ source: 'jsapi', reason: 'partial' }])
  assert.deepEqual(coverageGaps({ profile: 'standard', timings: { 'web jsapi': 12 }, coverage: ['jsapi'], errors: [] }), [])
})

test('scan limits: web ports only, unroutable addresses, dropped and shortened findings', () => {
  // field names as the scanner writes them (external.py, discovery.py, findings.py)
  assert.equal(scanLimits({ profile: 'standard', errors: [] }), null)
  assert.equal(scanLimits(undefined), null)
  assert.equal(scanLimits({ web_only: 'yes', skipped_ips: 'x', truncated: [], trimmed: 7 }), null)
  assert.deepEqual(scanLimits({ web_only: true }), { webOnly: true, skippedIps: [], dropped: 0, droppedSources: [], trimmed: false })
  const all = scanLimits({
    skipped_ips: ['2001:db8::1', 5, '', HOSTILE], trimmed: 'description',
    truncated: { dropped: 12, sources: ['nuclei', null, 'webcrawl'], why: 'more than 300 findings' },
  })
  assert.deepEqual(all.skippedIps, ['2001:db8::1', HOSTILE])
  assert.equal(all.dropped, 12)
  assert.deepEqual(all.droppedSources, ['nuclei', 'webcrawl'])
  assert.equal(all.trimmed, true)
  assert.equal(scanLimits({ skipped_ips: Array.from({ length: 100 }, (_, i) => `192.0.2.${i}`) }).skippedIps.length, 64)
})
