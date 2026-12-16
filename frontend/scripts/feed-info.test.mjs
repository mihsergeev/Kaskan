// Tests for the vulnerability feeds page captions (src/pages/settings/feedInfo.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { feedDataLine, fmtBytes, fmtDuration, fmtTotal, fmtWhen } from '../src/pages/settings/feedInfo.ts'

const t = (s, p = {}) => s.replace(/\{(\w+)\}/g, (_, k) => (k in p ? String(p[k]) : `{${k}}`))
const NOW = new Date(2026, 10, 25, 23, 0)
// local wall-clock time as an ISO string: the page formats in the viewer's time zone
const local = (...parts) => new Date(...parts).toISOString()

test('dates: day and time, day only, another year', () => {
  assert.equal(fmtWhen(local(2026, 10, 25, 18, 30), 'ru', NOW), '25.11 18:30')
  assert.equal(fmtWhen(local(2026, 10, 25, 18, 30), 'en', NOW), '25/11 18:30')
  // a source day (KEV, EPSS) is not shifted by the time zone
  assert.equal(fmtWhen('2026-11-25', 'ru', NOW), '25.11')
  assert.equal(fmtWhen('2025-12-31', 'ru', NOW), '31.12.2025')
  assert.equal(fmtWhen(local(2025, 11, 31, 9, 5), 'ru', NOW), '31.12.2025 09:05')
  assert.equal(fmtWhen('', 'ru', NOW), '')
  assert.equal(fmtWhen(null, 'ru', NOW), '')
  assert.equal(fmtWhen('garbage', 'ru', NOW), '')
})

test('data line per source kind', () => {
  const line = (name, data_date, version) => feedDataLine({ name, data_date, version }, 'ru', t, NOW)
  assert.equal(line('cvelist', local(2026, 10, 25, 18, 30), ''), 'данные на 25.11 18:30')
  assert.equal(line('kev', '2026-11-25', ''), 'данные на 25.11')
  assert.equal(line('epss', '2026-11-25', 'v2026.06.15'), 'модель v2026.06.15, оценки на 25.11')
  assert.equal(line('epss', '', 'v2026.06.15'), 'модель v2026.06.15')
  assert.equal(line('nuclei_templates', '', '10.5.2'), 'версия 10.5.2')
  assert.equal(line('grype_db', '2026-11-25', 'v6.0.2'), 'версия v6.0.2, данные на 25.11')
  // OSV before its first run, or a cursor the backend could not parse
  assert.equal(line('osv', '', ''), '')
  // an older backend without the fields
  assert.equal(feedDataLine({ name: 'nvd' }, 'ru', t, NOW), '')
})

test('run duration', () => {
  assert.equal(fmtDuration(400, t), 'быстрее 1 с')
  assert.equal(fmtDuration(1200, t), 'за 1 с')
  assert.equal(fmtDuration(83_000, t), 'за 1 мин 23 с')
  assert.equal(fmtDuration(120_000, t), 'за 2 мин')
  assert.equal(fmtDuration(2 * 3600_000 + 5 * 60_000, t), 'за 2 ч 5 мин')
})

test('total: records, database size, unknown', () => {
  assert.equal(fmtTotal({ total: 412861, total_bytes: false }, 'ru', t), (412861).toLocaleString('ru-RU'))
  assert.equal(fmtTotal({ total: 1796, total_bytes: false }, 'en', t), '1,796')
  assert.equal(fmtTotal({ total: null, total_bytes: false }, 'ru', t), '—')
  assert.equal(fmtTotal({ total: undefined, total_bytes: true }, 'ru', t), '—')
  assert.equal(fmtTotal({ total: 1.7 * 2 ** 30, total_bytes: true }, 'ru', t), '1,7 ГБ')
  // the unit comes from t(), the decimal separator from the locale
  assert.equal(fmtBytes(1.7 * 2 ** 30, 'en', t), '1.7 ГБ')
  assert.equal(fmtBytes(340 * 2 ** 20, 'ru', t), '340 МБ')
  assert.equal(fmtBytes(2048, 'ru', t), '2 КБ')
  assert.equal(fmtBytes(12, 'ru', t), '12 Б')
})
