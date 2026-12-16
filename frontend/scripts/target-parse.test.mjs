// Tests for the address field of the asset form (src/pages/assets/targetParse.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { looksLikeName, parseTarget } from '../src/pages/assets/targetParse.ts'

test('a server name typed into the address field is recognised as a name', () => {
  for (const s of ['web-prod-01', 'сервер БД', 'db_primary', ' web-1 ']) {
    assert.equal(parseTarget(s), 'bad', s)
    assert.equal(looksLikeName(s), true, s)
  }
})

test('addresses and garbage are not names', () => {
  for (const s of ['192.0.2.10', 'example.invalid', 'https://portal.example.invalid/', '192.0.2.0/24', '2001:db8::1',
    'api.example.invalid:6443', '', '   ', 'a/b', 'user@host', '-dash-first', 'x'.repeat(129)]) {
    assert.equal(looksLikeName(s), false, s)
  }
})
