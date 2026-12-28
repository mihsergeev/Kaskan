// Tests for the "Overdue" tile of the Overview (src/pages/overdueTile.ts): the same number as the hero headline.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { overdueSplit } from '../src/pages/overdueTile.ts'

test('tile shows the hero total and splits it into packages and scans', () => {
  assert.deepEqual(overdueSplit(123, 53), { value: 123, packages: 53, scans: 70 })
})

test('only packages or only scans', () => {
  assert.deepEqual(overdueSplit(53, 53), { value: 53, packages: 53, scans: 0 })
  assert.deepEqual(overdueSplit(7, 0), { value: 7, packages: 0, scans: 7 })
  assert.deepEqual(overdueSplit(0, 0), { value: 0, packages: 0, scans: 0 })
})

test('report preview not loaded yet: package count as before', () => {
  assert.deepEqual(overdueSplit(null, 53), { value: 53, packages: 53, scans: 0 })
  assert.deepEqual(overdueSplit(undefined, null), { value: null, packages: 0, scans: 0 })
})

test('summary read later than the report: never less than the packages', () => {
  assert.deepEqual(overdueSplit(50, 53), { value: 53, packages: 53, scans: 0 })
})
