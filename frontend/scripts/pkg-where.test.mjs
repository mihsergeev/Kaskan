// Tests for "where the package lives" on the Tasks and Packages tabs (src/pages/findings/pkgWhere.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  FILTER_NOWHERE, FILTER_OS, PLACE_KIND_LABEL, filterUpdates, groupWhere, itemsByWhere, placeIcon, shortList, updateApps,
} from '../src/pages/findings/pkgWhere.ts'

const where = (key, app, part = '', path = '', extra = {}) => ({
  kind: 'binary', key, app, part, path, hint: 'app', os_packages: [], containers: [], compose: [], ...extra,
})
const item = (pkg, type, w = []) => ({
  type, package: pkg, installed: '1.0', target: '1.1', vulns: 1, without_fix: 0, kev: 0, priority: 'P2', due_at: null,
  exposed: false, binaries: [], locations: [], command: '', restart: false, where: w,
})

const k0sC = where('k0s', 'k0s', 'containerd', '/var/lib/k0s/bin/containerd', { hint: 'distro' })
const k0sR = where('k0s', 'k0s', 'runc', '/var/lib/k0s/bin/runc', { hint: 'distro' })
const agent = where('kaskan-agent', 'kaskan-agent', '', '/usr/local/libexec/kaskan/kaskan-agent', { hint: 'kaskan' })
const nginx = where('image:nginx:1.25', 'nginx:1.25', '', '', { kind: 'image', hint: '', containers: ['web', 'api'], compose: ['shop'] })

test('icon by place kind, distro first', () => {
  assert.equal(placeIcon('binary', 'distro'), 'cluster')
  assert.equal(placeIcon('image'), 'container')
  assert.equal(placeIcon('binary'), 'cpu')
  assert.equal(placeIcon('project'), 'folder')
  assert.equal(placeIcon('library'), 'package')
  for (const k of ['binary', 'library', 'project', 'image']) assert.ok(PLACE_KIND_LABEL[k], k)
})

test('paths of one application are one line', () => {
  const groups = groupWhere([k0sC, k0sR, agent, k0sC])
  assert.deepEqual(groups.map((g) => [g.key, g.parts, g.paths.length]),
    [['k0s', ['containerd', 'runc'], 2], ['kaskan-agent', [], 1]])
  assert.deepEqual(groupWhere([nginx])[0].containers, ['web', 'api'])
  assert.deepEqual(groupWhere([]), [])
})

test('application filter: apps first by size, then images, OS packages and unknown paths', () => {
  const items = [item('golang.org/x/net', 'go-module', [k0sC, k0sR, agent]), item('golang.org/x/crypto', 'go-module', [k0sR]),
    item('nginx:1.25', 'image', [nginx]), item('openssl', 'deb'), item('left-pad', 'npm')]
  assert.deepEqual(updateApps(items).map((o) => [o.key, o.label, o.kind, o.count]), [
    ['k0s', 'k0s', 'binary', 2], ['kaskan-agent', 'kaskan-agent', 'binary', 1], ['image:nginx:1.25', 'nginx:1.25', 'image', 1],
    [FILTER_OS, '', 'os', 1], [FILTER_NOWHERE, '', 'none', 1]])
  assert.deepEqual(filterUpdates(items, 'k0s').map((i) => i.package), ['golang.org/x/net', 'golang.org/x/crypto'])
  assert.deepEqual(filterUpdates(items, 'kaskan-agent').map((i) => i.package), ['golang.org/x/net'])
  assert.deepEqual(filterUpdates(items, FILTER_OS).map((i) => i.package), ['openssl'])
  assert.deepEqual(filterUpdates(items, FILTER_NOWHERE).map((i) => i.package), ['left-pad'])
  assert.equal(filterUpdates(items, '').length, 5)
})

test('common task rows by place, unknown last', () => {
  const rows = [{ package: 'a', where: [] }, { package: 'b', where: ['k0s (containerd)', 'kaskan-agent'] },
    { package: 'c', where: ['kaskan-agent'] }, { package: 'd', where: ['k0s (containerd)'] }]
  assert.deepEqual(itemsByWhere(rows).map((g) => [g.where, g.items.map((i) => i.package)]),
    [['k0s (containerd)', ['b', 'd']], ['kaskan-agent', ['c']], ['', ['a']]])
})

test('short list with a tail', () => {
  assert.equal(shortList(['a', 'b', 'c', 'd', 'e'], 3), 'a, b, c +2')
  assert.equal(shortList(['a']), 'a')
})
