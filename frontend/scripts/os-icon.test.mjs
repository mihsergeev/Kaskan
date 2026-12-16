// Tests for the OS icon choice (src/osIcon.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OS_ICONS, osIconKey } from '../src/osIcon.ts'

test('os-release IDs map to their own icons', () => {
  const cases = {
    ubuntu: 'ubuntu', debian: 'debian', centos: 'centos', rhel: 'rhel', rocky: 'rocky', almalinux: 'alma',
    fedora: 'fedora', alpine: 'alpine', amzn: 'amzn', 'opensuse-leap': 'opensuse', sles: 'opensuse',
    arch: 'arch', windows: 'windows',
  }
  for (const [id, key] of Object.entries(cases)) assert.equal(osIconKey(id, ''), key, id)
  assert.equal(osIconKey(' Ubuntu ', null), 'ubuntu')
})

test('the name is used when the ID is missing or unknown', () => {
  assert.equal(osIconKey('', 'Ubuntu 26.04.1 LTS'), 'ubuntu')
  assert.equal(osIconKey(undefined, 'Rocky Linux 9.6 (Blue Onyx)'), 'rocky')
  assert.equal(osIconKey('', 'CentOS Stream 9'), 'centos')
  assert.equal(osIconKey('', 'Red Hat Enterprise Linux 9.6 (Plow)'), 'rhel')
  assert.equal(osIconKey('', 'AlmaLinux 9.6'), 'alma')
  assert.equal(osIconKey('', 'Amazon Linux 2023'), 'amzn')
  assert.equal(osIconKey('', 'Windows Server 2025'), 'windows')
  assert.equal(osIconKey('', 'Arch Linux'), 'arch')
})

test('other systems get the neutral linux icon, nothing known gives no icon', () => {
  assert.equal(osIconKey('ol', 'Oracle Linux Server 9.6'), 'linux')
  assert.equal(osIconKey('gentoo', ''), 'linux')
  // a word that only contains "arch" is not Arch Linux
  assert.equal(osIconKey('', 'Search Appliance 1.0'), 'linux')
  assert.equal(osIconKey('', ''), null)
  assert.equal(osIconKey(null, undefined), null)
  // prototype keys are not IDs
  assert.equal(osIconKey('constructor', ''), 'linux')
})

test('every icon has a title and a 24x24 path', () => {
  for (const [key, icon] of Object.entries(OS_ICONS)) {
    assert.ok(icon.title, key)
    assert.match(icon.path, /^[Mm][\d.\-, A-Za-z]+$/, key)
  }
})
