// Tests for the cluster helper commands and links (src/pages/assets/clusterPush.ts).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  applyFileCommand, checkCommands, clusterAssetName, clusterPushHash, clusterTarget, distroLabel, kubeDistro,
  manifestFileName, wantsPushDialog,
} from '../src/pages/assets/clusterPush.ts'

test('only known distributions from the server report are trusted', () => {
  assert.equal(kubeDistro('k0s'), 'k0s')
  assert.equal(kubeDistro('microk8s'), 'microk8s')
  for (const bad of ['', 'K0S', 'k0s; rm -rf /', '<b>k3s</b>', null, undefined, 5, {}]) assert.equal(kubeDistro(bad), null)
  assert.equal(distroLabel('kubelet'), 'Kubernetes')
  assert.equal(distroLabel('k3s'), 'k3s')
})

test('the cluster target is the API address of the server', () => {
  assert.equal(clusterTarget('192.0.2.10', 'k0s'), 'https://192.0.2.10:6443')
  assert.equal(clusterTarget('192.0.2.10:2222', 'k3s'), 'https://192.0.2.10:6443')
  assert.equal(clusterTarget('srv-1.example.invalid', 'microk8s'), 'https://srv-1.example.invalid:16443')
  assert.equal(clusterTarget('2001:db8::10', null), 'https://[2001:db8::10]:6443')
  assert.equal(clusterTarget('[2001:db8::10]:22', 'rke2'), 'https://[2001:db8::10]:6443')
  assert.equal(clusterTarget('ssh://192.0.2.11/x', 'kubeadm'), 'https://192.0.2.11:6443')
})

test('names and links', () => {
  assert.equal(clusterAssetName('srv-1', 'k0s'), 'srv-1 (k0s)')
  assert.equal(clusterAssetName('  ', 'kubelet'), 'cluster (Kubernetes)')
  assert.equal(clusterPushHash(42), '#/assets/42/cluster/push')
  assert.ok(wantsPushDialog('#/assets/42/cluster/push'))
  assert.ok(!wantsPushDialog('#/assets/42/cluster'))
  assert.ok(!wantsPushDialog('#/assets/42/settings/push'))
})

test('the downloaded file name and its command are shell-safe', () => {
  assert.equal(manifestFileName('Prod K8s (k0s)'), 'kaskan-agent-prod-k8s-k0s.yaml')
  assert.equal(manifestFileName('кластер'), 'kaskan-agent.yaml')
  const name = manifestFileName('a; rm -rf / $(id) `x`')
  assert.match(name, /^kaskan-agent[a-z0-9.-]*\.yaml$/)
  assert.equal(applyFileCommand(name), `kubectl apply -f ${name}`)
  assert.ok(checkCommands().every((c) => c.startsWith('kubectl -n kaskan ')))
})
