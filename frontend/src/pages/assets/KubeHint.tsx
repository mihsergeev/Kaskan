// Подсказка в карточке сервера, который оказался узлом Kubernetes (агент видит k0s, k3s, rke2,
// microk8s, kubeadm или kubelet). Агент только отмечает это и в кластер не ходит; подключить
// кластер можно помощником в кластере: кнопка создает объект «Кластер» и открывает окно помощника.
import { useState } from 'react'
import { createAsset, type Asset } from '../../api'
import { useElevation } from '../../elevation'
import { errorText } from '../../errors'
import { useI18n } from '../../i18n'
import { IconChip } from '../../icons'
import { clusterAssetName, clusterPushHash, clusterTarget, distroLabel, kubeDistro } from './clusterPush'

export function KubeHint({ asset, distro, isAdmin }: { asset: Asset; distro: string | undefined; isAdmin: boolean }) {
  const { t } = useI18n()
  const { run } = useElevation()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const d = kubeDistro(distro)
  if (!d) return null

  async function connect() {
    if (!d) return
    setBusy(true)
    setError(null)
    try {
      const created = await run(() => createAsset({
        name: clusterAssetName(asset.name, d), kind: 'cluster', target: clusterTarget(asset.target, d),
        criticality: asset.criticality, tags: [], owner: asset.owner, notes: '', group_id: asset.group_id ?? null,
      }))
      window.location.hash = clusterPushHash(created.id)
    } catch (err) {
      // объект «Кластер» с этим адресом уже есть: открываем его
      const existing = (err as { existingAssetId?: number }).existingAssetId
      if (existing) window.location.hash = clusterPushHash(existing)
      else setError(errorText(err, t))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="agent-banner agent-banner-soft" role="status">
      <IconChip name="container" tone="info" />
      <div className="agent-banner-body">
        <strong>{t('На сервере Kubernetes ({distro}).', { distro: distroLabel(d) })}</strong>{' '}
        <span className="muted">{t('Агент только заметил это и в кластер не ходит. Подключите кластер помощником: поды, RBAC и сетевые политики придут в панель сами, внутрь кластера ничего открывать не нужно.')}</span>
        {!isAdmin && <span className="muted small agent-banner-note">{t('Подключает администратор.')}</span>}
        {error && <span role="alert" className="form-error small agent-banner-note">{error}</span>}
      </div>
      {isAdmin && (
        <div className="actions agent-banner-actions">
          <button type="button" className="ghost small-btn" disabled={busy} onClick={() => void connect()}>{t('Подключить кластер')}</button>
        </div>
      )}
    </div>
  )
}
