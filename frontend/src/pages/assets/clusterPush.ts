// Помощник в кластере (push): команды и ссылки для окна подключения кластера и подсказки
// в карточке сервера, который оказался узлом Kubernetes. Сам манифест собирает бэкенд
// (backend/app/k8s_push.py), здесь только имя файла, команды для него и адрес кластера.

/** Дистрибутивы, которые узнает агент сервера (collector/host.go detectKubernetes). */
export const KUBE_DISTROS = ['k0s', 'k3s', 'rke2', 'microk8s', 'kubeadm', 'kubelet'] as const
export type KubeDistro = (typeof KUBE_DISTROS)[number]

/** Дистрибутив из отчета сервера; неизвестное значение - null (отчет - недоверенный ввод). */
export function kubeDistro(value: unknown): KubeDistro | null {
  return typeof value === 'string' && (KUBE_DISTROS as readonly string[]).includes(value) ? value as KubeDistro : null
}

/** Название дистрибутива для текста: kubelet без следов дистрибутива - просто Kubernetes. */
export function distroLabel(d: KubeDistro): string {
  return d === 'kubelet' ? 'Kubernetes' : d === 'kubeadm' ? 'kubeadm' : d
}

/** Порт API сервера по умолчанию: у microk8s 16443, у остальных 6443. */
export function apiPort(d: KubeDistro | null): number {
  return d === 'microk8s' ? 16443 : 6443
}

/** Цель нового объекта «Кластер» по адресу сервера: https://host:port (IPv6 - в скобках). */
export function clusterTarget(serverTarget: string, d: KubeDistro | null): string {
  let host = serverTarget.trim().replace(/^[a-z]+:\/\//i, '').replace(/\/.*$/, '')
  if (host.startsWith('[')) host = host.slice(1, host.indexOf(']') > 0 ? host.indexOf(']') : undefined)
  else if ((host.match(/:/g) ?? []).length === 1) host = host.slice(0, host.indexOf(':'))
  const bracketed = host.includes(':') ? `[${host}]` : host
  return `https://${bracketed}:${apiPort(d)}`
}

/** Имя нового объекта: «srv-1 (k0s)». */
export function clusterAssetName(serverName: string, d: KubeDistro | null): string {
  const base = serverName.trim() || 'cluster'
  return `${base} (${d ? distroLabel(d) : 'Kubernetes'})`.slice(0, 200)
}

/** Ссылка на вкладку кластера с открытым окном подключения помощника. */
export function clusterPushHash(assetId: number): string {
  return `#/assets/${assetId}/cluster/push`
}

/** Открыто ли окно подключения помощника по адресу страницы. */
export function wantsPushDialog(hash: string): boolean {
  const parts = hash.replace(/^#\/?/, '').split('/')
  return parts[0] === 'assets' && parts[2] === 'cluster' && parts[3] === 'push'
}

/** Имя файла манифеста для «Скачать YAML»: только безопасные символы. */
export function manifestFileName(assetName: string): string {
  const slug = assetName.toLowerCase().replace(/[^a-z0-9.-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 40)
  return `kaskan-agent${slug ? `-${slug}` : ''}.yaml`
}

/** Команда для скачанного файла: kubectl apply -f имя. */
export function applyFileCommand(fileName: string): string {
  return `kubectl apply -f ${fileName}`
}

/** Проверка помощника после apply: под, журнал init-контейнера с итогом проверки подписи, журнал помощника. */
export function checkCommands(): string[] {
  return [
    'kubectl -n kaskan get pods -l app.kubernetes.io/name=kaskan-agent',
    'kubectl -n kaskan logs deploy/kaskan-agent -c fetch',
    'kubectl -n kaskan logs deploy/kaskan-agent -c agent',
  ]
}
