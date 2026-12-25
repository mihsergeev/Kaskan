"""Помощник в кластере (push): манифест для kubectl apply.

Чаще всего панели нельзя ходить в кластер, а кластеру можно ходить к панели. Тогда в
кластере работает маленький помощник: под из одного контейнера с kaskan-agent cluster
читает API своего кластера под ролью только на чтение (те же права, что у учетки панели,
без Secrets и ConfigMaps) и сам отправляет снимок исходящим HTTPS. Внутрь кластера ничего
открывать не нужно.

Образ реестра пока не публикуется, поэтому под стартует на маленьком публичном образе
alpine/openssl, закрепленном по дайджесту: Alpine 3.24 и один пакет openssl 3, около 7 МБ.
В нем есть все, что нужно init-контейнеру и больше ничего: sh, wget с TLS, openssl для
подписи ed25519, sha256sum и gzip. В официальном alpine нет openssl, а в distroless нет
оболочки. Init-контейнер (cluster-boot.sh) скачивает с панели manifest.txt,
manifest.sig и сборку своей архитектуры, проверяет подпись ключами, вшитыми в этот
манифест (ключ из ответа панели не берется), анти-откат по версии и дате выпуска, размер
и SHA-256 и кладет бинарник в emptyDir. Основной контейнер запускает его. Обновление -
перезапуск пода: init-контейнер берет свежую подписанную сборку.

Токен учетки службы смонтирован только в основной контейнер (projected volume), init-
контейнер к API не ходит. Токен установки в Secret годится для первой регистрации в течение
collector_enroll_minutes; после нее он привязан к UID kube-system этого кластера, и под после
перезапуска регистрируется им же заново (app/collector/service.py).
"""

import base64
import re
from importlib import resources

from app.collector import dist as dist_mod
from app.k8s import API_ROLE, READ_RULES, role_yaml

# alpine/openssl 3.5.10 (Alpine 3.25.1, OpenSSL 3.5.10, busybox wget с ssl_client); дайджест индекса
# с amd64 и arm64. Меняется только вместе с проверкой нового образа (sh, wget, openssl, sha256sum, gzip).
BOOT_IMAGE = ("docker.io/alpine/openssl:3.5.10"
              "@sha256:72ac6c059a033219aa3360ed623af5f77e875f03e8ed652c6a122b40c940e272")
NAMESPACE = "kaskan"
NAME = "kaskan-agent"
ROLE = "kaskan-agent-readonly"
UID = 65532
LABELS = "{app.kubernetes.io/name: kaskan-agent, app.kubernetes.io/part-of: kaskan}"
_PLACEHOLDERS = ("@@TRUSTED_KEYS@@", "@@PANEL_KEYS@@", "@@FLOOR_VERSION@@", "@@FLOOR_RELEASED@@")
_SAFE_URL = re.compile(r"^https://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$|^http://(127\.0\.0\.1|localhost|\[::1\]):\d{1,5}$")
_TOKEN = re.compile(r"^kse_[A-Za-z0-9_-]{20,96}$")
_RELEASED = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


class PushError(ValueError):
    pass


def boot_script(release_keys: list[str] | tuple[str, ...], panel_keys: list[str] | tuple[str, ...],
                floor_version: str, floor_released: str) -> str:
    """Скрипт init-контейнера с вшитыми ключами и порогом анти-отката."""
    release = [base64.b64encode(dist_mod.decode_pubkey(k)).decode() for k in release_keys]
    panel = [k for k in (base64.b64encode(dist_mod.decode_pubkey(k)).decode() for k in panel_keys)
             if k not in release]
    if not release and not panel:
        raise PushError("no_pubkey")
    if not dist_mod.valid_version(floor_version) or (floor_released and not _RELEASED.match(floor_released)):
        raise PushError("bad_version")
    text = resources.files("app.collector").joinpath("cluster-boot.sh").read_text("utf-8")
    text = (text.replace("@@TRUSTED_KEYS@@", " ".join(release)).replace("@@PANEL_KEYS@@", " ".join(panel))
            .replace("@@FLOOR_VERSION@@", floor_version).replace("@@FLOOR_RELEASED@@", floor_released))
    if any(p in text for p in _PLACEHOLDERS):
        raise PushError("bad_boot_script")
    return text


def _indent(text: str, n: int) -> str:
    pad = " " * n
    return "".join(pad + line if line.strip() else "\n" for line in text.splitlines(keepends=True))


_SECURITY = """          securityContext:
            allowPrivilegeEscalation: false
            privileged: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            capabilities: {drop: ["ALL"]}
            seccompProfile: {type: RuntimeDefault}
"""


def manifest(panel_url: str, token: str, *, release_keys: list[str] | tuple[str, ...],
             panel_keys: list[str] | tuple[str, ...] = (), floor_version: str, floor_released: str,
             expires: str = "", image: str = BOOT_IMAGE) -> str:
    """YAML для kubectl apply -f -: пространство имен, учетка, роль только на чтение,
    Secret с адресом панели и токеном установки, скрипт init-контейнера и Deployment.
    Все подставляемые значения проверены по белому списку символов: YAML не сломать."""
    url = panel_url.rstrip("/")
    if not _SAFE_URL.match(url):
        raise PushError("bad_panel_url")
    if not _TOKEN.match(token):
        raise PushError("bad_token")
    if not re.fullmatch(r"[A-Za-z0-9./:_@-]{1,300}", image):
        raise PushError("bad_image")
    script = boot_script(release_keys, panel_keys, floor_version, floor_released)
    fps = [dist_mod.fingerprint(dist_mod.decode_pubkey(k)) for k in release_keys]
    extra = [dist_mod.fingerprint(dist_mod.decode_pubkey(k)) for k in panel_keys
             if base64.b64encode(dist_mod.decode_pubkey(k)).decode()
             not in {base64.b64encode(dist_mod.decode_pubkey(r)).decode() for r in release_keys}]
    keys_note = "".join(f"#   {fp} - ключ релиза (сверьте с SECURITY.md)\n" for fp in fps)
    keys_note += "".join(f"#   {fp} - ключ этой панели, его нет среди ключей релиза\n" for fp in extra)
    until = f" до {expires}" if re.fullmatch(r"[0-9TZ:. -]{10,40}", expires or "") else ""
    return f"""# Kaskan: помощник в кластере. Читает API Kubernetes только на чтение (без Secrets
# и ConfigMaps) и сам отправляет снимок в панель {url} исходящим HTTPS.
# Внутрь кластера ничего открывать не нужно. Ничего в кластере не меняет.
# Токен установки в Secret одноразовый: первая регистрация{until}, потом он
# привязан к этому кластеру. Сборку агента init-контейнер берет с панели и проверяет
# по подписи ключами:
{keys_note}# Обновить: {restart_command()}
# Удалить: {uninstall_command()}
apiVersion: v1
kind: Namespace
metadata:
  name: {NAMESPACE}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {NAME}
  namespace: {NAMESPACE}
  labels: {LABELS}
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {ROLE}
  labels: {LABELS}
rules:
{READ_RULES}---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: {ROLE}
  labels: {LABELS}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: {ROLE}
subjects:
  - kind: ServiceAccount
    name: {NAME}
    namespace: {NAMESPACE}
---
apiVersion: v1
kind: Secret
metadata:
  name: {NAME}
  namespace: {NAMESPACE}
  labels: {LABELS}
type: Opaque
stringData:
  panel: "{url}"
  token: "{token}"
  # панель за частным CA: добавьте ключ panel-ca.crt с сертификатом CA (PEM)
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {NAME}-boot
  namespace: {NAMESPACE}
  labels: {LABELS}
data:
  boot.sh: |
{_indent(script, 4)}---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {NAME}
  namespace: {NAMESPACE}
  labels: {LABELS}
spec:
  replicas: 1
  # один под за раз: новый под регистрируется заново, и токен прежнего перестает действовать
  strategy: {{type: Recreate}}
  selector:
    matchLabels: {{app.kubernetes.io/name: {NAME}}}
  template:
    metadata:
      labels: {LABELS}
    spec:
      serviceAccountName: {NAME}
      # токен учетки - только основному контейнеру (том api-token), init-контейнеру он не нужен
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: {UID}
        runAsGroup: {UID}
        fsGroup: {UID}
        seccompProfile: {{type: RuntimeDefault}}
      initContainers:
        - name: fetch
          image: {image}
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "/boot/boot.sh"]
{_SECURITY}          resources:
            requests: {{cpu: 10m, memory: 32Mi}}
            limits: {{cpu: 500m, memory: 128Mi}}
          volumeMounts:
            - {{name: boot, mountPath: /boot, readOnly: true}}
            - {{name: config, mountPath: /etc/kaskan, readOnly: true}}
            - {{name: bin, mountPath: /opt/kaskan}}
            - {{name: tmp, mountPath: /tmp}}
      containers:
        - name: agent
          image: {image}
          imagePullPolicy: IfNotPresent
          command: ["/opt/kaskan/kaskan-agent", "cluster"]
{_SECURITY}          resources:
            requests: {{cpu: 20m, memory: 64Mi}}
            limits: {{cpu: 500m, memory: 256Mi}}
          volumeMounts:
            - {{name: bin, mountPath: /opt/kaskan, readOnly: true}}
            - {{name: config, mountPath: /etc/kaskan, readOnly: true}}
            - {{name: api-token, mountPath: /var/run/secrets/kubernetes.io/serviceaccount, readOnly: true}}
      volumes:
        - name: boot
          configMap: {{name: {NAME}-boot, defaultMode: 365}}  # 0555
        - name: config
          secret: {{secretName: {NAME}, defaultMode: 288}}  # 0440
        - name: bin
          emptyDir: {{sizeLimit: 128Mi}}
        - name: tmp
          emptyDir: {{sizeLimit: 256Mi}}
        - name: api-token
          projected:
            defaultMode: 288
            sources:
              - serviceAccountToken: {{path: token, expirationSeconds: 3600}}
              - configMap: {{name: kube-root-ca.crt, items: [{{key: ca.crt, path: ca.crt}}]}}
"""


def apply_command(yaml_text: str) -> str:
    """Команда для терминала с доступом к кластеру: манифест через stdin."""
    return f"kubectl apply -f - <<'KASKAN'\n{yaml_text}KASKAN"


def role_update_commands() -> dict[str, str]:
    """Обновить роль только на чтение до текущих прав (новые виды в снимке): у помощника (agent) и у
    учетки, под которой панель читает API (api). Меняется только ClusterRole, привязки и поды - нет."""
    return {"agent": apply_command(role_yaml(ROLE, LABELS)), "api": apply_command(role_yaml(API_ROLE))}


def uninstall_command() -> str:
    return (f"kubectl -n {NAMESPACE} delete deployment,secret,configmap,serviceaccount "
            f"-l app.kubernetes.io/name={NAME} && kubectl delete clusterrolebinding,clusterrole {ROLE}")


def restart_command() -> str:
    """Обновление помощника: новый под берет свежую подписанную сборку."""
    return f"kubectl -n {NAMESPACE} rollout restart deployment/{NAME}"
