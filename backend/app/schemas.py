from datetime import UTC, datetime
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.security import MAX_PASSWORD, MIN_PASSWORD

# Срок из запроса: без часового пояса (скрипт, curl) считаем UTC. Иначе сравнение с текущим
# временем в UTC падало TypeError и запрос получал 500.
UtcDatetime = Annotated[datetime, AfterValidator(lambda d: d if d.tzinfo else d.replace(tzinfo=UTC))]

Role = Literal["admin", "operator", "viewer"]
# вид интерфейса (users.ui_mode): только представление, права задает роль
UiMode = Literal["full", "simple"]
USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$"


class LoginIn(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=MAX_PASSWORD)
    otp: str | None = Field(default=None, max_length=12)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: Role
    disabled: bool
    totp_enabled: bool
    created_at: datetime
    last_login_at: datetime | None
    ui_mode: UiMode = "full"


class MeOut(UserOut):
    elevated_until: datetime | None = None
    # адрес, с которого открыта текущая сессия (карточка в меню)
    session_ip: str = ""


class ElevateIn(BaseModel):
    password: str = Field(max_length=MAX_PASSWORD)
    otp: str | None = Field(default=None, max_length=12)


class ElevateOut(BaseModel):
    elevated_until: datetime


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=MAX_PASSWORD)
    new_password: str = Field(min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)
    # при включенной 2FA: код или свежее подтверждение пароля (elevate)
    otp: str | None = Field(default=None, max_length=12)


class TwoFASetupOut(BaseModel):
    secret: str
    otpauth_uri: str


class OtpIn(BaseModel):
    otp: str = Field(max_length=12)


class SessionOut(BaseModel):
    id: int
    ip: str
    user_agent: str
    created_at: datetime
    last_seen_at: datetime
    current: bool


class UserCreateIn(BaseModel):
    username: str = Field(pattern=USERNAME_PATTERN)
    role: Role
    password: str = Field(min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)
    # без значения - вид по умолчанию для новых пользователей (настройка панели)
    ui_mode: UiMode | None = None


class UserUpdateIn(BaseModel):
    role: Role | None = None
    disabled: bool | None = None
    ui_mode: UiMode | None = None


class UiModeIn(BaseModel):
    ui_mode: UiMode


class UserPasswordIn(BaseModel):
    password: str = Field(min_length=MIN_PASSWORD, max_length=MAX_PASSWORD)


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    username: str
    action: str
    target: str
    detail: str
    ip: str


class HealthOut(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    # номер сборки бэкенда (app/buildinfo.py): версия одна на много выкатов, сборка - своя у каждого
    build: str
    db: Literal["ok", "down"]


# ================================================================ этап 1
AssetKind = Literal["site", "host", "network", "cluster"]
Criticality = Literal["critical", "high", "medium", "low"]
Profile = Literal["passive", "standard", "deep"]
JobKind = Literal["discovery", "external"]
JobStatus = Literal["queued", "running", "succeeded", "failed", "cancelled"]
Tag = Annotated[str, Field(pattern=r"^[\w.+-]{1,32}$")]
AssetGroupName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64,
                                                  pattern=r"^[^\x00]+$")]


ShowLevel = Literal["all", "medium", "high", "critical", "pause"]
ShowThreshold = Literal["all", "medium", "high", "critical"]


class ShowValueOut(BaseModel):
    """Свое значение порога показа объекта или группы (app/threshold.py)."""

    level: ShowLevel
    until: datetime | None  # None - бессрочно
    reason: str
    by: str
    at: datetime | None


class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)
    parent_id: int | None = Field(default=None, ge=1, le=2_147_483_647)


class GroupPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    parent_id: int | None = Field(default=None, ge=1, le=2_147_483_647)


class GroupOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    parent_id: int | None
    asset_count: int = 0
    # объектов непосредственно в группе по вкладкам списка: host, site, network, cluster, panel (объект панели)
    kind_counts: dict[str, int] = Field(default_factory=dict)
    # свое значение порога показа (None - наследует от родителя или общий порог)
    show: ShowValueOut | None = None


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: AssetKind
    target: str = Field(min_length=1, max_length=255)
    criticality: Criticality = "medium"
    group_id: int | None = None
    group_name: AssetGroupName | None = None
    tags: list[Tag] = Field(default_factory=list, max_length=20)
    owner: str = Field(default="", max_length=128)
    notes: str = Field(default="", max_length=5000)
    # только админ: цель во внутренней сети и ее можно проверять активно. Объект
    # админа одобрен сразу; флаг сохраняется, только если цель сейчас внутренняя.
    allow_internal: bool = False


class AssetPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    target: str | None = Field(default=None, min_length=1, max_length=255)
    criticality: Criticality | None = None
    group_id: int | None = None
    group_name: AssetGroupName | None = None
    clear_group: bool = False
    tags: list[Tag] | None = Field(default=None, max_length=20)
    owner: str | None = Field(default=None, max_length=128)
    notes: str | None = Field(default=None, max_length=5000)
    # только админ и только вместе со сменой адреса: разрешить внутреннюю сеть для новой цели
    allow_internal: bool | None = None


BULK_ASSETS_MAX = 500


class AssetBulkIn(BaseModel):
    """Массовое действие над объектами. move: group_id=None - «Без группы»."""

    ids: list[Annotated[int, Field(ge=1, le=2**31 - 1)]] = Field(min_length=1, max_length=BULK_ASSETS_MAX)
    action: Literal["delete", "move"]
    group_id: int | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if len(set(self.ids)) != len(self.ids):
            raise ValueError("duplicate ids")
        # перенос без group_id молча увел бы объекты в «Без группы»: null надо передать явно
        if self.action == "move" and "group_id" not in self.model_fields_set:
            raise ValueError("group_id is required for move")
        if self.action == "delete" and self.group_id is not None:
            raise ValueError("group_id is not allowed for delete")
        return self


class AssetBulkOut(BaseModel):
    affected: int


class AssetShowOut(BaseModel):
    """Что показывать по объекту сейчас и откуда это (свое значение, группа или общий порог)."""

    level: ShowLevel
    source: Literal["own", "group", "global"]
    until: datetime | None = None
    reason: str = ""
    by: str = ""
    at: datetime | None = None
    group_id: int | None = None
    group_name: str = ""
    # что действовало бы без своего значения объекта: подпись «по умолчанию» в диалоге
    inherited: ShowLevel = "all"
    inherited_source: Literal["group", "global"] = "global"
    inherited_group_name: str = ""
    inherited_until: datetime | None = None


class ShowIn(BaseModel):
    """Свое значение объекта или группы. until=None - пока не снимут."""

    level: ShowLevel
    until: UtcDatetime | None = None
    reason: str = Field(default="", max_length=500)


class ShowSettingsIO(BaseModel):
    """Общий порог панели. kev - CVE из каталога KEV и горячие видны и ниже порога (не на паузе)."""

    level: ShowThreshold = "all"
    kev: bool = True


class ShowPreviewOut(BaseModel):
    """Сколько открытых находок будет видно на каждом уровне (pause - 0). total - всего открытых."""

    total: int
    levels: dict[str, int]
    # то же без флага kev (только для общего порога: чекбокс в настройках)
    levels_no_kev: dict[str, int] | None = None


class ShowOverrideOut(BaseModel):
    kind: Literal["group", "asset"]
    id: int
    name: str
    level: ShowLevel
    until: datetime | None
    reason: str
    by: str
    at: datetime | None
    asset_kind: str = ""  # объект: site, host, network, cluster
    group_name: str = ""  # объект: его группа
    asset_count: int = 0  # группа: объектов в ней и подгруппах


class CollectorStateOut(BaseModel):
    """Состояние подключения сервера (app/collector/status.py): самое тревожное из действующих."""

    connection_id: int
    mode: str
    code: str
    tone: str
    since: datetime | None = None


class MatchErrorOut(BaseModel):
    """Ошибка одного движка сопоставления: полный текст и суть одной строкой (app/match/health.py)."""

    key: str  # osv, grype, trivy; у образа - «<образ>/<движок>»
    error: str
    short: str


class MatchIssueOut(BaseModel):
    """Неполное сопоставление сервера: движки упали, находки не закрываются автоматически."""

    engines: list[MatchErrorOut] = Field(default_factory=list)
    images: list[MatchErrorOut] = Field(default_factory=list)
    since: datetime | None = None
    images_since: datetime | None = None
    matched_at: datetime | None = None
    retries: int = 0


class WebServiceOut(BaseModel):
    """Кто держит веб-порт сервера (host_snapshots.summary.web): контейнер (имя образа) или процесс."""

    port: int
    name: str = ""
    origin: str = ""  # docker | process | ''


class SiteLinkOut(BaseModel):
    """Связь сайт - сервер (app/site_links.py): другой конец связи и через что работает сайт."""

    id: int
    name: str
    target: str
    via: str = ""  # caddy, nginx, ... - веб-служба сервера на порту сайта
    port: int | None = None
    # у ссылки на сайт: ближайший срок TLS по последнему скану сайта
    tls_not_after: datetime | None = None


class AssetFacts(BaseModel):
    """Что на объекте по уже собранным данным (app/asset_facts.py): бейджи в списке объектов."""

    # активные способы сбора: agent, ssh, once (разовый запуск), api (доступ к API кластера)
    collector: list[str] = Field(default_factory=list)
    collector_state: CollectorStateOut | None = None
    # агент сервера (kind=host, кроме объекта самой панели): active - подключен, pending - токен выдан,
    # агент еще не пришел, none - агента нет; '' - не сервер
    agent: str = ""
    # сборка агента сервера (app/collector/agent_build.py): состояние одной строкой (latest, build,
    # version, unknown, no_timer, disabled, rolled_back; '' - агента на связи нет) и отстал ли он
    agent_update: str = ""
    agent_outdated: bool = False
    containers: int | None = None
    tls_not_after: datetime | None = None
    cert_names: int | None = None
    hosts_up: int | None = None
    pods: int | None = None
    # страна по публичному адресу объекта (app/geoip.py, офлайн): ISO-код или ''
    country: str = ""
    # ОС из последнего снимка сервера: ID из os-release и полное имя
    os_id: str = ""
    os_name: str = ""
    # ядро сервера из последнего снимка
    kernel: str = ""
    # открытые снаружи порты по последнему скану с адресами (None - скана портов не было)
    open_ports: list[int] | None = None
    # сайт: срок регистрации домена (RDAP), новые имена в журналах сертификатов за NEW_NAMES_DAYS
    domain_expires_at: datetime | None = None
    cert_names_new: int | None = None
    # сайт: какие заголовки безопасности отдала главная страница (job_facts.SEC_HEADERS); None - нет данных
    sec_headers: list[str] | None = None
    # кластер: узлы по последнему сбору
    nodes: int | None = None
    # сервер: веб-порты и кто на них
    web: list[WebServiceOut] = Field(default_factory=list)
    # связь сайт - сервер: у сайта - серверы, на которых он работает, у сервера - его сайты
    runs_on: list[SiteLinkOut] = Field(default_factory=list)
    sites: list[SiteLinkOut] = Field(default_factory=list)
    # сервер: последнее сопоставление неполное из-за ошибки движка (ожидание загрузки OSV сюда не входит)
    match_issue: MatchIssueOut | None = None


class AssetVulnOut(BaseModel):
    """Строка объекта: что не видно в findings и packages (app/vuln_overview.asset_counts)."""
    # открытые уязвимости пакетов «на разборе» (нашел один движок из нескольких), входят в свой приоритет
    review: int = 0
    # закрыто решением Ubuntu, VEX или «исправлено поставщиком» (status not_affected)
    vendor_closed: int = 0
    # «к исправлению» (P1, P2, критичные и высокие) 7 дней назад; None - объекта тогда не было
    fix_prev: int | None = None
    # задачи к исправлению (app/fix_tasks.py): то, что делать руками; худший уровень (0 - срочно, 1 - важно),
    # None - задач нет
    tasks: int = 0
    tasks_level: int | None = None


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    kind: AssetKind
    target: str
    criticality: Criticality
    group_id: int | None
    tags: list[str]
    owner: str
    notes: str
    verified_method: str
    verified_at: datetime | None
    created_by: str
    created_at: datetime
    updated_at: datetime
    last_job_at: datetime | None
    # допуск к активным проверкам без DNS: approved - разрешены администратором, rule - ручным
    # правилом, verified - подтверждено владение, none - ждет разрешения (только пассивные)
    scope_hint: Literal["approved", "rule", "verified", "none"] = "none"
    scan_approved: bool = False
    scan_approved_by: str = ""
    scan_approved_at: datetime | None = None
    allow_internal: bool = False
    # активные проверки веб-приложения (DAST): включил админ, кто и когда
    active_tests: bool = False
    active_tests_by: str = ""
    active_tests_at: datetime | None = None
    # цель во внутренней сети без DNS: частный IP или подсеть (имя проверяется при запуске)
    internal: bool = False
    last_job_status: str | None = None
    last_job_kind: str | None = None
    last_job_profile: str | None = None
    # открытые находки по критичности: {"critical": 1, "high": 3, ...} (без уязвимостей пакетов)
    findings: dict[str, int] = Field(default_factory=dict)
    # открытые уязвимости пакетов по приоритетам: {"P1": 2, "P3": 40, ...}
    packages: dict[str, int] = Field(default_factory=dict)
    # порог показа (app/threshold.py): что видно сейчас и откуда; findings и packages его уже учитывают
    show: AssetShowOut | None = None
    # сколько открытых находок скрыто порогом или паузой
    muted_open: int = 0
    # подсказка «к исправлению» в списке объектов (app/vuln_overview.py)
    vuln: AssetVulnOut | None = None
    facts: AssetFacts = Field(default_factory=AssetFacts)
    # системный объект: panel - сама панель (самопроверка, app/selfcheck)
    system: str = ""


class VerifyInfo(BaseModel):
    token: str
    dns_name: str | None
    dns_value: str
    http_urls: list[str]


class ScopeCheckOut(BaseModel):
    profile: Profile
    allowed: bool
    reason: str
    ips: list[str]
    verify: VerifyInfo


class VerifyIn(BaseModel):
    method: Literal["dns", "http"]


class JobIn(BaseModel):
    kind: JobKind = "discovery"
    profile: Profile = "standard"
    # глубокий скан сразу, не дожидаясь ночного окна (только админ); на другие профили не влияет
    run_now: bool = False


class JobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    asset_name: str = ""
    schedule_id: int | None
    kind: str
    profile: str
    status: JobStatus
    requested_by: str
    runner: str
    cancel_requested: bool
    skip_window: bool = False
    progress: int
    message: str
    error: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class JobDetailOut(JobOut):
    targets: dict | None
    result: dict | None


class QueueStateOut(BaseModel):
    paused: bool
    queued: int
    running: int
    # сколько задач сканер выполняет одновременно (настройка панели)
    parallel: int = 1


class ScheduleIn(BaseModel):
    asset_id: int
    kind: JobKind = "discovery"
    profile: Profile = "standard"
    # от 15 минут до 30 дней
    interval_minutes: int = Field(ge=15, le=43200)
    enabled: bool = True


class SchedulePatch(BaseModel):
    profile: Profile | None = None
    interval_minutes: int | None = Field(default=None, ge=15, le=43200)
    enabled: bool | None = None


class ScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    asset_name: str = ""
    kind: str
    profile: str
    interval_minutes: int
    enabled: bool
    next_run_at: datetime
    last_run_at: datetime | None
    last_status: str
    created_by: str


class ScheduleHintItem(BaseModel):
    kind: str
    profile: str
    interval_minutes: int
    # когда будет первый запуск, если применить сейчас
    next_run_at: datetime
    # такое расписание (вид и профиль) у объекта уже есть: второе не создается
    exists: bool = False


class ScheduleHintOut(BaseModel):
    """Предложение внешних проверок по расписанию после первого отчета агента (app/schedule_hint.py)."""

    show: bool
    # почему не показывается: dismissed, has_schedules, no_agent, not_host
    why: str = ""
    # активные проверки разрешены: предлагается и стандартная; иначе - код причины отказа
    active_allowed: bool
    active_reason: str = ""
    # ночное окно (UTC), в котором разбросаны запуски
    window: str
    items: list[ScheduleHintItem]


class ScopeRuleIn(BaseModel):
    kind: Literal["cidr", "domain"]
    value: str = Field(min_length=1, max_length=255)
    note: str = Field(default="", max_length=255)


class ScanApprovalIn(BaseModel):
    # разрешить и внутреннюю сеть; сохраняется, только если цель сейчас внутренняя
    allow_internal: bool = False


class ActiveTestsIn(BaseModel):
    # включить или выключить активные проверки веб-приложения (DAST)
    enabled: bool


TARGET_CHECK_MAX = 200


class TargetCheckItem(BaseModel):
    kind: AssetKind
    target: str = Field(min_length=1, max_length=255)


class TargetCheckIn(BaseModel):
    items: list[TargetCheckItem] = Field(min_length=1, max_length=TARGET_CHECK_MAX)


class TargetCheckResult(BaseModel):
    target: str  # нормализованный адрес или пусто при ошибке
    internal: bool = False  # частный адрес или подсеть, имя - если резолвится в частный адрес
    forbidden: bool = False  # служебный адрес: активные проверки невозможны
    error: str = ""


class TargetCheckOut(BaseModel):
    items: list[TargetCheckResult]


class ScopeRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    value: str
    note: str
    created_by: str
    created_at: datetime


# --- внутренний API сканера ---
RunnerName = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")]


class ClaimIn(BaseModel):
    runner: RunnerName
    # задачи, которые сканер выполняет сейчас (лимит одновременных задач, jobs.claim); старый сканер не шлет
    running: list[int] | None = Field(default=None, max_length=50)


class ProgressIn(BaseModel):
    runner: RunnerName
    progress: int = Field(ge=0, le=100)
    message: str = Field(default="", max_length=255)


class FinishIn(BaseModel):
    runner: RunnerName
    status: Literal["succeeded", "failed", "cancelled"]
    result: dict | None = None
    error: str = Field(default="", max_length=500)


class ScannerErrorIn(BaseModel):
    """Сбой самого сканера для журнала ошибок панели. Пределы - как у записи журнала."""

    runner: RunnerName
    message: str = Field(min_length=1, max_length=2000)
    detail: str = Field(default="", max_length=8000)
    action: str = Field(default="", max_length=200)
    job_id: int | None = Field(default=None, ge=1)


# ================================================================ этап 2
Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "fixed", "accepted", "false_positive", "not_affected"]


class SharedAssetOut(BaseModel):
    """Другой объект с той же находкой общей службы (app/shared_place.py)."""

    id: int
    name: str


class RelatedFindingOut(BaseModel):
    """Та же проблема на другом объекте (app/shared_place.related): place - та же находка того же места
    IP:порт, host - та же CVE на сервере, где работает сайт, site - та же CVE на сайте этого сервера."""

    id: int
    asset_id: int
    asset_name: str
    asset_kind: str
    status: FindingStatus
    severity: Severity
    title: str
    location: str
    why: Literal["place", "host", "site"]


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    asset_name: str = ""
    source: str
    rule_id: str
    title: str
    severity: Severity
    status: FindingStatus
    location: str
    cves: list[str]
    cvss: float | None
    first_seen_at: datetime
    last_seen_at: datetime
    fixed_at: datetime | None
    accepted_until: datetime | None
    priority: str = ""
    due_at: datetime | None = None
    package: str = ""
    package_version: str = ""
    fix_version: str = ""
    engines: list[str] = Field(default_factory=list)
    needs_review: bool = False
    exposed: bool = False
    # скрыта порогом показа или паузой объекта (видна только с ?muted=1)
    muted: bool = False
    # общая служба (app/shared_place.py, только в списке): та же открытая находка того же места IP:порт
    # еще у shared_count объектов, первые по имени - shared_assets; shared_key - общий ключ строк
    # (отпечаток), по нему интерфейс сводит их в одну. 0 и '' - находка только у этого объекта
    shared_key: str = ""
    shared_count: int = 0
    shared_assets: list[SharedAssetOut] = Field(default_factory=list)


class FindingEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    kind: str
    username: str
    note: str
    job_id: int | None


class FindingDetailOut(FindingOut):
    evidence: str
    description: str
    remediation: str
    references: list[str]
    last_job_id: int | None
    status_note: str
    status_by: str
    # основание решения Ubuntu (app/match/ubuntu.py): копии компонента, статус Canonical, бюллетень
    basis: dict | None = None
    # пакет языка: пути его копий из SBOM (у открытой находки с решением Ubuntu - только уязвимые)
    paths: list[str] = Field(default_factory=list)
    # те же копии подробно (app/provenance.py): deb-владелец, целостность пакета, SHA-256 файла,
    # у go-module - сборка бинарника (модуль, ревизия, dirty)
    copies: list[dict] = Field(default_factory=list)
    # смягчение настройкой для CVE Kubernetes без исправления (app/k8s_mitigation.py): справка
    mitigation: dict | None = None
    # решение оператора «исправлено поставщиком» (app/vendor_fix.py): обоснование, ссылка, артефакт,
    # копии компонента с версиями на момент решения, кто и когда
    decision: dict | None = None
    # другие открытые уязвимости того же пакета на объекте (для решения сразу по всем)
    same_package_open: int = 0
    # та же проблема на других объектах (app/shared_place.related)
    related: list[RelatedFindingOut] = Field(default_factory=list)
    events: list[FindingEventOut] = Field(default_factory=list)
    vulns: list["VulnBrief"] = Field(default_factory=list)


class FindingStatusIn(BaseModel):
    status: Literal["open", "accepted", "false_positive"]
    note: str = Field(default="", max_length=1000)
    accepted_until: UtcDatetime | None = None


class VendorFixIn(BaseModel):
    """«Исправлено поставщиком»: обоснование и ссылка и/или артефакт (app/vendor_fix.py)."""

    reason: str = Field(min_length=1, max_length=1000)
    url: str = Field(default="", max_length=500)
    artifact: str = Field(default="", max_length=200)
    # то же решение для других открытых уязвимостей этого пакета на объекте (все CVE python3-jwt)
    same_package: bool = False
    # оператор знает, что файлы deb-пакета копии отличаются от пакета, и решение - о такой копии
    accept_changed: bool = False


class VendorFixOut(BaseModel):
    applied: int
    finding: FindingDetailOut


class FindingSummaryOut(BaseModel):
    open: dict[str, int]
    accepted: int
    false_positive: int
    fixed_30d: int
    not_affected: int = 0  # заявления VEX о компонентах самой панели и решения Ubuntu
    # уязвимости пакетов: открытые по приоритетам, просроченные, требуют проверки
    packages: dict[str, int] = Field(default_factory=dict)
    packages_overdue: int = 0
    packages_review: int = 0
    # открытые находки и уязвимости пакетов, скрытые порогом показа или паузой (в счетчики выше не входят)
    muted: int = 0


# ================================================================ этап 3
class VulnOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    state: str
    published: datetime | None
    title: str
    description: str
    cvss_score: float | None
    cvss_version: str
    severity: str
    kev: bool
    epss: float | None
    epss_percentile: float | None
    exploit_count: int = 0
    first_seen_at: datetime


class OsvOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ecosystem: str
    packages: list[str]
    affected: list
    summary: str
    modified: datetime | None


class VulnAssetOut(BaseModel):
    finding_id: int
    asset_id: int
    asset_name: str
    status: str
    location: str
    # скрыта порогом показа или паузой объекта (видна только с ?muted=1)
    muted: bool = False


class VulnDetailOut(VulnOut):
    modified: datetime | None
    cvss_vector: str
    cvss_source: str
    cwes: list[str]
    references: list[str]
    affected: list
    assigner: str
    nvd_status: str
    kev_added: datetime | None
    kev_due: datetime | None
    kev_ransomware: bool
    kev_name: str
    exploits: list
    sources: list[str]
    osv: list[OsvOut] = Field(default_factory=list)
    assets: list[VulnAssetOut] = Field(default_factory=list)
    # находки с этой CVE, скрытые порогом показа или паузой (в assets не входят без ?muted=1)
    muted: int = 0


class VulnStatsOut(BaseModel):
    total: int
    kev: int
    with_exploits: int
    critical: int
    new_24h: int
    in_use: int


class VulnBrief(BaseModel):
    id: str
    cvss_score: float | None
    severity: str
    kev: bool
    epss: float | None
    exploit_count: int


class FeedOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: str
    enabled: bool
    status: str
    last_run_at: datetime | None
    last_success_at: datetime | None
    last_error: str
    last_items: int
    duration_ms: int
    next_run_at: datetime | None
    interval_minutes: int = 0
    # сырой курсор (подсказка) и разобранные из него дата данных и версия (app.feeds.parse.cursor_info)
    cursor: str = ""
    data_date: str = ""
    version: str = ""
    # всего в базе: записей или, при total_bytes, байт (базы Trivy и Grype); None - неизвестно
    total: int | None = None
    total_bytes: bool = False
    # last_items - только изменения за проход (CVE List, NVD, OSV), а не весь каталог
    delta: bool = False


class FeedPatch(BaseModel):
    enabled: bool


FindingDetailOut.model_rebuild()


# ================================================================ поиск (Ctrl K)
class SearchAssetOut(BaseModel):
    id: int
    name: str
    kind: AssetKind
    target: str
    tags: list[str]
    # объект на паузе: он находится, его находки - нет
    paused: bool = False
    system: str = ""  # panel - объект самой панели (app/selfcheck), вид в подписи - «Эта панель»


class SearchVulnOut(BaseModel):
    id: str
    title: str
    severity: str
    cvss_score: float | None
    kev: bool
    published: datetime | None


class SearchFindingOut(BaseModel):
    id: int
    asset_id: int
    asset_name: str
    source: str
    rule_id: str
    title: str
    severity: Severity
    location: str
    package: str
    package_version: str
    fix_version: str
    # скрыта порогом показа или паузой объекта (видна только с ?muted=1)
    muted: bool = False


class SearchOut(BaseModel):
    q: str
    assets: list[SearchAssetOut] = Field(default_factory=list)
    vulns: list[SearchVulnOut] = Field(default_factory=list)
    findings: list[SearchFindingOut] = Field(default_factory=list)
    # в группе больше строк, чем показано: стоит уточнить запрос
    more: list[Literal["assets", "vulns", "findings"]] = Field(default_factory=list)
