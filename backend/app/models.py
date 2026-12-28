from datetime import date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    event,
    false,
    func,
    inspect,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app import job_facts, snapshot_facts
from app.db import Base

ROLES = ("admin", "operator", "viewer")
# место находки - адрес службы IP:порт ([IPv6]:порт), а не адрес сайта или пакет: такую находку дают все сайты
# на одном IP и порту (app/shared_place.py). Условие частичного индекса ix_findings_shared_place (миграция
# 0069) и запросов по нему - одна и та же строка, иначе планировщик индекс не возьмет
SHARED_PLACE_WHERE = r"location ~ '^(\[[0-9a-fA-F:.]+\]|[0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$'"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('admin', 'operator', 'viewer')", name="role"),
        CheckConstraint("ui_mode IN ('full', 'simple')", name="ui_mode"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    totp_secret: Mapped[str] = mapped_column(String(255), default="")  # зашифрован (secretbox)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # последний принятый 30-секундный счетчик TOTP: код нельзя использовать дважды
    totp_last_counter: Mapped[int] = mapped_column(BigInteger, default=0)
    # растет при смене пароля и сбросах: условие в UPDATE ловит гонки двух запросов
    credentials_version: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # раздел «События»: что новее этой отметки - новое для учетки (на всех устройствах)
    alerts_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # CVE, скрытые учеткой из блока «Горячее» (последние app.alerts.hot.HIDDEN_MAX)
    hot_hidden: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    # вид интерфейса: full - полный (инженер ИБ), simple - простой. Только представление, права задает роль
    ui_mode: Mapped[str] = mapped_column(String(8), default="full", server_default="full")


class Session(Base):
    """Сессия входа. В браузере лежит случайный токен, здесь только sha256 от него."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    ip: Mapped[str] = mapped_column(String(64), default="")
    user_agent: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # до какого момента сессии разрешены чувствительные действия после
    # повторного ввода пароля (управление пользователями, 2FA)
    elevated_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(Base):
    """Журнал действий: кто, когда, откуда и что сделал."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    username: Mapped[str] = mapped_column(String(64), default="", index=True)
    action: Mapped[str] = mapped_column(String(48), index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")


ASSET_KINDS = ("site", "host", "network", "cluster")
CRITICALITY = ("critical", "high", "medium", "low")
JOB_STATUSES = ("queued", "running", "succeeded", "failed", "cancelled")
ACTIVE_JOB_STATUSES = ("queued", "running")


class AssetGroup(Base):
    __tablename__ = "asset_groups"
    __table_args__ = (
        CheckConstraint("parent_id <> id", name="not_own_parent"),
        CheckConstraint("show_level IN ('', 'all', 'medium', 'high', 'critical', 'pause')", name="show_level"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(500), default="")
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("asset_groups.id", ondelete="SET NULL"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # порог показа группы (app/threshold.py): "" - наследовать от родителя или общий,
    # иначе действует на объекты группы и подгрупп без своего значения
    show_level: Mapped[str] = mapped_column(String(8), default="", server_default="")
    show_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # None - бессрочно
    show_reason: Mapped[str] = mapped_column(String(500), default="", server_default="")
    show_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    show_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Asset(Base):
    """Что проверяем: сайт, хост, подсеть или кластер.

    target хранится в нормализованном виде (app/targets.py), поэтому один и тот
    же объект нельзя завести дважды под разным написанием.
    """

    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("kind IN ('site', 'host', 'network', 'cluster')", name="kind"),
        CheckConstraint("criticality IN ('critical', 'high', 'medium', 'low')", name="criticality"),
        UniqueConstraint("kind", "target", name="uq_assets_kind_target"),
        CheckConstraint("show_level IN ('', 'all', 'medium', 'high', 'critical', 'pause')", name="show_level"),
        CheckConstraint("show_eff IN ('all', 'medium', 'high', 'critical', 'pause')", name="show_eff"),
        CheckConstraint("show_eff_next IN ('all', 'medium', 'high', 'critical', 'pause')", name="show_eff_next"),
        # внутренняя сеть разрешается только вместе с одобрением объекта
        CheckConstraint("NOT allow_internal OR scan_approved", name="internal_approved"),
        CheckConstraint("system IN ('', 'panel')", name="system"),
        Index("uq_assets_system", "system", unique=True, postgresql_where=text("system <> ''")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(255))
    criticality: Mapped[str] = mapped_column(String(16), default="medium")
    group_id: Mapped[int | None] = mapped_column(
        ForeignKey("asset_groups.id", ondelete="SET NULL"), index=True
    )
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    owner: Mapped[str] = mapped_column(String(128), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    # Токен подтверждения владения: его кладут в TXT-запись или в файл на сайте.
    verify_token: Mapped[str] = mapped_column(String(64))
    verified_method: Mapped[str] = mapped_column(String(16), default="")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_job_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # порог показа (app/threshold.py): свое значение объекта. "" - наследовать (группа или общий порог),
    # all/medium/high/critical - показывать находки не ниже уровня, pause - не показывать ничего.
    # Сканы и сбор идут как обычно, меняется только видимость и рассылка оповещений.
    show_level: Mapped[str] = mapped_column(String(8), default="", server_default="")
    show_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # None - бессрочно
    show_reason: Mapped[str] = mapped_column(String(500), default="", server_default="")
    show_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    show_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Действующий уровень с учетом групп и общего порога - денормализован, чтобы условие видимости
    # в списках было простым exists по объекту (threshold.recompute после каждого изменения).
    # show_eff действует до show_eff_until, потом - show_eff_next; show_kev - KEV видны ниже порога.
    show_eff: Mapped[str] = mapped_column(String(8), default="all", server_default="all")
    show_eff_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    show_eff_next: Mapped[str] = mapped_column(String(8), default="all", server_default="all")
    show_kev: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    # Допуск к активным проверкам (app/scope.py): объект одобрен администратором -
    # его публичные адреса можно сканировать; allow_internal - еще и частные.
    # Объект админа одобрен сразу, объект оператора ждет решения админа.
    # Удаляется вместе с объектом, поэтому «висящих» разрешений не остается.
    scan_approved: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    scan_approved_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    scan_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    allow_internal: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # Активные проверки веб-приложения (DAST, app/scan_approval.py): обход сайта GET-запросами и
    # шаблоны nuclei с проверочными строками в параметрах адресов. Включает админ, только у сайта и
    # сервера, одобренного или с подтвержденным владением; снятие одобрения выключает их.
    active_tests: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    active_tests_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    active_tests_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Системный объект (app/selfcheck): panel - сама панель. Его создает бэкенд, удалить,
    # сменить адрес или сканировать его нельзя; "" - обычный объект.
    system: Mapped[str] = mapped_column(String(16), default="", server_default="")
    # Порты, которые владелец отметил нужными снаружи («Что видно из интернета», app/exposure.py):
    # tcp/8443. Такой порт не помечается как лишний или опасный по справочнику служб.
    expected_ports: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list, server_default="{}")
    # «Не нужно» на предложении внешних проверок по расписанию после подключения агента
    # (app/schedule_hint.py): с этого момента предложение для объекта не показывается
    schedule_hint_dismissed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScopeRule(Base):
    """Ручное правило допуска: подсеть или домен со всеми поддоменами.

    Дополнительный механизм для редких случаев (подсеть для обнаружения и т.п.):
    основной допуск - одобрение объекта (Asset.scan_approved). Правило CIDR
    разрешает и частные адреса, доменное - только публичные.
    """

    __tablename__ = "scope_rules"
    __table_args__ = (
        CheckConstraint("kind IN ('cidr', 'domain')", name="kind"),
        UniqueConstraint("kind", "value", name="uq_scope_rules_kind_value"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(255))
    note: Mapped[str] = mapped_column(String(255), default="")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Schedule(Base):
    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    profile: Mapped[str] = mapped_column(String(16))
    interval_minutes: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # чем закончилась последняя постановка: ok или код причины отказа
    last_status: Mapped[str] = mapped_column(String(64), default="")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Job(Base):
    """Задача проверки в очереди PostgreSQL.

    Сканер забирает задачу через внутренний API (SELECT ... FOR UPDATE SKIP
    LOCKED на стороне бэкенда), шлет пульс и прогресс, сдает результат. На один
    актив и вид проверки одновременно может быть только одна активная задача.
    """

    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')", name="status"
        ),
        CheckConstraint("profile IN ('passive', 'standard', 'deep')", name="profile"),
        Index("ix_jobs_queue", "status", "priority", "id"),
        Index(
            "uq_jobs_active_asset_kind", "asset_id", "kind", unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
        Index("ix_jobs_svc_match", "id", postgresql_where=text("svc_match = 'queued'")),
        Index("ix_jobs_svc_running", "id", postgresql_where=text("svc_match = 'running'")),
        Index("ix_jobs_svc_latest", "asset_id", "id", postgresql_where=text("svc_match <> ''")),
        Index("ix_jobs_schedule", "schedule_id"),  # ON DELETE SET NULL при удалении расписания (0064)
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("schedules.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(32))
    profile: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    priority: Mapped[int] = mapped_column(Integer, default=100)
    requested_by: Mapped[str] = mapped_column(String(64), default="")
    runner: Mapped[str] = mapped_column(String(64), default="")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    # глубокий скан, который админ запустил вне окна глубокого сканирования
    skip_window: Mapped[bool] = mapped_column(Boolean, default=False)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(String(255), default="")
    # что именно разрешено трогать: адреса и порты, решенные бэкендом при выдаче
    targets: Mapped[dict | None] = mapped_column(JSONB)
    result: Mapped[dict | None] = mapped_column(JSONB)
    # короткие факты result для списка объектов (app/job_facts.py, 0047): считаются слушателем ниже
    facts: Mapped[dict | None] = mapped_column(JSONB)
    # службы внешнего скана против CVE в matcher (app/match/services.py, 0060):
    # "" | queued | running | done | failed
    svc_match: Mapped[str] = mapped_column(String(16), default="", server_default="")
    # ретро-сопоставление и повтор (0061): метка базы уязвимостей последнего сопоставления, результат
    # Grype с версией базы и хэшем SBOM, когда и сколько раз matcher брал задачу
    svc_inputs: Mapped[str] = mapped_column(String(200), default="", server_default="")
    svc_cache: Mapped[dict | None] = mapped_column(JSONB)
    svc_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    svc_attempts: Mapped[int] = mapped_column(SmallInteger, default=0, server_default="0")
    error: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


@event.listens_for(Job, "before_insert")
def _job_facts_insert(_mapper, _conn, job: Job) -> None:
    job.facts = job_facts.summarize(job.kind, job.result)


@event.listens_for(Job, "before_update")
def _job_facts_update(_mapper, _conn, job: Job) -> None:
    if inspect(job).attrs.result.history.has_changes():
        job.facts = job_facts.summarize(job.kind, job.result)


class DataVersion(Base):
    """Счетчик изменений данных для короткого кэша сводок (app/datacache.py, миграция 0047).

    overview растет при фиксации транзакции, которая изменила находки, объекты, группы, снимки,
    оценки защищенности, исключения или общий порог показа. Пишет только триггер в базе."""

    __tablename__ = "data_versions"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")


class AppSetting(Base):
    """Настройки панели ключ-значение (например, стоп-кран сканов)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class PanelError(Base):
    """Ошибка самой панели (app/panel_errors.py): одинаковые складываются в одну строку со счетчиком."""

    __tablename__ = "panel_errors"

    id: Mapped[int] = mapped_column(primary_key=True)
    fp: Mapped[str] = mapped_column(String(40), index=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    action: Mapped[str] = mapped_column(String(200), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str] = mapped_column(String(64), default="")
    page: Mapped[str] = mapped_column(String(300), default="")
    version: Mapped[str] = mapped_column(String(32), default="")
    # сборка (app/buildinfo.py): у ошибки интерфейса - сборка вкладки, у остальных - бэкенда
    build: Mapped[str] = mapped_column(String(32), default="", server_default="")
    # ошибка из вкладки, открытой до выката: ее сборка старше той, что уже раздает панель
    stale: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    count: Mapped[int] = mapped_column(Integer, default=1)
    first_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_by: Mapped[str] = mapped_column(String(64), default="")
    reopened: Mapped[bool] = mapped_column(Boolean, default=False)


SEVERITIES = ("critical", "high", "medium", "low", "info")
# not_affected - заявление VEX о компоненте самой панели (app/selfcheck/vex.py) или решение Ubuntu
# для установленной копии компонента (app/match/ubuntu.py: status_by = "Ubuntu", основание в basis)
# или решение оператора «исправлено поставщиком» (app/vendor_fix.py: доказательство в decision)
FINDING_STATUSES = ("open", "fixed", "accepted", "false_positive", "not_affected")


class Finding(Base):
    """Найденная проблема актива.

    Одна и та же проблема в одном месте - одна строка: отпечаток строится из
    источника, правила и места (fingerprint), повторный скан только обновляет
    last_seen_at. Если источник отработал, а проблемы больше нет, находка
    закрывается сама (fixed) с отметкой, каким сканом это подтверждено.
    """

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info')", name="severity"),
        CheckConstraint("status IN ('open', 'fixed', 'accepted', 'false_positive', 'not_affected')", name="status"),
        UniqueConstraint("asset_id", "fingerprint", name="uq_findings_asset_fingerprint"),
        Index("ix_findings_status_severity", "status", "severity"),
        Index("ix_findings_asset_source", "asset_id", "source"),
        # «та же уязвимость пакета на этом объекте раньше» (reports.history_counts): без него
        # подсчет новых за период перебирал все находки объекта на каждую новую
        Index("ix_findings_same_place", "asset_id", "source", "rule_id", "package", "first_seen_at"),
        # для ON DELETE SET NULL при чистке старых задач (app/retention.py)
        Index("ix_findings_last_job_id", "last_job_id"),
        # сводки читают открытые находки объектов, а закрытые копятся месяцами (0047)
        Index("ix_findings_open_asset", "asset_id", postgresql_where=text("status = 'open'")),
        # новые и исправленные за период: ряды обзора, «Главное за месяц» (0047)
        Index("ix_findings_first_seen", "first_seen_at"),
        Index("ix_findings_fixed_at", "fixed_at", postgresql_where=text("status = 'fixed'")),
        # та же находка общей службы на других объектах (app/shared_place.py, 0069)
        Index("ix_findings_shared_place", "fingerprint", postgresql_where=text(SHARED_PLACE_WHERE)),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(32))
    rule_id: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="open")
    location: Mapped[str] = mapped_column(String(300), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    cves: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    cvss: Mapped[float | None] = mapped_column()
    references: Mapped[list[str]] = mapped_column(ARRAY(String(500)), default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    status_note: Mapped[str] = mapped_column(String(1000), default="")
    status_by: Mapped[str] = mapped_column(String(64), default="")
    accepted_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # этап 5: уязвимости пакетов (source = "pkg")
    priority: Mapped[str] = mapped_column(String(2), default="")
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    package: Mapped[str] = mapped_column(String(200), default="")
    package_version: Mapped[str] = mapped_column(String(200), default="")
    fix_version: Mapped[str] = mapped_column(String(200), default="")
    engines: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list)
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    # без исправления: что говорит поставщик (affected | wont_fix | deferred | eol), миграция 0043;
    # third_party - сторонняя сборка пакета ОС, решение дистрибутива не применимо (app/match/thirdparty.py)
    fix_state: Mapped[str] = mapped_column(String(16), default="")
    # когда появилась версия исправления: от этого момента считается срок (findings.ingest)
    fix_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # основание автоматического решения Ubuntu (app/match/ubuntu.py, миграция 0053): копии
    # компонента, статус Canonical, бюллетень. None - решения нет
    basis: Mapped[dict | None] = mapped_column(JSONB)
    # решение оператора «исправлено поставщиком» (app/vendor_fix.py, миграция 0054): обоснование,
    # ссылка, артефакт, копии компонента с версиями на момент решения. None - решения нет
    decision: Mapped[dict | None] = mapped_column(JSONB)


class FindingEvent(Base):
    """История находки: появилась, исправлена, снова открылась, смена статуса."""

    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    kind: Mapped[str] = mapped_column(String(32))
    username: Mapped[str] = mapped_column(String(64), default="")
    note: Mapped[str] = mapped_column(String(1000), default="")
    job_id: Mapped[int | None] = mapped_column(Integer)


# ================================================================ этап 3: база уязвимостей
class Vuln(Base):
    """CVE из нескольких источников, сведенная в одну строку.

    cvelistV5 дает запись CNA (описание, затронутые продукты, CVSS от CNA и
    CISA ADP), NVD - свою оценку CVSS, CISA KEV - факт эксплуатации, EPSS -
    вероятность эксплуатации, Exploit-DB и Metasploit - публичные эксплойты.
    """

    __tablename__ = "vulns"
    __table_args__ = (
        Index("ix_vulns_published", "published"),
        Index("ix_vulns_first_seen", "first_seen_at"),
        Index("ix_vulns_kev", "kev", postgresql_where=text("kev")),
        # индекса по epss нет (0022): запросам он не помогал, а каждое обновление EPSS делал не-HOT.
        # fillfactor=90 (0022): место на странице под новую версию строки, обновления идут HOT.
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    state: Mapped[str] = mapped_column(String(16), default="PUBLISHED")
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    title: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column()
    cvss_version: Mapped[str] = mapped_column(String(8), default="")
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    cvss_source: Mapped[str] = mapped_column(String(32), default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    cwes: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    references: Mapped[list[str]] = mapped_column(ARRAY(String(500)), default=list)
    affected: Mapped[list] = mapped_column(JSONB, default=list)
    assigner: Mapped[str] = mapped_column(String(64), default="")
    nvd_status: Mapped[str] = mapped_column(String(32), default="")
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_added: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # когда панель увидела CVE в KEV (переход kev False -> True, feeds.store.set_kev): по нему идет радар KEV
    kev_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kev_due: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    kev_ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_name: Mapped[str] = mapped_column(String(300), default="")
    epss: Mapped[float | None] = mapped_column()
    epss_percentile: Mapped[float | None] = mapped_column()
    exploits: Mapped[list] = mapped_column(JSONB, default=list)
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


Index("ix_vulns_catalog_published", Vuln.state, Vuln.published.desc().nulls_last(), Vuln.id.desc())
Index("ix_vulns_catalog_severity", Vuln.severity, postgresql_where=text("state = 'PUBLISHED'"))
Index(
    "ix_vulns_catalog_exploits", Vuln.published.desc().nulls_last(), Vuln.id.desc(),
    postgresql_where=text("state = 'PUBLISHED' AND jsonb_array_length(exploits) > 0"),
)


class OsvAdvisory(Base):
    """Бюллетень OSV: пакеты экосистемы и версии с исправлением."""

    __tablename__ = "osv_advisories"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ecosystem: Mapped[str] = mapped_column(String(64), index=True)
    aliases: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)
    packages: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list)
    affected: Mapped[list] = mapped_column(JSONB, default=list)
    summary: Mapped[str] = mapped_column(String(500), default="")
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    withdrawn: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class EolProduct(Base):
    """Сроки поддержки продукта с endoflife.date."""

    __tablename__ = "eol_products"

    name: Mapped[str] = mapped_column(String(100), primary_key=True)
    label: Mapped[str] = mapped_column(String(200), default="")
    category: Mapped[str] = mapped_column(String(64), default="")
    releases: Mapped[list] = mapped_column(JSONB, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FeedState(Base):
    """Состояние источника: когда обновлялся, чем кончилось, где остановился."""

    __tablename__ = "feed_state"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="idle")
    cursor: Mapped[str] = mapped_column(Text, default="")
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(Text, default="")
    last_items: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # сколько всего в базе после прохода (записей; у баз Trivy и Grype - байт); None - еще не считали
    total: Mapped[int | None] = mapped_column(BigInteger)


# ================================================================ этап 4: коллектор
CONNECTION_MODES = ("ssh", "agent", "once")
CONNECTION_STATUSES = ("pending", "active", "done", "expired", "revoked")


class HostConnection(Base):
    """Подключение сервера к панели: SSH-учетка, агент или разовый запуск. У кластера -
    помощник в кластере (mode=cluster): тот же механизм токенов, опроса и отчетов.

    Токены хранятся только хэшами. Токен установки одноразовый и живет
    недолго; токен агента выдается при установке и годится только на
    отправку отчетов и вопрос «пора ли собирать».
    """

    __tablename__ = "host_connections"
    __table_args__ = (
        CheckConstraint("mode IN ('ssh', 'agent', 'once', 'cluster')", name="mode"),
        CheckConstraint("status IN ('pending', 'active', 'done', 'expired', 'revoked')", name="status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    mode: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    enroll_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    enroll_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    ssh_user: Mapped[str] = mapped_column(String(32), default="kaskan-audit")
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    # ограничение from= в authorized_keys: адреса, с которых панель ходит по SSH
    ssh_from: Mapped[str] = mapped_column(String(255), default="")
    source_ips: Mapped[str] = mapped_column(String(1000), default="")
    # ключи хоста, присланные установщиком: по ним сканер проверяет сервер
    host_keys: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    ttl_minutes: Mapped[int | None] = mapped_column(Integer)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    interval_minutes: Mapped[int] = mapped_column(Integer, default=720)
    collect_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # когда панель последний раз сказала агенту «собирай»: без отчета повтор не раньше чем через 30 минут
    collect_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # сколько раз подряд панель выдала команду собирать, а отчета так и нет (первая выдача - 1): от него
    # повтор команды новому процессу агента и состояние «сбор прерван» (app/collector/status.py)
    collect_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    # самообновление агента (сообщает агент при опросе, только для показа): включено ли
    # в /etc/kaskan/agent.conf (None - агент не сообщает) и итог последней попытки
    agent_auto_update: Mapped[bool | None] = mapped_column(Boolean)
    agent_update_status: Mapped[str] = mapped_column(String(16), default="")
    agent_update_version: Mapped[str] = mapped_column(String(32), default="")
    agent_update_from: Mapped[str] = mapped_column(String(32), default="")
    agent_update_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_update_error: Mapped[str] = mapped_column(String(300), default="")
    # сборка агента (сообщает агент при опросе, только для показа): SHA-256 бинарника,
    # архитектура, дата выпуска сборки (от агента или по манифесту панели, если хэш совпал)
    # и когда таймер самообновления последний раз сверялся с панелью
    agent_build: Mapped[str] = mapped_column(String(64), default="", server_default="")
    # amd64 | arm64 | windows-amd64 | windows-amd64-legacy (dist.AGENT_ARCHES)
    agent_arch: Mapped[str] = mapped_column(String(32), default="", server_default="")
    agent_released: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_update_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    remote_ip: Mapped[str] = mapped_column(String(64), default="")
    # помощник в кластере: UID kube-system, к которому подключение привязано первой регистрацией
    cluster_uid: Mapped[str] = mapped_column(String(64), default="", server_default="")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_report_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(500), default="")
    installed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class HostSnapshot(Base):
    """Отчет коллектора. Последний снимок - текущее состояние сервера."""

    __tablename__ = "host_snapshots"
    __table_args__ = (
        Index("ix_host_snapshots_asset_collected", "asset_id", "collected_at"),
        Index("ix_host_snapshots_job_id", "job_id"),
        Index("ix_host_snapshots_connection", "connection_id"),  # ON DELETE SET NULL (0064)
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    connection_id: Mapped[int | None] = mapped_column(ForeignKey("host_connections.id", ondelete="SET NULL"))
    job_id: Mapped[int | None] = mapped_column(ForeignKey("jobs.id", ondelete="SET NULL"))
    mode: Mapped[str] = mapped_column(String(8))
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_id: Mapped[str] = mapped_column(String(64), default="")
    os_version: Mapped[str] = mapped_column(String(64), default="")
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    sbom_components: Mapped[int] = mapped_column(Integer, default=0)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    # отчет без пакетов и SBOM (они в host_packages и в sbom)
    report: Mapped[dict] = mapped_column(JSONB)
    # короткие факты из report для списка объектов и сводок (app/snapshot_facts.py): считаются
    # слушателем ниже, чтобы списки не распаковывали report целиком
    summary: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    # CycloneDX JSON, сжатый gzip
    sbom: Mapped[bytes | None] = mapped_column(LargeBinary)


@event.listens_for(HostSnapshot, "before_insert")
def _snapshot_summary_insert(_mapper, _conn, snap: HostSnapshot) -> None:
    snap.summary = snapshot_facts.summarize(snap.mode, snap.report)


@event.listens_for(HostSnapshot, "before_update")
def _snapshot_summary_update(_mapper, _conn, snap: HostSnapshot) -> None:
    state = inspect(snap)
    if state.attrs.report.history.has_changes() or state.attrs.mode.history.has_changes():
        snap.summary = snapshot_facts.summarize(snap.mode, snap.report)


class HostPackage(Base):
    """Пакеты последнего снимка: ОС (dpkg, rpm, apk, snap) и языков из SBOM."""

    __tablename__ = "host_packages"
    __table_args__ = (
        Index("ix_host_packages_asset", "asset_id"),
        Index("ix_host_packages_name", "name"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("host_snapshots.id", ondelete="CASCADE"), index=True)
    origin: Mapped[str] = mapped_column(String(8))  # os | sbom
    type: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(200), default="")
    arch: Mapped[str] = mapped_column(String(32), default="")
    source: Mapped[str] = mapped_column(String(200), default="")
    source_version: Mapped[str] = mapped_column(String(200), default="")
    purl: Mapped[str] = mapped_column(String(500), default="")
    location: Mapped[str] = mapped_column(String(500), default="")
    # пакет языка из SBOM: deb-пакет, которому принадлежит файл location (агент читает
    # /var/lib/dpkg/info/*.list), его версия, исходный пакет и версия исходного (миграция 0053).
    # Пусто - файл не из deb или снимок старого агента (report.file_owners.checked)
    owner: Mapped[str] = mapped_column(String(200), default="")
    owner_version: Mapped[str] = mapped_column(String(200), default="")
    owner_source: Mapped[str] = mapped_column(String(200), default="")
    owner_source_version: Mapped[str] = mapped_column(String(200), default="")
    # целостность копии (миграция 0056, app/provenance.py): файлы deb-пакета-владельца (у пакета ОС -
    # самого пакета) против md5sums dpkg - ok | changed | unknown, "" - не проверялась (старый агент,
    # не из deb). sha256 - SHA-256 файла location (Go-бинарники и пути без deb-владельца)
    integrity: Mapped[str] = mapped_column(String(16), default="")
    sha256: Mapped[str] = mapped_column(String(64), default="")


# ================================================================ этап 5: сопоставление
class OsvAffected(Base):
    """Затронутые версии пакета из бюллетеня OSV (интервалы, см. app/match/ranges.py)."""

    __tablename__ = "osv_affected"
    __table_args__ = (Index("ix_osv_affected_eco_pkg", "ecosystem", "package"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    advisory_id: Mapped[str] = mapped_column(String(128), index=True)
    ecosystem: Mapped[str] = mapped_column(String(64))
    package: Mapped[str] = mapped_column(String(200))
    ranges: Mapped[dict] = mapped_column(JSONB)


class GoRevision(Base):
    """Тег выпуска Go-модуля по ревизии исходников (app/go_tags.py, миграция 0059).

    В очередь (pending) ставит карточка находки go-module: основной модуль бинарника с псевдоверсией,
    по которому есть бюллетень. Ответ proxy.golang.org записывает feeds: tag - коммит помечен тегом
    выпуска (version, ref), untagged - тега нет, unknown - прокси ревизию не знает (форк, приватная
    сборка), error - сбой запроса или ответ про другой коммит. Это справка: находку не закрывает."""

    __tablename__ = "go_revisions"

    module: Mapped[str] = mapped_column(String(300), primary_key=True)
    revision: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    version: Mapped[str] = mapped_column(String(100), default="")
    ref: Mapped[str] = mapped_column(String(200), default="")
    error: Mapped[str] = mapped_column(String(300), default="")
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WaybackCache(Base):
    """Список адресов хоста из веб-архива (app/wayback_cache.py, миграция 0067).

    Последний успешный ответ CDX web.archive.org по имени хоста: сканер кладет его после внешнего скана и
    берет в следующем, пока не прошло 7 дней, чтобы скан не зависел от архива. Только адреса из архива
    (rows - [дата, схема, порт, путь, запрос]), без ответов сайтов. Неудачный ответ не кладется."""

    __tablename__ = "wayback_cache"

    host: Mapped[str] = mapped_column(String(253), primary_key=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    max_rows: Mapped[int] = mapped_column(Integer)
    total: Mapped[int] = mapped_column(Integer, default=0)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    rows: Mapped[list] = mapped_column(JSONB)


class UbuntuVex(Base):
    """Заявление Canonical OpenVEX по исходному пакету выпуска Ubuntu (app/feeds/sources.py ubuntu_vex).

    status: fixed (version - сборка с исправлением), not_affected (version - оцененная сборка),
    affected, under_investigation. Только выпуски серверов, без ядер (app/match/ubuntu.py)."""

    __tablename__ = "ubuntu_vex"
    __table_args__ = (
        UniqueConstraint("release", "package", "cve", "status", name="uq_ubuntu_vex"),
        Index("ix_ubuntu_vex_lookup", "release", "package", "cve"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    release: Mapped[str] = mapped_column(String(16))
    package: Mapped[str] = mapped_column(String(200))
    cve: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(24))
    version: Mapped[str] = mapped_column(String(200), default="")
    justification: Mapped[str] = mapped_column(String(64), default="")
    note: Mapped[str] = mapped_column(String(300), default="")


class MsrcFix(Base):
    """Исправление Microsoft для CVE в продукте Windows (app/feeds/sources.py msrc, MSRC CVRF API).

    product - название продукта MSRC в нижнем регистре («windows server 2022 (server core installation)»),
    fixed_build - сборка с исправлением (10.0.20348.5870), kb - обновление (KB5131090), hotpatch - отдельная
    ветка Hotpatch (сборки ниже обычных), kind - вид исправления (rollup, security_only, ssu... - SubType MSRC,
    нужен Windows 6.x). doc - месячный документ MSRC (2026-Nov). Сопоставление - app/match/msrc.py."""

    __tablename__ = "msrc_fixes"
    __table_args__ = (
        UniqueConstraint("cve", "product", "kb", name="uq_msrc_fixes"),
        Index("ix_msrc_fixes_product", "product"),
        Index("ix_msrc_fixes_doc", "doc"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    cve: Mapped[str] = mapped_column(String(32))
    product: Mapped[str] = mapped_column(String(120))
    kb: Mapped[str] = mapped_column(String(16))
    fixed_build: Mapped[str] = mapped_column(String(32))
    hotpatch: Mapped[bool] = mapped_column(Boolean, default=False)
    kind: Mapped[str] = mapped_column(String(16), default="")
    cvss: Mapped[float | None] = mapped_column()
    severity: Mapped[str] = mapped_column(String(16), default="")
    impact: Mapped[str] = mapped_column(String(64), default="")
    title: Mapped[str] = mapped_column(String(300), default="")
    doc: Mapped[str] = mapped_column(String(16), default="")
    # месяц документа: строка, которая есть в нескольких документах, принадлежит самому новому (doc не скачет
    # туда-обратно при перекачке старых месяцев)
    month: Mapped[date] = mapped_column(Date)


class HostMatch(Base):
    """С чем и когда последний раз сопоставлен снимок сервера."""

    __tablename__ = "host_match"

    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(Integer)
    osv_generation: Mapped[str] = mapped_column(String(40), default="")
    trivy_db: Mapped[str] = mapped_column(String(64), default="")
    grype_db: Mapped[str] = mapped_column(String(64), default="")
    matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    stats: Mapped[dict] = mapped_column(JSONB, default=dict)
    error: Mapped[str] = mapped_column(String(500), default="")
    # кэш совпадений Grype и Trivy (app/match/service.py): большой, пишется только после
    # перезапуска движков и читается только matcher (undefer), поэтому отложенный
    cache: Mapped[dict | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # отпечаток входа последнего сопоставления (миграция 0051): тот же вход - прогона нет
    inputs: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    # когда вход последний раз сверялся, в том числе без прогона
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ================================================================ этап 6: Docker и Kubernetes
class ImageSbom(Base):
    """SBOM образа работающего контейнера из последнего снимка сервера."""

    __tablename__ = "image_sboms"
    # snapshot_id: ON DELETE CASCADE при чистке снимков (0064)
    __table_args__ = (Index("ix_image_sboms_asset", "asset_id"), Index("ix_image_sboms_snapshot", "snapshot_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("host_snapshots.id", ondelete="CASCADE"))
    image_id: Mapped[str] = mapped_column(String(80))
    image: Mapped[str] = mapped_column(String(255))
    containers: Mapped[list[str]] = mapped_column(ARRAY(String(128)), default=list)
    components: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(String(300), default="")
    sbom: Mapped[bytes | None] = mapped_column(LargeBinary)
    # когда агент собрал этот SBOM: у образа с пометкой sbom_cached он переходит из прошлой
    # строки вместе с SBOM, и по нему панель решает, пора ли пересобрать (known_images)
    sbom_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ClusterAccess(Base):
    """Доступ панели к API Kubernetes: токен сервисной учетки с ролью только на чтение.

    Токен в API наружу не отдается - только имя учетки и отпечаток."""

    __tablename__ = "cluster_access"

    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    token: Mapped[str] = mapped_column(Text)
    ca_pem: Mapped[str] = mapped_column(Text, default="")
    subject: Mapped[str] = mapped_column(String(255), default="")
    token_fp: Mapped[str] = mapped_column(String(64), default="")
    interval_minutes: Mapped[int] = mapped_column(Integer, default=720)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(500), default="")


class HardeningResult(Base):
    """Результат проверок защищенности для снимка сервера или кластера.

    Балл считается при чтении (с учетом исключений), здесь - статусы проверок."""

    __tablename__ = "hardening_results"
    __table_args__ = (Index("ix_hardening_results_asset", "asset_id", "computed_at"),
                      Index("ix_hardening_results_snapshot", "snapshot_id"))  # ON DELETE SET NULL (0064)

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    snapshot_id: Mapped[int | None] = mapped_column(ForeignKey("host_snapshots.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(8))
    version: Mapped[int] = mapped_column(Integer, default=1)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checks: Mapped[list] = mapped_column(JSONB, default=list)


class HardeningWaiver(Base):
    """Принятое отклонение: проверка не входит в балл актива, с причиной."""

    __tablename__ = "hardening_waivers"

    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    check_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    note: Mapped[str] = mapped_column(String(500), default="")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


ALERT_KINDS = ("finding_new", "vulns_new", "port_opened", "port_closed", "listener_new", "hardening_drop",
               "cve_radar", "kev_added", "subdomain_new", "domain_expiring", "backup", "hot_cve", "agent_silent",
               "fix_available", "match_incomplete", "cluster_app_new")


class Alert(Base):
    """Событие для оповещений (outbox): пишется в той же транзакции, что и изменение."""

    __tablename__ = "alerts"
    # ix_alerts_asset: лента объекта и ON DELETE SET NULL при удалении объекта (0064)
    __table_args__ = (Index("ix_alerts_created", "created_at"), Index("ix_alerts_dedup", "dedup_key"),
                      Index("ix_alerts_asset", "asset_id", "id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16), default="info")
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    text_ru: Mapped[str] = mapped_column(String(1000), default="")
    text_en: Mapped[str] = mapped_column(String(1000), default="")
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    link: Mapped[str] = mapped_column(String(200), default="")
    dedup_key: Mapped[str] = mapped_column(String(200), default="")
    # событие скрыто порогом показа или паузой объекта (app/threshold.py): есть в ленте, в каналы не уходит
    muted: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class NotifyChannel(Base):
    """Канал оповещений. config содержит секреты (токен бота, пароль SMTP, ключ webhook) и наружу не отдается."""

    __tablename__ = "notify_channels"
    __table_args__ = (CheckConstraint("kev_scope IN ('mine', 'all')", name="kev_scope"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    type: Mapped[str] = mapped_column(String(16))  # telegram | email | webhook
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict] = mapped_column(JSONB, default=dict)
    min_severity: Mapped[str] = mapped_column(String(16), default="medium")
    kinds: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)  # пусто - все
    # какие записи KEV (вид kev_added): mine - только CVE, что есть на объектах; all - все новые записи каталога
    kev_scope: Mapped[str] = mapped_column(String(8), default="mine", server_default="mine")
    # smart - срочное (high, critical) сразу, остальное сводкой; instant - все сразу; digest - все сводкой
    mode: Mapped[str] = mapped_column(String(8), default="smart")
    digest_hour: Mapped[int] = mapped_column(Integer, default=8)  # час UTC
    language: Mapped[str] = mapped_column(String(2), default="ru")
    last_alert_id: Mapped[int] = mapped_column(Integer, default=0)
    # курсор сводки (в режиме smart сводка идет отдельно от мгновенной отправки)
    digest_alert_id: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # отправленные события выше last_alert_id: сведение по объектам берет события не подряд
    sent_ids: Mapped[list] = mapped_column(JSONB, default=list, server_default="[]")
    fail_count: Mapped[int] = mapped_column(Integer, default=0)
    next_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_digest_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(500), default="")
    pending_action: Mapped[str] = mapped_column(String(16), default="")  # test | discover
    discovered: Mapped[list] = mapped_column(JSONB, default=list)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class NotifyDelivery(Base):
    """Журнал отправок (последние записи)."""

    __tablename__ = "notify_deliveries"
    __table_args__ = (Index("ix_notify_deliveries_channel", "channel_id", "id"),
                      Index("ix_notify_deliveries_alert", "alert_id"))

    id: Mapped[int] = mapped_column(primary_key=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("notify_channels.id", ondelete="CASCADE"))
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(8))  # alert | digest | test
    status: Mapped[str] = mapped_column(String(8))  # ok | failed | skipped
    error: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class WatchTerm(Base):
    """Список наблюдения для радара CVE: продукт, вендор, пакет или CVE."""

    __tablename__ = "watch_terms"

    id: Mapped[int] = mapped_column(primary_key=True)
    term: Mapped[str] = mapped_column(String(100), unique=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SurfaceName(Base):
    """Имена, найденные пассивно: журналы сертификатов для доменов сайтов (source=ct) и маршруты
    приложений из снимка кластера - Ingress и HTTPRoute (source=k8s, миграция 0068)."""

    __tablename__ = "surface_names"

    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # откуда имя: ct - журналы сертификатов, k8s - маршруты кластера (app/surface.py, sync_cluster)
    source: Mapped[str] = mapped_column(String(8), default="ct", server_default="ct")
    # k8s: первое по алфавиту пространство имен и до 5 маршрутов "HTTPRoute ns/name", где есть имя
    namespace: Mapped[str] = mapped_column(String(128), default="", server_default="")
    routes: Mapped[list[str]] = mapped_column(ARRAY(String(300)), default=list, server_default="{}")
    # почему имя не предлагается к добавлению и не резолвится: "" - публичное имя, wildcard, ip,
    # internal (зарезервированная или внутренняя зона: .test, .local, .cluster.local, имя без точки)
    not_public: Mapped[str] = mapped_column(String(16), default="", server_default="")
    # куда имя резолвится (app/surface.py): public | private | forbidden | none | error, null - еще не
    # резолвилось; адреса - только публичные, у частных и служебных хранится лишь класс
    dns_state: Mapped[str | None] = mapped_column(String(16))
    addresses: Mapped[list[str] | None] = mapped_column(ARRAY(String(64)))
    cname: Mapped[str] = mapped_column(String(255), default="", server_default="")
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DomainStatus(Base):
    """Срок регистрации домена по RDAP."""

    __tablename__ = "domain_status"

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    registrar: Mapped[str] = mapped_column(String(200), default="")
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str] = mapped_column(String(300), default="")


class ApiToken(Base):
    """Токен API для скриптов и CI. В базе - только хэш; сам токен показывается один раз."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    prefix: Mapped[str] = mapped_column(String(16))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CiCheck(Base):
    """Проверка SBOM из CI: сопоставление в matcher и ответ «стоп / можно»."""

    __tablename__ = "ci_checks"
    __table_args__ = (Index("ix_ci_checks_status", "status", "id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project: Mapped[str] = mapped_column(String(128))
    ref: Mapped[str] = mapped_column(String(128), default="")
    fail_on: Mapped[str] = mapped_column(String(2), default="P2")
    format: Mapped[str] = mapped_column(String(16), default="")
    components: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued | running | done | failed
    verdict: Mapped[str] = mapped_column(String(8), default="")  # ok | stop
    result: Mapped[dict] = mapped_column(JSONB, default=dict)
    error: Mapped[str] = mapped_column(String(500), default="")
    sbom: Mapped[bytes | None] = mapped_column(LargeBinary)
    requested_by: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # когда matcher взял проверку (status=running): зависшая дольше ci.STALE завершается с ошибкой
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ================================================================ узлы проверки
class ProbeNode(Base):
    """Узел проверки (app/probe.py): тот же kaskan-agent в режиме probe на чужом адресе.

    Узел сам забирает у панели задания «проверь TCP-порты» и отдает результаты; ничего не слушает
    и команд не принимает. Токены хранятся только хэшами: токен установки (kpe_) одноразовый и
    живет collector_enroll_minutes, токен узла (kpn_) годится только на /api/probe/poll и report.
    """

    __tablename__ = "probe_nodes"
    __table_args__ = (CheckConstraint("status IN ('pending', 'active')", name="status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    enroll_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    enroll_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    node_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    # адрес, с которого узел ходит в панель: по нему «узел в списке» у порта с белым списком
    remote_ip: Mapped[str] = mapped_column(String(64), default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    # сборка и самообновление (сообщает узел при опросе, только для показа)
    version: Mapped[str] = mapped_column(String(32), default="")
    build: Mapped[str] = mapped_column(String(64), default="")
    arch: Mapped[str] = mapped_column(String(8), default="")
    released: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    auto_update: Mapped[bool | None] = mapped_column(Boolean)
    update_status: Mapped[str] = mapped_column(String(16), default="")
    update_error: Mapped[str] = mapped_column(String(300), default="")
    # выданное и еще не сданное задание: какие адреса и порты узлу можно проверить
    task: Mapped[dict | None] = mapped_column(JSONB)
    task_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_report_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(500), default="")
    installed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ProbeResult(Base):
    """Результат узла по порту сервера: open | closed (RST) | filtered (таймаут) | error."""

    __tablename__ = "probe_results"
    __table_args__ = (
        UniqueConstraint("node_id", "asset_id", "ip", "port", name="uq_probe_results_node_asset_ip_port"),
        CheckConstraint("state IN ('open', 'closed', 'filtered', 'error')", name="state"),
        Index("ix_probe_results_asset", "asset_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("probe_nodes.id", ondelete="CASCADE"))
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    ip: Mapped[str] = mapped_column(String(64))
    port: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16))
    rtt_ms: Mapped[int | None] = mapped_column(Integer)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ProbeCheck(Base):
    """Когда узел последний раз проверил сервер (в том числе «проверять нечего»): по нему
    панель решает, пора ли выдать сервер узлу снова."""

    __tablename__ = "probe_checks"

    node_id: Mapped[int] = mapped_column(ForeignKey("probe_nodes.id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True,
                                          index=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
