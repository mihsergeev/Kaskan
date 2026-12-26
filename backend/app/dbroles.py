"""Роли PostgreSQL сервисов с минимальными правами.

Бэкенд - владелец схемы (роль kaskan_app, app/dbsetup.py; без KASKAN_DB_PASSWORD_APP - учетка kaskan, как
раньше): миграции и полный доступ к своим таблицам. Сервисы feeds (разбирает внешние
данные), matcher (разбирает SBOM с серверов) и notifier (ходит наружу) работают своими ролями
kaskan_feeds, kaskan_matcher и kaskan_notifier: взлом одного из них не дает ни пользователей и
сессий, ни секретов каналов, ни чужих таблиц.

Права - явный список TABLES: у каждой таблицы модели есть решение, кому и что можно, пустое -
только бэкенд. Новая таблица без решения роняет тест (tests/test_db_roles.py), так что она не
останется молча без прав и не получит лишних. Последовательности выдаются сами: USAGE тем, кто
вставляет строки в таблицу-владельца. ROW_FILTERS - строки общих таблиц, которые роль видит и
пишет (политика RLS): в app_settings лежит и SSH-ключ панели, а сервисам нужны свои ключи.

ensure() идемпотентна и идет при каждом старте бэкенда после миграций (одной транзакцией под
advisory lock): создает недостающие роли, ставит пароли из окружения (KASKAN_DB_PASSWORD_FEEDS и
т.д.; пустой - роль без входа, сервис по-старому ходит учеткой kaskan), отзывает все права ролей
в схеме и выдает ровно TABLES. Пустые пароли допустимы только у работающей установки (до 0.11
ролей не было): новая установка без них не стартует, см. apply(). Пароль уходит в базу уже хэшем
SCRAM: открытый текст не попадает ни в журнал PostgreSQL, ни в pg_stat_activity.
"""

import base64
import hashlib
import hmac
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from app.db import APP_PASSWORD_ENV, APP_ROLE, OWNER_ROLE, connect_url, password_env, role_name
from app.feeds import osv_scope
from app.feeds.store import (
    CVE_GENERATION,
    CVELIST_FORMAT_KEY,
    MSRC_GENERATION,
    OSV_GENERATION,
    UBUNTU_GENERATION,
    VULNS_GENERATION,
)
from app.match.ubuntu import RULE_KEY as UBUNTU_RULE
from app.notify import watch

log = logging.getLogger("kaskan.dbroles")

SERVICES = ("feeds", "matcher", "notifier")
ROLES = {s: role_name(s) for s in SERVICES}
LOCK_ID = 7_301_004  # рядом: 7_301_001 планировщик, 7_301_002 группы, 7_301_003 запись vulns
# потолок соединений роли: взломанный сервис не займет все соединения базы
CONNECTION_LIMIT = 30

SEL, INS, UPD, DEL = "SELECT", "INSERT", "UPDATE", "DELETE"

# Таблица -> {сервис: права}. Права - как в GRANT, со списком колонок, если роль видит не всю
# строку. Пусто - только бэкенд. Откуда права - по коду сервиса (app/feeds, app/match, app/notify
# и то, что они вызывают: findings.ingest, alerts.emit, panel_errors.record).
TABLES: dict[str, dict[str, tuple[str, ...]]] = {
    # учетки, сессии, журнал, токены API - только бэкенд
    "users": {},
    "sessions": {},
    "audit_log": {},
    "api_tokens": {},
    # область и расписания сканов
    "asset_groups": {},
    "scope_rules": {},
    "schedules": {},
    # доступ к серверам и кластерам: зашифрованные ключи и токены. matcher - только адрес, с которого
    # приходит агент (связь сайт-сервер, app/site_links.py): без ключей и токенов
    "host_connections": {"matcher": ("SELECT (asset_id, remote_ip, status)",)},
    "cluster_access": {},
    # узлы проверки: токены узлов, задания и результаты - только бэкенд
    "probe_nodes": {},
    "probe_results": {},
    "probe_checks": {},
    "hardening_results": {},
    "hardening_waivers": {},
    # объекты: matcher - критичность и порог показа для находок, notifier - имена, сайты, порог показа
    "assets": {"matcher": (SEL,), "notifier": (SEL,)},
    # matcher создает задачу collect, если снимок пришел без нее, и сопоставляет службы внешнего скана:
    # берет задачу (SELECT ... FOR UPDATE требует UPDATE хотя бы на столбец), пишет ее состояние и итог,
    # метку базы, кэш Grype и счетчик попыток (app/match/services.py, ретро-сопоставление и повтор
    # зависших); остальные столбцы задачи ему менять нельзя. Вставить он может только завершенную задачу
    # сбора (INSERT_CHECKS): не скан в очередь. facts - производное от result (слушатель Job в app/models.py
    # пересчитывает его при записи result): после смены job_facts.summarize UPDATE старой задачи включал бы
    # facts, и без права на столбец matcher падал на каждой такой задаче
    "jobs": {"matcher": (SEL, INS,
                         "UPDATE (svc_match, result, facts, svc_inputs, svc_cache, svc_at, svc_attempts)")},
    # счетчик изменений для кэша сводок: пишет триггер (SECURITY DEFINER), читает бэкенд
    "data_versions": {},
    # строки - по ROW_FILTERS
    "app_settings": {"feeds": (SEL, INS, UPD), "matcher": (SEL,), "notifier": (SEL, INS, UPD)},
    "panel_errors": {"feeds": (SEL, INS, UPD), "matcher": (SEL, INS, UPD), "notifier": (SEL, INS, UPD)},
    # находки пишет matcher (findings.ingest), notifier читает для горячего и радара
    "findings": {"matcher": (SEL, INS, UPD), "notifier": (SEL,)},
    "finding_events": {"matcher": (SEL, INS)},
    # база уязвимостей: пишет feeds
    "vulns": {"feeds": (SEL, INS, UPD), "matcher": (SEL,), "notifier": (SEL,)},
    "osv_advisories": {"feeds": (SEL, INS, UPD, DEL), "matcher": (SEL,)},
    "osv_affected": {"feeds": (SEL, INS, DEL), "matcher": (SEL,)},
    # заявления Canonical OpenVEX: пишет feeds, читает matcher (решения Ubuntu, app/match/ubuntu.py)
    "ubuntu_vex": {"feeds": (SEL, INS, UPD, DEL), "matcher": (SEL,)},
    # исправления Microsoft для Windows (MSRC): пишет feeds, читает matcher (app/match/msrc.py)
    "msrc_fixes": {"feeds": (SEL, INS, UPD, DEL), "matcher": (SEL,)},
    # конец поддержки ОС: matcher - покрывает ли OSV выпуск (service.osv_covers_os)
    "eol_products": {"feeds": (SEL, INS, UPD), "matcher": (SEL,)},
    # matcher - курсор MSRC (последний загруженный месяц, app/match/msrc.py): только имя и курсор
    "feed_state": {"feeds": (SEL, INS, UPD), "matcher": ("SELECT (name, cursor)",)},
    # тег выпуска по ревизии Go-модуля: в очередь ставит бэкенд (карточка находки), ответ proxy.golang.org
    # записывает feeds (app/go_tags.py)
    "go_revisions": {"feeds": (SEL, UPD)},
    # снимки серверов: feeds нужны только выпуски ОС (какие экосистемы OSV хранить)
    "host_snapshots": {"feeds": ("SELECT (id, asset_id, mode, os_id, os_version)",), "matcher": (SEL,)},
    "host_packages": {"matcher": (SEL,)},
    "host_match": {"matcher": (SEL, INS, UPD)},
    "image_sboms": {"matcher": (SEL,)},
    "ci_checks": {"matcher": (SEL, UPD, DEL)},
    # события: matcher пишет о находках, notifier - радар, горячее, поверхность. Старые события чистит
    # бэкенд (app/retention.py), notifier их не удаляет
    "alerts": {"matcher": (SEL, INS), "notifier": (SEL, INS)},
    # notifier пишет только состояние доставки: адрес, секреты (config), включение и фильтры канала задает
    # админ в бэкенде, и взломанный notifier не должен их переписать
    "notify_channels": {"notifier": (SEL, "UPDATE (last_alert_id, digest_alert_id, sent_ids, fail_count, next_try_at, "
                                          "last_digest_at, last_ok_at, last_error, pending_action, discovered)")},
    "notify_deliveries": {"notifier": (SEL, INS, DEL)},
    "watch_terms": {"notifier": (SEL,)},
    # имена из журналов сертификатов и маршрутов кластера и куда они резолвятся (app/surface.py); остальное в
    # строке (прием снимка кластера, добавление объектами) - бэкенд
    "surface_names": {"notifier": (SEL, INS, "UPDATE (dns_state, addresses, cname, resolved_at)")},
    "domain_status": {"notifier": (SEL, INS, UPD)},
    # адреса хостов из веб-архива (app/wayback_cache.py): пишет и читает бэкенд по запросу сканера
    "wayback_cache": {},
}
# Таблицы вне модели (их создает alembic). Только бэкенд.
EXTRA_TABLES = ("alembic_version",)


def _quote(value: str) -> str:
    assert "'" not in value and "\\" not in value, value
    return f"'{value}'"


def _key_in(*keys: str) -> str:
    return f"key IN ({', '.join(_quote(k) for k in keys)})"


VULNDB_KEYS = tuple(f"vulndb_{e}" for e in ("trivy", "grype"))  # feeds/sources.py, _publish_version

# Таблица -> {сервис: условие на строку}. Роль с правами на такую таблицу видит и пишет только эти
# строки, у бэкенда (владелец таблицы) ограничений нет.
ROW_FILTERS: dict[str, dict[str, str]] = {
    "app_settings": {
        "feeds": _key_in(osv_scope.KEY, OSV_GENERATION, VULNS_GENERATION, UBUNTU_GENERATION, CVE_GENERATION,
                         MSRC_GENERATION, CVELIST_FORMAT_KEY, *VULNDB_KEYS),
        # ubuntu_rule включает решения Ubuntu (app/match/ubuntu.py), меняет его только бэкенд
        "matcher": _key_in(OSV_GENERATION, VULNS_GENERATION, UBUNTU_GENERATION, CVE_GENERATION, UBUNTU_RULE,
                           osv_scope.KEY, MSRC_GENERATION),
        "notifier": f"{_key_in(watch.RADAR_KEY, watch.HOT_KEY)} OR starts_with(key, {_quote(watch.SURFACE_KEY)})",
    },
    # ошибки панели: только свои
    "panel_errors": {s: f"source = {_quote(s)}" for s in SERVICES},
}
POLICY_PREFIX = "kaskan_services"

# Таблица -> {сервис: условие на вставляемую строку}. Права на колонки тут не помогают: ORM вставляет строку
# со всеми колонками модели (незаданные - NULL), и список колонок INSERT совпал бы с полным. Поэтому
# значения проверяет политика строк: роль видит и меняет (в пределах своих прав на колонки) все строки
# таблицы, а вставить может только такие. matcher вставляет задачу в одном месте - снимок пришел без
# задачи (app/match/service.py): завершенный сбор. Взломанный matcher не поставит скан в очередь сканеру
# (kind external, status queued, skip_window) и не подложит задаче цели.
INSERT_CHECKS: dict[str, dict[str, str]] = {
    "jobs": {"matcher": ("kind = 'collect' AND profile = 'passive' AND status = 'succeeded' "
                         "AND requested_by = 'matcher' AND schedule_id IS NULL AND targets IS NULL "
                         "AND NOT skip_window AND NOT cancel_requested")},
}
INSERT_POLICY_PREFIX = "kaskan_insert"


# ---------------------------------------------------------------- пароли

PASSWORD_RE = re.compile(r"[A-Za-z0-9._~+/=-]{16,128}")


def passwords_from(settings) -> dict[str, str]:
    return {s: getattr(settings, f"db_password_{s}", "") or "" for s in SERVICES}


def validate(passwords: Mapping[str, str], owner_password: str, owner_env: str = "KASKAN_DB_PASSWORD") -> None:
    """Пароль роли попадает в адрес подключения (KASKAN_DB_URL): только безопасные для URL символы.
    owner_password - пароль из адреса бэкенда (kaskan или kaskan_app, owner_env - его переменная)."""
    seen: dict[str, str] = {}
    for svc in SERVICES:
        pw = passwords.get(svc) or ""
        if not pw:
            continue
        env = password_env(svc)
        if not PASSWORD_RE.fullmatch(pw):
            raise ValueError(f"{env}: 16-128 characters from A-Z a-z 0-9 . _ ~ + / = - (openssl rand -hex 32)")
        if owner_password and hmac.compare_digest(pw, owner_password):
            raise ValueError(f"{env} must differ from {owner_env}: the service would get the backend role")
        if pw in seen:
            raise ValueError(f"{env} must differ from {seen[pw]}: each service gets its own password")
        seen[pw] = env


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def scram_verifier(password: str, salt: bytes | None = None, iterations: int = 4096) -> str:
    """Хэш SCRAM-SHA-256 в формате pg_authid (RFC 5803). Пароль - ASCII, SASLprep его не меняет."""
    salt = salt if salt is not None else os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    server_key = hmac.new(salted, b"Server Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    return f"SCRAM-SHA-256${iterations}:{_b64(salt)}${_b64(stored_key)}:{_b64(server_key)}"


def scram_matches(verifier: str | None, password: str) -> bool:
    m = re.fullmatch(r"SCRAM-SHA-256\$(\d+):([A-Za-z0-9+/=]+)\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+", verifier or "")
    if not m:
        return False
    return hmac.compare_digest(scram_verifier(password, base64.b64decode(m.group(2)), int(m.group(1))), verifier)


# ---------------------------------------------------------------- роли и права

def _ident(name: str) -> str:
    assert re.fullmatch(r"[a-z_][a-z0-9_]*", name), name
    return f'"{name}"'


def _filter_expr(filters: Mapping[str, str]) -> str:
    whens = " ".join(f"WHEN {_quote(ROLES[s])} THEN ({cond})" for s, cond in sorted(filters.items()))
    return f"CASE current_user {whens} ELSE false END"


def policy_name(table: str) -> str:
    digest = hashlib.sha256(_filter_expr(ROW_FILTERS[table]).encode()).hexdigest()[:10]
    return f"{POLICY_PREFIX}_{digest}"


async def _role(conn: AsyncConnection, role: str, password: str, superuser: bool) -> None:
    q = _ident(role)
    if not await conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}):
        await conn.exec_driver_sql(f"CREATE ROLE {q} NOLOGIN")
    login = "NOLOGIN PASSWORD NULL"
    if password:
        login = "LOGIN"
        # хэш в pg_authid читает только суперпользователь; совпал - пароль не переписываем. Роль kaskan_app
        # его не видит и ставит пароль заново (тот же пароль, новая соль): входу сервисов это не мешает
        current = (await conn.scalar(text("SELECT rolpassword FROM pg_authid WHERE rolname = :r"), {"r": role})
                   if superuser else None)
        if not scram_matches(current, password):
            login += f" PASSWORD '{scram_verifier(password)}'"
    # SUPERUSER, CREATEDB, REPLICATION и BYPASSRLS роль без этих прав (kaskan_app) не может указывать даже со
    # значением NO: их у ролей сервисов сбрасывает шаг db-setup под суперпользователем (app/dbsetup.py)
    attrs = "NOSUPERUSER NOCREATEDB NOREPLICATION NOBYPASSRLS " if superuser else ""
    await conn.exec_driver_sql(
        f"ALTER ROLE {q} {attrs}NOCREATEROLE NOINHERIT CONNECTION LIMIT {CONNECTION_LIMIT} {login}")


async def ensure(conn: AsyncConnection, passwords: Mapping[str, str]) -> None:
    """Роли, пароли, права и политики строк. Без commit: вызывающий держит одну транзакцию,
    так что сервисы видят либо прежние права, либо новые целиком."""
    await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_ID})
    superuser = bool(await conn.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")))
    for svc, role in ROLES.items():
        await _role(conn, role, passwords.get(svc) or "", superuser)

    roles = ", ".join(_ident(r) for r in ROLES.values())
    database = await conn.scalar(text("SELECT current_database()"))
    await conn.exec_driver_sql(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {roles}")
    await conn.exec_driver_sql(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {roles}")
    await conn.exec_driver_sql(f"REVOKE CREATE ON SCHEMA public FROM {roles}")
    await conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {roles}")
    await conn.exec_driver_sql(f'GRANT CONNECT ON DATABASE "{database}" TO {roles}')
    # Временные таблицы сервисам не нужны, а TEMP (по умолчанию у PUBLIC) дает подложить свою
    # таблицу в поиск имен (pg_temp ищется первым). Владелец базы право сохраняет как владелец.
    await conn.exec_driver_sql(f'REVOKE TEMPORARY ON DATABASE "{database}" FROM PUBLIC')
    await conn.exec_driver_sql(f'REVOKE TEMPORARY ON DATABASE "{database}" FROM {roles}')

    existing = set((await conn.scalars(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))).all())
    seqs: dict[str, list[str]] = {}
    for table, seq in (await conn.execute(text(
        "SELECT t.relname, s.relname FROM pg_depend d "
        "JOIN pg_class s ON s.oid = d.objid AND s.relkind = 'S' "
        "JOIN pg_class t ON t.oid = d.refobjid "
        "JOIN pg_namespace n ON n.oid = t.relnamespace AND n.nspname = 'public' "
        "WHERE d.classid = 'pg_class'::regclass AND d.refclassid = 'pg_class'::regclass "
        "AND d.deptype IN ('a', 'i')"))).all():
        seqs.setdefault(table, []).append(seq)

    for table, by_service in TABLES.items():
        if table not in existing:
            log.warning("database roles: table %s is not in the database", table)
            continue
        for svc, privs in by_service.items():
            role = _ident(ROLES[svc])
            for priv in privs:
                await conn.exec_driver_sql(f"GRANT {priv} ON TABLE public.{_ident(table)} TO {role}")
            if any(p.split(" (")[0] == INS for p in privs):
                for seq in seqs.get(table, []):
                    await conn.exec_driver_sql(f"GRANT USAGE ON SEQUENCE public.{_ident(seq)} TO {role}")

    for table, filters in ROW_FILTERS.items():
        if table not in existing:
            continue
        t = f"public.{_ident(table)}"
        if not await conn.scalar(text("SELECT relrowsecurity FROM pg_class WHERE oid = CAST(:t AS regclass)"),
                                 {"t": t}):
            await conn.exec_driver_sql(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        # Политика на PUBLIC с проверкой current_user, а не на роли: дамп базы не ссылается
        # на роли, и ops/restore-test.sh восстанавливает его в чистый кластер без них.
        name = policy_name(table)
        have = set((await conn.scalars(text(
            "SELECT policyname FROM pg_policies WHERE schemaname = 'public' AND tablename = :t"), {"t": table})).all())
        for old in sorted(have):
            if old.startswith(POLICY_PREFIX) and old != name:
                await conn.exec_driver_sql(f"DROP POLICY {_ident(old)} ON {t}")
        if name not in have:
            expr = _filter_expr(filters)
            await conn.exec_driver_sql(
                f"CREATE POLICY {_ident(name)} ON {t} FOR ALL TO PUBLIC USING ({expr}) WITH CHECK ({expr})")

    for table, checks in INSERT_CHECKS.items():
        if table not in existing:
            continue
        await _insert_policies(conn, table, checks)


def insert_policy_names(table: str) -> dict[str, str]:
    """Имена политик таблицы с INSERT_CHECKS по командам: в имени хэш условий, смена условий - новые политики."""
    digest = hashlib.sha256(repr(sorted(INSERT_CHECKS[table].items())).encode()).hexdigest()[:10]
    return {cmd: f"{INSERT_POLICY_PREFIX}_{digest}_{cmd[0].lower()}" for cmd in ("SELECT", "UPDATE", "INSERT")}


async def _insert_policies(conn: AsyncConnection, table: str, checks: Mapping[str, str]) -> None:
    """Политики строк для INSERT_CHECKS: чтение и изменение - все строки (их ограничивают права на
    колонки), вставка - только по условию. Владелец таблицы (бэкенд) политиками не ограничен."""
    t = f"public.{_ident(table)}"
    if not await conn.scalar(text("SELECT relrowsecurity FROM pg_class WHERE oid = CAST(:t AS regclass)"),
                             {"t": t}):
        await conn.exec_driver_sql(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
    names = insert_policy_names(table)
    have = set((await conn.scalars(text(
        "SELECT policyname FROM pg_policies WHERE schemaname = 'public' AND tablename = :t"), {"t": table})).all())
    for old in sorted(have):
        if old.startswith(INSERT_POLICY_PREFIX) and old not in names.values():
            await conn.exec_driver_sql(f"DROP POLICY {_ident(old)} ON {t}")
    who = _filter_expr({s: "true" for s in checks})
    rows = _filter_expr(checks)
    sql = {"SELECT": f"USING ({who})", "UPDATE": f"USING ({who}) WITH CHECK ({who})", "INSERT": f"WITH CHECK ({rows})"}
    for cmd, name in names.items():
        if name not in have:
            await conn.exec_driver_sql(f"CREATE POLICY {_ident(name)} ON {t} FOR {cmd} TO PUBLIC {sql[cmd]}")


# ---------------------------------------------------------------- старт бэкенда и «Система»

@dataclass
class State:
    applied: bool = False
    configured: tuple[str, ...] = ()
    error: str = ""
    missing: tuple[str, ...] = field(default=SERVICES)


_state = State()


async def first_start(engine: AsyncEngine) -> bool:
    """Новая установка: бэкенд еще ни разу не завел администратора (пользователей нет)."""
    try:
        async with engine.connect() as conn:
            return not await conn.scalar(text("SELECT EXISTS (SELECT 1 FROM users)"))
    except SQLAlchemyError as exc:
        log.warning("database roles: cannot tell a new installation: %s", str(exc).splitlines()[0][:200])
        return False


async def apply(engine: AsyncEngine, settings) -> State:
    """При старте бэкенда. Неверный пароль роли - ValueError (бэкенд не стартует, как без
    KASKAN_SECRET_KEY). Новая установка без паролей ролей - тоже ValueError: иначе feeds, matcher
    и notifier молча работали бы учеткой владельца с полными правами. У работающей установки
    пустой пароль по-прежнему допустим (предупреждение в журнале и в «Системе»). Сбой базы (нет
    права CREATEROLE и т.п.) старт не роняет: сервисы с паролями не войдут, без паролей работают
    как раньше, а «Система» показывает ошибку."""
    global _state
    passwords = passwords_from(settings)
    url = connect_url(settings.db_url)
    validate(passwords, url.password or "", APP_PASSWORD_ENV if url.username == APP_ROLE else "KASKAN_DB_PASSWORD")
    configured = tuple(s for s in SERVICES if passwords[s])
    missing = tuple(s for s in SERVICES if not passwords[s])
    # бэкенд без своей роли (пустой KASKAN_DB_PASSWORD_APP) ходит учеткой суперпользователя
    backend_owner = url.username == OWNER_ROLE
    if (missing or backend_owner) and await first_start(engine):
        envs = ([APP_PASSWORD_ENV] if backend_owner else []) + [password_env(s) for s in missing]
        subjects = (["the backend"] if backend_owner else []) + (["these services"] if missing else [])
        who = " and ".join(subjects)
        verb = "connects" if subjects == ["the backend"] else "connect"
        raise ValueError(
            f"{', '.join(envs)}: required for a new installation, otherwise {who} {verb} as the PostgreSQL "
            f"superuser {OWNER_ROLE} with full access. Set each to its own value (openssl rand -hex 32, see "
            "README, database roles)")
    try:
        async with engine.begin() as conn:
            await ensure(conn, passwords)
    except SQLAlchemyError as exc:
        reason = str(getattr(exc, "orig", None) or exc).splitlines()[0][:300]
        log.error("database roles not applied: %s", reason)
        _state = State(applied=False, configured=(), error=reason, missing=SERVICES)
        return _state
    if missing:
        log.warning("database roles: %s connect as the owner role %s with full access; set %s (README, "
                    "database roles)", ", ".join(missing), OWNER_ROLE, ", ".join(password_env(s) for s in missing))
    if backend_owner:
        log.warning("database roles: the backend connects as the PostgreSQL superuser %s; set %s (README, "
                    "database roles)", OWNER_ROLE, APP_PASSWORD_ENV)
    _state = State(applied=True, configured=configured, error="", missing=missing)
    return _state


def state() -> State:
    return _state


async def status(db: AsyncSession) -> dict:
    """Для раздела «Система»: задан ли пароль роли и какой ролью сервис сейчас подключен."""
    rows = (await db.execute(text(
        "SELECT application_name, usename FROM pg_stat_activity "
        "WHERE datname = current_database() AND application_name LIKE 'kaskan-%'"))).all()
    user, superuser = (await db.execute(text(
        "SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user"))).one()
    services = []
    for svc in SERVICES:
        users = sorted({str(u) for app, u in rows if app == f"kaskan-{svc}" and u})
        services.append({"service": svc, "role": ROLES[svc], "env": password_env(svc),
                         "configured": svc in _state.configured, "connected_as": users})
    return {"applied": _state.applied, "error": _state.error, "owner": OWNER_ROLE, "services": services,
            # бэкенд: какой ролью подключен и суперпользователь ли это (пустой KASKAN_DB_PASSWORD_APP)
            "backend": {"role": APP_ROLE, "env": APP_PASSWORD_ENV, "connected_as": str(user),
                        "superuser": bool(superuser)}}
