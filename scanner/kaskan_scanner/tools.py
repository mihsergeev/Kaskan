"""Внешние инструменты: Nuclei, testssl.sh, ssh-audit.

Каждый запускается отдельным процессом в своей группе с ограничением по
времени; по таймауту и при отмене задачи группа останавливается целиком:
SIGTERM, через KILL_GRACE секунд SIGKILL. Цели передаются только
как разрешенные IP: имя хоста идет в заголовок Host и SNI, поэтому инструмент
не может сам отрезолвить имя в другой адрес. Перенаправления Nuclei не
выполняет (-dr). Публичные OAST-серверы не используются; для слепых активных проверок можно
подключить СВОЮ службу interactsh (-iserver/-itoken, только при активном скане, nuclei_dast_args),
без нее активные проверки идут без внешних колбэков (-ni). Шаблоны, которые сами
ходят на чужой хост (@Host: https://api.github.com - так nuclei проверяет найденный
ключ у его сервиса), не запускаются никогда: панель не пользуется чужими учетными
данными (external_host_templates).
"""

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import signal
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit, urlunsplit

from kaskan_scanner import crawl, nucleisafe, tplverify
from kaskan_scanner.findings import from_cvss, make, mask
from kaskan_scanner.text import clean

BUILTIN_TEMPLATES = Path(os.environ.get("KASKAN_NUCLEI_TEMPLATES", "/opt/nuclei-templates"))
# Общий том (только чтение), куда сервис feeds кладет свежие шаблоны. Его пишет другой контейнер: сканер берет
# оттуда шаблоны только в режиме latest и только сверенные им самим с релизом (tplverify)
SHARED_TEMPLATES = Path(os.environ.get("KASKAN_NUCLEI_DIR", "/data/nuclei"))


def templates() -> tuple[Path, str]:
    """Каталог шаблонов и его версия: в режиме latest - сверенный каталог общего тома, иначе (pinned, том не
    сверен или изменился после сверки) - встроенные в образ."""
    if tplverify.SOURCE == "latest":
        found = tplverify.shared_current(SHARED_TEMPLATES)
        if found is not None and tplverify.verified(found[0]):
            return found
    return BUILTIN_TEMPLATES, "builtin"

# authenticated - шаблоны входят под учетной записью (часть со своими логином и паролем): панель не входит
# в системы; instrusive - опечатка тега intrusive в части шаблонов (CVE-2024-5276 создает пользователя)
NUCLEI_EXCLUDED_TAGS = ("dos,fuzz,intrusive,instrusive,bruteforce,brute-force,default-login,authenticated,headless,"
                        "oast,osint")
# Шаблоны, которые меняют состояние цели, входят в нее или ходят на чужие хосты, но тегами не отмечены
# (chamilo-lms-sqli пишет в базу, CVE-2021-29203 сбрасывает пароль администратора...): разбор в
# nuclei_review.json, признаки - nucleisafe.py. Исключаются во всех прогонах.
NUCLEI_EXCLUDED_IDS = sorted(nucleisafe.load_review()["excluded"])
# каталоги шаблонов, которые на этом этапе не запускаются никогда; credential-stuffing - проверка учетных
# данных входом в облачные сервисы и в саму цель; token-spray - проверка учетных
# данных, token-spray - проверка найденного ключа запросом к его сервису (api.github.com, Slack, Stripe...)
NUCLEI_EXCLUDED_DIRS = ["http/fuzzing/", "http/default-logins/", "http/credential-stuffing/", "http/token-spray/",
                        "dast/", "headless/", "code/", "file/", "javascript/", "cloud/", "workflows/", "helpers/"]
_EXCLUDED_TAG_SET = set(NUCLEI_EXCLUDED_TAGS.split(","))
# -mhe: после стольких сетевых ошибок nuclei молча снимает адрес с прогона (код выхода 0, проверено на 3.11.1).
# Такой прогон неполный: что не проверено, считает http_gaps (-elog и итог -stats). Действует только на шаблоны
# http: сетевые nuclei с прогона не снимает, их неполноту считает network_gaps по упавшим шаблонам.
NUCLEI_MAX_HOST_ERRORS = 30
NUCLEI_RATE = ["-c", "25", "-rl", "50", "-bs", "10", "-timeout", "6", "-retries", "1",
               "-mhe", str(NUCLEI_MAX_HOST_ERRORS)]
# Активные проверки (DAST): fuzz-шаблоны включаем без разрушающих тегов. Темп мягче, чем у безопасного
# набора. Слепые проверки (blind SSRF/SSTI/command injection/XXE) работают только через out-of-band
# сервер: без своей службы interactsh ставим -ni (внешних колбэков нет, oast-шаблоны исключены), с ней -
# добавляем -iserver/-itoken и слепые шаблоны идут (nuclei_dast_args). oast в исключающие теги не входит:
# слепые шаблоны отбирает сам nuclei по наличию interactsh (-ni), а не по тегу.
DAST_EXCLUDED_TAGS = "dos,intrusive,instrusive,bruteforce,brute-force,default-login,authenticated,headless,osint"
DAST_RATE = ["-c", "20", "-rl", "40", "-bs", "10", "-timeout", "8", "-retries", "1",
             "-mhe", str(NUCLEI_MAX_HOST_ERRORS)]
STATS_INTERVAL = 3600  # промежуточная статистика nuclei не нужна, берется итоговая запись в конце прогона
# итог в stderr одной строкой JSON: сколько шаблонов загружено, запросов отправлено и ошибок (nuclei_stats)
STATS_ARGS = ["-stats", "-sj", "-si", str(STATS_INTERVAL)]
# Ссылки изменяющих действий фаззер не трогает: тот же фильтр, что у обхода сайта (crawl.changes) - пути, слова
# действий и параметры со значением-действием (?action=ADD2BASKET, ?op=del). Адреса из списка -l nuclei по -cos не
# отсекает (проверено на 3.11.1), их фильтрует nuclei_dast; -cos - для адресов, которые nuclei найдет сам
DAST_OUT_OF_SCOPE = crawl.go_pattern()


# сколько ждать выхода после SIGTERM, прежде чем добить группу SIGKILL
KILL_GRACE = 10.0
_stopping: set[asyncio.Task] = set()


class ToolError(Exception):
    pass


def _signal_group(pgid: int, sig: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, sig)


async def _stop_group(proc: asyncio.subprocess.Process, grace: float) -> None:
    if proc.returncode is None:
        _signal_group(proc.pid, signal.SIGTERM)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), grace)
    # SIGKILL всей группе и после выхода лидера: дочерние процессы могли пережить SIGTERM
    _signal_group(proc.pid, signal.SIGKILL)
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(proc.wait(), grace)


async def stop(proc: asyncio.subprocess.Process, grace: float | None = None) -> None:
    """Останавливает процесс, запущенный с start_new_session, вместе с группой: SIGTERM, затем SIGKILL.

    Повторная отмена задачи не прерывает остановку: она доводится до SIGKILL в фоне."""
    task = asyncio.create_task(_stop_group(proc, KILL_GRACE if grace is None else grace))
    _stopping.add(task)
    task.add_done_callback(_stopping.discard)
    await asyncio.shield(task)


async def run(argv: list[str], limit_s: float, cwd: Path, env: dict[str, str] | None = None) -> tuple[int, str]:
    """Код возврата и хвост stderr. По таймауту и при отмене группа процессов останавливается.
    env - добавить к окружению процесса."""
    proc = await asyncio.create_subprocess_exec(
        *argv, cwd=cwd, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE, start_new_session=True,
        env={**os.environ, **env} if env else None,
    )
    try:
        _, err = await asyncio.wait_for(proc.communicate(), limit_s)
    except (TimeoutError, asyncio.CancelledError):
        await stop(proc)
        raise
    return proc.returncode or 0, clean_lines((err or b"")[-2000:], 2000)


def clean_lines(value: bytes, limit: int) -> str:
    """Хвост stderr без управляющих символов, с переводами строк: по строкам tool_failure выбирает причину сбоя."""
    lines = (clean(line, limit) for line in value.decode("utf-8", "replace").splitlines())
    return "\n".join(line for line in lines if line)[-limit:]


# Строки stderr, которые не объясняют сбой: предупреждения и сведения при старте (sonic/ast у nuclei: «WARNING:
# sonic/ast only supports ...»), строки статистики -stats -sj
_STDERR_NOISE = re.compile(r"^(?:\[(?:WRN|INF|DBG|VER)\]|WARNING\b|WARN\b|INFO\b|\{)", re.I)
_STDERR_CAUSE = re.compile(r"\[(?:FTL|ERR)\]|\bpanic:|fatal error|\berror\b|killed|out of memory", re.I)


def tool_failure(tool: str, code: int, err: str) -> str:
    """Текст сбоя инструмента для errors задачи и журнала ошибок панели: код выхода или сигнал (-9 - SIGKILL, обычно
    по памяти) и строка stderr, которая объясняет сбой, а не первая попавшаяся (предупреждение при старте)."""
    what = f"{tool} exit {code}"
    if code < 0:
        with contextlib.suppress(ValueError):
            what += f" ({signal.Signals(-code).name})"
    lines = [line.strip() for line in _STATS.sub("", err).splitlines()]
    useful = [line for line in lines if line and not _STDERR_NOISE.match(line)]
    cause = next((line for line in useful if _STDERR_CAUSE.search(line)), useful[-1] if useful else "")
    return f"{what}: {cause[:160]}" if cause else what


def _host_url(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


# ---------------------------------------------------------------- Nuclei
def nuclei_env(tpl: Path) -> dict[str, str]:
    """Каталог шаблонов для самого nuclei. Без него nuclei считает своим каталог из конфига в HOME
    (/tmp/nuclei-templates, его нет) и отказывает шаблонам в файлах-помощниках из helpers/ (версии
    плагинов WordPress, списки путей): «access to helper file ... denied», шаблон молча не загружается."""
    return {"NUCLEI_TEMPLATES_DIR": str(tpl)}


_EXTERNAL_HOST = re.compile(rb"^[ \t]*@Host:[ \t]*https?://", re.M)
_external_cache: dict[str, list[str]] = {}


def external_host_templates(tpl: Path) -> list[str]:
    """Шаблоны http/ и dast/, которые шлют запрос на заданный в них чужой хост: @Host: https://...,
    self-contained или абсолютный адрес не на объект в raw-запросе или path, в том числе с переменной
    в имени (https://{{region}}.amazonaws.com; nucleisafe.foreign_target).

    Так шаблоны токенов проверяют найденный ключ у его сервиса (GET api.github.com/user с ключом,
    Slack, Stripe, Telegram...), а пара CVE-шаблонов узнает свой внешний адрес. Пользоваться чужим
    ключом панель не должна, и цель скана - только объект: такие шаблоны исключаются из всех прогонов.
    Список считается один раз на каталог шаблонов (их версия меняет путь). Это тысячи файлов: из
    асинхронного кода - через warm() в потоке, не в цикле событий."""
    key = str(tpl)
    if key not in _external_cache:
        found: list[str] = []
        for top in ("http", "dast"):
            root = tpl / top
            if not root.is_dir():
                continue
            for f in sorted(root.rglob("*.yaml")):
                try:
                    data = f.read_bytes()
                except OSError:
                    continue
                if (b"@Host:" in data and _EXTERNAL_HOST.search(data)) or (
                        (b"self-contained" in data or b"://" in data)
                        and nucleisafe.foreign_target(data.decode("utf-8", "replace"))):
                    found.append(str(f))
        _external_cache[key] = found
    return _external_cache[key]


def exclude_external(tpl: Path) -> list[str]:
    return [arg for f in external_host_templates(tpl) for arg in ("-et", f)]


_blocked_cache: dict[str, list[str]] = {}
DUPLICATE_DIGEST = "duplicate"  # не совпадает ни с одним отпечатком разбора (12 hex)


def nuclei_flagged(tpl: Path) -> dict[str, tuple[str, str, dict[str, str]]]:
    """Шаблоны каталога с признаками изменения состояния (nucleisafe.signals): id -> (путь, отпечаток, признаки).
    Только те, что могут запуститься: без исключенных каталогов и тегов, без уровня info вне наборов panels,
    expose и tech."""
    skip = [tpl / d for d in NUCLEI_EXCLUDED_DIRS if d != "dast/"]
    info_sets = [tpl / d for d in (PANELS_DIR, TECH_DIR, *(path for path, _g, _s in EXPOSE_SETS))]
    never = {"dast": set(DAST_EXCLUDED_TAGS.split(","))}
    found: dict[str, tuple[str, str, dict[str, str]]] = {}
    for top in ("http", "network", "dns", "dast"):
        root = tpl / top
        if not root.is_dir():
            continue
        for f in sorted(root.rglob("*.yaml")):
            if any(f.is_relative_to(d) for d in skip):
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if nucleisafe.template_tags(text) & never.get(top, _EXCLUDED_TAG_SET):
                continue
            if (top != "dast" and nucleisafe.template_severity(text) == "info"
                    and not any(f == d or f.is_relative_to(d) for d in info_sets)):
                continue
            if (sig := nucleisafe.signals(text)) and (tid := nucleisafe.template_id(text)):
                digest = nucleisafe.request_digest(text)
                if tid in found and found[tid][1] != digest:
                    # два файла с признаками и одним id: разбор привязан к одному отпечатку, а -eid снимает id
                    # целиком - такой id считается неразобранным (иначе второй файл шел бы под разбором первого)
                    sig, digest = {**found[tid][2], **sig, "duplicate-id": found[tid][0]}, DUPLICATE_DIGEST
                found[tid] = (str(f), digest, sig)
    return found


def nuclei_blocked_ids(tpl: Path) -> list[str]:
    """Шаблоны с признаками изменения состояния, которых нет в разборе (nucleisafe): новые в обновленном
    каталоге или с поменявшимися запросами. Пока их не разобрали, они не запускаются: каталог на панелях
    обновляется сам. Считается один раз на каталог шаблонов (версия меняет путь)."""
    key = str(tpl)
    if key not in _blocked_cache:
        _blocked_cache[key] = sorted(nucleisafe.unreviewed(nuclei_flagged(tpl)))
    return _blocked_cache[key]


async def warm(tpl: Path) -> None:
    """Списки исключений каталога шаблонов (тысячи файлов YAML) - в потоке, а не в цикле событий: иначе
    первый прогон nuclei на новом каталоге останавливал бы пульс и остальные задачи сканера на секунды.
    Две задачи сразу посчитают одно и то же дважды - не страшно, кэш один."""
    key = str(tpl)
    if key not in _external_cache:
        await asyncio.to_thread(external_host_templates, tpl)
    if key not in _blocked_cache:
        await asyncio.to_thread(nuclei_blocked_ids, tpl)


def exclude_ids(tpl: Path, extra: tuple[str, ...] | list[str] = ()) -> list[str]:
    """-eid для любого прогона: исключенные по разбору, еще не разобранные с признаками и свои (extra)."""
    return ["-eid", ",".join(sorted({*NUCLEI_EXCLUDED_IDS, *nuclei_blocked_ids(tpl), *extra}))]


def nuclei_args(targets_file: Path, out: Path, kind: str, hostname: str | None,
                tpl: Path | None = None, skip_tags: tuple[str, ...] = ()) -> list[str]:
    """skip_tags - теги семейств продуктов, которых на целях нет (отбор шаблонов http, NUCLEI_FAMILIES)."""
    tpl = tpl or BUILTIN_TEMPLATES
    base = ["nuclei", "-l", str(targets_file), "-duc", "-ni", "-dr", "-or", "-ot", "-nc", "-silent",
            "-jsonl", "-o", str(out), "-elog", str(elog_path(out)), "-severity", "low,medium,high,critical",
            "-etags", NUCLEI_EXCLUDED_TAGS, *NUCLEI_RATE, *STATS_ARGS]
    for d in NUCLEI_EXCLUDED_DIRS:
        base += ["-et", str(tpl / d)]
    base += [*exclude_ids(tpl), *exclude_external(tpl)]
    if kind == "http":
        base += ["-t", str(tpl / "http"), "-pt", "http"]
        if skip_tags:
            base += ["-etags", ",".join(skip_tags)]
        if hostname:
            base += ["-H", f"Host: {hostname}", "-sni", hostname]
    elif kind == "network":
        base += ["-t", str(tpl / "network"), "-pt", "tcp"]
    elif kind == "dns":
        base += ["-t", str(tpl / "dns"), "-pt", "dns"]
    return base


def parse_nuclei(lines: list[str], source: str) -> list[dict]:
    out = []
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        info = d.get("info") or {}
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        score = cls.get("cvss-score")
        extracted = [mask(str(x)) for x in (d.get("extracted-results") or [])[:5]]
        matcher = clean(d.get("matcher-name") or "", 80)
        rule = clean(d.get("template-id") or "unknown", 120) + (f":{matcher}" if matcher else "")
        evidence = "; ".join(filter(None, [matcher, ", ".join(extracted)]))
        refs = info.get("reference") or []
        out.append(make(
            source, f"nuclei.{rule}", info.get("name") or d.get("template-id", ""),
            info.get("severity") or "info", d.get("matched-at") or d.get("host") or "",
            evidence=evidence, description=info.get("description") or "",
            remediation=info.get("remediation") or "", cves=cves if isinstance(cves, list) else [],
            cvss=score if isinstance(score, int | float) else None,
            references=refs if isinstance(refs, list) else [],
        ))
    return [f for f in out if f["severity"] != "info"]


async def nuclei(kind: str, targets: list[str], workdir: Path, hostname: str | None, limit_s: float,
                 skip_tags: tuple[str, ...] = (), stats: dict | None = None, name: str = "",
                 incomplete: list[str] | None = None, failed: dict[str, list[str]] | None = None) -> list[dict]:
    """stats - заполнить итогом nuclei: templates, requests, errors. name - свое имя файлов прогона.
    incomplete - дописать цели, которые прогон проверил не целиком (http_gaps, для network - network_gaps).
    failed - место -> начала rule_id шаблонов, упавших там по сети; без него такие места целиком идут в
    incomplete."""
    if not targets:
        return []
    name = name or kind
    tfile = workdir / f"nuclei-{name}-targets.txt"
    out = workdir / f"nuclei-{name}.jsonl"
    tfile.write_text("\n".join(targets) + "\n")
    tpl, _version = templates()
    await warm(tpl)
    code, err = await run(nuclei_args(tfile, out, kind, hostname, tpl, skip_tags), limit_s, workdir, nuclei_env(tpl))
    if stats is not None:
        stats.update(nuclei_stats(err))
    if kind == "network":
        lines = await network_outcome(code, err, out, targets, tpl, incomplete, failed)
        return parse_nuclei(lines, f"nuclei_{kind}")
    lines = await nuclei_outcome(kind, code, err, out, targets, incomplete, failed, tpl)
    return parse_nuclei(lines, "nuclei" if kind == "http" else f"nuclei_{kind}")


# ---------------------------------------------------------------- полнота прогона nuclei
# Файл -o nuclei создает сразу при старте (проверено на 3.11.1): по его наличию нельзя судить, что прогон
# прошел. Убитый процесс (SIGKILL по памяти, код -9) оставляет пустой или неполный файл, а сработавший -mhe
# снимает адрес с прогона молча, с кодом 0. Поэтому:
# - ненулевой код - ToolError: источник не попадает в coverage, прошлые находки не закрываются;
# - что не проверено по журналу ошибок (-elog), считает http_gaps (по шаблонам) и network_gaps;
# - ошибок по итогу -stats не меньше NUCLEI_ERROR_SHARE от запросов - не целиком проверены все цели прогона
#   (ошибки не всегда удается отнести к адресу). Такие цели вызывающий кладет в result["unchecked_by"].
#
# Счетчик errors в -stats к адресу не привязан, и журнал -elog объясняет его не весь (nuclei 3.11.1, исходники
# pkg/progress и pkg/protocols/http|network/request.go): у http каждая строка журнала - это IncrementErrorsBy(1)
# в той же ветке, а в последовательном пути (почти все шаблоны) еще и IncrementFailedRequestsBy(1), то есть
# строка дает в errors 1 или 2; без строки журнала errors растет при ошибках до отправки (подпись, клиент,
# генератор запросов). Поэтому долю ошибок «по цели» из -stats не посчитать: запросов по цели итог не дает.
# В смешанном прогоне (несколько целей) порог считается по ошибкам, которых журнал не объясняет: из errors и
# requests вычитается по одной на строку журнала (нижняя граница вклада строки - больше вычитать нельзя, иначе
# необъясненные ошибки спрятались бы). Ошибки из журнала разбирают по своим целям http_gaps и network_gaps.
# Проверено на живом nuclei 3.11.1 (шаблоны http/exposures/configs, сеть none): здоровая цель + сброс соединения
# - errors 324, requests 961, строк журнала 238 (все на сбрасывающей цели): по сырому итогу 324 >= 0.3 * 961 и
# здоровая цель тоже была «проверена не целиком», за вычетом журнала 86 < 0.3 * 723 - только по шаблонам
# сбрасывающей цели. Здоровая + tarpit - 356, 948, 270 строк: так же. Прогон с одной целью - как раньше, по
# сырому итогу: все ошибки там и так ее.
NUCLEI_ERROR_SHARE = 0.3
MAX_ELOG_BYTES = 64 * 1024 * 1024


def error_share(stats: dict[str, int], targets: list[str], logged: int) -> bool:
    """Большая доля ошибок в итоге -stats: тогда все цели прогона проверены не целиком. logged - строк в -elog:
    в прогоне с несколькими целями они вычитаются из errors и requests (их разбирают по целям)."""
    errors, requests = stats.get("errors", 0), stats.get("requests", 0)
    if len(targets) > 1:
        errors, requests = errors - logged, requests - logged
    return errors >= NUCLEI_MAX_HOST_ERRORS and errors >= NUCLEI_ERROR_SHARE * max(requests, 1)


def elog_path(out: Path) -> Path:
    """Журнал ошибок запросов nuclei (-elog): рядом с выводом, во временном каталоге задачи."""
    return out.with_name(out.stem + ".errors.jsonl")


def target_address(value: str) -> tuple[str, int] | None:
    """(адрес, порт) цели nuclei (http(s)://IP:порт/..., IP:порт) или поля address журнала ошибок
    ([2001:db8::1]:443). IPv6 - в сжатой форме, без скобок."""
    v = value.strip()
    try:
        if "://" in v:
            u = urlsplit(v)
            host, port = (u.hostname or ""), u.port or {"https": 443, "http": 80}.get(u.scheme)
        elif v.startswith("["):
            host, _, rest = v[1:].partition("]:")
            port = int(rest)
        elif v.count(":") == 1:
            host, rest = v.split(":")
            port = int(rest)
        else:
            return None
    except ValueError:
        return None
    host = host.strip("[]").lower()
    with contextlib.suppress(ValueError):
        host = str(ipaddress.ip_address(host))
    return (host, port) if host and port else None


async def nuclei_outcome(name: str, code: int, err: str, out: Path, targets: list[str],
                         incomplete: list[str] | None, failed: dict[str, list[str]] | None = None,
                         tpl: Path | None = None, rule_of: Callable[[str, Path, dict], str] | None = None
                         ) -> list[str]:
    """Строки вывода прогона http. Ненулевой код (в том числе -9 от SIGKILL) - ToolError, даже если файл -o есть:
    nuclei создает его при старте. Цели, проверенные не целиком, - в incomplete, шаблоны, упавшие на цели, - в
    failed (http_gaps; без failed такие цели целиком идут в incomplete). rule_of - начало rule_id находок шаблона
    по его пути (по умолчанию nuclei.<id>, как parse_nuclei)."""
    if code != 0:
        raise ToolError(tool_failure(f"nuclei {name}", code, err))
    if incomplete is not None:
        whole, by_place = await asyncio.to_thread(http_gaps, targets, elog_path(out), nuclei_stats(err),
                                                  tpl or BUILTIN_TEMPLATES, rule_of or template_rule)
        incomplete += whole
        if failed is None:
            incomplete += list(by_place)
        else:
            for place, rules in by_place.items():
                failed[place] = sorted({*failed.get(place, []), *rules})
    return await asyncio.to_thread(_output_lines, out)


# ---------------------------------------------------------------- полнота прогона nuclei http по шаблонам
# Проверено на nuclei 3.11.1 (сервер, который сбрасывает соединение на /.git, /.env, /config*, и tarpit, который
# принимает соединение и молчит, рядом с обычным; шаблоны http/exposures/configs): сброс соединения (kind
# unknown-error, connection reset by peer) -mhe не считает - адрес получил все запросы, включая повторы, 21 шаблон
# из 152 упал, остальные отработали. Таймауты (network-temporary-error) считает: tarpit получил чуть больше
# половины запросов и был снят молча, шаблоны после снятия в журнал не попадают. Поэтому:
# - ошибок, которые считает -mhe (временные и постоянные сетевые, а также без kind), по адресу не меньше
#   HTTP_COUNTED_ERRORS - адрес мог быть снят, проверен не целиком (порог вдвое ниже -mhe: считает ли nuclei
#   повторы отдельно, по журналу не видно);
# - остальные ошибки - не проверены только шаблоны, которые упали: их находки на месте не закрываются, находки
#   остальных шаблонов - закрываются. Раньше до 30 ошибок не держалось ничего (ложное «исправлено» у упавшего
#   шаблона), а с 30 - все находки источника на месте (WAF, который сбрасывает /.git и /.env, держал их вечно).
HTTP_COUNTED_ERRORS = NUCLEI_MAX_HOST_ERRORS // 2
_UNCOUNTED_KINDS = frozenset({"unknown-error"})


def http_failures(elog: Path, limit: int | None = None
                  ) -> tuple[dict[tuple[str, int], set[str]], dict[tuple[str, int], int], bool, int]:
    """Журнал -elog прогона http: (адрес, порт) -> пути упавших шаблонов, (адрес, порт) -> число ошибок, которые
    считает -mhe, прочитан ли журнал целиком, всего строк-ошибок (и по чужим адресам). Адрес - поле address (куда
    шаблон подключался), иначе input."""
    limit = MAX_ELOG_BYTES if limit is None else limit
    found: dict[tuple[str, int], set[str]] = {}
    counted: dict[tuple[str, int], int] = {}
    read = lines = 0
    try:
        with elog.open("rb") as f:
            for raw in f:
                read += len(raw)
                if read > limit:
                    return found, counted, False, lines
                try:
                    d = json.loads(raw)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(d, dict):
                    continue
                lines += 1
                where = target_address(str(d.get("address") or "")) or target_address(str(d.get("input") or ""))
                if where is None:
                    continue
                found.setdefault(where, set()).add(d.get("template") if isinstance(d.get("template"), str) else "")
                if d.get("kind") not in _UNCOUNTED_KINDS:
                    counted[where] = counted.get(where, 0) + 1
    except FileNotFoundError:
        return found, counted, True, lines  # nuclei пишет журнал, только если были ошибки
    except OSError:
        return found, counted, False, lines
    return found, counted, True, lines


def http_gaps(targets: list[str], elog: Path, stats: dict[str, int], tpl: Path,
              rule_of: Callable[[str, Path, dict], str]) -> tuple[list[str], dict[str, list[str]]]:
    """Что прогон nuclei http (panels, tech, expose, dast) не проверил: (цели целиком, цель -> начала rule_id
    упавших там шаблонов). Целиком - все цели при большой доле ошибок в итоге -stats (error_share) или нечитаемом
    журнале; цель - если по ее адресу ошибок, которые считает -mhe, не меньше HTTP_COUNTED_ERRORS, упал шаблон, чьих
    находок не определить, или упавших шаблонов больше MAX_FAILED_RULES. Ошибка по адресу, которого нет среди целей,
    но на том же хосте (шаблон со своим портом), относится ко всем целям этого хоста."""
    found, counted, whole, logged = http_failures(elog)
    if not whole or error_share(stats, targets, logged):
        return list(targets), {}
    by_addr: dict[tuple[str, int], list[str]] = {}
    for t in targets:
        if a := target_address(t):
            by_addr.setdefault(a, []).append(t)
    incomplete: list[str] = []
    failed: dict[str, set[str]] = {}
    cache: dict[str, str] = {}
    for addr, paths in sorted(found.items()):
        # свой порт в адресе шаблона ({{Host}}:9182) - ошибка относится ко всем целям этого хоста
        own = by_addr.get(addr) or [t for a, ts in by_addr.items() if a[0] == addr[0] for t in ts]
        if not own:
            continue
        rules = {rule_of(path, tpl, cache) for path in paths}
        if counted.get(addr, 0) >= HTTP_COUNTED_ERRORS or "" in rules or len(rules) > MAX_FAILED_RULES:
            incomplete += own
        else:
            for t in own:
                failed.setdefault(t, set()).update(rules)
    incomplete = list(dict.fromkeys(incomplete))
    return incomplete, {t: sorted(r) for t, r in failed.items() if t not in incomplete}


# ---------------------------------------------------------------- полнота прогона nuclei network
# Для сетевых шаблонов -mhe не действует: nuclei 3.11.1 считает ошибки адреса только для протокола http
# (hosterrorscache.checkError: protoType != "http" - не считать). Проверено на живых службах: Redis 6.0.5 без пароля
# и с requirepass, tarpit (принимает соединение и молчит) и служба, которая сразу закрывает соединение, - все
# сетевые шаблоны отработали до конца (запросов ~60 из ~70 ожидаемых у всех четырех), и каждый упавший записан в
# -elog отдельно. У живого Redis в журнале ~50 строк i/o timeout: шаблоны шлют чужие байты без перевода строки (Redis
# ждет конца команды и молчит) или ждут ответ длиннее, чем дает Redis. Порог NUCLEI_MAX_HOST_ERRORS по адресу так
# объявлял Redis «проверенным не целиком» в каждом скане. Сам exposed-redis в журнал не попадает: Redis ответил
# (без пароля - INFO, с паролем - -NOAUTH), шаблон отработал и сработал или нет.
# По тексту ошибки ответившую службу от tarpit не отличить: у обоих «i/o timeout» (network-temporary-error), у
# сразу закрывающей - EOF, connection reset. Поэтому неполнота считается по шаблонам: место не проверено только для
# шаблонов, упавших на нем (их находки не закрываются), остальные шаблоны там отработали. У tarpit падают все
# шаблоны - все его находки остаются, как и раньше.
MAX_FAILED_RULES = 300  # шаблонов с ошибкой на одном месте; больше - место целиком в incomplete


def elog_failures(elog: Path, limit: int | None = None) -> tuple[dict[tuple[str, int], set[str]], bool, int]:
    """Шаблоны с ошибкой запроса по адресам из -elog: (адрес, порт) -> пути шаблонов. Строка идет и к цели (input),
    и к адресу, куда шаблон подключался (address: у части шаблонов свой порт). Второе значение - журнал прочитан
    целиком (не больше limit и файл открылся); иначе ошибки неизвестны. Третье - всего строк-ошибок."""
    limit = MAX_ELOG_BYTES if limit is None else limit
    found: dict[tuple[str, int], set[str]] = {}
    read = lines = 0
    try:
        with elog.open("rb") as f:
            for raw in f:
                read += len(raw)
                if read > limit:
                    return found, False, lines
                try:
                    d = json.loads(raw)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(d, dict):
                    continue
                lines += 1
                path = d.get("template") if isinstance(d.get("template"), str) else ""
                for key in ("input", "address"):
                    if where := target_address(str(d.get(key) or "")):
                        found.setdefault(where, set()).add(path)
    except FileNotFoundError:
        return found, True, lines  # nuclei пишет журнал, только если были ошибки
    except OSError:
        return found, False, lines
    return found, True, lines


def template_rule(path: str, tpl: Path, cache: dict[str, str]) -> str:
    """Начало rule_id находок шаблона (nuclei.<id>, как parse_nuclei) по его пути из журнала. "" - шаблон не из
    каталога шаблонов или без id: какие находки он давал, неизвестно."""
    if path not in cache:
        rule = ""
        p = Path(path)
        with contextlib.suppress(OSError, ValueError):
            if p.suffix in (".yaml", ".yml") and p.resolve().is_relative_to(tpl.resolve()):
                if tid := nucleisafe.template_id(p.read_text(encoding="utf-8", errors="replace")):
                    rule = "nuclei." + clean(tid, 120)
        cache[path] = rule
    return cache[path]


def panel_rule(path: str, tpl: Path, cache: dict[str, str]) -> str:
    """Начало rule_id находок шаблона прохода panels (panel.<id>, parse_panels)."""
    rule = template_rule(path, tpl, cache)
    return "panel." + rule.removeprefix("nuclei.") if rule else ""


def expose_rule(path: str, tpl: Path, cache: dict[str, str]) -> str:
    """Начало rule_id находок шаблона прохода expose (web.<группа>.<id>, parse_expose); "" - группы нет."""
    rule = template_rule(path, tpl, cache)
    group = expose_group(path)
    return f"web.{group[0]}.{rule.removeprefix('nuclei.')}" if rule and group else ""


def _place(addr: tuple[str, int]) -> str:
    return f"[{addr[0]}]:{addr[1]}" if ":" in addr[0] else f"{addr[0]}:{addr[1]}"


def network_gaps(targets: list[str], elog: Path, stats: dict[str, int],
                 tpl: Path) -> tuple[list[str], dict[str, list[str]]]:
    """Что прогон nuclei network не проверил: (места целиком, место -> начала rule_id упавших там шаблонов).
    Целиком - все цели при большой доле ошибок в итоге -stats (error_share; в network/request.go nuclei 3.11.1 каждый
    рост errors идет вместе со строкой журнала, так что вычет строк ничего необъясненного не прячет) или нечитаемом
    журнале, место - если там упал шаблон, чьих находок не определить (нет файла или id), или упавших шаблонов больше
    MAX_FAILED_RULES."""
    found, whole, logged = elog_failures(elog)
    if not whole or error_share(stats, targets, logged):
        return list(targets), {}
    places = {a: t for t in targets if (a := target_address(t))}
    hosts = {a[0] for a in places}
    incomplete: list[str] = []
    failed: dict[str, list[str]] = {}
    cache: dict[str, str] = {}
    for addr, paths in sorted(found.items()):
        if addr[0] not in hosts:
            continue
        place = places.get(addr) or _place(addr)
        rules = {template_rule(path, tpl, cache) for path in paths}
        if "" in rules or len(rules) > MAX_FAILED_RULES:
            incomplete.append(place)
        else:
            failed[place] = sorted(rules)
    return incomplete, failed


async def network_outcome(code: int, err: str, out: Path, targets: list[str], tpl: Path,
                          incomplete: list[str] | None, failed: dict[str, list[str]] | None) -> list[str]:
    """Строки вывода прогона nuclei network; ненулевой код - ToolError (nuclei_outcome). Места, проверенные не целиком,
    - в incomplete, упавшие на месте шаблоны - в failed (без failed - место целиком в incomplete)."""
    if code != 0:
        raise ToolError(tool_failure("nuclei network", code, err))
    if incomplete is not None:
        whole, by_place = await asyncio.to_thread(network_gaps, targets, elog_path(out), nuclei_stats(err), tpl)
        incomplete += whole
        if failed is None:
            incomplete += list(by_place)
        else:
            for place, rules in by_place.items():
                failed[place] = sorted({*failed.get(place, []), *rules})
    return await asyncio.to_thread(_output_lines, out)


# Вывод nuclei (-jsonl -or) - недоверенные данные: шаблон с экстрактором по телу ответа на тысячах путей дает строки
# в мегабайты. Больше предела вывод не читается: прогон - ToolError, источник вне coverage (а не «нет находок»)
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


def _output_lines(out: Path, limit: int | None = None) -> list[str]:
    limit = MAX_OUTPUT_BYTES if limit is None else limit
    try:
        size = out.stat().st_size
    except FileNotFoundError:
        return []
    if size > limit:
        raise ToolError(f"nuclei output is {size // (1024 * 1024)} MB, over the {limit // (1024 * 1024)} MB limit")
    return out.read_text(errors="replace").splitlines()


# ---------------------------------------------------------------- отбор шаблонов nuclei http по семействам продуктов
# Весь каталог http/ - около 5,8 тыс. шаблонов и 13,5 тыс. запросов на веб-точку (при -rl 50 почти 4,5 минуты).
# Треть запросов - шаблоны нескольких семейств продуктов, которым нечего найти там, где продукта нет: WordPress
# (~2,7 тыс. запросов), Grafana (~1,3 тыс., CVE-2021-43798 перебирает плагины), Zabbix, Gradio, Akamai, Joomla,
# GitLab. Шаблоны семейства (по тегам) не запускаются на цели, только если продукт там не виден ни одним способом:
# ни проходами nuclei panels и nuclei tech, ни определением службы (fingerprint), ни своими GET-пробами
# (Probe: главная, REST API WordPress, /api/health Grafana...). Проба без ответа, 429 или 5xx - продукт не
# исключен, семейство остается. Прочие шаблоны (общие и других продуктов) идут всегда: на реальных объектах
# находки дают и шаблоны продуктов, которых определение технологий не видит (экспортеры Prometheus, pprof, kubelet).


class Probe(NamedTuple):
    path: str
    pattern: str  # регулярное выражение (без учета регистра) по статусу, заголовкам и телу ответа
    headers: tuple[tuple[str, str], ...] = ()


class Family(NamedTuple):
    name: str
    tags: tuple[str, ...]  # теги шаблонов семейства: -etags, когда продукта на цели нет
    signs: frozenset[str]  # слова-признаки в выводе nuclei panels/tech и в определении службы
    probes: tuple[Probe, ...]  # свои GET-пробы; первая - главная страница (общая для всех семейств)


_WP = r"/wp-content/|/wp-includes/|wp-admin|api\.w\.org|wp-json|wordpress"
_WP_REST = r'"namespaces"\s*:|"wp/v2|api\.w\.org|"code"\s*:\s*"rest_'
NUCLEI_FAMILIES: tuple[Family, ...] = (
    Family("wordpress", ("wordpress", "wp-plugin", "wp-theme", "wp", "woocommerce"),
           frozenset({"wordpress", "wp", "woocommerce"}),
           (Probe("/", _WP), Probe("/wp-json/", _WP_REST), Probe("/?rest_route=/", _WP_REST),
            Probe("/wp-login.php", r"wp-login|wordpress|loginform"))),
    Family("grafana", ("grafana",), frozenset({"grafana"}),
           (Probe("/", r"grafana"), Probe("/login", r"grafana"), Probe("/api/health", r'"database"\s*:\s*"ok"'))),
    Family("zabbix", ("zabbix",), frozenset({"zabbix"}),
           (Probe("/", r"zabbix"), Probe("/zabbix.php", r"zabbix"), Probe("/zabbix/", r"zabbix"))),
    Family("gradio", ("gradio",), frozenset({"gradio"}), (Probe("/", r"gradio"),)),
    Family("gitlab", ("gitlab",), frozenset({"gitlab"}), (Probe("/", r"gitlab"), Probe("/users/sign_in", r"gitlab"))),
    Family("joomla", ("joomla",), frozenset({"joomla"}),
           (Probe("/", r"joomla|/media/jui/|/media/system/js/|option=com_"),
            Probe("/administrator/", r"joomla"))),
    # кэш Akamai называет себя только на отладочный Pragma (как шаблон akamai-detect)
    Family("akamai", ("akamai",), frozenset({"akamai"}),
           (Probe("/", r"akamai"), Probe("/", r"akamai", (("Pragma", "akamai-x-cache-on, akamai-x-get-cache-key"),)))),
)
_SIGN_WORD = re.compile(r"[a-z0-9]+")
_STATS_KEYS = ("templates", "requests", "total", "errors")
_STATS = re.compile(r'\{[^{}]*"templates"\s*:[^{}]*\}')
Fetch = Callable[[str, dict[str, str]], Awaitable[tuple[int | None, dict[str, str], str]]]


def sign_words(*values: object) -> set[str]:
    """Слова-признаки: строки и списки строк - в нижнем регистре, по буквам и цифрам («wordpress-login» -
    wordpress, login)."""
    words: set[str] = set()
    for value in values:
        for x in value if isinstance(value, list | tuple | set | frozenset) else [value]:
            if x:
                words.update(_SIGN_WORD.findall(str(x).lower()))
    return words


def parse_signs(lines: list[str]) -> dict[tuple[str, int], set[str]]:
    """Признаки продуктов по (адрес, порт) из вывода nuclei panels/tech: id шаблона, имя матчера, название,
    теги и CPE сработавшего шаблона."""
    out: dict[tuple[str, int], set[str]] = {}
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict) or (where := _origin(d)) is None:
            continue
        info = d.get("info") if isinstance(d.get("info"), dict) else {}
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        tags = info.get("tags")
        out.setdefault(where, set()).update(sign_words(
            d.get("template-id"), d.get("matcher-name"), info.get("name"), cls.get("cpe"),
            tags if isinstance(tags, list) else str(tags or "").split(",")))
    return out


# Ответы, по которым продукт не исключить: вход закрыт (401, 403 - часто WAF или страница входа самого продукта),
# предел запросов (429), ошибка сервера (5xx)
_UNCLEAR_STATUS = frozenset({401, 403, 429})


def probe_says(probe: Probe, status: int | None, headers: dict[str, str], body: str) -> bool | None:
    """Виден ли продукт по ответу пробы. None - не понять (нет ответа, 401, 403, 429, 5xx): продукт не исключен."""
    if status is None or status in _UNCLEAR_STATUS or status >= 500:
        return None
    text = "\n".join([str(status), *(f"{k}: {v}" for k, v in headers.items()), body])
    return re.search(probe.pattern, text, re.I) is not None


async def skip_families(fetch: Fetch, signs: set[str]) -> tuple[tuple[str, ...], int]:
    """Семейства, чьи шаблоны на этой цели можно не запускать, и сколько своих проб ушло. Семейство
    пропускается, только если признаков нет и каждая его проба ответила и продукта не показала.
    Одна проба (путь и заголовки) - не больше одного запроса на цель."""
    answers: dict[tuple[str, tuple], tuple[int | None, dict[str, str], str]] = {}
    skip = []
    for family in NUCLEI_FAMILIES:
        if family.signs & signs:
            continue
        for probe in family.probes:
            key = (probe.path, probe.headers)
            if key not in answers:
                answers[key] = await fetch(probe.path, dict(probe.headers))
            if probe_says(probe, *answers[key]) is not False:
                break
        else:
            skip.append(family.name)
    return tuple(skip), len(answers)


def family_tags(names: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    return tuple(tag for family in NUCLEI_FAMILIES if family.name in names for tag in family.tags)


def nuclei_stats(err: str) -> dict[str, int]:
    """Итог из последней записи статистики nuclei (-stats -sj): шаблонов загружено, запросов отправлено, ошибок.
    Хвост stderr от run() - одной строкой (переводы строк заменены пробелами)."""
    for raw in reversed(_STATS.findall(err)):
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if isinstance(d, dict):
            return {k: int(d[k]) for k in _STATS_KEYS if str(d.get(k, "")).isdigit()}
    return {}


async def nuclei_http(plan: list[tuple[str, tuple[str, ...]]], workdir: Path, hostname: str | None, limit_s: float,
                      findings: list[dict], runs: list[dict], incomplete: list[str] | None = None,
                      failed: dict[str, list[str]] | None = None) -> None:
    """Основной прогон nuclei http с отбором: plan - (цель, пропускаемые семейства). Цели с одинаковым набором -
    одним прогоном, прогоны по очереди (темп -rl общий на задачу), время - общее. Находки и сводка прогонов
    (targets, skipped, templates, requests) дописываются в findings и runs по мере готовности."""
    groups: dict[tuple[str, ...], list[str]] = {}
    for target, skip in plan:
        groups.setdefault(tuple(sorted(skip)), []).append(target)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limit_s
    for n, (skip, targets) in enumerate(sorted(groups.items())):
        left = deadline - loop.time()
        if left <= 5:
            raise TimeoutError("nuclei http: no time left")
        stats: dict = {}
        findings += await nuclei("http", targets, workdir, hostname, left, family_tags(skip), stats,
                                 name=f"http-{n}" if n else "http", incomplete=incomplete, failed=failed)
        runs.append({"targets": len(targets), "skipped": list(skip), **stats})


PANELS_DIR = "http/exposed-panels"
_VERSION_VALUE = re.compile(r"^v?\d+(\.\d+){0,3}([-.+][0-9A-Za-z]{1,12})?$")


def nuclei_panels_args(targets_file: Path, out: Path, hostname: str | None, tpl: Path) -> list[str]:
    """Открытые панели управления: шаблоны http/exposed-panels только уровня info. Уровни low и выше
    из того же каталога уже проходит основной прогон nuclei http, повторять их не нужно."""
    base = ["nuclei", "-l", str(targets_file), "-duc", "-ni", "-dr", "-or", "-ot", "-nc", "-silent",
            "-jsonl", "-o", str(out), "-elog", str(elog_path(out)), "-severity", "info", "-etags", NUCLEI_EXCLUDED_TAGS,
            "-t", str(tpl / PANELS_DIR), "-pt", "http", *NUCLEI_RATE, *STATS_ARGS, *exclude_ids(tpl),
            *exclude_external(tpl)]
    if hostname:
        base += ["-H", f"Host: {hostname}", "-sni", hostname]
    return base


def parse_panels(lines: list[str]) -> list[dict]:
    """Находки прохода по панелям: правило panel.<шаблон>, уровень low (панель видна из интернета),
    в доказательстве - название панели и извлеченная версия."""
    out = []
    seen: set[tuple[str, str]] = set()
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        info = d.get("info") or {}
        tid = clean(d.get("template-id") or "", 120)
        where = d.get("matched-at") or d.get("host") or ""
        if not tid or (tid, where) in seen:
            continue
        seen.add((tid, where))
        name = clean(info.get("name") or tid, 120)
        # номер версии показываем как есть, прочее извлеченное - маской (секретов не храним)
        extracted = [clean(str(x), 40) if _VERSION_VALUE.match(str(x)) else mask(str(x))
                     for x in (d.get("extracted-results") or [])[:3]]
        refs = info.get("reference") or []
        out.append(make(
            "nuclei_panels", f"panel.{tid}", name, "low", where,
            evidence="; ".join(filter(None, [name, ", ".join(extracted)])),
            description=info.get("description") or "",
            references=refs if isinstance(refs, list) else [],
        ))
    return out


async def nuclei_panels(targets: list[str], workdir: Path, hostname: str | None, limit_s: float,
                        tech: dict[tuple[str, int], list[dict]] | None = None,
                        signs: dict[tuple[str, int], set[str]] | None = None,
                        incomplete: list[str] | None = None,
                        failed: dict[str, list[str]] | None = None) -> list[dict]:
    """Находки по панелям; в tech (если передан) - технологии с CPE и версией из тех же ответов, в signs -
    признаки продуктов для отбора шаблонов nuclei http (parse_signs). failed - как у nuclei()."""
    if not targets:
        return []
    tfile = workdir / "nuclei-panels-targets.txt"
    out = workdir / "nuclei-panels.jsonl"
    tfile.write_text("\n".join(targets) + "\n")
    tpl, _version = templates()
    await warm(tpl)
    code, err = await run(nuclei_panels_args(tfile, out, hostname, tpl), limit_s, workdir, nuclei_env(tpl))
    lines = await nuclei_outcome("panels", code, err, out, targets, incomplete, failed, tpl, panel_rule)
    if tech is not None:
        for where, items in parse_tech(lines).items():
            tech.setdefault(where, []).extend(items)
    if signs is not None:
        for where, words in parse_signs(lines).items():
            signs.setdefault(where, set()).update(words)
    return parse_panels(lines)


# ---------------------------------------------------------------- открытые файлы, API, логи (уровень info)
# Шаблоны уровня info, отобранные вручную: у nuclei info значит «к сведению», а открытый конфиг nginx, лог
# приложения или мастер установки - проблема. Уровни low и выше из тех же каталогов проходит основной прогон.
# (путь от каталога шаблонов, группа правила web.<группа>.<шаблон>, уровень по умолчанию)
EXPOSE_SETS: tuple[tuple[str, str, str], ...] = (
    ("http/exposures/apis", "api", "low"),
    ("http/exposures/configs", "config", "low"),
    ("http/exposures/files", "config", "low"),
    ("http/exposures/logs", "log", "medium"),
    ("http/misconfiguration/debug", "log", "medium"),
    ("http/misconfiguration/phpcli-stack-trace.yaml", "log", "medium"),
    ("http/misconfiguration/wamp-xdebug-detect.yaml", "log", "medium"),
    ("http/misconfiguration/database-error.yaml", "log", "low"),
    ("http/misconfiguration/tomcat-snoop-servlet-exposed.yaml", "log", "low"),
    ("http/misconfiguration/cgi-test-page.yaml", "log", "low"),
    ("http/misconfiguration/application-yaml.yaml", "config", "medium"),
    ("http/misconfiguration/springboot", "metrics", "low"),
    ("http/misconfiguration/prometheus", "metrics", "medium"),
    ("http/misconfiguration/jboss-status.yaml", "metrics", "low"),
    ("http/misconfiguration/kong-status-endpoint.yaml", "metrics", "low"),
    ("http/misconfiguration/envoy-metadata-disclosure.yaml", "metrics", "low"),
    ("http/misconfiguration/mysqld-exporter-metrics.yaml", "metrics", "low"),
    ("http/misconfiguration/graphql", "graphql", "low"),
    ("http/vulnerabilities/wordpress", "wordpress", "low"),
    ("http/misconfiguration/gitlab", "app", "low"),
    ("http/vulnerabilities/jira", "app", "low"),
    ("http/misconfiguration/aem", "app", "medium"),
    ("http/misconfiguration/microsoft", "app", "low"),
    ("http/misconfiguration/tomcat-scripts.yaml", "app", "low"),
    ("http/misconfiguration/unauth-selenium-grid-console.yaml", "app", "medium"),
    ("http/misconfiguration/installer", "installer", "high"),
)
# Не запускаются: публичные по смыслу (OpenID-конфигурация, llms.txt, readme WordPress), без пользы, свои
# проверки (source maps - webleaks.py), нагрузка на GraphQL (batching), POST к xmlrpc.
EXPOSE_EXCLUDE_IDS = (
    "keycloak-openid-config", "azure-domain-tenant", "blazor-boot", "llms-file-enum", "a2a-agent-card-enum",
    "readme-md", "wordpress-readme-file", "wp-links-opml", "github-page-config", "crossdomain-xml",
    "wp-license-file", "webpack-sourcemap-disclosure", "springboot-health", "exposed-gitignore",
    "prettier-ignore-disclosure", "sap-logon-error-message", "graphql-alias-batching", "graphql-array-batching",
    "graphql-directive-overloading", "wordpress-xmlrpc-listmethods",
)
# Уровень по шаблону, если он отличается от уровня группы
EXPOSE_SEVERITY = {
    "npmrc-authtoken": "high", "dbeaver-database-connections": "high", "gmail-api-client-secrets": "high",
    "s3cmd-config": "high", "cisco-network-config": "high", "gcloud-config-default": "medium",
    "jetbrains-datasources": "medium", "nginx-config": "medium", "httpd-config": "medium",
    "php-fpm-config": "medium", "samba-config": "medium", "proftpd-config": "medium",
    "django-variables-exposed": "medium", "db-schema": "medium", "redmine-settings": "medium",
    "token-info-json": "medium", "symfony-security": "medium", "symfony-security-config": "medium",
    "wordpress-updraftplus-pem-key": "high", "wordpress-tmm-db-migrate": "high", "wordpress-git-config": "high",
    "wordpress-emergency-script": "high", "wordpress-installer-log": "medium",
    "springboot-loggerconfig": "medium", "springboot-auditevents": "medium", "prometheus-exporter": "low",
    "aspnetcore-dev-env": "medium", "sharepoint-files-disclosure": "medium",
    "jira-unauthenticated-user-picker": "medium", "jira-unauthenticated-adminprojects": "medium",
}


def expose_group(template_path: str) -> tuple[str, str] | None:
    """(группа, уровень по умолчанию) по пути шаблона из вывода nuclei."""
    i = template_path.replace("\\", "/").find("/http/")
    rel = template_path.replace("\\", "/")[i + 1:] if i >= 0 else ""
    best = None
    for path, group, severity in EXPOSE_SETS:
        if (rel == path or rel.startswith(path.rstrip("/") + "/")) and (best is None or len(path) > len(best[0])):
            best = (path, group, severity)
    return (best[1], best[2]) if best else None


def nuclei_expose_args(targets_file: Path, out: Path, hostname: str | None, tpl: Path) -> list[str]:
    base = ["nuclei", "-l", str(targets_file), "-duc", "-ni", "-dr", "-or", "-ot", "-nc", "-silent",
            "-jsonl", "-o", str(out), "-elog", str(elog_path(out)), "-severity", "info", "-etags", NUCLEI_EXCLUDED_TAGS,
            *exclude_ids(tpl, EXPOSE_EXCLUDE_IDS), "-pt", "http", *NUCLEI_RATE, *STATS_ARGS]
    for path, _group, _severity in EXPOSE_SETS:
        if (tpl / path).exists():
            base += ["-t", str(tpl / path)]
    base += exclude_external(tpl)
    if hostname:
        base += ["-H", f"Host: {hostname}", "-sni", hostname]
    return base


def parse_expose(lines: list[str]) -> list[dict]:
    """Находки прохода: правило web.<группа>.<шаблон>, свой уровень; извлеченное - маской (кроме версий)."""
    out = []
    seen: set[tuple[str, str]] = set()
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        info = d.get("info") or {}
        tid = clean(d.get("template-id") or "", 120)
        where = d.get("matched-at") or d.get("host") or ""
        group = expose_group(str(d.get("template-path") or ""))
        if not tid or group is None or tid in EXPOSE_EXCLUDE_IDS or (tid, where) in seen:
            continue
        seen.add((tid, where))
        name = clean(info.get("name") or tid, 120)
        extracted = [clean(str(x), 40) if _VERSION_VALUE.match(str(x)) else mask(str(x))
                     for x in (d.get("extracted-results") or [])[:3]]
        refs = info.get("reference") or []
        out.append(make(
            "nuclei_expose", f"web.{group[0]}.{tid}", name, EXPOSE_SEVERITY.get(tid, group[1]), where,
            evidence="; ".join(filter(None, [name, ", ".join(extracted)])),
            description=info.get("description") or "", remediation=info.get("remediation") or "",
            references=refs if isinstance(refs, list) else [],
        ))
    return out


async def nuclei_expose(targets: list[str], workdir: Path, hostname: str | None, limit_s: float,
                        incomplete: list[str] | None = None,
                        failed: dict[str, list[str]] | None = None) -> list[dict]:
    """Открытые файлы, документация API, логи и служебные страницы по корню веб-портов. failed - как у nuclei()."""
    if not targets:
        return []
    tfile = workdir / "nuclei-expose-targets.txt"
    out = workdir / "nuclei-expose.jsonl"
    tfile.write_text("\n".join(targets) + "\n")
    tpl, _version = templates()
    await warm(tpl)
    code, err = await run(nuclei_expose_args(tfile, out, hostname, tpl), limit_s, workdir, nuclei_env(tpl))
    return parse_expose(await nuclei_outcome("expose", code, err, out, targets, incomplete, failed, tpl, expose_rule))


# ---------------------------------------------------------------- технологии с версиями (CVE - в панели)
TECH_DIR = "http/technologies"
WP_PLUGINS_DIR = "http/technologies/wordpress/plugins"
# CPE из шаблона: часть a (приложение) или o (ОС, прошивка); vendor и product как в словаре NVD
_CPE = re.compile(r"^cpe:2\.3:([ao]):((?:[a-z0-9_.~-]|\\[!&+]){1,80}):((?:[a-z0-9_.~-]|\\[!&+]){1,80}):")
_TECH_VERSION = re.compile(r"^v?(\d{1,6}(?:\.\d{1,6}){0,4}(?:[.+~-]?[0-9a-z]{1,12}){0,2})$", re.I)
_WP_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
MAX_TECH = 40  # технологий на порт


def nuclei_tech_args(targets_file: Path, out: Path, hostname: str | None, tpl: Path, *, wordpress: bool) -> list[str]:
    """Определение технологий (шаблоны http/technologies уровня info): GET-запросы к стоковым путям.
    Первый проход - все, кроме плагинов WordPress; второй (wordpress=True) - плагины WordPress
    (readme.txt плагина, около 240 запросов), только по адресам, где первый нашел WordPress."""
    base = ["nuclei", "-l", str(targets_file), "-duc", "-ni", "-dr", "-or", "-ot", "-nc", "-silent",
            "-jsonl", "-o", str(out), "-elog", str(elog_path(out)), "-severity", "info", "-etags", NUCLEI_EXCLUDED_TAGS,
            "-pt", "http", *NUCLEI_RATE, *STATS_ARGS, *exclude_ids(tpl), *exclude_external(tpl)]
    if wordpress:
        base += ["-t", str(tpl / WP_PLUGINS_DIR)]
    else:
        base += ["-t", str(tpl / TECH_DIR), "-et", str(tpl / WP_PLUGINS_DIR),
                 "-et", str(tpl / TECH_DIR / "wordpress" / "themes")]
    if hostname:
        base += ["-H", f"Host: {hostname}", "-sni", hostname]
    return base


def _origin(d: dict) -> tuple[str, int] | None:
    """(адрес, порт) цели из строки nuclei: цели - http(s)://IP:порт."""
    try:
        parts = urlsplit(str(d.get("url") or d.get("matched-at") or ""))
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    host = (parts.hostname or "").strip("[]")
    return (host, port) if host else None


def tech_version(d: dict) -> str:
    """Номер версии из извлеченного шаблоном: только у экстрактора без имени или с «version» в имени,
    только похожее на версию (не адрес, не произвольный текст)."""
    name = str(d.get("extractor-name") or "").lower()
    if name and "version" not in name:
        return ""
    for raw in (d.get("extracted-results") or [])[:5]:
        m = _TECH_VERSION.match(str(raw).strip())
        if not m:
            continue
        v = m.group(1).lower()
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v) and all(int(x) < 256 for x in v.split(".")):
            continue  # IPv4, а не версия
        return v[:40]
    return ""


def parse_tech(lines: list[str]) -> dict[tuple[str, int], list[dict]]:
    """Технологии по (адрес, порт): {name, template, cpe "vendor:product", part, version} - если у шаблона
    есть CPE; {name, template, wp "plugin", slug, version} - плагин WordPress (readme.txt). Технология
    без CPE и не плагин в панели не сопоставляется - не берется. Без версии - тоже берется (инвентарь),
    но с CVE сопоставляются только записи с версией."""
    out: dict[tuple[str, int], dict[tuple[str, str], dict]] = {}
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        where = _origin(d)
        info = d.get("info") if isinstance(d.get("info"), dict) else {}
        meta = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        tid = clean(d.get("template-id") or "", 120)
        path = str(d.get("template-path") or d.get("template") or "")
        if where is None or not tid:
            continue
        version = tech_version(d)
        item: dict = {"name": clean(info.get("name") or tid, 80), "template": tid}
        slug = str(meta.get("plugin_namespace") or "").lower()
        if "/wordpress/plugins/" in path and _WP_SLUG.match(slug):
            item |= {"wp": "plugin", "slug": slug}
            key = ("wp", slug)
        elif m := _CPE.match(str(cls.get("cpe") or "").lower()):
            item |= {"cpe": f"{m.group(2)}:{m.group(3)}", "part": m.group(1)}
            key = ("cpe", item["cpe"])
        else:
            continue
        if version:
            item["version"] = version
        per = out.setdefault(where, {})
        known = per.get(key)
        # одна запись на продукт: с версией лучше, чем без; две разные версии - обе
        if known is None:
            if len(per) < MAX_TECH:
                per[key] = item
        elif version and not known.get("version"):
            per[key] = item
        elif version and known.get("version") != version and len(per) < MAX_TECH:
            per[(*key, version)] = item
    return {k: list(v.values()) for k, v in out.items()}


def has_wordpress(items: list[dict]) -> bool:
    return any(x.get("cpe") == "wordpress:wordpress" for x in items)


async def nuclei_tech(targets: list[str], workdir: Path, hostname: str | None, limit_s: float,
                      signs: dict[tuple[str, int], set[str]] | None = None,
                      incomplete: list[str] | None = None) -> dict[tuple[str, int], list[dict]]:
    """Два прохода: технологии, затем плагины WordPress там, где нашелся WordPress. Время - общее.
    В signs (если передан) - признаки продуктов из всех сработавших шаблонов, и без CPE (parse_signs)."""
    if not targets:
        return {}
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limit_s
    tpl, _version = templates()
    await warm(tpl)
    found: dict[tuple[str, int], list[dict]] = {}
    for wordpress in (False, True):
        if wordpress:
            targets = [t for t in targets if (w := _origin({"url": t})) and has_wordpress(found.get(w, []))]
            if not targets:
                break
        name = "wp" if wordpress else "tech"
        tfile = workdir / f"nuclei-{name}-targets.txt"
        out = workdir / f"nuclei-{name}.jsonl"
        tfile.write_text("\n".join(targets) + "\n")
        left = deadline - loop.time()
        if left <= 5:
            raise TimeoutError(f"nuclei {name}: no time left")
        code, err = await run(nuclei_tech_args(tfile, out, hostname, tpl, wordpress=wordpress), left, workdir,
                              nuclei_env(tpl))
        # находок у прохода нет: упавший шаблон технологии - цель проверена не целиком (failed не передается)
        lines = await nuclei_outcome(name, code, err, out, targets, incomplete, None, tpl)
        if signs is not None:
            for where, words in parse_signs(lines).items():
                signs.setdefault(where, set()).update(words)
        for where, items in parse_tech(lines).items():
            have = found.setdefault(where, [])
            have += [x for x in items if x not in have][:max(0, MAX_TECH - len(have))]
    return found


def oast_enabled(oast: dict | None) -> bool:
    """Своя служба interactsh настроена: есть и адрес сервера, и токен авторизации. Иначе слепые
    проверки не запускаем (нужен out-of-band сервер для обратных колбэков цели)."""
    return bool(oast and str(oast.get("server") or "").strip() and str(oast.get("token") or "").strip())


def nuclei_dast_args(targets_file: Path, out: Path, hostname: str | None, tpl: Path, origin: str,
                     aggression: str = "low", oast: dict | None = None) -> list[str]:
    base = ["nuclei", "-l", str(targets_file), "-duc", "-dr", "-or", "-ot", "-nc", "-silent",
            "-jsonl", "-o", str(out), "-elog", str(elog_path(out)), "-severity", "low,medium,high,critical",
            "-dast", "-fa", aggression, "-etags", DAST_EXCLUDED_TAGS,
            "-t", str(tpl / "dast"), "-pt", "http", "-cos", DAST_OUT_OF_SCOPE, *DAST_RATE, *STATS_ARGS,
            *exclude_ids(tpl), *exclude_external(tpl)]
    if oast_enabled(oast):
        # Своя служба interactsh (self-hosted OAST): слепые шаблоны dast (blind SSRF/SSTI/command
        # injection/XXE) идут - цель делает обратный запрос на наш сервер. Весь каталог dast/ уже
        # подключен (-t dast), слепые шаблоны в нем; гейт у них один - доступность interactsh (-ni).
        # Токен - не в argv (его видно в списке процессов и в сообщениях об ошибках запуска), а в файле
        # конфигурации nuclei (-config, ключи - длинные имена флагов): его пишет nuclei_dast (oast_config_path)
        base += ["-iserver", str(oast["server"]).strip(), "-config", str(oast_config_path(out))]
    else:
        base += ["-ni"]  # без своей службы OAST: внешних колбэков нет, слепые oast-шаблоны исключены
    if origin:
        base += ["-cs", "(?i)^" + re.escape(origin)]  # фаззер не уходит с нашего хоста и порта
    if hostname:
        base += ["-H", f"Host: {hostname}", "-sni", hostname]
    return base


def oast_config_path(out: Path) -> Path:
    """Файл конфигурации nuclei с токеном interactsh: рядом с выводом, во временном каталоге задачи (tmpfs)."""
    return out.with_name("nuclei-oast.yaml")


def write_oast_config(path: Path, oast: dict) -> None:
    """Токен interactsh для nuclei -config: файл только для владельца, удаляется с каталогом задачи.
    Значения - строки JSON (это и строки YAML): кавычки и переводы строк в токене не ломают файл."""
    body = f"interactsh-token: {json.dumps(str(oast['token']).strip())}\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(body)


async def nuclei_dast(targets: list[str], workdir: Path, hostname: str | None, origin: str,
                      limit_s: float, aggression: str = "low", oast: dict | None = None,
                      incomplete: list[str] | None = None, failed: dict[str, list[str]] | None = None) -> list[dict]:
    """Активные проверки по собранным адресам: DAST-шаблоны nuclei (инъекции, XSS, обход путей,
    открытые редиректы). oast - своя служба interactsh (адрес+токен): задана и это активный скан -
    включаются слепые проверки через обратные колбэки, иначе их нет (-ni). Источник находок - dast.
    Пустой список целей - сразу пусто."""
    # nuclei -cs/-cos не фильтруют адреса из списка -l (проверено на 3.11.1: /logout и /cart/add/15 фаззились при
    # -cos с этими словами) - изменяющие адреса отсекаются здесь, какой бы этап их ни собрал
    targets = [t for t in targets if not crawl.changes(t)]
    if not targets:
        return []
    tfile = workdir / "nuclei-dast-targets.txt"
    out = workdir / "nuclei-dast.jsonl"
    tfile.write_text("\n".join(targets) + "\n")
    tpl, _version = templates()
    await warm(tpl)
    if oast_enabled(oast):
        write_oast_config(oast_config_path(out), oast)
    try:
        code, err = await run(nuclei_dast_args(tfile, out, hostname, tpl, origin, aggression, oast), limit_s,
                              workdir, nuclei_env(tpl))
    finally:
        oast_config_path(out).unlink(missing_ok=True)
    # неполноту считаем по адресу цели (origin): адреса фаззинга - пути одного хоста и порта
    lines = await nuclei_outcome("dast", code, err, out, [origin] if origin else targets, incomplete, failed, tpl)
    found = parse_nuclei(lines, "dast")
    for f in found:  # отпечаток стабилен между сканами: в адресе - имена параметров, не значения-пейлоады
        f["location"] = _stable_location(f["location"])
    return found


def _stable_location(url: str) -> str:
    """Адрес без значений параметров: scheme://host:port/path?имя1&имя2. Значение в фаззинге - это
    подставленный пейлоад, он меняется от скана к скану, а место проблемы (эндпоинт) - нет."""
    try:
        s = urlsplit(url)
    except ValueError:
        return url
    names = "&".join(sorted({p.split("=", 1)[0] for p in s.query.split("&") if p}))
    return urlunsplit((s.scheme, s.netloc, s.path, names, ""))


# ---------------------------------------------------------------- testssl.sh
# Отдельные строки по шифрам, сведения о сертификате (их проверяем сами),
# заголовки HTTP (тоже свои) и служебные сообщения в находки не идут.
_TESTSSL_SKIP_PREFIX = ("cipher-", "cipher_order", "cert", "intermediate_cert", "FS", "clientsimulation",
                        "DNS_CAArecord", "HSTS", "HPKP", "security_headers", "banner", "cookie", "overall_grade",
                        "engine_problem", "cmdline", "scanTime", "service", "pre_128cipher", "optimal_proto",
                        "protocol_negotiated", "cipher_negotiated", "TLS_extensions", "TLS_session_ticket",
                        "SSL_sessionID", "sessionresumption", "TLS_timestamp", "OCSP", "CRL", "DNS", "rp_banner",
                        "X-", "Cache", "TLS13", "TLS1_2", "TLS1_3", "NPN", "ALPN", "grade_cap", "scan", "host",
                        "PFS", "ECDHE", "DH_", "BREACH")
_TESTSSL_SEV = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
# протоколы с фиксированной оценкой: SSLv2/v3 - серьезно, TLS 1.0/1.1 - устарело
_TESTSSL_FIXED = {"SSLv2": "high", "SSLv3": "high", "TLS1": "low", "TLS1_1": "low"}


# Находки о слабых наборах шифров: какие именно наборы предлагает сервер, testssl пишет не в них, а в
# строки по шифрам (cipher-<протокол>_<код>, cipherorder_<протокол>). Список нужных наборов дописывается
# в доказательство находки («; ciphers: A, B»): без него непонятно, что отключать.
_WEAK_CIPHER_IDS = {
    "LUCKY13": "cbc", "cipherlist_OBSOLETED": "cbc", "cipherlist_AVERAGE": "cbc",
    "SWEET32": "3des", "cipherlist_3DES_IDEA": "3des",
    "RC4": "rc4",
    "cipherlist_NULL": "weak", "cipherlist_aNULL": "weak", "cipherlist_EXPORT": "weak", "cipherlist_LOW": "weak",
    "FREAK": "weak",
}
# имя набора OpenSSL: ECDHE-RSA-AES128-SHA, DES-CBC3-SHA, AES256-SHA256
_CIPHER_NAME = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")
MAX_CIPHERS = 40


def cipher_kind(name: str) -> str:
    """Слабость набора по имени OpenSSL: cbc, 3des, rc4, weak (пустые, экспортные, анонимные, DES) или ""."""
    n = name.upper()
    if "NULL" in n or n.startswith(("EXP", "ADH", "AECDH")) or "DES-CBC-" in n:
        return "weak"
    if "RC4" in n:
        return "rc4"
    if "DES-CBC3" in n or "3DES" in n or "IDEA" in n:
        return "3des"
    if any(a in n for a in ("GCM", "CHACHA20", "CCM", "POLY1305")):
        return ""
    if any(a in n for a in ("AES", "CAMELLIA", "ARIA", "SEED")) and n.endswith(("SHA", "SHA256", "SHA384", "MD5")):
        return "cbc"
    return ""


def offered_ciphers(items: list[dict]) -> list[str]:
    """Наборы шифров TLS 1.2 и ниже, которые предлагает сервер (имена OpenSSL, без повторов)."""
    out: list[str] = []
    for it in items:
        tid = str(it.get("id", ""))
        finding = str(it.get("finding", ""))
        if tid.startswith("cipher-") and not tid.startswith("cipher-tls1_3"):
            words = finding.split()
            names = words[2:3]  # «TLSv1.2 xc013 ECDHE-RSA-AES128-SHA ECDH 253 AES 128 TLS_...»
        elif tid.startswith("cipherorder_") and tid != "cipherorder_TLSv1_3":
            names = finding.split()
        else:
            continue
        for n in names:
            if _CIPHER_NAME.match(n) and len(n) <= 64 and n not in out:
                out.append(n)
    return out


def parse_testssl(items: list[dict], location: str) -> tuple[list[dict], str]:
    out, grade = [], ""
    offered = offered_ciphers(items)
    for it in items:
        tid = str(it.get("id", ""))
        sev = str(it.get("severity", "")).upper()
        finding = clean(str(it.get("finding", "")), 300)
        if tid == "overall_grade":
            grade = finding
            continue
        if tid in _TESTSSL_FIXED:
            if "not offered" in finding.lower() or sev in ("OK", "INFO"):
                continue
            severity = _TESTSSL_FIXED[tid]
        elif tid.startswith(_TESTSSL_SKIP_PREFIX) or sev not in _TESTSSL_SEV:
            continue
        else:
            severity = _TESTSSL_SEV[sev]
        cves = [c for c in str(it.get("cve", "")).split() if c.upper().startswith("CVE-")]
        # длинный текст (список шифров) - в evidence, заголовок остается коротким
        title = f"TLS: {tid} - {finding}" if len(finding) <= 60 else f"TLS: {tid}"
        evidence = finding
        if kind := _WEAK_CIPHER_IDS.get(tid):
            weak = [n for n in offered if cipher_kind(n) == kind]
            if weak:
                more = f" +{len(weak) - MAX_CIPHERS}" if len(weak) > MAX_CIPHERS else ""
                evidence = f"{finding}; ciphers: {', '.join(weak[:MAX_CIPHERS])}{more}"
        out.append(make("testssl", f"testssl.{tid}", title, severity, location, evidence=evidence, cves=cves))
    return out, grade


def testssl_argv(ip: str, port: int, hostname: str | None, out: Path) -> list[str]:
    """Без --severity: фильтр testssl.sh отсекает из JSON и строку overall_grade - оценки A, A+ и A-
    он пишет с важностью OK (run_rating), и у хороших серверов оценка была пустой. Ниже LOW находки
    отбрасывает parse_testssl, а строки OK и INFO по шифрам нужны ему для списка наборов."""
    target = f"{hostname or _host_url(ip)}:{port}"
    return ["testssl.sh", "--quiet", "--color", "0", "--warnings", "off", "--jsonfile",
            str(out), "--ip", ip, "--sneaky", "--nodns", "min", target]


async def testssl(ip: str, port: int, hostname: str | None, workdir: Path, limit_s: float) -> tuple[list[dict], str]:
    out = workdir / f"testssl-{ip.replace(':', '_')}-{port}.json"
    argv = testssl_argv(ip, port, hostname, out)
    code, err = await run(argv, limit_s, workdir)
    if not out.exists():
        raise ToolError(tool_failure("testssl", code, err))
    try:
        items = json.loads(out.read_text(errors="replace"))
    except ValueError as exc:
        raise ToolError(f"testssl output: {exc}") from None
    return parse_testssl(items if isinstance(items, list) else [], f"{_host_url(ip)}:{port}")


# ---------------------------------------------------------------- ssh-audit
# Алгоритмы, которые действительно слабы, а не просто не нравятся политике
_SSH_WEAK = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
             "ssh-dss", "ssh-rsa", "3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc",
             "aes128-cbc", "aes192-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se", "hmac-md5", "hmac-md5-96",
             "hmac-md5-etm@openssh.com", "hmac-sha1-96", "hmac-ripemd160", "umac-64@openssh.com", "none")


def parse_ssh_audit(data: dict, location: str) -> tuple[list[dict], str]:
    out = []
    banner = clean(str((data.get("banner") or {}).get("raw", "")), 200)
    for cve in data.get("cves") or []:
        score = cve.get("cvssv2") if isinstance(cve.get("cvssv2"), int | float) else None
        out.append(make("ssh", f"ssh.{clean(cve.get('name', ''), 40)}",
                        f"{cve.get('name', '')}: {clean(cve.get('description', ''), 200)}",
                        from_cvss(score), location, evidence=banner, cves=[cve.get("name", "")], cvss=score))
    critical = (data.get("recommendations") or {}).get("critical") or {}
    to_remove = sorted({a.get("name", "") for group in (critical.get("del") or {}).values() for a in group
                        if isinstance(a, dict)})
    weak = [a for a in to_remove if a in _SSH_WEAK or a.endswith("-cbc")]
    other = [a for a in to_remove if a not in weak]
    if weak:
        out.append(make("ssh", "ssh.weak_algorithms", "SSH server offers weak algorithms", "medium", location,
                        evidence=", ".join(weak)[:500],
                        remediation="Remove the listed KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms "
                                    "in sshd_config."))
    if other:
        out.append(make("ssh", "ssh.algorithm_recommendations", "SSH algorithms not recommended by ssh-audit", "low",
                        location, evidence=", ".join(other)[:500],
                        remediation="Consider removing the listed algorithms (see ssh-audit hardening guides)."))
    return out, banner


SSH_AUDIT_MAX_OUTPUT = 4 * 1024 * 1024


async def _read_capped(proc, cap: int) -> bytes:
    """stdout процесса до конца, но не больше cap + 1 байт (больше - признак превышения), затем ожидание выхода."""
    assert proc.stdout is not None
    chunks: list[bytes] = []
    size = 0
    while size <= cap and (chunk := await proc.stdout.read(65536)):
        chunks.append(chunk)
        size += len(chunk)
    if size <= cap:
        await proc.wait()
    return b"".join(chunks)


async def ssh_audit(ip: str, port: int, workdir: Path, limit_s: float) -> tuple[list[dict], str]:
    out = workdir / f"ssh-{ip.replace(':', '_')}-{port}.json"
    proc = await asyncio.create_subprocess_exec(
        "ssh-audit", "-j", "-t", "15", "-p", str(port), ip, cwd=workdir, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, start_new_session=True,
    )
    try:
        # вывод - недоверенные данные цели (баннер, списки алгоритмов): читаем не больше предела
        raw = await asyncio.wait_for(_read_capped(proc, SSH_AUDIT_MAX_OUTPUT), limit_s)
    except (TimeoutError, asyncio.CancelledError):
        await stop(proc)
        raise
    if len(raw) > SSH_AUDIT_MAX_OUTPUT:
        await stop(proc)
        raise ToolError("ssh-audit: output over the limit")
    out.write_bytes(raw[:1_000_000])
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise ToolError("ssh-audit: no JSON output") from None
    return parse_ssh_audit(data, f"{_host_url(ip)}:{port}")
