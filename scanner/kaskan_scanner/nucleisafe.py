"""Шаблоны nuclei, которые могут изменить состояние проверяемой системы: детектор признаков и разбор.

Панель ничего не меняет на объекте, не входит в него и не подбирает пароли. Исключение - категория
login-empty: попытка входа в СУБД стандартной учетной записью без пароля (ClickHouse, PostgreSQL, TiDB) только
с чтением; открытая без пароля база - сама находка. Теги шаблонов (intrusive, dos,
default-login...) это покрывают не полностью: часть шаблонов без таких тегов пишет в базу, создает
пользователей и токены, загружает файлы, меняет настройки или входит под известной учетной записью.

Детектор читает часть шаблона, которая уходит на цель (запросы, тела, переменные, данные network; без info,
matchers и extractors), и находит признаки: изменяющий HTTP-метод (POST, PUT, DELETE...), запись в базу,
загрузку или запись файла, учетные данные, мутации GraphQL и изменяющие вызовы RPC, GET-ссылки действий
(удалить, перезагрузить...), запросы на чужой хост, данные network-шаблонов. Признак - не приговор (POST часто
только ищет или читает), но такой шаблон должен быть разобран вручную: исключен или признан безопасным
(nuclei_review.json). Разбор безопасного шаблона привязан к отпечатку его запросов (request_digest): если
запросы поменялись в новой версии каталога, шаблон снова считается неразобранным.

Неразобранный шаблон с признаками не запускается (tools.nuclei_blocked_ids): каталог шаблонов на панелях
обновляется сам, и новый пишущий шаблон не должен уйти на объекты раньше, чем его посмотрят.
"""

import base64
import binascii
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote_plus

# ---------------------------------------------------------------- часть шаблона, которая уходит на цель
_TOP_SKIP = {"info", "id"}
_SKIP_KEY = re.compile(r"(-\s+)?(matchers|extractors)\s*:")
_TOP_KEY = re.compile(r"([A-Za-z0-9_-]+)\s*:")


def request_text(text: str) -> str:
    """Все, кроме info, matchers, extractors и комментариев верхнего уровня. Разбор по отступам, без YAML:
    последовательность под ключом может стоять на его же отступе («matchers:» и ниже «- type: word»)."""
    out: list[str] = []
    skip: int | None = None
    for line in text.replace("\r\n", "\n").split("\n"):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if skip is not None:
            if not stripped.strip() or indent > skip or (indent == skip and stripped.startswith("- ")):
                continue
            skip = None
        if not stripped.strip():
            continue
        if indent == 0:
            if stripped.startswith("#"):
                continue
            top = _TOP_KEY.match(stripped)
            if top and top.group(1) in _TOP_SKIP:
                skip = 0
                continue
        m = _SKIP_KEY.match(stripped)
        if m:
            skip = indent + (len(m.group(1)) if m.group(1) else 0)
            continue
        out.append(line.rstrip())
    return "\n".join(out)


def request_digest(text: str) -> str:
    """Отпечаток запросов шаблона: меняется, только если поменялось то, что уходит на цель."""
    return hashlib.sha256(request_text(text).encode("utf-8", "replace")).hexdigest()[:12]


_HEX_CALL = re.compile(r"hex_decode\(\s*['\"]([0-9a-fA-F]+)['\"]\s*\)")
_HEX_DATA = re.compile(r"^\s*(?:-\s+)?data\s*:\s*['\"]?([0-9a-fA-F]{8,})['\"]?\s*$", re.M)
_B64_CALL = re.compile(r"base64_decode\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)")
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)


def decoded(req: str) -> str:
    """Запросы, как их увидит цель: плюс раскрытые hex и base64, снятое URL-кодирование (дважды),
    комментарии SQL вместо пробелов (insert/**/into)."""
    parts = [req]
    for m in [*_HEX_CALL.finditer(req), *_HEX_DATA.finditer(req)]:
        raw = m.group(1)
        if len(raw) % 2 == 0:
            parts.append(binascii.unhexlify(raw).decode("latin-1"))
    for m in _B64_CALL.finditer(req):
        try:
            parts.append(base64.b64decode(m.group(1) + "==").decode("latin-1"))
        except (binascii.Error, ValueError):
            pass
    text = "\n".join(parts)
    text = "\n".join([text, unquote_plus(unquote_plus(text))])
    return _SQL_COMMENT.sub(" ", text)


_ID = re.compile(r"^id\s*:\s*['\"]?([^'\"\s#]+)", re.M)
_TAGS = re.compile(r"^\s+tags\s*:\s*['\"]?([^'\"\n#]*)", re.M)
_SEVERITY = re.compile(r"^\s+severity\s*:\s*['\"]?(\w+)", re.M)


def template_id(text: str) -> str:
    m = _ID.search(text)
    return m.group(1) if m else ""


def template_tags(text: str) -> set[str]:
    m = _TAGS.search(text)
    return {t.strip().lower() for t in m.group(1).split(",") if t.strip()} if m else set()


def template_severity(text: str) -> str:
    m = _SEVERITY.search(text)
    return m.group(1).lower() if m else ""


# ---------------------------------------------------------------- признаки
_METHOD = re.compile(r"^\s*(?:-\s+)?method\s*:\s*['\"]?([A-Za-z]+)", re.M)
# метод из переменной (method: "{{method}}", «{{verb}} /x HTTP/1.1»): какой уйдет - не видно, считается изменяющим
_METHOD_VAR = re.compile(r"^\s*(?:-\s+)?method\s*:\s*['\"]?\{\{"
                         r"|^\s*(?:-\s*\|?\+?\s*)?['\"]?\{\{[^}\n]*\}\}\s+\S+\s+HTTP/[\d.]+", re.M)
# подмена метода заголовком или параметром (X-HTTP-Method-Override: DELETE, _method=PUT): сервер выполнит его
_METHOD_OVERRIDE = re.compile(r"\bx-(?:http-)?method(?:-override)?[ \t]*:[ \t]*['\"]?([A-Za-z{][\w{}]*)"
                              r"|(?:^|[?&\s\"'{,])_method[ \t]*(?:=|[\"'][ \t]*:)[ \t]*[\"']?([A-Za-z{][\w{}]*)",
                              re.I | re.M)
_RAW_LINE = re.compile(r"^\s*(?:-\s*\|?\+?\s*)?([A-Z]{3,12})\s+(\S+)\s+HTTP/[\d.]+\s*$", re.M)
# raw-запрос одной строкой в кавычках: - "POST /x HTTP/1.1\r\nHost: ..." (и строка запроса после \n внутри нее)
_RAW_INLINE = re.compile(r"""(?:^\s*(?:-\s+)?['"]|\\n)([A-Z]{3,12})\s+(\S+?)\s+HTTP/[\d.]+(?=\\r|\\n|['"]|\s*$)""",
                         re.M)
_PATH = re.compile(r"\{\{(?:BaseURL|RootURL|Hostname)\}\}([^\s\"'\n]*)")
# методы, которые ничего не меняют (PROPFIND, SEARCH, REPORT - чтение WebDAV)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "SEARCH", "REPORT", "CONNECT"})
WRITE_METHODS = frozenset({"PUT", "DELETE", "PATCH", "MKCOL", "MOVE", "COPY", "PROPPATCH", "LOCK", "UNLOCK", "MERGE"})
VAR_METHOD = "{{VAR}}"  # метод из переменной шаблона

# Запись в базу: INSERT, UPDATE ... SET, DELETE FROM, DDL, права, запись файла из СУБД, команды и настройки СУБД
SQL_WRITE = re.compile(
    r"\binsert\s+(?:ignore\s+)?into\b|\bupdate\s+[\w.`\"\[\]$]+\s+set\b|\bdelete\s+from\b|\breplace\s+into\b"
    r"|\bmerge\s+into\b|\bupsert\b|\bdrop\s+(?:table|database|schema|user|login|role|function|procedure|view|trigger"
    r"|index|keyspace|alias)\b|\bcreate\s+(?:or\s+replace\s+|temp(?:orary)?\s+)?(?:table|database|schema|user|login"
    r"|role|function|procedure|alias|trigger|view|extension|keyspace|index)\b|\balter\s+(?:table|database|user|login"
    r"|role|system|session\s+set)\b|\bgrant\s+\w+|\btruncate\s+(?:table\s+)?[\w.`\"]+\s*[;)'\"-]"
    r"|\binto\s+(?:out|dump)file\b|\bcopy\s+[\w.(),\s]+\s+(?:to|from)\s+(?:program|'|stdin)|\bxp_cmdshell\b"
    r"|\bsp_configure\b|\bsp_oacreate\b|\blo_(?:import|export)\b|\bset\s+global\b|\bshutdown\s+with\b", re.I)
# Загрузка файла: часть multipart с именем файла
UPLOAD = re.compile(r"content-disposition\s*:\s*form-data[^\n]*\bfilename\s*=", re.I)
# Запись файла кодом или командой на цели (перенаправление вывода в файл, утилиты записи)
FILE_WRITE = re.compile(
    r"\b(?:file_put_contents|fwrite|fputs|move_uploaded_file|FileOutputStream|FileWriter|Files\.write"
    r"|writeFileSync|writeFile|WriteAllText|WriteAllBytes|WriteAllLines|Set-Content|Add-Content|Out-File|Remove-Item"
    r"|BufferedWriter|appendFileSync|appendFile|createWriteStream|File\.write|File\.delete|copyFileSync|renameSync"
    r"|rmSync|unlinkSync)\b"
    r"|\b(?:unlink|rmdir|rename|symlink)\s*\("
    r"|(?:^|[\s;|&`$(=])(?:echo|printf|print|cat|type|ls|id|whoami|ps|uname|ifconfig|ipconfig|dir|env|set)\b"
    r"[^\n|;&<]{0,200}?>{1,2}\s*[\w.$/\\{}-]*[/\\.{][\w./\\{}-]+"
    r"|(?:^|[\s;|&`$(=])(?:wget|tee|touch|mkdir|rmdir|chmod|chown|useradd|adduser|crontab|rm(?:\s+-\w+)*|mv|cp"
    r"|del|erase|xcopy|icacls|schtasks|reg\s+(?:add|delete))\s+[\w./\\{}$\"'%-]"
    r"|(?:^|[\s;|&`$(=])curl\b[^\n|;&]{0,200}?\s(?:-\w*o|--output|-O|--remote-name)\b"
    r"|\bcertutil\b[^\n]{0,100}?-urlcache|(?:^|[\s;|&`$(=])sed\s+(?:-\w+\s+)*-i"
    r"|(?:^|[\s;|&`$(=])dd\s[^\n]{0,100}?\bof=|\bbitsadmin\b[^\n]{0,100}?/transfer"
    r"|\bInvoke-WebRequest\b[^\n]{0,200}?-OutFile", re.I | re.M)
# Учетные данные: Basic с готовой парой, поле пароля с заданным значением, логин и пароль в переменных, перебор
BASIC_LITERAL = re.compile(r"\bbasic\s+(?!\{\{)[A-Za-z0-9+/]{6,}=*", re.I)
BASIC_CALL = re.compile(r"base64\(\s*['\"](?!\{\{)[^'\"{}\n]+:[^'\"{}\n]*['\"]\s*\)", re.I)
PASSWORD_FIELD = re.compile(
    r"(?:^|[\s&?\"'{,;<])(?:pass(?:word|wd|wrd)?|pwd|passw|j_password|userpass(?:word)?|login_?pass(?:word)?"
    r"|user_?pass(?:word)?|admin_?pass(?:word)?|new_?pass(?:word)?)(?:[ \t]*[=:]|[\"'][ \t]*:|>)[ \t]*[\"']?"
    r"(?!\{\{(?:rand|to_lower\(rand|base64\(rand)|[\"'&\s,}<]|\$\{)([^&\"'\s,}<\n]{1,64})", re.I)
VAR_CREDS = re.compile(r"^[ \t]+(?:user(?:_?name)?|login|pass(?:word|wd)?|pwd)[ \t]*:[ \t]*['\"]?"
                       r"(?!\{\{rand|['\"]?[ \t]*$)\S.*", re.M | re.I)
PAYLOAD_CREDS = re.compile(r"^[ \t]+(?:user(?:_?name)?s?|login|pass(?:word|wd)?s?|pwd)[ \t]*:", re.I)
GRAPHQL_MUTATION = re.compile(r"\bmutation\b\s*[\w{(]", re.I)
JSONRPC_WRITE = re.compile(
    r"\"method\"\s*:\s*\"[\w./:-]*?(?:set|create|add|delete|del|remove|update|write|save|exec|install|upload|reboot"
    r"|restart|reset|import|insert|put|modify|change|enable|disable|start|stop|kill)[\w./:-]*\"", re.I)
XMLRPC_CALL = re.compile(r"<methodName>\s*(?!system\.(?:listMethods|methodHelp|methodSignature|getCapabilities)\s*<)"
                         r"([\w.:-]+)\s*</methodName>", re.I)
SOAP_WRITE = re.compile(
    r"<(?:\w+:)?body[^>]*>\s*<(?:\w+:)?(?:set|create|add|delete|remove|update|write|save|exec|install|upload|reboot"
    r"|restart|reset|import|insert|modify|change|enable|disable)\w*", re.I)
# Действие в пути GET-запроса: только явно изменяющие (удалить, перезагрузить, создать, выполнить...)
GET_ACTION_WORDS = (
    "delete|remove|destroy|drop|purge|erase|wipe|reset|restart|reboot|shutdown|halt|poweroff|install|uninstall"
    "|deploy|upload|import|restore|create|add|register|signup|save|store|edit|modify|write|insert|kill|enable"
    "|disable|activate|change|apply|exec|execute|cmd|command|setconfig|set_config|setparam|setvalue|flush"
)
GET_ACTION = re.compile(rf"(?:^|[/_.\-?&=]|(?<=[a-z])(?=[A-Z]))(?i:{GET_ACTION_WORDS})(?=$|[/_.\-?&=A-Z0-9])")
# абсолютный адрес не на объект: любой хост, кроме переменных самой цели ({{Hostname}}, {{BaseURL}}...);
# https://{{region}}.amazonaws.com и https://{{Hostname}}.evil.example - тоже чужой хост
_ABS_URL = re.compile(r"^https?://(?!\{\{(?:BaseURL|RootURL|Hostname|Host|FQDN|interactsh-url)\}\}(?:[:/?#]|$))"
                      r"[\w.{}-]+", re.I)
_SELF_CONTAINED = re.compile(r"^self-contained[ \t]*:[ \t]*['\"]?true\b", re.M | re.I)
_PATH_KEY = re.compile(r"^[ \t]*(?:-[ \t]+)?path[ \t]*:[ \t]*$")
_LIST_ITEM = re.compile(r"^[ \t]*-[ \t]+['\"]?(\S+?)['\"]?[ \t]*$")
_PATH_INLINE = re.compile(r"^[ \t]*(?:-[ \t]+)?path[ \t]*:[ \t]*(\S.*?)[ \t]*$")
# network: команды записи и входа (Redis, memcached, FTP, SMTP, ZooKeeper...) - подсказка для разбора
NET_WRITE = re.compile(
    r"(?:^|[\r\n\"']|\\r\\n|\\n)\s*(?:set|setex|setnx|mset|hset|lpush|rpush|sadd|zadd|del|flushall|flushdb"
    r"|config\s+set|slaveof|replicaof|module\s+load|save|bgsave|bgrewriteaof|eval|evalsha|script\s+load|append"
    r"|incr|expire|add|replace|cas|delete|flush_all|touch|stor|stou|appe|dele|mkd|rmd|rnfr|rnto"
    r"|site\s+(?:cpfr|cpto|chmod|exec)|data|rcpt\s+to|create|setData)\b", re.I)
NET_LOGIN = re.compile(r"(?:^|[\r\n\"']|\\r\\n|\\n)\s*(?:user|pass|login|auth)\s+\S+", re.I)
_SCRIPT = re.compile(r"^(javascript|code)[ \t]*:", re.M)
_REQUIRE = re.compile(r"""require\(\s*["'][\w/.-]{1,60}["']\s*\)""")
_NET_DATA = re.compile(r"^\s*(?:-\s+)?data\s*:\s*(.*)$", re.M)
_TRIVIAL_DATA = re.compile(r"""^['"]?(?:\\r|\\n|\s)*['"]?$|^['"]?0+['"]?$""")


def _raw_lines(req: str) -> list[tuple[str, str]]:
    """(метод, адрес) строк raw-запросов: отдельной строкой и внутри строки в кавычках."""
    return _RAW_LINE.findall(req) + _RAW_INLINE.findall(req)


def _methods(req: str) -> set[str]:
    found = {m.upper() for m in _METHOD.findall(req)} | {m for m, _ in _raw_lines(req)}
    if _METHOD_VAR.search(req):
        found.add(VAR_METHOD)
    for header, param in _METHOD_OVERRIDE.findall(req):
        value = header or param
        found.add(VAR_METHOD if "{" in value else value.upper())
    return found


def _paths(req: str) -> list[str]:
    return [p for _, p in _raw_lines(req)] + _PATH.findall(req)


def _path_items(req: str) -> list[str]:
    """Адреса из path: списком строк ниже ключа, списком в строку (path: ["a", "b"]) или одной строкой."""
    out: list[str] = []
    lines = req.split("\n")
    for i, line in enumerate(lines):
        inline = _PATH_INLINE.match(line)
        if inline:
            value = inline.group(1).strip()
            items = value[1:-1].split(",") if value.startswith("[") and value.endswith("]") else [value]
            out += [x.strip().strip("'\"") for x in items if x.strip()]
            continue
        if not _PATH_KEY.match(line):
            continue
        for nxt in lines[i + 1:]:
            item = _LIST_ITEM.match(nxt)
            if not item:
                break
            out.append(item.group(1))
    return out


def _external(req: str) -> str:
    """Абсолютный адрес с заданным хостом в строке raw-запроса или в path: запрос уйдет не на объект."""
    for _, target in _raw_lines(req):
        if _ABS_URL.match(target):
            return target[:100]
    for target in _path_items(req):
        if _ABS_URL.match(target):
            return target[:100]
    return ""


def foreign_target(text: str) -> str:
    """Шаблон шлет запросы не на объект скана: self-contained (адреса заданы в самом шаблоне - так шаблоны
    token-spray проверяют ключ у его сервиса) или абсолютный адрес чужого хоста в raw-запросе или path.
    Пустая строка - нет."""
    if _SELF_CONTAINED.search(text):
        return "self-contained"
    return _external(text)


def _variables(req: str) -> str:
    """Блок variables верхнего уровня."""
    m = re.search(r"^variables[ \t]*:[ \t]*\n((?:[ \t]+.*\n?)*)", req, re.M)
    return m.group(1) if m else ""


def _payload_creds(req: str) -> str:
    """Списки логинов или паролей в payloads (перебор учетных данных)."""
    lines = req.split("\n")
    for i, line in enumerate(lines):
        if re.match(r"[ \t]*payloads[ \t]*:[ \t]*$", line):
            indent = len(line) - len(line.lstrip())
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                if PAYLOAD_CREDS.match(nxt):
                    return "payloads: " + nxt.strip()[:80]
    return ""


def _first(pattern: re.Pattern, text: str) -> str:
    m = pattern.search(text)
    return " ".join(m.group(0).split())[:100] if m else ""


def _content_signals(req: str, dec: str) -> dict[str, str]:
    """Признаки в содержимом HTTP-запросов (при любом методе)."""
    checks = (
        ("sql-write", lambda: _first(SQL_WRITE, dec)),
        ("upload", lambda: _first(UPLOAD, dec)),
        ("file-write", lambda: _first(FILE_WRITE, dec)),
        ("credentials", lambda: _first(BASIC_LITERAL, req) or _first(BASIC_CALL, req) or _first(PASSWORD_FIELD, dec)
         or _first(VAR_CREDS, _variables(req)) or _payload_creds(req)),
        ("graphql-mutation", lambda: _first(GRAPHQL_MUTATION, dec)),
        ("rpc-write", lambda: _first(JSONRPC_WRITE, dec) or _first(XMLRPC_CALL, dec) or _first(SOAP_WRITE, dec)),
        ("external-host", lambda: _external(req)),
    )
    return {name: ev for name, check in checks if (ev := check())}


def signals(text: str) -> dict[str, str]:
    """Признаки возможного изменения состояния: признак -> первое найденное место. Пусто - признаков нет."""
    req = request_text(text)
    dec = decoded(req)
    found: dict[str, str] = {}
    # Код протокола javascript (и code) делает с целью что угодно: свои TCP-обмены (require("nuclei/net")),
    # сериализованные объекты, многомегабайтные тела. Такие шаблоны есть и в http/ (CVE-2021-2135 - десериализация
    # WebLogic по T3 с curl на цели, CVE-2026-111497 - тело Brotli на 23 МБ), а -pt не всегда их отсекает:
    # у шаблона с http и javascript тип http. Разбирается каждый
    if m := _SCRIPT.search(req):
        found["script"] = m.group(1) + (f": {r}" if (r := _first(_REQUIRE, req)) else "")
    if re.search(r"^(?:tcp|network)\s*:", req, re.M):
        sent = [d.strip() for d in _NET_DATA.findall(req) if not _TRIVIAL_DATA.match(d.strip())]
        if sent:
            found["net-send"] = sent[0][:100]
        for name, pattern in (("sql-write", SQL_WRITE), ("net-write", NET_WRITE), ("credentials", NET_LOGIN)):
            if ev := _first(pattern, dec):
                found[name] = ev
    if re.search(r"^(?:http|requests)\s*:", req, re.M):
        if changing := sorted(_methods(req) - SAFE_METHODS):
            found["write-method" if set(changing) & (WRITE_METHODS | {VAR_METHOD}) else "post"] = ",".join(changing)
        found |= _content_signals(req, dec)
        actions = [p for p in _paths(req) if GET_ACTION.search(unquote_plus(p))]
        if actions and not changing:
            found["get-action"] = actions[0][:100]
    return found


# ---------------------------------------------------------------- разбор
REVIEW_FILE = Path(__file__).with_name("nuclei_review.json")


def load_review(path: Path = REVIEW_FILE) -> dict:
    """{"excluded": {id: [категория, причина]}, "safe": {id: [категория, отпечаток]}}"""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {"excluded": data.get("excluded") or {}, "safe": data.get("safe") or {}}


def scan(root: Path, rel_paths: list[str]) -> dict[str, tuple[str, str, dict[str, str]]]:
    """id -> (путь, отпечаток, признаки) шаблонов с признаками среди rel_paths (пути от каталога root)."""
    out = {}
    for rel in rel_paths:
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found = signals(text)
        tid = template_id(text)
        if found and tid:
            out[tid] = (rel, request_digest(text), found)
    return out


def unreviewed(found: dict[str, tuple[str, str, dict[str, str]]], review: dict | None = None
               ) -> dict[str, tuple[str, str, dict[str, str]]]:
    """Шаблоны с признаками, которых нет в разборе: не исключены и не признаны безопасными с тем же отпечатком."""
    review = review or load_review()
    out = {}
    for tid, (rel, digest, sig) in found.items():
        if tid in review["excluded"]:
            continue
        safe = review["safe"].get(tid)
        if safe and safe[1] == digest:
            continue
        out[tid] = (rel, digest, sig)
    return out
