"""Ограничение неудачных попыток (вход, подтверждение паролем, коды 2FA).

Панель работает одним процессом uvicorn, поэтому счетчики в памяти. После
рестарта они обнуляются, это приемлемо. Ключ - "<вид>:<значение>": по адресу
клиента (login:, elevate:), по учетке (user:) и по кодам 2FA учетки (totp:).

Каждая попытка помечается тегом: у ключа по адресу - логином, у ключа по учетке -
адресом. Удачный вход снимает только попытки с тем же тегом (forgive_tag): опечатки
самого человека с этого адреса. Раньше удача обнуляла ключ целиком, и любой
пользователь со своей учеткой сбрасывал лимит перебора чужого пароля, чередуя
неудачи со своим входом.
"""

import ipaddress
import time
from collections import OrderedDict, deque

WINDOW = 300  # сек, окно подсчета неудач
MAX_FAILURES = 10  # неудач в окне до блокировки
LOCKOUT = 900  # сек, блокировка отсчитывается от последней неудачи
# Счетчик по учетке собирает попытки со всех адресов. Порог выше, чем по адресу: человек
# с правильным паролем не должен терять вход из-за чужого перебора раньше, чем перебор
# упрется в лимит адресов (панель к тому же закрыта списком адресов прокси).
LIMITS = {"user": 30}
_MAX_KEYS = 10_000  # на каждый вид ключей: сам счетчик не должен стать способом съесть память

_Entry = tuple[float, str]
# вид ключа -> ключ -> время и тег неудач
_tables: dict[str, OrderedDict[str, deque[_Entry]]] = {}
# когда по ключу последний раз писали в журнал «заблокирован» (notice_due)
_notices: OrderedDict[str, float] = OrderedDict()


def _now(now: float | None) -> float:
    return time.monotonic() if now is None else now


def _expire(times: deque[_Entry], cutoff: float) -> None:
    while times and times[0][0] <= cutoff:
        times.popleft()


def _norm(key: str) -> str:
    """IPv6 считаем по сети /64: у одного клиента их обычно целый блок, и
    по отдельным адресам он получал бы новые попытки и забивал таблицу."""
    kind, sep, rest = key.partition(":")
    if sep and ":" in rest:
        try:
            ip = ipaddress.IPv6Address(rest)
        except ValueError:
            return key
        if ip.ipv4_mapped is None:
            return f"{kind}:{ipaddress.IPv6Network((ip, 64), strict=False)}"
    return key


def _table(key: str) -> OrderedDict[str, deque[_Entry]]:
    return _tables.setdefault(key.partition(":")[0], OrderedDict())


def limit(key: str) -> int:
    return LIMITS.get(key.partition(":")[0], MAX_FAILURES)


def _make_room(table: OrderedDict[str, deque[_Entry]], cutoff: float) -> None:
    while table and next(iter(table.values()))[-1][0] <= cutoff:
        table.popitem(last=False)
    if len(table) < _MAX_KEYS:
        return
    # Таблица полна: сначала вытесняем самый старый незаблокированный ключ, а если
    # заблокированы все - самый старый заблокированный. Раньше в этом случае новые ключи
    # блокировались, и наплыв адресов (у IPv6 их сколько угодно) закрывал вход всем новым
    # клиентам. Освободить свой ключ перебору стоит заново заполнить таблицу
    # (_MAX_KEYS ключей по порогу неудач), это дороже самих попыток.
    for k, times in table.items():
        if len(times) < limit(k):
            del table[k]
            return
    table.popitem(last=False)


def is_locked(key: str, *, now: float | None = None) -> bool:
    key = _norm(key)
    t = _now(now)
    table = _table(key)
    times = table.get(key)
    if times is None:
        return False
    _expire(times, t - LOCKOUT)
    if not times:
        table.pop(key)
        return False
    return len(times) >= limit(key)


def record_failure(key: str, tag: str = "", *, now: float | None = None) -> bool:
    """Регистрирует неудачу. True, если именно она включила блокировку."""
    key = _norm(key)
    t = _now(now)
    table = _table(key)
    times = table.get(key)
    if times is None:
        _make_room(table, t - LOCKOUT)
        times = table[key] = deque()
    _expire(times, t - LOCKOUT)
    cap = limit(key)
    if len(times) >= cap:
        return False
    times.append((t, tag))
    table.move_to_end(key)
    return len(times) == cap and t - times[0][0] < WINDOW


def _drop_empty(key: str) -> None:
    table = _table(key)
    if key in table and not table[key]:
        table.pop(key)


def forgive(key: str, tag: str | None = None) -> None:
    """Снимает последнюю учтенную попытку (с этим тегом, если он задан). Попытку учитывают до
    медленной проверки пароля (иначе пачка параллельных запросов проходила проверку блокировки
    раньше, чем первый успевал записать неудачу), а если она оказалась не неудачей - снимают."""
    key = _norm(key)
    times = _table(key).get(key)
    if not times:
        _drop_empty(key)
        return
    if tag is None:
        times.pop()
    else:
        for i in range(len(times) - 1, -1, -1):
            if times[i][1] == tag:
                del times[i]
                break
    _drop_empty(key)


def forgive_tag(key: str, tag: str) -> None:
    """Снимает все попытки с этим тегом: удачный вход прощает опечатки того же человека
    (логин) с того же адреса, а чужие неудачи по ключу остаются."""
    key = _norm(key)
    times = _table(key).get(key)
    if times:
        kept = [e for e in times if e[1] != tag]
        times.clear()
        times.extend(kept)
    _drop_empty(key)


def notice_due(key: str, *, now: float | None = None) -> bool:
    """Писать ли в журнал отказ по блокировке: раз в LOCKOUT на ключ, а не на каждый запрос.
    Заблокированный адрес может слать сколько угодно, и без входа забивал бы журнал."""
    key = _norm(key)
    t = _now(now)
    last = _notices.get(key)
    if last is not None and t - last < LOCKOUT:
        return False
    _notices[key] = t
    _notices.move_to_end(key)
    while len(_notices) > _MAX_KEYS:
        _notices.popitem(last=False)
    return True


def clear(key: str) -> None:
    key = _norm(key)
    _table(key).pop(key, None)
    _notices.pop(key, None)


def reset_all() -> None:
    _tables.clear()
    _notices.clear()
