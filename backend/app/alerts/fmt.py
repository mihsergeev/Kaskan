"""Короткий формат сообщений в чат (формат A).

Приходили простыни: "Kaskan · низкая", "server-1: новые уязвимости пакетов: 455 (P4: 455).
Например: ...", "Открыть в панели" - и так по три одинаковых подряд. Человеку в чате нужны
три вещи: где, что случилось и что именно. Остальное - в панели, куда ведет ссылка с имени:

    🔴 server-2
    Redis без пароля
    192.0.2.10:6379

Первая строка - значок уровня и имя объекта ссылкой в панель, вторая жирным - что случилось
одной фразой, дальше одна-две строки конкретики. Событие без объекта (радар CVE, KEV,
горячее, бэкап) - значок и сама фраза первой строкой. В пачке каждое сообщение одной строкой.

Символы только с клавиатуры: без длинных тире, кавычек-елочек, "·", "…" и ё. Значения от
сканера и сборщика (имена, заголовки, процессы) - одной строкой (flat): перенос в имени
подделал бы строку сообщения.
"""

import html
import re

# значок уровня: critical и high требуют действий, medium - внимание, low и info - для сведения
ICON = {"critical": "🔴", "high": "🟠", "medium": "⚠️", "low": "ℹ️", "info": "ℹ️"}
HOT = "🚨"
OK = "✅"
FACTS_MAX = 2
NAMES_MAX = 3
VALUE_MAX = 200
FACT_LEN = 300

_SUBST = (
    (" — ", " - "), ("—", "-"), ("–", "-"), ("≥", ">="), ("≤", "<="), ("«", '"'), ("»", '"'),
    ("“", '"'), ("”", '"'), ("„", '"'), ("…", "..."), (" · ", ", "), ("·", ","), ("→", "->"), ("•", "-"),
    ("ё", "е"), ("Ё", "Е"), (" ", " "),
)
# управляющие символы (Cc), разделители строк и абзацев Unicode, переключатели направления текста
_CTRL = re.compile("[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


def clean(text: str) -> str:
    """Только символы с клавиатуры."""
    out = str(text or "")
    for a, b in _SUBST:
        out = out.replace(a, b)
    return out.strip()


def flat(s) -> str:
    """Значение в одну строку: переносы, табы и прочие управляющие символы -> пробел."""
    return " ".join(_CTRL.sub(" ", str(s if s is not None else "")).split())


def clip(s, n: int = VALUE_MAX) -> str:
    s = str(s if s is not None else "")
    return s if len(s) <= n else s[:max(n - 3, 1)].rstrip() + "..."


def field(s, n: int = VALUE_MAX) -> str:
    """Значение для сообщения: одной строкой, только клавиатурные символы и не длиннее n."""
    return clip(clean(flat(s)), n)


def cap(s: str) -> str:
    """Заглавная только у русского слова: "nginx" и "CVE-..." остаются как есть."""
    s = str(s or "").strip()
    return s[:1].upper() + s[1:] if s and "а" <= s[0].lower() <= "я" else s


def low(s: str) -> str:
    """Первая буква строчная, если это русское слово и не аббревиатура."""
    s = str(s or "").strip()
    if not s or (len(s) > 1 and s[1].isupper()) or not "а" <= s[0].lower() <= "я":
        return s
    return s[:1].lower() + s[1:]


def names(items, lang: str = "ru", limit: int = NAMES_MAX) -> str:
    """Перечень имен: больше limit - "и еще N". Повторы убираются, порядок сохраняется."""
    seen = list(dict.fromkeys(v for v in (field(x, 80) for x in items) if v))
    if len(seen) <= limit:
        return ", ".join(seen)
    more = "и еще" if lang == "ru" else "and"
    more_tail = "" if lang == "ru" else " more"
    return ", ".join(seen[:limit]) + f" {more} {len(seen) - limit}{more_tail}"


def _a(inner_html: str, url: str) -> str:
    return f'<a href="{html.escape(url, quote=True)}">{inner_html}</a>' if url else inner_html


def link(name: str, url: str = "") -> str:
    return _a(html.escape(field(name, 80)), url)


def render(icon: str, name_html: str, what: str, facts: list[str] | None = None, url: str = "") -> str:
    """Формат A в HTML Telegram. name_html - готовая ссылка или экранированное имя (пусто -
    событие без объекта: фраза идет первой строкой рядом со значком и сама ведет в панель по url).
    what и facts - обычный текст, экранируются здесь."""
    head = html.escape(field(cap(what), FACT_LEN))
    if name_html:
        lines = [f"{icon} {name_html}", f"<b>{head}</b>"]
    else:
        lines = [f"{icon} <b>{_a(head, url)}</b>"]
    for f in (facts or [])[:FACTS_MAX]:
        f = field(f, FACT_LEN)
        if f:
            lines.append(html.escape(f))
    return "\n".join(lines)


def one_line(icon: str, name_html: str, what: str, facts: list[str] | None = None, url: str = "") -> str:
    """То же одной строкой - для пачки и сводки: "🟠 server-1: срочно обновить пакеты: 3 CVE, openssl"."""
    body = html.escape(field(low(what) if name_html else cap(what), FACT_LEN))
    out = f"{icon} {name_html}: {body}" if name_html else f"{icon} {_a(body, url)}"
    f = next((field(x, 150) for x in facts or [] if field(x, 150)), "")
    if f:
        out += ", " + html.escape(f)
    return out


def plain(name: str, what: str, facts: list[str] | None = None) -> str:
    """Текст без разметки (письмо, лента панели): "server-2: Redis без пароля - 192.0.2.10:6379"."""
    head = f"{field(name, 80)}: {low(field(what, FACT_LEN))}" if name else cap(field(what, FACT_LEN))
    rest = "; ".join(x for x in (field(f, FACT_LEN) for f in (facts or [])[:FACTS_MAX]) if x)
    return f"{head} - {rest}" if rest else head
