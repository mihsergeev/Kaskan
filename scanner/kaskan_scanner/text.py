"""Все, что приходит от проверяемых систем, - недоверенный ввод. В результат
попадают только короткие строки без управляющих символов."""

import json
import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(value: str | bytes | None, limit: int = 255) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = _CONTROL.sub("", value).replace("\r", "").replace("\n", " ").strip()
    return value[:limit]


# Предел вложенности JSON от цели. Без него границу задает стек интерпретатора: RecursionError
# на одной машине и успешный разбор 100 000 уровней на другой (Python 3.14 меряет стек, а не счетчик).
JSON_MAX_DEPTH = 200
_JSON_STR = re.compile(r'"(?:[^"\\]|\\.)*"')
_JSON_BRACKET = re.compile(r"[\[{\]}]")


def _json_too_deep(s: str, limit: int) -> bool:
    depth = 0
    for m in _JSON_BRACKET.finditer(_JSON_STR.sub("", s)):
        if m.group() in "[{":
            depth += 1
            if depth > limit:
                return True
        else:
            depth -= 1
    return False


def json_loads(s: str, max_depth: int = JSON_MAX_DEPTH):
    """json.loads для недоверенного ответа: ValueError, если вложенность глубже max_depth."""
    if s.count("[") + s.count("{") > max_depth and _json_too_deep(s, max_depth):
        raise ValueError("json nesting too deep")
    return json.loads(s)
