"""Все, что приходит от проверяемых систем, - недоверенный ввод. В результат
попадают только короткие строки без управляющих символов."""

import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(value: str | bytes | None, limit: int = 255) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = _CONTROL.sub("", value).replace("\r", "").replace("\n", " ").strip()
    return value[:limit]
