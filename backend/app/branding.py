"""Свое оформление панели: логотип организации и ее название во вкладке браузера.

Хранится в app_settings, а не файлами. У бэкенда корень только на чтение и нет своего
каталога данных (KASKAN_DATA_DIR - каталог базы на хосте), а бэкап (ops/backup.sh) снимает
только pg_dump. В базе логотип попадает в каждый бэкап и восстанавливается вместе с остальными
настройками, а запись атомарна сама: файл и его описание меняются одной транзакцией.

Ключи: branding - описание (JSON: версия, тип файлов, подложка, подпись), branding_logo и
branding_logo_dark - сами картинки в base64, branding_company - название для вкладки. Название
лежит отдельно: правка названия и замена логотипа не перезаписывают друг друга.

Файл присылает админ, но разбирается как недоверенный ввод: тип - по содержимому (magic bytes),
а не по Content-Type или имени, SVG - разбором XML с запретом всего исполняемого и внешнего.
"""

import base64
import binascii
import hashlib
import json
import re
import unicodedata
import xml.etree.ElementTree as ET  # noqa: S405 - сущности и DTD отсекаются до разбора (_SVG_DTD)
from dataclasses import dataclass

from sqlalchemy import delete, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AppSetting

KEY_META = "branding"
KEY_LOGO = "branding_logo"
KEY_LOGO_DARK = "branding_logo_dark"
KEY_COMPANY = "branding_company"
KEYS = (KEY_META, KEY_LOGO, KEY_LOGO_DARK, KEY_COMPANY)

MAX_BYTES = 512 * 1024  # логотипу хватает с запасом, а база и бэкап не пухнут
# В HTML-отчет картинка встраивается data URI: отчет пересылают почтой, крупный логотип
# там не нужен. Больше предела - в шапке отчета только название.
REPORT_MAX_BYTES = 256 * 1024
TEXT_MAX = 64
PLATES = ("auto", "always", "never")
LOCK_ID = 7_301_005  # рядом: 7_301_001..004 (jobs, asset_groups, vulns, dbroles)

_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
)
MEDIA = ("image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml")


class BrandingError(Exception):
    """reason - машинный код для интерфейса (errors.ts), too_large - отдавать 413."""

    def __init__(self, reason: str, too_large: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.too_large = too_large


# ---------------------------------------------------------------- проверка файла

def decode(raw: str) -> bytes:
    """base64 или data URL -> байты с проверкой размера."""
    raw = raw.strip()
    if raw.startswith("data:"):
        raw = raw.split(",", 1)[-1]  # data:image/png;base64,AAAA -> AAAA
    # размер до декодирования: base64 длиннее исходника на треть
    if len(raw) > (MAX_BYTES + 2) // 3 * 4 + 4:
        raise BrandingError("logo_size", too_large=True)
    try:
        data = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        raise BrandingError("logo_corrupt") from None
    if not data:
        raise BrandingError("logo_empty")
    if len(data) > MAX_BYTES:
        raise BrandingError("logo_size", too_large=True)
    return data


# DTD с внутренним подмножеством и любые сущности - путь к XXE и «миллиарду смешков».
# Обычный <!DOCTYPE svg PUBLIC ...> из графических редакторов безвреден и пропускается.
_SVG_DTD = re.compile(rb"<!ENTITY|<!DOCTYPE[^>]*\[|<\?xml-stylesheet", re.I)
# элементы, которые исполняют код, встраивают чужой документ или меняют адреса на лету
_SVG_BAD_TAGS = {"script", "foreignobject", "iframe", "embed", "object", "handler", "listener", "audio", "video"}
_SVG_ANIMATE = {"set", "animate", "animatemotion", "animatetransform"}
# ссылки внутри SVG: только на свои фрагменты (#id) и на встроенные растровые картинки
_SAFE_HREF = re.compile(r"^(#[\w.:-]*|data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=\s]*)$", re.I)
_CSS_URL = re.compile(r"url\(\s*(['\"]?)\s*(?!#)([^)'\"]*)", re.I)
_SCHEME = re.compile(r"(java|vb)script\s*:|data\s*:\s*text/html", re.I)


def _local(name: str) -> str:
    """{http://www.w3.org/2000/svg}rect -> rect; xlink:href -> href."""
    return name.rsplit("}", 1)[-1].rsplit(":", 1)[-1].lower()


def _css_ok(css: str) -> bool:
    if "@import" in css.lower() or _SCHEME.search(css) or "expression(" in css.lower():
        return False
    # url(...) - только на свой фрагмент или встроенную картинку
    return all(_SAFE_HREF.match(m.group(2).strip()) for m in _CSS_URL.finditer(css))


def check_svg(data: bytes) -> None:
    """SVG без исполняемого и внешнего. Через <img> браузер скрипты SVG не выполняет, но файл
    отдается с нашего origin и его можно открыть напрямую - режем на входе."""
    if _SVG_DTD.search(data):
        raise BrandingError("logo_svg")
    try:
        root = ET.fromstring(data.decode("utf-8-sig"))  # noqa: S314 - DTD и сущности отсечены выше
    except (ET.ParseError, UnicodeDecodeError, ValueError):
        raise BrandingError("logo_type") from None
    if _local(root.tag) != "svg":
        raise BrandingError("logo_type")
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        tag = _local(el.tag)
        if tag in _SVG_BAD_TAGS:
            raise BrandingError("logo_svg")
        for name, value in el.attrib.items():
            attr = _local(name)
            if attr.startswith("on") or _SCHEME.search(value):
                raise BrandingError("logo_svg")
            if attr == "href" and not _SAFE_HREF.match(value.strip()):
                raise BrandingError("logo_svg")
            if attr == "style" and not _css_ok(value):
                raise BrandingError("logo_svg")
            # анимация, которая подменяет ссылку или обработчик, обходит проверку атрибутов
            if tag in _SVG_ANIMATE and attr == "attributename" and (
                    _local(value) == "href" or value.lower().startswith("on")):
                raise BrandingError("logo_svg")
        if tag == "style" and not _css_ok("".join(el.itertext())):
            raise BrandingError("logo_svg")


def sniff(data: bytes) -> str:
    """Тип картинки по содержимому. Все, что не PNG, JPEG, GIF, WebP или чистый SVG, - отказ."""
    for magic, media in _MAGIC:
        if data.startswith(magic):
            if media == "image/png" and data[12:16] != b"IHDR":
                raise BrandingError("logo_type")
            return media
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and data[12:15] == b"VP8":
        return "image/webp"
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith((b"<?xml", b"<svg", b"<!--", b"<!doctype svg")):
        check_svg(data)
        return "image/svg+xml"
    raise BrandingError("logo_type")


_BAD_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}


def clean_text(value: str) -> str:
    """Подпись и название: без управляющих символов и невидимых знаков направления текста -
    иначе заголовок вкладки можно перевернуть или спрятать в нем лишнее."""
    value = value.strip()
    if any(unicodedata.category(ch) in _BAD_CATEGORIES for ch in value):
        raise BrandingError("bad_chars")
    if len(value) > TEXT_MAX:
        raise BrandingError("too_long")
    return value


# ---------------------------------------------------------------- хранение

@dataclass
class State:
    version: int
    title: str
    plate: str
    company_name: str
    media: str | None
    dark_media: str | None


async def _get(db: AsyncSession, key: str) -> str | None:
    return (await db.execute(select(AppSetting.value).where(AppSetting.key == key))).scalar_one_or_none()


async def _put(db: AsyncSession, key: str, value: str) -> None:
    stmt = insert(AppSetting).values(key=key, value=value)
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


async def read_meta(db: AsyncSession) -> dict:
    """Нет записи или она повреждена - стандартное оформление."""
    raw = await _get(db, KEY_META)
    try:
        meta = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return meta if isinstance(meta, dict) else {}


def _media(value) -> str | None:
    return value if value in MEDIA else None


async def state(db: AsyncSession) -> State:
    meta = await read_meta(db)
    company = await _get(db, KEY_COMPANY) or ""
    version = meta.get("v")
    title = meta.get("title")
    return State(
        version=version if isinstance(version, int) and version >= 0 else 0,
        title=title if isinstance(title, str) else "",
        plate=meta.get("plate") if meta.get("plate") in PLATES else "auto",
        company_name=company,
        media=_media(meta.get("media")),
        dark_media=_media(meta.get("dark_media")),
    )


async def lock(db: AsyncSession) -> None:
    """Правки оформления по очереди: иначе две параллельные получили бы одну версию, и браузер
    закэшировал бы под ней не тот файл."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_ID})


async def logo(db: AsyncSession, dark: bool = False) -> tuple[bytes, str] | None:
    """(байты, тип) или None, если такого логотипа нет."""
    st = await state(db)
    media = st.dark_media if dark else st.media
    raw = await _get(db, KEY_LOGO_DARK if dark else KEY_LOGO)
    if not media or not raw:
        return None
    try:
        return base64.b64decode(raw, validate=True), media
    except (binascii.Error, ValueError):
        return None


async def save(db: AsyncSession, *, data: bytes | None, dark: bytes | None, dark_remove: bool, plate: str,
               title: str) -> list[str]:
    """Логотип и его настройки одной транзакцией (коммитит вызывающий). Файлы уже проверены.
    Возвращает, что изменилось, - для журнала."""
    await lock(db)
    meta = await read_meta(db)
    changed: list[str] = []
    for blob, key, prefix, label in ((data, KEY_LOGO, "", "logo"), (dark, KEY_LOGO_DARK, "dark_", "dark logo")):
        if blob is None:
            continue
        media = sniff(blob)
        await _put(db, key, base64.b64encode(blob).decode())
        meta[prefix + "media"] = media
        meta[prefix + "sha"] = hashlib.sha256(blob).hexdigest()[:16]
        changed.append(f"{label}: {media}, {len(blob)} B, sha256 {meta[prefix + 'sha']}")
    if dark is None and dark_remove and meta.get("dark_media"):
        await db.execute(delete(AppSetting).where(AppSetting.key == KEY_LOGO_DARK))
        meta.pop("dark_media", None)
        meta.pop("dark_sha", None)
        changed.append("dark logo removed")
    if meta.get("plate", "auto") != plate:
        changed.append(f"plate: {plate}")
    if meta.get("title", "") != title:
        changed.append(f"title: {title}")
    meta["plate"] = plate
    meta["title"] = title
    # версия - в адресе картинки (?v=): браузер заберет новый файл без сброса кэша
    meta["v"] = int(meta.get("v") or 0) + 1
    await _put(db, KEY_META, json.dumps(meta, ensure_ascii=False))
    return changed


async def clear(db: AsyncSession, everything: bool = False) -> None:
    """Убирает логотип (оба варианта). everything - еще подпись, подложку и название организации."""
    await lock(db)
    meta = await read_meta(db)
    keys = [KEY_LOGO, KEY_LOGO_DARK] + ([KEY_COMPANY] if everything else [])
    await db.execute(delete(AppSetting).where(AppSetting.key.in_(keys)))
    kept = {} if everything else {"title": meta.get("title", ""), "plate": meta.get("plate", "auto")}
    await _put(db, KEY_META, json.dumps({**kept, "v": int(meta.get("v") or 0) + 1}, ensure_ascii=False))


async def set_company(db: AsyncSession, name: str) -> None:
    if name:
        await _put(db, KEY_COMPANY, name)
    else:
        await db.execute(delete(AppSetting).where(AppSetting.key == KEY_COMPANY))


@dataclass
class ReportBrand:
    company_name: str
    title: str
    logo_uri: str  # data URI или пусто


async def report_brand(db: AsyncSession) -> ReportBrand | None:
    """Оформление для шапки HTML-отчета. Логотип - только светлый вариант (отчет печатают на белом)
    и только до REPORT_MAX_BYTES; SVG встраивается как <img src="data:...">, не разметкой."""
    st = await state(db)
    got = await logo(db) if st.media else None
    uri = ""
    if got and len(got[0]) <= REPORT_MAX_BYTES:
        uri = f"data:{got[1]};base64,{base64.b64encode(got[0]).decode()}"
    if not (uri or st.company_name):
        return None
    return ReportBrand(company_name=st.company_name, title=st.title, logo_uri=uri)
