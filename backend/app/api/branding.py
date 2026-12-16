"""Логотип организации и название во вкладке браузера (app/branding.py).

Чтение публичное: оформление нужно на экране входа, до сессии. Изменения - только админ,
каждое пишется в журнал действий той же транзакцией.
"""

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel, Field

from app import audit, branding, errors
from app.clientip import client_ip
from app.deps import AdminDep, DbDep

router = APIRouter(prefix="/branding", tags=["branding"])

# base64 файла в 512 КБ с запасом на префикс data URL
_B64_MAX = (branding.MAX_BYTES + 2) // 3 * 4 + 200


class BrandingOut(BaseModel):
    """Отдается без входа: только то, что и так видно на экране входа."""

    logo: bool  # загружен свой логотип
    dark_logo: bool  # есть отдельный вариант для темной темы
    title: str  # подпись под логотипом на экране входа
    company_name: str  # название в заголовке вкладки
    plate: str  # auto - подстроить под тему, always - на светлой подложке, never - как есть
    version: int  # растет при каждой правке: ?v= в адресе картинки


class BrandingIn(BaseModel):
    # base64 или data URL; пусто - файл не меняется, сохраняются только настройки
    data: str = Field(default="", max_length=_B64_MAX)
    dark: str = Field(default="", max_length=_B64_MAX)
    dark_remove: bool = False
    plate: str = Field(default="auto", pattern="^(auto|always|never)$")
    title: str = Field(default="", max_length=200)


class CompanyIn(BaseModel):
    company_name: str = Field(max_length=200)


def _fail(exc: branding.BrandingError):
    code = status.HTTP_413_CONTENT_TOO_LARGE if exc.too_large else status.HTTP_400_BAD_REQUEST
    return errors.fail(errors.BAD_BRANDING, code, reason=exc.reason)


async def _out(db) -> BrandingOut:
    st = await branding.state(db)
    return BrandingOut(logo=st.media is not None, dark_logo=st.media is not None and st.dark_media is not None,
                       title=st.title, company_name=st.company_name, plate=st.plate, version=st.version)


@router.get("", response_model=BrandingOut)
async def get_branding(db: DbDep) -> BrandingOut:
    return await _out(db)


async def _serve(db, dark: bool) -> Response:
    got = await branding.logo(db, dark)
    if got is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    data, media = got
    return Response(content=data, media_type=media, headers={
        # файл прислал человек: ничего не подгружать и не исполнять, даже если открыть его напрямую
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
        "X-Content-Type-Options": "nosniff",
        "Cross-Origin-Resource-Policy": "same-origin",
        # адрес меняется с версией (?v=), поэтому кэш долгий
        "Cache-Control": "public, max-age=604800",
    })


@router.get("/logo")
async def get_logo(db: DbDep) -> Response:
    return await _serve(db, dark=False)


@router.get("/logo-dark")
async def get_logo_dark(db: DbDep) -> Response:
    """Вариант для темной темы, если у логотипа есть своя светлая версия."""
    return await _serve(db, dark=True)


@router.put("", response_model=BrandingOut)
async def put_branding(body: BrandingIn, request: Request, auth: AdminDep, db: DbDep) -> BrandingOut:
    try:
        title = branding.clean_text(body.title)
        data = branding.decode(body.data) if body.data.strip() else None
        dark = branding.decode(body.dark) if body.dark.strip() else None
        if data is None and (await branding.state(db)).media is None:
            raise branding.BrandingError("logo_missing")
        # оба файла проверяются до записи и пишутся одной транзакцией: отвергнутый вариант для
        # темной темы не оставит наполовину замененное оформление
        changed = await branding.save(db, data=data, dark=dark, dark_remove=body.dark_remove, plate=body.plate,
                                      title=title)
    except branding.BrandingError as exc:
        await db.rollback()
        raise _fail(exc) from None
    audit.stage(db, auth.user.username, "branding_set", "logo", "; ".join(changed) or "no changes",
                client_ip(request))
    await db.commit()
    return await _out(db)


@router.delete("", response_model=BrandingOut)
async def delete_branding(request: Request, auth: AdminDep, db: DbDep, everything: bool = False) -> BrandingOut:
    """Без параметров - убрать логотип; everything=true - вернуть стандартное оформление целиком."""
    await branding.clear(db, everything)
    audit.stage(db, auth.user.username, "branding_reset" if everything else "branding_clear", "logo", "",
                client_ip(request))
    await db.commit()
    return await _out(db)


@router.put("/company-name", response_model=BrandingOut)
async def put_company_name(body: CompanyIn, request: Request, auth: AdminDep, db: DbDep) -> BrandingOut:
    try:
        name = branding.clean_text(body.company_name)
    except branding.BrandingError as exc:
        raise _fail(exc) from None
    await branding.set_company(db, name)
    audit.stage(db, auth.user.username, "branding_company_set", "settings", name or "(default)", client_ip(request))
    await db.commit()
    return await _out(db)
