"""Свое оформление: логотип организации и название во вкладке (app/branding.py).

Файл логотипа - недоверенный ввод: тип только по содержимому, SVG без исполняемого и
внешнего, предел размера, отдача с nosniff и строгим CSP. Менять может только админ."""

import base64
import struct
import zlib

import pytest
from sqlalchemy import select

from app import branding
from app.models import AppSetting, AuditLog
from tests.conftest import PW_VIEWER, elevate, login, make_client


def _png(w: int = 2, h: int = 2, pad: int = 0) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    raw = b"".join(b"\x00" + b"\x10\x20\x30\xff" * w for _ in range(h))
    out = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw)))
    if pad:
        out += chunk(b"tEXt", b"c\x00" + b"x" * pad)
    return out + chunk(b"IEND", b"")


JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + b"\x00" * 64 + b"\xff\xd9"
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00" \
      b"\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
WEBP = b"RIFF\x1a\x00\x00\x00WEBPVP8L\x0d\x00\x00\x00\x2f\x00\x00\x00\x10\x07\x10\x11\x11\x88\x88\xfe\x07\x00"
SVG = (b'<?xml version="1.0" encoding="UTF-8"?>\n'
       b'<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
       b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 120 40">'
       b'<style>.a{fill:#123456}</style><defs><path id="p" d="M0 0h10v10z"/></defs>'
       b'<use xlink:href="#p"/><rect class="a" width="40" height="40" style="fill:url(#g)"/>'
       b'<image href="data:image/png;base64,iVBORw0KGgo=" width="1" height="1"/>'
       b'<text x="50" y="25">ACME</text></svg>')


def _b64(data: bytes, media: str = "image/png") -> str:
    return f"data:{media};base64,{base64.b64encode(data).decode()}"


async def _put(c, data: bytes | None = None, **extra):
    body = {"data": _b64(data) if data is not None else "", **extra}
    return await c.put("/api/branding", json=body)


async def test_public_read_without_login(client):
    r = await client.get("/api/branding")
    assert r.status_code == 200
    assert r.json() == {"logo": False, "dark_logo": False, "title": "", "company_name": "", "plate": "auto",
                        "version": 0}
    assert (await client.get("/api/branding/logo")).status_code == 404
    assert (await client.get("/api/branding/logo-dark")).status_code == 404


@pytest.mark.parametrize(("data", "media"), [
    (_png(), "image/png"), (JPEG, "image/jpeg"), (GIF, "image/gif"), (WEBP, "image/webp"),
    (SVG, "image/svg+xml"),
])
async def test_upload_and_serve(admin, client, data, media):
    # Content-Type загрузки нарочно неверный: тип определяется по содержимому
    r = await admin.put("/api/branding", json={"data": _b64(data, "text/html"), "title": "ACME"})
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["logo"] and st["version"] == 1 and st["title"] == "ACME"
    # картинку отдает и без входа: она нужна на экране входа
    got = await client.get(f"/api/branding/logo?v={st['version']}")
    assert got.status_code == 200 and got.content == data
    assert got.headers["content-type"] == media
    assert got.headers["x-content-type-options"] == "nosniff"
    assert got.headers["content-security-policy"].startswith("default-src 'none'; style-src 'unsafe-inline'")
    assert "sandbox" in got.headers["content-security-policy"]
    assert got.headers["cache-control"] == "public, max-age=604800"
    assert (await client.get("/api/branding")).json()["logo"] is True


@pytest.mark.parametrize("data", [
    b"<html><body><script>alert(1)</script></body></html>",
    b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script>",  # заголовок PNG без IHDR
    b"GIF8 almost",
    b"RIFF\x00\x00\x00\x00WEBPXXXX",
    b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><svg/></html>',
    b"<svg><unclosed",
    b"%PDF-1.7 not an image",
])
async def test_wrong_type_refused(admin, data):
    r = await _put(admin, data)
    assert r.status_code == 400
    assert r.json()["detail"] == {"code": "bad_branding", "reason": "logo_type"}
    assert (await admin.get("/api/branding")).json()["logo"] is False


SVG_BAD = [
    b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><SCRIPT href="x.js"/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><rect ONclick="alert(1)"/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div>x</div></foreignObject></svg>',
    b'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg">&x;</svg>',
    b'<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"/>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><use href="https://example.invalid/s.svg#a"/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
    b'<use xlink:href="//example.invalid/s.svg#a"/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><image href="http://example.invalid/track.png"/></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
    b'<a xlink:href="jav&#x61;script:alert(1)"><rect/></a></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><a href="#a"><set attributeName="href" to="javascript:alert(1)"/></a>'
    b"</svg>",
    b'<svg xmlns="http://www.w3.org/2000/svg"><style>@import url(https://example.invalid/x.css);</style></svg>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><rect style="fill:url(https://example.invalid/x)"/></svg>',
    b'<?xml-stylesheet href="https://example.invalid/x.css"?><svg xmlns="http://www.w3.org/2000/svg"/>',
    b'<svg xmlns="http://www.w3.org/2000/svg"><iframe src="https://example.invalid/"/></svg>',
]


@pytest.mark.parametrize("data", SVG_BAD)
async def test_unsafe_svg_refused(admin, data):
    r = await _put(admin, data)
    assert r.status_code == 400, data
    assert r.json()["detail"] == {"code": "bad_branding", "reason": "logo_svg"}


def test_safe_svg_accepted_by_checker():
    assert branding.sniff(SVG) == "image/svg+xml"
    assert branding.sniff(b"\xef\xbb\xbf  <svg xmlns='http://www.w3.org/2000/svg'/>") == "image/svg+xml"


async def test_size_limit(admin):
    big = _png(pad=branding.MAX_BYTES)
    r = await _put(admin, big)
    assert r.status_code == 413
    assert r.json()["detail"] == {"code": "bad_branding", "reason": "logo_size"}
    # ровно предел - принимается
    edge = _png()
    edge = _png(pad=branding.MAX_BYTES - len(edge) - 14)
    assert len(edge) == branding.MAX_BYTES
    assert (await _put(admin, edge)).status_code == 200
    # оба варианта по пределу одним запросом - больше общего потолка тела в 1 МБ (main._body_limit)
    r = await _put(admin, edge, dark=_b64(edge))
    assert r.status_code == 200, r.text
    assert r.json()["dark_logo"]
    # пустой файл и не base64
    assert (await admin.put("/api/branding", json={"data": "data:image/png;base64,"})).status_code == 400
    r = await admin.put("/api/branding", json={"data": "data:image/png;base64,***"})
    assert r.json()["detail"]["reason"] == "logo_corrupt"


async def test_settings_without_file_and_dark_variant(admin, client):
    r = await _put(admin, None, title="x")
    assert r.json()["detail"]["reason"] == "logo_missing"
    assert (await _put(admin, _png(), plate="always")).json()["plate"] == "always"
    # без файла меняются только настройки, версия растет
    st = (await _put(admin, None, plate="never", title="ACME", dark=_b64(SVG))).json()
    assert st["plate"] == "never" and st["dark_logo"] and st["version"] == 2
    dark = await client.get("/api/branding/logo-dark?v=2")
    assert dark.status_code == 200 and dark.headers["content-type"] == "image/svg+xml"
    assert (await client.get("/api/branding/logo")).content == _png()
    # плохой вариант для темной темы - не меняется ничего, и основной логотип тоже
    r = await _put(admin, JPEG, dark=_b64(b"<html/>"))
    assert r.status_code == 400
    assert (await client.get("/api/branding/logo")).content == _png()
    assert (await client.get("/api/branding")).json()["version"] == 2
    st = (await _put(admin, None, plate="never", title="ACME", dark_remove=True)).json()
    assert not st["dark_logo"] and st["logo"]
    assert (await client.get("/api/branding/logo-dark")).status_code == 404
    assert (await _put(admin, None, plate="sometimes")).status_code == 422


async def test_delete_and_reset(admin, client):
    await _put(admin, _png(), title="ACME", dark=_b64(GIF))
    await admin.put("/api/branding/company-name", json={"company_name": "ACME Corp"})
    st = (await admin.delete("/api/branding")).json()
    assert not st["logo"] and not st["dark_logo"] and st["title"] == "ACME" and st["company_name"] == "ACME Corp"
    assert (await client.get("/api/branding/logo")).status_code == 404
    await _put(admin, _png())
    st = (await admin.delete("/api/branding?everything=true")).json()
    assert st == {"logo": False, "dark_logo": False, "title": "", "company_name": "", "plate": "auto",
                  "version": st["version"]}
    assert st["version"] >= 3


async def test_company_name(admin, client):
    r = await admin.put("/api/branding/company-name", json={"company_name": "  ACME · Ltd  "})
    assert r.status_code == 200 and r.json()["company_name"] == "ACME · Ltd"
    assert (await client.get("/api/branding")).json()["company_name"] == "ACME · Ltd"
    for bad in ("A\x07B", "line\nbreak", "tab\there", "‮gnp.exe", "zero​width", "x y", "del\x7f"):
        r = await admin.put("/api/branding/company-name", json={"company_name": bad})
        assert r.status_code == 400, repr(bad)
        assert r.json()["detail"] == {"code": "bad_branding", "reason": "bad_chars"}
    r = await admin.put("/api/branding/company-name", json={"company_name": "x" * 65})
    assert r.json()["detail"]["reason"] == "too_long"
    assert (await _put(admin, _png(), title="bad\x00title")).json()["detail"]["reason"] == "bad_chars"
    assert (await client.get("/api/branding")).json()["company_name"] == "ACME · Ltd"
    # пустое название - вкладка снова просто «Kaskan»
    assert (await admin.put("/api/branding/company-name", json={"company_name": ""})).json()["company_name"] == ""


async def test_only_admin_changes(app, admin, factory):
    await elevate(admin)
    for name, role in (("view", "viewer"), ("oper", "operator")):
        r = await admin.post("/api/users", json={"username": name, "role": role, "password": PW_VIEWER})
        assert r.status_code == 201, r.text
    await _put(admin, _png())
    for name in ("view", "oper"):
        async with make_client(app) as c:
            await login(c, name, PW_VIEWER)
            assert (await c.get("/api/branding")).status_code == 200
            assert (await _put(c, GIF)).status_code == 403
            assert (await c.delete("/api/branding")).status_code == 403
            assert (await c.put("/api/branding/company-name", json={"company_name": "x"})).status_code == 403
    async with make_client(app) as anon:
        assert (await _put(anon, GIF)).status_code == 401
    async with factory() as db:
        assert (await db.get(AppSetting, branding.KEY_COMPANY)) is None
    assert (await admin.get("/api/branding/logo")).content == _png()


async def test_audit(admin, factory):
    await _put(admin, _png(), title="ACME")
    await admin.put("/api/branding/company-name", json={"company_name": "ACME"})
    await admin.delete("/api/branding")
    await admin.delete("/api/branding?everything=true")
    await _put(admin, b"<html/>")  # отказ в журнал не пишется
    async with factory() as db:
        rows = (await db.execute(select(AuditLog.action, AuditLog.detail).where(AuditLog.action.like("branding%"))
                                 .order_by(AuditLog.id))).all()
    assert [a for a, _ in rows] == ["branding_set", "branding_company_set", "branding_clear", "branding_reset"]
    assert "image/png" in rows[0][1] and "title: ACME" in rows[0][1]


async def test_html_report_shows_organization(admin):
    await admin.put("/api/branding/company-name", json={"company_name": "ACME <Corp>"})
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    assert '<div class="org"><span>ACME &lt;Corp&gt;</span></div>' in body
    assert "<title>ACME &lt;Corp&gt; · " in body
    await _put(admin, SVG)
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    # SVG - только картинкой data URI, разметка логотипа в отчет не попадает
    assert '<img src="data:image/svg+xml;base64,' in body
    assert "<svg" not in body and "ACME</text>" not in body
    # крупный логотип в отчет не встраивается, название остается
    await _put(admin, _png(pad=branding.REPORT_MAX_BYTES))
    body = (await admin.get("/api/reports/html?scope=all&lang=ru")).text
    assert "data:image/png" not in body and "ACME &lt;Corp&gt;" in body
