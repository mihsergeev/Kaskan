"""Источники базы уязвимостей: разбор, запись, инкрементальные обновления, изоляция ошибок.

Сеть подменяется httpx.MockTransport, данные синтетические.
"""

import asyncio
import gzip
import hashlib
import io
import itertools
import json
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import delete, func, select, text

from app.alerts import hot
from app.feeds import osv_scope, parse, runner, sources, store
from app.match import merge
from app.models import AppSetting, Asset, EolProduct, FeedState, HostSnapshot, OsvAdvisory, OsvAffected, Vuln
from app.sessions import utcnow

from .conftest import add_rule, make_asset, scanner_client


def cve_doc(cve_id: str, *, score=7.5, adp_score=None, title="Test vuln", state="PUBLISHED", updated="2026-11-20"):
    cna = {"title": title, "descriptions": [{"lang": "en", "value": f"{cve_id} description"}],
           "affected": [{"vendor": "Acme", "product": "Widget",
                         "versions": [{"version": "1.0", "lessThan": "1.4", "status": "affected"}]}],
           "references": [{"url": "https://example.invalid/adv"}, {"url": "javascript:alert(1)"}],
           "problemTypes": [{"descriptions": [{"cweId": "CWE-79"}]}],
           "providerMetadata": {"shortName": "acme"}}
    if score is not None:
        cna["metrics"] = [{"cvssV3_1": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N"}}]
    doc = {"cveMetadata": {"cveId": cve_id, "state": state, "assignerShortName": "acme",
                           "datePublished": "2026-11-01T10:00:00Z", "dateUpdated": f"{updated}T10:00:00Z"},
           "containers": {"cna": cna}}
    if adp_score is not None:
        doc["containers"]["adp"] = [{"providerMetadata": {"shortName": "CISA-ADP"},
                                     "metrics": [{"cvssV3_1": {"baseScore": adp_score, "vectorString": "x"}}]}]
    return doc


def zip_bytes(files: dict[str, bytes], nested: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    if not nested:
        return buf.getvalue()
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("cves.zip", buf.getvalue())
    return outer.getvalue()


def ctx(app, http, tmp_path, cursor="", **settings):
    return sources.Ctx(factory=app.state.session_factory, http=http, workdir=tmp_path, cursor=cursor,
                       settings=SimpleNamespace(**{"feeds_min_base": 0, **settings}))


# ---------------------------------------------------------------- разбор
def test_parse_cve_record_prefers_cna_then_adp():
    row = parse.parse_cve_record(cve_doc("CVE-2026-0001", score=9.8))
    assert row["cvss_score"] == 9.8 and row["cvss_source"] == "cna:acme" and row["cvss_version"] == "3.1"
    assert row["references"] == ["https://example.invalid/adv"] and row["cwes"] == ["CWE-79"]
    assert row["affected"][0] == {"vendor": "Acme", "product": "Widget", "versions": ["1.0 .. <1.4"]}
    adp = parse.parse_cve_record(cve_doc("CVE-2026-0002", score=None, adp_score=6.1))
    assert adp["cvss_score"] == 6.1 and adp["cvss_source"] == "adp:CISA-ADP"
    assert parse.parse_cve_record({"cveMetadata": {"cveId": "bogus"}}) is None
    rejected = cve_doc("CVE-2026-0003", state="REJECTED")
    rejected["containers"]["cna"]["rejectedReasons"] = [{"lang": "en", "value": "duplicate"}]
    assert parse.parse_cve_record(rejected)["description"] == "duplicate"


def test_parse_nvd_uses_primary_only():
    item = {"cve": {"id": "CVE-2026-0001", "vulnStatus": "Analyzed", "published": "2026-11-01T00:00:00.000",
                    "lastModified": "2026-11-21T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "d"}],
                    "metrics": {"cvssMetricV31": [
                        {"type": "Secondary", "cvssData": {"baseScore": 5.0, "vectorString": "s"}},
                        {"type": "Primary", "cvssData": {"baseScore": 8.1, "vectorString": "p"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-22"}]}]}}
    row = parse.parse_nvd_item(item)
    assert row["cvss_score"] == 8.1 and row["cvss_vector"] == "p" and row["cwes"] == ["CWE-22"]
    assert row["published"].tzinfo is not None


def _nvd_item(cve: str) -> dict:
    return {"cve": {"id": cve, "vulnStatus": "Analyzed", "published": "2026-11-01T00:00:00.000",
                    "lastModified": "2026-11-21T00:00:00.000", "descriptions": [{"lang": "en", "value": "d"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary",
                                                   "cvssData": {"baseScore": 7.5, "vectorString": "v"}}]}}}


async def test_nvd_retries_page_after_disconnect(app, tmp_path, monkeypatch):
    """Регрессия (сервер за медленным каналом): обрыв или таймаут одной страницы из 200+ ронял
    весь проход NVD, и он начинался заново с нуля. Теперь страница повторяется."""
    real_sleep = asyncio.sleep
    monkeypatch.setattr(sources.asyncio, "sleep", lambda *_a, **_k: real_sleep(0))
    fails = {0: [httpx.ReadTimeout("read timed out"), httpx.RemoteProtocolError("Server disconnected")]}
    calls: list[int] = []

    def handler(request: httpx.Request):
        start = int(request.url.params["startIndex"])
        calls.append(start)
        if fails.get(start):
            raise fails[start].pop(0)
        items = {0: ["CVE-2026-0101", "CVE-2026-0102"], 2: ["CVE-2026-0103"]}[start]
        return httpx.Response(200, json={"resultsPerPage": len(items) if start else 2, "totalResults": 3,
                                         "vulnerabilities": [_nvd_item(c) for c in items]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, _ = await sources.nvd(ctx(app, http, tmp_path))
    assert n == 3 and calls == [0, 0, 0, 2]

    # страница не отвечает совсем: понятная ошибка с номером страницы, без бесконечных повторов
    def down(request: httpx.Request):
        raise httpx.ReadTimeout("read timed out")

    async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as http:
        with pytest.raises(sources.FeedError, match=r"ReadTimeout.*startIndex=0 after 6 attempts"):
            await sources.nvd(ctx(app, http, tmp_path))


def test_parse_small_formats():
    kev = parse.parse_kev({"vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-11-20",
                                                "dueDate": "2026-12-11", "knownRansomwareCampaignUse": "Known",
                                                "vulnerabilityName": "Acme RCE"}, {"cveID": "x"}]})
    assert len(kev) == 1 and kev[0]["kev_ransomware"] is True
    epss = list(parse.parse_epss(["#model_version:v2026", "cve,epss,percentile", "CVE-2026-0001,0.97,0.999",
                                  "bad,line,x"]))
    assert epss == [("CVE-2026-0001", 0.97, 0.999)]
    with pytest.raises(ValueError):
        list(parse.parse_epss(["foo,bar"]))
    edb = parse.parse_exploitdb("id,file,description,verified,codes\n1,x,Acme RCE,1,CVE-2026-0001;OSVDB-1\n"
                                "2,y,No CVE,0,OSVDB-2\n")
    assert list(edb) == ["CVE-2026-0001"] and edb["CVE-2026-0001"][0]["url"].endswith("/1")
    msf = parse.parse_metasploit({"m": {"fullname": "exploit/x/acme", "name": "Acme", "references": ["CVE-2026-0001",
                                                                                                    "URL-x"]}})
    merged = parse.merge_exploits(edb, msf)
    assert [e["source"] for e in merged["CVE-2026-0001"]] == ["exploit-db", "metasploit"]
    osv = parse.parse_osv({"id": "UBUNTU-CVE-2026-0001", "aliases": ["GHSA-xxxx"],
                           "affected": [{"package": {"name": "openssl", "ecosystem": "Ubuntu:26.04"},
                                         "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.1-1"}]}]}]},
                          "Ubuntu")
    assert "CVE-2026-0001" in osv["aliases"] and osv["affected"][0]["fixed"] == ["3.5.1-1"]
    eol = parse.parse_eol({"result": [{"name": "ubuntu", "label": "Ubuntu",
                                       "releases": [{"name": "26.04", "isEol": False, "eolFrom": "2031-05-29"}]}]})
    assert eol[0]["releases"][0]["eolFrom"] == "2031-05-29"


# ---------------------------------------------------------------- запись и источники
DL = sources.CVELIST_ASSETS + "cve_2026-11-22_0030Z/"


async def test_cvelist_baseline_then_delta_and_nvd_priority(app, tmp_path):
    base = zip_bytes({f"cves/2026/0xxx/CVE-2026-000{i}.json": json.dumps(cve_doc(f"CVE-2026-000{i}")).encode()
                      for i in range(1, 4)}, nested=True)
    delta = zip_bytes({"deltaCves/CVE-2026-0001.json": json.dumps(cve_doc("CVE-2026-0001", score=9.0,
                                                                          title="Updated")).encode(),
                       "deltaCves/CVE-2026-0009.json": json.dumps(cve_doc("CVE-2026-0009")).encode()})
    t0 = datetime(2026, 11, 22, 0, 30, tzinfo=UTC)
    files = {DL + "base": base, DL + "empty": zip_bytes({}), DL + "delta": delta}

    def asset(name: str, key: str) -> dict:
        return {"name": name, "browser_download_url": DL + key,
                "digest": "sha256:" + hashlib.sha256(files[DL + key]).hexdigest()}

    releases = [
        {"published_at": t0.isoformat().replace("+00:00", "Z"), "assets": [
            asset("2026-11-22_all_CVEs_at_midnight.zip.zip", "base"),
            asset("2026-11-22_delta_CVEs_at_0000Z.zip", "empty")]},
    ]

    def handler(request: httpx.Request):
        url = str(request.url)
        if url.startswith(sources.CVELIST_RELEASES):
            return httpx.Response(200, json=releases)
        return httpx.Response(200, content=files[url.split("?")[0]])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, cursor = await sources.cvelist(ctx(app, http, tmp_path))
        assert n == 3 and cursor.startswith("2026-11-22T00:30")
        # следующий релиз с дельтой
        # релиз, у которого ассет дельты еще не появился: курсор его не проходит
        releases.append({"published_at": "2026-11-22T01:30:00Z", "assets": []})
        assert await sources.cvelist(ctx(app, http, tmp_path, cursor=cursor)) == (0, cursor)
        # ассет без SHA-256 не берется
        releases[-1]["assets"] = [{"name": "2026-11-22_delta_CVEs_at_0100Z.zip", "browser_download_url": DL + "delta"}]
        with pytest.raises(sources.FeedError, match="no sha256 digest"):
            await sources.cvelist(ctx(app, http, tmp_path, cursor=cursor))
        releases[-1]["assets"] = [asset("2026-11-22_delta_CVEs_at_0100Z.zip", "delta")]
        n, cursor2 = await sources.cvelist(ctx(app, http, tmp_path, cursor=cursor))
        assert n == 2 and cursor2 == "2026-11-22T01:30:00Z"
        # без новых релизов ничего не делаем
        assert (await sources.cvelist(ctx(app, http, tmp_path, cursor=cursor2)))[0] == 0

    factory = app.state.session_factory
    async with factory() as db:
        v = await db.get(Vuln, "CVE-2026-0001")
        assert v.title == "Updated" and v.cvss_score == 9.0 and v.severity == "critical" and v.sources == ["cvelist"]
        # NVD перекрывает оценку CNA, а новая запись CNA не перетирает оценку NVD
        await store.upsert_nvd(db, [{"id": "CVE-2026-0001", "published": None, "modified": None,
                                     "nvd_status": "Analyzed", "description": "", "references": [], "cwes": [],
                                     "cvss_score": 6.5, "cvss_version": "3.1", "cvss_vector": "nvd"}])
        await db.commit()
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-0001", score=9.9))])
        await db.commit()
        db.expire_all()
        v = await db.get(Vuln, "CVE-2026-0001")
        assert v.cvss_score == 6.5 and v.cvss_source == "nvd" and v.severity == "medium"
        assert sorted(v.sources) == ["cvelist", "nvd"] and v.nvd_status == "Analyzed"
        assert v.description == "CVE-2026-0001 description"


async def test_kev_falls_back_to_the_cisa_repository(app, tmp_path):
    """cisa.gov отвечает 403 части адресов датацентров: тот же каталог берется из репозитория CISA."""
    kev_doc = {"catalogVersion": "2026.11.25",
               "vulnerabilities": [{"cveID": f"CVE-2025-{i:05d}"} for i in range(1, 130)]}
    calls: list[str] = []

    def handler(request: httpx.Request):
        url = str(request.url)
        calls.append(url)
        if url == sources.KEV_URL:
            return httpx.Response(403)
        if url == sources.KEV_MIRROR_URL:
            return httpx.Response(200, json=kev_doc)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, version = await sources.kev(ctx(app, http, tmp_path))
    assert (n, version) == (129, "2026.11.25")
    assert calls == [sources.KEV_URL, sources.KEV_MIRROR_URL]

    def both_down(request: httpx.Request):
        return httpx.Response(403 if str(request.url) == sources.KEV_URL else 503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(both_down)) as http:
        with pytest.raises(sources.FeedError, match=r"HTTP 403; mirror: .*HTTP 503"):
            await sources.kev(ctx(app, http, tmp_path))


async def test_kev_epss_exploits(app, tmp_path):
    factory = app.state.session_factory
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc(f"CVE-2026-{i:04d}")) for i in range(1, 6)])
        await db.commit()
    kev_doc = {"catalogVersion": "2026.11.22", "vulnerabilities": [
        {"cveID": f"CVE-2026-{i:04d}", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Unknown"}
        for i in range(1, 3)] + [{"cveID": f"CVE-2025-{i:05d}"} for i in range(1, 120)]}
    epss_text = "#model_version:v2026\ncve,epss,percentile\n" + "".join(
        f"CVE-2026-{i:04d},0.{i}0,0.9{i}\n" for i in range(1, 6)) + "".join(
        f"CVE-2024-{i:05d},0.01,0.1\n" for i in range(2000))
    edb = "id,file,description,verified,codes\n" + "".join(
        f"{i},f,Exploit {i},1,CVE-2024-{i:05d}\n" for i in range(1, 1100)) + "9999,f,Acme,1,CVE-2026-0003\n"
    msf = {f"m{i}": {"fullname": f"exploit/m{i}", "references": [f"CVE-2023-{i:05d}"]} for i in range(600)}

    def handler(request: httpx.Request):
        url = str(request.url)
        if url == sources.KEV_URL:
            return httpx.Response(200, json=kev_doc)
        if url == sources.EPSS_URL:
            return httpx.Response(200, content=gzip.compress(epss_text.encode()))
        if url == sources.EXPLOITDB_URL:
            return httpx.Response(200, text=edb)
        if url == sources.METASPLOIT_URL:
            return httpx.Response(200, json=msf)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, version = await sources.kev(ctx(app, http, tmp_path))
        assert n == 121 and version == "2026.11.22"
        await sources.epss(ctx(app, http, tmp_path))
        await sources.exploits(ctx(app, http, tmp_path))
        # CVE-2026-0002 исключен из каталога - отметка снимается
        kev_doc["vulnerabilities"] = [v for v in kev_doc["vulnerabilities"] if v["cveID"] != "CVE-2026-0002"]
        await sources.kev(ctx(app, http, tmp_path))
        # обрезанный каталог не снимает отметки со всей базы
        kev_doc["vulnerabilities"] = kev_doc["vulnerabilities"][:3]
        with pytest.raises(sources.FeedError):
            await sources.kev(ctx(app, http, tmp_path))

    async with factory() as db:
        v1 = await db.get(Vuln, "CVE-2026-0001")
        v2 = await db.get(Vuln, "CVE-2026-0002")
        v3 = await db.get(Vuln, "CVE-2026-0003")
        assert v1.kev and not v2.kev and v1.epss == 0.1 and v1.epss_percentile == 0.91
        assert v3.exploits[0]["source"] == "exploit-db" and v1.exploits == []


class _StalledBody(httpx.AsyncByteStream):
    """Начало файла, потом тишина: так CloudFront отдавал EPSS серверу в России (10.12.2026)."""

    async def __aiter__(self):
        yield b"\x1f\x8b\x08\x00" + b"\x00" * 16000
        raise httpx.ReadTimeout("")


def epss_api_handler(rows: list, calls: list[str], *, fail_once: tuple[int, ...] = ()):
    failed: set[int] = set()

    def handler(request: httpx.Request):
        url = str(request.url)
        calls.append(url)
        if url == sources.EPSS_URL:
            return httpx.Response(200, stream=_StalledBody())
        if url.startswith(sources.EPSS_API_URL + "?"):
            limit, offset = int(request.url.params["limit"]), int(request.url.params["offset"])
            if offset in fail_once and offset not in failed:
                failed.add(offset)
                return httpx.Response(503)
            return httpx.Response(200, json={"status": "OK", "total": len(rows), "offset": offset, "limit": limit,
                                             "data": rows[offset:offset + limit]})
        return httpx.Response(404)

    return handler


async def test_epss_stalled_file_falls_back_to_the_first_api(app, tmp_path, monkeypatch):
    """Регрессия рабочей панели: файл EPSS замирал после первых ~16 КБ, прогон ждал 600 с и падал с пустой
    «ReadTimeout» каждый час - оценки не обновлялись. Теперь замерший файл бросается быстро, а
    оценки берутся из API FIRST постранично (сбойная страница повторяется)."""
    factory = app.state.session_factory
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc(f"CVE-2026-{i:04d}")) for i in range(7001, 7004)])
        await db.commit()
    rows = [{"cve": f"CVE-2026-{i:04d}", "epss": f"0.{i - 7000}00000000", "percentile": "0.950000000",
             "date": "2026-12-10"} for i in range(7001, 7004)]
    rows += [{"cve": f"CVE-2024-{i:05d}", "epss": "0.010000000", "percentile": "0.100000000", "date": "2026-12-10"}
             for i in range(2500)]
    # мусор от API пропускается, а не роняет проход
    rows += [{"cve": "not-a-cve", "epss": "0.5", "percentile": "0.5", "date": "2026-12-10"},
             {"cve": "CVE-2024-99999", "epss": "1.5", "percentile": "0.5", "date": "2026-12-10"},
             {"cve": "CVE-2024-99998", "epss": None, "percentile": "0.5", "date": "2026-12-10"}, "junk"]
    monkeypatch.setattr(sources, "EPSS_API_PAGE", 1000)
    monkeypatch.setattr(sources, "EPSS_API_RETRY_DELAY", 0)
    timeouts: list[float] = []
    real_download = sources.download

    async def spy_download(ctx_, url, name, read_timeout=600):
        timeouts.append(read_timeout)
        return await real_download(ctx_, url, name, read_timeout=read_timeout)

    monkeypatch.setattr(sources, "download", spy_download)
    calls: list[str] = []
    handler = epss_api_handler(rows, calls, fail_once=(1000,))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, version = await sources.epss(ctx(app, http, tmp_path))
    # замерший файл ждем EPSS_READ_TIMEOUT, а не 600 с, как большие архивы
    assert timeouts == [sources.EPSS_READ_TIMEOUT] and sources.EPSS_READ_TIMEOUT <= 60
    api = [c for c in calls if c.startswith(sources.EPSS_API_URL)]
    assert [httpx.URL(c).params["offset"] for c in api] == ["0", "1000", "1000", "2000"]
    assert n == 2503 and version == "2026-12-10"
    assert parse.cursor_info(version) == ("2026-12-10", "")
    async with factory() as db:
        v = await db.get(Vuln, "CVE-2026-7002")
        assert v.epss == 0.2 and v.epss_percentile == 0.95

    # файл и API недоступны: понятная ошибка вместо пустой «ReadTimeout»
    def both_down(request: httpx.Request):
        if str(request.url) == sources.EPSS_URL:
            return httpx.Response(200, stream=_StalledBody())
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(both_down)) as http:
        with pytest.raises(sources.FeedError, match=r"epss_scores-current\.csv\.gz: ReadTimeout after 16004 bytes; "
                                                    r"API: .*HTTP 503 at offset=0 after 3 attempts"):
            await sources.epss(ctx(app, http, tmp_path))


async def test_epss_api_rejects_scores_recalculated_while_paging(app, tmp_path, monkeypatch):
    """Оценки пересчитали посреди листания: смесь двух дней не пишется, проход повторится позже."""
    factory = app.state.session_factory
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-7101"))])
        await db.commit()
    rows = [{"cve": "CVE-2026-7101", "epss": "0.700000000", "percentile": "0.990000000", "date": "2026-12-09"}]
    rows += [{"cve": f"CVE-2024-{i:05d}", "epss": "0.010000000", "percentile": "0.100000000",
              "date": "2026-12-09" if i < 999 else "2026-12-10"} for i in range(2000)]
    monkeypatch.setattr(sources, "EPSS_API_PAGE", 1000)
    async with httpx.AsyncClient(transport=httpx.MockTransport(epss_api_handler(rows, []))) as http:
        with pytest.raises(sources.FeedError, match="scores of 2026-12-09 and 2026-12-10 in one pass"):
            await sources.epss(ctx(app, http, tmp_path))
    async with factory() as db:
        assert (await db.get(Vuln, "CVE-2026-7101")).epss is None


async def test_osv_full_then_incremental(app, tmp_path):
    adv = {"id": "DEBIAN-CVE-2026-0001", "modified": "2026-11-20T00:00:00Z",
           "affected": [{"package": {"name": "nginx", "ecosystem": "Debian:13"},
                         "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.26.3-1"}]}]}]}
    updated = {**adv, "affected": [{"package": {"name": "nginx", "ecosystem": "Debian:13"},
                                    "ranges": [{"events": [{"fixed": "1.26.4-1"}]}]}]}
    now = datetime.now(UTC)

    def handler(request: httpx.Request):
        path = request.url.path
        if path.endswith("/Debian/all.zip"):
            return httpx.Response(200, content=zip_bytes({"DEBIAN-CVE-2026-0001.json": json.dumps(adv).encode()}))
        if path.endswith("/Debian/modified_id.csv"):
            return httpx.Response(200, text=f"{(now + timedelta(minutes=5)).isoformat()},DEBIAN-CVE-2026-0001\n"
                                            f"2020-01-01T00:00:00Z,OLD\n")
        if path.endswith("/Debian/DEBIAN-CVE-2026-0001.json"):
            return httpx.Response(200, json=updated)
        return httpx.Response(404)

    await add_server(app.state.session_factory, "debian", "13")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        n, cursor = await sources.osv(ctx(app, http, tmp_path, feeds_osv_ecosystems="Debian"))
        assert n == 1 and "Debian" in json.loads(cursor)
        n, _ = await sources.osv(ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian"))
        assert n == 1
    async with app.state.session_factory() as db:
        row = await db.get(OsvAdvisory, "DEBIAN-CVE-2026-0001")
        assert row.aliases == ["CVE-2026-0001"] and row.affected[0]["fixed"] == ["1.26.4-1"]


async def add_server(factory, os_id: str, version: str, n: int = 1) -> int:
    """Сервер с последним снимком указанной ОС (выпуски ОС для OSV берутся отсюда)."""
    async with factory() as db:
        a = Asset(name=f"srv-{n}", kind="host", target=f"192.0.2.{n}", verify_token="t" * 32)
        db.add(a)
        await db.flush()
        db.add(HostSnapshot(asset_id=a.id, mode="agent", collected_at=utcnow(), os_id=os_id, os_version=version,
                            report={}))
        await db.commit()
        return a.id


def osv_doc(adv_id: str, *ecos: str, pkg: str = "openssl", modified: str = "2026-11-20T00:00:00Z") -> dict:
    return {"id": adv_id, "modified": modified, "aliases": [adv_id.split("-", 1)[1]],
            "affected": [{"package": {"name": pkg, "ecosystem": e},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.9-1"}]}]}
                         for e in ecos]}


def osv_handler(archives: dict[str, list[dict]], changed: dict[str, list[dict]] | None = None):
    """Бакет OSV: all.zip по дистрибутивам, modified_id.csv и отдельные бюллетени."""
    fresh = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    seen: list[str] = []

    def handler(request: httpx.Request):
        base, _, name = request.url.path.lstrip("/").partition("/")
        seen.append(request.url.path)
        if name == "all.zip" and base in archives:
            return httpx.Response(200, content=zip_bytes({f"{d['id']}.json": json.dumps(d).encode()
                                                          for d in archives[base]}))
        if name == "modified_id.csv":
            rows = [f"{fresh},{d['id']}" for d in (changed or {}).get(base, [])]
            return httpx.Response(200, text="\n".join([*rows, "2020-01-01T00:00:00Z,OLD"]) + "\n")
        for d in (changed or {}).get(base, []):
            if name == f"{d['id']}.json":
                return httpx.Response(200, json=d)
        return httpx.Response(404)

    handler.seen = seen
    return handler


async def osv_state(factory) -> tuple[dict[str, set[str]], set[str], dict]:
    async with factory() as db:
        rows = (await db.execute(select(OsvAffected.ecosystem, OsvAffected.advisory_id))).all()
        advisories = set((await db.scalars(select(OsvAdvisory.id))).all())
        state = await osv_scope.load_raw(db)
    by_eco: dict[str, set[str]] = {}
    for eco, adv in rows:
        by_eco.setdefault(eco, set()).add(adv)
    return by_eco, advisories, state


async def test_osv_keeps_only_needed_releases_and_loads_new_one(app, tmp_path):
    """В базе только выпуски ОС серверов и языки; новый выпуск догружается из архива дистрибутива."""
    factory = app.state.session_factory
    both = osv_doc("UBUNTU-CVE-2099-0001", "Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:Pro:22.04:LTS")
    old_only = osv_doc("UBUNTU-CVE-2099-0002", "Ubuntu:22.04:LTS", pkg="bash")
    pypi = osv_doc("PYSEC-2099-1", "PyPI", pkg="requests")
    archives = {"Ubuntu": [both, old_only], "PyPI": [pypi]}
    await add_server(factory, "ubuntu", "24.04")
    eco_set = "Ubuntu,PyPI"
    handler = osv_handler(archives)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        _, cursor = await sources.osv(ctx(app, http, tmp_path, feeds_osv_ecosystems=eco_set))
    by_eco, advisories, state = await osv_state(factory)
    # 22.04 нет ни на одном сервере, Ubuntu Pro не сопоставляется вовсе; языки - целиком
    assert by_eco == {"Ubuntu:24.04:LTS": {both["id"]}, "PyPI": {pypi["id"]}}
    assert advisories == {both["id"], pypi["id"]}
    assert set(state["loaded"]) == {"Ubuntu:24.04:LTS", "Ubuntu:24.04"} and state["bases"] == ["Ubuntu"]
    async with factory() as db:
        assert not await osv_scope.wake(db)
        gen = (await db.get(AppSetting, store.OSV_GENERATION)).value

    # новый сервер на 22.04: matcher видит «загружается», runner будит источник раньше срока
    await add_server(factory, "ubuntu", "22.04", n=2)
    async with factory() as db:
        assert await osv_scope.wake(db)
        assert await osv_scope.pending(db, "ubuntu", "22.04") == ["Ubuntu:22.04:LTS", "Ubuntu:22.04"]
        assert await osv_scope.pending(db, "ubuntu", "24.04") == []
    handler = osv_handler(archives)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        await sources.osv(ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems=eco_set))
    # архив дистрибутива перечитан только ради нового выпуска, языки - обычным инкрементом
    assert "/Ubuntu/all.zip" in handler.seen and "/PyPI/all.zip" not in handler.seen
    by_eco, advisories, state = await osv_state(factory)
    assert by_eco["Ubuntu:22.04:LTS"] == {both["id"], old_only["id"]}
    assert by_eco["Ubuntu:24.04:LTS"] == {both["id"]} and old_only["id"] in advisories
    assert "Ubuntu:22.04:LTS" in state["loaded"]
    async with factory() as db:
        assert not await osv_scope.wake(db)
        assert await osv_scope.pending(db, "ubuntu", "22.04") == []
        # matcher пересопоставит серверы, даже если строк не прибавилось
        assert (await db.get(AppSetting, store.OSV_GENERATION)).value != gen


async def test_osv_incremental_respects_needed_releases(app, tmp_path):
    factory = app.state.session_factory
    await add_server(factory, "debian", "12")
    handler = osv_handler({"Debian": [osv_doc("DEBIAN-CVE-2099-0001", "Debian:12")]})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        _, cursor = await sources.osv(ctx(app, http, tmp_path, feeds_osv_ecosystems="Debian"))
    # обновленный бюллетень касается и Debian:11, которого нет на серверах; новый - только его
    changed = {"Debian": [osv_doc("DEBIAN-CVE-2099-0001", "Debian:12", "Debian:11"),
                          osv_doc("DEBIAN-CVE-2099-0002", "Debian:11")]}
    async with httpx.AsyncClient(transport=httpx.MockTransport(osv_handler({}, changed))) as http:
        await sources.osv(ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian"))
    by_eco, advisories, _ = await osv_state(factory)
    assert by_eco == {"Debian:12": {"DEBIAN-CVE-2099-0001"}} and advisories == {"DEBIAN-CVE-2099-0001"}


async def test_osv_drops_unneeded_release_after_grace(app, tmp_path):
    """Первый прогон после обновления ничего не удаляет; выпуск, не нужный 7+ дней, вычищается."""
    factory = app.state.session_factory
    d11 = osv_doc("DEBIAN-CVE-2099-0011", "Debian:11")
    d12 = osv_doc("DEBIAN-CVE-2099-0012", "Debian:12")
    shared = osv_doc("DEBIAN-CVE-2099-0013", "Debian:11", "Debian:12")
    async with factory() as db:  # база, загруженная прежней версией целиком
        await store.upsert_osv(db, [parse.parse_osv(d, "Debian") for d in (d11, d12, shared)])
        await db.commit()
    server = await add_server(factory, "debian", "12")
    cursor = json.dumps({"Debian": "2026-11-20T00:00:00+00:00"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(osv_handler({}))) as http:
        run = ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian")
        await sources.osv(run)
        by_eco, advisories, state = await osv_state(factory)
        assert set(by_eco) == {"Debian:11", "Debian:12"} and len(advisories) == 3
        assert set(state["loaded"]) == {"Debian:11", "Debian:12"}  # прежняя загрузка была полной

        # сервер удалили: выпуск держится в базе GRACE, повторный снимок не вызовет перезагрузку
        async with factory() as db:
            await db.execute(delete(Asset).where(Asset.id == server))
            await db.commit()
        await sources.osv(run)
        by_eco, _, state = await osv_state(factory)
        assert set(by_eco) == {"Debian:11", "Debian:12"} and "Debian:12" in state["loaded"]

        # Debian:11 не нужен 8 дней, Debian:12 - 6: удаляется только первый
        async with factory() as db:
            now = utcnow()
            scope = osv_scope.Scope(bases=state["bases"], loaded=state["loaded"],
                                    needed={**state["needed"], "Debian:11": (now - timedelta(days=8)).isoformat(),
                                            "Debian:12": (now - timedelta(days=6)).isoformat()})
            await scope.save(db)
            await db.commit()
        await sources.osv(run)
    by_eco, advisories, state = await osv_state(factory)
    assert by_eco == {"Debian:12": {d12["id"], shared["id"]}}
    assert advisories == {d12["id"], shared["id"]}
    assert "Debian:11" not in state["loaded"] and "Debian:11" not in state["needed"]
    assert "Debian:12" in state["loaded"]


def _templates_tar(version: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b"id: test\n"
        info = tarfile.TarInfo(f"nuclei-templates-{version}/http/test.yaml")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


async def test_nuclei_templates_verified_install(app, tmp_path):
    root = tmp_path / "nuclei"
    root.mkdir()
    tar = _templates_tar("10.6.0")
    good = hashlib.sha256(tar).hexdigest()
    sums = {"value": f"{good}  nuclei-templates-10.6.0.tar.gz\n"}

    def handler(request: httpx.Request):
        url = str(request.url)
        if url == sources.TEMPLATES_RELEASES:
            return httpx.Response(200, json={"tag_name": "v10.6.0", "assets": [
                {"name": "nuclei-templates-10.6.0_checksums.txt", "browser_download_url": "https://dl/sums"}]})
        if url == "https://dl/sums":
            return httpx.Response(200, text=sums["value"])
        if "archive/refs/tags/v10.6.0.tar.gz" in url:
            return httpx.Response(200, content=tar)
        return httpx.Response(404)

    work = tmp_path / "work"
    work.mkdir()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        def latest():
            return ctx(app, http, work, nuclei_dir=str(root), nuclei_templates="latest")

        sums["value"] = "0" * 64 + "  nuclei-templates-10.6.0.tar.gz\n"
        with pytest.raises(sources.FeedError, match="checksum mismatch"):
            await sources.nuclei_templates(latest())
        assert not (root / "current").exists()
        sums["value"] = f"{good}  nuclei-templates-10.6.0.tar.gz\n"
        n, version = await sources.nuclei_templates(latest())
        assert n == 1 and version == "10.6.0"
        assert (root / "current").read_text() == "10.6.0" and (root / "templates-10.6.0/http/test.yaml").exists()
        assert (await sources.nuclei_templates(latest()))[0] == 0


async def test_nuclei_templates_pinned(app, tmp_path, monkeypatch):
    """По умолчанию - только закрепленная версия и хэш из кода, checksums-файл релиза не нужен."""
    root = tmp_path / "nuclei"
    root.mkdir()
    tar = _templates_tar("10.6.0")
    asked = []

    def handler(request: httpx.Request):
        asked.append(str(request.url))
        if "archive/refs/tags/v10.6.0.tar.gz" in str(request.url):
            return httpx.Response(200, content=tar)
        return httpx.Response(404)

    work = tmp_path / "work"
    work.mkdir()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        monkeypatch.setattr(sources, "TEMPLATES_PINNED", ("10.6.0", "0" * 64))
        with pytest.raises(sources.FeedError, match="checksum mismatch"):
            await sources.nuclei_templates(ctx(app, http, work, nuclei_dir=str(root), nuclei_templates="pinned"))
        monkeypatch.setattr(sources, "TEMPLATES_PINNED", ("10.6.0", hashlib.sha256(tar).hexdigest()))
        n, version = await sources.nuclei_templates(ctx(app, http, work, nuclei_dir=str(root)))
        assert n == 1 and version == "10.6.0"
    assert all(sources.TEMPLATES_RELEASES not in u for u in asked)


async def test_runner_isolates_failures(app, tmp_path, monkeypatch):
    factory = app.state.session_factory

    async def boom(c):
        raise sources.FeedError("source is down")

    async def fine(c):
        return 7, "cur-1"

    feeds = [sources.Feed("cvelist", boom, 30, 1), sources.Feed("kev", fine, 60, 1)]
    monkeypatch.setattr(runner, "FEEDS", feeds)
    await runner.ensure_rows(factory)
    async with httpx.AsyncClient() as http:
        for f in feeds:
            await runner.run_feed(factory, http, f, SimpleNamespace(), tmp_path)
    async with factory() as db:
        rows = {r.name: r for r in (await db.scalars(select(FeedState))).all()}
    assert rows["cvelist"].status == "error" and "source is down" in rows["cvelist"].last_error
    assert rows["cvelist"].cursor == "" and rows["cvelist"].next_run_at > datetime.now(UTC)
    assert rows["kev"].status == "ok" and rows["kev"].cursor == "cur-1" and rows["kev"].last_items == 7


async def test_vulns_writers_take_turns(app, tmp_path, monkeypatch):
    """Регрессия: эксплойты и CVE List писали в vulns параллельно и ловили deadlock. Теперь запись
    в vulns идет под общим lock: второй ждет, а не дождавшись - уходит с ожидаемой ошибкой."""
    factory = app.state.session_factory
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc(f"CVE-2026-{i:04d}")) for i in (1, 2)])
        await db.commit()
    monkeypatch.setattr(store, "VULNS_WAIT", 0.5)
    async with factory() as first:
        await store.set_exploits(first, {"CVE-2026-0002": [{"source": "exploit-db", "id": "9", "url": "https://x"}]})
        # пока первая транзакция открыта, любой другой писатель vulns ждет и сдается
        for write in (lambda db: store.set_epss(db, [("CVE-2026-0001", 0.5, 0.9)]),
                      lambda db: store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-0003"))]),
                      lambda db: store.set_kev(db, [])):
            async with factory() as second:
                with pytest.raises(store.VulnsBusy):
                    await write(second)
                await second.rollback()
        await first.commit()
    async with factory() as db:
        await store.set_epss(db, [("CVE-2026-0001", 0.5, 0.9)])
        await db.commit()
        assert (await db.get(Vuln, "CVE-2026-0001")).epss == 0.5
        assert (await db.get(Vuln, "CVE-2026-0002")).exploits[0]["id"] == "9"

    # в прогоне источника занятая vulns - ожидаемая ситуация: статус error, повтор через 5 минут
    async def busy(c):
        raise store.VulnsBusy("busy")

    feed = sources.Feed("epss", busy, 720, 1)
    monkeypatch.setattr(runner, "FEEDS", [feed])
    await runner.ensure_rows(factory)
    async with httpx.AsyncClient() as http:
        await runner.run_feed(factory, http, feed, SimpleNamespace(), tmp_path)
    async with factory() as db:
        row = await db.get(FeedState, "epss")
    assert row.status == "error" and row.next_run_at < datetime.now(UTC) + timedelta(minutes=6)


async def _xmin(db, cve_id: str) -> str:
    """Версия строки: меняется, только если строку переписали."""
    return await db.scalar(text("SELECT xmin::text FROM vulns WHERE id = :id"), {"id": cve_id})


async def test_epss_rewrites_only_noticeable_changes(factory):
    """Регрессия: ежедневный EPSS переписывал почти все ~300 тысяч строк vulns из-за сдвигов в дальних
    знаках. Теперь строка меняется при сдвиге от сохраненного на EPSS_STEP или процентиля на
    EPSS_PERCENTILE_STEP, а пересечение порогов 0.1 и 0.3 переписывает ее всегда."""
    before = {"CVE-2026-0001": (0.05, 0.80),     # крошечный сдвиг - не трогаем
              "CVE-2026-0002": (0.05, 0.80),     # заметный сдвиг EPSS
              "CVE-2026-0003": (0.2996, 0.97),   # крошечный, но через 0.3 вверх
              "CVE-2026-0004": (0.3003, 0.97),   # крошечный, но через 0.3 вниз
              "CVE-2026-0005": (0.0998, 0.90),   # крошечный, но через 0.1
              "CVE-2026-0006": (0.0004, 0.10),   # сдвиг процентиля
              "CVE-2026-0007": None}             # EPSS еще не было
    after = {"CVE-2026-0001": (0.0504, 0.805), "CVE-2026-0002": (0.0516, 0.80),
             "CVE-2026-0003": (0.3001, 0.97), "CVE-2026-0004": (0.2999, 0.97),
             "CVE-2026-0005": (0.1001, 0.90), "CVE-2026-0006": (0.0005, 0.12),
             "CVE-2026-0007": (0.0002, 0.05)}
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc(c)) for c in before])
        await store.set_epss(db, [(c, *v) for c, v in before.items() if v])
        await db.commit()
        versions = {c: await _xmin(db, c) for c in before}

        # счетчик - разностью внутри транзакции: в pg_stat_xact_user_tables попадают и еще не сброшенные
        # счетчики прошлых транзакций того же соединения из пула (другие тесты тоже пишут в vulns)
        upd_sql = text("SELECT coalesce(sum(n_tup_upd), 0) FROM pg_stat_xact_user_tables WHERE relname = 'vulns'")
        upd0 = await db.scalar(upd_sql)
        assert await store.set_epss(db, [(c, *v) for c, v in after.items()]) == len(after)
        upd = await db.scalar(upd_sql) - upd0
        await db.commit()
        db.expire_all()
        assert upd == len(after) - 1
        assert await _xmin(db, "CVE-2026-0001") == versions["CVE-2026-0001"]
        assert (await db.get(Vuln, "CVE-2026-0001")).epss == 0.05
        for c in list(after)[1:]:
            assert await _xmin(db, c) != versions[c], c
            v = await db.get(Vuln, c)
            assert (v.epss, v.epss_percentile) == after[c], c

        # тот же файл второй раз за сутки ничего не переписывает
        versions = {c: await _xmin(db, c) for c in after}
        await store.set_epss(db, [(c, *v) for c, v in after.items()])
        await db.commit()
        assert {c: await _xmin(db, c) for c in after} == versions


async def test_vulns_ready_for_hot_updates(factory):
    """Миграция 0022: индекса по epss нет (иначе обновление EPSS не бывает HOT), fillfactor 90."""
    async with factory() as db:
        assert await db.scalar(text("SELECT to_regclass('ix_vulns_epss')")) is None
        assert "fillfactor=90" in await db.scalar(text("SELECT reloptions FROM pg_class WHERE relname = 'vulns'"))
        indexed = await db.scalar(text(
            "SELECT string_agg(pg_get_indexdef(indexrelid), ' ') FROM pg_index WHERE indrelid = 'vulns'::regclass"))
        assert "epss" not in indexed


def test_epss_marks_cover_every_threshold():
    """Каждый порог EPSS, от которого зависит приоритет находки или «Горячее», есть в EPSS_MARKS:
    между соседними порогами приоритет от EPSS не зависит, значит недописанный сдвиг меньше
    EPSS_STEP его не меняет."""
    assert hot.EPSS_MIN in store.EPSS_MARKS
    marks = sorted(store.EPSS_MARKS)
    grid = [i / 2000 for i in range(2001)]
    for kev, exploit, exposed, cvss, has_fix, criticality in itertools.product(
            (False, True), (False, True), (False, True), (None, 5.0, 7.5, 9.8), (False, True),
            ("low", "medium", "critical")):
        prios = [merge.priority(kev=kev, exploit=exploit, exposed=exposed, cvss=cvss, epss=e, severity="high",
                                has_fix=has_fix, criticality=criticality) for e in grid]
        for i in range(len(grid) - 1):
            if prios[i] != prios[i + 1]:
                lo, hi = grid[i], grid[i + 1]
                assert any(lo < m <= hi for m in marks), (lo, hi, kev, exploit, exposed, cvss, criticality)


async def test_upserts_skip_unchanged_rows(factory):
    """Регрессия: CVE List (накопительная дельта за сутки каждые полчаса), NVD и KEV переписывали
    строку vulns и при тех же значениях (ON CONFLICT DO UPDATE без условия)."""
    record = parse.parse_cve_record(cve_doc("CVE-2026-0001"))
    nvd_row = {"id": "CVE-2026-0001", "published": None, "modified": datetime(2026, 11, 19, tzinfo=UTC),
               "nvd_status": "Analyzed", "description": "", "references": [], "cwes": ["CWE-79"],
               "cvss_score": 6.5, "cvss_version": "3.1", "cvss_vector": "nvd"}
    kev_row = {"id": "CVE-2026-0001", "kev_added": datetime(2026, 11, 20, tzinfo=UTC), "kev_due": None,
               "kev_ransomware": False, "kev_name": "Acme Widget"}
    async with factory() as db:
        await store.upsert_cna(db, [record])
        await db.commit()
        first = await _xmin(db, "CVE-2026-0001")
        stamp = (await db.get(Vuln, "CVE-2026-0001")).updated_at

        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-0001"))])
        await db.commit()
        assert await _xmin(db, "CVE-2026-0001") == first

        # значимое поле изменилось - строка переписана
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-0001", title="Renamed"))])
        await db.commit()
        db.expire_all()
        renamed = await _xmin(db, "CVE-2026-0001")
        v = await db.get(Vuln, "CVE-2026-0001")
        assert renamed != first and v.title == "Renamed" and v.updated_at > stamp

        # NVD: первая запись добавляет источник и оценку, повтор того же ничего не пишет
        for write, row in ((store.upsert_nvd, nvd_row), (store.set_kev, kev_row)):
            await write(db, [row])
            await db.commit()
            changed = await _xmin(db, "CVE-2026-0001")
            assert changed != renamed
            await write(db, [dict(row)])
            await db.commit()
            assert await _xmin(db, "CVE-2026-0001") == changed
            renamed = changed
        db.expire_all()
        v = await db.get(Vuln, "CVE-2026-0001")
        assert sorted(v.sources) == ["cvelist", "nvd"] and v.cvss_source == "nvd" and v.kev

        # CVE List после NVD: та же запись не трогает строку, хотя оценку NVD она не перекрывает
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-0001", title="Renamed"))])
        await db.commit()
        assert await _xmin(db, "CVE-2026-0001") == renamed
        # новый статус NVD - переписывает
        await store.upsert_nvd(db, [{**nvd_row, "nvd_status": "Modified"}])
        await db.commit()
        db.expire_all()
        assert await _xmin(db, "CVE-2026-0001") != renamed
        assert (await db.get(Vuln, "CVE-2026-0001")).nvd_status == "Modified"


async def test_recent_cve_changes_bump_cve_generation(factory):
    """Метка cve_generation (ретро-сопоставление служб, app/match/services.py) меняется, только когда
    записана новая или измененная CVE моложе RECENT_CVE_DAYS: повтор той же дельты CVE List и правка
    старой CVE ее не трогают."""
    now = utcnow()

    def record(cve_id: str, days: int, title: str = "Test vuln") -> dict:
        return {**parse.parse_cve_record(cve_doc(cve_id, title=title)), "published": now - timedelta(days=days)}

    async def gen(db) -> str:
        row = await db.get(AppSetting, store.CVE_GENERATION)
        return row.value if row else ""

    async with factory() as db:
        await store.upsert_cna(db, [record("CVE-2099-3001", 400)])
        await db.commit()
        assert await gen(db) == ""
        await store.upsert_cna(db, [record("CVE-2099-3002", 5)])
        await db.commit()
        first = await gen(db)
        assert first
        await asyncio.sleep(0.01)
        # та же дельта еще раз - строки не переписаны, метка прежняя
        await store.upsert_cna(db, [record("CVE-2099-3001", 400), record("CVE-2099-3002", 5)])
        await db.commit()
        db.expire_all()
        assert await gen(db) == first
        # старая CVE изменилась - тоже прежняя
        await store.upsert_cna(db, [record("CVE-2099-3001", 400, title="Renamed")])
        await db.commit()
        db.expire_all()
        assert await gen(db) == first
        # NVD оценил свежую CVE - новая
        await store.upsert_nvd(db, [{"id": "CVE-2099-3002", "published": None, "modified": now,
                                     "nvd_status": "Analyzed", "description": "", "references": [], "cwes": [],
                                     "cvss_score": 9.8, "cvss_version": "3.1", "cvss_vector": "nvd"}])
        await db.commit()
        db.expire_all()
        assert await gen(db) not in ("", first)


async def test_feed_loop_wakes_osv_before_its_turn(app, tmp_path, monkeypatch):
    """Новый выпуск ОС на сервере будит источник раньше срока, но не чаще WAKE_GAP."""
    factory = app.state.session_factory
    ran, want = [], [True]

    async def nothing(c):
        return 0, ""

    async def wake(db):
        return want[0]

    class Stop(Exception):
        pass

    async def stop(_):
        raise Stop

    async def fake_run(factory_, http, feed, settings, workroot):
        ran.append(feed.name)

    feed = sources.Feed("osv", nothing, 360, 1, wake=wake)
    monkeypatch.setattr(runner, "run_feed", fake_run)
    monkeypatch.setattr(runner, "asyncio", SimpleNamespace(sleep=stop))

    async def tick(last_run_minutes: int) -> bool:
        async with factory() as db:
            await db.merge(FeedState(name="osv", enabled=True, status="ok",
                                     last_run_at=utcnow() - timedelta(minutes=last_run_minutes),
                                     next_run_at=utcnow() + timedelta(hours=5)))
            await db.commit()
        ran.clear()
        with pytest.raises(Stop):
            await runner.feed_loop(factory, None, feed, SimpleNamespace(), tmp_path)
        return ran == ["osv"]

    assert await tick(10)
    assert not await tick(1)  # только что отработал - ждем WAKE_GAP
    want[0] = False
    assert not await tick(10)


# ---------------------------------------------------------------- API
async def _seed(app):
    async with app.state.session_factory() as db:
        rows = [parse.parse_cve_record(cve_doc("CVE-2026-0001", score=9.8, title="Acme RCE")),
                parse.parse_cve_record(cve_doc("CVE-2026-0002", score=4.3, title="Acme info leak")),
                parse.parse_cve_record(cve_doc("CVE-2026-0003", state="REJECTED"))]
        await store.upsert_cna(db, rows)
        await store.set_kev(db, [{"id": "CVE-2026-0001", "kev_added": None, "kev_due": None,
                                  "kev_ransomware": False, "kev_name": "Acme RCE"}])
        await store.set_epss(db, [("CVE-2026-0001", 0.9, 0.99), ("CVE-2026-0002", 0.01, 0.2)])
        await store.set_exploits(db, {"CVE-2026-0001": [{"source": "exploit-db", "id": "1", "url": "https://x"}]})
        await store.upsert_osv(db, [parse.parse_osv({"id": "DEBIAN-CVE-2026-0001", "affected": []}, "Debian")])
        await store.upsert_eol(db, [{"name": "ubuntu", "label": "Ubuntu", "category": "os", "releases": []}])
        await db.commit()
        assert await db.get(EolProduct, "ubuntu") is not None


async def test_vulns_api(app, admin):
    await _seed(app)
    rows = (await admin.get("/api/vulns")).json()
    assert [v["id"] for v in rows] == ["CVE-2026-0002", "CVE-2026-0001"] or {v["id"] for v in rows} == {
        "CVE-2026-0001", "CVE-2026-0002"}
    assert [v["id"] for v in (await admin.get("/api/vulns?kev=true")).json()] == ["CVE-2026-0001"]
    assert [v["id"] for v in (await admin.get("/api/vulns?exploit=true")).json()] == ["CVE-2026-0001"]
    assert [v["id"] for v in (await admin.get("/api/vulns?severity=medium")).json()] == ["CVE-2026-0002"]
    assert [v["id"] for v in (await admin.get("/api/vulns?q=info%20leak")).json()] == ["CVE-2026-0002"]
    assert [v["id"] for v in (await admin.get("/api/vulns?q=cve-2026-0001")).json()] == ["CVE-2026-0001"]
    assert (await admin.get("/api/vulns?sort=epss")).json()[0]["id"] == "CVE-2026-0001"
    stats = (await admin.get("/api/vulns/stats")).json()
    assert stats["total"] == 2 and stats["kev"] == 1 and stats["with_exploits"] == 1 and stats["critical"] == 1

    # CVE из находки актива видна в карточке уязвимости, а в находке - сведения о CVE
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.5", "srv")
    await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "standard"})
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={"runner": "s1", "status": "succeeded", "result": {
            "findings": [{"source": "nuclei", "rule_id": "nuclei.acme", "title": "Acme RCE", "severity": "critical",
                          "location": "http://10.20.30.5", "cves": ["CVE-2026-0001"]}], "coverage": ["nuclei"]}})
    d = (await admin.get("/api/vulns/CVE-2026-0001")).json()
    assert d["kev"] and d["exploit_count"] == 1 and d["osv"][0]["id"] == "DEBIAN-CVE-2026-0001"
    assert d["assets"][0]["asset_name"] == "srv" and d["references"] == ["https://example.invalid/adv"]
    assert (await admin.get("/api/vulns?in_use=true")).json()[0]["id"] == "CVE-2026-0001"
    assert (await admin.get("/api/vulns/stats")).json()["in_use"] == 1
    fid = (await admin.get("/api/findings")).json()[0]["id"]
    f = (await admin.get(f"/api/findings/{fid}")).json()
    assert f["vulns"] == [{"id": "CVE-2026-0001", "cvss_score": 9.8, "severity": "critical", "kev": True,
                           "epss": 0.9, "exploit_count": 1}]
    assert (await admin.get("/api/vulns/CVE-1999-9999")).status_code == 404


async def test_feeds_api(app, admin):
    await runner.ensure_rows(app.state.session_factory)
    feeds = (await admin.get("/api/feeds")).json()
    assert [f["name"] for f in feeds][:3] == ["cvelist", "nvd", "kev"] and feeds[0]["interval_minutes"] == 30
    assert (await admin.post("/api/feeds/kev/run")).status_code == 204
    r = await admin.patch("/api/feeds/osv", json={"enabled": False})
    assert r.json()["enabled"] is False
    assert (await admin.post("/api/feeds/bogus/run")).status_code == 404


async def test_parallel_download_assembles_exact_bytes(app, tmp_path, monkeypatch):
    import os

    data = os.urandom(300_001)
    calls = {"ranges": 0, "plain": 0}

    def ranged(request: httpx.Request):
        rng = request.headers.get("range")
        if not rng:
            calls["plain"] += 1
            return httpx.Response(200, content=data)
        calls["ranges"] += 1
        start, end = (int(x) for x in rng.removeprefix("bytes=").split("-"))
        return httpx.Response(206, content=data[start:end + 1],
                              headers={"content-range": f"bytes {start}-{end}/{len(data)}"})

    monkeypatch.setattr(sources, "PARALLEL_MIN", 1000)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ranged)) as http:
        path = await sources.download(ctx(app, http, tmp_path), "https://dl/big", "big.bin")
    assert path.read_bytes() == data and calls["ranges"] == 1 + sources.PARALLEL_PARTS and calls["plain"] == 0

    def no_ranges(request: httpx.Request):
        return httpx.Response(200, content=data)

    async with httpx.AsyncClient(transport=httpx.MockTransport(no_ranges)) as http:
        path = await sources.download(ctx(app, http, tmp_path), "https://dl/big", "big2.bin")
    assert path.read_bytes() == data


# ---------------------------------------------------------------- страница источников
@pytest.mark.parametrize(("cursor", "data_date", "version"), [
    # CVE List: время релиза, NVD: время прохода с микросекундами
    ("2026-11-25T18:30:12Z", "2026-11-25T18:30:12Z", ""),
    ("2026-11-25T18:49:12.345678+00:00", "2026-11-25T18:49:12Z", ""),
    # KEV catalogVersion - только день
    ("2026.11.25", "2026-11-25", ""),
    ("2026.13.45", "", ""),
    # первая строка файла EPSS: модель и день оценок
    ("#model_version:v2026.06.15,score_date:2026-11-25T12:00:23Z", "2026-11-25", "v2026.06.15"),
    ("#model_version:v2026.06.15", "", "v2026.06.15"),
    # шаблоны Nuclei и схема Grype
    ("10.5.2", "", "10.5.2"),
    ("v6.0.2", "", "v6.0.2"),
    # UpdatedAt базы Trivy: Go пишет наносекунды
    ("2026-11-25T13:07:55.123456789Z", "2026-11-25T13:07:55Z", ""),
    ("2026-11-25", "2026-11-25", ""),
    # OSV: курсор каждой экосистемы, дата данных - самая старая
    (json.dumps({"Debian": "2026-11-25T19:54:00+00:00", "Ubuntu": "2026-11-25T19:50:00+00:00"}),
     "2026-11-25T19:50:00Z", ""),
    ("{}", "", ""),
    ("{broken", "", ""),
    ("", "", ""),
    ("something else", "", ""),
])
def test_cursor_info(cursor, data_date, version):
    assert parse.cursor_info(cursor) == (data_date, version)


async def test_feeds_api_shows_data_date_version_and_total(app, admin):
    factory = app.state.session_factory
    await runner.ensure_rows(factory)
    epss_head = "#model_version:v2026.06.15,score_date:2026-11-25T12:00:23Z"
    osv_cursor = json.dumps({f"Eco{i}": "2026-11-25T19:50:00+00:00" for i in range(40)})
    async with factory() as db:
        for name, values in {
            "epss": {"cursor": epss_head, "last_items": 412_861, "total": None},
            "kev": {"cursor": "2026.11.25", "last_items": 1796, "total": 1790},
            "osv": {"cursor": osv_cursor, "last_items": 276, "total": None},
            "nuclei_templates": {"cursor": "10.5.2", "last_items": 0, "total": 12_000},
            "trivy_db": {"cursor": "2026-11-25T13:07:55.123456789Z", "last_items": 1, "total": 1_800_000_000},
        }.items():
            row = await db.get(FeedState, name)
            for k, v in values.items():
                setattr(row, k, v)
        await db.commit()
    feeds = {f["name"]: f for f in (await admin.get("/api/feeds")).json()}
    epss = feeds["epss"]
    assert (epss["data_date"], epss["version"], epss["cursor"]) == ("2026-11-25", "v2026.06.15", epss_head)
    # каталог целиком: до первого подсчета размер - полученное за проход
    assert epss["total"] == 412_861 and not epss["delta"] and not epss["total_bytes"]
    assert feeds["kev"]["data_date"] == "2026-11-25" and feeds["kev"]["total"] == 1790
    # у OSV за проход - только изменения, размер неизвестен, пока не посчитали
    osv = feeds["osv"]
    assert osv["delta"] and osv["total"] is None and osv["last_items"] == 276
    assert osv["data_date"] == "2026-11-25T19:50:00Z" and len(osv["cursor"]) <= 501
    assert feeds["nuclei_templates"]["version"] == "10.5.2" and feeds["nuclei_templates"]["total"] == 12_000
    trivy = feeds["trivy_db"]
    assert trivy["total_bytes"] and trivy["total"] == 1_800_000_000 and trivy["data_date"] == "2026-11-25T13:07:55Z"
    assert feeds["cvelist"]["delta"] and feeds["nvd"]["delta"]
    # PATCH отдает те же поля
    r = (await admin.patch("/api/feeds/epss", json={"enabled": True})).json()
    assert r["version"] == "v2026.06.15" and r["total"] == 412_861


async def test_runner_counts_total_and_keeps_it_on_count_failure(app, tmp_path, monkeypatch):
    factory = app.state.session_factory
    counts = iter([5000, RuntimeError("count failed")])

    async def total(c):
        value = next(counts)
        if isinstance(value, Exception):
            raise value
        return value

    async def fine(c):
        return 3, "2026-11-25T18:30:00Z"

    feed = sources.Feed("cvelist", fine, 30, 1, total=total, delta=True)
    monkeypatch.setattr(runner, "FEEDS", [feed])
    await runner.ensure_rows(factory)
    async with httpx.AsyncClient() as http:
        await runner.run_feed(factory, http, feed, SimpleNamespace(), tmp_path)
        async with factory() as db:
            assert (await db.get(FeedState, "cvelist")).total == 5000
        # сбой подсчета не портит удачный проход: остается прежнее число
        await runner.run_feed(factory, http, feed, SimpleNamespace(), tmp_path)
    async with factory() as db:
        row = await db.get(FeedState, "cvelist")
    assert row.status == "ok" and row.last_items == 3 and row.total == 5000


async def test_fill_totals_counts_missing_only(app, tmp_path, monkeypatch):
    factory = app.state.session_factory
    asked = []

    def counter(value):
        async def total(c):
            asked.append(value)
            return value
        return total

    async def never(c):
        raise AssertionError("fill_totals must not run feeds")

    feeds = [sources.Feed("eol", never, 1440, 1, total=counter(489)),
             sources.Feed("kev", never, 60, 1, total=counter(1796))]
    monkeypatch.setattr(runner, "FEEDS", feeds)
    await runner.ensure_rows(factory)
    async with factory() as db:
        (await db.get(FeedState, "eol")).total = None
        (await db.get(FeedState, "kev")).total = 1700
        await db.commit()
    await runner.fill_totals(factory, None, SimpleNamespace(), tmp_path)
    async with factory() as db:
        assert (await db.get(FeedState, "eol")).total == 489
        assert (await db.get(FeedState, "kev")).total == 1700
    assert asked == [489]


async def test_feed_totals_count_records_templates_and_db_size(app, tmp_path):
    factory = app.state.session_factory
    async with factory() as db:
        await store.upsert_cna(db, [parse.parse_cve_record(cve_doc("CVE-2026-7701"))])
        await db.commit()
        expected = await db.scalar(select(func.count()).select_from(Vuln).where(Vuln.sources.contains(["cvelist"])))
    nuclei, vulndb = tmp_path / "nuclei", tmp_path / "vulndb"
    run = sources.Ctx(factory=factory, http=None, workdir=tmp_path, cursor="",
                      settings=SimpleNamespace(nuclei_dir=str(nuclei), vulndb_dir=str(vulndb)))
    assert expected >= 1 and await sources.FEEDS_BY_NAME["cvelist"].total(run) == expected
    # шаблоны: только текущая версия
    assert await sources.FEEDS_BY_NAME["nuclei_templates"].total(run) is None
    for version, n in (("10.5.1", 5), ("10.5.2", 3)):
        (nuclei / f"templates-{version}" / "http").mkdir(parents=True)
        for i in range(n):
            (nuclei / f"templates-{version}" / "http" / f"t{i}.yaml").write_text("id: x")
    (nuclei / "current").write_text("10.5.2")
    assert await sources.FEEDS_BY_NAME["nuclei_templates"].total(run) == 3
    # база Trivy: размер каталога, на который смотрит current
    trivy = sources.FEEDS_BY_NAME["trivy_db"]
    assert trivy.total_bytes and await trivy.total(run) is None
    (vulndb / "trivy" / "20261125130700" / "db").mkdir(parents=True)
    (vulndb / "trivy" / "20261125130700" / "db" / "trivy.db").write_bytes(b"x" * 1000)
    (vulndb / "trivy" / "20261125130700" / "db" / "metadata.json").write_bytes(b"{}")
    (vulndb / "trivy" / "current").symlink_to("20261125130700")
    assert await trivy.total(run) == 1002


async def test_osv_incremental_keeps_cursor_on_advisory_error(app, tmp_path):
    """Сбой загрузки измененного бюллетеня (429, 5xx) раньше молча пропускался, курсор сдвигался, и
    изменение терялось до следующей полной загрузки. Теперь проход падает и повторится с тем же курсором."""
    factory = app.state.session_factory
    await add_server(factory, "debian", "12", n=31)
    handler = osv_handler({"Debian": [osv_doc("DEBIAN-CVE-2099-0301", "Debian:12")]})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        _, cursor = await sources.osv(ctx(app, http, tmp_path, feeds_osv_ecosystems="Debian"))
    changed = osv_doc("DEBIAN-CVE-2099-0301", "Debian:12", pkg="libssl")
    fresh = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()

    def flaky(request: httpx.Request):
        if request.url.path.endswith("/modified_id.csv"):
            return httpx.Response(200, text=f"{fresh},{changed['id']}\n2020-01-01T00:00:00Z,OLD\n")
        if request.url.path.endswith(f"/{changed['id']}.json"):
            return httpx.Response(503)
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(flaky)) as http:
        with pytest.raises(sources.FeedError, match="503"):
            await sources.osv(ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian"))


async def test_osv_incremental_drops_removed_advisory(app, tmp_path):
    """Регрессия: бюллетень из modified_id.csv, которого больше нет в бакете (404), пропускался, и его диапазоны
    оставались до полной загрузки - то есть навсегда, пока изменений меньше порога полной загрузки."""
    factory = app.state.session_factory
    await add_server(factory, "debian", "12", n=32)
    gone = osv_doc("DEBIAN-CVE-2099-0321", "Debian:12")
    kept = osv_doc("DEBIAN-CVE-2099-0322", "Debian:12")
    handler = osv_handler({"Debian": [gone, kept]})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        _, cursor = await sources.osv(ctx(app, http, tmp_path, feeds_osv_ecosystems="Debian"))
    _, advisories, _ = await osv_state(factory)
    assert {gone["id"], kept["id"]} <= advisories
    fresh = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()

    def removed(request: httpx.Request):
        if request.url.path.endswith("/modified_id.csv"):
            return httpx.Response(200, text=f"{fresh},{gone['id']}\n2020-01-01T00:00:00Z,OLD\n")
        return httpx.Response(404)  # и сам бюллетень, и все прочее

    async with httpx.AsyncClient(transport=httpx.MockTransport(removed)) as http:
        await sources.osv(ctx(app, http, tmp_path, cursor=cursor, feeds_osv_ecosystems="Debian"))
    by_eco, advisories, _ = await osv_state(factory)
    assert gone["id"] not in advisories and kept["id"] in advisories
    assert gone["id"] not in by_eco.get("Debian:12", set())


def test_parse_cve_record_keeps_platforms():
    """Платформы affected сохраняются (программы Windows против CVE только для других ОС), пустые - без ключа."""
    doc = cve_doc("CVE-2025-22230")
    doc["containers"]["cna"]["affected"] = [
        {"vendor": "n/a", "product": "VMware Tools", "platforms": ["Windows", "", 7, "x" * 80],
         "versions": [{"version": "12.x.x, 11.x.x", "lessThan": "12.5.1", "status": "affected"}]},
        {"vendor": "VMware", "product": "Tools", "platforms": [],
         "versions": [{"version": "11.x.x", "status": "affected"}]}]
    row = parse.parse_cve_record(doc)
    assert row["affected"][0] == {"vendor": "n/a", "product": "VMware Tools", "platforms": ["Windows", "x" * 40],
                                  "versions": ["12.x.x, 11.x.x .. <12.5.1"]}
    assert "platforms" not in row["affected"][1]


async def test_cvelist_format_reload_and_integrity(app, tmp_path):
    """Записи старого формата (без platforms): базовый архив загружается заново один раз. Архив - только из релизов
    cvelistV5 и с SHA-256 из ответа API; не совпал - ошибка, записи не пишутся."""
    base = zip_bytes({"cves/2026/0xxx/CVE-2026-0001.json": json.dumps(cve_doc("CVE-2026-0001")).encode()},
                     nested=True)
    delta = zip_bytes({"deltaCves/CVE-2026-0002.json": json.dumps(cve_doc("CVE-2026-0002")).encode()})
    sha = hashlib.sha256(base).hexdigest()
    releases = [{"published_at": "2026-11-22T00:30:00Z", "assets": [
        {"name": "2026-11-22_all_CVEs_at_midnight.zip.zip", "browser_download_url": DL + "base",
         "digest": f"sha256:{sha}"},
        {"name": "2026-11-22_delta_CVEs_at_0000Z.zip", "browser_download_url": DL + "delta",
         "digest": "sha256:" + hashlib.sha256(delta).hexdigest()}]}]
    files = {DL + "base": base, DL + "delta": delta}
    got: list[str] = []

    def handler(request: httpx.Request):
        url = str(request.url)
        if url.startswith(sources.CVELIST_RELEASES):
            return httpx.Response(200, json=releases)
        got.append(url)
        return httpx.Response(200, content=files[url])

    factory = app.state.session_factory
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        # курсор свежий, но формат записей старый (ключа нет): базовый архив и дельта
        n, cursor = await sources.cvelist(ctx(app, http, tmp_path, cursor="2026-11-22T00:30:00Z"))
        assert n == 2 and list(dict.fromkeys(got)) == [DL + "base", DL + "delta"]
        assert cursor == "2026-11-22T00:30:00Z"
        async with factory() as db:
            fmt = await db.scalar(select(AppSetting.value).where(AppSetting.key == sources.CVELIST_FORMAT_KEY))
        assert fmt == sources.CVELIST_FORMAT
        # формат тот же: повтора базового архива нет
        got.clear()
        assert (await sources.cvelist(ctx(app, http, tmp_path, cursor=cursor)))[0] == 0 and got == []

        # чужой адрес ассета и неверный SHA-256 - ошибка
        releases[0]["assets"][0]["browser_download_url"] = "https://example.invalid/base"
        with pytest.raises(sources.FeedError, match="unexpected asset url"):
            await sources.cvelist(ctx(app, http, tmp_path))
        releases[0]["assets"][0]["browser_download_url"] = DL + "base"
        releases[0]["assets"][0]["digest"] = "sha256:" + "0" * 64
        with pytest.raises(sources.FeedError, match="sha256 mismatch"):
            await sources.cvelist(ctx(app, http, tmp_path))
        assert not (tmp_path / "cvelist-baseline.zip").exists()
