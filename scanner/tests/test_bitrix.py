"""Проверки 1С-Битрикс (bitrix.py): определение по главной странице без запросов, GET-проверки только там,
где Битрикс найден, характерное содержимое вместо одного статуса 200, пароль базы - не в находке."""

import json

import pytest

from kaskan_scanner import bitrix
from kaskan_scanner.guard import Guard

GUARD = Guard(["192.0.2.10"])
LOC = "https://www.example.invalid:443"
HOST = "www.example.invalid"
PASSWORD = "Zq" + "8vT1x" + "Lm4Rw"  # синтетический пароль, собирается из частей
HTML = {"content-type": "text/html; charset=UTF-8"}
TEXT = {"content-type": "text/plain"}
PAGE = ('<html><head><link href="/bitrix/templates/shop/styles.css?16" rel="stylesheet">'
        '<script src="/bitrix/js/main/core/core.min.js?1700000000"></script>'
        '<script>BX.setJSList(["/bitrix/js/main/core/core_ls.js"]); BX.message({\'bitrix_sessid\':\'x\'});</script>'
        '</head><body>shop</body></html>')
TEMPLATE_404 = ('<html><head><link href="/bitrix/templates/shop/styles.css" rel="stylesheet"></head><body>'
                '<form><input name="USER_LOGIN"><a href="/auth/?forgot_password=yes">Восстановление пароля</a></form>'
                'Страница {path} не найдена. Архив новостей, установка кондиционеров.</body></html>')


# ---------------------------------------------------------------- определение
def test_detect_by_header_cookie_and_paths():
    got = bitrix.detect({"x-powered-cms": "Bitrix Site Manager (DEMO)"}, [], "")
    assert got == {"detected": True, "signs": ["header X-Powered-CMS: Bitrix Site Manager (DEMO)"], "license": "demo"}
    # хэш лицензии из заголовка не попадает в результат
    got = bitrix.detect({"x-powered-cms": "Bitrix Site Manager (0123456789abcdef0123456789abcdef)"}, [], "")
    assert "0123456789abcdef" not in json.dumps(got) and "license" not in got
    got = bitrix.detect({}, [{"name": "BITRIX_SM_GUEST_ID", "secure": True}], "")
    assert got["signs"] == ["cookie BITRIX_SM_*"]
    got = bitrix.detect({}, [], PAGE, HOST)
    assert got["signs"][0] == "/bitrix/ paths in the page (2)"
    assert got["signs"][1] == "core scripts BX.message, BX.setJSList, bitrix_sessid"
    # свой путь с тем же хостом - признак
    assert bitrix.detect({}, [], f'<img src="https://{HOST}/bitrix/templates/a/logo.png">', HOST)
    assert bitrix.detect({"x-bitrix-composite": "Cache (200)"}, [], "")["signs"] == ["header X-Bitrix-Composite"]


def test_detect_ignores_cloud_widget_and_weak_signs():
    widget = ('<script>(function(w,d,u){var s=d.createElement("script");s.src=u;})'
              '(window,document,"https://cdn-ru.bitrix24.ru/b123/crm/site_button/loader_1_abc.js");</script>'
              '<script src="https://other.example.invalid/bitrix/js/main/core.js"></script>'
              '<p>Мы внедряем 1С-Битрикс и Bitrix24</p>')
    assert bitrix.detect({"server": "nginx"}, [{"name": "PHPSESSID"}], widget, HOST) is None
    assert bitrix.detect({}, [], "<script>window.BX = {}</script>") is None  # одного вызова ядра мало
    assert bitrix.detect({"x-powered-cms": "WordPress"}, [], "") is None


# ---------------------------------------------------------------- проверки с подменой http_get
class Site:
    """Ответы по путям; не описанный путь - как у сайта: 404 или страница шаблона с кодом 200."""

    def __init__(self, files: dict[str, tuple[int, dict, str]], soft404: bool = False, spa: bool = False):
        self.files, self.soft404, self.spa = files, soft404, spa
        self.calls: list[tuple[str, str]] = []

    async def get(self, guard, ip, port, path, host, tls, server_name=None, limit=0):
        self.calls.append(("GET", path))
        if path in self.files:
            return self.files[path]
        if self.spa:
            return 200, HTML, '<html><head><script src="/assets/app.js"></script></head><body id="root"></body></html>'
        if self.soft404:
            return 200, HTML, TEMPLATE_404.replace("{path}", path)
        return 404, HTML, "<html><body><h1>404 Not Found</h1></body></html>"


async def run(monkeypatch, site: Site, **kw) -> bitrix.Result:
    monkeypatch.setattr(bitrix.fingerprint, "http_get", site.get)
    return await bitrix.scan(GUARD, "192.0.2.10", 443, HOST, True, HOST, LOC, **kw)


DBCONN = ('<?php\n$DBType = "mysql";\n$DBHost = "localhost";\n$DBLogin = "bitrix0";\n'
          f'$DBPassword = "{PASSWORD}";\n$DBName = "sitemanager";\n')
SETTINGS = ("<?php\nreturn array (\n  'connections' => array ('value' => array ('default' => array (\n"
            f"    'host' => 'localhost', 'login' => 'bitrix0', 'password' => '{PASSWORD}')))));\n")
RESTORE = ('<html><head><title>Восстановление из резервной копии</title></head><body><h1>1С-Битрикс</h1>'
           '<form action="restore.php?Step=1" enctype="multipart/form-data">Загрузить архив</form></body></html>')
SETUP = ('<html><head><title>BitrixSetup</title></head><body>1С-Битрикс: Управление сайтом. '
         'Загрузка дистрибутива на сервер.</body></html>')
BACKUP = ('<html><head><title>Index of /bitrix/backup/</title></head><body><h1>Index of /bitrix/backup/</h1><pre>'
          '<a href="../">../</a>\n<a href="www.example.invalid_20261201_101500_full_a1b2c3d4.tar.gz">www...</a>\n'
          '<a href="www.example.invalid_20261201_101500_full_a1b2c3d4.tar.gz.1">www...</a>\n'
          '<a href="index.php">index.php</a>\n</pre></body></html>')
ADMIN = ('<html><head><link href="/bitrix/panel/main/admin-public.css" rel="stylesheet"></head><body>'
         '<form name="form_auth"><input name="USER_LOGIN"><input name="USER_PASSWORD"></form></body></html>')
LOG = "2026-12-01 10:15:00 - Host: www.example.invalid - UNCAUGHT_EXCEPTION - [Bitrix\\Main\\DB\\SqlQueryException]\n"


def bitrix_site(**kw) -> Site:
    return Site({
        "/restore.php": (200, HTML, RESTORE),
        "/bitrixsetup.php": (200, HTML, SETUP),
        "/bitrix/php_interface/dbconn.php": (200, HTML, ""),  # PHP выполнился: пустое тело
        "/bitrix/php_interface/dbconn.php.bak": (200, {"content-type": "application/octet-stream"}, DBCONN),
        "/bitrix/.settings.php": (200, TEXT, SETTINGS),
        "/bitrix/backup/": (200, HTML, BACKUP),
        "/bitrix/modules/error.log": (200, TEXT, LOG),
        "/bitrix/admin/": (200, HTML, ADMIN),
        "/bitrix/tools/vote/uf.php": (200, {"content-type": "application/json"}, '{"status":"error","errors":[]}'),
        "/bitrix/tools/html_editor_action.php": (403, HTML, "<html><body>403 Forbidden</body></html>"),
    }, **kw)


async def test_scan_finds_and_hides_password(monkeypatch):
    site = bitrix_site()
    res = await run(monkeypatch, site)
    # только GET, базовые пути и проверки; лимит запросов соблюден
    assert {m for m, _ in site.calls} == {"GET"}
    assert len(site.calls) == res.requests == 2 + len(bitrix.PROBES) <= bitrix.MAX_REQUESTS
    assert site.calls[0][1].startswith("/kaskan-") and site.calls[1][1].startswith("/bitrix/kaskan-")
    assert [p for _, p in site.calls[2:]] == [p.path for p in bitrix.PROBES]
    assert res.complete
    got = {f["rule_id"]: f for f in bitrix.findings(res)}
    assert set(got) == {"bitrix.restore_php", "bitrix.bitrixsetup", "bitrix.dbconn_exposed",
                        "bitrix.settings_exposed", "bitrix.backup_listing", "bitrix.log_exposed",
                        "bitrix.admin_exposed", "bitrix.vote_module"}
    assert {f["source"] for f in got.values()} == {"bitrix"}
    assert got["bitrix.restore_php"]["severity"] == "critical"
    assert got["bitrix.restore_php"]["location"] == LOC + "/restore.php"
    assert got["bitrix.bitrixsetup"]["severity"] == "high"
    db = got["bitrix.dbconn_exposed"]
    assert db["severity"] == "critical" and db["location"] == LOC + "/bitrix/php_interface/dbconn.php.bak"
    assert f"({len(PASSWORD)} chars, hidden)" in db["evidence"] and "$DBPassword" in db["evidence"]
    assert got["bitrix.settings_exposed"]["severity"] == "critical"
    backup = got["bitrix.backup_listing"]
    assert backup["severity"] == "high" and "2 backup archives (.tar.gz)" in backup["evidence"]
    assert got["bitrix.admin_exposed"]["severity"] == "low"
    assert got["bitrix.vote_module"]["severity"] == "medium" and got["bitrix.vote_module"]["cves"] == []
    dump = json.dumps(list(got.values()))
    # ни пароля, ни случайной части имени архива, ни содержимого лога
    assert PASSWORD not in dump and PASSWORD[:4] not in dump and "a1b2c3d4" not in dump
    assert "SqlQueryException" not in dump and "bitrix0" not in dump


@pytest.mark.parametrize("kind", ["soft404", "spa"])
async def test_no_false_findings_on_catch_all_200(monkeypatch, kind):
    # сайт на любой путь отдает 200 (страница шаблона с формой входа и словом «восстановление» или SPA)
    site = Site({}, **{kind: True})
    res = await run(monkeypatch, site)
    assert res.complete and res.hits == {}
    assert bitrix.findings(res) == []


async def test_executed_php_and_closed_paths_give_nothing(monkeypatch):
    site = Site({
        "/bitrix/php_interface/dbconn.php": (200, HTML, ""),
        "/bitrix/.settings.php": (200, HTML, ""),
        "/bitrix/admin/": (403, HTML, "<html><body>403 Forbidden</body></html>"),
        "/bitrix/backup/": (403, HTML, "<html><body>403 Forbidden</body></html>"),
        # исходник без настроек базы и HTML с упоминанием переменной - не находка
        "/bitrix/php_interface/dbconn.php~": (200, TEXT, "<?php\ndefine('BX_UTF', true);\n"),
        "/bitrix/.settings.php~": (200, HTML, "<html><body>docs: $DBPassword = 'x'; 'connections'</body></html>"),
        "/upload/": (200, HTML, "<html><body>uploads</body></html>"),
    }, soft404=True)
    res = await run(monkeypatch, site)
    assert res.hits == {}


async def test_dbconn_without_password_is_medium(monkeypatch):
    site = Site({"/bitrix/php_interface/dbconn.php": (200, TEXT, '<?php\n$DBHost = "localhost";\n$DBPassword = "";\n')})
    got = bitrix.findings(await run(monkeypatch, site))
    assert [(f["rule_id"], f["severity"]) for f in got] == [("bitrix.dbconn_exposed", "medium")]
    assert "password set" not in got[0]["evidence"]


async def test_budget_and_request_limit(monkeypatch):
    site = bitrix_site()
    monkeypatch.setattr(bitrix, "MAX_REQUESTS", 5)
    res = await run(monkeypatch, site)
    assert len(site.calls) == 5 and not res.complete
    site = bitrix_site()
    res = await run(monkeypatch, site, budget_s=0)
    assert site.calls == [] and not res.complete and res.hits == {}


async def test_external_no_requests_without_bitrix(monkeypatch):
    """inspect_port: без признаков Битрикса - ни записи, ни лишнего запроса; с признаками - item["bitrix"]."""
    from kaskan_scanner import external

    calls: list[str] = []

    async def no_get(*a, **kw):
        calls.append(a[3])
        return 404, {}, ""

    async def probe(guard, ip, port, tls, host, keep_body=False):
        return {"status": 200, "headers": {"server": "nginx"}, "title": "", "body": page,
                "all_headers": headers, "cookies": [{"name": "PHPSESSID"}]}

    async def nothing(*a, **kw):
        return None

    async def no_checks(*a, **kw):
        return []

    monkeypatch.setattr(external.discovery, "http_probe", probe)
    monkeypatch.setattr(external.fingerprint, "http_get", no_get)
    monkeypatch.setattr(external.fingerprint, "http_request", lambda *a, **kw: _resp404())
    monkeypatch.setattr(external.fingerprint, "tls_alpn", nothing)
    monkeypatch.setattr(external.fingerprint, "error_probes", _error_probes)
    monkeypatch.setattr(external.checks, "service_checks", no_checks)
    page, headers = "<html><body>plain site</body></html>", {"server": "nginx", "content-type": "text/html"}
    item, _ = await external.inspect_port(GUARD, "192.0.2.10", 80, HOST, None, None)
    assert "bitrix" not in item and calls == []
    assert "all_headers" not in item["http"] and "body" not in item["http"]
    page, headers = PAGE, {"x-powered-cms": "Bitrix Site Manager (DEMO)", "content-type": "text/html"}
    item, _ = await external.inspect_port(GUARD, "192.0.2.10", 80, HOST, None, None)
    assert item["bitrix"]["detected"] and item["bitrix"]["license"] == "demo"
    # определение - без запросов (weblibs читает свой core.min.js, проверок Битрикса нет)
    assert calls == ["/bitrix/js/main/core/core.min.js?1700000000"]


async def _resp404():
    return 404, {}, ""


async def _error_probes(*a, **kw):
    return [], [], [], ""
