"""Активные проверки (DAST): обход сайта GET-ом и запуск fuzz-набора nuclei.

Адреса синтетические (192.0.2.0/24, example.invalid). Проверяем, что обход остается на своем
хосте, не ходит по изменяющим ссылкам и статике, дедупит эндпоинты; что аргументы nuclei включают
-dast, но без внешних OAST, разрушающих тегов и ухода с хоста; и что находки dast разбираются."""

import json
import re
from pathlib import Path

from kaskan_scanner import crawl, tools
from kaskan_scanner.guard import Guard

PAGE_INDEX = (
    '<html><body>'
    '<a href="/search?q=1">s</a>'
    '<a href="/search?q=2">s2</a>'          # тот же эндпоинт - дедуп по именам параметров
    '<a href="/item?id=5&ref=a">i</a>'
    '<a href="/about">about</a>'            # без параметров - только для обхода
    '<a href="/logout?sid=9">out</a>'       # изменяющее действие - пропустить
    '<a href="/style.css?v=2">css</a>'      # статика - пропустить
    '<a href="https://other.invalid/x?a=1">ext</a>'  # чужой хост - пропустить
    '<form action="/find" method="get"><input name="term"></form>'
    '</body></html>')
PAGE_ABOUT = '<html><body><a href="/contact?to=sales">c</a></body></html>'


def test_extract_same_origin_and_safe():
    origin = "http://192.0.2.10:80"
    targets, follow, skipped = crawl.extract(PAGE_INDEX, origin + "/", origin)
    paths = {t.split(origin)[1] for t in targets}
    assert "/search?q=1" in paths and "/item?id=5&ref=a" in paths
    assert "/find?term=1" in paths  # GET-форма - фаззимый адрес из имен полей
    assert not any("other.invalid" in t for t in targets)       # чужой хост
    assert not any("logout" in t for t in targets)              # изменяющее действие
    assert not any("style.css" in t for t in targets)           # статика
    assert "/about" in follow and skipped == 1                  # logout посчитан пропущенным


CHANGING = ["/cart/add/15", "/vote/up/7", "/order/cancel", "/subscribe/confirm/abc", "/catalog/?action=ADD2BASKET&id=1",
            "/x?delete=5", "/x?op=del", "/x?id=1&op=Del", "/item?id=3&do=buy", "/api/v1/payments", "/a%2Fdelete",
            "/news/like/12", "/user/7/follow", "/wishlist/add?id=4", "/logout?sid=9"]
READING = ["/search?q=shoes&page=2", "/news/2024/model?id=7", "/address?city=x", "/shop/api/cart",
           "/catalog?sort=added", "/item?id=5&ref=a", "/"]


def test_one_filter_for_changing_links():
    """Один фильтр изменяющих ссылок (регрессия ревью): crawl, wayback, jsapi и граница фаззера nuclei -cos.
    Ссылки вида /cart/add/15 и ?action=ADD2BASKET раньше шли и в обход, и в DAST."""
    origin = "http://192.0.2.10:80"
    page = "".join(f'<a href="{p}">x</a>' for p in CHANGING + READING)
    targets, follow, skipped = crawl.extract(page, origin + "/", origin)
    reached = {t.split(origin)[1] for t in targets} | follow
    assert skipped == len(CHANGING) and not reached & set(CHANGING)
    assert reached == set(READING)
    # GET-форма с полем-действием
    form = '<form action="/basket" method="get"><input name="delete"></form>'
    assert crawl.extract(form, origin + "/", origin)[0] == set()
    # тот же фильтр для nuclei: Go RE2 без lookaround, совпадение только после имени хоста
    go = tools.DAST_OUT_OF_SCOPE
    assert go == crawl.go_pattern() and "(?=" not in go and "(?!" not in go and "(?<" not in go
    cos = re.compile(go)
    assert all(cos.search(origin + p) for p in CHANGING)
    assert not any(cos.search(origin + p) for p in READING)
    for host in ("http://pay.example.invalid/catalog?page=2", "https://logout.sync.example.invalid/",
                 "http://shop-add.example.invalid:8080/x"):
        assert not cos.search(host) and not crawl.changes(host)


def test_wayback_and_jsapi_use_the_same_filter():
    from kaskan_scanner import jsapi, wayback
    assert wayback.ACTION is crawl.ACTION
    hosts = {"www.example.invalid", "192.0.2.10"}
    assert jsapi.api_path("/api/cart/add/15", hosts, 443, True) is None
    assert jsapi.api_path("/api/v1/news/7/like", hosts, 443, True) is None
    assert jsapi.api_path("/api/v1/news", hosts, 443, True) == "/api/v1/news"


def test_endpoint_key_dedups_by_param_names():
    k1 = crawl.endpoint_key("http://192.0.2.10/search?q=1")
    k2 = crawl.endpoint_key("http://192.0.2.10/search?q=2")
    assert k1 == k2
    assert crawl.endpoint_key("http://192.0.2.10/search?q=1&p=2") != k1


async def test_crawl_collects_params_and_stays_bounded(monkeypatch):
    pages = {"/": PAGE_INDEX, "/about": PAGE_ABOUT}

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=0):
        body = pages.get(path.split("?")[0], "")
        return (200, {"content-type": "text/html"}, body) if body else (404, {"content-type": "text/html"}, "")

    monkeypatch.setattr(crawl.fingerprint, "http_get", fake_get)
    guard = Guard(["192.0.2.10"])
    urls, stats = await crawl.crawl(guard, "192.0.2.10", 80, "example.invalid", False,
                                    max_pages=20, budget_s=10)
    keys = {crawl.endpoint_key(u) for u in urls}
    # эндпоинты с параметрами с обеих страниц, плюс корень как база
    assert ("/search", frozenset({"q"})) in keys
    assert ("/contact", frozenset({"to"})) in keys     # найден при обходе /about
    assert any(u.endswith(":80/") for u in urls)
    assert stats["skipped"] >= 1 and stats["pages"] <= 20
    assert not any("logout" in u for u in urls)


def test_nuclei_dast_args_are_scoped_and_safe():
    args = tools.nuclei_dast_args(Path("/t/targets"), Path("/t/out"), "example.invalid",
                                  Path("/opt/nuclei-templates"), "http://192.0.2.10:80")
    joined = " ".join(args)
    assert "-dast" in args and "-ni" in args and "-dr" in args         # fuzz включен, OAST выключен
    assert args[args.index("-fa") + 1] == "low"
    assert "intrusive" in joined and "dos" in joined and "fuzz" not in tools.DAST_EXCLUDED_TAGS
    assert args[args.index("-t") + 1].endswith("dast")
    assert args[args.index("-cos") + 1] == tools.DAST_OUT_OF_SCOPE
    cs = args[args.index("-cs") + 1]
    assert cs.startswith("(?i)^") and re.escape("http://192.0.2.10:80") in cs  # фаззер заперт на нашем хосте
    assert args[args.index("-H") + 1] == "Host: example.invalid"


def test_nuclei_dast_args_oast_off_by_default():
    # без своей службы interactsh: -ni, флагов self-hosted нет, слепые проверки выключены
    for oast in (None, {}, {"server": "oast.example.invalid"}, {"token": "tok"}, {"server": "", "token": "x"}):
        args = tools.nuclei_dast_args(Path("/t/targets"), Path("/t/out"), None,
                                      Path("/opt/nuclei-templates"), "http://192.0.2.10:80", oast=oast)
        assert "-ni" in args and "-iserver" not in args and "-itoken" not in args
    assert not tools.oast_enabled(None) and not tools.oast_enabled({"server": "x"})


def test_nuclei_dast_args_oast_enables_blind_checks():
    oast = {"server": "https://oast.example.invalid", "token": "synthetic-oast-token-0001"}
    assert tools.oast_enabled(oast)
    args = tools.nuclei_dast_args(Path("/t/targets"), Path("/t/out"), "example.invalid",
                                  Path("/opt/nuclei-templates"), "http://192.0.2.10:80", oast=oast)
    # своя служба interactsh подключена, -ni снят, слепые oast-шаблоны идут
    assert "-ni" not in args
    assert args[args.index("-iserver") + 1] == "https://oast.example.invalid"
    # токен - не в argv, а в файле конфигурации nuclei рядом с выводом
    assert "-itoken" not in args and "synthetic-oast-token-0001" not in " ".join(args)
    assert args[args.index("-config") + 1] == str(tools.oast_config_path(Path("/t/out")))
    # ограничения активного скана сохранены: fuzz на хосте, изменяющие ссылки пропущены, темп и теги
    assert "-dast" in args and args[args.index("-fa") + 1] == "low"
    assert args[args.index("-cos") + 1] == tools.DAST_OUT_OF_SCOPE
    cs = args[args.index("-cs") + 1]
    assert cs.startswith("(?i)^") and re.escape("http://192.0.2.10:80") in cs
    assert "intrusive" in " ".join(args) and args[args.index("-t") + 1].endswith("dast")


def test_parse_nuclei_dast_source():
    line = json.dumps({"template-id": "xss-reflected", "matcher-name": "body",
                       "info": {"name": "Reflected XSS", "severity": "high"},
                       "matched-at": "http://192.0.2.10:80/search?q=1"})
    out = tools.parse_nuclei([line], "dast")
    assert len(out) == 1 and out[0]["source"] == "dast"
    assert out[0]["rule_id"] == "nuclei.xss-reflected:body" and out[0]["severity"] == "high"


async def test_nuclei_dast_empty_targets():
    assert await tools.nuclei_dast([], Path("/t"), "h", "http://192.0.2.10:80", 10) == []


async def test_nuclei_dast_drops_changing_targets(tmp_path, monkeypatch):
    """nuclei не отсекает адреса списка -l по -cos: изменяющие адреса убирает сам nuclei_dast, из какого бы
    этапа они ни пришли; если остались только они - nuclei не запускается."""
    calls = []

    async def fake_run(argv, limit_s, cwd, env=None):
        calls.append(Path(argv[argv.index("-l") + 1]).read_text().split())
        Path(argv[argv.index("-o") + 1]).write_text("")
        return 0, ""

    async def no_warm(_tpl):
        return None

    monkeypatch.setattr(tools, "run", fake_run)
    monkeypatch.setattr(tools, "warm", no_warm)
    monkeypatch.setattr(tools, "templates", lambda: (tmp_path, "builtin"))
    monkeypatch.setattr(tools, "exclude_ids", lambda tpl, extra=(): [])
    origin = "http://192.0.2.10:80"
    assert await tools.nuclei_dast([origin + "/cart/add/15?id=1", origin + "/x?op=del"], tmp_path, None, origin,
                                   10) == []
    assert calls == []
    await tools.nuclei_dast([origin + "/search?q=1", origin + "/catalog/?action=ADD2BASKET&id=5"], tmp_path, None,
                            origin, 10)
    assert calls == [[origin + "/search?q=1"]]


def test_stable_location_drops_payload_values():
    # значение параметра - подставленный пейлоад, в адресе остаются только имена параметров
    loc = tools._stable_location("http://192.0.2.10:80/search?q=1%27%20OR%201&page=2")
    assert loc == "http://192.0.2.10:80/search?page&q"
    assert tools._stable_location("http://192.0.2.10:80/a") == "http://192.0.2.10:80/a"


def test_oast_token_config_file_is_private(tmp_path):
    """Токен interactsh уходит nuclei файлом -config с правами 600, кавычки в токене не ломают YAML."""
    import json
    import stat
    path = tmp_path / "nuclei-oast.yaml"
    tools.write_oast_config(path, {"server": "https://oast.example.invalid", "token": 'tok"en\nx'})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    key, _, value = path.read_text().strip().partition(": ")
    assert key == "interactsh-token" and json.loads(value) == 'tok"en\nx'


def test_extract_keeps_absolute_links_by_site_name():
    """Сайт ссылается на себя по имени (WordPress: https://www.example.invalid/...), а обход идет по адресу. Раньше
    такие ссылки считались чужими: обход видел одну главную, DAST и поиск секретов - почти ничего."""
    origin = "https://192.0.2.10:443"
    alias = crawl.aliases("https", "192.0.2.10", 443, "www.example.invalid")
    page = ('<a href="https://WWW.example.invalid/catalog?page=2">c</a>'
            '<a href="https://www.example.invalid:443/about">a</a>'
            '<a href="http://www.example.invalid/plain?x=1">http</a>'        # другая схема - другой порт
            '<a href="https://www.example.invalid:8443/x?y=1">port</a>'      # другой порт
            '<a href="https://shop.example.invalid/x?y=1">sub</a>'           # другое имя
            '<a href="https://www.example.invalid/logout?x=1">out</a>'       # изменяющая - пропуск, как всегда
            '<a href="http://[broken/x">bad</a>'
            '<script src="https://www.example.invalid/wp-includes/js/app.js?ver=6"></script>')
    targets, follow, skipped = crawl.extract(page, origin + "/", origin, alias)
    assert targets == {origin + "/catalog?page=2"} and follow == {"/about"} and skipped == 1
    assert crawl.scripts(page, origin + "/", origin, alias) == ["/wp-includes/js/app.js?ver=6"]
    assert crawl.extract(page, origin + "/", origin)[0] == set()  # без имени - как раньше
    assert crawl.aliases("http", "2001:db8::1", 8080, None) == frozenset()
    assert crawl.aliases("http", "2001:db8::1", 80, "192.0.2.10") == {"http://[2001:db8::1]"}


async def test_crawl_follows_same_origin_redirect_only(monkeypatch):
    """Главная только перенаправляет (/ -> /ru/): обход идет дальше, а на другой хост или изменяющий путь - нет."""
    asked: list[str] = []
    pages = {"/": (302, {"location": "https://www.example.invalid/ru/"}, ""),
             "/ru/": (200, {"content-type": "text/html"}, '<a href="/ru/search?q=1">s</a><a href="/go">g</a>'),
             "/go": (301, {"location": "https://evil.example.invalid/x?y=1"}, "")}

    async def fake_get(guard, ip, port, path, host, tls, server_name=None, limit=0):
        asked.append(path)
        return pages.get(path, (404, {}, ""))

    monkeypatch.setattr(crawl.fingerprint, "http_get", fake_get)
    urls, stats = await crawl.crawl(Guard(["192.0.2.10"]), "192.0.2.10", 443, "www.example.invalid", True,
                                    max_pages=10, budget_s=10)
    assert asked == ["/", "/ru/", "/go"]
    assert "https://192.0.2.10:443/ru/search?q=1" in urls and not any("evil" in u for u in urls)
