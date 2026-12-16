"""Активные проверки (DAST): обход сайта GET-ом и запуск fuzz-набора nuclei.

Адреса синтетические (192.0.2.0/24, example.invalid). Проверяем, что обход остается на своем
хосте, не ходит по изменяющим ссылкам и статике, дедупит эндпоинты; что аргументы nuclei включают
-dast, но без внешних OAST, разрушающих тегов и ухода с хоста; и что находки dast разбираются."""

import json
import re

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


def test_endpoint_key_dedups_by_param_names():
    k1 = crawl.endpoint_key("http://192.0.2.10/search?q=1")
    k2 = crawl.endpoint_key("http://192.0.2.10/search?q=2")
    assert k1 == k2
    assert crawl.endpoint_key("http://192.0.2.10/search?q=1&p=2") != k1


async def test_crawl_collects_params_and_stays_bounded(monkeypatch):
    pages = {"/": PAGE_INDEX, "/about": PAGE_ABOUT}

    async def fake_get(guard, ip, port, path, host, tls, server_name=None):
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
    from pathlib import Path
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
    from pathlib import Path
    # без своей службы interactsh: -ni, флагов self-hosted нет, слепые проверки выключены
    for oast in (None, {}, {"server": "oast.example.invalid"}, {"token": "tok"}, {"server": "", "token": "x"}):
        args = tools.nuclei_dast_args(Path("/t/targets"), Path("/t/out"), None,
                                      Path("/opt/nuclei-templates"), "http://192.0.2.10:80", oast=oast)
        assert "-ni" in args and "-iserver" not in args and "-itoken" not in args
    assert not tools.oast_enabled(None) and not tools.oast_enabled({"server": "x"})


def test_nuclei_dast_args_oast_enables_blind_checks():
    from pathlib import Path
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
    from pathlib import Path
    assert await tools.nuclei_dast([], Path("/t"), "h", "http://192.0.2.10:80", 10) == []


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
