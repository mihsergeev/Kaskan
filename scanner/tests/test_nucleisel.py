"""Отбор шаблонов nuclei http по семействам продуктов (tools.NUCLEI_FAMILIES): признаки, свои пробы, группы
прогонов, сводка в результате. Шаблоны других продуктов и общие идут всегда."""

import json
from pathlib import Path

from kaskan_scanner import external, tools
from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean

NOT_FOUND = (404, {"content-type": "text/html"}, "<html>not found</html>")
FAMILIES = tuple(f.name for f in tools.NUCLEI_FAMILIES)
# Шаблоны, давшие находки этапа nuclei http на рабочих панелях (выгрузка 08.12.2026), и их теги в шаблонах
# 10.5.2. Технология на этих портах не определилась ни разу: отбор не должен терять ни одну.
PROD_HITS = {
    "wp-user-enum": ["cve2017", "cve", "wordpress", "wp", "edb", "vuln"],
    "CVE-2019-11248": ["cve2019", "cve", "debug", "kubernetes", "kubelet", "devops", "unauth", "disclosure", "vkev",
                       "vuln"],
    "cadvisor-exposure": ["exposure", "misconfig", "dashboard", "vuln"],
    "go-pprof-debug": ["logs", "exposure", "go", "pprof", "vuln"],
    "node-exporter-metrics": ["node", "exposure", "debug", "misconfig", "vuln"],
    "postgres-exporter-metrics": ["postgres", "exposure", "debug", "misconfig", "vuln"],
    "prometheus-metrics": ["exposure", "prometheus", "hackerone", "config", "vuln"],
}


def site(pages: dict[str, tuple]) -> tuple[tools.Fetch, list]:
    """Цель для проб: путь (с Pragma - «путь+pragma») -> ответ; остальное - 404. Возвращает fetch и журнал."""
    asked: list = []

    async def fetch(path: str, extra: dict[str, str]):
        asked.append((path, tuple(sorted(extra.items()))))
        return pages.get(path + ("+pragma" if "Pragma" in extra else ""), NOT_FOUND)
    return fetch, asked


def test_nuclei_args_skip_tags_and_stats():
    plain = tools.nuclei_args(Path("/t"), Path("/o"), "http", None, Path("/tpl"))
    # исключения остаются как есть, отбор добавляет второй -etags только с тегами семейств
    assert plain[plain.index("-etags") + 1] == tools.NUCLEI_EXCLUDED_TAGS and plain.count("-etags") == 1
    assert all(str(Path("/tpl") / d) in plain for d in tools.NUCLEI_EXCLUDED_DIRS) and "-ni" in plain and "-dr" in plain
    assert plain[plain.index("-t") + 1] == "/tpl/http" and plain[plain.index("-si") + 1] == "3600"
    assert "-stats" in plain and "-sj" in plain
    sel = tools.nuclei_args(Path("/t"), Path("/o"), "http", "www.example.invalid", Path("/tpl"),
                            tools.family_tags(("grafana", "wordpress")))
    assert sel.count("-etags") == 2 and sel[sel.index("-etags") + 1] == tools.NUCLEI_EXCLUDED_TAGS
    tags = sel[len(sel) - 1 - sel[::-1].index("-etags") + 1].split(",")
    assert tags == ["wordpress", "wp-plugin", "wp-theme", "wp", "woocommerce", "grafana"]
    assert "Host: www.example.invalid" in sel
    net = tools.nuclei_args(Path("/t"), Path("/o"), "network", None, Path("/tpl"))
    # итог -stats и журнал ошибок -elog - у всех прогонов: по ним видно, что прогон прошел не целиком
    assert "-stats" in net and "-elog" in net and net.count("-etags") == 1


def test_prod_hits_never_in_a_family_except_wordpress():
    """Находки с прода: только wp-user-enum принадлежит семейству (WordPress), остальные шаблоны идут всегда."""
    owned = {tid: [f.name for f in tools.NUCLEI_FAMILIES if set(f.tags) & set(tags)] for tid, tags in PROD_HITS.items()}
    assert owned == {**{tid: [] for tid in PROD_HITS}, "wp-user-enum": ["wordpress"]}


async def test_headless_wordpress_is_not_skipped():
    """wp-user-enum на проде нашелся там, где WordPress не определился (главная - не WordPress). Проба REST API
    его видит: семейство WordPress остается, остальные семейства без признаков пропускаются."""
    fetch, _ = site({"/": (200, {}, "<html><title>Shop</title><script src='/_next/app.js'></script></html>"),
                     "/wp-json/": (200, {"content-type": "application/json"},
                                   '{"name":"Shop","namespaces":["oembed/1.0","wp/v2"]}')})
    skip, _n = await tools.skip_families(fetch, set())
    assert "wordpress" not in skip and set(skip) == set(FAMILIES) - {"wordpress"}
    # REST закрыт плагином, но отвечает ошибкой WordPress - тоже WordPress
    fetch, _ = site({"/?rest_route=/": (401, {}, '{"code":"rest_not_logged_in","message":"x"}')})
    assert "wordpress" not in (await tools.skip_families(fetch, set()))[0]


async def test_nothing_seen_skips_all_families_with_one_request_per_probe():
    fetch, asked = site({"/": (200, {"server": "nginx"}, "<html>It works</html>")})
    skip, n = await tools.skip_families(fetch, set())
    assert skip == FAMILIES  # порядок - как в NUCLEI_FAMILIES
    assert len(asked) == len(set(asked)) == n  # одна проба (путь и заголовки) - один запрос
    assert ("/", ()) in asked and ("/wp-json/", ()) in asked and ("/api/health", ()) in asked
    assert all(p.startswith("/") and "://" not in p for p, _h in asked)  # только пути своей цели
    # детерминированно: тот же ответ - тот же выбор
    assert (await tools.skip_families(site({"/": (200, {"server": "nginx"}, "<html>It works</html>")})[0],
                                      set()))[0] == skip


async def test_signs_and_probes_keep_families():
    # признаки nuclei panels/tech и fingerprint: проб по этому семейству нет
    fetch, asked = site({})
    skip, _n = await tools.skip_families(fetch, {"grafana", "detect", "login"})
    assert "grafana" not in skip and ("/api/health", ()) not in asked and ("/login", ()) not in asked
    fetch, _ = site({"/api/health": (200, {}, '{"commit":"abc","database":"ok","version":"8.2.0"}')})
    assert "grafana" not in (await tools.skip_families(fetch, set()))[0]
    fetch, _ = site({"/": (302, {"location": "http://192.0.2.10/wp-admin/install.php"}, "")})
    assert "wordpress" not in (await tools.skip_families(fetch, set()))[0]
    fetch, _ = site({"/zabbix/": (200, {}, "<title>Zabbix</title>")})
    assert "zabbix" not in (await tools.skip_families(fetch, set()))[0]
    # Akamai называет себя только на отладочный Pragma
    fetch, asked = site({"/+pragma": (200, {"x-cache": "TCP_MISS from a192-0-2-1.deploy.akamaitechnologies.com"},
                                      "")})
    skip, _n = await tools.skip_families(fetch, set())
    assert "akamai" not in skip and ("/", (("Pragma", "akamai-x-cache-on, akamai-x-get-cache-key"),)) in asked


async def test_unclear_answer_keeps_family():
    """Нет ответа, 429, 5xx - продукт не исключен: семейство остается (на главной - все семейства)."""
    for bad in ((None, {}, ""), (503, {}, "maintenance"), (429, {}, "slow down")):
        fetch, _ = site({"/": bad})
        assert (await tools.skip_families(fetch, set()))[0] == ()
        fetch, _ = site({"/wp-json/": bad})
        assert "wordpress" not in (await tools.skip_families(fetch, set()))[0]


def test_parse_signs():
    rows = [{"template-id": "tech-detect", "matcher-name": "wordpress", "url": "http://192.0.2.10:8080",
             "info": {"name": "Wappalyzer Technology Detection", "tags": ["tech", "discovery"]}},
            {"template-id": "grafana-detect", "matched-at": "https://[2001:db8::1]:3000/login",
             "info": {"name": "Grafana Login Panel", "tags": "panel,grafana",
                      "classification": {"cpe": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*"}}},
            {"template-id": "x"}, "garbage"]
    got = tools.parse_signs([r if isinstance(r, str) else json.dumps(r) for r in rows])
    assert {"wordpress", "tech", "detect"} <= got[("192.0.2.10", 8080)]
    assert {"grafana", "panel", "login"} <= got[("2001:db8::1", 3000)] and len(got) == 2
    assert tools.sign_words(["Node_Exporter", None], "akamai") == {"node", "exporter", "akamai"}


def test_nuclei_stats():
    err = ('[WRN] something\n{"duration":"0:00:01","templates":"5782","total":"13542","requests":"100"}\n'
           '{"duration":"0:03:50","hosts":"1","templates":"4235","total":"8494","requests":"8510","rps":"37"}\n')
    assert tools.nuclei_stats(err) == {"templates": 4235, "requests": 8510, "total": 8494}
    # хвост stderr от run(): переводы строк заменены пробелами, начало первой записи обрезано
    tail = clean(err.encode()[-150:], 2000)
    assert "\n" not in tail and tools.nuclei_stats(tail) == {"templates": 4235, "requests": 8510, "total": 8494}
    assert tools.nuclei_stats("no stats\n") == {} and tools.nuclei_stats('{"templates": "x"}') == {}


async def test_nuclei_http_groups_targets_by_skipped_families(tmp_path, monkeypatch):
    calls = []

    async def fake_run(argv, limit_s, cwd, env=None):
        targets = Path(argv[argv.index("-l") + 1]).read_text().split()
        etags = [argv[i + 1] for i, a in enumerate(argv) if a == "-etags"]
        calls.append((targets, etags))
        line = {"template-id": "git-config", "info": {"name": "Git Config", "severity": "medium"},
                "matched-at": f"{targets[0]}/.git/config"}
        Path(argv[argv.index("-o") + 1]).write_text(json.dumps(line) + "\n")
        templates = 5782 if len(etags) == 1 else 4235
        return 0, json.dumps({"templates": str(templates), "total": "1", "requests": str(templates * 2)}) + "\n"

    monkeypatch.setattr(tools, "run", fake_run)
    monkeypatch.setattr(tools, "templates", lambda: (Path("/tpl"), "1"))
    plan = [("http://192.0.2.10:80", ("grafana", "wordpress")), ("http://192.0.2.11:80", ()),
            ("https://192.0.2.10:443", ("wordpress", "grafana"))]
    findings, runs = [], []
    await tools.nuclei_http(plan, tmp_path, None, 600, findings, runs)
    # полный набор - отдельным прогоном; одинаковый набор пропусков (в любом порядке) - один прогон
    assert calls == [(["http://192.0.2.11:80"], [tools.NUCLEI_EXCLUDED_TAGS]),
                     (["http://192.0.2.10:80", "https://192.0.2.10:443"],
                      [tools.NUCLEI_EXCLUDED_TAGS, ",".join(tools.family_tags(("grafana", "wordpress")))])]
    assert runs == [{"targets": 1, "skipped": [], "templates": 5782, "requests": 11564, "total": 1},
                    {"targets": 2, "skipped": ["grafana", "wordpress"], "templates": 4235, "requests": 8470,
                     "total": 1}]
    assert [f["rule_id"] for f in findings] == ["nuclei.git-config"] * 2


async def test_nuclei_plan(monkeypatch):
    asked = []

    async def fake_request(guard, ip, port, method, path, host, tls, server_name=None, extra=None, limit=0):
        guard.check(ip)
        asked.append((ip, port, method, path, host, tls))
        if ip == "192.0.2.12":
            raise RuntimeError("boom")
        return (200, {}, "<title>Grafana</title>") if port == 3000 else NOT_FOUND

    monkeypatch.setattr(external.fingerprint, "http_request", fake_request)
    guard = Guard(["192.0.2.10", "192.0.2.11", "192.0.2.12"], own_networks=[])
    targets = ["http://192.0.2.10:3000", "https://192.0.2.11:443", "http://192.0.2.12:80"]
    signs = {("192.0.2.11", 443): {"joomla"}}
    # глубокий профиль или неполное определение - полный набор без проб
    assert await external.nuclei_plan(guard, targets, None, signs, False) == ([(t, ()) for t in targets], 0)
    assert asked == []
    plan, probes = await external.nuclei_plan(guard, targets, "www.example.invalid", signs, True)
    got = dict(plan)
    assert "grafana" not in got["http://192.0.2.10:3000"] and "joomla" in got["http://192.0.2.10:3000"]
    assert "joomla" not in got["https://192.0.2.11:443"] and "grafana" in got["https://192.0.2.11:443"]
    assert got["http://192.0.2.12:80"] == ()  # пробы упали - полный набор
    assert probes > 0 and {a[2] for a in asked} == {"GET"}
    assert all(a[4] == "www.example.invalid" for a in asked)
    assert {a[5] for a in asked if a[0] == "192.0.2.11"} == {True}


def test_port_signs():
    result = {"hosts": [{"ip": "192.0.2.10", "open_ports": [
        {"port": 3000, "svc": {"product": "grafana"}, "services": [{"product": "node_exporter"}]},
        {"port": 443, "cdn": "akamai"}, {"port": 22}]}]}
    assert external.port_signs(result) == {("192.0.2.10", 3000): {"grafana", "node", "exporter"},
                                           ("192.0.2.10", 443): {"akamai"}, ("192.0.2.10", 22): set()}
