"""Технологии с версиями (nuclei http/technologies и плагины WordPress): разбор вывода, два прохода,
раскладка по портам результата. CVE по ним ищет панель (backend app/match/services.py)."""

import json
from pathlib import Path

from kaskan_scanner import external, tools

WP_CORE = {"template-id": "wordpress-detect", "template-path": "/opt/t/http/technologies/wordpress-detect.yaml",
           "info": {"name": "WordPress Detect",
                    "classification": {"cpe": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"}},
           "extractor-name": "version_by_js", "url": "http://192.0.2.10:8080", "extracted-results": ["5.8"]}
WP_PLUGIN = {"template-id": "wordpress-contact-form-7",
             "template-path": "/opt/t/http/technologies/wordpress/plugins/contact-form-7.yaml",
             "info": {"name": "Contact Form 7 Detection", "metadata": {"plugin_namespace": "contact-form-7"}},
             "matcher-name": "outdated_version", "url": "http://192.0.2.10:8080", "extracted-results": ["5.3.1"]}
# slug плагина из пассивного шаблона: не версия
WP_SLUGS = {**WP_CORE, "template-id": "wordpress-passive-detection", "extractor-name": "plugin_slug",
            "extracted-results": ["contact-form-7"]}
# без CPE и не плагин - в панели не сопоставить
METATAG = {"template-id": "metatag-cms", "template-path": "/opt/t/http/technologies/metatag-cms.yaml",
           "info": {"name": "Metatag CMS"}, "url": "https://192.0.2.10", "extracted-results": ["WordPress 5.8"]}
TOMCAT = {"template-id": "tomcat-detect", "template-path": "/opt/t/http/technologies/apache/tomcat-detect.yaml",
          "info": {"name": "Tomcat", "classification": {"cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"}},
          "url": "https://192.0.2.10", "extracted-results": ["192.0.2.55", "<b>9.0.31</b>", "v9.0.31"]}
JOOMLA = {"template-id": "joomla-detect", "template-path": "/opt/t/http/technologies/joomla-detect.yaml",
          "info": {"name": "Joomla", "classification": {"cpe": "cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*"}},
          "url": "http://[2001:db8::1]:80/", "extracted-results": ["3.9.0"]}
HARDWARE = {**TOMCAT, "template-id": "router", "info": {"name": "Router", "classification": {
    "cpe": "cpe:2.3:h:ui:aircube:*:*:*:*:*:*:*:*"}}}


def lines(*rows) -> list[str]:
    return [json.dumps(r) for r in rows] + ["garbage", "[]"]


def test_parse_tech():
    got = tools.parse_tech(lines(WP_CORE, WP_PLUGIN, WP_SLUGS, METATAG, TOMCAT, JOOMLA, HARDWARE))
    wp = got[("192.0.2.10", 8080)]
    assert {"name": "WordPress Detect", "template": "wordpress-detect", "cpe": "wordpress:wordpress", "part": "a",
            "version": "5.8"} in wp
    assert {"name": "Contact Form 7 Detection", "template": "wordpress-contact-form-7", "wp": "plugin",
            "slug": "contact-form-7", "version": "5.3.1"} in wp
    # пассивный шаблон дал тот же продукт без версии: запись с версией не заменяется
    assert len([x for x in wp if x.get("cpe") == "wordpress:wordpress"]) == 1
    # адрес в извлеченном - не версия, HTML - не версия; v9.0.31 - версия; аппаратный CPE не берется
    assert got[("192.0.2.10", 443)] == [{"name": "Tomcat", "template": "tomcat-detect", "cpe": "apache:tomcat",
                                         "part": "a", "version": "9.0.31"}]
    assert got[("2001:db8::1", 80)][0]["cpe"] == "joomla:joomla\\!"


def test_tech_version_only_from_version_extractors():
    assert tools.tech_version({"extracted-results": ["10.4.2"]}) == "10.4.2"
    assert tools.tech_version({"extractor-name": "build-version", "extracted-results": ["2.4.58-1"]}) == "2.4.58-1"
    assert tools.tech_version({"extractor-name": "token", "extracted-results": ["1.2.3"]}) == ""
    assert tools.tech_version({"extracted-results": ["192.0.2.1", "1.2.3"]}) == "1.2.3"
    assert tools.tech_version({"extracted-results": ["latest", "<script>"]}) == ""


def test_nuclei_tech_args(tmp_path):
    tpl = Path("/tpl")
    first = tools.nuclei_tech_args(tmp_path / "t", tmp_path / "o", "www.example.invalid", tpl, wordpress=False)
    assert first[first.index("-t") + 1] == "/tpl/http/technologies"
    assert "/tpl/http/technologies/wordpress/plugins" in first and "-dr" in first and "-ni" in first
    assert first[first.index("-severity") + 1] == "info" and "Host: www.example.invalid" in first
    second = tools.nuclei_tech_args(tmp_path / "t", tmp_path / "o", None, tpl, wordpress=True)
    assert second[second.index("-t") + 1] == "/tpl/http/technologies/wordpress/plugins" and "-H" not in second
    # без каталога шаблонов nuclei отказывает шаблонам в helpers/ (версии плагинов WordPress)
    assert tools.nuclei_env(tpl) == {"NUCLEI_TEMPLATES_DIR": "/tpl"}


async def test_nuclei_tech_second_pass_only_for_wordpress(tmp_path, monkeypatch):
    calls = []

    async def fake_run(argv, limit_s, cwd, env=None):
        calls.append((argv, env))
        out = Path(argv[argv.index("-o") + 1])
        targets = Path(argv[argv.index("-l") + 1]).read_text().split()
        if "/wordpress/plugins" in argv[argv.index("-t") + 1]:
            assert targets == ["http://192.0.2.10:8080"]
            out.write_text("\n".join(lines(WP_PLUGIN)))
        else:
            out.write_text("\n".join(lines(WP_CORE, TOMCAT)))
        return 0, ""

    monkeypatch.setattr(tools, "run", fake_run)
    monkeypatch.setattr(tools, "templates", lambda: (Path("/tpl"), "1"))
    got = await tools.nuclei_tech(["http://192.0.2.10:8080", "https://192.0.2.10:443"], tmp_path, None, 60)
    assert len(calls) == 2 and all(env == {"NUCLEI_TEMPLATES_DIR": "/tpl"} for _, env in calls)
    assert {x.get("slug") or x.get("cpe") for x in got[("192.0.2.10", 8080)]} == {"wordpress:wordpress",
                                                                                   "contact-form-7"}
    # без WordPress второго прохода нет
    calls.clear()
    got = await tools.nuclei_tech(["https://192.0.2.10:443"], tmp_path, None, 60)
    assert len(calls) == 1 and got[("192.0.2.10", 443)][0]["cpe"] == "apache:tomcat"
    assert await tools.nuclei_tech([], tmp_path, None, 60) == {}


async def test_nuclei_panels_feed_tech(tmp_path, monkeypatch):
    async def fake_run(argv, limit_s, cwd, env=None):
        Path(argv[argv.index("-o") + 1]).write_text("\n".join(lines({**TOMCAT, "template-id": "tomcat-panel"})))
        return 0, ""

    monkeypatch.setattr(tools, "run", fake_run)
    monkeypatch.setattr(tools, "templates", lambda: (Path("/tpl"), "1"))
    tech: dict = {}
    found = await tools.nuclei_panels(["https://192.0.2.10:443"], tmp_path, None, 60, tech)
    assert found[0]["rule_id"] == "panel.tomcat-panel"
    assert tech[("192.0.2.10", 443)][0]["version"] == "9.0.31"


def test_attach_tech():
    result = {"hosts": [{"ip": "192.0.2.10", "open_ports": [{"port": 8080}, {"port": 22}]}]}
    a = {"cpe": "wordpress:wordpress", "name": "WP"}
    tech = {("192.0.2.10", 8080): [a, {**a, "version": "5.8"}, {**a, "version": "5.8"}, {**a, "version": "6.0"},
                                   {"wp": "plugin", "slug": "akismet", "name": "Akismet"},
                                   {"cpe": "x:y", "name": "Y"}]}
    external.attach_tech(result, tech)
    rows = result["hosts"][0]["open_ports"][0]["tech"]
    # без версии - только если версий нет; с версией - первыми; дубль версии - одна запись
    assert [(x.get("cpe") or x.get("slug"), x.get("version")) for x in rows] == [
        ("wordpress:wordpress", "5.8"), ("wordpress:wordpress", "6.0"), ("akismet", None), ("x:y", None)]
    assert "tech" not in result["hosts"][0]["open_ports"][1]
