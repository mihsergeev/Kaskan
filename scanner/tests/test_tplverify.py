"""Шаблоны nuclei из общего тома (пишет feeds): сканер берет их только в режиме latest и только сверенными с
релизом (tplverify). Сеть не нужна: GitHub подменяется MockTransport, архив релиза синтетический."""

import asyncio
import hashlib
import io
import json
import logging
import os
import tarfile
from pathlib import Path

import httpx
import pytest

from kaskan_scanner import tools, tplverify

VERSION = "10.9.1"
FILES = {"http/cves/2026/CVE-2026-0001.yaml": "id: CVE-2026-0001\n", "http/technologies/x.yaml": "id: x\n",
         "network/y.yaml": "id: y\n", "README.md": "templates\n"}


def archive(files: dict[str, str] = FILES) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"nuclei-templates-{VERSION}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def volume(root: Path, files: dict[str, str] = FILES) -> Path:
    path = root / f"templates-{VERSION}"
    for rel, text in files.items():
        (path / rel).parent.mkdir(parents=True, exist_ok=True)
        (path / rel).write_bytes(text.encode())
    (root / "current").write_text(VERSION)
    return path


def github(data: bytes, *, listed: str | None = None, redirect: str = "https://codeload.github.com/a.tgz",
           seen: list | None = None) -> httpx.AsyncClient:
    digest = listed or hashlib.sha256(data).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(str(request.url))
        url = str(request.url)
        if url == tplverify.RELEASE_API.format(version=VERSION):
            return httpx.Response(200, json={"assets": [{"name": f"nuclei-templates_{VERSION}_checksums.txt",
                                                          "browser_download_url": "https://github.com/sums.txt"}]})
        if url == "https://github.com/sums.txt":
            return httpx.Response(200, text=f"{'0' * 64}  other.zip\n{digest}  nuclei-templates-{VERSION}.tar.gz\n")
        if url == tplverify.ARCHIVE_URL.format(version=VERSION):
            return httpx.Response(302, headers={"location": redirect})
        if url == "https://codeload.github.com/a.tgz":
            return httpx.Response(200, content=data)
        return httpx.Response(404)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.setattr(tplverify, "_verified", {})
    monkeypatch.setattr(tplverify, "_failed", {})


def test_pinned_mode_uses_builtin_templates_only(tmp_path, monkeypatch):
    """pinned (по умолчанию): том не используется, даже если в нем есть каталог и он «сверен»."""
    path = volume(tmp_path)
    monkeypatch.setattr(tools, "SHARED_TEMPLATES", tmp_path)
    monkeypatch.setattr(tplverify, "SOURCE", "pinned")
    tplverify._verified[str(path)] = tplverify.signature(path)
    assert tools.templates() == (tools.BUILTIN_TEMPLATES, "builtin")


async def test_latest_mode_uses_volume_only_after_own_check(tmp_path, monkeypatch, caplog):
    path = volume(tmp_path)
    monkeypatch.setattr(tools, "SHARED_TEMPLATES", tmp_path)
    monkeypatch.setattr(tplverify, "SOURCE", "latest")
    assert tools.templates() == (tools.BUILTIN_TEMPLATES, "builtin")  # еще не сверен
    seen: list[str] = []
    assert await tplverify.refresh(tmp_path, github(archive(), seen=seen)) == ""
    assert tools.templates() == (path, VERSION)
    assert all(httpx.URL(u).host in tplverify.ALLOWED_HOSTS for u in seen)
    # файл подменили после сверки (mtime вернули прежним) - снова встроенные
    target = path / "http/cves/2026/CVE-2026-0001.yaml"
    st = target.stat()
    await asyncio.sleep(0.01)
    target.write_text("id: CVE-2026-0001\nhttp:\n  - method: DELETE\n")
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert tools.templates() == (tools.BUILTIN_TEMPLATES, "builtin")


@pytest.mark.parametrize("change", ["modified", "extra", "link"])
async def test_volume_differing_from_release_is_refused(tmp_path, monkeypatch, caplog, change):
    path = volume(tmp_path)
    if change == "modified":
        (path / "http/technologies/x.yaml").write_text("id: x\nhttp:\n  - method: POST\n")
    elif change == "extra":
        (path / "http/cves/2026/evil.yaml").write_text("id: evil\n")
    else:
        (path / "http/cves/link.yaml").symlink_to("/etc/passwd")
    monkeypatch.setattr(tools, "SHARED_TEMPLATES", tmp_path)
    monkeypatch.setattr(tplverify, "SOURCE", "latest")
    caplog.set_level(logging.INFO, logger="kaskan.scanner")
    reason = await tplverify.refresh(tmp_path, github(archive()))
    assert reason and tools.templates() == (tools.BUILTIN_TEMPLATES, "builtin")
    errors = [r for r in caplog.records if r.levelname == "ERROR"]
    assert errors and getattr(errors[0], "panel_action", "") == tplverify.ACTION
    # повторная сверка того же неизменного каталога не качает архив снова
    seen: list[str] = []
    assert await tplverify.refresh(tmp_path, github(archive(), seen=seen)) == "already refused" and seen == []


async def test_reference_checks_archive_hash_and_hosts(tmp_path):
    volume(tmp_path)
    path = tmp_path / f"templates-{VERSION}"
    assert "checksum mismatch" in await tplverify.verify(path, VERSION, github(archive(), listed="1" * 64))
    assert "unexpected host" in await tplverify.verify(path, VERSION,
                                                       github(archive(), redirect="https://mirror.example.invalid/a"))
    assert not tplverify.verified(path)
    assert await tplverify.verify(path, VERSION, github(archive())) == ""
    assert tplverify.verified(path)


def test_manifest_and_check_dir(tmp_path):
    manifest = tplverify.manifest_from_tar(archive())
    assert manifest["README.md"] == hashlib.sha256(b"templates\n").hexdigest() and len(manifest) == len(FILES)
    path = volume(tmp_path)
    assert tplverify.check_dir(path, manifest) == ""
    (path / "network/y.yaml").unlink()  # файла нет - не опасно, шаблонов просто меньше
    assert tplverify.check_dir(path, manifest) == ""
    (path / "new.yaml").write_text("id: new\n")
    assert tplverify.check_dir(path, manifest).startswith("file not in the release")
    assert tools.templates  # модуль импортируется вместе с tools
    assert json.loads(json.dumps(manifest)) == manifest
