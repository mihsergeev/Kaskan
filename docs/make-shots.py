"""Пересобрать скриншоты README одной командой.

Поднимает одноразовую панель (docker compose -p kaskan-shots: PostgreSQL в tmpfs, backend, frontend из
этого дерева), наполняет ее демо-данными (docs/demo-seed.py), снимает кадры headless-браузером и все
за собой убирает: контейнеры, тома, сети и образы kaskan-shots-*. Реальная панель и реальный фронтенд,
меняется только содержимое базы. Данные вымышлены (адреса RFC 5737/3849, домены example.*).

    pip install playwright pillow  # браузер - установленный Chrome или: python -m playwright install chromium
    python docs/make-shots.py                 # en и ru, все кадры -> docs/img и docs/img/ru
    python docs/make-shots.py --lang en --only overview,findings

Нужны Docker с Compose v2.24+ и Python 3.11+. Пароль демо-администратора создается на каждый запуск
и никуда не выводится.

Панель и браузер можно разнести по машинам (Docker на одном сервере, браузер на рабочей машине):
шаги up, shoot и down - отдельные команды. Общий пароль тогда задает вызывающий в KASKAN_SHOTS_PASSWORD,
docker-команду - KASKAN_SHOTS_DOCKER (например, "sudo -n -E docker"), адрес панели для браузера - --url.

    python docs/make-shots.py up --lang en              # на сервере с Docker
    python docs/make-shots.py shoot --lang en --url http://127.0.0.1:18150
    python docs/make-shots.py down --rmi                # на сервере с Docker
"""

import argparse
import os
import secrets
import shlex
import struct
import subprocess
import sys
import time
import urllib.request
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "img"
PROJECT = "kaskan-shots"
BIND = os.environ.get("KASKAN_SHOTS_BIND", "127.0.0.1:18150")
DOCKER = shlex.split(os.environ.get("KASKAN_SHOTS_DOCKER", "docker"))
WIDTH = 1440

# name - файл, url - адрес в панели (asset:<имя> заменяется на id объекта), h - потолок высоты кадра
# (реальная высота - по нижней границе содержимого), click - подпись кнопки, которую нажать перед кадром,
# row - открыть первую строку таблицы с именем объекта (карточка скана), theme - тема (по умолчанию темная).
SHOTS = [
    {"name": "overview", "url": "#/", "h": 1500},
    {"name": "assets", "url": "#/assets", "h": 1100},
    {"name": "server", "url": "#/assets/asset:web-01", "h": 1500},
    {"name": "server-tasks", "url": "#/assets/asset:api-01/tasks", "h": 1500},
    {"name": "server-packages", "url": "#/assets/asset:db-01/packages", "h": 1200},
    {"name": "server-hardening", "url": "#/assets/asset:api-01/hardening", "h": 1300},
    {"name": "containers", "url": "#/assets/asset:api-01/containers", "h": 1200},
    {"name": "windows", "url": "#/assets/asset:win-app-01", "h": 1400},
    {"name": "site", "url": "#/assets/asset:shop", "h": 1400},
    {"name": "cluster", "url": "#/assets/asset:k8s-prod/cluster", "h": 1300},
    {"name": "findings", "url": "#/findings", "h": 1200},
    {"name": "vulns", "url": "#/vulns", "h": 1200},
    {"name": "scan", "url": "#/scans", "h": 1300, "row": "shop"},
    {"name": "alerts", "url": "#/alerts", "h": 1100},
    {"name": "reports", "url": "#/reports", "h": 1400},
    {"name": "settings-notify", "url": "#/settings/notify", "h": 1100},
    {"name": "overview-light", "url": "#/", "h": 1500, "theme": "light"},
]
NAMES = {"web-01": "web-01", "api-01": "api-01", "db-01": "db-01", "win-app-01": "win-app-01",
         "k8s-prod": "k8s-prod", "vpn-01": "vpn-01", "shop": ("Online store", "Интернет-магазин")}


def compose_env(password: str) -> dict:
    # секреты одноразовой панели: живут только в окружении docker compose на время запуска
    return {**os.environ, "KASKAN_VERSION": "shots", "KASKAN_ADMIN_USER": "admin", "KASKAN_ADMIN_PASSWORD": password,
            "KASKAN_DB_PASSWORD": secrets.token_hex(16), "KASKAN_SCANNER_TOKEN": secrets.token_hex(32),
            "KASKAN_SECRET_KEY": secrets.token_hex(32), "KASKAN_BRIDGE_PREFIX": "kshot", "KASKAN_SHOTS_BIND": BIND,
            # роли сервисов в базе: без паролей «Система» предупреждала бы об учетке владельца
            **{f"KASKAN_DB_PASSWORD_{svc}": secrets.token_hex(16) for svc in ("FEEDS", "MATCHER", "NOTIFIER")},
            "COMPOSE_PROJECT_NAME": PROJECT}


def compose(args: list[str], env: dict, **kw) -> subprocess.CompletedProcess:
    cmd = [*DOCKER, "compose", "-p", PROJECT, "-f", str(ROOT / "compose.yml"),
           "-f", str(ROOT / "docs" / "compose.shots.yml"), *args]
    # команда из констант скрипта и KASKAN_SHOTS_DOCKER того, кто его запускает
    return subprocess.run(cmd, cwd=ROOT, env=env, check=kw.pop("check", True), **kw)  # noqa: S603


def password() -> str:
    return os.environ.get("KASKAN_SHOTS_PASSWORD") or secrets.token_urlsafe(24)


def wait_http(url: str, timeout: int = 180) -> None:
    for _ in range(timeout):
        try:
            with urllib.request.urlopen(url + "/api/health", timeout=3) as r:  # noqa: S310 - адрес из --url
                if r.status == 200:
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit(f"панель не ответила: {url}")


def up(lang: str, pw: str) -> None:
    env = compose_env(pw)
    compose(["build", "db", "backend", "frontend"], env)
    # прошлый запуск, оборванный на полпути: начинаем с чистой базы
    compose(["down", "-v", "--remove-orphans"], env)
    compose(["up", "-d", "--wait", "db", "backend", "frontend"], env)
    wait_http(f"http://{BIND}")
    compose(["exec", "-T", "backend", "python", "/demo/demo-seed.py", "seed", lang], env)


def down(rmi: bool) -> None:
    args = ["down", "-v", "--remove-orphans"] + (["--rmi", "all"] if rmi else [])
    compose(args, compose_env("x"), check=False)


# ---------------------------------------------------------------- съемка
def _optimize_png(path: Path) -> None:
    """Пережимает PNG. С Pillow - палитра из 256 цветов с дизерингом, как pngquant (кадр интерфейса
    втрое меньше, на глаз не отличается); без него - без потерь, zlib уровня 9 вместо быстрого сжатия
    браузера. Без внешних утилит."""
    try:
        from PIL import Image

        img = Image.open(path).convert("RGB")
        img.quantize(colors=256, method=Image.Quantize.MEDIANCUT,
                     dither=Image.Dither.FLOYDSTEINBERG).save(path, optimize=True)
        return
    except ImportError:
        pass
    data = path.read_bytes()
    out, pos, idat = [data[:8]], 8, b""
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IDAT":
            idat += body
            continue
        if kind == b"IEND" and idat:
            raw = zlib.compress(zlib.decompress(idat), 9)
            out.append(struct.pack(">I", len(raw)) + b"IDAT" + raw + struct.pack(">I", zlib.crc32(b"IDAT" + raw)))
        out.append(data[pos - 12 - length:pos])
    path.write_bytes(b"".join(out))


def shoot(lang: str, url: str, pw: str, only: list[str], scale: float) -> None:
    from playwright.sync_api import sync_playwright

    out = OUT if lang == "en" else OUT / "ru"
    out.mkdir(parents=True, exist_ok=True)
    wait_http(url)
    with sync_playwright() as p:
        chrome = os.environ.get("PW_CHROME")
        try:
            browser = p.chromium.launch(executable_path=chrome) if chrome else p.chromium.launch(channel="chrome")
        except Exception:  # noqa: BLE001 - нет Chrome: браузер Playwright
            browser = p.chromium.launch()
        for shot in SHOTS:
            if only and shot["name"] not in only:
                continue
            theme = shot.get("theme", "dark")
            ctx = browser.new_context(viewport={"width": WIDTH, "height": shot["h"]}, device_scale_factor=scale,
                                      locale="ru-RU" if lang == "ru" else "en-US", timezone_id="UTC",
                                      color_scheme=theme, reduced_motion="reduce",
                                      bypass_csp=True)  # CSP панели запрещает встроенный стиль съемки
            # язык и тема - в localStorage до первого рендера: кадр не ловит перерисовку после смены языка
            ctx.add_init_script(f"localStorage.setItem('kaskan_lang', '{lang}');"
                                f"localStorage.setItem('kaskan_theme', '{theme}');")
            r = ctx.request.post(f"{url}/api/auth/login", headers={"x-kaskan-request": "1"},
                                 data={"username": "admin", "password": pw, "otp": None})
            if not r.ok:
                raise SystemExit(f"вход в демо-панель не удался: {r.status}")
            ids = {}
            assets = ctx.request.get(f"{url}/api/assets", headers={"x-kaskan-request": "1"}).json()
            for a in assets:
                ids[a["name"]] = a["id"]
            target = shot["url"]
            for key, name in NAMES.items():
                label = name[1 if lang == "ru" else 0] if isinstance(name, tuple) else name
                if f"asset:{key}" in target and label in ids:
                    target = target.replace(f"asset:{key}", str(ids[label]))
            page = ctx.new_page()
            page.goto(f"{url}/{target}", wait_until="networkidle")
            page.add_style_tag(content="*,*::before,*::after{animation:none!important;transition:none!important;"
                                       "caret-color:transparent!important}")
            if shot.get("click"):
                page.get_by_role("button", name=shot["click"][lang]).first.click(timeout=5000)
            if shot.get("row"):
                name = NAMES[shot["row"]]
                label = name[1 if lang == "ru" else 0] if isinstance(name, tuple) else name
                page.locator("tbody tr", has_text=label).first.locator("td").first.click(timeout=5000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)  # графики дорисовываются после данных
            bottom = page.evaluate("""() => {
                let max = 0
                for (const el of document.querySelectorAll('body *')) {
                  const r = el.getBoundingClientRect()
                  if (r.width > 8 && r.height > 8 && r.bottom > max) max = r.bottom
                }
                return Math.ceil(max)
            }""")
            file = out / f"{shot['name']}.png"
            page.screenshot(path=str(file), clip={"x": 0, "y": 0, "width": WIDTH,
                                                  "height": min(bottom + 24, shot["h"])})
            _optimize_png(file)
            print(f"  {file.relative_to(ROOT).as_posix()} {file.stat().st_size // 1024} KiB")
            ctx.close()
        browser.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("step", nargs="?", default="all", choices=["all", "up", "shoot", "down"])
    ap.add_argument("--lang", default="both", choices=["en", "ru", "both"])
    ap.add_argument("--only", default="", help="имена кадров через запятую")
    ap.add_argument("--url", default=f"http://{BIND}", help="адрес демо-панели для браузера (shoot)")
    ap.add_argument("--scale", type=float, default=1.5, help="плотность пикселей кадра")
    ap.add_argument("--rmi", action="store_true", help="down: удалить и образы kaskan-shots-*")
    args = ap.parse_args()
    langs = ["en", "ru"] if args.lang == "both" else [args.lang]
    only = [s.strip() for s in args.only.split(",") if s.strip()]
    pw = password()
    if args.step == "up":
        if len(langs) != 1:
            raise SystemExit("up: укажите --lang en или ru")
        up(langs[0], pw)
    elif args.step == "shoot":
        if not os.environ.get("KASKAN_SHOTS_PASSWORD"):
            raise SystemExit("shoot: задайте KASKAN_SHOTS_PASSWORD (тот же, что у up)")
        for lang in langs:
            shoot(lang, args.url, pw, only, args.scale)
    elif args.step == "down":
        down(args.rmi)
    else:
        try:
            for lang in langs:
                print(f"[{lang}] панель и демо-данные...", flush=True)
                up(lang, pw)
                print(f"[{lang}] кадры...", flush=True)
                shoot(lang, f"http://{BIND}", pw, only, args.scale)
        finally:
            down(rmi=True)
        print("готово:", OUT)


if __name__ == "__main__":
    sys.exit(main())
