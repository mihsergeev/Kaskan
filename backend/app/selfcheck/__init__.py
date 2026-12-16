"""Самопроверка: панель проверяет сама себя как объект «Kaskan (эта панель)».

Системный объект (assets.system = panel) - сервер с особой целью, которую нельзя
просканировать. Его создает бэкенд; удалить его, сменить адрес, подключить к нему коллектор
или запустить скан нельзя (app/api/assets.py, app/jobs.py, app/api/collector.py).

Компоненты панели описаны SBOM (app/selfcheck/sources.py): образы backend (он же feeds,
matcher, notifier), frontend (nginx и npm-зависимости интерфейса), scanner, db и сборки
коллектора. Бэкенд кладет их в снимок вида self объекта панели - по строке image_sboms на
компонент, как образы контейнеров сервера. Дальше работает обычный matcher: Grype и Trivy,
кэш по id образа (SHA-256 SBOM), пересопоставление после обновления баз Trivy и Grype и по
новой версии своей базы OSV, обычные находки и задачи «обновить Kaskan».

Нагрузка: бэкенд собирает SBOM при старте и раз в сутки (раз в час, пока какого-то нет), новый
снимок пишется, только когда набор SBOM изменился. Без изменений matcher объект не трогает.
SBOM, который источник перестал отдавать, не теряется: остается прошлый, с пометкой об ошибке.

Сервер, на котором стоит панель, - обычный объект-сервер с коллектором (POST /api/selfcheck/host),
а ее публичный адрес - обычный объект-сайт (POST /api/selfcheck/site). Оба создаются без
разрешения активных проверок: сканировать себя панель начнет, только когда админ разрешит.
"""

from dataclasses import dataclass

SYSTEM = "panel"
NAME = "Kaskan"
# Цель системного объекта: зарезервированное имя (RFC 2606), его нельзя просканировать,
# и с ним не совпадет настоящий сервер
TARGET = "kaskan-panel.invalid"
MODE = "self"  # вид снимка (host_snapshots.mode)
IMAGE_PREFIX = "Kaskan/"  # имя «образа» компонента: заглавная буква не встречается в ссылках Docker
LOCK = 7303  # advisory lock на запись снимка панели
HOST_KEY = "selfcheck_host_asset"
SITE_KEY = "selfcheck_site_asset"


@dataclass(frozen=True)
class Spec:
    name: str
    services: tuple[str, ...]  # сервисы compose, которые работают из этого компонента
    source: str  # build - запечен в образ бэкенда, fetch - у nginx, push - присылает сканер, db, runtime


SPECS = (
    Spec("backend", ("backend", "feeds", "matcher", "notifier"), "build"),
    Spec("frontend", ("frontend",), "fetch"),
    Spec("frontend-npm", ("frontend",), "fetch"),
    Spec("scanner", ("scanner",), "push"),
    Spec("db", ("db",), "db"),
    Spec("collector", ("kaskan-agent",), "runtime"),
)
BY_NAME = {s.name: s for s in SPECS}


def image_name(component: str) -> str:
    return IMAGE_PREFIX + component


def is_panel_image(image: str) -> bool:
    return image.startswith(IMAGE_PREFIX)


# ---------------------------------------------------------------- как объект панели видит человек
# Цель объекта панели (TARGET) служебная: ее не показывают ни в интерфейсе, ни в отчетах,
# выгрузках, поиске и журнале. Везде, где выводится цель или вид объекта, - эти функции.
KIND = "panel"  # вид объекта для подписей: «панель», а не «сервер»


def is_panel(asset) -> bool:
    return getattr(asset, "system", "") == SYSTEM


def kind_of(asset) -> str:
    """host | site | network | cluster, у объекта панели - panel."""
    return KIND if is_panel(asset) else asset.kind


def display_target(asset, lang: str = "") -> str:
    """Цель объекта для людей. У панели - «Компоненты панели Kaskan 1.0.0» (без lang - «Kaskan 1.0.0»)."""
    if not is_panel(asset):
        return asset.target
    from app.config import VERSION

    if lang == "ru":
        return f"Компоненты панели Kaskan {VERSION}"
    if lang == "en":
        return f"Kaskan {VERSION} panel components"
    return f"Kaskan {VERSION}"


def audit_target(asset) -> str:
    """Объект в журнале действий: вид:цель, у панели - panel:Kaskan."""
    return f"{KIND}:{NAME}" if is_panel(asset) else f"{asset.kind}:{asset.target}"
