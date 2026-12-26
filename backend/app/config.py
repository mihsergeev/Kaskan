from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

# Версия панели и агента (сборки агента делаются с ней же, -X main.version). Меняется только
# выпуском: ops/release.py ставит ее разом здесь, в backend/ и scanner/pyproject.toml,
# frontend/package.json и package-lock.json, KASKAN_VERSION в .env.example и в CHANGELOG.md,
# ops/check-consistency.py сверяет все места в CI. Исправления между выпусками - пересборки
# той же версии: их отличает номер сборки (/api/health, поле build).
VERSION = "1.1.3"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="KASKAN_", env_file=".env", extra="ignore")

    app_name: str = "Kaskan"
    version: str = VERSION
    debug: bool = False

    # Только PostgreSQL: панель держит на нем очередь задач, блокировки и
    # базу уязвимостей, поэтому второго движка для тестов нет.
    db_url: str = "postgresql+asyncpg://kaskan:kaskan@localhost:5432/kaskan"
    # Пароли ролей сервисов (app/dbroles.py). Бэкенд создает роли и выдает им права при
    # старте; пустой пароль - роль без входа, сервис ходит в базу учеткой владельца.
    db_password_feeds: str = ""
    db_password_matcher: str = ""
    db_password_notifier: str = ""
    # Пароль роли бэкенда kaskan_app (app/dbsetup.py). Нужен разовому шагу db-setup, который создает роль и
    # передает ей объекты базы; сам бэкенд получает его в адресе KASKAN_DB_URL.
    db_password_app: str = ""

    # Сессия: абсолютный срок от входа и срок простоя. Кука httpOnly, токен в
    # базе хранится только хэшем, выход и смена пароля отзывают сессии сразу.
    session_ttl_hours: int = 12
    session_idle_minutes: int = 120

    # Сколько своих прокси стоит перед бэкендом (caddy -> nginx фронта = 2).
    # По ним справа налево берется адрес клиента из X-Forwarded-For. Все, что
    # левее, прислал сам клиент. 0 = заголовок не смотреть.
    trusted_proxy_hops: int = 1
    # Чьему X-Forwarded-For верить: имена и адреса (подсети) своих прокси перед бэкендом через
    # запятую, плюс loopback. По умолчанию nginx фронтенда - сервис frontend compose (app/clientip.py).
    trusted_proxies: str = "frontend"

    # Публичный адрес панели. По схеме решаем, ставить ли кукам флаг Secure.
    panel_url: str = ""
    # С каких адресов сканер выходит в интернет (через запятую). Пусто - адреса имени из
    # panel_url. Если адрес в белом списке фаервола сервера, скан этого порта помечается
    # неточным (app/scan_egress.py).
    scan_egress: str = ""

    # Токен внутреннего API сканера (не короче 32 символов). Пустой - сканер
    # не может забирать задачи, очередь просто копится.
    scanner_token: str = ""
    # С каких адресов принимать внутренний API сканера (/internal): имена и адреса (подсети) через запятую,
    # плюс loopback. По умолчанию сервис scanner compose; any - любой адрес (тогда защищает только токен).
    scanner_ips: str = "scanner"
    # Как часто планировщик и сторож проверяют очередь, секунд.
    maintenance_interval: int = 15

    # --- источники уязвимостей (сервис feeds) ---
    # Ключ NVD API необязателен: без него загрузка медленнее (5 запросов за 30 с).
    nvd_api_key: str = ""
    feeds_osv_ecosystems: str = "Debian,Ubuntu,Alpine,PyPI,npm,Go"
    feeds_workdir: str = "/work"
    nuclei_dir: str = "/nuclei"
    # pinned - закрепленная в коде версия шаблонов с хэшем, latest - последний релиз
    nuclei_templates: Literal["pinned", "latest"] = "pinned"
    # базы Trivy и Grype (feeds качает, matcher читает)
    vulndb_dir: str = "/vulndb"
    # прокси Go-модулей: тег выпуска по ревизии основного модуля бинарника (app/go_tags.py).
    # Спрашиваются только публичные модули с бюллетенями; off - не спрашивать
    goproxy: str = "https://proxy.golang.org"

    # --- коллектор (этап 4) ---
    # Каталог подписанных сборок kaskan-agent (manifest.txt, manifest.sig,
    # kaskan-agent-linux-*.gz), монтируется только на чтение.
    collector_dist: str = "/collector"
    # Открытый ключ подписи сборок (ed25519, 32 байта в base64). Без него
    # панель не раздает коллектор: проверять подпись было бы нечем.
    collector_pubkey: str = ""
    # Как часто агент спрашивает панель «пора ли собирать», секунд.
    collector_poll_seconds: int = 300
    # Сколько живет одноразовый токен установки, минут.
    collector_enroll_minutes: int = 60
    # С каких адресов коллектор может регистрироваться, слать отчеты и опрашивать
    # панель. any - с любых (токен все равно нужен); auto - только с адресов,
    # записанных в подключении (при создании это адрес сервера), и из
    # agent_allow_ips. auto нужен, когда сама панель закрыта списком адресов,
    # а пути коллектора прокси пропускает всем (compose.caddy.yml).
    collector_ips: Literal["any", "auto"] = "any"
    # Адреса и подсети, которым пути коллектора открыты всегда (через запятую).
    agent_allow_ips: str = ""

    # --- бэкапы базы (делает ops/backup.sh на хосте) ---
    # Каталог бэкапов, смонтированный только на чтение: статус и список файлов.
    backup_dir: str = "/backups"
    # Через сколько часов без удачного бэкапа поднимать тревогу.
    backup_max_age_hours: int = 48

    # --- самопроверка (app/selfcheck) ---
    # Объект «эта панель» и сбор SBOM своих компонентов: при старте и раз в сутки.
    # 0 - выключено (тесты включают ее сами).
    selfcheck: bool = True
    # SBOM, запеченные в образ бэкенда при сборке (backend/Dockerfile)
    sbom_dir: str = "/usr/share/kaskan/sbom"
    # SBOM фронтенда: nginx отдает их на внутреннем порту, который не публикуется
    frontend_sbom_url: str = "http://frontend:8081/sbom"

    # Начальный администратор. Пароль из окружения нужен только при первом
    # старте, дальше меняется в интерфейсе и из .env не пересинхронизируется.
    admin_user: str = "admin"
    admin_password: str = ""
    # Аварийный сброс: 1 сбрасывает пароль и 2FA администратора на старте.
    admin_password_reset: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
