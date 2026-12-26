# Kaskan

Панель для поиска уязвимостей в своих сайтах и серверах, пока ими не
воспользовался кто-то другой. Ставится у себя. [English](README.md).

> **Статус: стабильные выпуски.** Выпуски и их изменения - в [CHANGELOG.md](CHANGELOG.md) и на
> странице релизов GitHub.

**[Справка для пользователя](docs/guide.ru.md)**: что делает каждый раздел панели и как им
пользоваться. Та же справка встроена в панель (меню шестеренки, «Справка», и «?» рядом с
заголовком каждой страницы).

![Обзор](docs/img/ru/overview.png)

## Что умеет

- **Объекты.** Сайты, хосты, сети и кластеры Kubernetes с группами,
  владельцами и критичностью. Добавили объект - проверяете: объекты администратора
  разрешены для активных проверок сразу, объекты оператора ждут решения
  администратора, внутренняя сеть - только по явной галочке «это моя внутренняя
  сеть». Loopback, link-local и адреса метаданных облака не трогаются никогда.
- **Внешний скан.** DNS, порты (в глубоком профиле - все 65535), продукт и версия
  каждой открытой службы с поиском CVE, TLS (testssl.sh), заголовки и утечки HTTP, Nuclei
  без навязчивых шаблонов, настройки SSH (ssh-audit). Профили: пассивный,
  стандартный и глубокий. Есть расписания и окно времени для глубокого скана.
- **Внутри серверов.** Подписанный коллектор только для чтения (`kaskan-agent`)
  собирает пакеты, службы, пользователей, SSH, Docker и данные для проверок
  защищенности. Работает через SSH-учетку с forced command, агентом или разовым
  запуском. Он ничего не меняет и команд не принимает.
- **Уязвимости.** Локальная база (CVE List, NVD, OSV, KEV, EPSS, публичные
  эксплойты) обновляется в фоне. Пакеты серверов и образов сопоставляются тремя
  движками (свое сопоставление по OSV, Grype, Trivy). Каждой уязвимости
  назначается приоритет P1-P4 и срок, а раздел «Что обновить» показывает целевые
  версии.
- **Docker и Kubernetes.** Риски демона и контейнеров, SBOM образов, проверки
  кластера через сгенерированную роль API только на чтение.
- **Защищенность.** 110 проверок в духе CIS дают балл, оценку A-E и историю. По
  каждой непройденной проверке есть объяснение и способ исправить. Отклонения
  можно принять с указанием причины.
- **Мониторинг.** Новые находки, открытые порты, уязвимости пакетов, падение
  защищенности, радар CVE, новые поддомены и сроки доменов. Оповещения уходят в
  Telegram, на почту или webhook, сразу или сводкой за сутки.
- **Отчеты и CI.** Офлайн-отчеты в HTML, выгрузки CSV/JSON/SARIF, токены API с
  узкими правами и проверка сборки в CI, которая останавливает выкатку с
  уязвимостями P1/P2 в SBOM.

## Скриншоты

<table>
<tr>
<td width="50%"><a href="docs/img/ru/assets.png"><img src="docs/img/ru/assets.png" alt="Объекты"></a><br><sub>Объекты: серверы, сайты, сети и кластеры с группами</sub></td>
<td width="50%"><a href="docs/img/ru/server.png"><img src="docs/img/ru/server.png" alt="Карточка сервера"></a><br><sub>Карточка сервера: что сделать в первую очередь и что видно из интернета</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/server-tasks.png"><img src="docs/img/ru/server-tasks.png" alt="Задачи"></a><br><sub>Задачи: одно действие на исправление, с приоритетом и сроком</sub></td>
<td width="50%"><a href="docs/img/ru/server-packages.png"><img src="docs/img/ru/server-packages.png" alt="Пакеты"></a><br><sub>Уязвимости пакетов с готовой командой обновления</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/server-hardening.png"><img src="docs/img/ru/server-hardening.png" alt="Защищенность"></a><br><sub>Проверки защищенности: SSH, учетки, ядро, Docker</sub></td>
<td width="50%"><a href="docs/img/ru/containers.png"><img src="docs/img/ru/containers.png" alt="Контейнеры"></a><br><sub>Контейнеры и SBOM образов: privileged, docker.sock, сеть хоста</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/windows.png"><img src="docs/img/ru/windows.png" alt="Сервер Windows"></a><br><sub>Windows Server: обновления Microsoft, RDP, фаервол</sub></td>
<td width="50%"><a href="docs/img/ru/site.png"><img src="docs/img/ru/site.png" alt="Сайт"></a><br><sub>Сайт: заголовки, TLS, открытые файлы, сервер, на котором он работает</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/cluster.png"><img src="docs/img/ru/cluster.png" alt="Kubernetes"></a><br><sub>Кластер Kubernetes: поды, RBAC и узлы, только чтение</sub></td>
<td width="50%"><a href="docs/img/ru/findings.png"><img src="docs/img/ru/findings.png" alt="Находки"></a><br><sub>Находки по всем объектам по критичности</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/vulns.png"><img src="docs/img/ru/vulns.png" alt="Уязвимости"></a><br><sub>Уязвимости: CVSS, CISA KEV, EPSS</sub></td>
<td width="50%"><a href="docs/img/ru/scan.png"><img src="docs/img/ru/scan.png" alt="Результат скана"></a><br><sub>Результат внешнего скана: порты, TLS, DNS, почта, имена из сертификатов</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/alerts.png"><img src="docs/img/ru/alerts.png" alt="События"></a><br><sub>События и список наблюдения CVE</sub></td>
<td width="50%"><a href="docs/img/ru/reports.png"><img src="docs/img/ru/reports.png" alt="Отчеты"></a><br><sub>Отчеты для руководства, эксплуатации и аудитора</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/ru/settings-notify.png"><img src="docs/img/ru/settings-notify.png" alt="Оповещения"></a><br><sub>Каналы оповещений: почта, Telegram, webhook</sub></td>
<td width="50%"><a href="docs/img/ru/overview-light.png"><img src="docs/img/ru/overview-light.png" alt="Светлая тема"></a><br><sub>Светлая тема</sub></td>
</tr>
</table>

## Как устроено

| Сервис | Роль | Сети |
|---|---|---|
| `frontend` | nginx с интерфейсом на React, строгий CSP, проксирует `/api` | front, app |
| `backend` | FastAPI: API, сессии, планировщик, очередь задач | app, db, scanapi, api-out |
| `scanner` | выполняет задачи: свои проверки, Nuclei, testssl.sh, ssh-audit, коллектор по SSH, API Kubernetes | scanapi, scan-out |
| `feeds` | загружает данные об уязвимостях, шаблоны Nuclei, базы Grype и Trivy | db, feeds-out |
| `matcher` | сопоставляет пакеты и SBOM из CI, без выхода в интернет | db |
| `notifier` | доставляет оповещения, пассивный мониторинг доменов | db, notify-out |
| `db` | PostgreSQL 19 | db (внутренняя) |

`db`, `scanapi` и `app` внутренние. Каждая сеть - мост с постоянным именем (`kaskan-scan`,
`kaskan-feeds`, `kaskan-notify`, `kaskan-api`, `kaskan-web` у `*-out` и `front`; `kaskan-db`,
`kaskan-sapi`, `kaskan-app` у внутренних), которому правила хоста из `ops/egress-firewall.sh`
закрывают внутренние сети и сам хост. Бэкенд ходит наружу
только для подтверждения владения, у сканера нет доступа к базе. Все постоянно работающие контейнеры
запущены не от root, без capabilities, с корневой ФС только на чтение и с пределами памяти и
числа процессов. Подробности в
[SECURITY.md](SECURITY.md).

## Быстрый старт

**Перед установкой проверьте [системные требования](docs/guide.ru.md#requirements):** 2 vCPU,
4 ГБ памяти и 30 ГБ SSD для объектов до 20, 4 vCPU, 8 ГБ и 60-80 ГБ для объектов до 100,
Linux x86_64 с Docker Engine и Compose v2. Команды ниже выполняются от root (Docker нужен root или
группа `docker`, скриптам `ops/` и правилам хоста - root); каталог установки в этом README -
`/opt/kaskan`.

```sh
git clone https://github.com/mihsergeev/Kaskan.git /opt/kaskan
cd /opt/kaskan
git checkout vX.Y.Z      # тег последнего выпуска; в его .env.example уже KASKAN_VERSION=X.Y.Z
cp .env.example .env
chmod 600 .env
# каждому секрету - свое случайное значение
for k in KASKAN_DB_PASSWORD KASKAN_DB_PASSWORD_APP KASKAN_DB_PASSWORD_FEEDS KASKAN_DB_PASSWORD_MATCHER \
         KASKAN_DB_PASSWORD_NOTIFIER KASKAN_SCANNER_TOKEN KASKAN_SECRET_KEY; do
  sed -i "s|^$k=\$|$k=$(openssl rand -hex 32)|" .env
done
editor .env              # KASKAN_ADMIN_PASSWORD: не короче 10 символов, нужен для первого старта
```

До первого запуска поставьте [правила хоста для выхода наружу](#правила-хоста-для-выхода-наружу)
(сканер проверяет их при старте), затем запустите панель:

```sh
ops/egress-firewall.sh --install
docker compose up -d
```

Панель слушает `127.0.0.1:8080`. Войдите, включите 2FA и добавьте объект. Для объектов,
добавленных администратором, активные проверки доступны сразу. Доступ к серверам, кластеры,
оповещения и токены API настраиваются в интерфейсе.

`KASKAN_SECRET_KEY` шифрует секреты, которые панель хранит в базе: свой SSH-ключ,
токены кластеров, учетные данные каналов оповещений и секреты 2FA. Храните ключ
отдельно от резервных копий базы. Копия без ключа эти секреты не раскрывает, но
без ключа их и не восстановить.

На машине с 4 ГБ уменьшите пределы памяти в `.env`. Это потолки, а не резерв, и вместе они
допускают около 11,75 ГБ; предел поменьше перезапускает один разросшийся сервис, а не уводит хост
в своп. Например, `KASKAN_MEM_SCANNER=1500m` с одной одновременной проверкой (настройки),
`KASKAN_MEM_FEEDS=1g`, `KASKAN_MEM_DB=1g`, и добавьте своп: matcher, пока работают Grype и Trivy,
занимает до 3 ГБ.

```sh
fallocate -l 4G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab   # своп остается после перезагрузки
```

### Публикация с TLS за Caddy

`compose.caddy.yml` публикует панель через
[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy) с сертификатом Let's
Encrypt и списком разрешенных адресов. Caddy работает один на хост, в своем контейнере в сети
`caddy`. Порты 80 и 443 должны быть доступны из интернета: Let's Encrypt проверяет домен по HTTP на
порту 80, прежде чем выдать сертификат. Если трафик контейнеров на хосте фильтрует ufw (например, с
ufw-docker), откройте их для Caddy, иначе сертификат не выпустится:
`ufw route allow proto tcp from any to any port 80,443`.

```sh
docker network create caddy
docker run -d --name caddy --restart unless-stopped --network caddy \
  -p 80:80 -p 443:443 -e CADDY_INGRESS_NETWORKS=caddy \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v caddy_data:/data \
  lucaslorentz/caddy-docker-proxy:2.13.1-alpine@sha256:3e6cf4a6382da0cd14108a69929d7f8cc59e9a59cae4c9795071fa392ffa8036
```

Затем допишите в `.env` и запустите панель с обоими файлами:

```sh
cat >> .env <<ENV
COMPOSE_FILE=compose.yml:compose.caddy.yml
KASKAN_DOMAIN=kaskan.example.com
# адреса, которым панель открыта; пусто - никому (пути коллектора остаются открыты)
KASKAN_ALLOW_IPS=203.0.113.10 198.51.100.0/24
KASKAN_EDGE_TOKEN=$(openssl rand -hex 32)
ENV
sed -i 's|^KASKAN_PANEL_URL=.*|KASKAN_PANEL_URL=https://kaskan.example.com|' .env
docker compose up -d
```

`COMPOSE_FILE` держите в `.env`: тогда любая следующая команда `docker compose` берет оба файла.
Без него обычный `docker compose up -d` возвращает фронтенд на `127.0.0.1:8080` и снимает метки
Caddy - сайт пропадает. `KASKAN_EDGE_TOKEN` обязателен: сеть Caddy общая с чужими контейнерами, и
фронтенд принимает из нее только запросы с токеном, который ставит Caddy.

### Роли в базе

`kaskan` (`POSTGRES_USER`, пароль `KASKAN_DB_PASSWORD`) - суперпользователь PostgreSQL: через него можно
выйти из базы в контейнер `db` (`COPY ... TO PROGRAM`, чтение файлов сервера) и управлять кластером.
Бэкенд им не пользуется. Он ходит в базу ролью `kaskan_app` (пароль `KASKAN_DB_PASSWORD_APP`): она
владеет базой и таблицами и выполняет миграции, но прав суперпользователя у нее нет - ни `BYPASSRLS`, ни
доступа к файлам и программам сервера, а `CREATEROLE` - только для ролей сервисов ниже. Перед стартом
бэкенда разовая служба `db-setup` входит учеткой `kaskan`, создает `kaskan_app`, передает ей базу и все
объекты в ней и право управлять ролями сервисов (`backend/app/dbsetup.py`); она идет при каждом
`docker compose up` и повторно ничего не меняет. Пароль суперпользователя знают только `db-setup`,
контейнер `db` и скрипты бэкапа.

Сервисы, которые разбирают
внешние данные, ходят в базу своими ролями PostgreSQL только к нужным таблицам: `kaskan_feeds`
пишет базу уязвимостей, `kaskan_matcher` читает снимки и пакеты серверов и пишет сопоставления и
находки, `kaskan_notifier` читает события и каналы и пишет состояние доставки. Взломанный сервис
не получает ни учеток и сессий, ни чужих данных, ни секретов каналов, ни SSH-ключа панели. Каждой
роли, включая `kaskan_app`, нужен свой пароль в `.env` (16-128 символов, не равный
`KASKAN_DB_PASSWORD` и паролям других ролей). Быстрый старт их задает; новая установка без них не
стартует. Задайте их до первого запуска: без них бэкенд сначала
создает таблицы, а затем останавливается с ошибкой, где названы недостающие переменные, и так же
останавливается при каждом перезапуске, пока их нет в `.env` (после этого - `docker compose up -d`,
ничего чистить не нужно). Установка прежних версий без них работает и дальше
(бэкенд, а до 0.11 и сервисы, ходят в базу учеткой `kaskan` с полными правами, «Настройки -> Система»
предупреждает), пока пароли не добавлены:

```sh
for s in APP FEEDS MATCHER NOTIFIER; do
  grep -q "^KASKAN_DB_PASSWORD_$s=." .env || {
    sed -i "/^KASKAN_DB_PASSWORD_$s=/d" .env
    echo "KASKAN_DB_PASSWORD_$s=$(openssl rand -hex 32)" >> .env
  }
done
docker compose up -d
```

При каждом старте бэкенд создает недостающие роли сервисов, ставит пароли и выдает ровно те права, что
перечислены в `backend/app/dbroles.py`, раньше, чем стартуют сервисы.

Если снова очистить `KASKAN_DB_PASSWORD_APP`, `db-setup` закроет вход роли `kaskan_app`, и бэкенд, как
раньше, пойдет учеткой `kaskan`; владельцем объектов останется `kaskan_app`, суперпользователю это не
мешает. Бэкап (`ops/backup.sh`) снимает дамп учеткой `kaskan`, а `ops/restore.sh` сразу после заливки
снова запускает `db-setup`, и восстановленные объекты возвращаются к `kaskan_app`.

### Правила хоста для выхода наружу

Закройте контейнерам панели внутренние сети, метаданные облака и сам хост правилами хоста,
которые панель изменить не может (от root, подробнее в [SECURITY.md](SECURITY.md#network-containment)):

```sh
ops/egress-firewall.sh --install       # правила, юнит systemd, повтор после каждого запуска Docker
# проверяемые внутренние сети и адреса оповещений, по строке: scanner 10.20.30.0/24
editor /etc/kaskan/egress-allow.conf && systemctl restart kaskan-egress-firewall
```

Строка сети открывает эту сеть, но не сам хост, даже если его адрес в нее входит. Чтобы сканировать
хост панели или ходить на него, добавьте его адрес отдельной строкой, например
`scanner-host 10.20.30.5/32`. Если правила ставятся на уже работающую панель, перезапустите сканер
(`docker compose restart scanner`): он проверяет правила при старте.

## Обновление

Сначала прочитайте изменения выпуска в [CHANGELOG.md](CHANGELOG.md). Выпуск может добавить переменную в
`.env.example`, например `KASKAN_DB_PASSWORD_APP` (см. [Роли в базе](#роли-в-базе)): добавьте ее в свой
`.env` до `docker compose up -d`. Затем:

```sh
cd /opt/kaskan
ops/backup.sh                          # свежий бэкап текущей версии
git fetch --tags && git checkout vX.Y.Z
ops/egress-firewall.sh --install       # обновить установленную копию правил хоста
sed -i 's/^KASKAN_VERSION=.*/KASKAN_VERSION=X.Y.Z/' .env
docker compose pull                    # образы выпуска: backend, frontend, scanner и db
docker compose up -d                   # db-setup готовит роль бэкенда, бэкенд выполняет миграции
docker compose ps                      # все сервисы работают, backend healthy
# сборки коллектора выпуска: заменить содержимое collector-dist, перезапуск не нужен
curl -fsSLO https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-collector-dist-X.Y.Z.tar.gz
find collector-dist -mindepth 1 -delete
tar -xzf kaskan-collector-dist-X.Y.Z.tar.gz -C collector-dist
```

Без новых сборок коллектора панель продолжает раздавать старые: новые серверы получают старый
коллектор, а подключенные коллекторы не начинают самообновление. Заменяйте содержимое каталога, а
не сам каталог: он смонтирован в бэкенд, и переименованный или созданный заново каталог работающий
контейнер не увидит.

Юнит systemd, хук Docker и таймер запускают копию в `/usr/local/sbin`, а не скрипт из каталога
установки, поэтому без `--install` действуют правила старой версии (`ops/egress-firewall.sh --check`,
пока копия устарела, завершается с кодом 4).

Откат - на прежнюю версию вместе с бэкапом, сделанным до обновления: схема базы новой версии со
старым кодом не работает.

```sh
git checkout vA.B.C
sed -i 's/^KASKAN_VERSION=.*/KASKAN_VERSION=A.B.C/' .env
ops/restore.sh --no-start backups/kaskan-YYYYMMDD-HHMMSS.dump.sealed
docker compose pull && docker compose up -d
```

`--no-start` оставляет службы остановленными после восстановления, чтобы новая версия снова не
провела миграции на восстановленной базе; `docker compose up -d` затем запускает прежнюю версию.

## Установка коллектора

Серверы подключаются через коллектор `kaskan-agent`, он только читает. Окно подключения
предлагает две команды. **Проверенная** скачивает `kaskan-install.sh` и `SHA256SUMS` из
релиза на GitHub, сверяет сумму и запускает установщик: ключи подписи сборок вшиты в него,
от панели он берет только подписанные сборки, и взломанная панель не выполнит на сервере
свой код. **Быстрая** берет скрипт с самой панели и доверяет ей. Отпечатки ключей подписи,
проверка `SHA256SUMS.sig` и что делать, если панель взломана, - в
[SECURITY.md](SECURITY.md#collector-install-and-signing-keys).

Сборки коллектора панель раздает из `KASKAN_COLLECTOR_DIST` (по умолчанию `./collector-dist`). В
каждом выпуске на GitHub они лежат архивом `kaskan-collector-dist-X.Y.Z.tar.gz`, манифесты подписаны
ключом выпуска, поэтому с ними работает и проверенная установка:

```sh
cd /opt/kaskan
curl -fsSLO https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-collector-dist-X.Y.Z.tar.gz
mkdir -p collector-dist
tar -xzf kaskan-collector-dist-X.Y.Z.tar.gz -C collector-dist
```

Бэкенд подхватывает сборки без перезапуска. Без сборок окно подключения скажет, что коллектор
недоступен (`no_dist`). Берите архив того же выпуска, что `KASKAN_VERSION`; при обновлении замените
сборки, как в разделе [Обновление](#обновление).

Сборки проверяются ключом выпуска из `KASKAN_COLLECTOR_PUBKEY`. В `.env.example` он есть с 1.1.0, но у
установки, обновленной с 1.0.x, в `.env` остается прежнее пустое значение, и окно скажет `no_pubkey`.
Скопируйте ключ из `.env.example` и пересоздайте бэкенд - после изменения `.env` это нужно:

```sh
sed -i "s|^KASKAN_COLLECTOR_PUBKEY=$|$(grep '^KASKAN_COLLECTOR_PUBKEY=' .env.example)|" .env
docker compose up -d backend
```

`bad_signature` в окне подключения значит, что манифесты подписаны не ключом из
`KASKAN_COLLECTOR_PUBKEY`: обычно в `.env` остался ключ другой установки или стенда. Впишите туда ключ
выпуска из `.env.example` (`grep '^KASKAN_COLLECTOR_PUBKEY=' .env.example`) и выполните
`docker compose up -d backend`.

## Бэкапы

`ops/backup.sh` (от root из каталога установки) снимает дамп базы `pg_dump -Fc`,
шифрует его на лету AES-256-GCM (открытого дампа на диске нет), проверяет дамп,
хранит последние `KASKAN_BACKUP_KEEP` файлов в `KASKAN_BACKUP_DIR` и может
отправлять копию на другой сервер только на дозапись (`KASKAN_BACKUP_OFFSITE`).
При первом запуске скрипт создает ключ `secret/backup.key`: сохраните его копию в
менеджере паролей, без него бэкап не открыть. Запуск раз в сутки:

```
17 3 * * * root cd /opt/kaskan && ops/backup.sh >> /var/log/kaskan-backup.log 2>&1
```

Панель показывает статус в «Настройки → Бэкапы» и поднимает тревогу, если
удачного бэкапа нет 48 часов. `ops/restore-test.sh` восстанавливает свежий бэкап
в одноразовую базу и сверяет ее с рабочей (запускайте раз в месяц).
`ops/restore.sh ФАЙЛ` восстанавливает панель: делает страховочный бэкап текущей базы
(вне ротации, так что восстанавливаемый файл не удаляется), останавливает службы,
пересоздает схему `public` и заливает дамп одной транзакцией (при любой ошибке база
остается как была), затем запускает службы; бэкенд доводит восстановленную схему
миграциями до своей версии. Замок у него общий с `ops/backup.sh`: пока идет бэкап (например,
по расписанию), восстановление не начинается (код 75), а бэкап по расписанию не стартует
посреди восстановления. Бэкап старой версии восстанавливается и в новую. Как
вернуться на саму старую версию - в разделе [Обновление](#обновление).

Сервер для копии готовит `ops/backup-target-setup.sh --key panel.pub --from <IP панели>` (от root,
на нем самом): ключ панели там только дописывает новые файлы, снимки и ротацию раз в час делает
сам сервер, а панель указывает на него `KASKAN_BACKUP_OFFSITE=kaskan-backup@<хост>:`. Взломанная
панель копии не прочитает, не удалит и не перезапишет. Для восстановления заберите файл из
`/srv/kaskan-backup/snapshots/` своим доступом или ключом только для чтения (`--restore-key`) и
запустите `ops/restore.sh ФАЙЛ`.

## Стек

PostgreSQL 19, Python 3.15 + FastAPI + SQLAlchemy, React 19 + TypeScript + Vite,
nginx, Go для коллектора. Базовые образы закреплены по дайджесту,
Python-зависимости ставятся из lock-файла с хэшами, инструменты сканера
закреплены по версии и SHA-256.

## Разработка

Тесты бэкенда идут на настоящем PostgreSQL:

```sh
docker build --target test -t kaskan-backend:test backend
docker run --rm --network host \
  -e KASKAN_TEST_DB_URL=postgresql+asyncpg://kaskan:pass@127.0.0.1:5432/kaskan_test \
  kaskan-backend:test
```

Сканер: `docker build --target test -t kaskan-scanner:test scanner && docker run --rm --network none kaskan-scanner:test`.
Фронтенд: `npm ci && npm run lint && npm run check-i18n && npm run build` в `frontend/`.
Коллектор: `go test ./...` в `collector/`.

`python docs/make-shots.py` пересобирает скриншоты с живой панели на демо-данных: все имена,
домены и адреса в них вымышлены (RFC 2606, RFC 5737, RFC 3849).

## Лицензия

[BSD-3-Clause](LICENSE). О найденных уязвимостях сообщайте по [SECURITY.md](SECURITY.md). Сторонние данные и значки в составе панели (страны DB-IP, flag-icons, Simple Icons): [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
