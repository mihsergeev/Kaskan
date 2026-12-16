# Kaskan

Панель для поиска уязвимостей в своих сайтах и серверах, пока ими не
воспользовался кто-то другой. Ставится у себя. [English](README.md).

> **Статус: 0.11.0, до релиза.** Все запланированные возможности готовы и прошли
> security-ревью. Релиз 1.0 выйдет после приемочной проверки владельцем.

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
  без навязчивых шаблонов, настройки SSH (ssh-audit). Профили: быстрый,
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
запущены не от root и без capabilities, все, кроме PostgreSQL, - еще и с
корневой ФС только на чтение и с пределами памяти и числа процессов. Подробности в
[SECURITY.md](SECURITY.md).

## Быстрый старт

**Перед установкой проверьте [системные требования](docs/guide.ru.md#requirements):** 2 vCPU,
4 ГБ памяти и 30 ГБ SSD для объектов до 20, 4 vCPU, 8 ГБ и 60-80 ГБ для объектов до 100,
Linux x86_64 с Docker и Compose v2.

```sh
cp .env.example .env
# задайте KASKAN_VERSION, KASKAN_ADMIN_PASSWORD, KASKAN_DB_PASSWORD,
# KASKAN_SCANNER_TOKEN и KASKAN_SECRET_KEY (openssl rand -hex 32),
# и пароли ролей сервисов (см. «Роли в базе» ниже)
chmod 600 .env
docker compose up -d
```

Панель слушает `127.0.0.1:8080`. Публикация с TLS и списком разрешенных адресов
за [caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy):

```sh
docker compose -f compose.yml -f compose.caddy.yml up -d
```

`KASKAN_SECRET_KEY` шифрует секреты, которые панель хранит в базе: свой SSH-ключ,
токены кластеров, учетные данные каналов оповещений и секреты 2FA. Храните ключ
отдельно от резервных копий базы. Копия без ключа эти секреты не раскрывает, но
без ключа их и не восстановить.

### Роли в базе

Бэкенд - владелец схемы, миграции он выполняет учеткой `kaskan`. Сервисы, которые разбирают
внешние данные, ходят в базу своими ролями PostgreSQL только к нужным таблицам: `kaskan_feeds`
пишет базу уязвимостей, `kaskan_matcher` читает снимки и пакеты серверов и пишет сопоставления и
находки, `kaskan_notifier` читает события и каналы и пишет состояние доставки. Взломанный сервис
не получает ни учеток и сессий, ни чужих данных, ни секретов каналов, ни SSH-ключа панели. Каждой
роли нужен свой пароль в `.env` (16-128 символов, не равный `KASKAN_DB_PASSWORD`):

```sh
for s in FEEDS MATCHER NOTIFIER; do
  grep -q "^KASKAN_DB_PASSWORD_$s=." .env || {
    sed -i "/^KASKAN_DB_PASSWORD_$s=/d" .env
    echo "KASKAN_DB_PASSWORD_$s=$(openssl rand -hex 32)" >> .env
  }
done
docker compose up -d
```

При каждом старте бэкенд создает недостающие роли, ставит пароли и выдает ровно те права, что
перечислены в `backend/app/dbroles.py`, раньше, чем стартуют сервисы. Без этих паролей сервисы
ходят в базу учеткой `kaskan` с полными правами, как до 0.11, а раздел «Настройки -> Система»
показывает предупреждение. Учетке `kaskan` нужно право создавать роли, в контейнере `db` из
комплекта оно есть.

### Правила хоста для выхода наружу

Закройте контейнерам панели внутренние сети, метаданные облака и сам хост правилами хоста,
которые панель изменить не может (от root, подробнее в [SECURITY.md](SECURITY.md#network-containment)):

```sh
ops/egress-firewall.sh --install       # правила, юнит systemd, повтор после каждого запуска Docker
# проверяемые внутренние сети и адреса оповещений, по строке: scanner 10.20.30.0/24
editor /etc/kaskan/egress-allow.conf && systemctl restart kaskan-egress-firewall
```

Дальше войдите, включите 2FA и добавьте объект. Для объектов, добавленных
администратором, активные проверки доступны сразу. Доступ к серверам, кластеры, оповещения и
токены API настраиваются в интерфейсе.

## Установка коллектора

Серверы подключаются через коллектор `kaskan-agent`, он только читает. Окно подключения
предлагает две команды. **Проверенная** скачивает `kaskan-install.sh` и `SHA256SUMS` из
релиза на GitHub, сверяет сумму и запускает установщик: ключи подписи сборок вшиты в него,
от панели он берет только подписанные сборки, и взломанная панель не выполнит на сервере
свой код. **Быстрая** берет скрипт с самой панели и доверяет ей. Отпечатки ключей подписи,
проверка `SHA256SUMS.sig` и что делать, если панель взломана, - в
[SECURITY.md](SECURITY.md#collector-install-and-signing-keys).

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
в одноразовую базу и сверяет ее с рабочей (запускайте раз в месяц);
`ops/restore.sh ФАЙЛ` восстанавливает панель после страховочного бэкапа.

Сервер для копии готовит `ops/backup-target-setup.sh --key panel.pub --from <IP панели>` (от root,
на нем самом): ключ панели там только дописывает новые файлы, снимки и ротацию раз в час делает
сам сервер, а панель указывает на него `KASKAN_BACKUP_OFFSITE=kaskan-backup@<хост>:`. Взломанная
панель копии не прочитает, не удалит и не перезапишет. Для восстановления заберите файл из
`/srv/kaskan-backup/snapshots/` своим доступом или ключом только для чтения (`--restore-key`) и
запустите `ops/restore.sh ФАЙЛ`.

## Стек

PostgreSQL 19, Python 3.14 + FastAPI + SQLAlchemy, React 19 + TypeScript + Vite,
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
