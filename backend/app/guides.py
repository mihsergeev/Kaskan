"""Тексты задач: название, «почему важно» и «как исправить» по правилам находок.

Справочник интерфейса (frontend/src/guides, labels.ts RULE_TEXT) живет во фронтенде и в
образ бэкенда не попадает. Здесь - минимум для HTML-отчета и вкладки «Задачи»
карточки объекта: названия и короткие
рекомендации своих правил (те же, что RULE_TEXT в labels.ts), одна фраза «почему» для
главных правил и короткие примеры правок. Команды - только текст: панель их не
выполняет (главный принцип продукта).

Для правил, которых здесь нет (Nuclei, ssh-audit и другие инструменты), отчет берет
название, описание и рекомендацию из самой находки.
"""

import re

# testssl: много идентификаторов с одной сутью (как TESTSSL в frontend/src/guides/index.ts)
TESTSSL = {
    "SSLv2": "legacy_ssl", "SSLv3": "legacy_ssl", "POODLE_SSL": "legacy_ssl",
    "TLS1": "old_tls", "TLS1_1": "old_tls",
    "BEAST": "beast", "BEAST_CBC_TLS1": "beast", "BEAST_CBC_SSL3": "beast",
    "LUCKY13": "cbc", "cipherlist_OBSOLETED": "cbc", "cipherlist_AVERAGE": "cbc",
    "SWEET32": "3des", "cipherlist_3DES_IDEA": "3des",
    "cipherlist_NULL": "weak_ciphers", "cipherlist_aNULL": "weak_ciphers", "cipherlist_EXPORT": "weak_ciphers",
    "cipherlist_LOW": "weak_ciphers", "FREAK": "weak_ciphers",
    "RC4": "rc4",
    "LOGJAM": "weak_dh", "LOGJAM-common_primes": "weak_dh",
    "DROWN": "drown", "DROWN_hint": "drown",
    "ROBOT": "robot",
    "fallback_SCSV": "fallback_scsv",
    "heartbleed": "openssl_bug", "CCS": "openssl_bug", "ticketbleed": "openssl_bug", "opossum": "openssl_bug",
    "secure_renego": "renego", "secure_client_renego": "renego",
    "CRIME_TLS": "crime",
    "winshock": "winshock",
}

# заголовки безопасности, которые добавляются одной правкой конфигурации: одна задача на оба
SECURITY_HEADERS = ("http.nosniff_missing", "http.referrer_policy_missing")
# открытые файлы, API, логи и секреты сайта (внешний скан): web.<группа>.<шаблон nuclei или тип ключа> от
# nuclei_expose и обхода сайта (webcrawl), web.sourcemap - карты исходников; одна задача на группу
WEB_KEYS = ("web.api", "web.config", "web.log", "web.metrics", "web.graphql", "web.wordpress", "web.app",
            "web.installer", "web.secret", "web.sourcemap")
# 1С-Битрикс (внешний скан, источник bitrix): bitrix.<проверка> -> задача группы. Как BITRIX_GROUPS в
# frontend/src/guides/index.ts
BITRIX_GROUPS = {
    "bitrix.restore_php": "bitrix.scripts", "bitrix.bitrixsetup": "bitrix.scripts",
    "bitrix.dbconn_exposed": "bitrix.files", "bitrix.settings_exposed": "bitrix.files",
    "bitrix.backup_listing": "bitrix.files", "bitrix.upload_listing": "bitrix.files",
    "bitrix.log_exposed": "bitrix.files",
    "bitrix.admin_exposed": "bitrix.admin",
    "bitrix.vote_module": "bitrix.modules", "bitrix.html_editor": "bitrix.modules",
}
BITRIX_KEYS = ("bitrix.scripts", "bitrix.files", "bitrix.admin", "bitrix.modules")
# 1С:Предприятие (внешний скан, источник onec): onec.<проверка> -> задача группы. Как ONEC_GROUPS в
# frontend/src/guides/index.ts
ONEC_GROUPS = {
    "onec.webclient": "onec.publication", "onec.users_list": "onec.publication", "onec.basic_http": "onec.publication",
    "onec.odata_open": "onec.interfaces", "onec.odata_published": "onec.interfaces", "onec.services": "onec.interfaces",
    "onec.vrd_exposed": "onec.vrd",
    "onec.cluster_ports": "onec.cluster",
}
ONEC_KEYS = ("onec.publication", "onec.interfaces", "onec.vrd", "onec.cluster")
# Пограничные устройства и почта (внешний скан, источник edge): edge.admin.<продукт> - вход в управление устройством,
# edge.eol.<продукт> - версия вне поддержки, edge.winbox - порты управления MikroTik, edge.os_eol - Windows вне
# поддержки (версия по рукопожатию RDP или IIS). Как guideKey в frontend/src/guides/index.ts
EDGE_KEYS = ("edge.admin", "edge.eol", "edge.winbox", "edge.os_eol")
# Документация API и служебные эндпоинты (внешний скан, источник apidocs): задача на группу. Как guideKey в
# frontend/src/guides/index.ts
APIDOCS_GROUPS = {
    "apidocs.openapi": "apidocs.docs", "apidocs.openapi_noauth": "apidocs.docs",
    "apidocs.openapi_internal": "apidocs.docs",
    "apidocs.graphql_introspection": "apidocs.graphql",
    "apidocs.actuator": "apidocs.actuator", "apidocs.actuator_env": "apidocs.actuator",
    "apidocs.debug_django": "apidocs.debug", "apidocs.debug_rails": "apidocs.debug",
}
APIDOCS_KEYS = ("apidocs.docs", "apidocs.graphql", "apidocs.actuator", "apidocs.debug")
# Старые адреса из веб-архива (внешний скан, источник wayback): wayback.<группа>.<вид> - задача на группу. Как guideKey
# в frontend/src/guides/index.ts
WAYBACK_KEYS = ("wayback.backup", "wayback.secret", "wayback.debug", "wayback.endpoint")
# Пути API из JS-файлов сайта (внешний скан, источник jsapi): jsapi.open.<вид> (data, personal, secret) - одна задача,
# строка на адрес. Как guideKey в frontend/src/guides/index.ts
JSAPI_KEY = "jsapi.open"


def rule_key(rule_id: str) -> str:
    """Ключ группы для находки скана или сервера: одинаковая суть - одна задача."""
    if rule_id.startswith("exposure.public_port."):
        return "exposure.public_port"
    if rule_id.startswith("exposure.mgmt_service."):
        return "exposure.mgmt_service"
    if rule_id.startswith("panel."):
        return "panel.exposed"  # страницы входа в панели управления (шаблоны nuclei): одна задача
    if rule_id in SECURITY_HEADERS:
        return "http.security_headers"
    if rule_id.startswith("web.") and rule_id.count(".") >= 2:
        # открытые файлы, API, логи и секреты сайта (web.<группа>.<шаблон или тип ключа>): задача на группу
        return "web." + rule_id.split(".", 2)[1]
    if rule_id in BITRIX_GROUPS:
        return BITRIX_GROUPS[rule_id]  # 1С-Битрикс: задача на группу проверок
    if rule_id in ONEC_GROUPS:
        return ONEC_GROUPS[rule_id]  # 1С:Предприятие: задача на группу проверок
    if rule_id.startswith(("edge.admin.", "edge.eol.")):
        return rule_id.rsplit(".", 1)[0]  # пограничные устройства: задача на группу, строка на устройство
    if rule_id in APIDOCS_GROUPS:
        return APIDOCS_GROUPS[rule_id]  # документация API и служебные эндпоинты: задача на группу
    if rule_id.startswith("wayback.") and rule_id.count(".") >= 2:
        return ".".join(rule_id.split(".", 2)[:2])  # старые адреса из веб-архива: задача на группу, строка на адрес
    if rule_id.startswith("jsapi.open."):
        return JSAPI_KEY  # пути API из JS-файлов сайта: одна задача, строка на адрес
    if rule_id.startswith("svc.likely."):
        return "svc.likely"
    if rule_id.startswith("svc."):
        return "svc.update"
    if rule_id.startswith("weblib."):
        return "weblib.update"  # уязвимые JS-библиотеки сайта (match/services.py): одна задача, строка на библиотеку
    if rule_id.startswith("tech."):
        return "tech.update"  # CMS, плагины WordPress, веб-приложения с уязвимой версией: строка на продукт
    if rule_id.startswith("http.version_disclosure.") and rule_id != "http.version_disclosure.x-powered-by":
        return "http.version_disclosure.server"
    if rule_id.startswith("testssl."):
        key = TESTSSL.get(rule_id.removeprefix("testssl."))
        return f"testssl.{key}" if key else rule_id
    return rule_id


def text(key: str, lang: str, title: str = "") -> tuple[str, str] | None:
    """(название, как исправить) своего правила на языке отчета или None.

    title - исходное название находки: у некоторых правил по нему выбирается вариант
    (VARIANTS). Рекомендации интерфейса часто объясняют причину после двоеточия; в отчете
    причина - отдельной строкой «почему» (WHY), поэтому у таких правил остается только действие."""
    i = 0 if lang == "ru" else 1
    if v := VARIANTS.get((key, title)):
        return v[0][i], v[1][i]
    r = RULES.get(key)
    if r is None:
        return None
    fix = r[1][i]
    if key in WHY and ": " in fix:
        fix = fix.split(": ", 1)[0] + "."
    return r[0][i], fix


def why(key: str, lang: str, title: str = "") -> str:
    w = v[2] if (v := VARIANTS.get((key, title))) else WHY.get(key)
    return (w[0] if lang == "ru" else w[1]) if w else ""


# Варианты правила с тем же идентификатором (история и решения людей не теряются), по
# названию находки: (название, как исправить, почему), каждое (ru, en). Как VARIANT_TEXT в
# frontend/src/labels.ts; названия - из app/collector/checks.py.
VARIANTS = {
    ("docker.socket_mount", "Docker API via socket-proxy, read-only"): (
        ("Docker API через socket-proxy только на чтение", "Docker API via socket-proxy, read-only"),
        ("Проверьте, кто может обращаться к прокси (allowfrom, внутренняя сеть), держите список путей GET узким и обновляйте образ прокси.",
         "Check who can reach the proxy (allowfrom, an internal network), keep the GET paths narrow and keep the proxy image updated."),
        ("Прокси пропускает к Docker только чтение, но inspect контейнеров отдает их переменные окружения, а взлом самого прокси дает полный доступ к сокету.",
         "The proxy passes only reads to Docker, but container inspect returns their environment variables, and a compromised proxy holds the full socket.")),
    ("docker.socket_mount", "Docker socket-proxy allows writes or is exposed"): (
        ("socket-proxy Docker разрешает запись или открыт наружу", "Docker socket-proxy allows writes or is exposed"),
        ("Разрешите только GET и HEAD с узким списком путей, не публикуйте порт прокси и запускайте его без лишних прав.",
         "Allow only GET and HEAD with a narrow list of paths, do not publish the proxy port and run it without extra privileges."),
        ("Запись в Docker API (создание и запуск контейнеров, exec) - это root на хосте для любого, кто дотянется до прокси.",
         "Write access to the Docker API (creating or starting containers, exec) is root on the host for anyone who reaches the proxy.")),
    ("docker.socket_mount", "Docker socket-proxy can start and stop containers"): (
        ("socket-proxy Docker может запускать и останавливать контейнеры", "Docker socket-proxy can start and stop containers"),
        ("Если сервису достаточно чтения, разрешите только GET и HEAD; иначе держите правило записи узким (только нужные контейнеры) и ограничьте, кто может обращаться к прокси (allowfrom, внутренняя сеть).",
         "If the service only reads, allow only GET and HEAD; otherwise keep the write rule narrow (only the containers it manages) and restrict who can reach the proxy (allowfrom, an internal network)."),
        ("Прокси не дает создавать контейнеры и выполнять exec, то есть это не root на хосте, но любой, кто до него дотянется, может остановить или перезапустить контейнеры.",
         "The proxy does not allow creating containers or exec, so it is not root on the host, but anyone who reaches it can stop or restart containers.")),
    ("docker.socket_mount", "Docker socket-proxy, filter not visible"): (
        ("Похоже на socket-proxy Docker, фильтр не виден", "Docker socket-proxy, filter not visible"),
        ("Обновите kaskan-agent, чтобы панель увидела фильтр прокси; до тех пор проверьте вручную, что разрешены только GET и HEAD, порт не опубликован и права сброшены (cap_drop: ALL).",
         "Update kaskan-agent so the panel sees the proxy filter; until then check by hand that only GET and HEAD are allowed, the port is not published and capabilities are dropped (cap_drop: ALL)."),
        ("Прокси сокета защищает только своим фильтром: если он разрешает запись, это root на хосте.",
         "A socket proxy protects only through its filter: if it allows writes, that is root on the host.")),
}


# Почему это важно: одна фраза для главных правил
WHY = {
    "docker.privileged": ("Из привилегированного контейнера можно выйти на хост: взлом приложения в нем - это root на сервере.",
                          "A privileged container can escape to the host: compromising the app inside means root on the server."),
    "docker.socket_mount": ("Через docker.sock контейнер управляет Docker и может запустить привилегированный контейнер, то есть получить root на сервере.",
                            "Through docker.sock the container controls Docker and can start a privileged container, which means root on the server."),
    "docker.sensitive_mount": ("Системные каталоги хоста внутри контейнера позволяют читать секреты и менять систему.",
                               "Host system directories inside a container allow reading secrets and changing the system."),
    "docker.host_pid": ("Контейнер видит все процессы хоста и может посылать им сигналы.",
                        "The container sees all host processes and can signal them."),
    "docker.dangerous_caps": ("Capabilities вроде SYS_ADMIN и SYS_PTRACE позволяют выйти из контейнера.",
                              "Capabilities such as SYS_ADMIN and SYS_PTRACE allow escaping the container."),
    "docker.port_bypass_firewall": ("Docker пишет свои правила iptables раньше ufw/firewalld: запрет в фаерволе на эти порты не действует, и служба видна снаружи.",
                                    "Docker inserts its iptables rules before ufw/firewalld: a firewall deny does not apply to these ports, and the service is reachable from outside."),
    "docker.tcp_api": ("Docker API без TLS - это root на сервере для любого, кто дотянется до порта.",
                       "A Docker API without TLS is root on the server for anyone who can reach the port."),
    "docker.unconfined": ("Без AppArmor и seccomp не работают защиты, которые блокируют большинство способов выйти из контейнера.",
                          "Without AppArmor and seccomp the protections that block most container escapes are off."),
    "docker.devices": ("Устройство хоста в контейнере дает прямой доступ к железу или дискам хоста.",
                       "A host device in a container gives direct access to host hardware or disks."),
    "docker.host_network": ("Контейнер в сети хоста видит все интерфейсы и может слушать любой порт.",
                            "A container on the host network sees all interfaces and can listen on any port."),
    "docker.net_caps": ("NET_ADMIN и NET_RAW позволяют перехватывать и подменять трафик.",
                        "NET_ADMIN and NET_RAW allow sniffing and spoofing traffic."),
    "docker.insecure_registry": ("Образы из реестра без TLS можно подменить по дороге.",
                                 "Images from a registry without TLS can be tampered with in transit."),
    "docker.image_os_eol": ("Пакеты базового образа вне поддержки больше не исправляются, и сканеры могут их пропускать.",
                            "Packages of an end-of-life base image are no longer fixed, and scanners may miss them."),
    "host.ssh_empty_passwords": ("Вход по SSH без пароля открыт любому, кто знает имя учетки.",
                                 "SSH login without a password is open to anyone who knows the account name."),
    "host.ssh_root_password": ("Пароль root по SSH перебирают боты круглые сутки; удачный подбор - полный контроль над сервером.",
                               "Bots brute-force root passwords over SSH around the clock; one success is full control of the server."),
    "host.ssh_root_login": ("Вход сразу под root не оставляет следа, кто именно работал на сервере.",
                            "Logging in directly as root leaves no trace of who actually worked on the server."),
    "host.ssh_password_auth": ("Пароли по SSH подбирают и крадут; ключи надежнее.",
                               "SSH passwords get brute-forced and stolen; keys are more robust."),
    "host.uid0_extra": ("Любая учетка с UID 0 - это второй root, часто след взлома.",
                        "Any account with UID 0 is another root, often a sign of compromise."),
    "host.empty_password": ("Учетка с пустым паролем открыта любому, кто доберется до входа.",
                            "An account with an empty password is open to anyone who reaches a login."),
    "host.firewall_inactive": ("Без фаервола открыта любая служба на внешнем интерфейсе, в том числе случайно запущенная.",
                               "Without a firewall any service on an external interface is reachable, including one started by mistake."),
    "host.reboot_required": ("Обновления ядра и библиотек начинают работать только после перезагрузки: до нее сервер уязвим.",
                             "Kernel and library updates take effect only after a reboot: until then the server stays vulnerable."),
    "host.os_eol": ("Для выпуска вне поддержки больше не выходят исправления безопасности.",
                    "An end-of-life release no longer gets security fixes."),
    "host.os_eol_soon": ("После окончания поддержки исправления безопасности выходить перестанут.",
                         "When support ends, security fixes stop."),
    "host.auto_updates_off": ("Без автообновлений исправления ставятся с опозданием или забываются.",
                              "Without automatic updates fixes are installed late or forgotten."),
    "host.docker_group": ("Член группы docker может стать root на сервере одной командой.",
                          "A member of the docker group can become root on the server with one command."),
    "host.sudo_nopasswd": ("sudo без пароля превращает кражу сессии пользователя в root.",
                           "Passwordless sudo turns a stolen user session into root."),
    "host.cpu_vulnerable": ("Без защиты от уязвимостей процессора один процесс или ВМ может читать память другого.",
                            "Without CPU vulnerability mitigations one process or VM can read another's memory."),
    "host.aslr_weak": ("Ослабленный ASLR упрощает эксплуатацию ошибок в программах.",
                       "Weakened ASLR makes exploiting memory bugs easier."),
    # Windows (агент Windows, app/collector/checks.py windows_findings)
    "host.ms_product_eol": ("Для продукта вне поддержки Microsoft больше не выпускает исправления, а новые CVE для него в MSRC не "
                            "публикуются: панель их не увидит.",
                            "Microsoft no longer ships fixes for a product out of support, and MSRC does not publish new CVEs "
                            "for it: the panel cannot see them."),
    "host.ms_product_eol_soon": ("После окончания поддержки исправления безопасности выходить перестанут.",
                                 "When support ends, security fixes stop."),
    "host.win_reboot_required": ("Обновления Windows начинают работать только после перезагрузки: до нее сервер уязвим.",
                                 "Windows updates take effect only after a reboot: until then the server stays vulnerable."),
    "host.win_smb1": ("Через SMBv1 распространялись WannaCry и NotPetya (EternalBlue): старый протокол без защиты от подмены.",
                      "WannaCry and NotPetya spread through SMBv1 (EternalBlue): a legacy protocol without tampering protection."),
    "host.win_rdp_no_nla": ("Без NLA экран входа RDP доступен до проверки учетки: проще перебор паролей и атаки на сам RDP.",
                            "Without NLA the RDP logon screen is reachable before the account is checked: easier password guessing and attacks on RDP itself."),
    "host.win_firewall_off": ("Профиль без брандмауэра открывает любую службу на сетевом интерфейсе, в том числе SMB, RDP и WinRM.",
                              "A profile without the firewall exposes every service on the network interface, including SMB, RDP and WinRM."),
    "exposure.public_port": ("Базы, очереди и панели управления не должны быть видны из интернета: их ищут и перебирают боты.",
                             "Databases, queues and admin panels should not be reachable from the internet: bots scan for them and brute-force them."),
    "exposure.mgmt_service": ("Через Puppet, Salt, Consul, etcd, Docker API или API Kubernetes управляют всеми серверами сразу: уязвимость или слабая настройка такой службы - захват всего парка.",
                              "Puppet, Salt, Consul, etcd, the Docker API or the Kubernetes API control the whole fleet: a vulnerability or weak setting in such a service means losing every server."),
    "svc.update": ("Служба доступна из интернета, и ее версия уязвима: такие версии ищут и атакуют автоматически.",
                   "The service is reachable from the internet and its version is vulnerable: such versions are found and attacked automatically."),
    "svc.likely": ("Версия скрыта, но продукт узнан, а для него недавно вышла опасная уязвимость: скрытая версия от нее не защищает.",
                   "The version is hidden, but the product is known and a dangerous vulnerability was published for it recently: hiding the version does not protect against it."),
    "weblib.update": ("Сайт отдает посетителям JS-библиотеку с известной уязвимостью: старые jQuery, Bootstrap или AngularJS находят снаружи первыми, а через них работает XSS и подмена страницы в браузере посетителя.",
                      "The site serves visitors a JavaScript library with a known vulnerability: old jQuery, Bootstrap or AngularJS are the first thing found from outside, and they enable XSS and page tampering in the visitor's browser."),
    "tech.update": ("Сайт работает на CMS, плагине WordPress или веб-приложении с уязвимой версией: такие версии находят по стоковым путям и атакуют автоматически, обычно в первые дни после публикации эксплойта.",
                    "The site runs a CMS, WordPress plugin or web application with a vulnerable version: such versions are found by their stock paths and attacked automatically, usually within days of an exploit being published."),
    "service.redis_noauth": ("Redis без пароля позволяет читать и менять данные, а часто и выполнить код на сервере.",
                             "Redis without a password allows reading and changing data, often running code on the server."),
    "service.memcached_open": ("Открытый Memcached отдает кэш и используется для DDoS-атак с усилением.",
                               "Open Memcached leaks the cache and is abused for amplification DDoS."),
    "service.docker_api": ("Docker API без аутентификации - это root на сервере для любого, кто дотянется до порта.",
                           "A Docker API without authentication is root on the server for anyone who can reach the port."),
    "service.etcd_open": ("В etcd лежат все секреты кластера Kubernetes.",
                          "etcd holds all Kubernetes cluster secrets."),
    "service.elasticsearch_open": ("Открытый Elasticsearch - частая причина утечек данных.",
                                   "An open Elasticsearch is a common cause of data leaks."),
    "service.kubelet_open": ("Открытый kubelet позволяет выполнять команды в подах узла.",
                             "An open kubelet allows running commands in the node's pods."),
    "tls.cert_expired": ("С истекшим сертификатом браузеры и клиенты отказываются соединяться.",
                         "Browsers and clients refuse to connect with an expired certificate."),
    "tls.cert_internal_names": ("Имена внутренней зоны в публичном сертификате подсказывают атакующему устройство сети.",
                                "Internal zone names in a public certificate tell an attacker how the network is built."),
    "tls.cert_expiring": ("Когда сертификат истечет, сайт перестанет открываться.",
                          "When the certificate expires, the site stops opening."),
    "tls.cert_invalid": ("Клиенты не доверяют сертификату: пользователи привыкают нажимать «продолжить», а это открывает дорогу подмене.",
                         "Clients do not trust the certificate: users learn to click through warnings, which opens the door to spoofing."),
    "tls.cert_self_signed": ("Самоподписанному сертификату не доверяют клиенты, а подмену трудно отличить.",
                             "Clients do not trust a self-signed certificate, and a spoofed one is hard to tell apart."),
    "http.hsts_missing": ("Без HSTS первый запрос может уйти открытым текстом и быть подменен.",
                          "Without HSTS the first request may go in plain text and be tampered with."),
    "http.no_https_redirect": ("Пользователи, зашедшие по HTTP, работают без шифрования.",
                               "Users who come over HTTP work without encryption."),
    "http.version_disclosure.server": ("По номеру версии атакующий сразу находит известные уязвимости именно этой версии, а боты так выбирают цели. Скрытие версии не исправляет уязвимости, но убирает подсказку.",
                                       "From the version number an attacker finds the known vulnerabilities of exactly this version, and bots pick targets this way. Hiding the version does not fix vulnerabilities, but removes the hint."),
    "http.version_disclosure.x-powered-by": ("X-Powered-By называет язык и его версию (PHP/7.4.3): по ней ищут известные уязвимости. Сайту этот заголовок не нужен.",
                                             "X-Powered-By names the language and its version (PHP/7.4.3), which is used to look up known vulnerabilities. The site does not need this header."),
    "http.csp_missing": ("CSP говорит браузеру, откуда можно загружать скрипты. Без нее одна ошибка на сайте (XSS) позволяет выполнить чужой скрипт в браузере посетителя: украсть вход или подменить страницу.",
                         "CSP tells the browser where scripts may come from. Without it a single site bug (XSS) lets someone run a foreign script in the visitor's browser: steal the login or change the page."),
    "http.csp_report_only": ("Заголовок Content-Security-Policy-Report-Only только сообщает о нарушениях и ничего не блокирует: при ошибке на сайте (XSS) внедренный скрипт выполнится так же, как без CSP.",
                             "Content-Security-Policy-Report-Only only reports violations and blocks nothing: with a site bug (XSS) an injected script runs just as it would without CSP."),
    "http.clickjacking": ("Без запрета встраивания чужой сайт может показать ваш в невидимой рамке и заставить пользователя нажать кнопку, не понимая этого.",
                          "Without a framing ban another site can show yours in an invisible frame and make the user click a button without realizing it."),
    "http.security_headers": ("Без nosniff браузер угадывает тип файла и может исполнить загруженный на сайт файл как скрипт. Без Referrer-Policy полный адрес страницы с параметрами (в том числе токены в ссылках) уходит на чужие сайты.",
                              "Without nosniff the browser guesses the file type and may run a file uploaded to the site as a script. Without Referrer-Policy the full page address with its parameters (including tokens in links) goes to other sites."),
    "http.cookie_flags": ("Cookie без Secure может уйти по HTTP и быть перехвачена, без HttpOnly ее читает чужой скрипт при XSS, без SameSite браузер отправляет ее в запросах с чужих сайтов.",
                          "A cookie without Secure may travel over HTTP and be intercepted, without HttpOnly a foreign script reads it through XSS, without SameSite the browser sends it with requests from other sites."),
    "http.cors_reflect": ("Сервер разрешает чтение ответов любому сайту. Вместе с Access-Control-Allow-Credentials: true чужой сайт читает ответы от имени вошедшего пользователя: личные данные, токены, ответы API.",
                          "The server lets any site read its responses. Together with Access-Control-Allow-Credentials: true another site reads responses on behalf of the logged-in user: personal data, tokens, API answers."),
    "http.trace_enabled": ("TRACE возвращает запрос целиком, с заголовками: вместе с другой ошибкой это помогает украсть cookie (Cross-Site Tracing) и показывает заголовки, которые добавляют прокси. Сайту этот метод не нужен.",
                           "TRACE echoes the whole request with its headers: together with another bug it helps steal cookies (Cross-Site Tracing) and shows headers added by proxies. The site does not need this method."),
    "dns.caa_missing": ("Без CAA сертификат на ваш домен может выпустить любой удостоверяющий центр: ошибка или обман одного из сотни УЦ дает чужому сертификат для вашего сайта.",
                        "Without CAA any certificate authority may issue a certificate for your domain: a mistake or fraud at one of a hundred CAs gives someone else a certificate for your site."),
    "dns.dnssec_missing": ("Без подписи ответ DNS можно подменить (отравление кэша, перехват в сети), и пользователей или почту уведут на чужой сервер.",
                           "Without a signature a DNS answer can be spoofed (cache poisoning, interception on the network), sending users or mail to someone else's server."),
    "dns.spf_permissive": ("+all разрешает слать письма от имени домена кому угодно, а ?all никому не запрещает: SPF не защищает от поддельных писем.",
                           "+all allows anyone to send mail on behalf of the domain and ?all forbids no one: SPF does not protect against forged mail."),
    # проверки DNS и security.txt снаружи: передача зоны, захват поддоменов, контакт для сообщений об уязвимостях
    "dns.axfr_open": ("Любой может скачать зону целиком: все имена и адреса, в том числе внутренние и забытые серверы. Это готовая карта для атаки.",
                      "Anyone can download the whole zone with every name and address, including internal and forgotten servers. It is a ready-made map for an attack."),
    "dns.takeover": ("Имя ведет на удаленный ресурс облачного сервиса. Кто угодно может создать ресурс с тем же именем у себя и показывать на вашем поддомене свои страницы: фишинг, кража cookie домена, обход CORS и CSP.",
                     "The name points to a deleted resource of a cloud service. Anyone can create a resource with the same name in their own account and serve their pages on your subdomain: phishing, theft of domain cookies, bypass of CORS and CSP."),
    "http.security_txt_missing": ("Исследователь, нашедший уязвимость, не знает, куда о ней сообщить: письмо уходит в общий ящик или не отправляется вовсе, и уязвимость остается открытой.",
                                  "A researcher who finds a vulnerability does not know where to report it: the message goes to a general mailbox or is never sent, and the vulnerability stays open."),
    "panel.exposed": ("Страница входа в админку - цель подбора паролей и эксплойтов под ее версию: боты ищут такие страницы по всему интернету.",
                      "An admin login page is a target for password guessing and exploits for its version: bots look for such pages across the whole internet."),
    "web.api": ("Описание API показывает все методы с параметрами, включая служебные и забытые: это готовая карта для поиска методов без проверки прав, а консоль Swagger позволяет сразу отправлять запросы.",
                "The API description lists every method with its parameters, including internal and forgotten ones: a ready map for finding methods without access checks, and the Swagger console lets anyone send requests right away."),
    "web.config": ("Служебные файлы в веб-корне раскрывают устройство сайта, пути и версии зависимостей, а нередко и пароли и токены (.npmrc, подключения к базе): по ним ищут уязвимые пакеты и входят в смежные системы.",
                   "Service files in the web root reveal how the site is built, its paths and dependency versions, and often passwords and tokens (.npmrc, database connections): they are used to find vulnerable packages and to get into related systems."),
    "web.log": ("Логи и страницы ошибок показывают стектрейсы, пути на сервере и запросы к базе, а часто и данные пользователей, сессии и токены из запросов.",
                "Logs and error pages show stack traces, server paths and database queries, and often user data, sessions and tokens from requests."),
    "web.metrics": ("Служебные эндпоинты отдают настройки, переменные окружения и адреса внутренних систем, а Actuator с открытыми env или heapdump - пароли и ключи из памяти приложения.",
                    "Service endpoints give out settings, environment variables and internal addresses, and an Actuator with env or heapdump open gives out passwords and keys from the application memory."),
    "web.graphql": ("GET-запросы к GraphQL открывают путь к CSRF, пакетные запросы позволяют подбирать пароли и коды тысячами за один запрос в обход ограничений, а подсказки полей раскрывают схему даже при выключенной интроспекции.",
                    "GET requests to GraphQL open the way to CSRF, batched queries let someone guess passwords and codes by the thousand in one request around rate limits, and field suggestions reveal the schema even with introspection off."),
    "web.wordpress": ("Список пользователей WordPress дает логины для подбора паролей, xmlrpc.php позволяет перебирать сотни паролей за один запрос, а открытые каталоги плагинов, логи и резервные копии раскрывают версии и данные сайта.",
                      "The WordPress user list gives logins for password guessing, xmlrpc.php allows trying hundreds of passwords in one request, and open plugin directories, logs and backups reveal versions and site data."),
    "web.app": ("Приложение отдает данные без входа: задачи и пользователей Jira, репозитории и сниппеты GitLab, содержимое AEM и SharePoint. Это прямая утечка внутренних данных и список логинов для подбора паролей.",
                "The application serves data without login: Jira issues and users, GitLab repositories and snippets, AEM and SharePoint content. It is a direct leak of internal data and a list of logins for password guessing."),
    "web.installer": ("Мастер установки из интернета позволяет кому угодно завершить установку со своими настройками: задать своего администратора или подключить свою базу и получить полный контроль над приложением, а часто и выполнение кода на сервере.",
                      "A setup wizard reachable from the internet lets anyone finish the installation with their own settings: create their own administrator or connect their own database and take full control of the application, often with code execution on the server."),
    "web.secret": ("Ключ уже опубликован: его видит любой посетитель, а боты собирают такие ключи автоматически. Удалить его из кода мало - старый ключ работает, пока его не отзовут у провайдера: по нему читают данные, тратят деньги на облако или рассылают письма от вашего имени.",
                   "The key is already public: any visitor sees it and bots collect such keys automatically. Removing it from the code is not enough - the old key keeps working until it is revoked at the provider: it is used to read data, spend money on cloud resources or send mail on your behalf."),
    "web.sourcemap": ("Карты исходников восстанавливают исходный код фронтенда с комментариями, внутренними адресами API и иногда ключами: по ним проще искать уязвимости и скрытые методы.",
                      "Source maps rebuild the front-end source code with comments, internal API addresses and sometimes keys: they make it easier to look for vulnerabilities and hidden methods."),
    "bitrix.scripts": ("restore.php и bitrixsetup.php работают без входа: через них кто угодно загружает свой архив или ставит продукт поверх сайта, перезаписывает файлы и настройки базы и получает полный контроль над сайтом. Боты ищут эти файлы постоянно.",
                       "restore.php and bitrixsetup.php work without login: through them anyone uploads their own archive or installs the product over the site, overwrites the files and database settings and takes full control of the site. Bots look for these files all the time."),
    "bitrix.files": ("В исходнике dbconn.php и .settings.php лежат логин и пароль базы, в резервной копии - весь сайт вместе с базой (пользователи, заказы, хэши паролей), а логи раскрывают пути на сервере и запросы к базе.",
                     "The dbconn.php and .settings.php source holds the database login and password, a backup holds the whole site with its database (users, orders, password hashes), and logs reveal server paths and database queries."),
    "bitrix.admin": ("Страница входа в админку Битрикса - цель подбора паролей и эксплойтов: боты ищут /bitrix/admin/ по всему интернету, а вход администратора - это управление всем сайтом, вплоть до выполнения PHP-кода из админки.",
                     "The 1C-Bitrix admin login page is a target for password guessing and exploits: bots look for /bitrix/admin/ across the whole internet, and an administrator login controls the whole site, up to running PHP code from the admin area."),
    "bitrix.modules": ("В модуле vote до версии 21.0.100 через доступный скрипт выполняется код на сервере без входа (CVE-2022-27228), эксплойт публичный и массово применялся против сайтов на Битриксе. Сканер не эксплуатирует уязвимость и не видит версию модуля, поэтому доступный скрипт - повод проверить версию.",
                       "In vote module versions before 21.0.100 the reachable script runs code on the server without login (CVE-2022-27228); the exploit is public and was used against 1C-Bitrix sites on a mass scale. The scanner does not exploit the flaw and does not see the module version, so a reachable script is a reason to check the version."),
    "tls.no_tls13": ("TLS 1.3 быстрее и убирает устаревшие алгоритмы; без него клиенты работают по TLS 1.2 с более слабыми настройками.",
                     "TLS 1.3 is faster and drops legacy algorithms; without it clients use TLS 1.2 with weaker settings."),
    "testssl.cbc": ("Шифры в режиме CBC уязвимы к атакам на дополнение (LUCKY13, padding oracle): перехваченный трафик можно частично расшифровать. Современные браузеры работают на GCM и ChaCha20, CBC им не нужен.",
                    "CBC-mode ciphers are open to padding attacks (LUCKY13, padding oracle): intercepted traffic can be partly decrypted. Modern browsers use GCM and ChaCha20 and do not need CBC."),
    "testssl.3des": ("3DES и IDEA шифруют блоками по 64 бита: в длинном соединении блоки начинают повторяться, и часть данных можно восстановить (SWEET32).",
                     "3DES and IDEA use 64-bit blocks: in a long connection blocks start to repeat and part of the data can be recovered (SWEET32)."),
    "testssl.rc4": ("RC4 взломан: из большого объема трафика восстанавливают куки и пароли.",
                    "RC4 is broken: cookies and passwords are recovered from enough traffic."),
    "testssl.weak_ciphers": ("Пустые, экспортные и анонимные шифры не защищают трафик: его читают или подменяют без усилий.",
                             "Null, export and anonymous ciphers do not protect traffic: it can be read or changed with no effort."),
    "testssl.old_tls": ("TLS 1.0 и 1.1 устарели и не поддерживаются современными требованиями.",
                        "TLS 1.0 and 1.1 are deprecated and fail modern requirements."),
    "testssl.legacy_ssl": ("SSL 2.0 и 3.0 взламываются известными атаками.",
                           "SSL 2.0 and 3.0 are broken by known attacks."),
    "k8s.privileged": ("Из привилегированного пода можно выйти на узел кластера.",
                       "A privileged pod can escape to the cluster node."),
    "k8s.hostpath": ("hostPath дает поду доступ к файловой системе узла.",
                     "hostPath gives the pod access to the node file system."),
    "k8s.plain_secret_env": ("Значение видит любой, кто читает поды, в том числе встроенная роль view.",
                             "Anyone who can read pods sees the value, including the built-in view role."),
    "k8s.anonymous_access": ("Права анонимных пользователей доступны любому, кто дотянется до API.",
                             "Anonymous permissions are available to anyone who can reach the API."),
    "k8s.cluster_admin": ("cluster-admin читает все секреты и меняет все в кластере.",
                          "cluster-admin can read all secrets and change everything in the cluster."),
    "k8s.version_eol": ("Для версии вне поддержки больше не выходят исправления безопасности.",
                        "An end-of-life version no longer gets security fixes."),
    # 1С:Предприятие (группы onec.*)
    "onec.publication": ("Веб-клиент 1С - вход в учетную базу (бухгалтерия, зарплата, склад). Боты ищут опубликованные базы по типовым именам, список пользователей /e1cib/users дает готовые логины для подбора паролей, у старых версий платформы есть уязвимости до входа, а пароль по HTTP без TLS перехватывается в сети.",
                         "The 1C web client is the login to the accounting base (bookkeeping, payroll, warehouse). Bots look for published bases by typical names, the /e1cib/users list gives ready logins for password guessing, old platform versions have flaws reachable before login, and a password over HTTP without TLS is intercepted on the network."),
    "onec.interfaces": ("Через стандартный интерфейс OData читаются и меняются справочники, документы и регистры базы: без пароля это утечка всей базы (контрагенты, цены, документы, сотрудники), с паролем - цель подбора. Веб- и HTTP-сервисы работают с теми же данными.",
                        "The standard OData interface reads and changes the catalogs, documents and registers of the base: without a password it leaks the whole base (counterparties, prices, documents, employees), with a password it is a target for guessing. Web and HTTP services work with the same data."),
    "onec.vrd": ("default.vrd раскрывает строку соединения с базой (сервер 1С и имя базы или путь к файловой базе) и иногда пользователя с паролем для автоматического входа: с ним база открывается без подбора.",
                 "default.vrd reveals the connection string of the base (the 1C server and base name or the file base path) and sometimes a user with a password for automatic login: with it the base opens without guessing."),
    "onec.cluster": ("Через порты кластера подключаются клиенты и утилиты администрирования (rac, консоль кластера). Если администратор кластера не назначен, любой из интернета видит и меняет список баз, сеансы и настройки кластера, а клиентские подключения - цель подбора паролей. Сканер к кластеру не подключается: находка - по раскладке открытых портов.",
                     "Clients and administration tools (rac, the cluster console) connect through the cluster ports. If no cluster administrator is set, anyone from the internet sees and changes the base list, sessions and cluster settings, and client connections are a target for password guessing. The scanner does not connect to the cluster: the finding is based on the set of open ports."),
    # почта домена (внешний скан, источники mail и mta_sts)
    "dns.spf_multiple": ("При нескольких записях SPF получатели считают SPF ошибочным (permerror): ваши письма не проходят SPF, а подделка не отсекается.",
                         "With several SPF records receivers treat SPF as a permanent error (permerror): your mail fails SPF and forgeries are not rejected."),
    "dns.spf_lookups": ("Получатель делает не больше 10 запросов DNS на проверку SPF, дальше SPF считается ошибочным: письма легитимных отправителей не проходят SPF.",
                        "A receiver makes at most 10 DNS lookups to check SPF, beyond that SPF is a permanent error: mail from your legitimate senders fails SPF."),
    "dns.spf_include_missing": ("Получатели считают такой SPF ошибочным. Если домена из include нет, его может зарегистрировать кто угодно и слать письма, которые пройдут ваш SPF.",
                                "Receivers treat such SPF as a permanent error. If the included domain does not exist, anyone can register it and send mail that passes your SPF."),
    "dns.dmarc_sp_none": ("Поддельные письма с любого поддомена (например, billing.<домен>) доставляются, хотя основной домен защищен.",
                          "Forged mail from any subdomain (for example billing.<domain>) is delivered although the main domain is protected."),
    "dns.dkim_weak_key": ("Ключ RSA 512 бит раскладывается за часы на арендованных серверах, и с ним поддельные письма проходят DKIM и DMARC. 1024 бит пока держится, но это ниже рекомендованных 2048.",
                          "A 512-bit RSA key can be factored in hours on rented servers, and with it forged mail passes DKIM and DMARC. 1024 bits still holds but is below the recommended 2048."),
    "dns.mta_sts_missing": ("Без MTA-STS отправитель доставит письма на ваш MX без шифрования, если кто-то в сети уберет STARTTLS, и не проверит сертификат: письма можно перехватить.",
                            "Without MTA-STS a sender delivers mail to your MX unencrypted if someone on the path strips STARTTLS, and does not check the certificate: mail can be intercepted."),
    "dns.mta_sts_mx_mismatch": ("В режиме enforce отправители с поддержкой MTA-STS не доставляют почту на MX, которого нет в политике: письма задерживаются и теряются.",
                                "In enforce mode senders that support MTA-STS do not deliver to an MX missing from the policy: mail is delayed and lost."),
    "dns.nomail_spoofable": ("Получатели проверяют SPF и DMARC и у доменов без почты: без запрета от имени домена (например, сайта) можно разослать фишинг, и он пройдет проверки.",
                             "Receivers check SPF and DMARC for domains without mail too: without a ban anyone can send phishing in the name of the domain (for example the site) and it passes the checks."),
    # пограничные устройства и почта (группы edge.*)
    "edge.admin": ("Межсетевые экраны, шлюзы VPN и хосты виртуализации - главная цель массовых атак: у FortiGate, PAN-OS, Cisco ASA, Ivanti, SonicWall и ESXi регулярно выходят уязвимости в интерфейсе управления, которые работают до входа и сразу эксплуатируются. Вход в управление снаружи - еще и цель подбора паролей. Портал VPN для пользователей наружу - штатно, интерфейс управления - нет.",
                   "Firewalls, VPN gateways and virtualization hosts are the main target of mass attacks: FortiGate, PAN-OS, Cisco ASA, Ivanti, SonicWall and ESXi regularly get flaws in the management interface that work before login and are exploited right away. A management login on the internet is also a target for password guessing. A VPN portal for users on the internet is normal, the management interface is not."),
    "edge.eol": ("Для версии вне поддержки больше не выходят исправления безопасности, а серверы Exchange в интернете атакуют массово (ProxyLogon, ProxyShell, ProxyNotShell): новые уязвимости старой версии останутся открытыми.",
                 "An end-of-life version no longer gets security fixes, and Exchange servers on the internet are attacked massively (ProxyLogon, ProxyShell, ProxyNotShell): new flaws in the old version stay open."),
    "edge.winbox": ("Winbox и API дают полное управление маршрутизатором. Старые RouterOS отдавали базу пользователей без входа (CVE-2018-14847), и такие маршрутизаторы массово захватывали в ботнеты. Сканер протокол Winbox не использует: находка - по раскладке открытых портов.",
                    "Winbox and the API give full control of the router. Old RouterOS versions gave out the user database without login (CVE-2018-14847), and such routers were taken over into botnets en masse. The scanner does not use the Winbox protocol: the finding is based on the open ports."),
    "edge.os_eol": ("Для выпуска Windows вне поддержки больше не выходят исправления безопасности: новые уязвимости RDP, SMB, стека TCP/IP и IIS останутся открытыми, а старые серверы Windows в интернете атакуют массово (уязвимость BlueKeep, CVE-2019-0708, в RDP Windows 7, Server 2008 R2 и старше). Версия определена по сети: по рукопожатию RDP без входа или, менее надежно, по версии IIS.",
                    "An out-of-support Windows release no longer gets security fixes: new flaws in RDP, SMB, the TCP/IP stack and IIS stay open, and old Windows servers on the internet are attacked massively (BlueKeep, CVE-2019-0708, in RDP of Windows 7, Server 2008 R2 and older). The version is read from the network: from the RDP handshake without login or, less reliably, from the IIS version."),
    # сертификаты из журналов CT и висящие MX/NS (внешний скан, источники ct, dns_dangling, dns_lame)
    "tls.ct_caa_mismatch": ("УЦ обязан проверять CAA перед выпуском. Сертификат от неразрешенного УЦ значит, что его выпустили в обход вашей политики (с ним можно выдать себя за ваш сайт) или CAA сменили позже - тогда продление у этого УЦ не пройдет и сервис останется без сертификата.",
        "A CA must check CAA before it issues a certificate. A certificate from a CA that is not allowed means it was issued around your policy (and can be used to impersonate your site), or CAA changed later - then renewal at that CA fails and the service is left without a certificate."),
    "dns.mx_dangling": ("Домена почтового сервера нет в DNS: его может зарегистрировать кто угодно, поднять там почтовый сервер и получать письма на ваши адреса - сброс паролей, счета, переписку. На резервный MX письма уходят, когда основной недоступен.",
        "The domain of the mail server does not exist in DNS: anyone can register it, run a mail server there and receive mail sent to your addresses - password resets, invoices, correspondence. A backup MX gets the mail when the main one is unavailable."),
    "dns.mx_unresolvable": ("Отправители не могут доставить письма на такой MX: доставка задерживается, а если рабочих MX нет совсем, почта домена не доходит.",
        "Senders cannot deliver mail to such an MX: delivery is delayed, and if no MX works at all, mail for the domain does not arrive."),
    "dns.ns_dangling": ("Домена DNS-сервера нет в DNS: кто угодно может его зарегистрировать, поднять сервер с этим именем и отвечать за вашу зону - подменять адреса сайта и почты, выпустить сертификат на домен. Резолверы спрашивают NS по очереди, поэтому чужие ответы получит часть пользователей.",
        "The domain of the DNS server does not exist in DNS: anyone can register it, run a server with that name and answer for your zone - change the addresses of the site and mail, get a certificate for the domain. Resolvers ask the NS servers in turn, so part of your users get those answers."),
    "dns.ns_unresolvable": ("Резолверы тратят время на сервер, которого нет: ответы зоны приходят медленнее, а при сбое остальных NS зона недоступна. Если имя лежит в чужом домене, его владелец может создать это имя и отвечать за вашу зону.",
        "Resolvers waste time on a server that does not exist: answers for the zone come slower, and when the other NS servers fail the zone is unavailable. If the name is in someone else's domain, its owner can create the name and answer for your zone."),
    "dns.ns_lame": ("Резолверы спрашивают и этот сервер: ответы зоны идут дольше, часть запросов заканчивается ошибкой, а при сбое остальных NS зона недоступна. Если зону на этом сервере может завести кто-то другой (облачный DNS-хостинг), он сможет отвечать за ваш домен.",
        "Resolvers ask this server too: answers for the zone take longer, some queries fail, and when the other NS servers fail the zone is unavailable. If someone else can create the zone on this server (cloud DNS hosting), they can answer for your domain."),
    # облачные хранилища из ссылок сайта (внешний скан, источник storage)
    "storage.listing": ("Список показывает все файлы бакета, и те, на которые сайт не ссылается: резервные копии, выгрузки, документы. Такие бакеты ищут боты, а файлы из списка скачиваются без ключа.",
        "The list shows every file of the bucket, including files the site never links: backups, exports, documents. Bots search for such buckets, and the listed files download without a key."),
    "storage.takeover": ("Имена бакетов у провайдера общие для всех клиентов: кто угодно создаст бакет с этим именем и будет отдавать посетителям сайта свои файлы. Если ссылка подключает скрипт или стили, чужой код выполнится на страницах сайта: кража сессий и паролей, подмена содержимого.",
        "Bucket names are shared by all customers of the provider: anyone can create a bucket with this name and serve their own files to visitors of the site. If the link loads a script or styles, foreign code runs on the site's pages: stolen sessions and passwords, changed content."),
    # документация API и служебные эндпоинты (внешний скан, группы apidocs.*)
    "apidocs.docs": ("Описание API перечисляет все адреса, параметры и модели данных: атакующему не нужно угадывать, что есть у сервиса, - он сразу ищет операции без входа, методы администратора и внутренние адреса серверов. Операцию, которая по описанию меняет данные без входа, сможет вызвать кто угодно, если сервер и правда ее так обслуживает. Панель сами операции не вызывает: находка - по тексту спецификации.",
        "The API description lists every address, parameter and data model: an attacker does not have to guess what the service has and goes straight for operations without login, admin methods and internal server addresses. An operation that changes data without login according to the description can be called by anyone if the server really serves it that way. The panel does not call the operations: the finding is based on the text of the specification."),
    "apidocs.graphql": ("Интроспекция отдает всю схему GraphQL: запросы, мутации, типы и поля, включая служебные. По ней атакующий сразу видит, какие мутации меняют данные, и подбирает запросы к чужим объектам и тяжелые вложенные запросы. Панель запрашивает только схему методом GET, мутации не выполняются.",
        "Introspection gives out the whole GraphQL schema: queries, mutations, types and fields, internal ones included. With it an attacker sees at once which mutations change data and builds queries for other users' objects and heavy nested queries. The panel only asks for the schema with GET, no mutation is run."),
    "apidocs.actuator": ("Spring Boot Actuator раскрывает устройство приложения: env и configprops - переменные окружения и настройки с паролями баз и ключами, heapdump - дамп памяти с сессиями и секретами, mappings - все маршруты, а loggers, refresh и shutdown меняют работу приложения. Такие эндпоинты регулярно приводят к утечке секретов и захвату сервиса. Панель heapdump не скачивает, значения переменных в находку не попадают.",
        "Spring Boot Actuator exposes the inner workings of the application: env and configprops - environment variables and settings with database passwords and keys, heapdump - a memory dump with sessions and secrets, mappings - every route, and loggers, refresh and shutdown change how the application works. Such endpoints regularly lead to leaked secrets and a taken-over service. The panel does not download heapdump, and the values of the variables do not get into the finding."),
    "apidocs.debug": ("Режим отладки показывает всем список маршрутов приложения, а на ошибках - трассировку, фрагменты кода, настройки и переменные окружения. Это готовая карта приложения и частый источник утечки секретов.",
        "Debug mode shows everyone the list of the application routes, and on errors - the traceback, pieces of code, settings and environment variables. It is a ready map of the application and a common source of leaked secrets."),
    # старые адреса из веб-архива (внешний скан, группы wayback.*)
    "wayback.backup": ("Веб-архив хранит старые адреса сайта годами, и боты перебирают их в поисках резервных копий. Дамп базы или архив сайта отдает все сразу: данные клиентов, хэши паролей, исходный код и настройки с паролями.",
        "The web archive keeps old addresses of the site for years, and bots go through them looking for backups. A database dump or a site archive gives away everything at once: customer data, password hashes, source code and settings with passwords."),
    "wayback.secret": ("Адрес файла лежит в открытом архиве, а сам файл все еще отдается: пароли баз, ключи API и закрытые ключи из него может взять любой. По метаданным .git и .svn восстанавливают исходный код сайта.",
        "The address of the file is in a public archive, and the file is still served: anyone can take the database passwords, API keys and private keys from it. The source code of the site is restored from .git and .svn metadata."),
    "wayback.debug": ("Логи и служебные страницы показывают пути на сервере, версии, запросы к базе, а иногда сессии, токены и данные пользователей. Adminer и phpMyAdmin дают форму входа в базу для подбора паролей.",
        "Logs and service pages show server paths, versions and database queries, and sometimes sessions, tokens and user data. Adminer and phpMyAdmin give a database login form to guess passwords against."),
    "wayback.endpoint": ("Сайт на старую админку или API больше не ссылается, поэтому их не обновляют и не проверяют, а адрес по-прежнему есть в архиве. Забытые версии API часто отдают данные без проверок, которые есть в новой версии.",
        "The site no longer links to the old admin page or API, so nobody updates or checks them, while the address is still in the archive. Forgotten API versions often give out data without the checks the new version has."),
    # пути API из JS-файлов сайта (внешний скан, jsapi.open.*)
    "jsapi.open": ("Код сайта открыт всем, и пути API из него собирают первыми: так находят эндпоинты, которые забыли закрыть входом. Список пользователей, заказов или настроек, который API отдает на простой GET, скачивает любой, а утечка персональных данных - это и штрафы, и уведомление пострадавших.",
        "The code of the site is open to everyone, and API paths are collected from it first: that is how endpoints left without login are found. A list of users, orders or settings that the API gives on a plain GET is downloaded by anyone, and a leak of personal data means fines and notifying the people affected."),
}

# Скрыть версии ПО в заголовках: блок на каждый продукт, который сканер узнал по значению заголовка (version_code)
_V_NGINX = (
    "# nginx, block http\nserver_tokens off;\n"
    "# nginx in front of PHP-FPM or an app: drop X-Powered-By\n"
    "fastcgi_hide_header X-Powered-By;\nproxy_hide_header X-Powered-By;\n"
    "# then: nginx -t && systemctl reload nginx")
_V_APACHE = (
    "# Apache (a2enmod headers)\nServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By\n"
    "# then: apachectl configtest && systemctl reload apache2")
_V_PHP = "# PHP, php.ini (php --ini shows the file), then restart php-fpm\nexpose_php = Off"
# Server: Microsoft-HTTPAPI/2.0 - ответ самого HTTP.sys Windows (IIS, Exchange, WinRM, ADFS), обычно на запрос без
# подходящей привязки сайта; значение 2 убирает заголовок и у таких ответов
_V_HTTPSYS = (
    "# Windows HTTP.sys (Server: Microsoft-HTTPAPI/2.0 - IIS, Exchange, WinRM, ADFS)\n"
    "# PowerShell as administrator:\n"
    "New-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters' "
    "-Name DisableServerHeader -PropertyType DWord -Value 2 -Force\n"
    "# then reboot in a maintenance window (HTTP.sys reads the value at start)")
_V_IIS = (
    "# IIS 10+, web.config of the site (applicationHost.config - for all sites)\n"
    "<system.webServer>\n  <security>\n    <requestFiltering removeServerHeader=\"true\" />\n  </security>\n"
    "  <httpProtocol>\n    <customHeaders>\n      <remove name=\"X-Powered-By\" />\n    </customHeaders>\n"
    "  </httpProtocol>\n</system.webServer>\n"
    "<system.web>\n  <httpRuntime enableVersionHeader=\"false\" />\n</system.web>")
_V_TOMCAT = (
    "# Tomcat, conf/server.xml: own server name on every Connector, no version on error pages\n"
    "<Connector port=\"8080\" protocol=\"HTTP/1.1\" server=\"web\" />\n"
    "<Valve className=\"org.apache.catalina.valves.ErrorReportValve\" showReport=\"false\" "
    "showServerInfo=\"false\" />\n# then restart Tomcat")
_V_EXPRESS = "# Express (Node.js), where the app is created\napp.disable('x-powered-by');"
_V_LIGHTTPD = "# lighttpd, lighttpd.conf\nserver.tag = \"\"\n# then: systemctl reload lighttpd"
_V_JETTY = ("# Jetty, start.ini (or HttpConfiguration in jetty.xml)\njetty.httpConfig.sendServerVersion=false\n"
            "# then restart Jetty")
# продукт не узнан: общий совет для веб-сервера и PHP (как до выбора по продукту)
VERSION_CODE = "\n\n".join((_V_NGINX, _V_APACHE, _V_PHP))
# (подстроки «имя: значение» в нижнем регистре, блок); порядок - порядок блоков в совете
_VERSION_PRODUCTS = (
    (("microsoft-httpapi",), _V_HTTPSYS),
    (("microsoft-iis", "asp.net", "x-aspnet"), _V_IIS),
    (("apache-coyote", "tomcat"), _V_TOMCAT),
    (("nginx", "openresty"), _V_NGINX),
    (("apache",), _V_APACHE),
    (("php",), _V_PHP),
    (("express",), _V_EXPRESS),
    (("lighttpd",), _V_LIGHTTPD),
    (("jetty",), _V_JETTY),
)
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def version_code(headers: list[tuple[str, str]]) -> str:
    """Строки «как скрыть версию» для заголовков, которые нашел сканер: (имя, значение). Значение - недоверенный
    ввод: по нему только выбираются готовые блоки, в текст совета оно не попадает. Имя попадает (заголовок без
    известного продукта), только если это имя заголовка. Ничего не узнано - общий VERSION_CODE."""
    blocks: list[str] = []
    other: list[str] = []
    for name, value in headers:
        low = f"{name}: {value}".lower()
        hits = [b for keys, b in _VERSION_PRODUCTS if any(k in low for k in keys)]
        if "apache-coyote" in low and _V_APACHE in hits:
            hits.remove(_V_APACHE)  # Apache-Coyote - это Tomcat, а не httpd
        blocks += [b for b in hits if b not in blocks]
        if not hits and name.lower() not in ("server", "x-powered-by") and _HEADER_NAME.fullmatch(name) \
                and name not in other:
            other.append(name)
    if other:
        blocks.append(f"# {', '.join(other)}: no setting known for this software - drop the header in the reverse "
                      "proxy in front of it\n# nginx\n" + "".join(f"proxy_hide_header {n};\n" for n in other)
                      + "# Apache (a2enmod headers)\n" + "\n".join(f"Header always unset {n}" for n in other))
    return "\n\n".join(blocks) if blocks else VERSION_CODE
# Обновить JS-библиотеки сайта: по библиотекам из улик задачи weblib.update (tasks.describe)
WEBLIB_CODE = (
    "# npm or yarn, in the project that builds the site (package.json), then rebuild and deploy\n"
    "npm install <library>@<fixed version>\n# yarn add <library>@<fixed version>\n"
    "npm ls <library>   # no older copy left in the dependency tree\nnpm run build\n\n"
    "# a CDN link in the page template: change the version in the address\n"
    "<script src=\"https://cdn.example.invalid/npm/<library>@<fixed version>/dist/<file>.min.js\"></script>\n\n"
    "# WordPress: the library comes with the core, a plugin or a theme - update them\n"
    "wp core update && wp plugin update --all && wp theme update --all")
_LIB_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_LIB_VERSION = re.compile(r"[0-9][0-9a-z.+-]{0,39}")


def weblib_code(libs: list[tuple[str, str]]) -> str:
    """WEBLIB_CODE с найденными библиотеками: (имя npm, версия с исправлением). Значения пришли из сопоставления
    (имя проверено matcher-ом), но в команду попадают только по строгому шаблону; иначе - общий текст."""
    pairs: list[str] = []
    for name, fix in libs:
        if _LIB_NAME.fullmatch(name or ""):
            pair = f"{name}@{fix if _LIB_VERSION.fullmatch(fix or '') else 'latest'}"
            if pair not in pairs:
                pairs.append(pair)
    if not pairs:
        return WEBLIB_CODE
    names = " ".join(dict.fromkeys(p.rsplit("@", 1)[0] for p in pairs))
    return WEBLIB_CODE.replace("npm install <library>@<fixed version>", f"npm install {' '.join(pairs)}", 1) \
        .replace("# yarn add <library>@<fixed version>", f"# yarn add {' '.join(pairs)}", 1) \
        .replace("npm ls <library>", f"npm ls {names}", 1)


# Обновить CMS, плагины WordPress и веб-приложения: по продуктам из улик задачи tech.update (tasks.describe)
TECH_CODE = (
    "# WordPress (WP-CLI, from the site directory; make a backup first)\n"
    "wp plugin update <plugin>\nwp core update && wp core update-db\n"
    "wp plugin list --update=available   # what else is outdated\n\n"
    "# other CMS and web applications: upgrade from the vendor package or release,\n"
    "# then check the version the site reports\n"
    "curl -skI https://<site>/ | grep -i -E 'server|x-powered-by|x-generator'")
_WP_PLUGIN = re.compile(r"WordPress plugin ([a-z0-9][a-z0-9_-]{0,79})")


def tech_code(products: list[str]) -> str:
    """TECH_CODE с найденными плагинами WordPress (название «WordPress plugin <slug>» из сопоставления).
    В команду slug попадает только по строгому шаблону."""
    slugs = list(dict.fromkeys(m.group(1) for name in products if (m := _WP_PLUGIN.fullmatch(name or ""))))
    if not slugs:
        return TECH_CODE
    return TECH_CODE.replace("wp plugin update <plugin>", f"wp plugin update {' '.join(slugs)}", 1)


# Заголовок CSP и прочие заголовки безопасности
_CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
CSP_CODE = (
    "# nginx, server block. A strict policy can break inline scripts: first send it as\n"
    "# Content-Security-Policy-Report-Only, check the browser console, then switch.\n"
    f"add_header Content-Security-Policy \"{_CSP}\" always;\n"
    "# other security headers\n"
    "add_header X-Content-Type-Options \"nosniff\" always;\n"
    "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
    "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache, VirtualHost or .htaccess (a2enmod headers)\n"
    f"Header always set Content-Security-Policy \"{_CSP}\"\n"
    "Header always set X-Content-Type-Options \"nosniff\"\n"
    "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
    "Header always set X-Frame-Options \"SAMEORIGIN\"\n"
    "# then: apachectl configtest && systemctl reload apache2")
# CSP только в режиме Report-Only: та же политика заголовком Content-Security-Policy
CSP_REPORT_ONLY_CODE = (
    "# nginx, server block: send the policy you already have as Content-Security-Policy\n"
    "# instead of add_header Content-Security-Policy-Report-Only \"<policy>\" always;\n"
    "add_header Content-Security-Policy \"<policy>\" always;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache, VirtualHost or .htaccess (a2enmod headers)\n"
    "Header always set Content-Security-Policy \"<policy>\"\n"
    "# then: apachectl configtest && systemctl reload apache2\n\n"
    "# inline scripts: instead of 'unsafe-inline' put a random per-response nonce into the policy\n"
    "# and the same value into each <script> tag of the page\n"
    "# script-src 'self' 'nonce-<random>'   <script nonce=\"<random>\">...</script>")
# Заголовки X-Content-Type-Options и Referrer-Policy (задача http.security_headers)
SECURITY_HEADERS_CODE = (
    "# nginx, server block\n"
    "add_header X-Content-Type-Options \"nosniff\" always;\n"
    "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache, VirtualHost or .htaccess (a2enmod headers)\n"
    "Header always set X-Content-Type-Options \"nosniff\"\n"
    "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n"
    "# then: apachectl configtest && systemctl reload apache2")
# Флаги cookie: в обратном прокси или в приложении (PHP)
COOKIE_CODE = (
    "# nginx 1.19.3+, location with proxy_pass\n"
    "proxy_cookie_flags ~ secure httponly samesite=lax;\n\n"
    "# Apache (a2enmod headers)\n"
    "Header always edit Set-Cookie ^(.*)$ \"$1; Secure; HttpOnly; SameSite=Lax\"\n\n"
    "# PHP, php.ini (session cookie)\n"
    "session.cookie_secure = 1\n"
    "session.cookie_httponly = 1\n"
    "session.cookie_samesite = \"Lax\"")
# CORS: только свои адреса, без отражения присланного Origin
CORS_CODE = (
    "# nginx, block http: list only your own front-end origins\n"
    "map $http_origin $cors_origin {\n"
    "    default \"\";\n"
    "    \"https://app.example.invalid\" $http_origin;\n"
    "    \"https://admin.example.invalid\" $http_origin;\n"
    "}\n"
    "# server or location block: an unknown Origin gets no CORS headers\n"
    "add_header Access-Control-Allow-Origin $cors_origin always;\n"
    "add_header Vary Origin always;\n"
    "# only if the front-end really sends cookies to this API:\n"
    "# add_header Access-Control-Allow-Credentials \"true\" always;\n"
    "# then: nginx -t && systemctl reload nginx")
# TRACE: Apache и IIS; nginx сам отвечает 405, значит 200 отдает не он
TRACE_CODE = (
    "# Apache, apache2.conf or httpd.conf\n"
    "TraceEnable off\n"
    "# then: apachectl configtest && systemctl reload apache2\n\n"
    "# IIS, web.config of the site\n"
    "<system.webServer>\n  <security>\n    <requestFiltering>\n      <verbs>\n"
    "        <add verb=\"TRACE\" allowed=\"false\" />\n"
    "      </verbs>\n    </requestFiltering>\n  </security>\n</system.webServer>\n\n"
    "# nginx answers TRACE with 405 itself: a 200 comes from whatever serves this port instead of nginx\n"
    "# (an application server, another proxy or a load balancer) - turn TRACE off there")
CAA_CODE = (
    "; CAA records on the domain: only your CA may issue certificates\n"
    "example.invalid.  CAA 0 issue \"letsencrypt.org\"\n"
    "example.invalid.  CAA 0 iodef \"mailto:security@example.invalid\"\n"
    "; one issue record per CA you use; wildcard certificates - issuewild")
SPF_STRICT_CODE = (
    "; end the SPF record with -all (~all while you check the DMARC reports)\n"
    "example.invalid.  TXT  \"v=spf1 mx include:_spf.example.invalid -all\"")
# Почта домена: SPF, DMARC, DKIM, MTA-STS, TLS-RPT (внешний скан, источники mail и mta_sts)
SPF_ONE_CODE = (
    "; one SPF record, at most 10 include/a/mx/ptr/exists/redirect in it and in the records it includes\n"
    "example.invalid.  TXT  \"v=spf1 ip4:192.0.2.0/24 include:_spf.example.invalid -all\"\n"
    "; check the count: dig +short TXT example.invalid, then every include")
DMARC_STRICT_CODE = (
    "; one policy for the domain and its subdomains, for every message\n"
    "_dmarc.example.invalid.  TXT  \"v=DMARC1; p=reject; rua=mailto:dmarc@example.invalid\"")
DKIM_KEY_CODE = (
    "# OpenDKIM: a new 2048-bit key under a new selector\n"
    "opendkim-genkey -b 2048 -d example.invalid -s mail2026\n"
    "# publish mail2026.txt as mail2026._domainkey TXT, switch signing to it (KeyTable),\n"
    "# then remove the old selector record; Yandex 360, Google, Microsoft 365 - generate the key in their admin area")
MTA_STS_CODE = (
    "; DNS: the policy id changes with every policy edit\n"
    "_mta-sts.example.invalid.    TXT  \"v=STSv1; id=20261208\"\n"
    "_smtp._tls.example.invalid.  TXT  \"v=TLSRPTv1; rua=mailto:tls-reports@example.invalid\"\n"
    "# https://mta-sts.example.invalid/.well-known/mta-sts.txt (text/plain, valid certificate, no redirect)\n"
    "version: STSv1\nmode: enforce\nmx: mx1.example.invalid\nmx: *.mail.example.invalid\nmax_age: 604800")
NOMAIL_CODE = (
    "; the domain sends and receives no mail\n"
    "example.invalid.         TXT  \"v=spf1 -all\"\n"
    "_dmarc.example.invalid.  TXT  \"v=DMARC1; p=reject\"\n"
    "example.invalid.         MX   0 .")
# Передача зоны только вторичным DNS-серверам
AXFR_CODE = (
    "# BIND, named.conf: no transfers by default, only to the secondary server for the zone\n"
    "options {\n    allow-transfer { none; };\n};\n"
    "zone \"example.invalid\" {\n    type primary;\n    file \"/etc/bind/db.example.invalid\";\n"
    "    allow-transfer { 192.0.2.54; };   # secondary DNS (or key \"transfer-key\"; with TSIG)\n};\n"
    "# then: named-checkconf && rndc reload\n\n"
    "# PowerDNS, pdns.conf\n"
    "allow-axfr-ips=192.0.2.54/32\n\n"
    "# Windows DNS: zone properties - Zone Transfers - Only to the following servers")
# Сертификаты из CT и висящие MX/NS (внешний скан, источники ct, dns_dangling, dns_lame)
CT_CAA_CODE = (
    "; one issue record per CA you use, issuewild - for wildcard certificates\n"
    "example.invalid.  CAA 0 issue \"letsencrypt.org\"\n"
    "example.invalid.  CAA 0 issue \"sectigo.com\"\n"
    "example.invalid.  CAA 0 iodef \"mailto:security@example.invalid\"\n"
    "# certificates of the domain in the CT logs: https://crt.sh/?q=example.invalid\n"
    "# a certificate nobody ordered: ask its CA to revoke it (crt.sh shows the CA and the serial number)")
MX_CODE = (
    "; MX only to existing mail servers\n"
    "example.invalid.  MX  10 mx1.example.invalid.\n"
    "; delete the record that points to a missing name or a free domain\n"
    "; example.invalid.  MX  20 mx.old-provider.example.\n"
    "dig +short MX example.invalid\n"
    "dig +short NS old-provider.example   # empty and NXDOMAIN - anyone can register it")
NS_CODE = (
    "; NS only to DNS servers that serve the zone - in the zone and at the registrar\n"
    "example.invalid.  NS  ns1.example.invalid.\n"
    "example.invalid.  NS  ns2.example.invalid.\n"
    "; delete the server of the old provider\n"
    "; example.invalid.  NS  ns.old-dns.example.\n"
    "whois example.invalid | grep -i 'name server'   # the delegation at the registrar\n"
    "for ns in $(dig +short NS example.invalid); do echo \"$ns\"; dig +norec +short SOA example.invalid @\"$ns\"; done")
# Висящий CNAME: удалить запись или вернуть ресурс
TAKEOVER_CODE = (
    "; delete the record that points to the deleted resource\n"
    "; old.example.invalid.  CNAME  old-app.azurewebsites.net.\n"
    "; check before and after: the name must not point to a name that does not exist\n"
    "dig +short CNAME old.example.invalid\n"
    "dig old-app.azurewebsites.net | grep status   # NXDOMAIN - the resource is gone")
SECURITY_TXT_CODE = (
    "# /.well-known/security.txt (RFC 9116), text/plain over HTTPS\n"
    "Contact: mailto:security@example.invalid\n"
    "Expires: 2027-12-31T23:59:59Z\n"
    "Preferred-Languages: ru, en\n"
    "Canonical: https://example.invalid/.well-known/security.txt\n\n"
    "# nginx, server block\n"
    "location = /.well-known/security.txt {\n    alias /var/www/security.txt;\n    default_type text/plain;\n}")
PANEL_CODE = (
    "# nginx, server or location block of the panel\n"
    "allow 203.0.113.0/24;   # admin network or VPN\n"
    "deny all;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4, VirtualHost of the panel\n"
    "<Location \"/\">\n  Require ip 203.0.113.0/24\n</Location>")
# Открытые файлы, API и секреты сайта (группы web.*): запрет скрытых и служебных файлов в веб-сервере.
# /.well-known/ (ACME, security.txt) остается доступным.
_WEB_DENY_NGINX = (
    "# nginx, server block: hidden files and directories (.git, .env, .idea, .npmrc), except /.well-known/\n"
    "location ~ /\\.(?!well-known/) {\n    deny all;\n    return 404;\n}\n"
    "location ~* \\.(map|git|env|log|sql|bak)$ {\n    deny all;\n    return 404;\n}\n")
_WEB_DENY_APACHE = (
    "# Apache 2.4, VirtualHost or .htaccess\n"
    "RedirectMatch 404 \"/\\.(?!well-known/)\"\n"
    "<FilesMatch \"\\.(map|git|env|log|sql|bak)$\">\n    Require all denied\n</FilesMatch>\n")
_RELOAD = "# then: nginx -t && systemctl reload nginx (Apache - apachectl configtest && systemctl reload apache2)"
WEB_CONFIG_CODE = (
    _WEB_DENY_NGINX
    + "# project files that are not part of the site\n"
    "location ~* /(composer\\.(json|lock)|package(-lock)?\\.json|yarn\\.lock|nginx\\.conf)$ {\n"
    "    deny all;\n    return 404;\n}\n\n"
    + _WEB_DENY_APACHE + "\n"
    "# better - publish only the build directory (public/, dist/) as the web root\n" + _RELOAD)
WEB_LOG_CODE = (
    "# turn off debug mode and detailed error pages in production\n"
    "# Rails - config.consider_all_requests_local = false; Laravel - APP_DEBUG=false\n"
    "# Django - DEBUG = False; Bottle - bottle.debug(False); PHP - display_errors = Off, Xdebug not installed\n"
    "# Symfony/Twig - APP_ENV=prod, APP_DEBUG=0\n\n"
    "# keep logs outside the web root (/var/log/<app>/) and deny the ones left there\n"
    + _WEB_DENY_NGINX + "\n" + _WEB_DENY_APACHE + _RELOAD)
WEB_API_CODE = (
    "# nginx: API docs only from the developer network\n"
    "location ~* ^/(swagger|swagger-ui|api-docs|v[23]/api-docs|openapi|redoc|asyncapi) {\n"
    "    allow 203.0.113.0/24;   # developer network or VPN\n"
    "    deny all;\n"
    "    # proxy_pass ... as in the API location\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# or turn the docs off in the application\n"
    "# Spring Boot (springdoc) - springdoc.api-docs.enabled=false, springdoc.swagger-ui.enabled=false\n"
    "# ASP.NET Core - call app.UseSwagger() and UseSwaggerUI() only when app.Environment.IsDevelopment()\n"
    "# FastAPI - FastAPI(docs_url=None, redoc_url=None, openapi_url=None)\n"
    "# WCF/ASMX - httpGetEnabled=\"false\" in serviceMetadata, remove the Documentation protocol from webServices")
WEB_METRICS_CODE = (
    "# nginx: service endpoints only from the monitoring network\n"
    "location ~ ^/(actuator|metrics|prometheus|server-status|nginx_status|stats|status) {\n"
    "    allow 203.0.113.0/24;   # monitoring network\n"
    "    deny all;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Spring Boot, application.properties: only health over the web, management on its own port\n"
    "management.endpoints.web.exposure.include=health\n"
    "management.server.port=8081   # do not publish this port\n\n"
    "# Prometheus, exporters, Kong Admin API, Envoy admin - listen on 127.0.0.1 or the internal network only\n"
    "# Kong - admin_listen = 127.0.0.1:8001; Envoy - admin address 127.0.0.1")
WEB_GRAPHQL_CODE = (
    "// Apollo Server 4\n"
    "new ApolloServer({\n"
    "  schema,\n"
    "  csrfPrevention: true,            // rejects simple GET requests without a preflight header\n"
    "  allowBatchedHttpRequests: false, // the default: do not turn batching on\n"
    "  introspection: false,            // in production\n"
    "})\n"
    "// field suggestions (\"Did you mean ...\"): hide them in production, e.g. GraphQL Armor\n\n"
    "# nginx: GraphQL only by POST\n"
    "location = /graphql {\n    limit_except POST { deny all; }\n    # proxy_pass ...\n}\n"
    "# then: nginx -t && systemctl reload nginx")
WEB_WORDPRESS_CODE = (
    "# nginx, server block of the WordPress site\n"
    "location = /xmlrpc.php { deny all; return 403; }\n"
    "location ~ ^/wp-json/wp/v2/users { deny all; return 403; }\n"
    "if ($args ~* \"(^|&)(author=[0-9]|rest_route=/wp/v2/users)\") { return 403; }\n"
    "autoindex off;\n"
    "location ~* ^/wp-content/.*\\.(log|sql|bak|zip|tar|gz)$ { deny all; return 404; }\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4, .htaccess of the site (before the WordPress block)\n"
    "<Files \"xmlrpc.php\">\n    Require all denied\n</Files>\n"
    "Options -Indexes\n"
    "RewriteEngine On\n"
    "RewriteCond %{QUERY_STRING} (^|&)author=[0-9] [NC]\n"
    "RewriteRule ^ - [F]\n"
    "RewriteRule ^wp-json/wp/v2/users - [F]\n\n"
    "# the block editor reads /wp-json/wp/v2/users for logged-in users: if it breaks,\n"
    "# hide users from anonymous requests with a plugin instead of the rule above\n"
    "# delete installer logs and backups from wp-content (backup plugins: store backups outside the web root)")
WEB_APP_CODE = (
    "# Jira - Permission schemes: remove Browse Projects from \"Anyone on the web\";\n"
    "#        Global permissions: remove Browse users from anyone; turn off public sign-up\n"
    "# GitLab - Admin area > Settings > General > Sign-up restrictions: turn sign-up off;\n"
    "#          Visibility and access controls: restrict the Public visibility level\n"
    "# AEM - deny /bin/querybuilder.json and /bin/querybuilder.feed.servlet in the Dispatcher filters\n"
    "# SharePoint - turn off anonymous access in the web application authentication providers\n"
    "# ASP.NET Core - ASPNETCORE_ENVIRONMENT=Production (no developer exception page)\n\n"
    "# not needed from the internet - only from the admin network or VPN (nginx)\n"
    "allow 203.0.113.0/24;\ndeny all;")
WEB_INSTALLER_CODE = (
    "# nginx: close the setup wizard from the internet until the installation is finished\n"
    "location ~* ^/(install|installer|setup|wp-admin/(install|setup-config)\\.php) {\n"
    "    allow 203.0.113.0/24;   # admin network\n"
    "    deny all;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# finish the setup from the admin network, then delete the installer directory (install/, setup/)\n"
    "# and check the list of administrators for unknown accounts")
WEB_REVOKE_CODE = (
    "# 1. revoke the key at the provider and issue a new one: the old key is already public\n"
    "#    AWS - IAM, Security credentials: deactivate and delete the access key\n"
    "#    GitHub - Settings, Developer settings: delete the token; Stripe - Developers, API keys: roll the key\n"
    "#    Slack, Google Cloud and others - revoke or regenerate the token or API key in the console\n"
    "# 2. check the provider logs (AWS CloudTrail, GitHub audit log, Stripe events) for use of the old key\n"
    "# 3. remove the key from the front-end code and the build, keep it on the server\n"
    "#    (environment variable or secret store) and call the provider from your back-end\n"
    "# 4. a key that has to stay in the browser (Google Maps, Stripe publishable) - restrict it\n"
    "#    by site and API in the provider console\n"
    "# 5. look for the key in the repository and its history\n"
    "git log -p -S '<first characters of the key>' --all")
WEB_SOURCEMAP_CODE = (
    "# do not build source maps for production\n"
    "# Vite - build.sourcemap: false; webpack - devtool: false; Next.js - productionBrowserSourceMaps: false\n"
    "# Angular - \"sourceMap\": false in the production configuration\n\n"
    "# nginx, server block: deny the .map files that are already there\n"
    "location ~* \\.map$ {\n    deny all;\n    return 404;\n}\n\n"
    "# Apache 2.4, VirtualHost or .htaccess\n"
    "<FilesMatch \"\\.map$\">\n    Require all denied\n</FilesMatch>\n" + _RELOAD)
# 1С-Битрикс (группы bitrix.*): удаление служебных скриптов, запрет служебных путей, доступ к админке, обновление
BITRIX_SCRIPTS_CODE = (
    "# on the server: delete the scripts from the site root (bitrixenv - /home/bitrix/www)\n"
    "cd /home/bitrix/www && rm -f restore.php bitrixsetup.php\n\n"
    "# nginx, server block (before location ~ \\.php$): in case the files come back\n"
    "location ~* ^/(restore|bitrixsetup)\\.php$ {\n    deny all;\n    return 404;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# then check the administrators (/bitrix/admin/user_admin.php), the agents (/bitrix/admin/agent_list.php)\n"
    "# and run the file integrity check of the Proactive protection module")
BITRIX_FILES_CODE = (
    "# nginx, server block of the site: service directories, copies of settings and logs\n"
    "# (before the PHP location ~ \\.php$ - nginx takes the first matching regex)\n"
    "location ~* ^/bitrix/(backup|modules|php_interface|managed_cache|stack_cache|local_cache)/ {\n"
    "    deny all;\n    return 404;\n}\n"
    "location ~* ^/bitrix/\\.settings {\n    deny all;\n    return 404;\n}\n"
    "location ~* (\\.(log|bak|old|sql)|~)$ {\n    deny all;\n    return 404;\n}\n"
    "location ~* ^/upload/1c_[a-z_]+/ {   # 1C exchange files\n    deny all;\n    return 404;\n}\n"
    "autoindex off;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4, .htaccess of the site root\n"
    "Options -Indexes\n"
    "<FilesMatch \"(\\.(log|bak|old|sql)|~)$\">\n    Require all denied\n</FilesMatch>\n"
    "# keep the .htaccess files with Deny from all in /bitrix/backup/ and /bitrix/php_interface/\n\n"
    "# on the server: delete copies of the settings, move backups and logs out of the site\n"
    "rm -f /home/bitrix/www/bitrix/php_interface/dbconn.php.bak /home/bitrix/www/bitrix/.settings.php.bak\n"
    "# backups - to the 1C-Bitrix cloud or another storage (Settings, Tools, Backup)\n"
    "# the exception log - a path outside the site in exception_handling of /bitrix/.settings.php\n"
    "# if the dbconn.php or .settings.php source was reachable - change the database password\n"
    "# and put the new one into /bitrix/.settings.php and /bitrix/php_interface/dbconn.php")
BITRIX_ADMIN_CODE = (
    "# nginx, http block: who may open the admin area\n"
    "geo $bx_admin_net {\n    default 0;\n    203.0.113.0/24 1;   # admin network or VPN\n"
    "    198.51.100.10 1;    # the 1C server, if it exchanges via /bitrix/admin/1c_exchange.php\n}\n"
    "map \"$bx_admin_net:$uri\" $bx_admin_deny {\n    default 0;\n    \"~^0:/bitrix/admin/\" 1;\n}\n"
    "# server block of the site: the rule does not change how PHP is handled\n"
    "if ($bx_admin_deny) {\n    return 403;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4 without nginx in front, VirtualHost of the site\n"
    "<Location \"/bitrix/admin/\">\n    Require ip 203.0.113.0/24\n</Location>\n\n"
    "# 1C-Bitrix, Proactive protection: turn on two-step authentication for administrators\n"
    "# and the high security level for the administrators group")
BITRIX_MODULES_CODE = (
    "# 1. a backup and a test copy of the site, then in the admin area\n"
    "#    Platform update (/bitrix/admin/update_system.php) - install all kernel and module updates\n"
    "# 2. check the versions in the module list (/bitrix/admin/module_admin.php)\n"
    "#    vote - 21.0.100 or newer (CVE-2022-27228); fileman - the latest one\n"
    "# 3. a module you do not use (polls) - remove it in the same list, or deny its scripts in nginx\n"
    "location ^~ /bitrix/tools/vote/ {\n    deny all;\n    return 404;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n"
    "# 4. if an old vote version was in use - look for unknown agents (/bitrix/admin/agent_list.php),\n"
    "#    administrators and PHP files in the site directory")
# 1С:Предприятие (группы onec.*): доступ к публикации, OData и сервисам, файл публикации, порты кластера.
# /buh/ - пример имени публикации, 203.0.113.0/24 - сеть офиса или VPN, 198.51.100.10 - сервер интеграции
ONEC_PUBLICATION_CODE = (
    "# nginx in front of the publication (/buh/ - the publication name)\n"
    "location /buh/ {\n    allow 203.0.113.0/24;   # office network or VPN\n    deny all;\n"
    "    proxy_pass http://127.0.0.1:8080;\n}\n"
    "# and HTTP only as a redirect to HTTPS\n"
    "server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4 with the 1C module, httpd.conf - the publication block from webinst\n"
    "<Directory \"C:/inetpub/wwwroot/buh/\">\n    # instead of Require all granted\n"
    "    Require ip 203.0.113.0/24\n</Directory>\n\n"
    "# IIS, web.config of the publication directory (the IP and Domain Restrictions feature)\n"
    "<system.webServer>\n  <security>\n    <ipSecurity allowUnlisted=\"false\">\n"
    "      <add ipAddress=\"203.0.113.0\" subnetMask=\"255.255.255.0\" allowed=\"true\" />\n"
    "    </ipSecurity>\n  </security>\n</system.webServer>\n\n"
    "# 1C: Administration - Users (or Designer - Administration - Users):\n"
    "# clear \"Show in the choice list\" for every user, set strong passwords,\n"
    "# then update the platform on the web server and the 1C server")
ONEC_INTERFACES_CODE = (
    "# default.vrd of the publication: no Usr= and Pwd= in ib=\"...\" (authentication is required),\n"
    "# publish only what is used\n"
    "#   <standardOdata enable=\"false\"/>      - OData is not needed\n"
    "#   <ws pointEnableCommon=\"false\"/>      - web services only by name\n\n"
    "# nginx: OData and services only for the systems that call them\n"
    "location ~ ^/buh/(odata|ws|hs)/ {\n    allow 198.51.100.10;   # integration server\n    deny all;\n"
    "    proxy_pass http://127.0.0.1:8080;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4, httpd.conf\n"
    "<LocationMatch \"^/buh/(odata|ws|hs)/\">\n    Require ip 198.51.100.10\n</LocationMatch>\n\n"
    "# IIS, web.config of the publication: OData is not used\n"
    "<system.webServer>\n  <security>\n    <requestFiltering>\n      <denyUrlSequences>\n"
    "        <add sequence=\"/odata/\" />\n      </denyUrlSequences>\n    </requestFiltering>\n"
    "  </security>\n</system.webServer>\n\n"
    "# 1C: a dedicated user for the integration with the rights to the needed objects only")
ONEC_VRD_CODE = (
    "# nginx: never serve publication descriptors\n"
    "location ~* \\.vrd$ {\n    deny all;\n    return 404;\n}\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache 2.4, httpd.conf\n"
    "<FilesMatch \"\\.vrd$\">\n    Require all denied\n</FilesMatch>\n\n"
    "# IIS, web.config of the publication\n"
    "<system.webServer>\n  <security>\n    <requestFiltering>\n      <fileExtensions>\n"
    "        <add fileExtension=\".vrd\" allowed=\"false\" />\n      </fileExtensions>\n"
    "    </requestFiltering>\n  </security>\n</system.webServer>\n\n"
    "# default.vrd: remove Usr= and Pwd= from ib=\"...\" and change that password in 1C")
ONEC_CLUSTER_CODE = (
    "# Windows server of the 1C cluster, PowerShell as administrator: only from the allowed networks\n"
    "New-NetFirewallRule -DisplayName \"1C cluster\" -Direction Inbound -Protocol TCP "
    "-LocalPort 1540,1541,1545,1560-1591 -RemoteAddress 203.0.113.0/24 -Action Allow\n"
    "# and remove the rules that allow these ports from Any\n"
    "Get-NetFirewallPortFilter | Where-Object LocalPort -in 1540,1541 | Get-NetFirewallRule\n\n"
    "# Linux server of the cluster (nftables)\n"
    "nft add rule inet filter input tcp dport { 1540, 1541, 1545, 1560-1591 } ip saddr != 203.0.113.0/24 drop\n\n"
    "# cluster administrator (or the server administration console, Administrators)\n"
    "rac cluster list\n"
    "rac cluster admin register --cluster=<cluster id> --name=<admin> --pwd=<password> --auth=pwd")
# Пограничные устройства (группы edge.*): управление только из сети администраторов. 203.0.113.0/24 - сеть
# администраторов, wan1/outside/ether1 - внешний интерфейс устройства
EDGE_ADMIN_CODE = (
    "# FortiGate (FortiOS CLI): no management on the external interface, admins only from the admin network\n"
    "config system interface\n    edit \"wan1\"\n        set allowaccess ping\n    next\nend\n"
    "config system admin\n    edit \"admin\"\n        set trusthost1 203.0.113.0 255.255.255.0\n    next\nend\n\n"
    "# Palo Alto PAN-OS: remove the Interface Management profile with HTTPS/SSH from the untrust interface;\n"
    "# Device > Setup > Interfaces > Management: Permitted IP Addresses 203.0.113.0/24, then Commit\n\n"
    "# Cisco ASA: ASDM and SSH only from the admin network\n"
    "no http 0.0.0.0 0.0.0.0 outside\nhttp 203.0.113.0 255.255.255.0 inside\n"
    "ssh 203.0.113.0 255.255.255.0 inside\nwrite memory\n\n"
    "# SonicWall: Network > Interfaces > X1 (WAN): clear HTTPS and SSH management\n\n"
    "# MikroTik RouterOS\n"
    "/ip service set www-ssl address=203.0.113.0/24\n/ip service set winbox address=203.0.113.0/24\n"
    "/ip service disable www,telnet,ftp,api,api-ssl\n\n"
    "# VMware ESXi: the host client only from the admin network (or no publication of 443 at all)\n"
    "esxcli network firewall ruleset set --ruleset-id=vSphereClient --allowed-all=false\n"
    "esxcli network firewall ruleset allowedip add --ruleset-id=vSphereClient --ip-address=203.0.113.0/24\n\n"
    "# Ivanti Connect Secure: the */admin/ sign-in URL only on the internal port\n"
    "# (Authentication > Signing In > Sign-in Policies)\n\n"
    "# Zimbra: the admin console (7071) only from the admin network\n"
    "iptables -A INPUT -p tcp --dport 7071 ! -s 203.0.113.0/24 -j DROP\n\n"
    "# then update the firmware to the latest release of its branch")
EDGE_EOL_CODE = (
    "# Exchange Management Shell: the version of each server\n"
    "Get-ExchangeServer | Format-Table Name, Edition, AdminDisplayVersion\n"
    "# supported is only Exchange Server SE: Version 15.2 (Build 2562.x) and newer\n\n"
    "# until the migration: OWA, ECP and EWS only over VPN or a reverse proxy with pre-authentication,\n"
    "# and the latest security update of the installed version")
EDGE_WINBOX_CODE = (
    "# MikroTik RouterOS: Winbox only from the admin network, API off, drop management ports on the WAN\n"
    "/ip service set winbox address=203.0.113.0/24\n/ip service disable api,api-ssl\n"
    "/ip firewall filter add chain=input in-interface=ether1 protocol=tcp dst-port=8291,8728,8729 "
    "action=drop comment=\"no management from WAN\"\n"
    "/ip firewall filter move [find comment=\"no management from WAN\"] destination=0\n\n"
    "# then update RouterOS and change the passwords of all users\n"
    "/system package update install")
EDGE_OS_EOL_CODE = (
    "# PowerShell on the server: the Windows release and build\n"
    "Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, CSDVersion\n"
    "# (Server 2008 without PowerShell 3: wmic os get Caption,Version,CSDVersion)\n"
    "# supported: Windows Server 2016 (10.0.14393, until 2027-01-12), 2019, 2022 and 2025\n\n"
    "# until the migration: RDP only from the admin network, the server off the internet\n"
    "netsh advfirewall firewall set rule group=\"Remote Desktop\" new remoteip=203.0.113.0/24")
# Только TLS 1.2 и 1.3
PROTOCOLS_CODE = "# nginx\nssl_protocols TLSv1.2 TLSv1.3;\n# Apache\nSSLProtocol -all +TLSv1.2 +TLSv1.3"
# Только AEAD (GCM, ChaCha20) на TLS 1.2, TLS 1.3 как есть: без CBC, 3DES, RC4 и пустых шифров. Очень старые
# клиенты (Windows 7 без обновлений, Android 4) перестанут подключаться.
_AEAD = ("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
         "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305")
CIPHERS_CODE = (
    "# nginx, block http (or the server block)\nssl_protocols TLSv1.2 TLSv1.3;\n"
    f"ssl_ciphers {_AEAD};\nssl_prefer_server_ciphers off;\n"
    "# then: nginx -t && systemctl reload nginx\n\n"
    "# Apache, ssl.conf or the VirtualHost\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n"
    f"SSLCipherSuite {_AEAD}\nSSLHonorCipherOrder off\n"
    "# then: apachectl configtest && systemctl reload apache2")
# Облачные хранилища из ссылок сайта (внешний скан, источник storage)
STORAGE_LISTING_CODE = (
    "# S3 and S3-compatible storage (Yandex, VK Cloud, Selectel, Timeweb, DigitalOcean):\n"
    "# files readable by link, no list - a bucket policy with s3:GetObject only\n"
    '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*",\n'
    '  "Action": "s3:GetObject", "Resource": "arn:aws:s3:::example-bucket/*"}]}\n'
    "# the public-read ACL gives the list too: set the bucket ACL to private\n"
    "aws s3api put-bucket-acl --bucket example-bucket --acl private   # --endpoint-url for other providers\n\n"
    "# Google Cloud Storage: objects readable, no list\n"
    "gcloud storage buckets remove-iam-policy-binding gs://example-bucket --member=allUsers "
    "--role=roles/storage.objectViewer\n"
    "gcloud storage buckets add-iam-policy-binding gs://example-bucket --member=allUsers "
    "--role=roles/storage.legacyObjectReader\n\n"
    "# Azure Blob Storage: access level blob (files by link, no list) or private\n"
    "az storage container set-permission --account-name exampleacc --name media --public-access blob\n\n"
    "# from outside: AccessDenied or NoAuthenticationInformation, not a list\n"
    "curl -s 'https://example-bucket.s3.amazonaws.com/?list-type=2&max-keys=5'")
STORAGE_TAKEOVER_CODE = (
    "# where the site links to the bucket\n"
    "grep -rn 'example-bucket' /var/www/\n"
    "# remove the link, or create the bucket with this name in your account first and keep it\n"
    "aws s3api create-bucket --bucket example-bucket --region eu-west-1 "
    "--create-bucket-configuration LocationConstraint=eu-west-1\n"
    "yc storage bucket create --name example-bucket   # Yandex Object Storage\n"
    "az storage account create --name exampleacc --resource-group example-group   # Azure: the account name\n"
    "# from outside: not NoSuchBucket\n"
    "curl -s -o /dev/null -w '%{http_code}\\n' 'https://example-bucket.s3.amazonaws.com/'")

# Документация API и служебные эндпоинты (группы apidocs.*): выключить в приложении или закрыть путь на прокси.
# 203.0.113.0/24 - сеть администраторов или разработчиков
APIDOCS_DOCS_CODE = (
    "# Spring Boot (springdoc), application.properties of the production profile\n"
    "springdoc.api-docs.enabled=false\nspringdoc.swagger-ui.enabled=false\n\n"
    "# FastAPI\napp = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)\n\n"
    "# ASP.NET Core: Swagger only in development\n"
    "if (app.Environment.IsDevelopment()) { app.UseSwagger(); app.UseSwaggerUI(); }\n\n"
    "# or nginx in front of the application\n"
    "location ~* ^/(swagger|openapi|api-docs|v[23]/api-docs|redoc|docs) {\n"
    "    allow 203.0.113.0/24;\n    deny all;\n    proxy_pass http://app;\n}")
APIDOCS_GRAPHQL_CODE = (
    "// Apollo Server\nnew ApolloServer({ schema, introspection: process.env.NODE_ENV !== 'production' });\n\n"
    "# Spring for GraphQL, application.properties\nspring.graphql.schema.introspection.enabled=false\n\n"
    "# Python (graphql-core: Strawberry, Ariadne, Graphene)\n"
    "from graphql.validation import NoSchemaIntrospectionCustomRule\n"
    "# add NoSchemaIntrospectionCustomRule to the validation rules of the server")
APIDOCS_ACTUATOR_CODE = (
    "# application.properties of the production profile: outside only health and info\n"
    "management.endpoints.web.exposure.include=health,info\n"
    "# Spring Boot 3: never show the values of env and configprops\n"
    "management.endpoint.env.show-values=NEVER\nmanagement.endpoint.configprops.show-values=NEVER\n"
    "# the rest - on a separate management port, not published outside\n"
    "management.server.port=8081\nmanagement.server.address=127.0.0.1")
APIDOCS_DEBUG_CODE = (
    "# Django, settings.py of the production server\nDEBUG = False\nALLOWED_HOSTS = [\"www.example.invalid\"]\n\n"
    "# Rails: run with RAILS_ENV=production, config/environments/production.rb\n"
    "config.consider_all_requests_local = false")
# Старые адреса из веб-архива (группы wayback.*): убрать из веб-корня, запретить в веб-сервере, сменить секреты
WAYBACK_BACKUP_CODE = (
    "# what the web archive remembers about the site (the same query the panel makes)\n"
    "curl -s 'https://web.archive.org/cdx/search/cdx?url=www.example.invalid/&matchType=prefix&collapse=urlkey"
    "&fl=original' | grep -Ei '\\.(sql|dump|bak|old|zip|tar|tgz|gz|7z|rar)$'\n"
    "# move backups and dumps out of the web root\n"
    "mkdir -p /var/backups/site && mv /var/www/html/backup.sql /var/backups/site/\n\n"
    "# nginx: never serve backups and dumps (keep zip out if the site gives archives to visitors)\n"
    "location ~* \\.(sql|dump|bak|old|swp|tar|tgz|gz|zip|7z|rar)$ {\n    deny all;\n}\n"
    "# Apache\n<FilesMatch \"\\.(sql|dump|bak|old|swp|tar|tgz|gz|zip|7z|rar)$\">\n    Require all denied\n</FilesMatch>")
WAYBACK_HIDDEN_CODE = (
    "# nginx: hidden files (.env, .git, .svn, .htpasswd) and copies of configs\n"
    "location ~ /\\.(?!well-known) {\n    deny all;\n}\n"
    "location ~* \\.(php|inc|conf|ini|ya?ml)(\\.bak|\\.old|\\.orig|\\.save|~)$ {\n    deny all;\n}\n"
    "# Apache\n<FilesMatch \"^\\.\">\n    Require all denied\n</FilesMatch>\n\n"
    "# then change every password, key and token from the file: it is already public")
WAYBACK_DEBUG_CODE = (
    "# remove leftovers from the web root\nrm /var/www/html/phpinfo.php /var/www/html/adminer.php\n"
    "# PHP: the log outside the web root (php.ini)\nerror_log = /var/log/php/error.log\n\n"
    "# nginx: logs and service pages only from the admin network\n"
    "location ~* (\\.log$|/phpinfo\\.php$|/adminer[^/]*\\.php$|/phpmyadmin/) {\n"
    "    allow 203.0.113.0/24;   # admins\n    deny all;\n}\n"
    "# Apache server-status\n<Location \"/server-status\">\n    Require ip 203.0.113.0/24\n</Location>")
WAYBACK_ENDPOINT_CODE = (
    "# nginx: the old admin page only from the admin network, the old API version is gone (410)\n"
    "location /old-admin/ {\n    allow 203.0.113.0/24;   # admins\n    deny all;\n}\n"
    "location /api/v1/ {\n    return 410;\n}")
# Пути API из JS-файлов сайта (jsapi.open.*): вход в самом приложении, на прокси - закрыть служебный путь
JSAPI_CODE = (
    "# check from outside, without cookies and tokens: 401 or 403 is expected\n"
    "curl -s -o /dev/null -w '%{http_code}\\n' https://www.example.invalid/api/v1/users\n\n"
    "# Express: the auth middleware before the routes\napp.use('/api', requireAuth)\n\n"
    "# Django REST Framework, settings.py\nREST_FRAMEWORK = {\n"
    "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],\n}\n\n"
    "# nginx: an internal API path only from the office network\n"
    "location /api/internal/ {\n    allow 203.0.113.0/24;   # office\n    deny all;\n}")

# Короткие примеры правок: только текст, панель их не выполняет
CODE = {
    "docker.port_bypass_firewall": (
        "# docker-compose.yml: publish only on localhost (behind a reverse proxy)\n"
        "ports:\n  - \"127.0.0.1:8080:80\"\n"
        "# or filter published ports in the DOCKER-USER chain:\n"
        "iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 8080 ! -s 203.0.113.10 -j DROP"),
    "docker.socket_mount": (
        "# instead of mounting /var/run/docker.sock into the app:\n"
        "socket-proxy:\n  image: tecnativa/docker-socket-proxy\n"
        "  environment: { CONTAINERS: 1, POST: 0 }\n"
        "  volumes: [\"/var/run/docker.sock:/var/run/docker.sock:ro\"]"),
    "docker.privileged": (
        "# docker-compose.yml\nprivileged: false\ncap_add: []"),
    "docker.sensitive_mount": (
        "# mount only what is needed, read-only\nvolumes:\n  - \"/var/lib/app/config:/config:ro\""),
    "host.ssh_password_auth": (
        "# /etc/ssh/sshd_config.d/50-hardening.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
        "sshd -t && systemctl reload ssh"),
    "host.ssh_root_password": (
        "# /etc/ssh/sshd_config.d/50-hardening.conf\nPermitRootLogin prohibit-password\n"
        "sshd -t && systemctl reload ssh"),
    "host.ssh_empty_passwords": (
        "# /etc/ssh/sshd_config.d/50-hardening.conf\nPermitEmptyPasswords no\nsshd -t && systemctl reload ssh"),
    "host.reboot_required": "needrestart -r l\nsystemctl reboot",
    "host.auto_updates_off": "apt install unattended-upgrades\ndpkg-reconfigure -plow unattended-upgrades",
    "host.firewall_inactive": "ufw default deny incoming\nufw allow 22/tcp\nufw enable",
    "host.win_reboot_required": "# PowerShell, in a maintenance window\nRestart-Computer",
    "host.win_smb1": ("# PowerShell as administrator\nSet-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n"
                      "Uninstall-WindowsFeature FS-SMB1   # Windows Server; then reboot"),
    "host.win_rdp_no_nla": ("# PowerShell as administrator: require NLA for Remote Desktop\n"
                            "(Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting "
                            "-Filter \"TerminalName='RDP-Tcp'\") | Invoke-CimMethod -MethodName SetUserAuthenticationRequired "
                            "-Arguments @{UserAuthenticationRequired=1}"),
    "host.win_firewall_off": ("# PowerShell as administrator: allow the needed ports first\n"
                              "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True\n"
                              "Get-NetFirewallProfile | Select-Object Name, Enabled"),
    "host.aslr_weak": (
        "echo 'kernel.randomize_va_space = 2' > /etc/sysctl.d/60-aslr.conf\nsysctl --system"),
    "http.hsts_missing": (
        "# nginx, server block on 443\nadd_header Strict-Transport-Security \"max-age=31536000\" always;\n"
        "# Apache, <VirtualHost *:443> (a2enmod headers)\n"
        "Header always set Strict-Transport-Security \"max-age=31536000\""),
    "http.version_disclosure.server": VERSION_CODE,
    "http.version_disclosure.x-powered-by": VERSION_CODE,
    "http.clickjacking": (
        "# nginx, server block\nadd_header Content-Security-Policy \"frame-ancestors 'self'\" always;\n"
        "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
        "# Apache (a2enmod headers)\nHeader always set Content-Security-Policy \"frame-ancestors 'self'\"\n"
        "Header always set X-Frame-Options \"SAMEORIGIN\""),
    "http.csp_missing": CSP_CODE,
    "http.csp_report_only": CSP_REPORT_ONLY_CODE,
    "http.security_headers": SECURITY_HEADERS_CODE,
    "http.cookie_flags": COOKIE_CODE,
    "http.cors_reflect": CORS_CODE,
    "http.trace_enabled": TRACE_CODE,
    "dns.caa_missing": CAA_CODE,
    "dns.spf_permissive": SPF_STRICT_CODE,
    "dns.axfr_open": AXFR_CODE,
    "dns.takeover": TAKEOVER_CODE,
    "http.security_txt_missing": SECURITY_TXT_CODE,
    "panel.exposed": PANEL_CODE,
    "weblib.update": WEBLIB_CODE,
    "tech.update": TECH_CODE,
    "web.api": WEB_API_CODE,
    "web.config": WEB_CONFIG_CODE,
    "web.log": WEB_LOG_CODE,
    "web.metrics": WEB_METRICS_CODE,
    "web.graphql": WEB_GRAPHQL_CODE,
    "web.wordpress": WEB_WORDPRESS_CODE,
    "web.app": WEB_APP_CODE,
    "web.installer": WEB_INSTALLER_CODE,
    "web.secret": WEB_REVOKE_CODE,
    "web.sourcemap": WEB_SOURCEMAP_CODE,
    "bitrix.scripts": BITRIX_SCRIPTS_CODE,
    "bitrix.files": BITRIX_FILES_CODE,
    "bitrix.admin": BITRIX_ADMIN_CODE,
    "bitrix.modules": BITRIX_MODULES_CODE,
    "tls.no_tls13": (
        "# nginx (OpenSSL 1.1.1+)\nssl_protocols TLSv1.2 TLSv1.3;\n"
        "# Apache (OpenSSL 1.1.1+)\nSSLProtocol -all +TLSv1.2 +TLSv1.3"),
    "testssl.old_tls": PROTOCOLS_CODE,
    "testssl.beast": PROTOCOLS_CODE,
    "testssl.fallback_scsv": PROTOCOLS_CODE,
    "testssl.cbc": CIPHERS_CODE,
    "testssl.3des": CIPHERS_CODE,
    "testssl.rc4": CIPHERS_CODE,
    "testssl.weak_ciphers": CIPHERS_CODE,
    "onec.publication": ONEC_PUBLICATION_CODE,
    "onec.interfaces": ONEC_INTERFACES_CODE,
    "onec.vrd": ONEC_VRD_CODE,
    "onec.cluster": ONEC_CLUSTER_CODE,
    "edge.admin": EDGE_ADMIN_CODE,
    "edge.eol": EDGE_EOL_CODE,
    "edge.winbox": EDGE_WINBOX_CODE,
    "edge.os_eol": EDGE_OS_EOL_CODE,
    # почта домена
    "dns.spf_multiple": SPF_ONE_CODE,
    "dns.spf_lookups": SPF_ONE_CODE,
    "dns.spf_include_missing": SPF_ONE_CODE,
    "dns.spf_ptr": SPF_ONE_CODE,
    "dns.dmarc_sp_none": DMARC_STRICT_CODE,
    "dns.dmarc_pct": DMARC_STRICT_CODE,
    "dns.dkim_weak_key": DKIM_KEY_CODE,
    "dns.mta_sts_missing": MTA_STS_CODE,
    "dns.mta_sts_invalid": MTA_STS_CODE,
    "dns.mta_sts_unavailable": MTA_STS_CODE,
    "dns.mta_sts_not_enforced": MTA_STS_CODE,
    "dns.mta_sts_mx_mismatch": MTA_STS_CODE,
    "dns.mta_sts_max_age": MTA_STS_CODE,
    "dns.tlsrpt_missing": MTA_STS_CODE,
    "dns.nomail_spoofable": NOMAIL_CODE,
    # сертификаты из CT и висящие MX/NS
    "tls.ct_caa_mismatch": CT_CAA_CODE,
    "dns.mx_dangling": MX_CODE,
    "dns.mx_unresolvable": MX_CODE,
    "dns.ns_dangling": NS_CODE,
    "dns.ns_unresolvable": NS_CODE,
    "dns.ns_lame": NS_CODE,
    # облачные хранилища из ссылок сайта
    "storage.listing": STORAGE_LISTING_CODE,
    "storage.takeover": STORAGE_TAKEOVER_CODE,
    # документация API и служебные эндпоинты
    "apidocs.docs": APIDOCS_DOCS_CODE,
    "apidocs.graphql": APIDOCS_GRAPHQL_CODE,
    "apidocs.actuator": APIDOCS_ACTUATOR_CODE,
    "apidocs.debug": APIDOCS_DEBUG_CODE,
    # старые адреса из веб-архива
    "wayback.backup": WAYBACK_BACKUP_CODE,
    "wayback.secret": WAYBACK_HIDDEN_CODE,
    "wayback.debug": WAYBACK_DEBUG_CODE,
    "wayback.endpoint": WAYBACK_ENDPOINT_CODE,
    # пути API из JS-файлов сайта
    "jsapi.open": JSAPI_CODE,
}

# Названия и рекомендации своих правил: (ru, en), как RULE_TEXT в frontend/src/labels.ts
RULES: dict[str, tuple[tuple[str, str], tuple[str, str]]] = {
    'exposure.public_port': (('Служебные порты доступны из интернета', 'Service ports are reachable from the internet'),
        ('Закройте порт фаерволом или разрешите его только с доверенных адресов.', 'Close the port with a firewall or allow it only from trusted addresses.')),
    'service.redis_noauth': (('Redis без пароля', 'Redis without a password'),
        ('Задайте requirepass или пользователей ACL, слушайте только localhost или внутренний интерфейс.', 'Set requirepass or ACL users, listen on localhost or an internal interface only.')),
    'service.memcached_open': (('Memcached открыт без аутентификации', 'Memcached open without authentication'),
        ('Привяжите Memcached к localhost, включите SASL или закройте порт фаерволом.', 'Bind Memcached to localhost, enable SASL or close the port with a firewall.')),
    'service.docker_api': (('Docker API без аутентификации', 'Docker API without authentication'),
        ('Никогда не открывайте Docker API по TCP без клиентских сертификатов TLS: это root на хосте.', 'Never expose the Docker API over TCP without TLS client certificates: it is root on the host.')),
    'service.etcd_open': (('etcd без аутентификации', 'etcd without authentication'),
        ('Требуйте клиентские сертификаты и ограничьте доступ к etcd по сети.', 'Require client certificates and restrict network access to etcd.')),
    'service.elasticsearch_open': (('Elasticsearch без аутентификации', 'Elasticsearch without authentication'),
        ('Включите безопасность Elasticsearch (аутентификацию) и ограничьте доступ по сети.', 'Enable Elasticsearch security (authentication) and restrict network access.')),
    'service.kubelet_open': (('API kubelet без аутентификации', 'Kubelet API without authentication'),
        ('Выключите анонимный доступ kubelet (authentication.anonymous.enabled=false) и включите авторизацию Webhook.', 'Disable anonymous kubelet access (authentication.anonymous.enabled=false) and enable Webhook authorization.')),
    'http.hsts_missing': (('Нет заголовка HSTS', 'HSTS header is missing'),
        ('Отдавайте Strict-Transport-Security: max-age=31536000 на HTTPS.', 'Send Strict-Transport-Security: max-age=31536000 over HTTPS.')),
    'http.clickjacking': (('Нет защиты от встраивания (clickjacking)', 'No protection against framing (clickjacking)'),
        ("Отдавайте X-Frame-Options со значением DENY или CSP frame-ancestors 'none'.", "Send X-Frame-Options with the value DENY or CSP frame-ancestors 'none'.")),
    'http.version_disclosure.server': (('Сервер раскрывает версию ПО', 'Server software version is disclosed'),
        ('Скройте версию в настройках того, что ее отдает - веб-сервера, Windows HTTP.sys или приложения (строки ниже - для найденного ПО).', 'Hide the version in the settings of whatever sends it - the web server, Windows HTTP.sys or the application (the lines below are for the software found).')),
    'http.version_disclosure.x-powered-by': (('Заголовок X-Powered-By раскрывает версию', 'X-Powered-By header discloses the version'),
        ('Уберите заголовок X-Powered-By там, где его ставят - в PHP, ASP.NET, Express или веб-сервере (строки ниже - для найденного ПО).', 'Remove the X-Powered-By header where it is set - in PHP, ASP.NET, Express or the web server (the lines below are for the software found).')),
    'exposure.mgmt_service': (('Управляющая служба доступна из интернета', 'Management service is reachable from the internet'),
        ('Разрешите порт только из сети администраторов или через VPN.', 'Allow the port only from the admin network or over VPN.')),
    'svc.update': (('Уязвимые версии служб, доступных из интернета', 'Vulnerable versions of internet-facing services'),
        ('Обновите каждую службу из списка «Что найдено» до версии с исправлением или закройте ее порт от интернета, если служба не нужна снаружи.', 'Upgrade each service from the "What was found" list to the fixed version, or close its port to the internet if the service is not needed outside.')),
    'svc.likely': (('Служба со скрытой версией, вероятно затронута свежей CVE', 'Service with a hidden version is likely affected by a recent CVE'),
        ('Проверьте установленную версию на сервере и обновите, если она в затронутом диапазоне.', 'Check the installed version on the server and upgrade if it is in the affected range.')),
    'weblib.update': (('Устаревшие JS-библиотеки сайта с уязвимостями', 'Outdated JavaScript libraries with vulnerabilities on the site'),
        ('Обновите каждую библиотеку из списка «Что найдено» до версии с исправлением или новее - в package.json проекта или в ссылке на CDN в шаблоне страницы, - пересоберите и выложите сайт (строки ниже).', 'Upgrade each library from the "What was found" list to the fixed version or later - in the project package.json or in the CDN link of the page template - then rebuild and deploy the site (lines below).')),
    'tech.update': (('CMS, плагины WordPress и веб-приложения с уязвимой версией', 'CMS, WordPress plugins and web applications with a vulnerable version'),
        ('Обновите каждый продукт из списка «Что найдено» до версии с исправлением или новее (для WordPress - wp plugin update и wp core update, строки ниже), перед обновлением сделайте резервную копию сайта.', 'Upgrade each product from the "What was found" list to the fixed version or later (for WordPress use wp plugin update and wp core update, lines below), and back up the site before upgrading.')),
    'http.csp_missing': (('Нет заголовка Content-Security-Policy', 'Content-Security-Policy header is missing'),
        ("Отдавайте заголовок Content-Security-Policy (начните с default-src 'self' в режиме Report-Only) и остальные заголовки безопасности (строки ниже).", "Send a Content-Security-Policy header (start with default-src 'self' in Report-Only mode) and the other security headers (lines below).")),
    'http.csp_report_only': (('CSP только в режиме Report-Only', 'Content-Security-Policy is in report-only mode'),
        ("Когда отчеты о нарушениях покажут, что политика не мешает сайту, отдавайте ее заголовком Content-Security-Policy, а не только Content-Security-Policy-Report-Only, и разрешайте свои встроенные скрипты через nonce или хэш вместо 'unsafe-inline' (строки ниже).", "Once the violation reports show the policy does not get in the site's way, send it as Content-Security-Policy, not only Content-Security-Policy-Report-Only, and allow your inline scripts with a nonce or hash instead of 'unsafe-inline' (lines below).")),
    'http.security_headers': (('Добавить заголовки X-Content-Type-Options и Referrer-Policy', 'Add the X-Content-Type-Options and Referrer-Policy headers'),
        ('Отдавайте на всех ответах сайта заголовок X-Content-Type-Options со значением nosniff и Referrer-Policy со значением strict-origin-when-cross-origin или строже (строки ниже).', 'Send X-Content-Type-Options with the value nosniff and Referrer-Policy with strict-origin-when-cross-origin or stricter on all site responses (lines below).')),
    'http.cookie_flags': (('Cookie без флагов Secure, HttpOnly или SameSite', 'Cookies without the Secure, HttpOnly or SameSite flags'),
        ('Ставьте cookie сессии флаги Secure (на HTTPS) и HttpOnly, а также SameSite=Lax или Strict - в настройках приложения или в обратном прокси (строки ниже).', 'Set the Secure (over HTTPS) and HttpOnly flags and SameSite=Lax or Strict on session cookies - in the application settings or in the reverse proxy (lines below).')),
    'http.cors_reflect': (('CORS разрешает запросы с любого сайта', 'CORS allows requests from any site'),
        ('Не отражайте присланный Origin, разрешайте только свой список адресов, а Access-Control-Allow-Credentials отдавайте только им (строки ниже).', 'Do not reflect the request Origin, allow only your own list of origins and send Access-Control-Allow-Credentials only to them (lines below).')),
    'http.trace_enabled': (('Включен метод TRACE', 'The TRACE method is enabled'),
        ('Выключите TRACE (Apache - TraceEnable off, IIS - запрет verb TRACE в requestFiltering). nginx сам отвечает на TRACE кодом 405, поэтому если ответ 200 - выключите метод в том, что обслуживает порт (сервер приложений, другой прокси или балансировщик).', 'Turn TRACE off (Apache - TraceEnable off, IIS - deny the TRACE verb in requestFiltering). nginx itself answers TRACE with 405, so if the answer is 200, turn the method off in whatever serves the port (an application server, another proxy or a load balancer).')),
    'dns.caa_missing': (('Нет записи CAA', 'CAA record is missing'),
        ('Опубликуйте CAA-запись, разрешающую выпуск сертификатов только вашему удостоверяющему центру (строки ниже).', 'Publish a CAA record that allows only your certificate authority to issue certificates (lines below).')),
    'dns.dnssec_missing': (('Зона не подписана DNSSEC', 'The zone is not signed with DNSSEC'),
        ('Включите DNSSEC у DNS-провайдера и опубликуйте запись DS у регистратора домена.', 'Enable DNSSEC at the DNS provider and publish the DS record at the domain registrar.')),
    'dns.spf_permissive': (('SPF разрешает отправку всем (+all или ?all)', 'SPF allows anyone to send (+all or ?all)'),
        ('Перечислите в записи SPF все свои серверы отправки и замените +all или ?all в конце на -all (или ~all на время перехода).', 'List all your sending servers in the SPF record and replace +all or ?all at the end with -all (or ~all during the transition).')),
    'dns.axfr_open': (('DNS-сервер отдает зону целиком (AXFR)', 'DNS server allows zone transfer (AXFR)'),
        ('Разрешите передачу зоны только своим вторичным DNS-серверам (по адресу или ключу TSIG), остальным запретите (строки ниже).', 'Allow zone transfers only to your own secondary DNS servers (by address or TSIG key) and deny them to everyone else (lines below).')),
    'dns.takeover': (('Поддомен можно захватить (висящий CNAME)', 'Subdomain can be taken over (dangling CNAME)'),
        ('Удалите CNAME-запись, которая ведет на удаленный ресурс облачного сервиса, или снова создайте этот ресурс в своей учетной записи. Удаляйте записи DNS вместе с ресурсами, на которые они указывают.', 'Delete the CNAME record that points to the deleted cloud resource, or create that resource again in your own account. Remove DNS records together with the resources they point to.')),
    'http.security_txt_missing': (('Нет действующего файла security.txt', 'No valid security.txt file'),
        ('Опубликуйте /.well-known/security.txt (RFC 9116) с полями Contact и Expires и обновляйте Expires до истечения срока (пример ниже).', 'Publish /.well-known/security.txt (RFC 9116) with the Contact and Expires fields and renew Expires before it runs out (example below).')),
    'panel.exposed': (('Панель управления видна из интернета', 'Admin panel is reachable from the internet'),
        ('Разрешите доступ к панели только из сети администраторов или через VPN, а если панель не нужна - выключите ее.', 'Allow access to the panel only from the admin network or over VPN, and turn the panel off if it is not needed.')),
    'web.api': (('Открыта документация API', 'API documentation is publicly available'),
        ('Выключите документацию и описание API (Swagger UI, OpenAPI, ReDoc, WSDL) в рабочем окружении или разрешите их только из сети разработчиков (строки ниже) и проверьте, что каждый метод API требует авторизации.', 'Turn off the API docs and descriptions (Swagger UI, OpenAPI, ReDoc, WSDL) in production or allow them only from the developer network (lines below), and check that every API method requires authorization.')),
    'web.config': (('Служебные и конфигурационные файлы доступны из интернета', 'Service and configuration files are reachable from the internet'),
        ('Уберите файлы из списка «Что найдено» из веб-корня (публикуйте только каталог сборки) и запретите в веб-сервере отдачу скрытых и служебных файлов (строки ниже). Если в файле были пароли или токены - смените их.', 'Remove the files from the "What was found" list from the web root (publish only the build directory) and deny hidden and service files in the web server (lines below). If a file had passwords or tokens, change them.')),
    'web.log': (('Логи и отладочные страницы доступны из интернета', 'Logs and debug pages are reachable from the internet'),
        ('Выключите режим отладки и подробные страницы ошибок в рабочем окружении, перенесите логи из веб-корня и запретите отдачу файлов .log (строки ниже). Если в логах были сессии, токены или пароли - смените их.', 'Turn off debug mode and detailed error pages in production, move logs out of the web root and deny .log files (lines below). If the logs had sessions, tokens or passwords, change them.')),
    'web.metrics': (('Служебные эндпоинты (метрики, Actuator, статус) доступны из интернета', 'Service endpoints (metrics, Actuator, status) are reachable from the internet'),
        ('Закройте /actuator, /metrics и страницы статуса от интернета (разрешите их только из сети мониторинга, строки ниже), а в Spring Boot оставьте открытым только health.', 'Close /actuator, /metrics and status pages to the internet (allow them only from the monitoring network, lines below), and expose only health in Spring Boot.')),
    'web.graphql': (('Небезопасная настройка GraphQL', 'Insecure GraphQL settings'),
        ('Принимайте запросы GraphQL только методом POST, выключите пакетные запросы (batching) и подсказки полей в рабочем окружении, ограничьте глубину и стоимость запросов (строки ниже).', 'Accept GraphQL requests only by POST, turn off batched queries and field suggestions in production, and limit query depth and cost (lines below).')),
    'web.wordpress': (('WordPress раскрывает пользователей, файлы или служебные адреса', 'WordPress discloses users, files or service endpoints'),
        ('Закройте xmlrpc.php, перечисление авторов (?author= и /wp-json/wp/v2/users) и листинги каталогов, удалите логи установщика и резервные копии из веб-корня (строки ниже).', 'Close xmlrpc.php, author enumeration (?author= and /wp-json/wp/v2/users) and directory listings, and delete installer logs and backups from the web root (lines below).')),
    'web.app': (('Приложение отдает данные без входа', 'The application serves data without login'),
        ('Выключите анонимный доступ и открытую регистрацию в настройках приложения (Jira, GitLab, AEM, SharePoint), ASP.NET Core переведите в окружение Production, а если приложение не нужно в интернете - разрешите его только через VPN (строки ниже).', 'Turn off anonymous access and open sign-up in the application settings (Jira, GitLab, AEM, SharePoint), switch ASP.NET Core to the Production environment, and if the application is not needed on the internet, allow it only over VPN (lines below).')),
    'web.installer': (('Мастер установки доступен из интернета', 'Setup wizard is reachable from the internet'),
        ('Срочно закройте адрес установщика от интернета, завершите установку из сети администраторов и удалите каталог установщика (строки ниже), затем проверьте, что в приложении нет чужих администраторов.', 'Close the installer address to the internet right away, finish the setup from the admin network and delete the installer directory (lines below), then check that the application has no unknown administrators.')),
    'web.secret': (('Ключ или токен в коде страницы', 'Key or token in the page code'),
        ('Сначала отзовите ключ у провайдера и выпустите новый (ключ уже публичный, удалить его из кода недостаточно), затем уберите его из фронтенда и держите на сервере, а в журнале провайдера проверьте, не пользовался ли ключом кто-то чужой (строки ниже).', 'First revoke the key at the provider and issue a new one (the key is already public, removing it from the code is not enough), then remove it from the front-end and keep it on the server, and check the provider log for use of the key by someone else (lines below).')),
    'web.sourcemap': (('Карты исходников (source maps) доступны из интернета', 'Source maps are publicly available'),
        ('Не выкладывайте файлы .map на рабочий сайт (выключите их в сборке или удалите после нее) или запретите их отдачу в веб-сервере (строки ниже).', 'Do not publish .map files on the production site (turn them off in the build or delete them after it) or deny them in the web server (lines below).')),
    'bitrix.scripts': (('Служебные скрипты 1С-Битрикс доступны из интернета (restore.php, bitrixsetup.php)', '1C-Bitrix service scripts are reachable from the internet (restore.php, bitrixsetup.php)'),
        ('Срочно удалите restore.php и bitrixsetup.php из корня сайта (строки ниже), затем проверьте файлы сайта, агентов и список администраторов на чужие изменения.', 'Delete restore.php and bitrixsetup.php from the site root right away (lines below), then check the site files, agents and the administrator list for changes you did not make.')),
    'bitrix.files': (('Файлы 1С-Битрикс доступны из интернета (настройки, резервные копии, логи)', '1C-Bitrix files are reachable from the internet (settings, backups, logs)'),
        ('Удалите копии настроек (.bak, ~) и логи из каталога сайта, перенесите резервные копии из /bitrix/backup/ в облако или за пределы сайта, выключите листинг каталогов и запретите эти пути в веб-сервере (строки ниже). Если был доступен исходник dbconn.php или .settings.php - смените пароль базы данных.', 'Delete copies of the settings (.bak, ~) and logs from the site directory, move backups out of /bitrix/backup/ to cloud storage or outside the site, turn off directory listing and deny these paths in the web server (lines below). If the dbconn.php or .settings.php source was reachable, change the database password.')),
    'bitrix.admin': (('Админка 1С-Битрикс доступна из интернета', '1C-Bitrix admin area is reachable from the internet'),
        ('Разрешите /bitrix/admin/ только из сети администраторов или через VPN (строки ниже) и включите для администраторов двухэтапную авторизацию в модуле «Проактивная защита».', 'Allow /bitrix/admin/ only from the admin network or over VPN (lines below) and turn on two-step authentication for administrators in the Proactive protection module.')),
    'bitrix.modules': (('Доступны скрипты модулей 1С-Битрикс с известными уязвимостями (на разбор)', '1C-Bitrix module scripts with known vulnerabilities are reachable (needs review)'),
        ('Проверьте в админке версии модулей из списка «Что найдено» и установите обновления ядра и модулей через «Обновление платформы» (/bitrix/admin/update_system.php), а неиспользуемые модули удалите или запретите их скрипты в веб-сервере (строки ниже).', 'Check the versions of the modules from the "What was found" list in the admin area and install kernel and module updates via Platform update (/bitrix/admin/update_system.php); remove modules you do not use or deny their scripts in the web server (lines below).')),
    'tls.no_tls13': (('Нет поддержки TLS 1.3', 'TLS 1.3 is not supported'),
        ('Включите TLS 1.3 (в nginx - ssl_protocols TLSv1.2 TLSv1.3, нужен OpenSSL 1.1.1+).', 'Enable TLS 1.3 (in nginx - ssl_protocols TLSv1.2 TLSv1.3, needs OpenSSL 1.1.1+).')),
    'tls.cert_internal_names': (('Сертификат раскрывает внутренние имена', 'Certificate discloses internal host names'),
        ('Выпустите для публичного имени отдельный сертификат без внутренних имен.', 'Issue a separate certificate for the public name without internal names.')),
    'http.dir_listing': (('Включен листинг каталогов', 'Directory listing is enabled'),
        ('Выключите autoindex (nginx) или Options -Indexes (Apache).', 'Turn off autoindex (nginx) or use Options -Indexes (Apache).')),
    'http.no_https_redirect': (('HTTP не перенаправляет на HTTPS', 'HTTP does not redirect to HTTPS'),
        ('Перенаправляйте все запросы по HTTP на HTTPS.', 'Redirect all HTTP requests to HTTPS.')),
    'tls.cert_expired': (('Сертификат TLS истек', 'TLS certificate has expired'),
        ("Перевыпустите сертификат и настройте автопродление (например, Let's Encrypt).", "Reissue the certificate and set up automatic renewal (for example, Let's Encrypt).")),
    'tls.cert_expiring': (('Сертификат TLS скоро истечет', 'TLS certificate expires soon'),
        ('Перевыпустите сертификат и проверьте автопродление.', 'Reissue the certificate and check automatic renewal.')),
    'tls.cert_invalid': (('Сертификат TLS не проходит проверку для этого имени', 'TLS certificate is not trusted for this name'),
        ('Используйте сертификат публичного УЦ, покрывающий это имя.', 'Use a certificate from a public CA that covers this name.')),
    'tls.cert_self_signed': (('Самоподписанный сертификат TLS', 'Self-signed TLS certificate'),
        ('Используйте сертификат доверенного УЦ.', 'Use a certificate from a trusted CA.')),
    'dns.spf_missing': (('Нет записи SPF', 'SPF record is missing'),
        ('Опубликуйте TXT-запись v=spf1 со списком серверов, которым можно отправлять почту.', 'Publish a v=spf1 TXT record listing the servers allowed to send mail.')),
    'dns.dmarc_missing': (('Нет записи DMARC', 'DMARC record is missing'),
        ('Опубликуйте _dmarc TXT v=DMARC1; p=quarantine или p=reject с отчетами.', 'Publish _dmarc TXT v=DMARC1; p=quarantine or p=reject with reporting.')),
    'dns.dmarc_none': (('Политика DMARC p=none', 'DMARC policy is p=none'),
        ('Переведите политику DMARC в quarantine или reject.', 'Move the DMARC policy to quarantine or reject.')),
    'ssh.weak_algorithms': (('SSH-сервер предлагает слабые алгоритмы', 'SSH server offers weak algorithms'),
        ('Уберите перечисленные KexAlgorithms, Ciphers, MACs и HostKeyAlgorithms в sshd_config.', 'Remove the listed KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms in sshd_config.')),
    'ssh.algorithm_recommendations': (('Алгоритмы SSH, не рекомендованные ssh-audit', 'SSH algorithms not recommended by ssh-audit'),
        ('Рассмотрите отключение перечисленных алгоритмов (руководства ssh-audit по усилению).', 'Consider disabling the listed algorithms (see the ssh-audit hardening guides).')),
    'host.reboot_required': (('Нужна перезагрузка: обновления ядра или библиотек не применены', 'Reboot required: kernel or library updates are not applied'),
        ('Перезагрузите сервер в окно обслуживания, чтобы заработали обновленные ядро и библиотеки.', 'Reboot the server in a maintenance window so the updated kernel and libraries are actually used.')),
    'host.os_eol': (('Срок поддержки ОС закончился', 'Operating system is end-of-life'),
        ('Обновите систему до поддерживаемого выпуска: обновления безопасности больше не выходят.', 'Upgrade to a supported release: an EOL system no longer gets security updates.')),
    'host.os_eol_soon': (('Срок поддержки ОС скоро закончится', 'Operating system support ends soon'),
        ('Запланируйте обновление до поддерживаемого выпуска.', 'Plan the upgrade to a supported release.')),
    'host.ssh_empty_passwords': (('SSH разрешает пустые пароли', 'SSH allows empty passwords'),
        ('Задайте PermitEmptyPasswords no в sshd_config.', 'Set PermitEmptyPasswords no in sshd_config.')),
    'host.ssh_root_password': (('SSH пускает root по паролю', 'SSH allows root login with a password'),
        ('Задайте PermitRootLogin prohibit-password (или no) и входите по ключам.', 'Set PermitRootLogin prohibit-password (or no) and use keys.')),
    'host.ssh_root_login': (('SSH пускает root', 'SSH allows root login'),
        ('Задайте PermitRootLogin prohibit-password или no; входите пользователем и используйте sudo.', 'Set PermitRootLogin prohibit-password or no; log in as a user and use sudo.')),
    'host.ssh_password_auth': (('SSH принимает пароли', 'SSH accepts passwords'),
        ('Оставьте вход только по ключам: PasswordAuthentication no и KbdInteractiveAuthentication no.', 'Use key authentication only: PasswordAuthentication no and KbdInteractiveAuthentication no.')),
    'host.uid0_extra': (('Лишние учетки с UID 0', 'Extra accounts with UID 0'),
        ('UID 0 должен быть только у root. Удалите лишние учетки или дайте им свой UID.', 'Only root may have UID 0. Remove the extra accounts or give them their own UID.')),
    'host.empty_password': (('Учетки с пустым паролем', 'Accounts with an empty password'),
        ('Задайте пароль или заблокируйте учетку (passwd -l).', 'Set a password or lock the account (passwd -l).')),
    'host.sudo_nopasswd': (('sudo без пароля', 'sudo without password'),
        ('Проверьте, что sudo без пароля действительно нужен, и ограничьте правило точными командами и аргументами.', 'Check that passwordless sudo is really needed; limit it to exact commands and arguments.')),
    'host.docker_group': (('Пользователи в группе docker (равно root)', 'Users in the docker group (root equivalent)'),
        ('Членство в docker дает полный root. Оставьте только тех, кому это действительно нужно, или используйте rootless Docker.', 'Membership in docker gives full root access. Keep only those who really need it, or use rootless Docker.')),
    'host.firewall_inactive': (('Нет фаервола перед открытыми службами', 'No host firewall in front of exposed services'),
        ('Включите ufw/firewalld или цепочку input в nftables с политикой drop и разрешите только нужные порты.', 'Enable ufw/firewalld or an nftables input chain with policy drop and allow only the ports that must be reachable.')),
    'host.cpu_vulnerable': (('Уязвимости процессора без защиты', 'CPU vulnerabilities without mitigation'),
        ('Обновите ядро и микрокод процессора (intel-microcode/amd64-microcode, прошивку гипервизора для ВМ) и перезагрузите.', 'Update the kernel and CPU microcode (intel-microcode/amd64-microcode, hypervisor firmware for VMs) and reboot.')),
    'host.aslr_weak': (('ASLR ослаблен', 'ASLR is weakened'),
        ('Задайте kernel.randomize_va_space = 2.', 'Set kernel.randomize_va_space = 2.')),
    'host.ms_product_eol': (('Срок поддержки продукта Microsoft закончился', 'Microsoft product is end-of-life'),
        ('Переведите продукт на поддерживаемую версию: Exchange 2016/2019 - на Exchange Server Subscription Edition, SQL Server - на поддерживаемый выпуск или подписку ESU, .NET - на поддерживаемую LTS.', 'Move the product to a supported version: Exchange 2016/2019 to Exchange Server Subscription Edition, SQL Server to a supported release or an ESU subscription, .NET to a supported LTS release.')),
    'host.ms_product_eol_soon': (('Срок поддержки продукта Microsoft скоро закончится', 'Microsoft product support ends soon'),
        ('Запланируйте переход на поддерживаемую версию до окончания поддержки.', 'Plan the move to a supported version before support ends.')),
    'host.win_reboot_required': (('Нужна перезагрузка, чтобы применить обновления Windows', 'Restart required to apply Windows updates'),
        ('Перезагрузите сервер в окно обслуживания: установленные обновления Windows работают только после перезагрузки.', 'Restart the server in a maintenance window: installed Windows updates take effect only after the reboot.')),
    'host.win_smb1': (('Включен SMBv1', 'SMBv1 is enabled'),
        ('Выключите SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) и удалите компонент SMB 1.0/CIFS.', 'Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and remove the SMB 1.0/CIFS feature.')),
    'host.win_rdp_no_nla': (('RDP пускает без проверки подлинности на уровне сети (NLA)', 'RDP accepts connections without Network Level Authentication'),
        ('Включите NLA для удаленного рабочего стола и пускайте RDP только из сети администраторов или через VPN.', 'Require NLA for Remote Desktop and allow RDP only from the admin network or VPN.')),
    'host.win_firewall_off': (('Брандмауэр Windows выключен для сетевого профиля', 'Windows Firewall is off for a network profile'),
        ('Включите брандмауэр Windows для всех профилей и разрешите только нужные порты.', 'Turn Windows Firewall on for every profile and allow only the ports that must be reachable.')),
    'host.auto_updates_off': (('Автоматические обновления безопасности выключены', 'Automatic security updates are off'),
        ('Включите unattended-upgrades для обновлений безопасности или ставьте обновления по расписанию.', 'Enable unattended-upgrades for security updates or make sure updates are installed on a schedule.')),
    'docker.tcp_api': (('Docker API слушает TCP без TLS', 'Docker API listens on TCP without TLS'),
        ('Уберите -H tcp:// из настроек демона или включите tlsverify с клиентскими сертификатами: доступ к API равен root на хосте.', 'Remove -H tcp:// from the daemon settings or enable tlsverify with client certificates: API access equals root on the host.')),
    'docker.insecure_registry': (('Docker доверяет реестрам без TLS', 'Docker trusts registries without TLS'),
        ('Уберите insecure-registries из daemon.json и выдайте реестру сертификат.', 'Remove insecure-registries from daemon.json and give the registry a certificate.')),
    'docker.privileged': (('Привилегированный контейнер', 'Privileged container'),
        ('Уберите --privileged и выдайте только нужные capabilities и устройства: из привилегированного контейнера легко выйти на хост.', 'Remove --privileged and grant only the needed capabilities and devices: escaping a privileged container to the host is easy.')),
    'docker.socket_mount': (('В контейнер смонтирован сокет Docker', 'Container has the Docker socket mounted'),
        ('Уберите монтирование docker.sock: через него контейнер управляет демоном и получает root на хосте. Если доступ нужен, используйте прокси сокета с белым списком запросов.', 'Remove the docker.sock mount: through it the container controls the daemon and gets root on the host. If access is needed, use a socket proxy with an allowlist of requests.')),
    'docker.sensitive_mount': (('Контейнер монтирует системный каталог хоста', 'Container mounts a sensitive host directory'),
        ('Монтируйте только нужные подкаталоги и по возможности только на чтение (:ro).', 'Mount only the needed subdirectories, read-only (:ro) where possible.')),
    'docker.host_pid': (('Контейнер видит процессы хоста', 'Container shares the host PID namespace'),
        ('Уберите --pid=host, если контейнер не служебный агент.', 'Remove --pid=host unless the container is a host agent.')),
    'docker.host_network': (('Контейнер в сети хоста', 'Container uses the host network'),
        ('Используйте сеть bridge и публикуйте только нужные порты, если сеть хоста не нужна.', 'Use a bridge network and publish only the needed ports unless the host network is required.')),
    'docker.dangerous_caps': (('У контейнера опасные capabilities', 'Container has dangerous capabilities'),
        ('Уберите SYS_ADMIN, SYS_MODULE, SYS_PTRACE и подобные: они позволяют выйти за пределы контейнера.', 'Remove SYS_ADMIN, SYS_MODULE, SYS_PTRACE and similar: they allow escaping the container.')),
    'docker.net_caps': (('Контейнер может менять сеть', 'Container can reconfigure networking'),
        ('Оставьте NET_ADMIN и NET_RAW только контейнерам, которым они действительно нужны (VPN, маршрутизация).', 'Keep NET_ADMIN and NET_RAW only for containers that really need them (VPN, routing).')),
    'docker.unconfined': (('Контейнер без AppArmor или seccomp', 'Container runs without AppArmor or seccomp'),
        ('Уберите apparmor=unconfined и seccomp=unconfined, используйте профили по умолчанию.', 'Remove apparmor=unconfined and seccomp=unconfined and use the default profiles.')),
    'docker.devices': (('В контейнер переданы устройства хоста', 'Host devices are passed into a container'),
        ('Передавайте только нужные устройства и проверьте, что без них нельзя обойтись.', 'Pass only the devices you need and check whether you can do without them.')),
    'docker.port_bypass_firewall': (('Порт контейнера открыт в обход фаервола', 'Container port bypasses the firewall'),
        ('Публикуйте порт на 127.0.0.1 или внутреннем адресе, либо фильтруйте его в цепочке DOCKER-USER.', 'Publish the port on 127.0.0.1 or an internal address, or filter it in the DOCKER-USER chain.')),
    'k8s.privileged': (('Привилегированный контейнер в поде', 'Privileged container in a pod'),
        ('Уберите securityContext.privileged и выдайте только нужные capabilities; включите Pod Security Admission уровня baseline или restricted.', 'Remove securityContext.privileged and grant only the needed capabilities; enable Pod Security Admission at the baseline or restricted level.')),
    'k8s.dangerous_caps': (('Контейнер добавляет опасные capabilities', 'Container adds dangerous capabilities'),
        ('Уберите SYS_ADMIN, SYS_MODULE, SYS_PTRACE и подобные из securityContext.capabilities.add.', 'Remove SYS_ADMIN, SYS_MODULE, SYS_PTRACE and similar from securityContext.capabilities.add.')),
    'k8s.hostpath': (('Под монтирует каталог узла (hostPath)', 'Pod mounts a node directory (hostPath)'),
        ('Замените hostPath на PersistentVolume или emptyDir; если без него нельзя, монтируйте узкий путь и только на чтение.', 'Replace hostPath with a PersistentVolume or emptyDir; if you must keep it, mount a narrow path read-only.')),
    'k8s.host_namespaces': (('Под использует пространства имен узла', 'Pod shares host namespaces'),
        ('Уберите hostNetwork, hostPID и hostIPC, если под не служебный агент узла.', 'Remove hostNetwork, hostPID and hostIPC unless the pod is a node agent.')),
    'k8s.image_latest': (('Образ без закрепленной версии', 'Image without a pinned version'),
        ('Указывайте точный тег, а лучше дайджест образа (@sha256:...), чтобы знать, что именно запущено.', 'Use an exact tag, or better an image digest (@sha256:...), so you know exactly what is running.')),
    'k8s.plain_secret_env': (('Секрет в открытом виде в env', 'Secret in a plain environment variable'),
        ('Перенесите значение в Secret и подключите через valueFrom.secretKeyRef или envFrom.secretRef, затем смените его: значение уже видели все, кто читает поды.', 'Move the value to a Secret and reference it with valueFrom.secretKeyRef or envFrom.secretRef, then rotate it: everyone who can read pods has seen it.')),
    'k8s.no_network_policy': (('В пространстве имен нет NetworkPolicy', 'Namespace has no NetworkPolicy'),
        ('Добавьте политику default-deny и разрешите только нужные соединения.', 'Add a default-deny policy and allow only the connections you need.')),
    'k8s.anonymous_access': (('Роль выдана анонимным пользователям', 'Role granted to anonymous users'),
        ('Удалите привязку для system:anonymous и system:unauthenticated.', 'Delete the binding for system:anonymous and system:unauthenticated.')),
    'k8s.cluster_admin': (('Учетке выдан cluster-admin', 'cluster-admin granted to an account'),
        ('Замените cluster-admin ролью с нужными правами в нужном пространстве имен.', 'Replace cluster-admin with a role that has only the needed rights in the needed namespace.')),
    'k8s.wildcard_role': (('Роль разрешает все действия со всеми ресурсами', 'Role allows every verb on every resource'),
        ('Перечислите в роли конкретные ресурсы и действия вместо «*».', 'List specific resources and verbs in the role instead of "*".')),
    'docker.image_os_eol': (('Образ контейнера на ОС вне поддержки', 'Container image is based on an end-of-life OS'),
        ('Пересоберите образ на поддерживаемой версии базового образа: пакеты выпуска вне поддержки больше не исправляются, и сканеры могут их пропускать.', 'Rebuild the image on a supported base image: packages of an end-of-life release no longer get fixes, and scanners may miss them.')),
    'k8s.version_eol': (('Версия Kubernetes вне поддержки', 'Kubernetes version is end-of-life'),
        ('Обновите кластер до поддерживаемой версии: исправления безопасности для этой больше не выходят.', 'Upgrade the cluster to a supported version: this one no longer gets security fixes.')),
    'testssl.old_tls': (('Включены устаревшие протоколы TLS 1.0/1.1', 'Deprecated TLS 1.0/1.1 is enabled'),
        ('Оставьте только TLS 1.2 и TLS 1.3.', 'Keep only TLS 1.2 and TLS 1.3.')),
    'testssl.beast': (('BEAST: шифры CBC на TLS 1.0', 'BEAST: CBC ciphers on TLS 1.0'),
        ('Отключите TLS 1.0.', 'Turn off TLS 1.0.')),
    'testssl.cbc': (('Устаревшие шифры CBC', 'Obsolete CBC ciphers'),
        ('Отключите наборы из списка «Что найдено» (оставьте TLS 1.2 и 1.3 и только шифры AES-GCM и CHACHA20-POLY1305, строки ниже).', 'Turn off the suites from the "What was found" list (keep TLS 1.2 and 1.3 with AES-GCM and CHACHA20-POLY1305 ciphers only, lines below).')),
    'testssl.3des': (('Шифры с 64-битным блоком: 3DES (SWEET32)', '64-bit block ciphers: 3DES (SWEET32)'),
        ('Уберите 3DES и IDEA из списка шифров.', 'Remove 3DES and IDEA from the cipher list.')),
    'testssl.weak_ciphers': (('Слабые или пустые шифры', 'Weak or null ciphers'),
        ('Задайте явный список стойких шифров.', 'Set an explicit list of strong ciphers.')),
    'testssl.rc4': (('Разрешен шифр RC4', 'RC4 cipher is allowed'),
        ('Уберите RC4 из списка шифров.', 'Remove RC4 from the cipher list.')),
    'testssl.weak_dh': (('Слабые параметры Диффи-Хеллмана (LOGJAM)', 'Weak Diffie-Hellman parameters (LOGJAM)'),
        ('Используйте ECDHE или группу DH от 2048 бит.', 'Use ECDHE or a DH group of 2048 bits or more.')),
    'testssl.legacy_ssl': (('Включены SSL 2.0 или SSL 3.0', 'SSL 2.0 or SSL 3.0 is enabled'),
        ('Отключите SSLv2 и SSLv3.', 'Turn off SSLv2 and SSLv3.')),
    'testssl.drown': (('DROWN: SSLv2 с тем же ключом', 'DROWN: SSLv2 with the same key'),
        ('Отключите SSLv2 везде, где используется этот ключ.', 'Turn off SSLv2 everywhere this key is used.')),
    'testssl.robot': (('ROBOT: обмен ключами RSA', 'ROBOT: RSA key exchange'),
        ('Отключите шифры TLS_RSA_*, оставьте ECDHE.', 'Turn off TLS_RSA_* ciphers, keep ECDHE.')),
    'testssl.fallback_scsv': (('Нет защиты от понижения протокола (TLS_FALLBACK_SCSV)', 'No protocol downgrade protection (TLS_FALLBACK_SCSV)'),
        ('Отключите TLS 1.0 и 1.1.', 'Turn off TLS 1.0 and 1.1.')),
    'testssl.renego': (('Небезопасное повторное согласование TLS', 'Insecure TLS renegotiation'),
        ('Обновите OpenSSL и веб-сервер.', 'Update OpenSSL and the web server.')),
    'testssl.crime': (('Сжатие TLS (CRIME)', 'TLS compression (CRIME)'),
        ('Отключите сжатие TLS.', 'Turn off TLS compression.')),
    'testssl.winshock': (('Winshock (MS14-066)', 'Winshock (MS14-066)'),
        ('Установите обновления Windows.', 'Install Windows updates.')),
    # 1С:Предприятие (группы onec.*), как RULE_TEXT в frontend/src/labels.ts
    'onec.publication': (('Публикация 1С:Предприятия доступна из интернета', '1C:Enterprise publication is reachable from the internet'),
        ('Откройте публикацию только из сети компании или через VPN (строки ниже), переведите ее на HTTPS, уберите пользователей из списка выбора при входе и обновите платформу.', 'Allow the publication only from the company network or over VPN (lines below), move it to HTTPS, remove users from the login choice list and update the platform.')),
    'onec.interfaces': (('OData и сервисы 1С:Предприятия доступны из интернета', '1C:Enterprise OData and services are reachable from the internet'),
        ('Если OData или сервис отвечает без пароля - сразу уберите пользователя и пароль из default.vrd и включите аутентификацию, затем откройте /odata/, /ws/ и /hs/ только для систем, которые ими пользуются (строки ниже), и работайте через отдельного пользователя с минимальными правами.', 'If OData or a service answers without a password, remove the user and password from default.vrd and turn on authentication right away, then allow /odata/, /ws/ and /hs/ only for the systems that use them (lines below) and work through a dedicated user with minimal rights.')),
    'onec.vrd': (('Файл публикации 1С default.vrd доступен из интернета', '1C:Enterprise publication file default.vrd is reachable from the internet'),
        ('Запретите отдачу файлов .vrd в веб-сервере (строки ниже), уберите пользователя и пароль из строки соединения и смените этот пароль, если он там был.', 'Deny .vrd files in the web server (lines below), remove the user and password from the connection string and change that password if it was there.')),
    'onec.cluster': (('Порты кластера серверов 1С:Предприятия доступны из интернета', '1C:Enterprise server cluster ports are reachable from the internet'),
        ('Закройте порты кластера (1540, 1541, 1545, 1560-1591) межсетевым экраном и разрешите их только серверам приложений и сетям клиентов или VPN (строки ниже), назначьте администратора кластера и центрального сервера.', 'Close the cluster ports (1540, 1541, 1545, 1560-1591) with a firewall and allow them only to the application servers and client networks or VPN (lines below), set a cluster administrator and a central server administrator.')),
    # почта домена (внешний скан): как RULE_TEXT в frontend/src/labels.ts
    'dns.spf_multiple': (('Несколько записей SPF (SPF не работает)', 'Several SPF records (SPF fails)'),
        ('Объедините все в одну запись v=spf1 и удалите остальные.', 'Merge everything into one v=spf1 record and delete the others.')),
    'dns.spf_lookups': (('SPF требует больше 10 запросов DNS (SPF не работает)', 'SPF needs more than 10 DNS lookups (SPF fails)'),
        ('Сократите число include, a, mx и redirect в записи SPF и во вложенных записях - уберите неиспользуемых отправителей, замените a и mx диапазонами ip4/ip6.', 'Cut the number of include, a, mx and redirect in the SPF record and in the records it includes - drop senders you no longer use, replace a and mx with ip4/ip6 ranges.')),
    'dns.spf_include_missing': (('SPF ссылается на домен без записи SPF', 'SPF includes a domain without an SPF record'),
        ('Уберите include (или redirect) на домен из «Что найдено» или исправьте имя.', 'Remove the include (or redirect) of the domain from "What was found" or fix the name.')),
    'dns.spf_ptr': (('SPF использует механизм ptr', 'SPF uses the ptr mechanism'),
        ('Замените ptr диапазонами ip4/ip6 или include - ptr медленный, ненадежный и не рекомендован RFC 7208.', 'Replace ptr with ip4/ip6 ranges or include - ptr is slow, unreliable and RFC 7208 says not to use it.')),
    'dns.dmarc_sp_none': (('DMARC не защищает поддомены (sp=none)', 'DMARC does not protect subdomains (sp=none)'),
        ('Уберите sp=none (тогда поддомены следуют p) или задайте sp=quarantine или sp=reject.', 'Remove sp=none (subdomains then follow p) or set sp=quarantine or sp=reject.')),
    'dns.dmarc_pct': (('Политика DMARC применяется не ко всем письмам (pct<100)', 'DMARC policy applies only to part of the mail (pct<100)'),
        ('Поднимите pct до 100 или уберите его, когда отчеты DMARC покажут, что легитимная почта проходит проверку.', 'Raise pct to 100 or remove it once the DMARC reports show that legitimate mail passes.')),
    'dns.dkim_weak_key': (('Короткий ключ DKIM', 'DKIM key is too short'),
        ('Создайте новый ключ RSA 2048 бит под новым селектором, переключите подпись на него и удалите старую запись.', 'Generate a new 2048-bit RSA key under a new selector, switch signing to it and remove the old record.')),
    'dns.dkim_testing': (('Ключ DKIM в тестовом режиме (t=y)', 'DKIM key is in test mode (t=y)'),
        ('Уберите t=y из записи DKIM, когда подпись работает - в тестовом режиме получатели не отличают неверную подпись от ее отсутствия.', 'Remove t=y from the DKIM record once signing works - in test mode receivers treat a bad signature as no signature.')),
    'dns.dkim_invalid': (('Неверная запись DKIM', 'DKIM record is invalid'),
        ('Опубликуйте запись DKIM в точности так, как ее выдает почтовый сервис (v=DKIM1; k=rsa; p=<открытый ключ>).', 'Publish the DKIM record exactly as the mail service gives it (v=DKIM1; k=rsa; p=<public key>).')),
    'dns.mta_sts_missing': (('MTA-STS не настроен', 'MTA-STS is not configured'),
        ('Опубликуйте политику MTA-STS (сначала в режиме testing, затем enforce), записи _mta-sts и TLS-RPT, чтобы отправители доставляли почту на ваши MX только по TLS с проверкой сертификата.', 'Publish an MTA-STS policy (testing mode first, then enforce) and the _mta-sts and TLS-RPT records, so that senders deliver mail to your MX only over TLS with a checked certificate.')),
    'dns.mta_sts_invalid': (('Неверная запись или политика MTA-STS', 'MTA-STS record or policy is invalid'),
        ('Исправьте запись _mta-sts (одна запись v=STSv1; id=...) или файл политики (version STSv1, mode, строка mx на каждый MX, max_age) - пример ниже.', 'Fix the _mta-sts record (one v=STSv1; id=... record) or the policy file (version STSv1, mode, an mx line per MX, max_age) - example below.')),
    'dns.mta_sts_unavailable': (('Политика MTA-STS недоступна', 'MTA-STS policy is not available'),
        ('Отдавайте политику по адресу https://mta-sts.<домен>/.well-known/mta-sts.txt с действующим сертификатом на это имя, кодом 200 и без перенаправлений.', 'Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a valid certificate for that name, status 200 and no redirect.')),
    'dns.mta_sts_not_enforced': (('Политика MTA-STS не применяется (testing или none)', 'MTA-STS policy is not enforced (testing or none)'),
        ('Когда отчеты TLS-RPT покажут, что ошибок нет, переведите политику в режим enforce и смените id в записи _mta-sts.', 'Once the TLS-RPT reports show no failures, switch the policy to enforce mode and change the id in the _mta-sts record.')),
    'dns.mta_sts_mx_mismatch': (('Политика MTA-STS не покрывает все MX', 'MTA-STS policy does not cover all MX servers'),
        ('Добавьте каждый MX в строки mx политики (или шаблон *.домен) и смените id в записи _mta-sts.', 'Add every MX host to the mx lines of the policy (or a *.domain pattern) and change the id in the _mta-sts record.')),
    'dns.mta_sts_max_age': (('Слишком малый max_age политики MTA-STS', 'MTA-STS policy max_age is too short'),
        ('Задайте max_age не меньше недели (604800), лучше 31557600 - отправители хранят политику этот срок и защищены между запросами.', 'Set max_age to at least a week (604800), better 31557600 - senders keep the policy that long and stay protected between fetches.')),
    'dns.tlsrpt_missing': (('Нет записи TLS-RPT', 'TLS-RPT record is missing'),
        ('Опубликуйте _smtp._tls TXT v=TLSRPTv1; rua=mailto:<адрес>, чтобы получать отчеты о сбоях TLS при доставке на ваши MX.', 'Publish _smtp._tls TXT v=TLSRPTv1; rua=mailto:<address> to get reports about TLS failures when mail is delivered to your MX.')),
    'dns.nomail_spoofable': (('От имени домена без почты можно слать поддельные письма', 'Domain without mail can be used to send forged mail'),
        ('Опубликуйте пустой SPF v=spf1 -all и _dmarc v=DMARC1; p=reject, при желании - null MX (MX 0 .).', 'Publish a null SPF record v=spf1 -all and _dmarc v=DMARC1; p=reject, optionally a null MX (MX 0 .).')),
    # пограничные устройства и почта (группы edge.*), как RULE_TEXT в frontend/src/labels.ts
    'edge.admin': (('Интерфейс управления устройством доступен из интернета', 'Device management interface is reachable from the internet'),
        ('Разрешите управление межсетевым экраном, шлюзом VPN или хостом виртуализации только из сети администраторов или через VPN, выключите его на внешнем интерфейсе (строки ниже) и обновите прошивку до последнего выпуска своей ветки.', 'Allow management of the firewall, VPN gateway or virtualization host only from the admin network or over VPN, turn it off on the external interface (lines below) and update the firmware to the latest release of its branch.')),
    'edge.eol': (('Почтовый сервер вне поддержки производителя', 'Mail server is out of vendor support'),
        ('Перенесите почтовые ящики на Exchange Server SE (или Exchange Online) и выведите старый сервер из работы, а до переноса публикуйте OWA, ECP и EWS только через VPN или обратный прокси с предварительной аутентификацией.', 'Move the mailboxes to Exchange Server SE (or Exchange Online) and decommission the old server; until then publish OWA, ECP and EWS only over VPN or a reverse proxy with pre-authentication.')),
    'edge.winbox': (('Порты управления MikroTik (Winbox, API) доступны из интернета', 'MikroTik management ports (Winbox, API) are reachable from the internet'),
        ('Разрешите Winbox только из сети администраторов, выключите API и закройте порты 8291, 8728 и 8729 на внешнем интерфейсе (строки ниже), затем обновите RouterOS и смените пароли.', 'Allow Winbox only from the admin network, turn off the API and drop ports 8291, 8728 and 8729 on the external interface (lines below), then update RouterOS and change the passwords.')),
    'edge.os_eol': (('Windows вне поддержки производителя', 'Windows is out of vendor support'),
        ('Перенесите службы на поддерживаемый Windows Server (2019, 2022 или 2025) и выведите старый сервер из работы, а до переноса закройте RDP и другие порты снаружи и пускайте к серверу только через VPN.', 'Move the services to a supported Windows Server (2019, 2022 or 2025) and decommission the old server; until then close RDP and the other ports from outside and allow access only over VPN.')),
    # сертификаты из CT и висящие MX/NS (внешний скан): как RULE_TEXT в frontend/src/labels.ts
    'tls.ct_caa_mismatch': (('Сертификат выпущен УЦ, которого не разрешает CAA', 'Certificate issued by a CA that the CAA record does not allow'),
        ('Если сертификат заказывали вы, добавьте его УЦ в запись CAA; если нет - попросите УЦ отозвать сертификат и выясните, кто его заказал.', 'If you ordered the certificate, add its CA to the CAA record; if not, have the CA revoke it and find out who requested it.')),
    'dns.mx_dangling': (('MX указывает на домен, который может зарегистрировать кто угодно', 'MX points to a domain that anyone can register'),
        ('Удалите эту MX-запись или направьте ее на рабочий почтовый сервер; если имя еще нужно, сначала сами зарегистрируйте его домен.', 'Remove the MX record or point it to a working mail server; if you still need the name, register its domain yourself first.')),
    'dns.mx_unresolvable': (('MX указывает на имя без адреса', 'MX points to a name without an address'),
        ('Направьте MX-запись на существующее имя почтового сервера с записью A или AAAA или удалите ее.', 'Point the MX record to an existing mail server name with an A or AAAA record, or remove it.')),
    'dns.ns_dangling': (('NS указывает на домен, который может зарегистрировать кто угодно', 'NS points to a domain that anyone can register'),
        ('Сразу удалите этот NS из зоны и у регистратора; если имя еще нужно, сначала сами зарегистрируйте его домен.', 'Remove the NS record from the zone and at the registrar now; if you still need the name, register its domain yourself first.')),
    'dns.ns_unresolvable': (('NS указывает на имя без адреса', 'NS points to a name without an address'),
        ('Удалите этот NS из зоны и у регистратора или исправьте имя DNS-сервера.', 'Remove the NS record from the zone and at the registrar, or fix the name of the DNS server.')),
    'dns.ns_lame': (('DNS-сервер не отвечает за зону (lame delegation)', 'DNS server does not answer for the zone (lame delegation)'),
        ('Уберите сервер из NS-записей зоны и у регистратора или настройте на нем эту зону.', 'Remove the server from the NS records of the zone and at the registrar, or configure it to serve the zone.')),
    # облачные хранилища из ссылок сайта (внешний скан): как RULE_TEXT в frontend/src/labels.ts
    'storage.listing': (('Облачное хранилище отдает список файлов всем', 'Cloud storage bucket lists its files to anyone'),
        ('Запретите анонимный список файлов бакета (ListBucket в политике, у контейнера Azure - уровень доступа blob или private), оставьте публичным только то, что нужно сайту, и уберите из бакета резервные копии и выгрузки.', 'Deny the anonymous file list of the bucket (ListBucket in the policy, access level blob or private for an Azure container), keep public only what the site needs, and move backups and exports out of the bucket.')),
    'storage.takeover': (('Сайт ссылается на бакет, который может занять кто угодно', 'Site links to a cloud storage bucket that anyone can claim'),
        ('Уберите ссылку с сайта или сразу создайте бакет с этим именем в своем аккаунте и оставьте его за собой.', 'Remove the link from the site, or create the bucket with this name in your own account right away and keep it.')),
    # документация API и служебные эндпоинты (группы apidocs.*), как RULE_TEXT в frontend/src/labels.ts
    'apidocs.docs': (('Документация API доступна из интернета', 'API documentation is reachable from the internet'),
        ('Закройте спецификацию и страницы Swagger UI или ReDoc на рабочем сервере (выключите их в приложении или запретите путь на прокси), а операциям, которые меняют данные, задайте обязательную авторизацию и проверьте, что сервер ее требует.', 'Close the specification and the Swagger UI or ReDoc pages on the production server (turn them off in the application or deny the path on the proxy), require authorization for the operations that change data and check that the server enforces it.')),
    'apidocs.graphql': (('Интроспекция GraphQL открыта', 'GraphQL introspection is open'),
        ('Выключите интроспекцию GraphQL на рабочем сервере (строки ниже), а схему для разработчиков отдавайте только после входа.', 'Turn off GraphQL introspection on the production server (lines below) and give the schema to developers only after login.')),
    'apidocs.actuator': (('Служебные эндпоинты Spring Boot Actuator доступны из интернета', 'Spring Boot Actuator endpoints are reachable from the internet'),
        ('Оставьте снаружи только health и info, остальные эндпоинты Actuator выключите или перенесите на отдельный порт управления; если env или heapdump были открыты, смените пароли и ключи из настроек приложения.', 'Leave only health and info outside, turn off the other Actuator endpoints or move them to a separate management port; if env or heapdump were open, change the passwords and keys from the application settings.')),
    'apidocs.debug': (('Режим отладки включен на рабочем сайте', 'Debug mode is on on a production site'),
        ('Выключите режим отладки (Django - DEBUG = False, Rails - окружение production) и перезапустите приложение; если на страницах ошибок были видны настройки, смените секреты.', 'Turn off debug mode (Django - DEBUG = False, Rails - the production environment) and restart the application; if the error pages showed settings, change the secrets.')),
    # старые адреса из веб-архива (группы wayback.*), как RULE_TEXT в frontend/src/labels.ts
    'wayback.backup': (('Резервная копия или дамп базы из веб-архива доступны на сайте', 'A backup or database dump from the web archive is still available on the site'),
        ('Удалите резервные копии и дампы из веб-корня и храните их вне сайта, затем смените пароли и ключи, которые в них были.', 'Delete the backups and dumps from the web root and keep them outside the site, then change the passwords and keys they contained.')),
    'wayback.secret': (('Файл с настройками, ключами или исходным кодом из веб-архива доступен на сайте', 'A file with settings, keys or source code from the web archive is still available on the site'),
        ('Удалите файл из веб-корня или запретите его отдачу в веб-сервере, затем смените пароли, ключи и токены из него, они уже публичны.', 'Delete the file from the web root or deny it in the web server, then change the passwords, keys and tokens from it, they are already public.')),
    'wayback.debug': (('Лог или служебная страница из веб-архива доступны на сайте', 'A log or service page from the web archive is still available on the site'),
        ('Удалите лог или служебную страницу (phpinfo, Adminer, phpMyAdmin) с сайта или разрешите доступ к ней только из сети администраторов.', 'Delete the log or the service page (phpinfo, Adminer, phpMyAdmin) from the site, or allow it only from the admin network.')),
    'wayback.endpoint': (('Старая админка или API из веб-архива все еще отвечают', 'An old admin page or API from the web archive still answers'),
        ('Удалите старую админку или версию API с сервера или закройте путь на прокси, а если они нужны - разрешите доступ только из сети администраторов.', 'Remove the old admin page or API version from the server or deny the path on the proxy, and if they are needed, allow them only from the admin network.')),
    # пути API из JS-файлов сайта (jsapi.open.*), как RULE_TEXT в frontend/src/labels.ts
    'jsapi.open': (('API сайта отдает данные без входа', 'The site API gives out data without login'),
        ('Требуйте вход для путей API из задачи или убедитесь, что они отдают только публичные данные; служебные и старые пути закройте на прокси.', 'Require login for the API paths of the task or make sure they give out only public data; close internal and old paths on the proxy.')),
}
