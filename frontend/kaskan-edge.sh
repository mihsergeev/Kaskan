#!/bin/sh
# Настройки nginx, которые зависят от публикации панели (frontend/nginx.conf подключает файлы
# из /tmp). Запускает docker-entrypoint.sh образа nginx перед стартом nginx (/docker-entrypoint.d).
# Скрипт всегда выходит с 0: с чужим nginx.conf (отдельная установка со своим nginx.conf) эти файлы просто не подключаются.
#
#   KASKAN_BACKEND_HOST  имя бэкенда для proxy_pass (по умолчанию backend). За общим Caddy
#                        compose.caddy.yml задает имя с сетью (backend.<проект>_app): короткое
#                        имя Docker может разрешить в чужой контейнер сети caddy с тем же именем.
#   KASKAN_EDGE_TOKEN    токен своего прокси: Caddy ставит его в заголовок X-Kaskan-Edge, и nginx
#                        пускает только такие запросы (и сам контейнер). Пусто - проверки нет.
#   KASKAN_EDGE_NETWORK  сеть прокси, общая с чужими контейнерами (compose.caddy.yml): ее подсети
#                        закрыт порт SBOM 8081, а шлюз этой сети (сам хост: мониторинг, curl с сервера)
#                        пускается и без токена - как сам контейнер, без доверия к X-Forwarded-*.
set -u
EDGE=/tmp/kaskan-edge.conf
SBOM=/tmp/kaskan-sbom-deny.conf
log() { echo "kaskan-edge: $*" >&2; }

valid_name() {
    case "$1" in
        "" | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    return 0
}

backend="${KASKAN_BACKEND_HOST:-backend}"
if ! valid_name "$backend"; then
    log "KASKAN_BACKEND_HOST: недопустимые символы, берем backend"
    backend=backend
elif [ "$backend" != backend ] && ! getent hosts "$backend" >/dev/null 2>&1; then
    # имя с сетью не разрешилось (другое имя проекта или сети) - прежнее короткое имя
    log "$backend не разрешается, берем backend"
    backend=backend
fi

tok="${KASKAN_EDGE_TOKEN:-}"
if [ -z "$tok" ]; then
    edge='default 1;'
elif printf '%s' "$tok" | grep -Eq '^[A-Za-z0-9_-]{32,128}$'; then
    edge="default 0; \"$tok\" 1;"
else
    log "KASKAN_EDGE_TOKEN: нужно 32-128 символов [A-Za-z0-9_-]; пускаем только сам контейнер"
    edge='default 0;'
fi

umask 077
# свои адреса без токена: сам контейнер (healthcheck) и шлюз сети прокси (хост), ниже
local_addrs="127.0.0.1"
write_edge() {
    {
        printf 'map $host $kaskan_backend { default "http://%s:8000"; }\n' "$backend"
        printf 'map $http_x_kaskan_edge $kaskan_edge { %s }\n' "$edge"
        printf 'geo $kaskan_local { default 0;'
        for a in $local_addrs; do printf ' %s/32 1;' "$a"; done
        printf ' }\n'
    } > "$EDGE" || log "не удалось записать $EDGE"
}

: > "$SBOM" 2>/dev/null || log "не удалось записать $SBOM"
net="${KASKAN_EDGE_NETWORK:-}"
if [ -z "$net" ]; then
    write_edge
    exit 0
fi
if ! valid_name "$net"; then
    log "KASKAN_EDGE_NETWORK: недопустимые символы, порт 8081 не закрыт"
    write_edge
    exit 0
fi
# свой адрес в сети прокси (псевдоним kaskan-frontend там задает compose.caddy.yml) -> подсеть
# своего интерфейса, в которую он входит
ips=$(getent ahostsv4 "kaskan-frontend.$net" 2>/dev/null | awk '{print $1}' | sort -u)
cidrs=$(ip -o -4 addr show 2>/dev/null | awk '$2 != "lo" {print $4}')
nets=$(awk -v ips="$ips" -v cidrs="$cidrs" '
    function num(a,   p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    BEGIN {
        ni = split(ips, I, /[ \n]+/)
        nc = split(cidrs, C, /[ \n]+/)
        for (c = 1; c <= nc; c++) {
            if (split(C[c], x, "/") != 2) continue
            bits = x[2] + 0
            if (bits < 8 || bits > 32) continue
            size = 2 ^ (32 - bits)
            base = num(x[1]) - num(x[1]) % size
            for (i = 1; i <= ni; i++) {
                if (I[i] == "") continue
                v = num(I[i])
                if (v >= base && v < base + size) {
                    # шлюз - первый адрес подсети (так его выдает IPAM Docker по умолчанию)
                    gw = base + 1
                    printf "%d.%d.%d.%d/%d %d.%d.%d.%d\n", int(base / 16777216) % 256, int(base / 65536) % 256,
                        int(base / 256) % 256, base % 256, bits,
                        int(gw / 16777216) % 256, int(gw / 65536) % 256, int(gw / 256) % 256, gw % 256
                    break
                }
            }
        }
    }' | sort -u)
if [ -z "$nets" ]; then
    log "подсеть сети $net не найдена, порт 8081 не закрыт"
    write_edge
    exit 0
fi
cidrs_only=$(echo "$nets" | awk '{print $1}')
gws=$(echo "$nets" | awk '{print $2}')
local_addrs="127.0.0.1 $gws"
write_edge
for n in $cidrs_only; do
    printf 'deny %s;\n' "$n"
done > "$SBOM" || log "не удалось записать $SBOM"
log "порт 8081 закрыт для $(echo $cidrs_only), без токена пускается шлюз $(echo $gws)"
exit 0
