#!/bin/sh
# Настройки nginx, которые зависят от публикации панели (frontend/nginx.conf подключает файлы
# из /tmp). Запускает docker-entrypoint.sh образа nginx перед стартом nginx (/docker-entrypoint.d).
# С чужим nginx.conf (отдельная установка со своим nginx.conf) эти файлы просто не подключаются.
# Ошибка (код 1, контейнер не стартует) - только когда явно задано то, что нельзя выполнить
# безопасно: KASKAN_BACKEND_HOST не разрешается или с недопустимыми символами.
#
#   KASKAN_BACKEND_HOST  имя бэкенда для proxy_pass (по умолчанию backend). За общим Caddy
#                        compose.caddy.yml задает имя с сетью (backend.<проект>_app): короткое
#                        имя Docker может разрешить в чужой контейнер сети caddy с тем же именем.
#                        Поэтому заданное имя не заменяется коротким: не разрешилось за 30 с - ошибка.
#   KASKAN_EDGE_TOKEN    токен своего прокси: Caddy ставит его в заголовок X-Kaskan-Edge, и nginx
#                        пускает только такие запросы (и сам контейнер). Пусто - проверки нет.
#   KASKAN_EDGE_NETWORK  сеть прокси, общая с чужими контейнерами (compose.caddy.yml): ее подсети
#                        закрыт порт SBOM 8081, а шлюз этой сети (сам хост: мониторинг, curl с сервера)
#                        пускается и без токена - как сам контейнер, без доверия к X-Forwarded-*.
#                        Шлюз - из таблицы маршрутов контейнера; нет маршрута через эту сеть - не
#                        пускается никто, кроме самого контейнера.
#   KASKAN_TRUSTED_PROXY_HOPS  сколько своих прокси до бэкенда, считая nginx (как у бэкенда): по нему
#                        берется адрес клиента $kaskan_client для пределов параллельных загрузок.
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
if [ -n "${KASKAN_BACKEND_HOST:-}" ] && [ "$backend" != backend ]; then
    if ! valid_name "$backend"; then
        log "KASKAN_BACKEND_HOST: недопустимые символы в «$backend» - фронтенд не стартует"
        exit 1
    fi
    # бэкенд стартует раньше фронтенда, но после пересоздания имя появляется в DNS Docker не сразу
    n=0
    until getent hosts "$backend" >/dev/null 2>&1; do
        n=$((n + 1))
        if [ "$n" -ge 30 ]; then
            log "KASKAN_BACKEND_HOST=$backend не разрешается - фронтенд не стартует. Короткое имя backend" \
                "не подставляется: в общей сети прокси оно может указывать на чужой контейнер. Проверьте имя" \
                "проекта compose (COMPOSE_PROJECT_NAME в .env) и что бэкенд запущен"
            exit 1
        fi
        sleep 1
    done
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

# Адрес клиента для пределов nginx - тот же, что возьмет бэкенд (app/clientip.py): при N своих прокси
# это N-1-й адрес справа в X-Forwarded-For, который пришел от своего прокси. Иначе - адрес соединения.
hops="${KASKAN_TRUSTED_PROXY_HOPS:-1}"
case "$hops" in
    "" | *[!0-9]*) hops=1 ;;
esac
client_map='default $remote_addr;'
if [ "$hops" -ge 2 ] && [ "$hops" -le 9 ]; then
    tail=""
    [ "$hops" -le 2 ] || tail="(?:,[^,]*){$((hops - 2))}"
    client_map="\"~^1:(?:.*,)?\\s*([0-9A-Fa-f.:]+)\\s*$tail\$\" \$1; default \$remote_addr;"
fi

umask 077
# свои адреса без токена: сам контейнер (healthcheck) и шлюз сети прокси (хост), ниже
local_addrs="127.0.0.1"
write_edge() {
    {
        printf 'map $host $kaskan_backend { default "http://%s:8000"; }\n' "$backend"
        printf 'map $http_x_kaskan_edge $kaskan_edge { %s }\n' "$edge"
        printf 'map "$kaskan_edge:$http_x_forwarded_for" $kaskan_client { %s }\n' "$client_map"
        printf 'geo $kaskan_local { default 0;'
        for a in $local_addrs; do printf ' %s/32 1;' "$a"; done
        printf ' }\n'
    } > "$EDGE" || { log "не удалось записать $EDGE"; exit 1; }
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
# и интерфейс, в которые он входит
ips=$(getent ahostsv4 "kaskan-frontend.$net" 2>/dev/null | awk '{print $1}' | sort -u)
addrs=$(ip -o -4 addr show 2>/dev/null | awk '$2 != "lo" {print $2, $4}')
nets=$(awk -v ips="$ips" -v addrs="$addrs" '
    function num(a,   p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    BEGIN {
        ni = split(ips, I, /[ \n]+/)
        na = split(addrs, A, /\n/)
        for (c = 1; c <= na; c++) {
            if (split(A[c], f, " ") != 2 || split(f[2], x, "/") != 2) continue
            bits = x[2] + 0
            if (bits < 8 || bits > 32) continue
            size = 2 ^ (32 - bits)
            base = num(x[1]) - num(x[1]) % size
            for (i = 1; i <= ni; i++) {
                if (I[i] == "") continue
                v = num(I[i])
                if (v >= base && v < base + size) {
                    printf "%d.%d.%d.%d/%d %s\n", int(base / 16777216) % 256, int(base / 65536) % 256,
                        int(base / 256) % 256, base % 256, bits, f[1]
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
# Шлюз сети прокси - из маршрута по умолчанию через ее интерфейс (адрес шлюза задает IPAM Docker и
# не обязательно первый в подсети: первым может оказаться чужой контейнер). Маршрута через эту сеть
# нет (шлюз по умолчанию - другая сеть) - шлюз не пускаем без токена.
routes=$(ip -4 route show 2>/dev/null | awk '$1 == "default" && $2 == "via" { for (i = 3; i < NF; i++) if ($i == "dev") print $(i + 1), $3 }')
gws=$(awk -v nets="$nets" -v routes="$routes" '
    function num(a,   p) { split(a, p, "."); return ((p[1] * 256 + p[2]) * 256 + p[3]) * 256 + p[4] }
    BEGIN {
        nn = split(nets, N, /\n/)
        nr = split(routes, R, /\n/)
        for (i = 1; i <= nn; i++) {
            if (split(N[i], n, " ") != 2 || split(n[1], x, "/") != 2) continue
            size = 2 ^ (32 - x[2])
            for (j = 1; j <= nr; j++) {
                if (split(R[j], r, " ") != 2 || r[1] != n[2] || r[2] !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) continue
                v = num(r[2])
                if (v >= num(x[1]) && v < num(x[1]) + size) print r[2]
            }
        }
    }' | sort -u)
local_addrs="127.0.0.1 $gws"
write_edge
for n in $cidrs_only; do
    printf 'deny %s;\n' "$n"
done > "$SBOM" || log "не удалось записать $SBOM"
if [ -n "$gws" ]; then
    log "порт 8081 закрыт для $(echo $cidrs_only), без токена пускается шлюз $(echo $gws)"
else
    log "порт 8081 закрыт для $(echo $cidrs_only); маршрута через сеть $net нет - без токена только сам контейнер"
fi
exit 0
