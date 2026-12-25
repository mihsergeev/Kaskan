#!/usr/bin/env bash
# Kaskan: правила хоста для выхода контейнеров панели в сеть.
#
#   ops/egress-firewall.sh --check      показать правила и сравнить с действующими
#   ops/egress-firewall.sh --apply      применить (идемпотентно, атомарно)
#   ops/egress-firewall.sh --remove     снять правила Kaskan
#   ops/egress-firewall.sh --install    поставить в /usr/local/sbin, systemd-юнит и хук docker
#   ops/egress-firewall.sh --uninstall  снять правила и убрать юнит и хук
#
# Граница областей проверок в сканере держится в его процессе. Взломанный
# контейнер ее обходит, поэтому выход наружу ограничен на хосте и не зависит от
# данных панели: что разрешено, решает только root хоста.
#
# Каждая сеть с выходом наружу в compose.yml - отдельный мост с постоянным
# именем <префикс>-scan, -feeds, -notify, -api, -web (префикс KASKAN_BRIDGE_PREFIX,
# по умолчанию kaskan). Правила стоят в цепочке DOCKER-USER (FORWARD) и в INPUT и
# срабатывают только для этих мостов: трафик других контейнеров и проектов хоста
# они не трогают.
#
# scanner, feeds, notifier, backend: закрыты RFC1918, CGNAT 100.64/10,
#   link-local 169.254/16 (метаданные облака), loopback, multicast, служебные
#   диапазоны, docker-подсети других проектов и все адреса самого хоста (INPUT).
#   Открыто остальное: публичные адреса. DNS - только к резолверам, которыми
#   пользуется Docker (/etc/resolv.conf, systemd-resolved, daemon.json "dns").
# frontend: новых соединений наружу нет совсем, только ответы на входящие.
# Внутренние сети db, scanapi и app (мосты <префикс>-db, -sapi, -app): наружу их уже
# не пускает Docker (internal), но адрес шлюза моста - это адрес хоста. Здесь
# закрыт INPUT: из этих сетей к хосту только ответы на его же соединения.
# IPv6: выход из этих мостов закрыт полностью (в compose IPv6 выключен).
# Отказы пишутся в журнал ядра с префиксом "kaskan-egress: " (не чаще 10 в минуту)
# и сразу отвергаются (REJECT), чтобы сканер не ждал тайм-аутов.
# Сканер сам проверяет, что правила стоят: при старте и раз в 6 ч соединение к
# 169.254.169.254:80 и к шлюзу своего моста (порт 9) должно получить icmp-admin-prohibited.
# Иначе - запись "egress firewall is not active" в ошибках панели.
#
# Внутренние адреса открываются только файлом /etc/kaskan/egress-allow.conf
# (владелец root, без записи для группы и остальных), по строке на сеть:
#
#   scanner  10.20.30.0/24    # проверяемая внутренняя сеть
#   notifier 10.0.0.25/32       # свой SMTP или прокси Telegram
#   feeds    10.0.0.30/32       # зеркало источников
#   backend  10.0.0.40/32       # подтверждение владения на внутреннем сайте
#   dns      10.0.0.2           # резолвер, если Docker берет его не из resolv.conf
#   scanner-host 10.20.30.5/32  # адрес самого хоста панели (его службы, опубликованные порты)
#
# Строки scanner, feeds, notifier, backend открывают только пересылку (FORWARD): сам хост
# остается закрыт, даже если его адрес входит в открытую сеть. Адреса хоста открываются
# отдельно, ролями scanner-host, feeds-host, notifier-host, backend-host (INPUT).
#
# Флаг «разрешить внутренние адреса» в панели работает, только если эта сеть
# открыта здесь. Файл с неверными правами или строками не применяется: правила
# встают без исключений (закрыто), а скрипт завершается с кодом 2.
#
# Переживает перезагрузку и перезапуск Docker: --install ставит юнит
# kaskan-egress-firewall.service (до docker.service, создает DOCKER-USER сам) и
# хук ExecStartPost в docker.service (заново после каждого запуска Docker, с
# актуальным списком docker-подсетей).
#
# Юнит, хук и таймер (раз в минуту) запускают установленную копию
# /usr/local/sbin/kaskan-egress-firewall, а не скрипт из каталога панели. После
# обновления панели копию обновляет только повторный --install: иначе таймер
# возвращает правила старой версии. --check сравнивает копию с запущенным
# скриптом, --apply из каталога панели при старой копии предупреждает.
#
# Коды --check: 0 - правила совпадают, 2 - ошибка в файле исключений,
# 3 - действующие правила отличаются или не применены (--apply),
# 4 - установленная копия отличается от этого скрипта (--install).
# Если причин несколько, код по первой из списка: 2, 4, 3.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

PREFIX=${KASKAN_BRIDGE_PREFIX:-kaskan}
CONF=${KASKAN_EGRESS_CONF:-/etc/kaskan/egress-allow.conf}
# только для тестов: свои файлы резолвера и список docker-подсетей вместо docker
RESOLV_FILES=${KASKAN_EGRESS_RESOLV:-/etc/resolv.conf /run/systemd/resolve/resolv.conf}
DAEMON_JSON=/etc/docker/daemon.json
SELF=/usr/local/sbin/kaskan-egress-firewall
UNIT=/etc/systemd/system/kaskan-egress-firewall.service
DROPIN=/etc/systemd/system/docker.service.d/kaskan-egress-firewall.conf
# ufw reload и другие менеджеры правил пересоздают DOCKER-USER без нашего перехода:
# таймер раз в минуту возвращает правила (--apply ничего не меняет, если они на месте)
REFRESH=/etc/systemd/system/kaskan-egress-firewall-refresh.service
TIMER=/etc/systemd/system/kaskan-egress-firewall-refresh.timer

ROLES="scanner feeds notifier backend frontend"
# внутренние сети compose: только INPUT, пересылку закрывает сам Docker
INTERNAL="db scanapi app"
# закрытые направления IPv4 для ролей с выходом наружу
DENY4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4"

MODE=""
QUIET=0
CONF_BAD=0

say() { [ "$QUIET" = 1 ] || echo "kaskan-egress: $*"; }
warn() { echo "kaskan-egress: $*" >&2; }
die() {
	echo "kaskan-egress: ошибка: $*" >&2
	exit 1
}

usage() {
	sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

while [ $# -gt 0 ]; do
	case "$1" in
	--check | --apply | --remove | --install | --uninstall)
		[ -z "$MODE" ] || usage 1
		MODE=${1#--}
		;;
	--prefix)
		[ $# -ge 2 ] || usage 1
		PREFIX=$2
		shift
		;;
	--prefix=*) PREFIX=${1#--prefix=} ;;
	--quiet) QUIET=1 ;;
	-h | --help) usage 0 ;;
	*) usage 1 ;;
	esac
	shift
done
[ -n "$MODE" ] || usage 1
# имя интерфейса Linux - до 15 символов, самый длинный суффикс "-notify"
[[ $PREFIX =~ ^[a-z0-9]{1,8}$ ]] || die "префикс мостов: латиница в нижнем регистре и цифры, до 8 символов"

iface() {
	case $1 in
	scanner) echo "$PREFIX-scan" ;;
	feeds) echo "$PREFIX-feeds" ;;
	notifier) echo "$PREFIX-notify" ;;
	backend) echo "$PREFIX-api" ;;
	frontend) echo "$PREFIX-web" ;;
	db) echo "$PREFIX-db" ;;
	scanapi) echo "$PREFIX-sapi" ;;
	app) echo "$PREFIX-app" ;;
	esac
}
tag() {
	case $1 in
	scanner) echo SCAN ;;
	feeds) echo FEEDS ;;
	notifier) echo NOTIFY ;;
	backend) echo API ;;
	frontend) echo WEB ;;
	esac
}

# --- адреса ---

# a.b.c.d или a.b.c.d/n без ведущих нулей -> сеть в каноническом виде a.b.c.d/n
# (как ее печатает iptables -S), иначе код 1
cidr4() {
	local ip=${1%/*} len=32 a b c d n
	[[ $1 == */* ]] && len=${1#*/}
	[[ $len =~ ^(0|[1-9][0-9]?)$ ]] && [ "$len" -le 32 ] || return 1
	[[ $ip =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
	a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
	[ "$a" -le 255 ] && [ "$b" -le 255 ] && [ "$c" -le 255 ] && [ "$d" -le 255 ] || return 1
	n=$(((a << 24) | (b << 16) | (c << 8) | d))
	if [ "$len" -eq 0 ]; then n=0; else n=$((n & ((0xffffffff << (32 - len)) & 0xffffffff))); fi
	echo "$((n >> 24 & 255)).$((n >> 16 & 255)).$((n >> 8 & 255)).$((n & 255))/$len"
}

is_loopback4() { [[ $1 == 127.* ]]; }

ip2int() {
	local IFS=.
	# shellcheck disable=SC2086
	set -- $1
	echo $((($1 << 24) | ($2 << 16) | ($3 << 8) | $4))
}

# сеть (каноническая) целиком внутри одной из сетей списка
covered4() { # net list
	local a len=${1#*/} d dl
	a=$(ip2int "${1%/*}")
	for d in $2; do
		dl=${d#*/}
		[ "$len" -ge "$dl" ] || continue
		[ "$dl" -eq 0 ] && return 0
		[ $((a & ((0xffffffff << (32 - dl)) & 0xffffffff))) -eq "$(ip2int "${d%/*}")" ] && return 0
	done
	return 1
}

# резолверы, к которым Docker отправляет запросы из сети контейнера
resolvers() {
	local f ns
	for f in $RESOLV_FILES; do
		[ -r "$f" ] || continue
		sed -n 's/^[[:space:]]*nameserver[[:space:]]\{1,\}\([^[:space:]#]\{1,\}\).*/\1/p' "$f"
	done
	if [ -z "${KASKAN_EGRESS_RESOLV:-}" ] && [ -r "$DAEMON_JSON" ] && command -v python3 >/dev/null; then
		python3 -c 'import json,sys
try:
    for x in json.load(open(sys.argv[1])).get("dns") or []: print(x)
except Exception: pass' "$DAEMON_JSON"
	fi
	for ns in "${CONF_DNS[@]}"; do echo "$ns"; done
} 2>/dev/null

# IPv4-подсети docker-сетей хоста (своих мостов в том числе: их трафик внутри
# моста разрешен отдельным правилом раньше)
docker_subnets() {
	if [ -n "${KASKAN_EGRESS_DOCKER_SUBNETS+x}" ]; then
		# shellcheck disable=SC2086
		printf '%s\n' $KASKAN_EGRESS_DOCKER_SUBNETS
		return
	fi
	command -v docker >/dev/null || return 0
	# до запуска Docker не спрашиваем: обращение к сокету запустило бы docker.service,
	# а юнит стоит перед ним. Подсети добавит хук после запуска Docker (ExecStartPost
	# идет, пока docker.service еще activating, но dockerd уже отвечает).
	if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
		case $(systemctl is-active docker.service 2>/dev/null) in
		active | activating | reloading) ;;
		*) return 0 ;;
		esac
	fi
	local ids
	ids=$(timeout 10 docker network ls -q 2>/dev/null) || return 0
	[ -n "$ids" ] || return 0
	# shellcheck disable=SC2086
	timeout 10 docker network inspect -f '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' $ids 2>/dev/null || true
}

# --- файл исключений ---

declare -A ALLOW=() ALLOW_HOST=()
CONF_DNS=()

conf_error() {
	warn "$CONF: $*"
	CONF_BAD=1
}

read_conf() {
	[ -e "$CONF" ] || return 0
	local owner mode dir line role value rest net n=0
	declare -A allow=() allow_host=()
	local -a dns=()
	if [ -L "$CONF" ] || [ ! -f "$CONF" ]; then
		conf_error "не обычный файл, исключения не применены"
		return 0
	fi
	read -r owner mode <<<"$(stat -c '%u %a' "$CONF")"
	if [ "$owner" != 0 ] || [ $((8#$mode & 8#022)) -ne 0 ]; then
		conf_error "владелец должен быть root, без записи для группы и остальных (сейчас uid $owner, $mode), исключения не применены"
		return 0
	fi
	dir=$(dirname "$CONF")
	read -r owner mode <<<"$(stat -L -c '%u %a' "$dir")"
	if [ "$owner" != 0 ] || [ $((8#$mode & 8#022)) -ne 0 ]; then
		conf_error "каталог $dir должен принадлежать root без записи для группы и остальных, исключения не применены"
		return 0
	fi
	while IFS= read -r line || [ -n "$line" ]; do
		n=$((n + 1))
		line=${line%%#*}
		read -r role value rest <<<"$line" || true
		[ -n "${role:-}" ] || continue
		if [ -z "${value:-}" ] || [ -n "${rest:-}" ]; then
			conf_error "строка $n: нужно «роль сеть»"
			continue
		fi
		if [[ $value == *:* ]]; then
			conf_error "строка $n: IPv6 не поддерживается, выход по IPv6 закрыт полностью"
			continue
		fi
		if ! net=$(cidr4 "$value"); then
			conf_error "строка $n: неверная сеть IPv4 «$value»"
			continue
		fi
		case $role in
		scanner | feeds | notifier | backend)
			allow[$role]+="$net "
			[ "${net#*/}" -gt 8 ] || warn "$CONF: строка $n: $role $net открывает очень большую часть адресов"
			;;
		scanner-host | feeds-host | notifier-host | backend-host)
			allow_host[${role%-host}]+="$net "
			;;
		dns)
			[ "${net#*/}" = 32 ] || {
				conf_error "строка $n: для dns нужен один адрес"
				continue
			}
			dns+=("${net%/32}")
			;;
		frontend) conf_error "строка $n: фронтенду выход наружу не нужен" ;;
		*) conf_error "строка $n: неизвестная роль «$role» (scanner, feeds, notifier, backend, <роль>-host, dns)" ;;
		esac
	done <"$CONF"
	if [ "$CONF_BAD" = 1 ]; then
		warn "$CONF содержит ошибки: исключения не применены, внутренние сети закрыты для всех ролей"
		return 0
	fi
	for role in "${!allow[@]}"; do ALLOW[$role]=${allow[$role]}; done
	for role in "${!allow_host[@]}"; do ALLOW_HOST[$role]=${allow_host[$role]}; done
	CONF_DNS=("${dns[@]}")
}

# --- правила ---

DNS4=()
DOCKER4=()

collect() {
	read_conf
	local x net
	declare -A seen=()
	while read -r x; do
		[ -n "$x" ] || continue
		net=$(cidr4 "$x" 2>/dev/null) || continue # IPv6-резолверы не нужны: IPv6 закрыт
		x=${net%/32}
		[ "${net#*/}" = 32 ] || continue
		is_loopback4 "$x" && continue # такие Docker опрашивает сам из сети хоста
		[ -z "${seen[$x]:-}" ] || continue
		seen[$x]=1
		DNS4+=("$x")
	done < <(resolvers)
	seen=()
	while read -r x; do
		net=$(cidr4 "$x" 2>/dev/null) || continue # IPv6-подсети: IPv6 закрыт целиком
		covered4 "$net" "$DENY4" && continue
		[ -z "${seen[$net]:-}" ] || continue
		seen[$net]=1
		DOCKER4+=("$net")
	done < <(docker_subnets)
}

# Правила пишутся в том виде, в каком их печатает iptables -S: так --check
# сравнивает их с действующими построчно.
rules4() {
	local role ifc t c ns net
	echo "-N KASKAN-FWD"
	echo "-N KASKAN-IN"
	echo "-N KASKAN-DROP"
	for role in $ROLES; do
		echo "-N KASKAN-FWD-$(tag "$role")"
		echo "-N KASKAN-IN-$(tag "$role")"
	done
	echo "-N KASKAN-IN-INT"
	echo '-A KASKAN-DROP -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "kaskan-egress: "'
	echo "-A KASKAN-DROP -j REJECT --reject-with icmp-admin-prohibited"
	for role in $ROLES; do
		ifc=$(iface "$role") t=$(tag "$role")
		echo "-A KASKAN-FWD -i $ifc -j KASKAN-FWD-$t"
		echo "-A KASKAN-IN -i $ifc -j KASKAN-IN-$t"
	done
	for role in $ROLES; do
		ifc=$(iface "$role") t=$(tag "$role")
		for c in FWD IN; do
			echo "-A KASKAN-$c-$t -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
		done
		echo "-A KASKAN-FWD-$t -i $ifc -o $ifc -j RETURN"
		if [ "$role" = frontend ]; then
			echo "-A KASKAN-FWD-$t -j KASKAN-DROP"
			echo "-A KASKAN-IN-$t -j KASKAN-DROP"
			continue
		fi
		for c in FWD IN; do
			for ns in "${DNS4[@]}"; do
				echo "-A KASKAN-$c-$t -d $ns/32 -p udp -m udp --dport 53 -j RETURN"
				echo "-A KASKAN-$c-$t -d $ns/32 -p tcp -m tcp --dport 53 -j RETURN"
			done
		done
		# исключения файла: роль - только пересылка, <роль>-host - адреса самого хоста
		for net in ${ALLOW[$role]:-}; do
			echo "-A KASKAN-FWD-$t -d $net -j RETURN"
		done
		for net in ${ALLOW_HOST[$role]:-}; do
			echo "-A KASKAN-IN-$t -d $net -j RETURN"
		done
		for net in $DENY4 "${DOCKER4[@]}"; do
			echo "-A KASKAN-FWD-$t -d $net -j KASKAN-DROP"
		done
		# все адреса самого хоста
		echo "-A KASKAN-IN-$t -j KASKAN-DROP"
	done
	# внутренние сети: к хосту только ответы
	for role in $INTERNAL; do
		echo "-A KASKAN-IN -i $(iface "$role") -j KASKAN-IN-INT"
	done
	echo "-A KASKAN-IN-INT -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
	echo "-A KASKAN-IN-INT -j KASKAN-DROP"
}

rules6() {
	local role ifc c
	echo "-N KASKAN-FWD"
	echo "-N KASKAN-IN"
	echo "-N KASKAN-DROP"
	echo '-A KASKAN-DROP -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "kaskan-egress: "'
	echo "-A KASKAN-DROP -j REJECT --reject-with icmp6-adm-prohibited"
	for role in $ROLES; do
		ifc=$(iface "$role")
		for c in FWD IN; do
			echo "-A KASKAN-$c -i $ifc -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
			echo "-A KASKAN-$c -i $ifc -j KASKAN-DROP"
		done
	done
	for role in $INTERNAL; do
		ifc=$(iface "$role")
		echo "-A KASKAN-IN -i $ifc -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
		echo "-A KASKAN-IN -i $ifc -j KASKAN-DROP"
	done
}

have6() { command -v ip6tables >/dev/null && ip6tables -w -n -L INPUT >/dev/null 2>&1; }

our_chains() { $1 -w -S 2>/dev/null | sed -n 's/^-N \(KASKAN-[A-Z0-9-]*\)$/\1/p'; }

# действующие правила цепочек из want в порядке их объявления
current_rules() { # cmd want
	local chain
	sed -n 's/^-N //p' <<<"$2" | while read -r chain; do
		$1 -w -S "$chain" 2>/dev/null | sed -n '/^-A /p'
	done
}

# правила want, сгруппированные по цепочкам в порядке их объявления
grouped() {
	local chain
	sed -n 's/^-N //p' <<<"$1" | while read -r chain; do
		grep -F -- "-A $chain " <<<"$1" || true
	done
}

rules_in_sync() { # cmd want
	[ "$(sed -n 's/^-N //p' <<<"$2" | sort)" = "$(our_chains "$1" | sort)" ] &&
		[ "$(grouped "$2")" = "$(current_rules "$1" "$2")" ]
}

# переход стоит первым в цепочке и только один раз
first_is() { # cmd chain target
	local rules
	rules=$($1 -w -S "$2" 2>/dev/null | sed -n '/^-A /p')
	[ "$(sed -n 1p <<<"$rules")" = "-A $2 -j $3" ] && [ "$(grep -c -- " -j $3\$" <<<"$rules")" = 1 ]
}

ensure_first() { # cmd chain target
	first_is "$1" "$2" "$3" && return 0
	while $1 -w -D "$2" -j "$3" 2>/dev/null; do :; done
	$1 -w -I "$2" 1 -j "$3"
}

in_sync() { # cmd rules-function
	rules_in_sync "$1" "$($2)" && first_is "$1" DOCKER-USER KASKAN-FWD && first_is "$1" INPUT KASKAN-IN
}

apply_family() { # cmd rules-function
	local cmd=$1 want chain
	want=$($2)
	# Docker создает DOCKER-USER при старте и ее содержимое не трогает. При
	# загрузке юнит идет раньше Docker и создает цепочку сам, Docker примет готовую.
	$cmd -w -n -L DOCKER-USER >/dev/null 2>&1 || $cmd -w -N DOCKER-USER
	$cmd -w -C FORWARD -j DOCKER-USER 2>/dev/null || $cmd -w -I FORWARD 1 -j DOCKER-USER
	# Без изменений не трогаем (счетчики сохраняются). Иначе одна транзакция:
	# ":X - [0:0]" с --noflush создает цепочку или очищает существующую.
	if ! rules_in_sync "$cmd" "$want"; then
		{
			echo "*filter"
			sed -n 's/^-N \(.*\)/:\1 - [0:0]/p' <<<"$want"
			sed '/^-N /d' <<<"$want"
			echo COMMIT
		} | "$cmd-restore" -w 10 --noflush || die "$cmd-restore не применил правила"
	fi
	ensure_first "$cmd" DOCKER-USER KASKAN-FWD
	ensure_first "$cmd" INPUT KASKAN-IN
	# цепочки прошлых версий, на которые больше никто не ссылается
	for chain in $(our_chains "$cmd"); do
		grep -qx -- "-N $chain" <<<"$want" && continue
		$cmd -w -F "$chain"
		$cmd -w -X "$chain"
	done
}

remove_family() {
	local cmd=$1 chain
	while $cmd -w -D DOCKER-USER -j KASKAN-FWD 2>/dev/null; do :; done
	while $cmd -w -D INPUT -j KASKAN-IN 2>/dev/null; do :; done
	for chain in $(our_chains "$cmd"); do $cmd -w -F "$chain"; done
	for chain in $(our_chains "$cmd"); do $cmd -w -X "$chain"; done
}

need_root() {
	[ "$(id -u)" = 0 ] || die "нужен root"
	# юнит, хук Docker и таймер могут запуститься одновременно: без замка оба
	# увидят, что перехода нет, и вставят его дважды
	if [ -z "${KASKAN_FW_LOCKED:-}" ] && command -v flock >/dev/null; then
		exec 9>/run/kaskan-egress-firewall.lock
		flock -w 60 9 || die "другой запуск держит /run/kaskan-egress-firewall.lock"
		KASKAN_FW_LOCKED=1
	fi
}
need_iptables() {
	if ! command -v iptables >/dev/null || ! command -v iptables-restore >/dev/null; then
		die "нужны iptables и iptables-restore (пакет iptables)"
	fi
}

summary() {
	local role
	say "мосты: $(for role in $ROLES; do printf '%s ' "$(iface "$role")"; done)"
	say "внутренние мосты (закрыт только хост): $(for role in $INTERNAL; do printf '%s ' "$(iface "$role")"; done)"
	say "DNS разрешен к: ${DNS4[*]:-нет резолверов вне loopback}"
	say "docker-подсети вне закрытых диапазонов (тоже закрыты): ${DOCKER4[*]:-нет}"
	for role in scanner feeds notifier backend; do
		[ -z "${ALLOW[$role]:-}" ] || say "открыто для $role: ${ALLOW[$role]}"
		[ -z "${ALLOW_HOST[$role]:-}" ] || say "адреса хоста, открытые для $role: ${ALLOW_HOST[$role]}"
	done
	[ -e "$CONF" ] || say "файла $CONF нет: внутренние сети закрыты для всех ролей"
}

# установленная копия есть, запущена не она и по содержимому отличается
self_stale() {
	local src
	src=$(readlink -f "$0" 2>/dev/null) || return 1
	[ -f "$src" ] && [ -f "$SELF" ] && [ -r "$SELF" ] || return 1
	[ "$src" != "$(readlink -f "$SELF")" ] || return 1
	[ "$(sha256sum <"$src")" != "$(sha256sum <"$SELF")" ]
}

stale_hint() {
	echo "установленная копия $SELF отличается от этого скрипта, юнит и таймер раз в минуту применяют ее правила: обновить - ops/egress-firewall.sh --install"
}

do_check() {
	local code=0 role stale=0
	need_iptables
	self_stale && stale=1
	collect
	summary
	for role in $ROLES $INTERNAL; do
		ip link show "$(iface "$role")" >/dev/null 2>&1 || say "моста $(iface "$role") пока нет (сеть создаст docker compose up)"
	done
	echo "# IPv4 (filter)"
	rules4
	echo "-I DOCKER-USER 1 -j KASKAN-FWD"
	echo "-I INPUT 1 -j KASKAN-IN"
	if have6; then
		echo "# IPv6 (filter)"
		rules6
		echo "-I DOCKER-USER 1 -j KASKAN-FWD"
		echo "-I INPUT 1 -j KASKAN-IN"
	fi
	[ "$stale" = 0 ] || say "$(stale_hint)"
	if [ "$(id -u)" != 0 ]; then
		say "без root действующие правила не прочитать"
		[ "$stale" = 0 ] || return 4
		return 0
	fi
	if in_sync iptables rules4 && { ! have6 || in_sync ip6tables rules6; }; then
		say "действующие правила совпадают"
	elif [ "$stale" = 1 ]; then
		say "действующие правила отличаются или не применены: сначала обновите установленную копию (--install)"
		code=3
	else
		say "действующие правила отличаются или не применены: ops/egress-firewall.sh --apply"
		code=3
	fi
	[ "$stale" = 0 ] || code=4
	[ "$CONF_BAD" = 0 ] || code=2
	return $code
}

do_apply() {
	need_root
	need_iptables
	collect
	apply_family iptables rules4
	if have6; then
		apply_family ip6tables rules6
	else
		say "ip6tables недоступен: правила IPv6 не ставятся"
	fi
	summary
	say "правила применены"
	! self_stale || warn "$(stale_hint)"
	[ "$CONF_BAD" = 0 ] || exit 2
}

do_remove() {
	need_root
	need_iptables
	remove_family iptables
	have6 && remove_family ip6tables
	say "правила Kaskan сняты"
}

do_install() {
	need_root
	need_iptables
	command -v systemctl >/dev/null || die "нужен systemd"
	local src
	src=$(readlink -f "$0")
	[ "$src" = "$SELF" ] || install -o root -g root -m 0755 "$src" "$SELF"
	install -d -o root -g root -m 0755 "$(dirname "$CONF")"
	if [ ! -e "$CONF" ]; then
		cat >"$CONF" <<'EOF'
# Kaskan: внутренние адреса, открытые контейнерам панели. Только root.
# После правки: systemctl restart kaskan-egress-firewall
#
# роль      сеть IPv4
# scanner   10.20.30.0/24
# notifier  10.0.0.25/32
# feeds     10.0.0.30/32
# backend   10.0.0.40/32
# dns       10.0.0.2
#
# Сам хост панели эти строки не открывают, даже если его адрес входит в сеть.
# Адрес хоста (его служба, опубликованный порт) - отдельной строкой <роль>-host:
# scanner-host  10.20.30.5/32
EOF
		chown root:root "$CONF"
		chmod 0644 "$CONF"
	fi
	cat >"$UNIT" <<EOF
[Unit]
Description=Kaskan: host rules for panel container egress
Documentation=https://github.com/mihsergeev/Kaskan/blob/main/SECURITY.md
After=network-pre.target firewalld.service ufw.service netfilter-persistent.service
Wants=network-pre.target
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SELF --apply --prefix $PREFIX
ExecReload=$SELF --apply --prefix $PREFIX

[Install]
WantedBy=multi-user.target
EOF
	install -d -o root -g root -m 0755 "$(dirname "$DROPIN")"
	cat >"$DROPIN" <<EOF
# Kaskan: правила выхода контейнеров заново после каждого запуска Docker
[Service]
ExecStartPost=-$SELF --apply --quiet --prefix $PREFIX
EOF
	cat >"$REFRESH" <<EOF
[Unit]
Description=Kaskan: restore container egress rules if another tool rewrote them
After=kaskan-egress-firewall.service

[Service]
Type=oneshot
ExecStart=$SELF --apply --quiet --prefix $PREFIX
EOF
	cat >"$TIMER" <<EOF
[Unit]
Description=Kaskan: check container egress rules every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	# юнит и таймер запускают этот же скрипт: замок отпускаем, иначе они ждали бы нас
	exec 9>&-
	systemctl enable kaskan-egress-firewall.service >/dev/null
	systemctl enable --now kaskan-egress-firewall-refresh.timer >/dev/null
	systemctl restart kaskan-egress-firewall.service || {
		systemctl status --no-pager kaskan-egress-firewall.service >&2 || true
		die "юнит не применил правила"
	}
	say "установлено: $SELF, $UNIT, $DROPIN, $TIMER; исключения - $CONF"
}

do_uninstall() {
	need_root
	if command -v systemctl >/dev/null; then
		systemctl disable --now kaskan-egress-firewall-refresh.timer >/dev/null 2>&1 || true
		systemctl disable --now kaskan-egress-firewall.service >/dev/null 2>&1 || true
	fi
	rm -f "$UNIT" "$DROPIN" "$REFRESH" "$TIMER"
	command -v systemctl >/dev/null && systemctl daemon-reload
	do_remove
	rm -f "$SELF"
	say "юнит и хук убраны, $CONF оставлен"
}

case $MODE in
check) do_check ;;
apply) do_apply ;;
remove) do_remove ;;
install) do_install ;;
uninstall) do_uninstall ;;
esac
