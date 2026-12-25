#!/usr/bin/env bash
# Проверка ops/egress-firewall.sh в изолированном сетевом namespace.
#
#   sudo ops/tests/egress-firewall-test.sh
#
# Нужны root, iptables, iproute2, nc (netcat-openbsd) и unshare. Скрипт сам
# уходит в новые network и mount namespace: правила, мосты и «контейнеры»
# (namespace с veth) живут только там, сеть и iptables хоста не меняются.
#
# Схема: мосты kaskan-scan, kaskan-notify, kaskan-web, внутренний kaskan-sapi
# (сеть scanapi, internal в compose) и чужой br-other, за ними по «контейнеру». Через veth «wan» за хостом - адреса-цели: внутренние сети,
# метаданные облака, CGNAT, «чужая docker-подсеть», публичный документационный
# адрес. У «хоста» есть свой публичный адрес и резолвер на lo, как в WSL.
set -euo pipefail

if [ "${KASKAN_FW_TEST_INNER:-}" != 1 ]; then
	[ "$(id -u)" = 0 ] || {
		echo "нужен root" >&2
		exit 1
	}
	export KASKAN_FW_TEST_INNER=1
	exec unshare --net --mount --propagation private bash "$0" "$@"
fi

for t in iptables ip6tables iptables-restore ip nc; do
	command -v "$t" >/dev/null || {
		echo "нет $t (пакеты iptables, iproute2, netcat-openbsd)" >&2
		exit 1
	}
done
HERE=$(cd "$(dirname "$0")" && pwd)
FW="$HERE/../egress-firewall.sh"
WORK=$(mktemp -d)
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
# установленная копия скрипта (--install) хоста не видна: своя пустая /usr/local/sbin
SELF=/usr/local/sbin/kaskan-egress-firewall
mkdir -p /usr/local/sbin
mount -t tmpfs tmpfs /usr/local/sbin
NSS="scan notify web sapi other wan"
cleanup() {
	for n in $NSS; do ip netns del "$n" 2>/dev/null || true; done
	rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0
FAIL=0
ok() {
	PASS=$((PASS + 1))
	echo "  ok   $*"
}
bad() {
	FAIL=$((FAIL + 1))
	echo "  FAIL $*"
}

# --- стенд ---
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.forwarding=1
iptables -P FORWARD ACCEPT
ip6tables -P FORWARD ACCEPT

for n in $NSS; do
	ip netns add "$n"
	ip -n "$n" link set lo up
done

container() { # ns bridge subnet-prefix v6-prefix
	local ns=$1 br=$2 p=$3 p6=$4
	ip link add "$br" type bridge
	ip addr add "$p.1/24" dev "$br"
	ip -6 addr add "$p6::1/64" dev "$br" nodad
	ip link set "$br" up
	ip link add "v-$ns" type veth peer name eth0 netns "$ns"
	ip link set "v-$ns" master "$br" up
	ip -n "$ns" addr add "$p.2/24" dev eth0
	ip -n "$ns" -6 addr add "$p6::2/64" dev eth0 nodad
	ip -n "$ns" link set eth0 up
	ip -n "$ns" route add default via "$p.1"
	ip -n "$ns" -6 route add default via "$p6::1"
}
container scan kaskan-scan 172.30.1 fd00:1
container notify kaskan-notify 172.30.3 fd00:3
container web kaskan-web 172.30.5 fd00:5
container sapi kaskan-sapi 172.30.7 fd00:7
container other br-other 172.30.9 fd00:9

# «интернет и внутренние сети» за хостом
ip link add wan0 type veth peer name eth0 netns wan
ip addr add 10.99.0.1/30 dev wan0
ip -6 addr add fd00:99::1/64 dev wan0 nodad
ip link set wan0 up
ip -n wan addr add 10.99.0.2/30 dev eth0
ip -n wan -6 addr add fd00:99::2/64 dev eth0 nodad
ip -n wan link set eth0 up
ip route add default via 10.99.0.2
ip -6 route add default via fd00:99::2
ip -n wan route add 172.30.0.0/16 via 10.99.0.1
ip -n wan -6 route add fd00::/16 via fd00:99::1
TARGETS="10.0.0.5 10.0.0.53 169.254.169.254 100.64.1.1 10.20.30.40 198.51.100.7 203.0.113.10"
for a in $TARGETS; do ip -n wan addr add "$a/32" dev lo; done
ip -n wan -6 addr add 2001:db8::10/128 dev lo nodad
# свои адреса хоста: публичный, резолвер на lo (как резолвер WSL) и адрес внутри сети,
# открытой сканеру файлом исключений (хост в проверяемой сети)
ip addr add 203.0.113.200/32 dev lo
ip addr add 10.53.53.53/32 dev lo
ip addr add 10.20.30.1/32 dev lo

listen() { # ns-or-host port
	if [ "$1" = host ]; then
		nc -lk "$2" >/dev/null 2>&1 &
		nc -6 -lk "$2" >/dev/null 2>&1 &
	else
		ip netns exec "$1" nc -lk "$2" >/dev/null 2>&1 &
		ip netns exec "$1" nc -6 -lk "$2" >/dev/null 2>&1 &
	fi
}
for port in 80 53; do
	listen wan "$port"
	listen host "$port"
done
listen sapi 80
sleep 0.5

conn() { ip netns exec "$1" nc -z -w 2 "$2" "$3" >/dev/null 2>&1; }
expect() { # open|closed ns addr port
	if conn "$2" "$3" "$4"; then got=open; else got=closed; fi
	if [ "$got" = "$1" ]; then ok "$2 -> $3:$4 $1"; else bad "$2 -> $3:$4 ждали $1, вышло $got"; fi
}

# первое соединение по IPv6 ждет соседей: прогреваем
for ns in scan notify other; do conn "$ns" 2001:db8::10 80 || true; done

echo "== без правил все доступно (стенд рабочий)"
for a in 10.0.0.5 169.254.169.254 10.20.30.40 203.0.113.10 203.0.113.200 172.30.1.1 10.20.30.1; do
	expect open scan "$a" 80
done
expect open scan 2001:db8::10 80
expect open sapi 172.30.7.1 80
expect open sapi 203.0.113.200 80
expect open sapi fd00:7::1 80

# окружение скрипта: свой резолвер, «docker-подсети», файл исключений
mkdir -m 0755 "$WORK/etc"
printf 'nameserver 10.0.0.53\nnameserver 10.53.53.53\nnameserver 127.0.0.53\nnameserver fd00::53\n' >"$WORK/resolv.conf"
CONF="$WORK/etc/egress-allow.conf"
cat >"$CONF" <<'EOF'
# тест
scanner 10.20.30.0/24   # проверяемая сеть
notifier 10.0.0.5         # свой SMTP
EOF
chmod 0644 "$CONF"
export KASKAN_EGRESS_CONF="$CONF" KASKAN_EGRESS_RESOLV="$WORK/resolv.conf"
export KASKAN_EGRESS_DOCKER_SUBNETS="172.18.0.0/16 198.51.100.0/24 fd00:abcd::/64"

echo "== --apply"
"$FW" --apply
echo "== проверки"
# сканер: внутреннее закрыто, стенд по файлу исключений и публичное открыты
expect closed scan 10.0.0.5 80
expect closed scan 169.254.169.254 80
expect closed scan 100.64.1.1 80
expect closed scan 198.51.100.7 80 # docker-подсеть другого проекта
expect open scan 10.20.30.40 80 # egress-allow.conf
expect open scan 203.0.113.10 80   # публичный документационный адрес
# сам хост: адрес моста и публичный адрес хоста
expect closed scan 172.30.1.1 80
expect closed scan 203.0.113.200 80
# адрес хоста внутри открытой сканеру сети: исключение открывает пересылку, а не сам хост
expect closed scan 10.20.30.1 80
# DNS только к резолверам
expect open scan 10.0.0.53 53
expect closed scan 10.0.0.53 80
expect open scan 10.53.53.53 53
expect closed scan 10.53.53.53 80
# исключения - по ролям
expect open notify 10.0.0.5 80
expect closed notify 10.20.30.40 80
expect open notify 203.0.113.10 80
# фронтенд наружу не ходит совсем
expect closed web 203.0.113.10 80
expect closed web 10.0.0.53 53
# IPv6 закрыт
expect closed scan 2001:db8::10 80
expect closed notify 2001:db8::10 80
# внутренняя сеть: сам хост закрыт (адрес шлюза моста, другие адреса хоста, IPv6)
expect closed sapi 172.30.7.1 80
expect closed sapi 203.0.113.200 80
expect closed sapi 10.53.53.53 53
expect closed sapi fd00:7::1 80
# пересылку из internal-сетей закрывает Docker, скрипт ее не трогает
expect open sapi 203.0.113.10 80
# хост -> контейнер во внутренней сети: ответы проходят (RELATED,ESTABLISHED)
if nc -z -w 2 172.30.7.2 80 >/dev/null 2>&1; then ok "host -> 172.30.7.2:80 open (ответ через INPUT)"; else bad "host -> 172.30.7.2:80 закрыт"; fi
if nc -6 -z -w 2 fd00:7::2 80 >/dev/null 2>&1; then ok "host -> [fd00:7::2]:80 open"; else bad "host -> [fd00:7::2]:80 закрыт"; fi
# чужой мост не затронут
expect open other 10.0.0.5 80
expect open other 169.254.169.254 80
expect open other 172.30.9.1 80
expect open other 203.0.113.200 80
expect open other 2001:db8::10 80

drops=$(iptables -w -L KASKAN-DROP -v -n -x | awk '/REJECT/ {print $1}')
if [ "${drops:-0}" -gt 0 ]; then ok "отказы считаются в KASKAN-DROP ($drops)"; else bad "счетчик KASKAN-DROP пуст"; fi
if iptables -w -S KASKAN-DROP | grep -q -- '-j LOG --log-prefix "kaskan-egress: "' &&
	iptables -w -S KASKAN-DROP | grep -q -- '-m limit --limit 10/min'; then
	ok "отказы пишутся в журнал с лимитом"
else bad "нет LOG с лимитом"; fi

echo "== идемпотентность"
before=$(iptables-save -t filter | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//')
before6=$(ip6tables-save -t filter | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//')
"$FW" --apply --quiet
"$FW" --apply --quiet
after=$(iptables-save -t filter | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//')
after6=$(ip6tables-save -t filter | grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//')
if [ "$before" = "$after" ] && [ "$before6" = "$after6" ]; then ok "повторный --apply ничего не меняет"; else
	bad "повторный --apply изменил правила"
	diff <(echo "$before") <(echo "$after") || true
fi
if [ "$(iptables -w -L KASKAN-DROP -v -n -x | awk '/REJECT/ {print $1}')" = "$drops" ]; then
	ok "без изменений счетчики не сбрасываются"
else bad "счетчики сброшены"; fi
if "$FW" --check >/dev/null; then ok "--check: действующие правила совпадают"; else bad "--check после --apply видит расхождение"; fi
for c in "DOCKER-USER KASKAN-FWD" "INPUT KASKAN-IN"; do
	read -r chain target <<<"$c"
	n=$(iptables -w -S "$chain" | grep -c -- "-j $target\$")
	first=$(iptables -w -S "$chain" | sed -n '/^-A /{p;q}')
	if [ "$n" = 1 ] && [ "$first" = "-A $chain -j $target" ]; then
		ok "$chain: один переход в $target, первым"
	else bad "$chain: переходов $n, первый «$first»"; fi
done
iptables -w -n -L FORWARD | grep -q DOCKER-USER && ok "DOCKER-USER создана и подключена к FORWARD" || bad "нет перехода в DOCKER-USER"

echo "== чужое правило выше нашего: --apply возвращает переход наверх"
iptables -w -I DOCKER-USER 1 -i kaskan-scan -j ACCEPT
"$FW" --check >/dev/null && bad "--check не заметил расхождение" || ok "--check замечает расхождение"
"$FW" --apply --quiet
expect closed scan 10.0.0.5 80
iptables -w -D DOCKER-USER -i kaskan-scan -j ACCEPT

echo "== правка цепочки вручную: --apply восстанавливает"
iptables -w -F KASKAN-FWD-SCAN
expect open scan 10.0.0.5 80
"$FW" --apply --quiet
expect closed scan 10.0.0.5 80

echo "== адрес хоста открывается только явной ролью scanner-host"
echo "scanner-host 10.20.30.1/32" >>"$CONF"
"$FW" --apply --quiet
expect open scan 10.20.30.1 80
expect closed scan 203.0.113.200 80
expect closed notify 10.20.30.1 80
expect closed scan 10.0.0.5 80
sed -i '$d' "$CONF"
"$FW" --apply --quiet
expect closed scan 10.20.30.1 80
expect open scan 10.20.30.40 80

echo "== файл исключений с записью для группы не применяется"
chmod 0664 "$CONF"
code=0
"$FW" --apply --quiet 2>"$WORK/err" || code=$?
[ "$code" = 2 ] && ok "код 2" || bad "код $code, ждали 2"
grep -q "исключения не применены" "$WORK/err" && ok "сообщение об ошибке" || bad "нет сообщения: $(cat "$WORK/err")"
expect closed scan 10.20.30.40 80
expect open scan 203.0.113.10 80
chmod 0644 "$CONF"

echo "== неверная строка: исключения не применяются целиком"
echo "scanner 10.0.0.300/24" >>"$CONF"
code=0
"$FW" --apply --quiet 2>"$WORK/err" || code=$?
[ "$code" = 2 ] && ok "код 2" || bad "код $code, ждали 2"
expect closed scan 10.20.30.40 80
expect closed notify 10.0.0.5 80
sed -i '$d' "$CONF"
"$FW" --apply --quiet
expect open scan 10.20.30.40 80

echo "== другой префикс мостов не трогает kaskan-*"
"$FW" --remove --quiet
"$FW" --apply --quiet --prefix lab2
expect open scan 10.0.0.5 80
expect open sapi 172.30.7.1 80
"$FW" --remove --quiet

echo "== установленная копия старее скрипта: --check и --apply об этом говорят"
"$FW" --apply --quiet
code=0
"$FW" --check >"$WORK/out" 2>&1 || code=$?
[ "$code" = 0 ] && ok "копии нет: --check код 0" || bad "копии нет: --check код $code"
install -m 0755 "$FW" "$SELF"
code=0
"$FW" --check >"$WORK/out" 2>&1 || code=$?
if [ "$code" = 0 ] && ! grep -q -- "--install" "$WORK/out"; then ok "копия совпадает: --check код 0"; else bad "копия совпадает: --check код $code"; fi
# старая копия: та же логика, другое содержимое (как после обновления без --install)
echo "# old" >>"$SELF"
code=0
"$FW" --check >"$WORK/out" 2>&1 || code=$?
[ "$code" = 4 ] && ok "копия устарела: --check код 4" || bad "копия устарела: --check код $code, ждали 4"
grep -q -- "$SELF .*--install" "$WORK/out" && ok "--check советует --install" || bad "нет совета --install: $(cat "$WORK/out")"
code=0
"$FW" --apply --quiet 2>"$WORK/err" || code=$?
[ "$code" = 0 ] && ok "--apply из каталога: код 0" || bad "--apply из каталога: код $code"
grep -q -- "$SELF .*--install" "$WORK/err" && ok "--apply предупреждает о старой копии" || bad "--apply без предупреждения: $(cat "$WORK/err")"
code=0
"$SELF" --check >"$WORK/out" 2>&1 || code=$?
if [ "$code" = 0 ] && ! grep -q -- "--install" "$WORK/out"; then ok "сама копия себя не сравнивает"; else bad "запуск копии: код $code"; fi
code=0
"$SELF" --apply --quiet 2>"$WORK/err" || code=$?
if [ "$code" = 0 ] && [ ! -s "$WORK/err" ]; then ok "копия (таймер) применяет без предупреждения"; else bad "копия: код $code, $(cat "$WORK/err")"; fi
rm -f "$SELF"

echo "== --remove"
"$FW" --apply --quiet
"$FW" --remove
expect open scan 10.0.0.5 80
expect open scan 203.0.113.200 80
expect open scan 2001:db8::10 80
expect open sapi 172.30.7.1 80
expect open sapi fd00:7::1 80
if iptables-save | grep -q KASKAN || ip6tables-save | grep -q KASKAN; then bad "остались цепочки KASKAN"; else ok "цепочек KASKAN не осталось"; fi
iptables -w -n -L DOCKER-USER >/dev/null 2>&1 && ok "DOCKER-USER на месте" || bad "DOCKER-USER удалена"

echo
echo "итого: $PASS ok, $FAIL fail"
[ "$FAIL" = 0 ]
