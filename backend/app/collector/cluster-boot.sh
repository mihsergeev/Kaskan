#!/bin/sh
# Kaskan: init-контейнер помощника в кластере. Скачивает с панели подписанную
# сборку kaskan-agent своей архитектуры и кладет ее в общий с основным
# контейнером emptyDir. Перед этим проверяет:
#   - подпись манифеста одним из ключей ниже (ключ из ответа панели не берется);
#   - версию не старше той, что была у панели при выдаче манифеста (FLOOR_*),
#     и min_version из подписанного манифеста: откат на старую сборку отклоняется,
#     пересборка той же версии принимается, только если выпущена не раньше. Порог не растет:
#     достигнутую версию хранить негде (emptyDir живет не дольше пода, к API init-контейнер не
#     ходит), поднять его - новый манифест (ограничение описано в руководстве);
#   - дату выпуска: не старше 180 дней и не из будущего;
#   - размер и SHA-256 бинарника по манифесту и версию, которую он называет.
# Нужны sh, wget, openssl 3, sha256sum и gzip (образ alpine/openssl).
set -eu
umask 077

TRUSTED_KEYS="@@TRUSTED_KEYS@@"
PANEL_KEYS="@@PANEL_KEYS@@"
FLOOR_VERSION="@@FLOOR_VERSION@@"
FLOOR_RELEASED="@@FLOOR_RELEASED@@"
MAX_AGE_DAYS=180
SECRET=/etc/kaskan
OUT=/opt/kaskan
W=/tmp/kaskan-boot

say() { echo "kaskan-boot: $*" >&2; }
die() {
	say "$*"
	exit 1
}

# ver_lt A B - A младше B: числовые поля по порядку, 0.9.1 < 0.10.0. Пред-выпуск (дефис и буква:
# 1.0.0-rc1) младше выпуска с теми же числами, цифры после дефиса (0.12.0-1) - пересборка, новее
# (как ver_lt в install.sh, versionLess у агента и version_less панели)
ver_lt() {
	awk -v a="${1#v}" -v b="${2#v}" '
	# поля - строки цифр без ведущих нулей: сначала длина, потом сами строки ("" к строке - сравнение
	# строковое). Числа awk (double) не различали 99999999999999999999 и 100000000000000000000
	function digits(s) { s = "" s; sub(/^0+/, "", s); return "" s }
	function cmp(a, b,   x, y, na, nb, n, i, p, q) {
		na = split(a, x, /[^0-9]+/); nb = split(b, y, /[^0-9]+/); n = (na > nb) ? na : nb
		for (i = 1; i <= n; i++) {
			p = digits(x[i]); q = digits(y[i])
			if (length(p) != length(q)) return (length(p) < length(q)) ? -1 : 1
			if (p < q) return -1
			if (p > q) return 1
		}
		return 0
	}
	function pre(v) { return match(v, /-[A-Za-z]/) ? tolower(substr(v, RSTART + 1)) : "" }
	function core(v) { return match(v, /-[A-Za-z]/) ? substr(v, 1, RSTART - 1) : v }
	function tag(v) { return match(v, /^[a-z]*/) ? substr(v, 1, RLENGTH) : "" }
	BEGIN {
		r = cmp(core(a), core(b)); if (r != 0) exit (r < 0 ? 0 : 1)
		pa = pre(a); pb = pre(b)
		if (pa == "" || pb == "") exit ((pa != "" && pb == "") ? 0 : 1)
		if (tag(pa) != tag(pb)) exit (tag(pa) < tag(pb) ? 0 : 1)
		exit (cmp(pa, pb) < 0 ? 0 : 1)
	}'
}

epoch() { date -u -D '%Y-%m-%dT%H:%M:%SZ' -d "$1" +%s 2>/dev/null; }

PANEL=$(head -c 300 "$SECRET/panel" | tr -d ' \r\n')
case "$PANEL" in
https://*) ;;
http://127.0.0.1:* | http://localhost:* | http://\[::1\]:*) ;;
*) die "адрес панели в Secret kaskan-agent должен начинаться с https://" ;;
esac
case "$PANEL" in *[!A-Za-z0-9.:/_~\[\]-]*) die "в адресе панели лишние символы" ;; esac
PANEL=${PANEL%/}

case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "архитектура $(uname -m) не поддерживается" ;;
esac

# панель за частным CA: сертификат в ключе panel-ca.crt того же Secret
if [ -s "$SECRET/panel-ca.crt" ]; then
	export SSL_CERT_FILE="$SECRET/panel-ca.crt"
fi

rm -rf "$W"
mkdir -p "$W"
# fetch PATH FILE MAX - не больше MAX байт: ответ панели не забьет emptyDir /tmp (у busybox wget
# предела размера нет). Лишний байт сверх MAX - отказ
fetch() {
	rm -f "$2.failed"
	{ wget -q -T 60 -O - "$PANEL/api/collector/$1" || : >"$2.failed"; } | head -c "$(($3 + 1))" >"$2"
	[ ! -e "$2.failed" ] || die "не удалось скачать $1 с $PANEL"
	[ "$(wc -c <"$2")" -le "$3" ] || die "$1 с панели больше $3 байт"
}
fetch manifest.txt "$W/manifest.txt" 4096
fetch manifest.sig "$W/manifest.sig" 512
[ "$(head -n 1 "$W/manifest.txt")" = "kaskan-agent-manifest 1" ] || die "панель отдала не манифест сборок"
base64 -d <"$W/manifest.sig" >"$W/manifest.sig.bin" 2>/dev/null || die "подпись повреждена"

KEY=""
for k in $TRUSTED_KEYS $PANEL_KEYS; do
	printf '%s\n%s%s\n%s\n' '-----BEGIN PUBLIC KEY-----' MCowBQYDK2VwAyEA "$k" '-----END PUBLIC KEY-----' >"$W/key.pem"
	if openssl pkeyutl -verify -pubin -inkey "$W/key.pem" -rawin -in "$W/manifest.txt" \
		-sigfile "$W/manifest.sig.bin" >/dev/null 2>&1; then
		KEY=$k
		break
	fi
done
[ -n "$KEY" ] || die "подпись манифеста не сошлась ни с одним ключом из манифеста помощника: сборке доверять нельзя"
case " $TRUSTED_KEYS " in
*" $KEY "*) KIND="ключ релиза Kaskan" ;;
*) KIND="ключ панели, его нет среди ключей релиза" ;;
esac

VERSION=$(sed -n 's/^version //p' "$W/manifest.txt" | head -n 1)
RELEASED=$(sed -n 's/^released //p' "$W/manifest.txt" | head -n 1)
MIN_VERSION=$(sed -n 's/^min_version //p' "$W/manifest.txt" | head -n 1)
case "$VERSION" in '' | *[!0-9A-Za-z.+-]*) die "в манифесте нет версии сборки" ;; esac
REL_S=$(epoch "$RELEASED") || die "в манифесте нет даты выпуска"
NOW_S=$(date -u +%s)
[ $((REL_S - NOW_S)) -le 86400 ] || die "дата выпуска $RELEASED в будущем по часам узла"
[ $((NOW_S - REL_S)) -le $((MAX_AGE_DAYS * 86400)) ] ||
	die "сборка $VERSION выпущена $RELEASED, больше $MAX_AGE_DAYS дней назад: старую сборку не ставим"

# анти-откат: не старше сборки панели на момент выдачи манифеста
if ver_lt "$VERSION" "$FLOOR_VERSION"; then
	die "панель отдает сборку $VERSION, а манифест помощника выдан для $FLOOR_VERSION: откат отклонен"
fi
if ! ver_lt "$FLOOR_VERSION" "$VERSION" && [ -n "$FLOOR_RELEASED" ]; then
	FLOOR_S=$(epoch "$FLOOR_RELEASED") || die "в манифесте помощника неверная дата сборки"
	[ "$REL_S" -ge "$FLOOR_S" ] ||
		die "сборка $VERSION от $RELEASED старше выданной в манифесте помощника ($FLOOR_RELEASED): откат отклонен"
fi
if [ -n "$MIN_VERSION" ] && ver_lt "$VERSION" "$MIN_VERSION"; then
	die "сборка $VERSION младше min_version $MIN_VERSION из того же манифеста"
fi

LINE=$(grep "^linux-$ARCH " "$W/manifest.txt") || die "в манифесте нет сборки для $ARCH"
WANT=$(echo "$LINE" | cut -d' ' -f2)
SIZE=$(echo "$LINE" | cut -d' ' -f3)
case "$SIZE" in '' | *[!0-9]*) die "в манифесте неверный размер сборки" ;; esac
# архив сборки - не больше предела самообновления агента (maxBinaryGz в update.go)
fetch "download/$ARCH" "$W/agent.gz" 167772160
gzip -dc <"$W/agent.gz" | head -c $((SIZE + 1)) >"$W/kaskan-agent" || die "архив сборки поврежден"
[ "$(wc -c <"$W/kaskan-agent")" -eq "$SIZE" ] || die "размер сборки не совпал с подписанным манифестом"
GOT=$(sha256sum "$W/kaskan-agent" | cut -d' ' -f1)
[ "$GOT" = "$WANT" ] || die "SHA-256 сборки не совпал с подписанным манифестом"
chmod 755 "$W/kaskan-agent"
NAMED=$("$W/kaskan-agent" version 2>/dev/null | head -n 1) || true
[ "$NAMED" = "$VERSION" ] || die "сборка называет версию '$NAMED' вместо $VERSION"
cp "$W/kaskan-agent" "$OUT/kaskan-agent.new"
chmod 555 "$OUT/kaskan-agent.new"
mv -f "$OUT/kaskan-agent.new" "$OUT/kaskan-agent"
rm -rf "$W"
say "подпись и SHA-256 проверены: kaskan-agent $VERSION от $RELEASED, $KIND"
