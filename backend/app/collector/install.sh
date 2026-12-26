#!/bin/sh
# Kaskan: установка коллектора kaskan-agent (только чтение).
# kaskan-install-marker 1
#
# Коллектор собирает версии пакетов, настройки SSH, пользователей, фаервола,
# слушающие порты и SBOM. Он ничего не ставит и не меняет конфигурацию.
# Команд от панели не принимает. Обновляет только себя (режимы agent и probe).
#
#   sh kaskan-install.sh once  --panel URL   разовый сбор, на сервере ничего не остается
#   sh kaskan-install.sh ssh   --panel URL   read-only учетка kaskan-audit для сбора по SSH
#   sh kaskan-install.sh agent --panel URL   служба kaskan-agent: отчеты сама, без входящих портов
#   sh kaskan-install.sh probe --panel URL   узел проверки kaskan-probe@<панель>: TCP-порты серверов с этого адреса
#   sh kaskan-install.sh verify --panel URL | --dist DIR   только проверить подпись сборок
#   sh kaskan-install.sh uninstall [ssh|agent|probe|all]   probe --panel URL (--instance ИМЯ) - один узел
#   токен установки (kse_..., у узла kpe_...) - первой строкой в stdin: printf '%s\n' TOKEN | sh kaskan-install.sh ...
#   --allow-downgrade: поставить сборку старше уже установленной (осознанный откат)
#   --no-auto-update: агент без самообновления (потом: kaskan-agent auto-update on|off)
#
# Самообновление агента: таймер kaskan-agent-update.timer раз в 6 часов
# запускает `kaskan-agent update --auto`. Он ставит только сборку новее
# установленной, подписанную ключом релиза, вшитым в сам агент; ключ с панели
# не принимается. Не поднялась - возвращается прежняя. Выключение:
# "auto_update": false в /etc/kaskan/agent.conf.
#
# Узел проверки (probe) - тот же бинарник в режиме `kaskan-agent probe`: сам забирает у
# панели задания «проверь эти TCP-порты», делает connect и сдает результат. Ничего не
# слушает, команд не принимает. На одном сервере - узлы нескольких панелей: у каждой панели свой
# экземпляр службы kaskan-probe@<имя> (имя из адреса панели: https://my.example.invalid ->
# my-example-invalid) со своим токеном. Экземпляр работает под своим временным пользователем
# systemd (DynamicUser, kprobe-<имя>) без привилегий: только исходящие соединения. Конфиг с
# токеном (/etc/kaskan/probe-<имя>.conf, 0600 root) служба получает через LoadCredential.
# Самообновление общего бинарника - один таймер kaskan-probe-update.timer на все узлы сервера:
# панели узлов проверяются по очереди под общим с агентом замком.
#
# Токен не передается в аргументах ни одной команде: их видит любой
# пользователь сервера (ps, /proc/<pid>/cmdline). curl получает заголовок с
# токеном через stdin (-K -), wget - из файла во временном каталоге 0700.
#
# Перед запуском бинарника проверяется подпись манифеста сборок (ed25519) и
# SHA-256 бинарника. Ключи проверки вшиты ниже: TRUSTED_KEYS - опубликованные
# ключи Kaskan (их отпечатки - в SECURITY.md и release notes), PANEL_KEYS -
# ключ панели, которая отдала этот файл. В установщике из релиза на GitHub
# PANEL_KEYS пуст: от панели берутся только манифест и бинарники, ключ из ее
# ответа не принимается. Подпись проверяет OpenSSL 3, а на системах с OpenSSL 1.1.1
# (Ubuntu 20.04, Debian 11, RHEL 8) - python3 по RFC 8032; без обоих установка не продолжается.
#
# Защита от отката: сборка младше MIN_VERSION или младше уже установленной
# не ставится (последнее - без --allow-downgrade).
#
# @@BUILD@@
set -eu
umask 022

TRUSTED_KEYS='@@TRUSTED_KEYS@@'
PANEL_KEYS='@@PANEL_KEYS@@'
MIN_VERSION='@@MIN_VERSION@@'
LIBEXEC=/usr/local/libexec/kaskan
BIN=$LIBEXEC/kaskan-agent
SELF=$LIBEXEC/kaskan-install.sh
VERSION_FILE=$LIBEXEC/version
AUDIT_USER=kaskan-audit
AUDIT_HOME=/var/lib/kaskan-audit
SUDOERS=/etc/sudoers.d/kaskan-audit
CONF_DIR=/etc/kaskan
UNIT_DIR=/etc/systemd/system
STATE_DIR=/var/lib/kaskan
# узлы проверки: шаблон службы на все панели и прежняя одиночная служба (до узлов нескольких панелей)
PROBE_TEMPLATE=$UNIT_DIR/kaskan-probe@.service
PROBE_LEGACY_UNIT=$UNIT_DIR/kaskan-probe.service
PROBE_LEGACY_CONF=$CONF_DIR/probe.conf
FORCED="sudo -n $BIN collect --stdout --mode ssh"

say() { echo "kaskan: $*" >&2; }
die() { echo "kaskan: ошибка: $*" >&2; exit 1; }

usage() {
	sed -n '8,17p' "$0" 2>/dev/null >&2 || true
	exit 2
}

need_root() { [ "$(id -u)" = 0 ] || die "нужен root (запустите через sudo)"; }
have() { command -v "$1" >/dev/null 2>&1; }

MODE=${1:-}
[ -n "$MODE" ] || usage
shift
PANEL=""
TOKEN=""
DIST=""
WHAT=""
INSTANCE=""
ALLOW_DOWNGRADE=0
AUTO_UPDATE=true
while [ $# -gt 0 ]; do
	case "$1" in
	--panel) PANEL=${2:-}; shift 2 ;;
	# прежняя форма: токен в аргументах (виден в ps); панель выдает команду со stdin
	--token) TOKEN=${2:-}; shift 2 ;;
	--dist) DIST=${2:-}; shift 2 ;;
	--instance) INSTANCE=${2:-}; shift 2 ;;
	--allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
	--no-auto-update) AUTO_UPDATE=false; shift ;;
	ssh | agent | probe | all) WHAT=$1; shift ;;
	*) die "неизвестный параметр $1" ;;
	esac
done

# key_fp KEY - отпечаток ключа в форме SHA256:... (как в панели и SECURITY.md)
key_fp() {
	if have openssl; then
		printf '%s' "$1" | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d '=\n' | sed 's/^/SHA256:/'
	else
		python3 -I -c "$PY_FP" "$1"
	fi
}

# Проверка подписи ed25519. OpenSSL 1.1.1 (Ubuntu 20.04, Debian 11, RHEL 8) ее не умеет
# (pkeyutl -rawin появился в OpenSSL 3), поэтому без OpenSSL 3 подпись проверяет python3 по
# эталонному алгоритму RFC 8032 (раздел 5.1.7) из этого же файла, без сторонних модулей.
# Ключи те же, вшитые; ключ из ответа панели не принимается ни тем, ни другим способом.
PY_FP='import base64,hashlib,sys
print("SHA256:"+base64.b64encode(hashlib.sha256(base64.b64decode(sys.argv[1])).digest()).decode().rstrip("="))'
PY_ED25519='import base64,hashlib,sys
p=2**255-19
L=2**252+27742317777372353535851937790883648493
d=-121665*pow(121666,p-2,p)%p
SQRT_M1=pow(2,(p-1)//4,p)
def recover_x(y,sign):
    if y>=p:
        return None
    x2=(y*y-1)*pow(d*y*y+1,p-2,p)%p
    if x2==0:
        return None if sign else 0
    x=pow(x2,(p+3)//8,p)
    if (x*x-x2)%p!=0:
        x=x*SQRT_M1%p
    if (x*x-x2)%p!=0:
        return None
    if (x&1)!=sign:
        x=p-x
    return x
def add(P,Q):
    A=(P[1]-P[0])*(Q[1]-Q[0])%p
    B=(P[1]+P[0])*(Q[1]+Q[0])%p
    C=2*P[3]*Q[3]*d%p
    D=2*P[2]*Q[2]%p
    E,F,G,H=B-A,D-C,D+C,B+A
    return (E*F%p,G*H%p,F*G%p,E*H%p)
def mul(s,P):
    Q=(0,1,1,0)
    while s>0:
        if s&1:
            Q=add(Q,P)
        P=add(P,P)
        s>>=1
    return Q
def equal(P,Q):
    return (P[0]*Q[2]-Q[0]*P[2])%p==0 and (P[1]*Q[2]-Q[1]*P[2])%p==0
def decompress(b):
    if len(b)!=32:
        return None
    y=int.from_bytes(b,"little")
    sign=y>>255
    y&=(1<<255)-1
    x=recover_x(y,sign)
    return None if x is None else (x,y,1,x*y%p)
gy=4*pow(5,p-2,p)%p
gx=recover_x(gy,0)
B=(gx,gy,1,gx*gy%p)
def verify(pub,msg,sig):
    if len(pub)!=32 or len(sig)!=64:
        return False
    A=decompress(pub)
    R=decompress(sig[:32])
    if A is None or R is None:
        return False
    s=int.from_bytes(sig[32:],"little")
    if s>=L:
        return False
    h=int.from_bytes(hashlib.sha512(sig[:32]+pub+msg).digest(),"little")%L
    return equal(mul(s,B),add(R,mul(h,A)))
pub=base64.b64decode(sys.argv[1])
msg=open(sys.argv[2],"rb").read()
sig=open(sys.argv[3],"rb").read()
sys.exit(0 if verify(pub,msg,sig) else 1)'

# signature_tool - чем проверять подпись: openssl (3 и новее) или python3. Иначе - понятная ошибка
SIG_TOOL=""
signature_tool() {
	if have openssl; then
		major=$(openssl version 2>/dev/null | awk '{print $2}' | cut -d. -f1)
		case "$major" in '' | *[!0-9]*) major=0 ;; esac
		if [ "$major" -ge 3 ]; then
			SIG_TOOL=openssl
			return 0
		fi
	fi
	if have python3 && python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' 2>/dev/null; then
		SIG_TOOL=python3
		return 0
	fi
	if have openssl; then
		die "для проверки подписи ed25519 нужен OpenSSL 3 или python3 (сейчас $(openssl version)). Поставьте python3: apt install python3-minimal или dnf install python3"
	fi
	die "для проверки подписи ed25519 нужен OpenSSL 3 или python3"
}

# check_keys - в файл вшиты ключи подписи. Файл из git без ключей не годится:
# его собирают deploy/release-installer.py (релиз) или панель (быстрый способ).
check_keys() {
	case "$TRUSTED_KEYS $PANEL_KEYS $MIN_VERSION" in
	*@@*) die "в установщик не вшиты ключи подписи: возьмите kaskan-install.sh из релиза или с панели" ;;
	esac
	[ -n "$TRUSTED_KEYS$PANEL_KEYS" ] || die "в установщике нет ключей подписи"
	for k in $TRUSTED_KEYS $PANEL_KEYS; do
		case "$k" in *[!A-Za-z0-9+/=]*) die "в установщике неверный ключ подписи" ;; esac
		[ ${#k} -eq 44 ] || die "в установщике неверный ключ подписи"
	done
	case "$MIN_VERSION" in '' | *[!0-9A-Za-z.+-]*) die "в установщике неверная минимальная версия" ;; esac
}

# ver_lt A B - версия A младше B: числовые поля по порядку, 0.9.1 < 0.10.0. Пред-выпуск (дефис и буква:
# 1.0.0-rc1) младше выпуска с теми же числами, цифры после дефиса (0.12.0-1) - пересборка, новее
# (как versionLess у агента)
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

# read_token - токен установки из первой строки stdin (если не задан --token).
# С терминала - вопрос без эха; в аргументы процессов токен не попадает.
read_token() {
	[ -z "$TOKEN" ] || return 0
	if [ -t 0 ]; then
		printf 'kaskan: вставьте токен установки и нажмите Enter: ' >&2
		stty -echo 2>/dev/null || true
		IFS= read -r TOKEN || true
		stty echo 2>/dev/null || true
		echo >&2
	else
		IFS= read -r TOKEN || true
	fi
	# строка, скопированная из Windows, может закончиться на CR
	TOKEN=${TOKEN%"$(printf '\r')"}
}

check_url() {
	PANEL=${PANEL%/}
	case "$PANEL" in
	https://*) CURL_PROTO='=https' ;;
	# http допускается только к локальному адресу (например, через SSH-туннель)
	http://127.0.0.1:* | http://127.0.0.1 | http://localhost:* | http://localhost | http://\[::1\]:*) CURL_PROTO='=http' ;;
	'') die "укажите адрес панели: --panel https://..." ;;
	*) die "адрес панели должен начинаться с https://" ;;
	esac
	case "$PANEL" in *[!]A-Za-z0-9.:/_[-]*) die "в адресе панели недопустимые символы" ;; esac
}

check_panel() {
	check_keys
	check_url
	read_token
	if [ "$MODE" = probe ]; then
		case "$TOKEN" in
		kpe_*) ;;
		*) die "нужен токен установки узла kpe_... первой строкой в stdin: возьмите команду в панели (Настройки -> Узлы проверки)" ;;
		esac
	else
		case "$TOKEN" in
		kse_*) ;;
		*) die "нужен токен установки kse_... первой строкой в stdin: возьмите команду в панели" ;;
		esac
	fi
	case "$TOKEN" in *[!A-Za-z0-9_-]*) die "в токене недопустимые символы" ;; esac
}

detect_arch() {
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) die "архитектура $(uname -m) не поддерживается" ;;
	esac
}

# fetch URL FILE - без редиректов: токен и файлы только с указанного адреса. Предел размера -
# с запасом над пределом архива сборки у самообновления (160 МиБ, update.go): ответ панели
# не забьет $TMPDIR. У wget такого ключа нет: поток режет head, лишний байт - отказ
FETCH_MAX=209715200
# Пределы на зависшее соединение: подключение - 20 с, обрыв, если 60 с подряд скорость ниже 1 КБ/с (у wget -
# 60 с без данных). Общего срока нет: сборка (~30 МБ) на медленном канале качается долго, но идет. Раньше
# зависшее соединение держало установку и verify бесконечно
CURL_LIMITS="--connect-timeout 20 --speed-limit 1024 --speed-time 60"
WGET_LIMITS="--dns-timeout=20 --connect-timeout=20 --read-timeout=60"
fetch() {
	if have curl; then
		# shellcheck disable=SC2086 # CURL_LIMITS - несколько ключей
		curl -fsS --proto "$CURL_PROTO" --max-redirs 0 --retry 2 $CURL_LIMITS --max-filesize "$FETCH_MAX" -o "$2" "$1"
	else
		need_gnu_wget
		# shellcheck disable=SC2086 # WGET_LIMITS - несколько ключей
		wget_limited "$FETCH_MAX" "$2" -q --max-redirect=0 --tries=3 $WGET_LIMITS "$1"
	fi
}

# need_gnu_wget - без curl нужен GNU wget. wget из BusyBox (Alpine, образы на busybox) не знает --max-redirect,
# --config и --content-on-error: редиректы он выполняет всегда, а токен передать не в аргументах ему нечем.
# Раньше установка падала на «не удалось скачать манифест» без объяснения причины
need_gnu_wget() {
	have wget || die "нужен curl или wget"
	if wget --help 2>&1 | grep -q BusyBox; then
		die "нужен curl или GNU wget: wget из BusyBox не умеет запрещать редиректы и брать токен из файла. Поставьте curl (apk add curl, apt install curl) и запустите команду снова"
	fi
}

# wget_limited MAX FILE ARGS... - wget в FILE, но не больше MAX байт. Код возврата - wget, а при
# превышении - 1 (файл тогда пустой)
wget_limited() {
	max=$1 out=$2
	shift 2
	rm -f "$out.failed"
	{ wget "$@" -O - || : >"$out.failed"; } | head -c "$((max + 1))" >"$out"
	if [ "$(stat -c %s "$out")" -gt "$max" ]; then
		: >"$out"
		rm -f "$out.failed"
		say "ответ панели больше $max байт"
		return 1
	fi
	if [ -e "$out.failed" ]; then
		rm -f "$out.failed"
		return 1
	fi
}

# POST_MAX - предел ответа панели на POST (hello, enroll: строки key=value или причина отказа)
POST_MAX=1048576

# post PATH FILE OUT - POST с токеном установки. Тело ответа сохраняется и при
# ошибке: в нем причина отказа (например, адрес сервера не разрешен).
# Заголовок с токеном не идет в аргументы: curl читает его как конфиг из stdin
# (printf встроен в shell), wget - из файла в $WORK (каталог 0700, файл 0600).
POST_CODE=""
post() {
	POST_CODE=""
	if have curl; then
		# shellcheck disable=SC2086 # CURL_LIMITS - несколько ключей
		POST_CODE=$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" |
			curl -sS -K - --proto "$CURL_PROTO" --max-redirs 0 $CURL_LIMITS --max-filesize "$POST_MAX" -X POST -w '%{http_code}' \
				-H "X-Kaskan-Request: 1" -H "Content-Type: application/json" \
				--data-binary "@$2" -o "$3" "$PANEL$1") || return 1
		case "$POST_CODE" in 2??) return 0 ;; *) return 1 ;; esac
	else
		need_gnu_wget
		if [ ! -f "$WORK/wgetrc" ]; then
			(umask 077 && printf 'header = Authorization: Bearer %s\n' "$TOKEN" >"$WORK/wgetrc")
		fi
		# без повторов, как у curl: POST с токеном не повторяется сам (у wget по умолчанию 20 попыток)
		# shellcheck disable=SC2086 # WGET_LIMITS - несколько ключей
		wget_limited "$POST_MAX" "$3" --config="$WORK/wgetrc" -q --max-redirect=0 --tries=1 $WGET_LIMITS --content-on-error \
			--header="X-Kaskan-Request: 1" --header="Content-Type: application/json" \
			--post-file="$2" "$PANEL$1"
	fi
}

# post_failed OUT - понятная причина отказа панели и выход
post_failed() {
	if grep -q '"ip_denied"' "$1" 2>/dev/null; then
		ip=$(sed -n 's/.*"reason":"\([0-9A-Fa-f.:]*\)".*/\1/p' "$1" | head -n 1)
		die "панель не пускает этот сервер: запрос пришел с адреса ${ip:-?}. Разрешите адрес в окне подключения панели (кнопка «Разрешить») и запустите команду снова"
	fi
	case "$POST_CODE" in
	401) die "панель не приняла токен установки (истек или уже использован?): получите команду заново" ;;
	429) die "слишком много неудачных попыток с этого адреса: подождите 15 минут" ;;
	'') die "панель недоступна: проверьте, что сервер достает до $PANEL по HTTPS" ;;
	*) die "панель ответила кодом $POST_CODE" ;;
	esac
}

# hello - первый шаг: токен верный и адрес сервера пускают. Сразу, до скачивания
# и долгого сбора; панель отмечает, что сервер до нее достучался.
hello() {
	printf '{}' >"$WORK/hello.json"
	post /api/collector/hello "$WORK/hello.json" "$WORK/hello.txt" || post_failed "$WORK/hello.txt"
	say "панель на связи: токен и адрес сервера приняты"
}

WORK=""
cleanup() { if [ -n "$WORK" ]; then rm -rf "$WORK"; fi; }
trap cleanup EXIT INT TERM

workdir() {
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/kaskan.XXXXXX") || die "не удалось создать временный каталог"
	chmod 700 "$WORK"
}

# verify_signature - подпись манифеста одним из вшитых ключей. Ключ из ответа
# панели не скачивается и не читается: открытый ключ рядом со сборками
# (signing.pub) установщику не нужен.
KEY_FP=""
KEY_KIND=""
verify_signature() {
	for k in $TRUSTED_KEYS $PANEL_KEYS; do
		if [ "$SIG_TOOL" = openssl ]; then
			printf '%s\n%s%s\n%s\n' '-----BEGIN PUBLIC KEY-----' MCowBQYDK2VwAyEA "$k" '-----END PUBLIC KEY-----' >"$WORK/signing.pem"
			openssl pkeyutl -verify -pubin -inkey "$WORK/signing.pem" -rawin -in "$WORK/manifest.txt" \
				-sigfile "$WORK/manifest.sig.bin" >/dev/null 2>&1
		else
			python3 -I -c "$PY_ED25519" "$k" "$WORK/manifest.txt" "$WORK/manifest.sig.bin" >/dev/null 2>&1
		fi
		if [ $? -eq 0 ]; then
			KEY_FP=$(key_fp "$k")
			case " $TRUSTED_KEYS " in
			*" $k "*) KEY_KIND="ключ релиза Kaskan" ;;
			*) KEY_KIND="ключ этой панели, его нет среди ключей релиза" ;;
			esac
			return 0
		fi
	done
	return 1
}

# installed_version - версия коллектора, который уже стоит на сервере
installed_version() {
	if [ -f "$VERSION_FILE" ]; then
		head -n 1 "$VERSION_FILE" | tr -cd '0-9A-Za-z.+-'
	elif [ -x "$BIN" ] && [ "$(id -u)" = 0 ]; then
		"$BIN" version 2>/dev/null | head -n 1 | tr -cd '0-9A-Za-z.+-' || true
	fi
}

# check_version WHAT - защита от отката на старую подписанную сборку: не младше
# MIN_VERSION установщика и (кроме разового запуска) не младше уже установленной
NEW_VERSION=""
check_version() {
	NEW_VERSION=$(sed -n 's/^version //p' "$WORK/manifest.txt" | head -n 1)
	case "$NEW_VERSION" in '' | *[!0-9A-Za-z.+-]*) die "в манифесте нет версии сборки" ;; esac
	if [ "$MIN_VERSION" != 0 ] && ver_lt "$NEW_VERSION" "$MIN_VERSION"; then
		die "панель отдает сборку $NEW_VERSION, а этот установщик ставит сборки не младше $MIN_VERSION: это может быть откат на старую подписанную сборку. Обновите панель или возьмите установщик ее версии"
	fi
	[ "$1" != once ] || return 0
	old=$(installed_version)
	if [ -n "$old" ] && ver_lt "$NEW_VERSION" "$old"; then
		if [ "$ALLOW_DOWNGRADE" = 1 ]; then
			say "внимание: ставлю сборку $NEW_VERSION вместо более новой $old (--allow-downgrade)"
		else
			die "на сервере уже стоит коллектор $old, а панель отдает более старую сборку $NEW_VERSION: откат отклонен. Если он нужен, запустите установщик с --allow-downgrade"
		fi
	fi
}

# get_agent WHAT - скачивает манифест, подпись и бинарник, проверяет подпись
# вшитым ключом, версию и SHA-256. Результат - $WORK/kaskan-agent.
get_agent() {
	detect_arch
	if [ -n "$DIST" ]; then
		cp "$DIST/manifest.txt" "$DIST/manifest.sig" "$WORK/" || die "в $DIST нет manifest.txt/manifest.sig"
		cp "$DIST/kaskan-agent-linux-$ARCH.gz" "$WORK/agent.gz" || die "в $DIST нет сборки для $ARCH"
	else
		fetch "$PANEL/api/collector/manifest.txt" "$WORK/manifest.txt" || die "не удалось скачать манифест"
		fetch "$PANEL/api/collector/manifest.sig" "$WORK/manifest.sig" || die "не удалось скачать подпись"
		fetch "$PANEL/api/collector/download/$ARCH" "$WORK/agent.gz" || die "не удалось скачать коллектор"
	fi
	signature_tool
	base64 -d <"$WORK/manifest.sig" >"$WORK/manifest.sig.bin" 2>/dev/null || die "подпись повреждена"
	if ! verify_signature; then
		fps=""
		for k in $TRUSTED_KEYS $PANEL_KEYS; do fps="$fps $(key_fp "$k")"; done
		die "подпись манифеста не сошлась ни с одним ключом установщика:$fps. Сборке доверять нельзя"
	fi
	check_version "$1"
	line=$(grep "^linux-$ARCH " "$WORK/manifest.txt") || die "в манифесте нет сборки для $ARCH"
	want=$(echo "$line" | cut -d' ' -f2)
	size=$(echo "$line" | cut -d' ' -f3)
	case "$size" in '' | *[!0-9]*) die "в манифесте нет размера сборки для $ARCH" ;; esac
	# архив с панели еще не проверен: распаковываем не больше размера из подписанного манифеста
	# (+1 байт - лишнее не пройдет сверку SHA-256). Иначе «gzip-бомба» забила бы $TMPDIR (часто tmpfs)
	rm -f "$WORK/gzip.failed"
	{ gzip -dc <"$WORK/agent.gz" || : >"$WORK/gzip.failed"; } | head -c "$((size + 1))" >"$WORK/kaskan-agent" ||
		die "не удалось распаковать коллектор"
	[ ! -e "$WORK/gzip.failed" ] || die "архив коллектора поврежден"
	got=$(sha256sum "$WORK/kaskan-agent" | cut -d' ' -f1)
	[ "$got" = "$want" ] || die "SHA-256 коллектора не совпал с подписанным манифестом"
	chmod 755 "$WORK/kaskan-agent"
	released=$(sed -n 's/^released //p' "$WORK/manifest.txt" | head -n 1 | tr -cd '0-9A-Za-z:.+-')
	say "подпись и SHA-256 проверены: версия $NEW_VERSION${released:+ от $released}, $KEY_KIND $KEY_FP"
}

# Сообщает панели об установке. Ответ - строки key=value.
enroll() {
	host=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-200)
	os_id=$( (. /etc/os-release 2>/dev/null && echo "${ID:-}") | tr -cd 'A-Za-z0-9._-' | cut -c1-60)
	os_ver=$( (. /etc/os-release 2>/dev/null && echo "${VERSION_ID:-}") | tr -cd 'A-Za-z0-9._-' | cut -c1-60)
	keys=""
	for f in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_rsa_key.pub; do
		[ -r "$f" ] || continue
		k=$(awk '{print $1" "$2}' "$f" | tr -cd 'A-Za-z0-9+/= -')
		[ -n "$k" ] && keys="$keys${keys:+,}\"$k\""
	done
	printf '{"mode":"%s","hostname":"%s","os_id":"%s","os_version":"%s","arch":"%s","host_keys":[%s]}' \
		"$1" "$host" "$os_id" "$os_ver" "$ARCH" "$keys" >"$WORK/enroll.json"
	post /api/collector/enroll "$WORK/enroll.json" "$WORK/enroll.txt" || post_failed "$WORK/enroll.txt"
}

val() { sed -n "s/^$1=//p" "$WORK/enroll.txt" | head -n 1; }

# update_lock - замок самообновления (тот же файл, что у `kaskan-agent update`): установщик не
# меняет общий бинарник посреди проверки обновления по таймеру агента или узлов. Держится до
# выхода установщика. Каталога состояния нет - таймеров обновления нет, ждать некого.
update_lock() {
	[ -d "$STATE_DIR" ] && have flock || return 0
	exec 9>>"$STATE_DIR/update.lock"
	flock -w 900 9 || die "идет самообновление коллектора по таймеру: запустите установку через несколько минут"
}

install_binary() {
	update_lock
	mkdir -p "$LIBEXEC"
	chown root:root "$LIBEXEC" 2>/dev/null || chown 0:0 "$LIBEXEC"
	chmod 755 "$LIBEXEC"
	cp "$WORK/kaskan-agent" "$BIN.new"
	chown 0:0 "$BIN.new"
	chmod 755 "$BIN.new"
	mv -f "$BIN.new" "$BIN"
	# версия установленной сборки: следующий запуск не поставит более старую
	printf '%s\n' "$NEW_VERSION" >"$VERSION_FILE.new" && chown 0:0 "$VERSION_FILE.new" && chmod 644 "$VERSION_FILE.new" &&
		mv -f "$VERSION_FILE.new" "$VERSION_FILE"
	# хэш и дата выпуска сборки из подписанного манифеста: самообновление не поставит пересборку
	# этой версии, выпущенную раньше (агент читает файл, только если хэш совпал с бинарником)
	if [ -n "$released" ]; then
		printf 'sha256 %s\nreleased %s\n' "$want" "$released" >"$LIBEXEC/released.new" && chown 0:0 "$LIBEXEC/released.new" &&
			chmod 644 "$LIBEXEC/released.new" && mv -f "$LIBEXEC/released.new" "$LIBEXEC/released"
	else
		rm -f "$LIBEXEC/released"
	fi
	# сам скрипт остается рядом: им же удаляется установка (и по таймеру)
	if src=$(self_file); then
		cp "$src" "$SELF.new" && chown 0:0 "$SELF.new" && chmod 755 "$SELF.new" && mv -f "$SELF.new" "$SELF"
	fi
}

# self_file - путь к файлу этого установщика для копии в $SELF, иначе отказ. Запуск через stdin
# (curl ... | sudo sh -s) дает в $0 имя оболочки: «sh» из текущего каталога - чужой файл, его не
# копируем (он стал бы скриптом, который root запускает при удалении). Файл должен быть обычным, не
# ссылкой, с меткой установщика, принадлежать root, этому пользователю или тому, кто вызвал sudo, и не
# быть доступным на запись группе и остальным
self_file() {
	case "$0" in
	/*) f=$0 ;;
	*.sh) f=$PWD/$0 ;;
	*) return 1 ;;
	esac
	[ -f "$f" ] && [ ! -L "$f" ] || return 1
	grep -qx '# kaskan-install-marker 1' "$f" 2>/dev/null || return 1
	f_uid=$(stat -c %u "$f" 2>/dev/null) && f_mode=$(stat -c %a "$f" 2>/dev/null) || return 1
	case "$f_uid" in 0 | "$(id -u)" | "${SUDO_UID:-0}") ;; *) return 1 ;; esac
	case "$f_mode" in *[2367]? | *[2367]) return 1 ;; esac
	printf '%s\n' "$f"
}

has_systemd() { [ -d /run/systemd/system ] && have systemctl; }

# ---------------------------------------------------------------- режимы
do_once() {
	check_panel
	workdir
	hello
	get_agent once
	if [ "$(id -u)" != 0 ]; then
		say "запуск без root: часть данных (shadow, sudoers, sshd -T) будет недоступна"
	fi
	NICE=""
	have nice && NICE="nice -n 19"
	have ionice && NICE="$NICE ionice -c 3"
	say "собираю данные с низким приоритетом: обычно 1-5 минут, на загруженном сервере до 10. Не прерывайте"
	KASKAN_TOKEN=$TOKEN $NICE "$WORK/kaskan-agent" collect --upload "$PANEL" --mode once ||
		die "отчет не отправлен: см. сообщение выше"
	say "готово: панель приняла отчет, временные файлы удалены"
}

do_ssh() {
	need_root
	check_panel
	have sudo || die "нужен sudo: коллектор запускается через одно правило sudoers"
	have visudo || die "нужен visudo для проверки правила sudoers"
	[ -x /usr/sbin/sshd ] || have sshd || die "не найден sshd"
	workdir
	hello
	get_agent install
	enroll ssh
	key=$(val ssh_key)
	from=$(val ssh_from)
	ttl=$(val ttl_minutes)
	echo "$key" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]+={0,2} kaskan-panel$' || die "панель прислала неверный ключ"
	case "$from" in *[!0-9A-Fa-f.:/,]*) die "панель прислала неверный список адресов" ;; esac
	case "$ttl" in *[!0-9]*) die "панель прислала неверный срок" ;; esac
	install_binary

	# учетка без пароля; shell нужен, чтобы sshd выполнил принудительную команду
	if ! id "$AUDIT_USER" >/dev/null 2>&1; then
		if have useradd; then
			useradd --system --home-dir "$AUDIT_HOME" --no-create-home --shell /bin/sh "$AUDIT_USER"
		else
			adduser -S -D -H -h "$AUDIT_HOME" -s /bin/sh "$AUDIT_USER"
		fi
	fi
	# пароля нет ("*"), но учетка не "заблокирована" ("!"): иначе sshd без PAM
	# отказывает во входе даже по ключу
	if have usermod; then usermod -p '*' "$AUDIT_USER"; fi
	# домашний каталог и ключи принадлежат root: учетка не может их поменять
	mkdir -p "$AUDIT_HOME/.ssh"
	chown 0:0 "$AUDIT_HOME" "$AUDIT_HOME/.ssh"
	chmod 755 "$AUDIT_HOME" "$AUDIT_HOME/.ssh"

	opts="restrict,command=\"$FORCED\""
	[ -n "$from" ] && opts="$opts,from=\"$from\""
	if [ -n "$ttl" ] && [ "$ttl" -gt 0 ]; then
		exp=$(($(date +%s) + ttl * 60))
		# ключ перестает работать сам, даже если таймер удаления не сработает
		opts="$opts,expiry-time=\"$(date -d "@$exp" +%Y%m%d%H%M%S)\""
		have usermod && usermod -e "$(date -d "@$((exp + 86400))" +%Y-%m-%d)" "$AUDIT_USER" 2>/dev/null || true
	fi
	printf '%s %s\n' "$opts" "$key" >"$AUDIT_HOME/.ssh/authorized_keys.new"
	chown 0:0 "$AUDIT_HOME/.ssh/authorized_keys.new"
	chmod 644 "$AUDIT_HOME/.ssh/authorized_keys.new"
	mv -f "$AUDIT_HOME/.ssh/authorized_keys.new" "$AUDIT_HOME/.ssh/authorized_keys"

	# ровно одна команда с ровно этими аргументами
	cat >"$WORK/sudoers" <<EOF
# Kaskan: read-only collection over SSH. Remove: sh $SELF uninstall ssh
$AUDIT_USER ALL=(root) NOPASSWD: $BIN collect --stdout --mode ssh
EOF
	# requiretty включают только старые RHEL; sudo-rs (Ubuntu 25.10+) такой настройки не знает
	if grep -rqs '^[^#]*requiretty' /etc/sudoers /etc/sudoers.d; then
		echo "Defaults:$AUDIT_USER !requiretty" >>"$WORK/sudoers"
	fi
	visudo -cf "$WORK/sudoers" >/dev/null || die "правило sudoers не прошло проверку"
	cp "$WORK/sudoers" "$SUDOERS.new" && chown 0:0 "$SUDOERS.new" && chmod 440 "$SUDOERS.new" && mv -f "$SUDOERS.new" "$SUDOERS"

	if [ -n "$ttl" ] && [ "$ttl" -gt 0 ]; then
		if has_systemd; then
			at=$(date -d "@$exp" '+%Y-%m-%d %H:%M:%S')
			cat >"$UNIT_DIR/kaskan-audit-expire.service" <<EOF
[Unit]
Description=Kaskan: remove temporary kaskan-audit account

[Service]
Type=oneshot
ExecStart=/bin/sh $SELF uninstall ssh
EOF
			cat >"$UNIT_DIR/kaskan-audit-expire.timer" <<EOF
[Unit]
Description=Kaskan: remove temporary kaskan-audit account at $at

[Timer]
OnCalendar=$at
Persistent=true
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
			systemctl daemon-reload
			systemctl enable --now kaskan-audit-expire.timer >/dev/null 2>&1
			say "временная учетка: удалится сама $at (таймер kaskan-audit-expire)"
		else
			say "systemd нет: учетку удалите сами после $(date -d "@$exp"); ключ перестанет работать в этот момент сам"
		fi
	fi
	sshd_check=$(sshd -T -C "user=$AUDIT_USER,host=kaskan,addr=127.0.0.1" 2>/dev/null | grep -Ei '^(allowusers|allowgroups|denyusers|denygroups) ' || true)
	[ -n "$sshd_check" ] && say "внимание: в sshd заданы ограничения пользователей, проверьте, что $AUDIT_USER допущен: $sshd_check"
	say "готово: учетка $AUDIT_USER, ключ панели ограничен командой сбора; удаление: sh $SELF uninstall ssh"
}

do_agent() {
	need_root
	check_panel
	has_systemd || die "режим агента требует systemd; без него используйте разовый запуск по расписанию cron"
	workdir
	hello
	get_agent install
	enroll agent
	token=$(val agent_token)
	case "$token" in ksa_*) ;; *) die "панель не выдала токен агента" ;; esac
	case "$token" in *[!A-Za-z0-9_-]*) die "панель прислала неверный токен" ;; esac
	install_binary
	mkdir -p "$CONF_DIR"
	chmod 700 "$CONF_DIR"
	# выключенное владельцем самообновление переживает переустановку
	if grep -qs '"auto_update":false' "$CONF_DIR/agent.conf"; then AUTO_UPDATE=false; fi
	printf '{"panel":"%s","token":"%s","auto_update":%s}\n' "$PANEL" "$token" "$AUTO_UPDATE" >"$CONF_DIR/agent.conf.new"
	chmod 600 "$CONF_DIR/agent.conf.new"
	mv -f "$CONF_DIR/agent.conf.new" "$CONF_DIR/agent.conf"
	# временный каталог службы - tmpfs с пределом: Syft копирует туда jar и распаковывает вложенные архивы,
	# и jar обычного пользователя забивал бы /tmp сервера. Страницы tmpfs считаются в MemoryMax службы.
	# TemporaryFileSystem - с systemd 238, на более старом - прежний PrivateTmp без предела (агент
	# сообщает об этом в отчете)
	if [ "$(systemd_version)" -ge 238 ]; then
		TMP_UNIT="TemporaryFileSystem=/tmp:size=256M,mode=1777,nosuid,nodev,noexec /var/tmp:size=16M,mode=1777,nosuid,nodev,noexec"
	else
		TMP_UNIT="PrivateTmp=yes"
	fi
	cat >"$UNIT_DIR/kaskan-agent.service" <<EOF
[Unit]
Description=Kaskan collector agent (read-only)
After=network-online.target
Wants=network-online.target

[Service]
# файл замка «идет сбор» (общий со сбором по SSH и разовым): в службе /run только для чтения,
# создать его агент не может. 0600 root - чужой пользователь не займет замок. Не вышло - сбор без замка
ExecStartPre=-+/bin/sh -c 'umask 077 && : >>/run/kaskan-agent.lock'
ExecStart=$BIN agent --config $CONF_DIR/agent.conf
Restart=always
RestartSec=60
Nice=19
IOSchedulingClass=idle
CPUQuota=50%
MemoryMax=1G
# только чтение: файловая система недоступна на запись, кроме своего каталога состояния
# $STATE_DIR/agent (память SBOM об огромных каталогах переживает перезапуск после обновления,
# без нее первый сбор считает файлы всего диска заново). Права root урезаны
# до чтения файлов (DAC_READ_SEARCH), чтения /proc чужих процессов
# (SYS_PTRACE), чтения правил nftables (NET_ADMIN) и iptables-legacy: iptables-legacy-save
# читает таблицы через raw-сокет (NET_RAW), пакетов агент не отправляет.
# SYS_PTRACE нужен: без него /proc/<pid>/fd процессов root и других пользователей не читаются,
# и у слушающих портов не видно, какая программа их держит. Сам ptrace и доступ к памяти
# других процессов закрыты фильтром системных вызовов ниже, запись в /proc/<pid>/mem - ReadOnlyPaths
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/proc
StateDirectory=kaskan/agent
StateDirectoryMode=0700
ProtectHome=read-only
$TMP_UNIT
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
# адрес метаданных облака (169.254.169.254) и multicast агенту не нужны
IPAddressDeny=link-local multicast
SystemCallArchitectures=native
# Syft разбирает недоверенные файлы: только вызовы обычной службы. Утилиты чтения (nft, iptables-save,
# sshd -T, systemctl) работают под тем же фильтром
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @debug ptrace process_vm_readv process_vm_writev pidfd_getfd kcmp
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
EOF
	install_update_timer
	systemctl daemon-reload
	systemctl enable kaskan-agent.service >/dev/null 2>&1
	systemctl enable --now kaskan-agent-update.timer >/dev/null 2>&1
	systemctl restart kaskan-agent.service
	if [ "$AUTO_UPDATE" = true ]; then
		say "самообновление включено: раз в 6 часов, только сборки новее этой с подписью ключа релиза; выключить: $BIN auto-update off"
	else
		say "самообновление выключено; включить: $BIN auto-update on, обновить руками: $BIN update"
	fi
	say "готово: служба kaskan-agent запущена; удаление: sh $SELF uninstall agent"
}

# systemd_version - номер версии systemd (0, если не разобрать)
systemd_version() {
	v=$(systemctl --version 2>/dev/null | head -n 1 | awk '{print $2}' | tr -cd '0-9')
	echo "${v:-0}"
}

# url_ok URL - адрес панели допустим (те же правила, что в check_url, без выхода)
url_ok() {
	case "$1" in
	https://*) ;;
	http://127.0.0.1:* | http://127.0.0.1 | http://localhost:* | http://localhost | http://\[::1\]:*) ;;
	*) return 1 ;;
	esac
	case "$1" in *[!]A-Za-z0-9.:/_[-]*) return 1 ;; esac
	return 0
}

# probe_instance URL - имя экземпляра узла для панели: адрес без схемы, только [a-z0-9-]
# (https://my.example.invalid -> my-example-invalid). Не длиннее 24 знаков: имя временного
# пользователя службы kprobe-<имя> должно уложиться в 31 знак. Длинное имя - начало и 8 знаков
# SHA-256 адреса, чтобы разные панели не получили одно имя.
probe_instance() {
	u=${1%/}
	u=$(printf '%s' "${u#*://}" | tr 'A-Z' 'a-z')
	n=$(printf '%s' "$u" | tr -c 'a-z0-9' '-' | tr -s '-' | sed -e 's/^-*//' -e 's/-*$//')
	if [ ${#n} -gt 24 ]; then
		h=$(printf '%s' "$u" | sha256sum | cut -c1-8)
		n="$(printf '%s' "$n" | cut -c1-15 | sed 's/-*$//')-$h"
	fi
	instance_ok "$n" || return 1
	printf '%s\n' "$n"
}

instance_ok() {
	case "$1" in '' | -* | *[!a-z0-9-]*) return 1 ;; esac
	[ ${#1} -le 24 ]
}

# conf_panel FILE - адрес панели из конфига узла; пусто и код 1, если не прочитать
conf_panel() {
	p=$(sed -n 's/.*"panel":"\([^"]*\)".*/\1/p' "$1" 2>/dev/null | head -n 1)
	p=${p%/}
	url_ok "$p" || return 1
	printf '%s\n' "$p"
}

# probe_instances - экземпляры узлов на сервере: по конфигам и по включенным службам
probe_instances() {
	{
		for f in "$CONF_DIR"/probe-*.conf; do
			[ -f "$f" ] || continue
			n=${f##*/probe-}
			echo "${n%.conf}"
		done
		for f in "$UNIT_DIR"/*.wants/kaskan-probe@*.service; do
			[ -e "$f" ] || [ -L "$f" ] || continue
			n=${f##*/kaskan-probe@}
			echo "${n%.service}"
		done
	} | grep -E '^[a-z0-9][a-z0-9-]*$' | sort -u
}

# probes_left - на сервере остался хоть один узел проверки (экземпляр или прежняя служба)
probes_left() {
	[ -f "$PROBE_LEGACY_UNIT" ] || [ -n "$(probe_instances)" ]
}

# Узел проверки: служба kaskan-probe@<имя> без привилегий делает только исходящие TCP connect
# к адресам и портам из заданий панели. Регистрация по токену kpe_ идет после проверки
# подписи сборки: токен не тратится на сборку, которой нельзя доверять. Узел другой панели на
# этом сервере установка не трогает: только свой экземпляр и общий бинарник.
do_probe() {
	need_root
	check_panel
	has_systemd || die "узлу проверки нужен systemd"
	[ "$(systemd_version)" -ge 248 ] || die "узлу проверки нужен systemd 248 или новее (LoadCredential и %d): сейчас $(systemd_version)"
	INST=$(probe_instance "$PANEL") || die "из адреса панели $PANEL не получилось имя узла"
	workdir
	get_agent install
	host=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-200)
	printf '{"hostname":"%s","arch":"%s","version":"%s"}' "$host" "$ARCH" "$NEW_VERSION" >"$WORK/enroll.json"
	post /api/probe/enroll "$WORK/enroll.json" "$WORK/enroll.txt" || post_failed "$WORK/enroll.txt"
	token=$(val node_token)
	case "$token" in kpn_*) ;; *) die "панель не выдала токен узла" ;; esac
	case "$token" in *[!A-Za-z0-9_-]*) die "панель прислала неверный токен" ;; esac
	install_binary
	mkdir -p "$CONF_DIR"
	chmod 700 "$CONF_DIR"
	# бинарник у узлов общий: самообновление, выключенное владельцем хоть у одного узла,
	# остается выключенным и у нового (таймер узлов тогда обновление пропускает)
	for f in "$CONF_DIR"/probe*.conf; do
		if grep -qs '"auto_update":false' "$f"; then AUTO_UPDATE=false; fi
	done
	migrate_legacy_probe
	conf=$CONF_DIR/probe-$INST.conf
	(umask 077 && printf '{"panel":"%s","token":"%s","auto_update":%s}\n' "$PANEL" "$token" "$AUTO_UPDATE" >"$conf.new")
	chmod 600 "$conf.new"
	mv -f "$conf.new" "$conf"
	cat >"$PROBE_TEMPLATE" <<EOF
[Unit]
Description=Kaskan probe node for %i: checks which TCP ports of servers are reachable from this address
After=network-online.target
Wants=network-online.target

[Service]
# конфиг с токеном своей панели (0600 root) экземпляр получает копией через LoadCredential:
# временному пользователю DynamicUser сам файл недоступен. Пользователь у каждого экземпляра
# свой (kprobe-<имя>): копия токена одной панели недоступна узлу другой
LoadCredential=probe.conf:$CONF_DIR/probe-%i.conf
ExecStart=$BIN probe --config %d/probe.conf
DynamicUser=yes
User=kprobe-%i
Restart=always
RestartSec=60
Nice=10
CPUQuota=25%
MemoryMax=256M
TasksMax=128
# ни одной привилегии: только исходящие TCP-соединения
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateUsers=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
UMask=0077
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
# метаданные облака (169.254.169.254) и multicast узлу не нужны
IPAddressDeny=link-local multicast
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
EOF
	install_probe_update_timer
	systemctl daemon-reload
	systemctl enable "kaskan-probe@$INST.service" >/dev/null 2>&1
	systemctl enable --now kaskan-probe-update.timer >/dev/null 2>&1
	systemctl restart "kaskan-probe@$INST.service"
	if [ -n "$MIGRATED" ]; then
		systemctl enable --now "kaskan-probe@$MIGRATED.service" >/dev/null 2>&1
	fi
	if [ "$AUTO_UPDATE" = true ]; then
		say "самообновление включено: раз в 6 часов, только сборки новее этой с подписью ключа релиза; выключить: $BIN auto-update off --config $conf"
	else
		say "самообновление узлов выключено (\"auto_update\": false хотя бы у одного узла); включить: $BIN auto-update on --config $CONF_DIR/probe-<имя>.conf у каждого узла"
	fi
	say "готово: узел проверки kaskan-probe@$INST запущен (только исходящие соединения); удаление: sh $SELF uninstall probe --panel $PANEL"
}

# Прежний одиночный узел (служба kaskan-probe и /etc/kaskan/probe.conf, до узлов нескольких
# панелей) переводится в экземпляр, чтобы на сервере была одна схема: один таймер обновления,
# uninstall видит все узлы. Узел этой же панели заменяется новым (как раньше при переустановке),
# узел другой панели становится kaskan-probe@<имя> с прежним токеном и продолжает работать.
MIGRATED=""
migrate_legacy_probe() {
	[ -f "$PROBE_LEGACY_UNIT" ] || [ -f "$PROBE_LEGACY_CONF" ] || return 0
	lp=$(conf_panel "$PROBE_LEGACY_CONF") || lp=""
	li=""
	if [ -n "$lp" ]; then li=$(probe_instance "$lp") || li=""; fi
	if [ -z "$li" ] && [ -f "$PROBE_LEGACY_CONF" ]; then
		say "внимание: прежний узел kaskan-probe оставлен как есть: в $PROBE_LEGACY_CONF не прочитать адрес панели"
		return 0
	fi
	if [ -f "$PROBE_LEGACY_UNIT" ]; then
		systemctl disable --now kaskan-probe.service >/dev/null 2>&1 || true
	fi
	rm -f "$PROBE_LEGACY_UNIT"
	if [ -z "$li" ]; then
		say "прежняя служба kaskan-probe без конфига удалена"
	elif [ "$li" = "$INST" ]; then
		rm -f "$PROBE_LEGACY_CONF"
		say "прежний узел kaskan-probe этой панели заменен на kaskan-probe@$INST; старый узел удалите в панели"
	elif [ -f "$CONF_DIR/probe-$li.conf" ]; then
		rm -f "$PROBE_LEGACY_CONF"
		say "прежний узел kaskan-probe панели $lp удален: у нее уже есть kaskan-probe@$li"
	else
		mv -f "$PROBE_LEGACY_CONF" "$CONF_DIR/probe-$li.conf"
		chmod 600 "$CONF_DIR/probe-$li.conf"
		MIGRATED=$li
		say "прежний узел kaskan-probe панели $lp переведен в kaskan-probe@$li (токен тот же)"
	fi
}

# write_update_units NAME WHO CONDITION ARGS - проверку обновления делает отдельная служба
# NAME.service по таймеру NAME.timer: службы агента и узлов файловую систему только читают.
# Проверка пишет только в каталог бинарника и в $STATE_DIR, прав root у нее нет (пустой
# CapabilityBoundingSet). Проверки агента и узлов не идут одновременно: общий замок
# $STATE_DIR/update.lock, его же берет установщик.
write_update_units() {
	mkdir -p "$STATE_DIR"
	chown 0:0 "$STATE_DIR"
	chmod 755 "$STATE_DIR"
	cat >"$UNIT_DIR/$1.service" <<EOF
[Unit]
Description=$2: install a newer build signed with the release key
After=network-online.target
Wants=network-online.target
$3

[Service]
Type=oneshot
ExecStart=$BIN update --auto $4
Nice=19
IOSchedulingClass=idle
TimeoutStartSec=30min
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$LIBEXEC $STATE_DIR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
EOF
	cat >"$UNIT_DIR/$1.timer" <<EOF
[Unit]
Description=$2: check for a signed update every 6 hours

[Timer]
OnBootSec=20min
OnUnitActiveSec=6h
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
}

install_update_timer() {
	write_update_units kaskan-agent-update "Kaskan agent" "ConditionPathExists=$CONF_DIR/agent.conf" \
		"--config $CONF_DIR/agent.conf"
}

# install_probe_update_timer - один таймер на все узлы сервера: бинарник у них общий. Проверка
# идет по панелям всех узлов по очереди (--config-glob), под тем же замком, что у агента, а
# после обновления перезапускаются все работавшие экземпляры и агент. Шаблон probe*.conf
# захватывает и прежний одиночный узел, если его не удалось перевести.
install_probe_update_timer() {
	write_update_units kaskan-probe-update "Kaskan probe nodes" "ConditionPathExistsGlob=$CONF_DIR/probe*.conf" \
		"--config-glob $CONF_DIR/probe*.conf"
}

remove_ssh() {
	if has_systemd && [ -f "$UNIT_DIR/kaskan-audit-expire.timer" ]; then
		systemctl disable --now kaskan-audit-expire.timer >/dev/null 2>&1 || true
	fi
	rm -f "$UNIT_DIR/kaskan-audit-expire.timer" "$UNIT_DIR/kaskan-audit-expire.service"
	rm -f "$SUDOERS"
	if id "$AUDIT_USER" >/dev/null 2>&1; then
		pkill -KILL -u "$AUDIT_USER" 2>/dev/null || true
		if have userdel; then userdel "$AUDIT_USER" 2>/dev/null || true; else deluser "$AUDIT_USER" 2>/dev/null || true; fi
	fi
	rm -rf "$AUDIT_HOME"
	say "SSH-учетка $AUDIT_USER удалена"
}

remove_agent() {
	if has_systemd && [ -f "$UNIT_DIR/kaskan-agent-update.timer" ]; then
		systemctl disable --now kaskan-agent-update.timer >/dev/null 2>&1 || true
	fi
	if has_systemd && [ -f "$UNIT_DIR/kaskan-agent.service" ]; then
		systemctl disable --now kaskan-agent.service >/dev/null 2>&1 || true
	fi
	rm -f "$UNIT_DIR/kaskan-agent.service" "$UNIT_DIR/kaskan-agent-update.service" "$UNIT_DIR/kaskan-agent-update.timer"
	rm -f "$CONF_DIR/agent.conf"
	remove_shared_state
	say "служба kaskan-agent удалена"
}

remove_probe_instance() {
	if has_systemd; then
		systemctl disable --now "kaskan-probe@$1.service" >/dev/null 2>&1 || true
	fi
	rm -f "$CONF_DIR/probe-$1.conf"
	say "узел проверки kaskan-probe@$1 удален"
}

remove_probe_legacy() {
	[ -f "$PROBE_LEGACY_UNIT" ] || [ -f "$PROBE_LEGACY_CONF" ] || return 0
	if has_systemd && [ -f "$PROBE_LEGACY_UNIT" ]; then
		systemctl disable --now kaskan-probe.service >/dev/null 2>&1 || true
	fi
	rm -f "$PROBE_LEGACY_UNIT" "$PROBE_LEGACY_CONF"
	say "узел проверки kaskan-probe удален"
}

# remove_probe_shared - шаблон службы и таймер обновления узлов: когда не осталось ни одного узла
remove_probe_shared() {
	if probes_left; then return 0; fi
	if has_systemd && [ -f "$UNIT_DIR/kaskan-probe-update.timer" ]; then
		systemctl disable --now kaskan-probe-update.timer >/dev/null 2>&1 || true
	fi
	rm -f "$PROBE_TEMPLATE" "$UNIT_DIR/kaskan-probe-update.service" "$UNIT_DIR/kaskan-probe-update.timer"
}

# remove_probe - без --panel и --instance все узлы сервера, иначе только узел этой панели
remove_probe() {
	if [ -z "$PANEL" ] && [ -z "$INSTANCE" ]; then
		for n in $(probe_instances); do remove_probe_instance "$n"; done
		remove_probe_legacy
	else
		found=0
		if [ -n "$PANEL" ]; then
			check_url
			INSTANCE=$(probe_instance "$PANEL") || die "из адреса панели $PANEL не получилось имя узла"
			# прежний одиночный узел этой же панели
			lp=$(conf_panel "$PROBE_LEGACY_CONF") || lp=""
			if [ -n "$lp" ] && [ "$lp" = "$PANEL" ]; then
				remove_probe_legacy
				found=1
			fi
		fi
		instance_ok "$INSTANCE" || die "неверное имя узла $INSTANCE: только a-z, 0-9 и дефис, до 24 знаков"
		if probe_instances | grep -qx "$INSTANCE"; then
			remove_probe_instance "$INSTANCE"
			found=1
		fi
		[ "$found" = 1 ] || say "узла проверки kaskan-probe@$INSTANCE на этом сервере нет"
	fi
	remove_probe_shared
	remove_shared_state
}

# remove_shared_state - каталог конфигов и состояние обновления общие у агента и узлов:
# удаляются, когда не осталось ни одной службы
remove_shared_state() {
	if [ ! -f "$UNIT_DIR/kaskan-agent.service" ] && ! probes_left; then
		rm -rf "$CONF_DIR" "$STATE_DIR"
	fi
}

# verify - проверка сборок панели или каталога --dist без установки и без токена
do_verify() {
	check_keys
	[ -n "$DIST" ] || check_url
	workdir
	get_agent verify
	say "сборка для $ARCH проверена, SHA-256 $got. Ничего не установлено"
}

do_uninstall() {
	need_root
	if [ -n "$PANEL$INSTANCE" ] && [ "$WHAT" != probe ]; then
		die "--panel и --instance - только для uninstall probe: удалить узел одной панели"
	fi
	case "${WHAT:-all}" in
	ssh) remove_ssh ;;
	agent) remove_agent ;;
	probe) remove_probe ;;
	all) remove_ssh; remove_agent; remove_probe ;;
	esac
	has_systemd && systemctl daemon-reload || true
	# бинарник удаляем, когда не осталось ни учетки, ни служб
	if [ ! -f "$SUDOERS" ] && [ ! -f "$UNIT_DIR/kaskan-agent.service" ] && ! probes_left; then
		rm -rf "$LIBEXEC"
		say "коллектор удален полностью"
	fi
}

case "$MODE" in
once) do_once ;;
ssh) do_ssh ;;
agent) do_agent ;;
probe) do_probe ;;
verify) do_verify ;;
uninstall) do_uninstall ;;
*) usage ;;
esac
