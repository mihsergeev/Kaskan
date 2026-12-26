#!/usr/bin/env bash
# Kaskan: бэкап базы.
#
#   ops/backup.sh               из каталога установки (там compose.yml и .env)
#   ops/backup.sh --no-rotate   без ротации: страховочный бэкап перед ops/restore.sh
#
# pg_dump -Fc из контейнера базы -> шифрование на лету (AES-256-GCM, ключ из
# KASKAN_BACKUP_KEY_FILE) -> проверка оглавления дампа -> атомарная запись ->
# ротация (KASKAN_BACKUP_KEEP) -> копия на другой сервер (KASKAN_BACKUP_OFFSITE,
# только дозапись). Открытый дамп на диск не попадает. Результат - отметка
# status.json: по ней панель показывает статус и поднимает тревогу.
#
# Запуск по расписанию: cron (17 3 * * * root cd /путь && ops/backup.sh) или
# systemd-таймер. Код 75 - бэкап или ops/restore.sh уже идет.
set -euo pipefail
ROTATE=1
for arg in "$@"; do
	case "$arg" in
	# ротация удалила бы самые старые файлы, а среди них может быть тот, что сейчас восстанавливают
	--no-rotate) ROTATE=0 ;;
	*)
		echo "kaskan-backup: ошибка: неизвестный параметр $arg" >&2
		exit 2
		;;
	esac
done
cd "$(dirname "$0")/.."
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

OFFSITE=$(cfg KASKAN_BACKUP_OFFSITE "")
OFFSITE_SSH=$(cfg KASKAN_BACKUP_OFFSITE_SSH ssh)
MIN_SIZE=4096

umask 077
mkdir -p "$BACKUP_DIR"
# каталог читает бэкенд (только список и status.json); сами файлы зашифрованы и 0600.
# Каталог мог создать docker при запуске панели - тогда права уже подходящие.
chmod 755 "$BACKUP_DIR" 2>/dev/null || true
[ -w "$BACKUP_DIR" ] || die "нет прав на запись в $BACKUP_DIR (запускайте от root или владельца каталога)"

# Замок общий с ops/restore.sh. Страховочный бэкап восстановления получает от него дескриптор 9 на этот же
# файл: замок уже взят тем же открытым файлом, flock на нем проходит, новый open ждал бы сам себя.
if ! { [ /dev/fd/9 -ef "$BACKUP_DIR/.lock" ] && flock -n 9; } 2>/dev/null; then
	exec 9>"$BACKUP_DIR/.lock"
	flock -n 9 || { say "бэкап уже идет"; exit 75; }
fi

STEP="подготовка"
NAME=""
PART=""
TOC=""
OFFSITE_STATE="off"

json() { printf '%s' "$1" | tr -d '\r\t' | tr '\n' ' ' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -c1-300; }

write_status() { # ok file size detail
	tmp="$BACKUP_DIR/.status.json.tmp"
	printf '{"at":"%s","ok":%s,"file":"%s","size":%s,"detail":"%s","keep":%s,"offsite":"%s"}\n' \
		"$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$3" "$(json "$4")" "$KEEP" "$OFFSITE_STATE" >"$tmp"
	chmod 644 "$tmp"
	mv -f "$tmp" "$BACKUP_DIR/status.json"
}

DONE=0
# любой выход до конца (ошибка команды, die, сигнал) записывает неудачу в status.json
on_exit() {
	code=$?
	[ -n "$PART" ] && rm -f "$PART"
	[ -n "$TOC" ] && rm -f "$TOC"
	if [ "$DONE" != 1 ]; then
		write_status false "$NAME" 0 "ошибка на шаге «$STEP» (код $code)"
		say "ошибка на шаге «$STEP» (код $code)"
	fi
}
trap on_exit EXIT
trap 'exit 130' INT TERM

fail() {
	STEP="$STEP: $1"
	exit 1
}

STEP="ключ шифрования"
if [ ! -f "$KEY_FILE" ]; then
	mkdir -p "$(dirname "$KEY_FILE")"
	od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"$KEY_FILE"
	echo >>"$KEY_FILE"
	chmod 600 "$KEY_FILE"
	say "создан новый ключ $KEY_FILE - сохраните его копию в менеджере паролей: без него бэкап не открыть"
fi
KEY=$(key_line)

STEP="контейнеры"
need_db
IMAGE=$(backend_image)

NAME="kaskan-$(date -u +%Y%m%d-%H%M%S).dump.sealed"
PART="$BACKUP_DIR/.$NAME.part"

STEP="pg_dump и шифрование"
{
	printf '%s\n' "$KEY"
	docker exec "$DB" sh -c 'exec pg_dump -Fc -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
} | crypt seal >"$PART"
SIZE=$(stat -c %s "$PART")
[ "$SIZE" -ge "$MIN_SIZE" ] || fail "слишком маленький файл ($SIZE байт)"

STEP="проверка шифрования"
# полная расшифровка проверяет каждый блок и что файл не обрезан
{ printf '%s\n' "$KEY"; cat "$PART"; } | crypt open >/dev/null

STEP="проверка дампа"
TOC=$(mktemp)
# pg_restore --list читает только оглавление и закрывает канал раньше конца
# потока: обрыв канала здесь не ошибка, решает содержимое оглавления
set +o pipefail
{ printf '%s\n' "$KEY"; cat "$PART"; } | crypt open 2>/dev/null | docker exec -i "$DB" pg_restore --list >"$TOC" 2>/dev/null
set -o pipefail
check_toc "$TOC"
rm -f "$TOC"
TOC=""

STEP="запись"
chmod 600 "$PART"
mv -f "$PART" "$BACKUP_DIR/$NAME"
PART=""

if [ "$ROTATE" = 1 ]; then
	STEP="ротация"
	ls -1 "$BACKUP_DIR"/kaskan-*.dump.sealed | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
		rm -f -- "$old"
	done
fi

DETAIL=""
if [ -n "$OFFSITE" ]; then
	STEP="копия на другой сервер"
	if offsite_push "$NAME" "$BACKUP_DIR/.offsite.out" "$BACKUP_DIR/.offsite.err"; then
		OFFSITE_STATE="ok"
	else
		OFFSITE_STATE="failed"
		DETAIL="локальный бэкап готов, но копия на $OFFSITE не отправлена: $(tail -n 2 "$BACKUP_DIR/.offsite.err")"
	fi
	rm -f "$BACKUP_DIR/.offsite.out" "$BACKUP_DIR/.offsite.err"
fi

DONE=1
if [ "$OFFSITE_STATE" = "failed" ]; then
	write_status false "$NAME" "$SIZE" "$DETAIL"
	say "$DETAIL"
	exit 1
fi
write_status true "$NAME" "$SIZE" ""
say "готово: $BACKUP_DIR/$NAME ($SIZE байт), хранится $KEEP последних"
