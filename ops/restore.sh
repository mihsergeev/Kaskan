#!/usr/bin/env bash
# Kaskan: восстановление базы из бэкапа.
#
#   ops/restore.sh [ФАЙЛ] [--yes] [--no-safety-backup]
#
# Без ФАЙЛА берется самый свежий бэкап. Перед восстановлением делается
# страховочный бэкап текущей базы (ops/backup.sh), службы панели
# останавливаются, дамп заливается одной транзакцией (при ошибке база остается
# как была), затем службы запускаются снова.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

FILE=""
YES=0
SAFETY=1
for arg in "$@"; do
	case "$arg" in
	--yes) YES=1 ;;
	--no-safety-backup) SAFETY=0 ;;
	-*) die "неизвестный параметр $arg" ;;
	*) FILE=$arg ;;
	esac
done
[ -n "$FILE" ] || FILE=$(newest)
[ -n "$FILE" ] && [ -f "$FILE" ] || die "нет файла бэкапа ${FILE:-в $BACKUP_DIR}"

KEY=$(key_line)
need_db
IMAGE=$(backend_image)

say "проверяю $FILE"
TOC=$(mktemp)
trap 'rm -f "$TOC"' EXIT
{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open >/dev/null || die "файл поврежден или ключ не тот"
set +o pipefail
{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open 2>/dev/null | docker exec -i "$DB" pg_restore --list >"$TOC" 2>/dev/null
set -o pipefail
check_toc "$TOC"

if [ "$YES" != 1 ]; then
	echo "Текущая база проекта $PROJECT будет заменена содержимым $FILE." >&2
	printf 'Для подтверждения введите restore: ' >&2
	read -r answer
	[ "$answer" = "restore" ] || die "отменено"
fi

if [ "$SAFETY" = 1 ]; then
	say "страховочный бэкап текущей базы"
	ops/backup.sh || die "страховочный бэкап не удался: восстановление отменено"
fi

# все службы проекта, кроме базы
SERVICES=$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" | while read -r c; do
	s=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c")
	[ "$s" = db ] || echo "$c"
done)
restart() {
	if [ -n "$SERVICES" ]; then
		# shellcheck disable=SC2086
		docker start $SERVICES >/dev/null
	fi
}
trap 'rm -f "$TOC"; restart' EXIT

if [ -n "$SERVICES" ]; then
	say "останавливаю службы панели"
	# shellcheck disable=SC2086
	docker stop $SERVICES >/dev/null
fi

say "восстанавливаю базу"
# без GRANT из дампа: ролей сервисов (kaskan_feeds и др.) может не быть, права им заново
# выдает бэкенд при старте (backend/app/dbroles.py)
{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open | docker exec -i "$DB" sh -c \
	'exec pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --no-privileges --single-transaction --exit-on-error'
say "готово: база восстановлена из $FILE, службы запускаются"
