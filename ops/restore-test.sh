#!/usr/bin/env bash
# Kaskan: проверка, что бэкап действительно восстанавливается.
#
#   ops/restore-test.sh [ФАЙЛ]
#
# Поднимает одноразовый PostgreSQL из того же образа, что и база панели, без
# сети и с анонимным томом, восстанавливает в него бэкап (по умолчанию самый
# свежий) и сверяет версию миграций и число записей с рабочей базой. Рабочую
# базу не трогает. Запускайте после настройки бэкапов и раз в месяц.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

FILE=${1:-$(newest)}
[ -n "$FILE" ] && [ -f "$FILE" ] || die "нет файла бэкапа ${FILE:-в $BACKUP_DIR}"

KEY=$(key_line)
need_db
IMAGE=$(backend_image)
DB_IMAGE=$(docker inspect -f '{{.Config.Image}}' "$DB")
TEST="kaskan-restore-test-$$"
trap 'docker rm -f -v "$TEST" >/dev/null 2>&1 || true' EXIT

say "одноразовая база из $DB_IMAGE"
docker run -d --name "$TEST" --network none -e POSTGRES_USER=kaskan -e POSTGRES_DB=kaskan \
	-e POSTGRES_PASSWORD="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')" "$DB_IMAGE" >/dev/null
for _ in $(seq 1 60); do
	if docker exec "$TEST" pg_isready -U kaskan -d kaskan >/dev/null 2>&1; then
		break
	fi
	sleep 1
done
docker exec "$TEST" pg_isready -U kaskan -d kaskan >/dev/null || die "одноразовая база не поднялась"
sleep 2 # первый запуск образа перезапускает сервер после initdb

say "восстанавливаю $FILE"
{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open |
	docker exec -i "$TEST" pg_restore -U kaskan -d kaskan --no-owner --no-privileges --exit-on-error

q() { docker exec "$1" sh -c "psql -U \"\${POSTGRES_USER:-kaskan}\" -d \"\${POSTGRES_DB:-kaskan}\" -Atc \"$2\""; }
fail=0
check() { # имя, восстановлено, рабочее, допуск
	printf '  %-18s бэкап %-8s сейчас %s\n' "$1" "$2" "$3" >&2
	if [ "$2" -gt "$3" ] || [ "$2" -lt $(($3 - $3 / 10 - $4)) ]; then
		fail=1
	fi
}
RV=$(q "$TEST" "select version_num from alembic_version")
LV=$(q "$DB" "select version_num from alembic_version")
printf '  %-18s бэкап %-8s сейчас %s\n' "миграция" "$RV" "$LV" >&2
[ "$RV" = "$LV" ] || say "версия миграций отличается: бэкап сделан до обновления?"
for t in users assets findings; do
	check "$t" "$(q "$TEST" "select count(*) from $t")" "$(q "$DB" "select count(*) from $t")" 2
done
[ "$(q "$TEST" "select count(*) from users")" -ge 1 ] || die "в восстановленной базе нет пользователей"
[ "$fail" = 0 ] || die "число записей в бэкапе сильно отличается от рабочей базы"
say "проверка восстановления прошла: $FILE"
