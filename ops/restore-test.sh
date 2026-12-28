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
# относительный путь к файлу - от каталога, откуда запустили, а не от каталога установки
ARG=""
[ $# -eq 0 ] || ARG=$(realpath -m -- "$1")
cd "$(dirname "$0")/.."
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

FILE=${ARG:-$(newest)}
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
# по TCP: пока образ после initdb выполняет свои скрипты, временный сервер слушает только сокет,
# и pg_isready через сокет ответил бы раньше, чем сервер перезапустится в рабочем виде
for _ in $(seq 1 60); do
	if docker exec "$TEST" pg_isready -h 127.0.0.1 -U kaskan -d kaskan >/dev/null 2>&1; then
		break
	fi
	sleep 1
done
docker exec "$TEST" pg_isready -h 127.0.0.1 -U kaskan -d kaskan >/dev/null || die "одноразовая база не поднялась"

say "восстанавливаю $FILE"
# заливка ролью без прав суперпользователя, владельцем одноразовой базы, как в ops/restore.sh: дамп - содержимое
# базы бэкенда, его индексы по выражениям и функции не выполняются правами суперпользователя
docker exec "$TEST" psql -X -q -v ON_ERROR_STOP=1 -U kaskan -d kaskan -c "CREATE ROLE kaskan_restore NOLOGIN" \
	-c "ALTER DATABASE kaskan OWNER TO kaskan_restore" || die "одноразовая база: не создать роль для заливки"
{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open |
	docker exec -i "$TEST" pg_restore -U kaskan -d kaskan --role=kaskan_restore --no-owner --no-privileges --exit-on-error

# запрос правами владельца базы (AS_OWNER_SQL, ops/backup-lib.sh), имена таблиц - со схемой: search_path только pg_catalog
q() { printf '%s\n%s\n' "$AS_OWNER_SQL" "$2" | psql_db "$1" -At; }
fail=0
check() { # имя, восстановлено, рабочее, допуск
	printf '  %-18s бэкап %-8s сейчас %s\n' "$1" "$2" "$3" >&2
	# бэкап старше рабочей базы: записей в нем обычно меньше (добавились после бэкапа). Меньше
	# допуска (10% и еще $4) - бэкап неполный. Больше - тоже бывает (после бэкапа удаляли объекты,
	# сработала чистка по срокам хранения), это не ошибка восстановления, только заметка.
	if [ "$2" -lt $(($3 - $3 / 10 - $4)) ]; then
		fail=1
	elif [ "$2" -gt $(($3 + $3 / 10 + $4)) ]; then
		say "$1: в бэкапе записей больше, чем сейчас: после бэкапа их удаляли?"
	fi
}
RV=$(q "$TEST" "select version_num from public.alembic_version")
LV=$(q "$DB" "select version_num from public.alembic_version")
printf '  %-18s бэкап %-8s сейчас %s\n' "миграция" "$RV" "$LV" >&2
[ "$RV" = "$LV" ] || say "версия миграций отличается: бэкап сделан до обновления?"
for t in users assets findings; do
	check "$t" "$(q "$TEST" "select count(*) from public.$t")" "$(q "$DB" "select count(*) from public.$t")" 2
done
[ "$(q "$TEST" "select count(*) from public.users")" -ge 1 ] || die "в восстановленной базе нет пользователей"
[ "$fail" = 0 ] || die "в бэкапе намного меньше записей, чем в рабочей базе: бэкап неполный?"
say "проверка восстановления прошла: $FILE"
