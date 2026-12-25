#!/usr/bin/env bash
# Проверка ops/backup.sh, ops/restore.sh и ops/restore-test.sh на одноразовой установке.
#
#   KASKAN_TEST_DISPOSABLE=1 ops/tests/backup-restore-test.sh
#
# Запускать из каталога установки, где уже работают db и backend (docker compose up -d backend).
# База этой установки несколько раз заменяется, поэтому только на одноразовом стенде. Бэкапы и ключ
# скрипт кладет во временный каталог, бэкапы самой установки не трогает. Нужен root (или группа docker).
#
# Что проверяется:
#  - восстановление самого старого из KASKAN_BACKUP_KEEP бэкапов: страховочный бэкап его не удаляет;
#  - восстановление поверх более новой схемы: лишняя таблица с внешним ключом на users и лишняя
#    колонка уходят, данные - как в бэкапе (pg_restore --clean здесь падал);
#  - относительный путь к файлу из другого каталога;
#  - ошибка посреди заливки: база остается как была, службы снова запущены;
#  - --no-start: службы остаются остановленными;
#  - ops/restore-test.sh и обычная ротация.
set -euo pipefail
[ "${KASKAN_TEST_DISPOSABLE:-}" = 1 ] || {
	echo "только на одноразовой установке: KASKAN_TEST_DISPOSABLE=1" >&2
	exit 1
}
cd "$(dirname "$0")/../.."
ROOT=$PWD
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export KASKAN_BACKUP_DIR="$W/backups" KASKAN_BACKUP_KEY_FILE="$W/backup.key" KASKAN_BACKUP_KEEP=2
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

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
expect() { # ОПИСАНИЕ ОЖИДАЕМОЕ ФАКТ
	if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: ждали «$2», получили «$3»"; fi
}

need_db
q() {
	printf '%s\n' "$1" | docker exec -i "$DB" sh -c 'exec psql -X -At -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
}
marker() { q "select value from app_settings where key = 'restore_test_marker'"; }
set_marker() {
	q "insert into app_settings (key, value) values ('restore_test_marker', '$1')
	   on conflict (key) do update set value = excluded.value"
}
backups() { find "$KASKAN_BACKUP_DIR" -maxdepth 1 -name 'kaskan-*.dump.sealed' | sort; }
others() { # запущенные контейнеры проекта, кроме базы
	docker ps -q --filter "label=com.docker.compose.project=$PROJECT" | while read -r c; do
		[ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c")" = db ] || echo "$c"
	done | sort
}
backend_state() {
	c=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
		--filter "label=com.docker.compose.service=backend" | head -n 1)
	docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c"
}
wait_backend() {
	for _ in $(seq 1 90); do
		[ "$(backend_state)" = running/healthy ] && return 0
		sleep 2
	done
	return 1
}

wait_backend || {
	echo "бэкенд проекта $PROJECT не healthy: $(backend_state)" >&2
	exit 1
}
RUNNING=$(others)
VERSION=$(q "select version_num from alembic_version")

echo "== бэкапы"
set_marker before
ops/backup.sh >/dev/null 2>"$W/log" || {
	cat "$W/log" >&2
	exit 1
}
sleep 1.1
ops/backup.sh >/dev/null 2>>"$W/log"
mapfile -t B < <(backups)
expect "два бэкапа (KASKAN_BACKUP_KEEP=2)" 2 "${#B[@]}"
OLDEST=${B[0]}
NEWEST=${B[1]}

echo "== схема новее бэкапа, восстановление самого старого файла по относительному пути"
set_marker after
q "create table restore_test_extra (id int primary key, user_id int not null references users (id));
   insert into restore_test_extra select 1, min(id) from users;
   alter table assets add column restore_test_col int;
   alter table findings add column restore_test_extra_id int references restore_test_extra (id);"
sleep 1.1
if (cd "$W" && "$ROOT/ops/restore.sh" --yes "backups/$(basename "$OLDEST")") >"$W/out" 2>&1; then
	ok "restore.sh завершился успешно"
else
	bad "restore.sh: $(tail -n 5 "$W/out")"
fi
[ -f "$OLDEST" ] && ok "восстановленный файл на месте" || bad "страховочный бэкап удалил восстановленный файл"
expect "страховочный бэкап без ротации" 3 "$(backups | wc -l)"
expect "данные из бэкапа" before "$(marker)"
expect "лишней таблицы нет" "" "$(q "select to_regclass('public.restore_test_extra')")"
expect "лишней колонки нет" 0 "$(q "select count(*) from information_schema.columns where table_name = 'assets' and column_name = 'restore_test_col'")"
expect "версия миграций" "$VERSION" "$(q "select version_num from alembic_version")"
expect "права на схему public" "t" "$(q "select has_schema_privilege('public', 'public', 'USAGE')")"
wait_backend && ok "бэкенд снова healthy" || bad "бэкенд после восстановления: $(backend_state)"
expect "службы запущены как были" "$RUNNING" "$(others)"

echo "== ошибка посреди заливки: база остается как была"
set_marker during
q "create schema restore_test;
   create function restore_test.block() returns event_trigger language plpgsql as \$f\$
   begin
     if exists (select 1 from pg_event_trigger_ddl_commands() where object_identity = 'public.findings') then
       raise exception 'restore_test: blocked';
     end if;
   end \$f\$;
   create event trigger restore_test_block on ddl_command_end when tag in ('CREATE TABLE')
     execute function restore_test.block();"
if ops/restore.sh --yes --no-safety-backup "$NEWEST" >"$W/out" 2>&1; then
	bad "restore.sh не заметил ошибку"
else
	ok "restore.sh завершился с ошибкой"
fi
q "set client_min_messages = warning; drop event trigger restore_test_block; drop schema restore_test cascade;"
expect "данные прежние" during "$(marker)"
expect "таблицы на месте" findings "$(q "select to_regclass('public.findings')")"
wait_backend && ok "бэкенд снова healthy" || bad "бэкенд после ошибки: $(backend_state)"

echo "== --no-start"
if ops/restore.sh --yes --no-safety-backup --no-start "$NEWEST" >"$W/out" 2>&1; then
	ok "restore.sh --no-start"
else
	bad "restore.sh --no-start: $(tail -n 5 "$W/out")"
fi
expect "службы остановлены" "" "$(others)"
expect "данные из бэкапа" before "$(marker)"
# shellcheck disable=SC2086
docker start $RUNNING >/dev/null
wait_backend && ok "бэкенд запущен вручную" || bad "бэкенд: $(backend_state)"

echo "== restore-test.sh и ротация"
if ops/restore-test.sh "$NEWEST" >"$W/out" 2>&1; then
	ok "restore-test.sh"
else
	bad "restore-test.sh: $(tail -n 5 "$W/out")"
fi
sleep 1.1
ops/backup.sh >/dev/null 2>>"$W/log"
expect "обычный бэкап снова ротирует" 2 "$(backups | wc -l)"
q "delete from app_settings where key = 'restore_test_marker'"

echo "итого: ok $PASS, fail $FAIL"
[ "$FAIL" = 0 ]
