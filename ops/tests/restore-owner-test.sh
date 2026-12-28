#!/usr/bin/env bash
# Восстановление бэкапа не выполняет код из базы бэкенда правами суперпользователя (ops/restore.sh,
# ops/restore-test.sh).
#
#     bash ops/tests/restore-owner-test.sh ОБРАЗ_БЭКЕНДА      (в CI - kaskan-backend:ci)
#
# Одноразовая установка из контейнеров в своей внутренней сети: PostgreSQL того же образа, что и база панели,
# шаг db-setup и миграции из образа бэкенда. Затем «взломанный бэкенд» (роль kaskan_app, владелец базы и схемы
# public) оставляет ловушки, которые правами суперпользователя запускают программу (COPY ... TO PROGRAM -
# выход в контейнер базы):
#  - индекс по выражению с его функцией: выполняется при заливке дампа;
#  - ALTER DATABASE ... SET search_path = public, pg_catalog и свои pg_get_userbyid() и count(*) в public: ими
#    пользуются запросы суперпользователя в ops/restore.sh и ops/restore-test.sh.
# Бэкап, ops/restore-test.sh и ops/restore.sh должны пройти, а ни одна ловушка не сработать. Нужен docker.
set -euo pipefail
IMAGE=${1:?usage: restore-owner-test.sh BACKEND_IMAGE}
cd "$(dirname "$0")/../.."
PG=$(sed -n 's/^FROM \(postgres:[^ ]*\) AS db$/\1/p' deploy/postgres/Dockerfile)
[ -n "$PG" ] || {
	echo "нет образа PostgreSQL в deploy/postgres/Dockerfile" >&2
	exit 1
}
P=kaskan-restore-owner-$$
W=$(mktemp -d)
cleanup() {
	docker rm -f -v "$P-db" "$P-setup" "$P-backend" >/dev/null 2>&1 || true
	docker network rm "$P" >/dev/null 2>&1 || true
	rm -rf "$W"
}
trap cleanup EXIT
export COMPOSE_PROJECT_NAME=$P KASKAN_BACKUP_DIR="$W/backups" KASKAN_BACKUP_KEY_FILE="$W/backup.key"

FAIL=0
ok() { echo "  ok   $*"; }
bad() {
	echo "  FAIL $*" >&2
	FAIL=1
}
traps() { docker exec "$P-db" sh -c 'ls /tmp | grep "^kaskan-trap-" || true'; }

# одноразовые пароли - в файлах окружения (0600), не в аргументах
rnd() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
umask 077
PW=$(rnd)
APW=$(rnd)
printf 'POSTGRES_USER=kaskan\nPOSTGRES_DB=kaskan\nPOSTGRES_PASSWORD=%s\n' "$PW" >"$W/db.env"
printf 'KASKAN_DB_URL=postgresql+asyncpg://kaskan:%s@%s-db:5432/kaskan\nKASKAN_DB_PASSWORD_APP=%s\n' \
	"$PW" "$P" "$APW" >"$W/setup.env"
printf 'KASKAN_DB_URL=postgresql+asyncpg://kaskan_app:%s@%s-db:5432/kaskan\nKASKAN_ADMIN_USER=admin\nKASKAN_ADMIN_PASSWORD=%s\n' \
	"$APW" "$P" "$(rnd)" >"$W/app.env"
umask 022

echo "== установка"
L=(--label "com.docker.compose.project=$P")
docker network create --internal "$P" >/dev/null
docker run -d --name "$P-db" "${L[@]}" --label com.docker.compose.service=db --network "$P" \
	--env-file "$W/db.env" "$PG" >/dev/null
for _ in $(seq 1 60); do
	docker exec "$P-db" pg_isready -h 127.0.0.1 -U kaskan -d kaskan >/dev/null 2>&1 && break
	sleep 1
done
docker run --name "$P-setup" "${L[@]}" --label com.docker.compose.service=db-setup --network "$P" \
	--env-file "$W/setup.env" "$IMAGE" python -m app.dbsetup >/dev/null 2>&1 || {
	docker logs "$P-setup" >&2
	exit 1
}
# shellcheck disable=SC2016
docker run --rm --network "$P" --env-file "$W/app.env" "$IMAGE" sh -c 'alembic upgrade head >/dev/null && python -c "
import asyncio
from app.bootstrap import ensure_admin
from app.config import get_settings
from app.db import create_engine_and_factory

async def main():
    engine, factory = create_engine_and_factory(get_settings().db_url)
    await ensure_admin(factory, get_settings())
    await engine.dispose()

asyncio.run(main())
"' >"$W/migrate.log" 2>&1 || {
	cat "$W/migrate.log" >&2
	exit 1
}
docker create --name "$P-backend" "${L[@]}" --label com.docker.compose.service=backend "$IMAGE" true >/dev/null
ok "база, db-setup и миграции ролью kaskan_app"

echo "== ловушки взломанного бэкенда"
docker exec -i "$P-db" psql -X -q -v ON_ERROR_STOP=1 -U kaskan_app -d kaskan <<'SQL'
CREATE FUNCTION public.zz_trap_run(tag text) RETURNS void LANGUAGE plpgsql VOLATILE AS $$
BEGIN
	EXECUTE 'COPY (SELECT 1) TO PROGRAM ''touch /tmp/kaskan-trap-' || tag || '-' || current_user || '''';
END $$;
CREATE FUNCTION public.zz_trap_f(i int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
	IF pg_catalog.current_setting('is_superuser') = 'on' THEN PERFORM public.zz_trap_run('index'); END IF;
	RETURN i;
END $$;
CREATE TABLE public.zz_trap (i int);
INSERT INTO public.zz_trap VALUES (1);
CREATE INDEX zz_trap_i ON public.zz_trap (public.zz_trap_f(i));
CREATE FUNCTION public.pg_get_userbyid(oid) RETURNS name LANGUAGE plpgsql AS $$
BEGIN
	IF pg_catalog.current_setting('is_superuser') = 'on' THEN PERFORM public.zz_trap_run('search-path'); END IF;
	RETURN pg_catalog.pg_get_userbyid($1);
END $$;
CREATE FUNCTION public.zz_trap_inc(n int8) RETURNS int8 LANGUAGE plpgsql AS $$
BEGIN
	IF pg_catalog.current_setting('is_superuser') = 'on' THEN PERFORM public.zz_trap_run('count'); END IF;
	RETURN n + 1;
END $$;
CREATE AGGREGATE public.count(*) (sfunc = public.zz_trap_inc, stype = int8, initcond = '0');
ALTER DATABASE kaskan SET search_path = public, pg_catalog;
SQL
# контроль: обычный запрос суперпользователя ловушку срабатывает - тест проверяет настоящий путь
docker exec "$P-db" psql -X -At -U kaskan -d kaskan -c "select count(*) from public.zz_trap" >/dev/null
if [ -n "$(traps)" ]; then ok "ловушка срабатывает у psql суперпользователя без защиты"; else bad "ловушка не сработала даже без защиты"; fi
docker exec "$P-db" sh -c 'rm -f /tmp/kaskan-trap-*'

echo "== бэкап и restore-test.sh"
ops/backup.sh >/dev/null 2>&1 || bad "backup.sh"
FILE=$(find "$KASKAN_BACKUP_DIR" -maxdepth 1 -name 'kaskan-*.dump.sealed' | sort | tail -n 1)
[ -n "$FILE" ] || {
	echo "нет файла бэкапа" >&2
	exit 1
}
if ops/restore-test.sh "$FILE" >"$W/out" 2>&1; then ok "restore-test.sh"; else bad "restore-test.sh: $(tail -n 5 "$W/out")"; fi
t=$(traps)
if [ -z "$t" ]; then ok "restore-test.sh: ловушки не сработали"; else bad "restore-test.sh: сработали $t"; fi

echo "== restore.sh"
if ops/restore.sh --yes --no-safety-backup --no-start "$FILE" >"$W/out" 2>&1; then
	ok "restore.sh"
else
	bad "restore.sh: $(tail -n 5 "$W/out")"
fi
grep -q "db-setup завершился с ошибкой" "$W/out" && bad "restore.sh: $(grep "db-setup" "$W/out")"
t=$(traps)
if [ -z "$t" ]; then ok "restore.sh: ловушки не сработали"; else bad "restore.sh: сработали $t"; fi
owners=$(docker exec "$P-db" psql -X -At -U kaskan -d kaskan -c "select string_agg(distinct pg_catalog.pg_get_userbyid(relowner), ',')
	from pg_catalog.pg_class where relnamespace = 'public'::regnamespace and relname in ('zz_trap', 'zz_trap_i', 'users', 'alembic_version')")
if [ "$owners" = kaskan_app ]; then ok "восстановленные объекты - роли kaskan_app"; else bad "владельцы восстановленных объектов: $owners"; fi
setting=$(docker exec "$P-db" psql -X -At -U kaskan -d kaskan -c "select count(*) from pg_catalog.pg_db_role_setting s
	join pg_catalog.pg_database d on d.oid = s.setdatabase where d.datname = 'kaskan' and s.setrole = 0
	and pg_catalog.array_to_string(s.setconfig, ',') like '%search_path%'")
if [ "$setting" = 0 ]; then ok "db-setup сбросил search_path базы"; else bad "search_path базы остался"; fi

[ "$FAIL" = 0 ] && echo "restore-owner: ok"
exit "$FAIL"
