#!/usr/bin/env bash
# Kaskan: восстановление базы из бэкапа.
#
#   ops/restore.sh [ФАЙЛ] [--yes] [--no-safety-backup] [--no-start]
#
# Без ФАЙЛА берется самый свежий бэкап. Перед восстановлением делается
# страховочный бэкап текущей базы (ops/backup.sh --no-rotate: ротация не удалит
# восстанавливаемый файл), службы панели останавливаются, схема public
# пересоздается и дамп заливается одной транзакцией: при любой ошибке база
# остается как была. Затем разовый шаг db-setup заново передает объекты роли
# бэкенда kaskan_app (дамп заливается без владельцев) и службы запускаются снова:
# бэкенд доводит схему миграциями до своей версии и заново выдает права ролям сервисов.
#
# --no-start - службы после восстановления не запускать: откат на прежнюю версию
# (README, «Upgrade»): KASKAN_VERSION прежний, затем docker compose up -d.
#
# Код 75 - идет бэкап (ops/backup.sh, например по таймеру) или другое восстановление: замок общий.
set -euo pipefail
# относительный путь к файлу - от каталога, откуда запустили, а не от каталога установки
ARGS=()
for arg in "$@"; do
	case "$arg" in
	-*) ARGS+=("$arg") ;;
	*) ARGS+=("$(realpath -m -- "$arg")") ;;
	esac
done
cd "$(dirname "$0")/.."
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh

FILE=""
YES=0
SAFETY=1
START=1
for arg in ${ARGS[@]+"${ARGS[@]}"}; do
	case "$arg" in
	--yes) YES=1 ;;
	--no-safety-backup) SAFETY=0 ;;
	--no-start) START=0 ;;
	-*) die "неизвестный параметр $arg" ;;
	*) FILE=$arg ;;
	esac
done
# Замок бэкапа (ops/backup.sh): бэкап по таймеру посреди восстановления снял бы дамп с остановленными
# службами и наполовину замененной базой, а его ротация могла бы удалить восстанавливаемый файл.
# Страховочный бэкап ниже наследует дескриптор 9 и идет под этим же замком.
mkdir -p "$BACKUP_DIR" 2>/dev/null || true
# 2>/dev/null в группе: у самого exec он перенаправил бы stderr скрипта насовсем
{ exec 9>>"$BACKUP_DIR/.lock"; } 2>/dev/null || die "не открыть замок $BACKUP_DIR/.lock (запускайте от root или владельца каталога)"
flock -n 9 || {
	say "идет бэкап (ops/backup.sh) или другое восстановление: дождитесь окончания и запустите снова"
	exit 75
}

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
	ops/backup.sh --no-rotate || die "страховочный бэкап не удался: восстановление отменено"
fi
# файл мог пропасть, пока шел страховочный бэкап (ротация, чистка вручную)
[ -f "$FILE" ] || die "файл $FILE пропал: восстановление отменено, база не менялась"

# все службы проекта, кроме базы
SERVICES=$(docker ps -q --filter "label=com.docker.compose.project=$PROJECT" | while read -r c; do
	s=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c")
	[ "$s" = db ] || echo "$c"
done)
restart() {
	if [ "$START" = 1 ] && [ -n "$SERVICES" ]; then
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

# Схема public пересоздается целиком, а не pg_restore --clean: --clean удаляет только объекты
# из дампа, и таблицы более поздних миграций остались бы (их внешние ключи ломают DROP, а без
# них бэкенд со старой alembic_version не прошел бы миграции). Владелец, права и комментарий
# схемы - как были (в PostgreSQL 15+ владелец pg_database_owner и USAGE для PUBLIC). Расширения
# (pg_trgm) уходят вместе со схемой и создаются заново из дампа.
PREP_SQL=$(
	cat <<'SQL'
DO $kaskan$
DECLARE
	o text;
	acl aclitem[];
	note text;
	g record;
BEGIN
	SELECT pg_get_userbyid(nspowner), nspacl, obj_description(oid, 'pg_namespace')
		INTO o, acl, note FROM pg_namespace WHERE nspname = 'public';
	IF o IS NULL THEN
		o := 'pg_database_owner';
	END IF;
	DROP SCHEMA IF EXISTS public CASCADE;
	EXECUTE format('CREATE SCHEMA public AUTHORIZATION %I', o);
	FOR g IN SELECT * FROM aclexplode(acl) LOOP
		EXECUTE format('GRANT %s ON SCHEMA public TO %s%s', g.privilege_type,
			CASE WHEN g.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(g.grantee)) END,
			CASE WHEN g.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END);
	END LOOP;
	IF note IS NOT NULL THEN
		EXECUTE format('COMMENT ON SCHEMA public IS %L', note);
	END IF;
END
$kaskan$;
SQL
)

say "восстанавливаю базу"
# Одна транзакция на все: BEGIN, пересоздание схемы, SQL из pg_restore и COMMIT, только если
# pg_restore дочитал дамп без ошибок. Обрыв потока или ошибка SQL (ON_ERROR_STOP) - COMMIT не
# приходит, psql закрывает сессию, PostgreSQL откатывает транзакцию, и база остается прежней.
# Без GRANT из дампа: ролей сервисов (kaskan_feeds и др.) может не быть, права им заново
# выдает бэкенд при старте (backend/app/dbroles.py). Схему пересоздает суперпользователь, а дамп
# заливается правами владельца базы (kaskan_app, AS_OWNER_SQL): дамп - содержимое базы бэкенда, и
# индекс по выражению с его функцией иначе выполнился бы при заливке правами суперпользователя.
{
	# NOTICE о каждом объекте, удаленном каскадом, в выводе не нужны
	printf 'BEGIN;\nSET LOCAL client_min_messages = warning;\n%s\n%s\n' "$PREP_SQL" "$AS_OWNER_SQL"
	{ printf '%s\n' "$KEY"; cat "$FILE"; } | crypt open |
		docker exec -i "$DB" pg_restore -f - --no-owner --no-privileges &&
		printf 'COMMIT;\n'
} | psql_db "$DB" >/dev/null
# контрольная проверка: восстановленная база отвечает и версия миграций на месте
printf '%s\nSELECT version_num FROM public.alembic_version;\n' "$AS_OWNER_SQL" | psql_db "$DB" -At >/dev/null ||
	die "после восстановления нет таблицы alembic_version"
# Разовый шаг db-setup (backend/app/dbsetup.py): дамп залит без владельцев, все объекты стали суперпользователя,
# а бэкенд ходит ролью kaskan_app - передаем их ей сразу, и с --no-start тоже (службы могут запустить и без
# compose). Его контейнер уже завершен и в SERVICES не попал: запускаем отдельно и ждем конца. docker ps еще
# пару секунд после docker wait может показывать его запущенным - ждем и этого, чтобы с --no-start после скрипта
# не оставалось запущенных контейнеров.
SETUP=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
	--filter "label=com.docker.compose.service=db-setup" | head -n 1)
if [ -n "$SETUP" ]; then
	if ! { docker start "$SETUP" >/dev/null && [ "$(docker wait "$SETUP")" = 0 ]; }; then
		say "db-setup завершился с ошибкой (docker logs $SETUP): бэкенд может не запуститься, повторите docker compose up -d"
	fi
	for _ in $(seq 1 20); do
		[ -z "$(docker ps -q --filter "id=$SETUP")" ] && break
		sleep 0.5
	done
fi
if [ "$START" = 1 ]; then
	say "готово: база восстановлена из $FILE, службы запускаются"
else
	say "готово: база восстановлена из $FILE, службы остановлены (--no-start): docker compose up -d"
fi
