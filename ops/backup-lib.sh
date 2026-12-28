# Общие функции ops/backup.sh, ops/restore.sh и ops/restore-test.sh.
# shellcheck shell=bash
# Подключается через «. ops/backup-lib.sh» из каталога установки (там compose.yml и .env).

# значение из окружения, иначе из .env, иначе по умолчанию
cfg() {
	eval "v=\${$1:-}"
	if [ -z "$v" ] && [ -f .env ]; then
		v=$(sed -n "s/^$1=//p" .env | tail -n 1)
		v=${v%$'\r'}
		# кавычки вокруг значения снимаем, как docker compose: KEY="ssh -p 2221 -i k"
		# иначе rsync -e искал бы программу с именем «ssh -p 2221 -i k»
		case "$v" in
		\"*\" | \'*\') v=${v:1:${#v}-2} ;;
		esac
	fi
	printf '%s' "${v:-$2}"
}

say() { echo "kaskan-backup: $*" >&2; }
die() { echo "kaskan-backup: ошибка: $*" >&2; exit 1; }

PROJECT=$(cfg COMPOSE_PROJECT_NAME "$(basename "$PWD")" | tr '[:upper:]' '[:lower:]')
BACKUP_DIR=$(cfg KASKAN_BACKUP_DIR ./backups)
KEY_FILE=$(cfg KASKAN_BACKUP_KEY_FILE ./secret/backup.key)
KEEP=$(cfg KASKAN_BACKUP_KEEP 14)
case "$KEEP" in '' | *[!0-9]* | 0) die "KASKAN_BACKUP_KEEP должен быть числом от 1" ;; esac

# контейнер службы compose этого проекта (docker compose exec не годится:
# он требует все переменные compose-файла, в том числе секреты)
container() {
	docker ps -q --filter "label=com.docker.compose.project=$PROJECT" \
		--filter "label=com.docker.compose.service=$1" | head -n 1
}

need_db() {
	DB=$(container db)
	[ -n "$DB" ] || die "контейнер базы проекта $PROJECT не запущен"
}

# образ бэкенда: в нем Python с cryptography для шифрования
backend_image() {
	b=$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
		--filter "label=com.docker.compose.service=backend" | head -n 1)
	[ -n "$b" ] || die "нет контейнера бэкенда проекта $PROJECT: не из чего взять образ для шифрования"
	docker inspect -f '{{.Config.Image}}' "$b"
}

# psql суперпользователем в базе. Владелец базы - роль бэкенда kaskan_app (backend/app/dbsetup.py), и она может
# задать ALTER DATABASE ... SET search_path = public, pg_catalog: тогда имена функций в запросах суперпользователя
# находили бы ее функции из public (COPY ... TO PROGRAM - выход в контейнер базы). Параметр подключения важнее
# настроек базы и роли, поэтому search_path - в PGOPTIONS. psql_db КОНТЕЙНЕР [аргументы psql], SQL - из stdin.
SAFE_PGOPTIONS="-c search_path=pg_catalog,pg_temp"
psql_db() {
	local c=$1
	shift
	docker exec -i -e "PGOPTIONS=$SAFE_PGOPTIONS" "$c" \
		sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "${POSTGRES_USER:-kaskan}" -d "${POSTGRES_DB:-kaskan}" "$@"' psql "$@"
}
# Дальше в сессии - права владельца базы, если он не суперпользователь. Объекты и данные базы создает бэкенд: индекс
# по выражению, представление или функция SECURITY DEFINER из дампа выполняли бы его код правами суперпользователя.
# shellcheck disable=SC2016,SC2034 # SQL в одинарных кавычках, используют restore.sh и restore-test.sh
AS_OWNER_SQL='DO $kaskan$
DECLARE
	o name;
BEGIN
	SELECT r.rolname INTO o FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
		WHERE d.datname = pg_catalog.current_database() AND NOT r.rolsuper;
	IF o IS NOT NULL THEN
		EXECUTE pg_catalog.format($$SET ROLE %I$$, o);
	END IF;
END
$kaskan$;'

key_line() {
	[ -f "$KEY_FILE" ] || die "нет файла ключа $KEY_FILE"
	k=$(head -c 64 "$KEY_FILE")
	case "$k" in *[!0-9a-fA-F]*) die "ключ в $KEY_FILE должен быть 64 hex-символами" ;; esac
	[ "${#k}" -eq 64 ] || die "ключ в $KEY_FILE должен быть 64 hex-символами"
	printf '%s\n' "$k"
}

# crypt seal|open: stdin -> stdout. Одноразовый контейнер без сети и прав;
# ключ идет первой строкой stdin, его нет ни в аргументах, ни в окружении.
crypt() {
	docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
		--user 65534:65534 --entrypoint python "$IMAGE" -m app.backupcrypt "$1"
}

# строка с данными таблицы в оглавлении pg_restore --list
TABLES="alembic_version users assets findings app_settings"
check_toc() {
	for t in $TABLES; do
		grep -q "TABLE DATA public $t " "$1" || die "в дампе нет данных таблицы $t"
	done
}

# offsite_push ИМЯ OUT ERR: копия на сервер бэкапов только дозаписью.
# Сервер, подготовленный ops/backup-target-setup.sh, принимает ключ панели только
# через rrsync -wo: читать, листать и удалять там нельзя, существующие файлы не
# перезаписываются. Поэтому успех - это не только код rsync: свежий файл ИМЯ
# должен уйти как новый (itemize "<f+++"). Если файл с таким именем там уже был,
# rsync его молча пропустит - значит, свежего бэкапа на сервере нет, это ошибка.
# Каталог на той стороне: KASKAN_BACKUP_OFFSITE=user@host: (корень rrsync) или
# user@host:/путь для сервера без rrsync.
offsite_push() {
	rsync -a --ignore-existing --itemize-changes -e "$OFFSITE_SSH -o BatchMode=yes" \
		"$BACKUP_DIR"/kaskan-*.dump.sealed "$OFFSITE/" >"$2" 2>"$3" || return 1
	if ! awk -v n="$1" '$1 ~ /^<f\++$/ && $2 == n { found = 1 } END { exit !found }' "$2"; then
		echo "$1 не записан: на сервере уже есть файл с таким именем" >>"$3"
		return 1
	fi
}

# пусто, если бэкапов нет: без «|| true» ls без совпадений (код 2) под pipefail молча обрывал вызывающий
# скрипт на FILE=$(newest), и вместо «нет файла бэкапа» был выход с кодом 2 без сообщения
newest() {
	ls -1 "$BACKUP_DIR"/kaskan-*.dump.sealed 2>/dev/null | sort -r | head -n 1 || true
}
