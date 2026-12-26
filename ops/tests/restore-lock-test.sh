#!/usr/bin/env bash
# Замок бэкапа общий у ops/backup.sh и ops/restore.sh: восстановление не идет одновременно с бэкапом по
# таймеру, второй бэкап - с первым, страховочный бэкап восстановления идет под замком самого восстановления.
#
#     bash ops/tests/restore-lock-test.sh
#
# Без docker и без базы: скрипты должны остановиться на замке (код 75) раньше, чем дойдут до docker, а без
# занятого замка - пройти дальше и упасть на следующем шаге (нет файла бэкапа, нет ключа).
set -euo pipefail
cd "$(dirname "$0")/../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export KASKAN_BACKUP_DIR="$W/backups" KASKAN_BACKUP_KEY_FILE="$W/no.key" COMPOSE_PROJECT_NAME=kaskan-lock-test
mkdir -p "$KASKAN_BACKUP_DIR"
LOCK="$KASKAN_BACKUP_DIR/.lock"

FAIL=0
check() { # ОПИСАНИЕ ОЖИДАЕМЫЙ_КОД КОД ВЫВОД [ПОДСТРОКА]
	if [ "$3" != "$2" ] || { [ -n "${5:-}" ] && ! grep -qF -- "$5" <<<"$4"; }; then
		echo "FAIL: $1: код $3 (ждали $2)${5:+, ждали в выводе «$5»}: $4" >&2
		FAIL=1
	else
		echo "  ok   $1"
	fi
}
run() { # команда -> CODE, OUT
	set +e
	OUT=$("$@" 2>&1 </dev/null)
	CODE=$?
	set -e
}

# замок держит «бэкап по таймеру» (свой открытый файл, как у отдельного процесса)
exec 8>"$LOCK"
flock -n 8
run ops/restore.sh --yes "$W/kaskan-x.dump.sealed"
check "restore.sh при идущем бэкапе" 75 "$CODE" "$OUT" "идет бэкап"
run ops/restore.sh --yes
check "restore.sh без файла при идущем бэкапе" 75 "$CODE" "$OUT" "идет бэкап"
run ops/backup.sh
check "второй backup.sh" 75 "$CODE" "$OUT" "бэкап уже идет"
# дескриптор 9 на другом файле не выдает себя за замок
run bash -c 'exec 9>"$1"; exec ops/backup.sh' _ "$W/other"
check "backup.sh с чужим дескриптором 9" 75 "$CODE" "$OUT" "бэкап уже идет"
[ ! -e "$KASKAN_BACKUP_DIR/status.json" ] && echo "  ok   отказ по замку не пишет status.json" || {
	echo "FAIL: отказ по замку записал status.json" >&2
	FAIL=1
}
exec 8>&-

# замок свободен: restore.sh проходит замок и останавливается на следующем шаге
run ops/restore.sh --yes
check "restore.sh без бэкапов" 1 "$CODE" "$OUT" "нет файла бэкапа"

# восстановление держит замок и запускает страховочный бэкап с унаследованным дескриптором 9:
# бэкап проходит замок (падает дальше - нет контейнеров проекта), а бэкап по таймеру в это время - нет
run bash -c 'exec 9>>"$1"; flock -n 9 || exit 99
	ops/backup.sh --no-rotate; c=$?
	bash -c "exec 9>&-; exec ops/backup.sh" >/dev/null 2>&1; t=$?
	echo "safety=$c timer=$t"' _ "$LOCK"
check "страховочный бэкап под замком восстановления" 0 "$CODE" "$OUT" "safety=1 timer=75"
grep -qF "ошибка на шаге «контейнеры»" "$KASKAN_BACKUP_DIR/status.json" 2>/dev/null &&
	echo "  ok   страховочный бэкап дошел до шага с контейнерами" || {
	echo "FAIL: страховочный бэкап не дошел до шага с контейнерами: $(cat "$KASKAN_BACKUP_DIR/status.json" 2>&1)" >&2
	FAIL=1
}

# после выхода замок свободен
flock -n "$LOCK" true && echo "  ok   замок свободен после выхода" || {
	echo "FAIL: замок остался занят" >&2
	FAIL=1
}

[ "$FAIL" = 0 ] && echo "restore-lock: ok"
exit "$FAIL"
