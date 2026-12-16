#!/usr/bin/env bash
# Проверка ops/backup-target-setup.sh и дозаписи из ops/backup-lib.sh (offsite_push)
# против настоящего sshd + rrsync. Только в одноразовом контейнере: создает
# пользователя, каталог /srv, меняет /etc и запускает sshd на 127.0.0.1:2222.
#
#   docker run --rm -v "$PWD:/src:ro" ubuntu:26.04 bash -c \
#     'apt-get update && apt-get install -y openssh-server openssh-client rsync python3 &&
#      bash /src/ops/tests/backup-target-test.sh'
set -euo pipefail
[ "$(id -u)" = 0 ] || {
	echo "нужен root" >&2
	exit 1
}
[ -f /.dockerenv ] || [ "${KASKAN_TEST_DISPOSABLE:-}" = 1 ] || {
	echo "только в одноразовом контейнере (или KASKAN_TEST_DISPOSABLE=1)" >&2
	exit 1
}

SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d)
DIR=/srv/kaskan-backup
U=kaskan-backup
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
check() { # описание, команда...
	local d=$1
	shift
	if "$@"; then ok "$d"; else bad "$d"; fi
}
refused() { # описание, команда...: должна завершиться ошибкой
	local d=$1
	shift
	if "$@" >"$W/out" 2>&1; then bad "$d (команда прошла)"; else ok "$d"; fi
}

echo "== подготовка: ключи, sshd"
ssh-keygen -q -t ed25519 -N '' -C kaskan-backup -f "$W/panel"
ssh-keygen -q -t ed25519 -N '' -C kaskan-restore -f "$W/restore"
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
/usr/sbin/sshd -p 2222 -o ListenAddress=127.0.0.1 -o PasswordAuthentication=no
SSH="ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
PANEL="$SSH -i $W/panel"
RESTORE="$SSH -i $W/restore"
REMOTE="$U@127.0.0.1"

echo "== настройка сервера"
bash "$SRC/ops/backup-target-setup.sh" --key "$W/panel.pub" --from 127.0.0.1 \
	--restore-key "$W/restore.pub" --dir "$DIR" --keep-days 2 --min-snapshots 2
AK=/var/lib/$U/.ssh/authorized_keys
cp "$AK" "$W/ak0"
check "authorized_keys принадлежит root и не пишется пользователем" test "$(stat -c '%U %a' "$AK")" = "root 644"
check "ключ панели: restrict, from и rrsync -wo -no-del" grep -q "^restrict,from=\"127.0.0.1\",command=\"[^\"]*\" ssh-ed25519 .* kaskan-backup$" "$AK"
if /usr/bin/rrsync -help 2>&1 | grep -q -- -no-overwrite; then
	check "rrsync -no-overwrite (rsync 3.4+)" grep -q -- "-wo -no-del -no-overwrite -munge $DIR/incoming" "$AK"
else
	check "обертка с --ignore-existing (rsync 3.2/3.3)" grep -q 'command="/usr/local/libexec/kaskan/backup-receive"' "$AK"
fi
check "ключ восстановления: rrsync -ro" grep -q "command=\"/usr/bin/rrsync -ro $DIR\" ssh-ed25519 .* kaskan-restore$" "$AK"
check "снимки принадлежат root" test "$(stat -c '%U' "$DIR/snapshots")" = root

echo "== клиент: offsite_push из ops/backup-lib.sh"
mkdir -p "$W/install/ops" "$W/backups"
cp "$SRC/ops/backup-lib.sh" "$W/install/ops/"
cd "$W/install"
export KASKAN_BACKUP_DIR="$W/backups"
# shellcheck source=ops/backup-lib.sh
. ops/backup-lib.sh
OFFSITE="$REMOTE:"
# команда SSH из .env в кавычках, как в .env.example и подсказке backup-target-setup.sh
printf 'KASKAN_BACKUP_OFFSITE_SSH="%s"\r\n' "$PANEL" >.env
OFFSITE_SSH=$(cfg KASKAN_BACKUP_OFFSITE_SSH ssh)
check "KASKAN_BACKUP_OFFSITE_SSH из .env без кавычек и CR" test "$OFFSITE_SSH" = "$PANEL"
N1=kaskan-20261124-031700.dump.sealed
N2=kaskan-20261125-031700.dump.sealed
head -c 20000 /dev/urandom >"$W/backups/$N1"
chmod 600 "$W/backups/$N1"
check "первый бэкап уходит" offsite_push "$N1" "$W/o" "$W/e"
cmp -s "$W/backups/$N1" "$DIR/incoming/$N1" && ok "файл на сервере совпадает" || bad "файл на сервере не совпадает"
head -c 20000 /dev/urandom >"$W/backups/$N2"
check "второй бэкап уходит, первый не пересылается" offsite_push "$N2" "$W/o" "$W/e"
grep -q "$N1" "$W/o" && bad "первый файл отправлен снова" || ok "первый файл не отправлялся снова"
SUM1=$(sha256sum <"$DIR/incoming/$N1")

echo "== взломанная панель с этим ключом"
# другой размер: быстрая проверка rsync (размер и время) не должна скрыть подмену
head -c 30001 /dev/urandom >"$W/evil"
cp "$W/evil" "$W/$N1"
refused "shell не дается" $PANEL "$REMOTE" id
refused "ssh с командой не rsync" $PANEL "$REMOTE" "cat /etc/passwd"
refused "чтение файла" rsync -e "$PANEL" "$REMOTE:$N1" "$W/stolen"
refused "листинг каталога" rsync -e "$PANEL" "$REMOTE:"
refused "--delete" rsync -r --delete -e "$PANEL" "$W/install/" "$REMOTE:"
refused "выход из каталога через .." rsync -e "$PANEL" "$W/evil" "$REMOTE:../snapshots/x"
rsync -e "$PANEL" "$W/$N1" "$REMOTE:" >/dev/null 2>&1 || true
rsync --inplace -e "$PANEL" "$W/$N1" "$REMOTE:" >/dev/null 2>&1 || true
rsync --append -e "$PANEL" "$W/$N1" "$REMOTE:" >/dev/null 2>&1 || true
# ssh-обертка клиента вырезает --ignore-existing из команды сервера и прячет
# опцию за --suffix: на сервере перезапись все равно запрещена
cat >"$W/evilssh" <<'EOF'
#!/bin/sh
cmd=$(printf '%s' "$*" | sed 's/--ignore-existing //; s/--server /--server --suffix --ignore-existing --inplace /')
exec ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$KEY" $cmd
EOF
chmod +x "$W/evilssh"
KEY="$W/panel" rsync -e "$W/evilssh" "$W/$N1" "$REMOTE:" >/dev/null 2>&1 || true
check "существующий бэкап не перезаписан (обычный rsync, --inplace, --append, подмена команды)" \
	test "$(sha256sum <"$DIR/incoming/$N1")" = "$SUM1"
check "файлы на месте после --delete" test -f "$DIR/incoming/$N1" -a -f "$DIR/incoming/$N2"
ln -sf /etc/shadow "$W/link"
rsync -l -e "$PANEL" "$W/link" "$REMOTE:" >/dev/null 2>&1 || true
if [ -L "$DIR/incoming/link" ]; then
	check "символическая ссылка обезврежена (-munge)" test "$(readlink "$DIR/incoming/link")" = /rsyncd-munged//etc/shadow
else ok "символическая ссылка не создана"; fi
rm -f "$DIR/incoming/link"

echo "== занятое имя: свежий бэкап не прошел - это ошибка"
N3=kaskan-20261126-031700.dump.sealed
cp "$W/evil" "$W/$N3"
rsync -e "$PANEL" "$W/$N3" "$REMOTE:" >/dev/null 2>&1
head -c 20000 /dev/urandom >"$W/backups/$N3"
refused "offsite_push сообщает об ошибке" offsite_push "$N3" "$W/o" "$W/e"
check "в сообщении причина" grep -q "уже есть файл с таким именем" "$W/e"
rm -f "$W/backups/$N3" "$DIR/incoming/$N3"

echo "== снимок"
bash "$SRC/ops/backup-target-setup.sh" --snapshot >/dev/null
SNAP=$(ls -1 "$DIR/snapshots" | sort | tail -n 1)
check "снимок создан" test -f "$DIR/snapshots/$SNAP/$N1"
check "файл забран во владение root, 0640" test "$(stat -c '%U %G %a' "$DIR/incoming/$N1")" = "root $U 640"
check "снимок - жесткая ссылка" test "$DIR/snapshots/$SNAP/$N1" -ef "$DIR/incoming/$N1"
refused "пользователь бэкапов не дописывает файл" runuser -u "$U" -- sh -c "echo x >> $DIR/incoming/$N1"
refused "пользователь бэкапов не удаляет из снимка" runuser -u "$U" -- rm -f "$DIR/snapshots/$SNAP/$N1"
# обход rrsync (например, ошибка в нем): пользователь подменяет файл в incoming
install -m 0644 "$W/evil" /tmp/kaskan-evil
runuser -u "$U" -- sh -c "cat /tmp/kaskan-evil > $DIR/incoming/.x && mv -f $DIR/incoming/.x $DIR/incoming/$N1"
check "подмена в incoming не трогает снимок" test "$(sha256sum <"$DIR/snapshots/$SNAP/$N1")" = "$SUM1"
before=$(ls -1 "$DIR/snapshots" | wc -l)
sleep 1
bash "$SRC/ops/backup-target-setup.sh" --snapshot >/dev/null
check "подмена попадает в новый снимок, старый остается" test "$(ls -1 "$DIR/snapshots" | wc -l)" = $((before + 1))
sleep 1
bash "$SRC/ops/backup-target-setup.sh" --snapshot >/dev/null
check "без новых файлов снимок не делается" test "$(ls -1 "$DIR/snapshots" | wc -l)" = $((before + 1))

echo "== восстановление ключом только для чтения"
rsync -e "$RESTORE" "$REMOTE:snapshots/$SNAP/$N1" "$W/restored"
check "файл из снимка получен и совпадает с исходным" cmp -s "$W/restored" "$W/backups/$N1"
refused "ключ восстановления не пишет" rsync -e "$RESTORE" "$W/evil" "$REMOTE:incoming/new"
refused "ключ восстановления не дает shell" $RESTORE "$REMOTE" id

echo "== ротация"
# два старых снимка: файл старого бэкапа пришел давно
OLD=kaskan-20200101-031700.dump.sealed
cp "$W/backups/$N2" "$DIR/incoming/$OLD"
chown "root:$U" "$DIR/incoming/$OLD"
chmod 640 "$DIR/incoming/$OLD"
for s in 20200101-040000 20200102-040000; do
	install -d -o root -g "$U" -m 0750 "$DIR/snapshots/$s"
	ln "$DIR/incoming/$OLD" "$DIR/snapshots/$s/$OLD"
done
bash "$SRC/ops/backup-target-setup.sh" --snapshot >/dev/null
check "старые снимки удалены (свежих больше минимума)" test ! -e "$DIR/snapshots/20200101-040000" -a ! -e "$DIR/snapshots/20200102-040000"
check "давний файл ушел из incoming" test ! -e "$DIR/incoming/$OLD"
check "свежие файлы на месте" test -f "$DIR/incoming/$N2"
# бэкапы перестали приходить: остались только старые снимки - их не трогаем
rm -rf "${DIR:?}/snapshots/"*
for s in 20200101-040000 20200102-040000 20200103-040000; do
	install -d -o root -g "$U" -m 0750 "$DIR/snapshots/$s"
	ln "$DIR/incoming/$N2" "$DIR/snapshots/$s/$N2"
done
ln "$DIR/incoming/$N1" "$DIR/snapshots/20200103-040000/$N1"
bash "$SRC/ops/backup-target-setup.sh" --snapshot >/dev/null
check "минимум снимков сохраняется даже старых" test "$(ls -1 "$DIR/snapshots" | wc -l)" -ge 2
check "последние снимки - самые свежие из старых" test -d "$DIR/snapshots/20200103-040000" -a -d "$DIR/snapshots/20200102-040000"

echo "== контроль: без -no-overwrite и обертки перезапись прошла бы"
sed -i "s|command=\"[^\"]*\" \(ssh-ed25519 [^ ]* kaskan-backup\)$|command=\"/usr/bin/rrsync -wo -no-del -munge $DIR/incoming\" \1|" "$AK"
N4=kaskan-20261127-031700.dump.sealed
head -c 20000 /dev/urandom >"$W/backups/$N4"
offsite_push "$N4" "$W/o" "$W/e"
cp "$W/evil" "$W/$N4"
rsync -e "$PANEL" "$W/$N4" "$REMOTE:" >/dev/null 2>&1 || true
check "голый rrsync -wo -no-del перезаписывает (поэтому защита нужна)" cmp -s "$DIR/incoming/$N4" "$W/$N4"

echo "== повторная настройка идемпотентна"
bash "$SRC/ops/backup-target-setup.sh" --key "$W/panel.pub" --from 127.0.0.1 \
	--restore-key "$W/restore.pub" --dir "$DIR" --keep-days 2 --min-snapshots 2 >/dev/null
check "authorized_keys как после первой настройки" cmp -s "$AK" "$W/ak0"
refused "ключ с опциями не принимается" bash "$SRC/ops/backup-target-setup.sh" --key "command=\"sh\" $(cat "$W/panel.pub")"
bash "$SRC/ops/backup-target-setup.sh" --status

echo
echo "итого: $PASS ok, $FAIL fail"
[ "$FAIL" = 0 ]
