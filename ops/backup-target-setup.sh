#!/usr/bin/env bash
# Kaskan: подготовка сервера офлайн-бэкапов (запускать от root на сервере бэкапов).
#
#   backup-target-setup.sh --key panel.pub [--from 192.0.2.10] [--dir /srv/kaskan-backup]
#                          [--user kaskan-backup] [--keep-days 30] [--min-snapshots 7]
#                          [--restore-key admin.pub] [--restore-from 198.51.100.5]
#   backup-target-setup.sh --snapshot   снимок и ротация (запускает таймер раз в час)
#   backup-target-setup.sh --status     что лежит, когда пришел последний бэкап
#
# Ключ панели (KASKAN_BACKUP_OFFSITE_SSH на хосте панели) лежит рядом с панелью, и
# взломанная панель им воспользуется. Поэтому на этой стороне он умеет только
# дописывать новые файлы:
#   - authorized_keys: restrict (без shell, PTY и пробросов), from= и принудительная
#     команда rrsync -wo -no-del: только прием (листинг и чтение запрещены), без
#     --delete и --remove-source-files, символические ссылки обезврежены (-munge);
#   - перезапись существующих файлов запрещена на сервере: rrsync -no-overwrite
#     (rsync 3.4+), а на rsync 3.2.4-3.3 - обертка, которая сама добавляет
#     --ignore-existing в команду rsync до проверки rrsync;
#   - раз в час root забирает новые файлы себе (владелец root, 0640, группа
#     пользователя бэкапов только читает) и делает снимок жесткими ссылками в
#     snapshots/ (каталог root). Даже если клиент подменит файл в incoming/, в
#     снимках останется прежний: перезапись в течение суток не губит историю.
#   - ротация только здесь: файл уходит из incoming/ через --keep-days после
#     прихода, снимки - через --keep-days после создания, но последние
#     --min-snapshots снимков не удаляются никогда: если бэкапы перестали
#     приходить или пошел мусор, история остается.
#
# Восстановление ключом панели невозможно (-wo). Файл забирает администратор:
# своим доступом к этому серверу или отдельным ключом --restore-key (rrsync -ro,
# только чтение). Ключ восстановления хранится у администратора, не на хосте панели.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

CONF=/etc/kaskan/backup-target.conf
SELF=/usr/local/sbin/kaskan-backup-target
WRAPPER=/usr/local/libexec/kaskan/backup-receive
UNIT=/etc/systemd/system/kaskan-backup-snapshot

say() { echo "kaskan-backup-target: $*"; }
die() {
	echo "kaskan-backup-target: ошибка: $*" >&2
	exit 1
}
usage() {
	sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

MODE=setup
KEY=""
FROM=""
DIR=/srv/kaskan-backup
USER_NAME=kaskan-backup
KEEP_DAYS=30
MIN_SNAPSHOTS=7
RESTORE_KEY=""
RESTORE_FROM=""

while [ $# -gt 0 ]; do
	case "$1" in
	--snapshot) MODE=snapshot ;;
	--status) MODE=status ;;
	--key | --from | --dir | --user | --keep-days | --min-snapshots | --restore-key | --restore-from)
		[ $# -ge 2 ] || usage 1
		case "$1" in
		--key) KEY=$2 ;;
		--from) FROM=$2 ;;
		--dir) DIR=$2 ;;
		--user) USER_NAME=$2 ;;
		--keep-days) KEEP_DAYS=$2 ;;
		--min-snapshots) MIN_SNAPSHOTS=$2 ;;
		--restore-key) RESTORE_KEY=$2 ;;
		--restore-from) RESTORE_FROM=$2 ;;
		esac
		shift
		;;
	-h | --help) usage 0 ;;
	*) usage 1 ;;
	esac
	shift
done

[ "$(id -u)" = 0 ] || die "нужен root"

# --- общие проверки ---

check_params() {
	[[ $DIR =~ ^/[A-Za-z0-9._/-]+$ ]] && [[ $DIR != *..* ]] || die "--dir: абсолютный путь из латиницы, цифр, . _ - /"
	[[ $USER_NAME =~ ^[a-z_][a-z0-9_-]{0,30}$ ]] || die "--user: имя пользователя Linux"
	[[ $KEEP_DAYS =~ ^[1-9][0-9]{0,3}$ ]] || die "--keep-days: число дней от 1"
	[[ $MIN_SNAPSHOTS =~ ^[1-9][0-9]{0,3}$ ]] || die "--min-snapshots: число от 1"
}

load_conf() {
	[ -f "$CONF" ] || die "нет $CONF: сначала настройте сервер (--key ...)"
	local owner mode
	read -r owner mode <<<"$(stat -c '%u %a' "$CONF")"
	[ "$owner" = 0 ] && [ $((8#$mode & 8#022)) -eq 0 ] || die "$CONF должен принадлежать root без записи для других"
	DIR=$(sed -n 's/^DIR=//p' "$CONF")
	USER_NAME=$(sed -n 's/^USER=//p' "$CONF")
	KEEP_DAYS=$(sed -n 's/^KEEP_DAYS=//p' "$CONF")
	MIN_SNAPSHOTS=$(sed -n 's/^MIN_SNAPSHOTS=//p' "$CONF")
	check_params
}

# открытый ключ: одна строка без опций authorized_keys
pubkey() { # файл или строка -> строка ключа
	local k=$1
	[ -f "$k" ] && k=$(head -n 1 "$k")
	k=$(printf '%s' "$k" | tr -d '\r')
	[[ $k =~ ^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp(256|384|521)|ssh-rsa)\ [A-Za-z0-9+/]+={0,3}(\ [A-Za-z0-9@._:+\ -]{1,100})?$ ]] ||
		die "ключ должен быть одной строкой «тип base64 [комментарий]» без опций"
	printf '%s' "$k"
}

from_opt() { # список адресов -> ',from="..."' или пусто
	[ -n "$1" ] || return 0
	[[ $1 =~ ^[0-9A-Fa-f.:/,*?!a-z-]+$ ]] || die "from: адреса, сети и шаблоны через запятую"
	printf ',from="%s"' "$1"
}

find_rrsync() {
	local p
	for p in /usr/bin/rrsync /usr/local/bin/rrsync; do
		[ -x "$p" ] && {
			echo "$p"
			return
		}
	done
	return 1
}

# --- снимки ---

# файлы, пришедшие от клиента: rsync пишет во временный .имя и переименовывает
# по окончании, поэтому файлы с точкой еще не готовы
arrived() { find "$DIR/incoming" -mindepth 1 -type f ! -name '.*' "$@"; }

do_snapshot() {
	load_conf
	local inc=$DIR/incoming snaps=$DIR/snapshots latest="" f rel need=0 name tmp
	[ -d "$inc" ] && [ -d "$snaps" ] || die "нет $inc или $snaps"
	# 1. новые файлы - во владение root: клиент больше не может их ни
	#    дописать, ни изменить, ни сменить права
	arrived -user "$USER_NAME" -exec chown "root:$USER_NAME" {} + -exec chmod 0640 {} +
	# 2. снимок, если пришло что-то, чего нет в последнем снимке
	latest=$(find "$snaps" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended -regex '.*/[0-9]{8}-[0-9]{6}' -printf '%f\n' | sort | tail -n 1)
	while IFS= read -r -d '' f; do
		rel=${f#"$inc"/}
		if [ -z "$latest" ] || [ ! "$snaps/$latest/$rel" -ef "$f" ]; then
			need=1
			break
		fi
	done < <(arrived -print0)
	if [ "$need" = 1 ]; then
		name=$(date -u +%Y%m%d-%H%M%S)
		tmp="$snaps/.tmp-$name"
		rm -rf "$tmp"
		mkdir -m 0750 "$tmp"
		while IFS= read -r -d '' f; do
			rel=${f#"$inc"/}
			[ "${rel%/*}" = "$rel" ] || mkdir -p "$tmp/${rel%/*}"
			ln "$f" "$tmp/$rel"
		done < <(arrived -print0)
		find "$tmp" -type d -exec chown "root:$USER_NAME" {} + -exec chmod 0750 {} +
		mv "$tmp" "$snaps/$name"
		say "снимок $name"
	fi
	# 3. ротация: старые снимки (кроме последних MIN_SNAPSHOTS) и файлы incoming/,
	#    пришедшие раньше удаляемого снимка
	local cutoff total i=0 s all
	cutoff=$(date -u -d "-$KEEP_DAYS days" +%Y%m%d-%H%M%S)
	mapfile -t all < <(find "$snaps" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended -regex '.*/[0-9]{8}-[0-9]{6}' -printf '%f\n' | sort)
	total=${#all[@]}
	for s in "${all[@]}"; do
		i=$((i + 1))
		[ $((total - i)) -ge "$MIN_SNAPSHOTS" ] || break
		[[ $s < $cutoff ]] || break
		while IFS= read -r -d '' f; do
			rel=${f#"$snaps/$s"/}
			if [ "$inc/$rel" -ef "$f" ]; then rm -f -- "$inc/$rel"; fi
		done < <(find "$snaps/$s" -type f -print0)
		rm -rf -- "${snaps:?}/$s"
		say "удален снимок $s (старше $KEEP_DAYS дн.)"
	done
	# брошенные временные снимки от прерванных запусков
	find "$snaps" -mindepth 1 -maxdepth 1 -type d -name '.tmp-*' -mmin +120 -exec rm -rf {} +
	# 4. не похожее на бэкап панели - в журнал: так видно мусор от взломанной панели. Больше 20
	#    файлов - head закрывает канал раньше find, и под pipefail это не должно ронять ротацию
	arrived -regextype posix-extended ! -regex '.*/kaskan-[0-9]{8}-[0-9]{6}[.]dump[.]sealed' -printf 'kaskan-backup-target: посторонний файл incoming/%P (%s байт)\n' | head -n 20 >&2 || true
}

do_status() {
	load_conf
	local snaps=$DIR/snapshots last
	say "каталог $DIR, пользователь $USER_NAME, хранение $KEEP_DAYS дн., минимум снимков $MIN_SNAPSHOTS"
	say "в incoming: $(arrived | wc -l) файлов, $(du -sh "$DIR/incoming" | cut -f1)"
	say "снимков: $(find "$snaps" -mindepth 1 -maxdepth 1 -type d ! -name '.*' | wc -l), всего на диске $(du -sh "$DIR" | cut -f1)"
	last=$(arrived -name 'kaskan-*.dump.sealed' -printf '%C@ %f\n' | sort -n | tail -n 1)
	if [ -n "$last" ]; then
		say "последний бэкап: ${last#* } пришел $(date -u -d "@${last%% *}" '+%Y-%m-%d %H:%M UTC')"
	else
		say "бэкапов в incoming нет"
	fi
}

# --- настройка ---

do_setup() {
	check_params
	[ -n "$KEY" ] || die "нужен --key: открытый ключ панели (файл .pub или строка)"
	local key rkey="" rrsync cmd from rfrom home
	key=$(pubkey "$KEY")
	[ -z "$RESTORE_KEY" ] || rkey=$(pubkey "$RESTORE_KEY")
	[ "$key" != "$rkey" ] || die "ключ восстановления должен отличаться от ключа панели"
	from=$(from_opt "$FROM")
	rfrom=$(from_opt "$RESTORE_FROM")
	[ -n "$FROM" ] || say "внимание: без --from ключ панели примут с любого адреса"
	command -v rsync >/dev/null || die "нужен rsync 3.2.4+ (пакет rsync)"
	command -v python3 >/dev/null || die "нужен python3: на нем написан rrsync"
	rrsync=$(find_rrsync) || die "нет rrsync: нужен rsync 3.2.4+ (в Debian 12+, Ubuntu 22.04+ он в /usr/bin/rrsync)"
	"$rrsync" -help 2>&1 | grep -q -- '-no-del' || die "$rrsync старый: нужен rsync 3.2.4+ с -wo и -no-del"
	command -v sshd >/dev/null || [ -x /usr/sbin/sshd ] || die "нет sshd"

	# пользователь: вход только по ключу, shell нужен sshd для принудительной команды
	if ! id "$USER_NAME" >/dev/null 2>&1; then
		useradd --system --user-group --home-dir "/var/lib/$USER_NAME" --no-create-home --shell /bin/sh "$USER_NAME"
		say "создан пользователь $USER_NAME"
	fi
	# пароля нет и войти по нему нельзя; "*" не считается блокировкой, вход по ключу работает
	usermod -p '*' "$USER_NAME"
	home=$(getent passwd "$USER_NAME" | cut -d: -f6)
	[ -n "$home" ] && [ "$home" != / ] || die "у $USER_NAME нет домашнего каталога"
	# домашний каталог и authorized_keys принадлежат root: пользователь их не меняет
	install -d -o root -g root -m 0755 "$home" "$home/.ssh"

	install -d -o root -g root -m 0755 "$DIR"
	install -d -o "$USER_NAME" -g "$USER_NAME" -m 0700 "$DIR/incoming"
	install -d -o root -g "$USER_NAME" -m 0750 "$DIR/snapshots"

	if "$rrsync" -help 2>&1 | grep -q -- '-no-overwrite'; then
		cmd="$rrsync -wo -no-del -no-overwrite -munge $DIR/incoming"
		rm -f "$WRAPPER"
	else
		# rrsync без -no-overwrite (rsync 3.2.4-3.3): --ignore-existing вставляется
		# сразу после --server, где его не может «съесть» как значение другая опция
		install -d -o root -g root -m 0755 "$(dirname "$WRAPPER")"
		cat >"$WRAPPER" <<EOF
#!/bin/sh
# Kaskan: прием бэкапов только на дозапись (rrsync без -no-overwrite).
case "\$SSH_ORIGINAL_COMMAND" in
"rsync --server "*) ;;
*)
	echo "kaskan-backup: только загрузка rsync" >&2
	exit 1
	;;
esac
SSH_ORIGINAL_COMMAND="rsync --server --ignore-existing \${SSH_ORIGINAL_COMMAND#rsync --server }"
export SSH_ORIGINAL_COMMAND
exec $rrsync -wo -no-del -munge $DIR/incoming
EOF
		chown root:root "$WRAPPER"
		chmod 0755 "$WRAPPER"
		cmd=$WRAPPER
	fi
	{
		echo "# Kaskan: управляется backup-target-setup.sh, правки вручную перезапишутся"
		echo "restrict${from},command=\"$cmd\" $key"
		[ -z "$rkey" ] || echo "restrict${rfrom},command=\"$rrsync -ro $DIR\" $rkey"
	} >"$home/.ssh/authorized_keys.new"
	chown root:root "$home/.ssh/authorized_keys.new"
	chmod 0644 "$home/.ssh/authorized_keys.new"
	mv -f "$home/.ssh/authorized_keys.new" "$home/.ssh/authorized_keys"

	install -d -o root -g root -m 0755 "$(dirname "$CONF")"
	printf 'DIR=%s\nUSER=%s\nKEEP_DAYS=%s\nMIN_SNAPSHOTS=%s\n' "$DIR" "$USER_NAME" "$KEEP_DAYS" "$MIN_SNAPSHOTS" >"$CONF"
	chown root:root "$CONF"
	chmod 0644 "$CONF"
	local src
	src=$(readlink -f "$0")
	[ "$src" = "$SELF" ] || install -o root -g root -m 0755 "$src" "$SELF"

	if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
		cat >"$UNIT.service" <<EOF
[Unit]
Description=Kaskan: snapshot and rotate offline backups

[Service]
Type=oneshot
ExecStart=$SELF --snapshot
EOF
		cat >"$UNIT.timer" <<EOF
[Unit]
Description=Kaskan: hourly snapshot of offline backups

[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
EOF
		systemctl daemon-reload
		systemctl enable --now kaskan-backup-snapshot.timer >/dev/null
		say "таймер kaskan-backup-snapshot.timer включен (раз в час)"
	else
		echo "7 * * * * root $SELF --snapshot 2>&1 | logger -t kaskan-backup-target" >/etc/cron.d/kaskan-backup-target
		chmod 0644 /etc/cron.d/kaskan-backup-target
		say "снимки - cron раз в час (/etc/cron.d/kaskan-backup-target)"
	fi
	do_snapshot >/dev/null

	say "готово. На хосте панели в .env:"
	echo "  KASKAN_BACKUP_OFFSITE=$USER_NAME@<этот сервер>:"
	echo "  KASKAN_BACKUP_OFFSITE_SSH=\"ssh -p <порт> -i /root/.ssh/kaskan-backup\""
	say "принудительная команда ключа панели: $cmd"
	say "снимки: $DIR/snapshots, хранение $KEEP_DAYS дн., последние $MIN_SNAPSHOTS снимков не удаляются"
	say "держите $DIR на отдельной файловой системе или с квотой: ключ панели может только дописывать, но может забить диск"
}

case $MODE in
setup) do_setup ;;
snapshot) do_snapshot ;;
status) do_status ;;
esac
