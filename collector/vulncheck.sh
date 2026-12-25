#!/bin/sh
# govulncheck по достижимому коду коллектора. Падает на любой уязвимости,
# которой нет в vuln-accepted.txt (там - разобранные случаи без исправления
# у апстрима, с обоснованием).
#
# vulncheck.sh legacy <абсолютный путь к .exe> - legacy-сборка Windows (Go 1.20, legacy.mod): govulncheck
# по бинарнику (сам он на Go 1.20 не запускается), принятые - vuln-accepted-legacy.txt. Бинарник - без
# -ldflags "-s -w": без таблицы символов govulncheck не видит достижимость и выдает все уязвимости пакетов.
set -eu
accepted=vuln-accepted.txt
if [ "${1:-}" = legacy ]; then
	[ -f "${2:-}" ] || { echo "usage: vulncheck.sh legacy /abs/path/kaskan-agent-windows-amd64-legacy.exe" >&2; exit 2; }
	accepted=vuln-accepted-legacy.txt
	set -- -mode=binary "$2"
else
	set -- ./...
fi
cd "$(dirname "$0")"
out=$(mktemp)
bin=$(mktemp -d)
trap 'rm -rf "$out" "$bin"' EXIT
# go install, а не go run: go run заменяет код возврата 3 («найдены уязвимости») на 1
GOBIN="$bin" go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
set +e
"$bin/govulncheck" "$@" >"$out" 2>&1
rc=$?
set -e
cat "$out"
[ "$rc" -eq 0 ] && exit 0
[ "$rc" -eq 3 ] || exit "$rc"
new=0
for id in $(grep -o 'Vulnerability #[0-9]*: GO-[0-9]*-[0-9]*' "$out" | awk '{print $3}'); do
	if grep -q "^$id " "$accepted"; then
		echo "accepted: $id"
	else
		echo "NEW: $id"
		new=1
	fi
done
exit "$new"
