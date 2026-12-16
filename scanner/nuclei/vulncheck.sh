#!/bin/sh
# govulncheck по достижимому коду Nuclei, который собирает scanner/Dockerfile: исходники тега
# (тот же архив и SHA-256, что в Dockerfile) с go.mod и go.sum из этого каталога. Падает на
# любой уязвимости, которой нет в vuln-accepted.txt (там - разобранные случаи без исправления
# у апстрима, с обоснованием). Запуск - в образе GO_IMAGE из scanner/Dockerfile, с сетью:
#
#   sh scanner/nuclei/vulncheck.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dockerfile="$here/../Dockerfile"
arg() { sed -n "s/^ARG $1=//p" "$dockerfile" | head -n 1; }
version=$(arg NUCLEI_VERSION)
sum=$(arg NUCLEI_SRC_SHA256)
[ -n "$version" ] && [ -n "$sum" ] || {
	echo "нет NUCLEI_VERSION или NUCLEI_SRC_SHA256 в $dockerfile" >&2
	exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
wget -q -T 60 -O "$work/src.tar.gz" \
	"https://github.com/projectdiscovery/nuclei/archive/refs/tags/v${version}.tar.gz"
echo "$sum  $work/src.tar.gz" | sha256sum -c -
mkdir "$work/src"
tar -xzf "$work/src.tar.gz" -C "$work/src" --strip-components=1
cp "$here/go.mod" "$here/go.sum" "$work/src/"
export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
# go install, а не go run: go run заменяет код возврата 3 («найдены уязвимости») на 1
GOBIN="$work/bin" go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
cd "$work/src"
go mod download
go mod verify
set +e
"$work/bin/govulncheck" ./cmd/nuclei >"$work/out" 2>&1
rc=$?
set -e
cat "$work/out"
[ "$rc" -eq 0 ] && exit 0
[ "$rc" -eq 3 ] || exit "$rc"
new=0
for id in $(grep -o 'Vulnerability #[0-9]*: GO-[0-9]*-[0-9]*' "$work/out" | awk '{print $3}'); do
	if grep -q "^$id " "$here/vuln-accepted.txt" 2>/dev/null; then
		echo "accepted: $id"
	else
		echo "NEW: $id"
		new=1
	fi
done
exit "$new"
