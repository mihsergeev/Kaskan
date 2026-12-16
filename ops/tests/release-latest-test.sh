#!/bin/sh
# ops/release-latest.sh: latest moves only to the highest stable vX.Y.Z.
#     sh ops/tests/release-latest-test.sh
set -eu
cd "$(dirname "$0")/../.."
fail=0
tags() { for t in "$@"; do printf '0000000000000000000000000000000000000000\trefs/tags/%s\n' "$t"; done; }
check() { # check <want> <tag> <tags...>
	want=$1 tag=$2
	shift 2
	got=$(tags "$@" | sh ops/release-latest.sh "$tag" 2>/dev/null) || got=error
	if [ "$got" != "$want" ]; then
		echo "FAIL: $tag among [$*]: want $want, got $got" >&2
		fail=1
	fi
}
check true v1.0.0 v1.0.0
check true v1.10.0 v1.9.9 v1.10.0 v1.2.0
check false v1.9.9 v1.9.9 v1.10.0
check false v1.0.1 v1.0.1 v1.1.0
check false v2.0.0-rc1 v1.0.0 v2.0.0-rc1
check true v1.0.0 v1.0.0 v2.0.0-rc1
check false v01.0.0 v01.0.0
check error v1.0.2 v1.0.0 v1.0.1
check error v9.9.9 vx/refs/tags/v9.9.9 v9.9.9x v1.0.0
[ "$fail" = 0 ] && echo "release-latest: ok"
exit "$fail"
