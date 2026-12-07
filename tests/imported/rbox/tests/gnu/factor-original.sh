#!/usr/bin/env bash
# Differential transcription of GNU Coreutils 9.11 tests/factor/factor.pl.
# Copyright (C) 1998-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -f /etc/apk/repositories ]] || { echo "factor-original: refusing to run outside the apk.static chroot" >&2; exit 2; }
runner=/src/scripts/test-gnu-coreutils.sh
fixture=$(mktemp -d /tmp/rbox-gnu-factor-original.XXXXXX)
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
pass=0 fail=0
check() {
    if RBOX_GNU_NATIVE=factor RBOX_GNU_STDIN="${stdin:-/dev/null}" "$runner" factor "$@" >"$fixture/log" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL original factor argv='; printf ' %q' "$@"; printf '\n'; cat "$fixture/log"
    fi
}

numbers=(
    9 '  +7' 4294967291 4294967292 4294967293 4294966201 4294966339
    4294966631 4294966457 4294966759 4294966573 4294967101 4294966519
    4294966561 4294966901 4294966691 4294966969 4294967099 4294966271
    4294966789 4294966189 4294967213 4294967071 4294966194 4294966272
    4294966400 4294966464 4294966896 4294966998 465658903 2242724851
    6635692801 17709149503 17754345703 158909489063877810457
    222087527029934481871 12847291069740315094892340035
    340282366920938463463374607431768211456
    115792089237316195423570985008687907853269984665640564039457584007913129639936
    +170141183460469231731687303715884105729
    340282366920938463463374607431768211355
    1701071552237771378853409662551409288273703
    340283387768039226278764997555590506601633891
)
for number in "${numbers[@]}"; do check "$number"; done
check -h 3000; check 3000 --exponents; check a 4; check -- -1

# The upstream NUL regressions rely on readtoken's C-string boundary.
for kind in plain nul suffix second; do
    stdin="$fixture/$kind"
    case $kind in
        plain) printf 3 >"$stdin" ;;
        nul) printf '3\0' >"$stdin" ;;
        suffix) printf '3\0foo' >"$stdin" ;;
        second) printf '3\0foo bar' >"$stdin" ;;
    esac
    check
done
unset stdin

echo "GNU factor original: $pass pass, $fail fail"
((fail == 0))
