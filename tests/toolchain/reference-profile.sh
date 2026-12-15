#!/bin/sh
# Run in a Linux reference root with two separate Rustbox installations.
set -eu
export LC_ALL=C PATH=/usr/bin:/bin
test "$#" = 4 || { echo "usage: $0 FULL_BIN COMPACT_BIN TEST_BIN GAWK_SOURCE" >&2; exit 2; }
tests=$(dirname "$0")/..
export GAWK_SOURCE="$4"
awk="$GAWK_SOURCE/gawk"
grep=$(command -v grep)
uname -mr
for tool in find diff patch "$awk" "$grep"; do
    "$tool" --version | head -1
done
"$awk" --version | "$grep" -q '^GNU Awk 5\.4\.1,' || {
    echo "use GNU Awk 5.4.1 for the oversized shift checks" >&2
    exit 2
}
"$grep" --version | "$grep" -q 'GNU grep'
test -x "$1/objdump" && test ! -e "$2/objdump" || {
    echo "expected full then compact installation" >&2
    exit 2
}
for bin in "$1" "$2"; do
    echo "BEGIN $bin"
    test ! "$bin/awk" -ef "$awk"
    test ! "$bin/grep" -ef "$grep"
    python3 "$tests/build-tools.py" "$bin"
    python3 "$tests/kernel-diff.py" "$bin"
    sh "$tests/toolchain/bootstrap-profile.sh" "$bin"
    "$3/awk-test" "$bin/awk" "$awk"
    "$3/grep-test" "$bin/grep" "$grep"
    echo "PASS $bin"
done
