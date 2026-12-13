#!/bin/sh
# Run all numbered GNU 1.4.21 examples in a disposable working directory.
set -eu
export LC_ALL=C
bin=$(realpath "${1:?installed bin directory}")
suite=$(realpath "${2:?GNU m4 source directory}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
ln -s "$bin/m4" m4
export PATH=$tmp:/usr/bin:/bin
test "$(command -v m4)" = "$tmp/m4"
touch Makefile
set -- "$suite"/checks/[0-9][0-9][0-9].*
test "$#" -eq 242
if ! sh "$suite/checks/check-them" -I "$suite/examples" -m m4 "$@" >log; then
    cat log
    exit 1
fi
test "$(grep -c '^Checking ' log)" -eq 242
if grep -E 'No such file:|Skipped checks' log; then
    cat log
    exit 1
fi
grep -x 'All checks successful' log
echo "242 numbered checks passed"
