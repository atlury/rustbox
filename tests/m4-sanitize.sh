#!/bin/sh
# Linux half of tests/m4-instrument.sh. The argument is one build directory.
set -eu
dir=$(realpath "${1:?build directory}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case ${dir##*/} in
  address|memory) set -- -Wl,--whole-archive "$dir/runtime.a" -Wl,--no-whole-archive ;;
  checked) set -- ;;
  *) exit 2 ;;
esac
gcc -no-pie -Wl,--gc-sections -o "$tmp/m4" "$@" "$dir/main.a" -lpthread -ldl -lm -lrt
if test "${dir##*/}" = memory; then
    mv "$tmp/m4" "$tmp/m4-msan"
    cp tests/m4-msan.py "$tmp/m4"
    chmod +x "$tmp/m4"
    touch "$tmp/m4-msan.retries"
fi
python3 tests/m4.py "$tmp" >"$tmp/trace"
if test -n "${M4_TRACE:-}"; then cmp "$tmp/trace" "$M4_TRACE"; fi
python3 tests/m4-interactive.py "$tmp"
sh tests/m4-gnu.sh "$tmp" "${M4_SUITE:?GNU M4 source directory}"
if test "${dir##*/}" = memory; then
    echo "MSan initialization retries: $(wc -l <"$tmp/m4-msan.retries")"
    test ! -e "$tmp/m4-msan.failed"
fi
if test "${dir##*/}" = checked && command -v valgrind >/dev/null; then
    cd "$tmp"
    cat >probe.m4 <<'M4'
define(`item', `<$1>')dnl
divert(2)item(SECOND)
divert(0)patsubst(`abc123', `[0-9]+', `#')
eval(2**10)
esyscmd(`printf child')
M4
    /usr/bin/m4 probe.m4 >expected
    valgrind --error-exitcode=91 --leak-check=full --errors-for-leak-kinds=definite,indirect ./m4 -i <probe.m4 >actual
    cmp expected actual
fi
