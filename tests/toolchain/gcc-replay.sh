#!/bin/bash
# Replay the original generator with an independent GNU Awk outside the build PATH.
set -euo pipefail
export LC_ALL=C
awk=$(realpath "${1:?staged awk}")
gawk=$(realpath "${2:?GNU Awk}")
sorted=$(realpath "${3:?bootstrap/opt-gather.awk}")
filetype=$(realpath "${4:?libbacktrace/filetype.awk}")
shift 4
test "$#" -gt 1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$gawk" -f "$1" "${@:2}" >"$work/reference"
"$awk" -f "$sorted" "${@:2}" >"$work/result"
test -s "$work/reference"
cmp "$work/"{reference,result}
wc -lc <"$work/result"
sha256sum <"$work/result"
for tool in "$awk" "$gawk"; do
    test "$("$tool" -f "$filetype" "$awk")" = elf64
done
