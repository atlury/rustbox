#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 tsort comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/tsort
[[ -x $rbox && -x $gnu ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-tsort-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 case_number=0

compare()
{
    local label=$1 input=$2
    shift 2
    case_number=$((case_number + 1))
    local gs=0 rs=0
    timeout 30 "$gnu" "$@" <"$input" >"$root/go" 2>"$root/ge" || gs=$?
    timeout 30 env _RBOX_TEST_NATIVE_COREUTILS=tsort "$rbox" tsort "$@" \
        <"$input" >"$root/ro" 2>"$root/re" || rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" \
        && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tsort adversarial case=%d label=%s GNU=%d Rbox=%d argv=' \
            "$case_number" "$label" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
    fi
}

printf '%08191d b\n' 0 | tr 0 a >"$root/boundary-before"
printf '%08192d b\n' 0 | tr 0 a >"$root/boundary-at"
printf '%08193d b\n' 0 | tr 0 a >"$root/boundary-after"
compare boundary-before "$root/boundary-before"
compare boundary-at "$root/boundary-at"
compare boundary-after "$root/boundary-after"

printf '%0131072d z\n' 0 | tr 0 x >"$root/long-token"
compare long-token "$root/long-token"

: >"$root/forward-chain"
: >"$root/reverse-chain"
for ((index=0; index<10000; index++)); do
    printf 'n%05d n%05d\n' "$index" "$((index + 1))" >>"$root/forward-chain"
    printf 'n%05d n%05d\n' "$((10000 - index))" "$((9999 - index))" >>"$root/reverse-chain"
done
compare forward-chain "$root/forward-chain"
compare reverse-chain "$root/reverse-chain"

: >"$root/independent"
for ((index=9999; index>=0; index--)); do printf 'i%05d i%05d\n' "$index" "$index"; done \
    >"$root/independent"
compare independent "$root/independent"

: >"$root/duplicates"
for ((index=0; index<100000; index++)); do printf 'a b\n'; done >"$root/duplicates"
compare duplicate-edges "$root/duplicates"

: >"$root/dense"
for ((left=0; left<256; left++)); do
    for ((right=left+1; right<256; right++)); do
        printf 'd%03d d%03d\n' "$left" "$right"
    done
done >"$root/dense"
compare dense-dag "$root/dense"

: >"$root/large-cycle"
for ((index=0; index<2000; index++)); do
    printf 'c%04d c%04d\n' "$index" "$(((index + 1) % 2000))"
done >"$root/large-cycle"
compare large-cycle "$root/large-cycle"

: >"$root/disjoint-cycles"
for ((base=0; base<1000; base+=2)); do
    printf 'x%04d x%04d\nx%04d x%04d\n' "$base" "$((base + 1))" "$((base + 1))" "$base"
done >"$root/disjoint-cycles"
compare disjoint-cycles "$root/disjoint-cycles"

printf 'a\0left b\nb\0right c\n' >"$root/nul-alias"
compare nul-alias "$root/nul-alias"
printf 'a\rb c\rd\na\vb c\vd\na\fb c\fd\n' >"$root/non-delimiters"
compare non-delimiters "$root/non-delimiters"

: >"$root/all-bytes"
for ((byte=1; byte<256; byte++)); do
    printf -v octal '%03o' "$byte"
    printf "%b x%03d\n" "\\$octal" "$byte"
done >"$root/all-bytes"
compare all-nonzero-bytes "$root/all-bytes"

printf 'a b c\n' >"$root/odd"
compare odd-after-large-suite "$root/odd" -www

printf 'GNU tsort adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
