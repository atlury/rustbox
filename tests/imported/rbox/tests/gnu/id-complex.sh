#!/usr/bin/env bash
# GNU Coreutils 9.11 id option, account, NUL, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "id-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=/src/scripts/test-gnu-coreutils.sh
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=$prefix/bin/id
iterations=$(printenv RBOX_GNU_ID_FUZZ_ITERATIONS 2>/dev/null || printf 200)
seed=$(printenv RBOX_GNU_FUZZ_SEED 2>/dev/null || printf 20260823)
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-id.XXXXXX) || exit 2
"$prefix/bin/cp" -a /etc/passwd "$root/passwd.saved"
"$prefix/bin/cp" -a /etc/group "$root/group.saved"
cleanup()
{
    "$prefix/bin/cp" -a "$root/passwd.saved" /etc/passwd
    "$prefix/bin/cp" -a "$root/group.saved" /etc/group
    "$prefix/bin/rm" -rf "$root"
}
trap cleanup EXIT HUP INT TERM
pass=0 fail=0 case_number=0

run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=id "$runner" id "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL id case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,340p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_posix()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=id RBOX_GNU_POSIXLY_CORRECT=1 \
        "$runner" id "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL id case=%d POSIX argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,340p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete option table, abbreviations, clusters, repeats, and errors.
run_case --help
run_case --version
run_case --he
run_case --ver
run_case -a
run_case -u
run_case -g
run_case -G
run_case -n -u
run_case -r -u
run_case -n -r -u
run_case -z -u
run_case -z -g
run_case -z -G
run_case -au
run_case -un
run_case -ur
run_case -urn
run_case -gn
run_case -gr
run_case -grn
run_case -Gn
run_case -Gr
run_case -Grn
run_case -uzz
run_case -uuu
run_case --user
run_case --use
run_case --group
run_case --groups
run_case --name --user
run_case --real --user
run_case --zero --groups
run_case --context
run_case -Z
run_case --unknown
run_case --help=x
run_case --version=x
run_case --user=x
run_case --zero=x
run_case --g
run_case -x
run_case -ug
run_case -uG
run_case -gG
run_case -n
run_case -r
run_case -nr
run_case -z

# Named, numeric, forced-numeric, empty, missing, and multiple users.
run_case root
run_case 0
run_case +0
run_case nobody
run_case 65534
run_case +65534
run_case sshd
run_case -u root
run_case -un root
run_case -g root
run_case -gn root
run_case -G root
run_case -Gn root
run_case -Grn root
run_case -u 0
run_case -u +0
run_case -g 0
run_case -G +0
run_case -un nobody
run_case -gn nobody
run_case -Gn nobody
run_case ''
run_case missing-user
run_case 4294967296
run_case +4294967296
run_case root nobody
run_case missing-user root
run_case root missing-user nobody
run_case -u root nobody
run_case -un root nobody
run_case -g root nobody
run_case -gn root nobody
run_case -G root nobody
run_case -Gn root nobody

# NUL framing for scalar and group-list modes, including multiple records.
run_case -uz root
run_case -unz root
run_case -urz root
run_case -urnz root
run_case -gz root
run_case -gnz root
run_case -grz root
run_case -grnz root
run_case -Gz root
run_case -Gnz root
run_case -Grz root
run_case -Grnz root
run_case -uz root nobody
run_case -unz root nobody
run_case -gz root nobody
run_case -gnz root nobody
run_case -Gz root nobody
run_case -Gnz root nobody
run_case -Grz root nobody
run_case -Grnz root nobody

# GNU permutation, POSIX stopping, --, and dash-prefixed operands.
run_case root -u
run_case -u root
run_case root --name --user
run_case --name --user root
run_case -- root
run_case -- -u
run_posix root -u
run_posix -u root
run_posix root --user
run_posix --user root

# Pinned parse_user_spec boundaries: uid_t maximum is syntactically valid,
# while the next value and u64 overflow retain GNU's ERANGE diagnostic.
run_case 4294967295
run_case +4294967295
run_case 4294967296
run_case +4294967296
run_case 18446744073709551616
run_case +18446744073709551616

# Replace the account database with deterministic entries.  More than ten
# supplementary groups exercises mgetgroups' getgrouplist resize state; the
# repeated 22001 ID and primary-group membership retain GNU's exact ordering.
"$prefix/bin/printf" '%s\n' \
    'root:x:0:0:root:/root:/bin/bash' \
    'alice:x:22000:22000:Alice:/home/alice:/bin/bash' > /etc/passwd
"$prefix/bin/printf" '%s\n' \
    'root:x:0:' 'primary:x:22000:alice' \
    'group01:x:22001:alice' 'group02:x:22002:alice' \
    'group03:x:22003:alice' 'group04:x:22004:alice' \
    'group05:x:22005:alice' 'group06:x:22006:alice' \
    'group07:x:22007:alice' 'group08:x:22008:alice' \
    'group09:x:22009:alice' 'group10:x:22010:alice' \
    'group11:x:22011:alice' 'group12:x:22012:alice' \
    'duplicate:x:22001:alice' > /etc/group
run_case alice
run_case 22000
run_case +22000
run_case -u alice
run_case -un alice
run_case -g alice
run_case -gn alice
run_case -G alice
run_case -Gn alice
run_case -Gr alice
run_case -Grn alice
run_case -Gz alice
run_case -Gnz alice

# close_stdout is part of id.c's observable state, including early help and
# version exits.  Compare the command's status and diagnostic directly.
for argument in current alice help version; do
    argv=()
    case $argument in
        current) ;;
        alice) argv+=(alice) ;;
        help) argv+=(--help) ;;
        version) argv+=(--version) ;;
    esac
    set +e
    LC_ALL=C "$gnu" "${argv[@]}" >/dev/full 2>"$root/g.err"; gs=$?
    LC_ALL=C "$rbox" id "${argv[@]}" >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL id /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# Stable randomized option and operand combinations.
state=$seed
rand_below()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    REPLY=$((state % $1))
}
for ((iteration=1; iteration<=iterations; iteration++)); do
    rand_below 26
    case $REPLY in
        0) run_case -u ;;
        1) run_case -un root ;;
        2) run_case -gr nobody ;;
        3) run_case -Gn root ;;
        4) run_case -Grn nobody ;;
        5) run_case -uz root ;;
        6) run_case -Gz root ;;
        7) run_case -Gnz root nobody ;;
        8) run_case --user --name +0 ;;
        9) run_case --groups --real root ;;
        10) run_case -aurn root ;;
        11) run_case -uuu ;;
        12) run_case -ug ;;
        13) run_case -z ;;
        14) run_case -Z ;;
        15) run_case --g ;;
        16) run_case root missing-user nobody ;;
        17) run_case 0 +0 ;;
        18) run_case -- root -u ;;
        19) run_posix root -u ;;
        20) run_case '' root ;;
        21) run_case 4294967296 ;;
        22) run_case --help ;;
        23) run_case --version ;;
        24) run_case --unknown -u ;;
        *) run_case -gnz root nobody ;;
    esac
done

echo "GNU id complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
