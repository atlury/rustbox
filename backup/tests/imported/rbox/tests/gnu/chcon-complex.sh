#!/usr/bin/env bash
# GNU Coreutils 9.11 chcon parser, xattr, traversal, and effect suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "chcon-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chcon
iterations=${RBOX_GNU_CHCON_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-chcon.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/d/sub" "$fixture/empty-dir"
touch "$fixture/f" "$fixture/g" "$fixture/ref" "$fixture/d/a" "$fixture/d/sub/b"
ln -s f "$fixture/symlink-f"
ln -s d "$fixture/symlink-d"
ln -s missing "$fixture/dangling"
printf 'text\n' >"$fixture/space name"

pass=0 fail=0 case_number=0
run_case()
{
    local posix=$1
    shift
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_FIXTURE="$fixture")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" chcon "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL chcon case=%d posix=%s argv=' "$case_number" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete getopt grammar, abbreviations, arity, permutation, and conflicts.
run_case 0
run_case 0 CONTEXT
run_case 0 --help
run_case 0 --version
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --unknown
run_case 0 -x
run_case 0 -f CONTEXT f
run_case 0 -u
run_case 0 -r
run_case 0 -t
run_case 0 -l
run_case 0 --user
run_case 0 --role
run_case 0 --type
run_case 0 --range
run_case 0 --reference
run_case 0 --recursive=x CONTEXT f
run_case 0 --dereference=x CONTEXT f
run_case 0 --no-dereference=x CONTEXT f
run_case 0 --preserve-root=x CONTEXT f
run_case 0 --verbose=x CONTEXT f
run_case 0 --r=x f
run_case 0 --re=x f
run_case 0 --no=x f
run_case 0 --pres=x f
run_case 0 --ver
run_case 0 --he
run_case 0 -HLPRhv CONTEXT missing
run_case 0 -uuser -rrole -ttype -lrange f
run_case 0 -ur CONTEXT f
run_case 0 --user=user --role=role --type=type --range=range f
run_case 0 --reference=missing f
run_case 0 --reference=f
run_case 0 --reference=f --user=user g
run_case 0 -R --dereference CONTEXT f
run_case 0 -R -P --dereference CONTEXT f
run_case 0 -R -H -h CONTEXT f
run_case 0 -R -L --no-dereference CONTEXT f
run_case 0 -R --preserve-root CONTEXT /
run_case 0 -R --no-preserve-root CONTEXT missing
run_case 0 --preserve-root CONTEXT f
run_case 0 CONTEXT missing
run_case 0 CONTEXT f missing g
run_case 0 -v CONTEXT f
run_case 0 -R -v CONTEXT d
run_case 0 -R -P -v CONTEXT symlink-d
run_case 0 -R -H -v CONTEXT symlink-d
run_case 0 -R -L -v CONTEXT symlink-d
run_case 0 -h CONTEXT symlink-f
run_case 0 --dereference CONTEXT symlink-f
run_case 0 CONTEXT dangling
run_case 0 -- CONTEXT -x
run_case 0 CONTEXT f --help
run_case 1 CONTEXT f --help
run_case 0 f --version
run_case 1 f --version
run_case 0 '' f
run_case 0 CONTEXT ''
run_case 0 CONTEXT 'space name'

# Compare raw security.selinux values, including GNU's terminating NUL.
run_effect()
{
    local label=$1 command=$2
    local effect=$root/effect-$label
    mkdir -p "$effect/g/d/sub" "$effect/r/d/sub" "$effect/bin"
    ln -s "$gnu" "$effect/bin/chcon"
    for base in "$effect/g" "$effect/r"; do
        touch "$base/f" "$base/g" "$base/ref" "$base/d/a" "$base/d/sub/b"
        ln -s f "$base/symlink-f"
        "$gnu" old_u:old_r:old_t:old_l \
            "$base/f" "$base/g" "$base/ref" "$base/d/a" "$base/d/sub/b"
    done
    set +e
    (cd "$effect/g" && env -i PATH="$effect/bin:/usr/bin:/bin" LC_ALL=C /bin/sh -c "$command") \
        >"$effect/g.stdout" 2>"$effect/g.stderr"; local gs=$?
    (cd "$effect/r" && env -i RBOX="$rbox" PATH=/usr/bin:/bin LC_ALL=C /bin/sh -c \
        "${command//chcon/\"\$RBOX\" chcon}") \
        >"$effect/r.stdout" 2>"$effect/r.stderr"; local rs=$?
    set -e
    dump_contexts()
    {
        local base=$1 path
        cd "$base"
        for path in f g ref d d/a d/sub d/sub/b; do
            printf '%s ' "$path"
            if "$rbox" getfattr --only-values -n security.selinux "$path" \
                >"$root/value" 2>/dev/null; then
                od -An -tx1 "$root/value" | tr -d ' \n'
            else
                printf '-'
            fi
            printf '\n'
        done
    }
    dump_contexts "$effect/g" >"$effect/g.xattrs"
    dump_contexts "$effect/r" >"$effect/r.xattrs"
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$effect/g.stdout" "$effect/r.stdout" \
        && cmp -s "$effect/g.stderr" "$effect/r.stderr" \
        && cmp -s "$effect/g.xattrs" "$effect/r.xattrs"; then
        pass=$((pass + 1))
    else
        echo "FAIL chcon effect=$label status GNU=$gs Rbox=$rs"
        diff -u "$effect/g.stdout" "$effect/r.stdout" || true
        diff -u "$effect/g.stderr" "$effect/r.stderr" || true
        diff -u "$effect/g.xattrs" "$effect/r.xattrs" || true
        fail=$((fail + 1))
    fi
}
run_effect full 'chcon new_u:new_r:new_t:new_l f'
run_effect components 'chcon -u user_u -r role_r -t type_t -l s0 f'
run_effect repeated-components 'chcon -u first -usecond -r first -rsecond f'
run_effect reference 'chcon --reference=ref g'
run_effect recursive 'chcon -R new_u:new_r:new_t:new_l d'
run_effect recursive-verbose 'chcon -Rv new_u:new_r:new_t:new_l d'
run_effect unchanged-partial 'chcon -u old_u f'
run_effect mixed 'chcon -u user_u f missing g'

# Operand-aware seeded random flag, argument, traversal, and context behavior.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-H -L -P -R -h -v -RH -RL -RP -Rv -u -uuser -r -rrole -t -ttype
    -l -lrange --recursive --dereference --no-dereference --no-preserve-root
    --preserve-root --reference --reference=ref --user --user=user --role
    --role=role --type --type=type --range --range=range --verbose --rec
    --ref=ref --u=user --r --help --version --help=x --version=x --unknown -x --)
operands=(CONTEXT old_u:old_r:old_t:old_l f g ref d symlink-f symlink-d
    dangling missing '' '-dash' '--help' 'space name')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    rand_below 5; operand_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    for ((i=0; i<operand_count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    rand_below 2
    if ((REPLY == 1 && ${#argv[@]} > 1)); then
        for ((i=${#argv[@]}-1; i>0; i--)); do
            rand_below $((i + 1)); j=$REPLY
            tmp=${argv[$i]}; argv[$i]=${argv[$j]}; argv[$j]=$tmp
        done
    fi
    rand_below 5; posix=$((REPLY == 0 ? 1 : 0))
    run_case "$posix" "${argv[@]}"
done

echo "GNU chcon complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
