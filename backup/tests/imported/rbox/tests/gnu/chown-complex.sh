#!/usr/bin/env bash
# GNU Coreutils 9.11 chown parser, userspec, traversal, effect, and fuzz suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chown
gnu_stat=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/stat
iterations=${RBOX_GNU_CHOWN_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu && -x $gnu_stat \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-chown.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/d/sub" "$fixture/e" "$fixture/cycle-root/sub"
touch "$fixture/f" "$fixture/g" "$fixture/ref" "$fixture/d/a" \
    "$fixture/d/sub/b" "$fixture/e/outside"
ln -s f "$fixture/s"
ln -s d "$fixture/sd"
ln -s ../e "$fixture/d/to-e"
ln -s nowhere "$fixture/dangling"
ln -s .. "$fixture/cycle-root/sub/cycle"
printf 'space\n' >"$fixture/space name"
"$gnu" 0:0 "$fixture/f"
"$gnu" 1:2 "$fixture/g"
"$gnu" 2:3 "$fixture/ref"

pass=0 fail=0 case_number=0
run_case()
{
    local posix=$1
    shift
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_ALLOW_HOST_MUTATING=1
        RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_NATIVE=chown RBOX_GNU_FIXTURE="$fixture")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" chown "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL chown case=%d posix=%s argv=' "$case_number" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete getopt, userspec, filter, reference, reporting, and traversal surface.
run_case 0
run_case 0 0
run_case 0 --help
run_case 0 --version
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --unknown
run_case 0 -x
run_case 0 --from
run_case 0 --reference
run_case 0 --changes=x 0 f
run_case 0 --quiet=x 0 f
run_case 0 --silent=x 0 f
run_case 0 --recursive=x 0 f
run_case 0 --dereference=x 0 f
run_case 0 --no-dereference=x 0 f
run_case 0 --preserve-root=x 0 f
run_case 0 --verbose=x 0 f
run_case 0 --r=x f
run_case 0 --re=x f
run_case 0 --s=x 0 f
run_case 0 --q=x 0 f
run_case 0 --ch 0 f
run_case 0 --no 0 f
run_case 0 --pres 0 f
run_case 0 --ver
run_case 0 --he
run_case 0 -HLPRcfhv 0 missing
run_case 0 -vc 1:2 f
run_case 0 -cv 1:2 f
run_case 0 -ffv 0 missing
run_case 0 '' f
run_case 0 0 f
run_case 0 +0 f
run_case 0 00 f
run_case 0 +0001 f
run_case 0 1:2 f
run_case 0 01:002 f
run_case 0 +1:+2 f
run_case 0 :2 f
run_case 0 :+2 f
run_case 0 2: f
run_case 0 root f
run_case 0 root:root f
run_case 0 :root f
run_case 0 4294967294 f
run_case 0 4294967295 f
run_case 0 4294967296 f
run_case 0 0:4294967295 f
run_case 0 bad f
run_case 0 bad:0 f
run_case 0 0:bad f
run_case 0 : f
run_case 0 . f
run_case 0 0.0 f
run_case 0 --from=bad 1:2 f
run_case 0 --from=:bad 1:2 f
run_case 0 --from=0:bad 1:2 f
run_case 0 --from=0 1:2 f
run_case 0 --from=:0 1:2 f
run_case 0 --from=0: 1:2 f
run_case 0 --from=: 1:2 f
run_case 0 --from=0.0 1:2 f
run_case 0 --from=4294967295 1:2 f
run_case 0 --reference=missing f
run_case 0 --reference=ref f
run_case 0 --from=0:0 --reference=ref f
run_case 0 -R --dereference 0 d
run_case 0 -RP --dereference 0 d
run_case 0 -RH --dereference 0 d
run_case 0 -RL --dereference 0 d
run_case 0 -R --preserve-root 0 /
run_case 0 --preserve-root 0 f
run_case 0 -Rv 1:2 d
run_case 0 -RHv 1:2 sd
run_case 0 -RLv 1:2 sd
run_case 0 -RPv 1:2 sd
run_case 0 -RL 1:2 cycle-root
run_case 0 -R 1:2 s
run_case 0 -h 1:2 s
run_case 0 --dereference 1:2 s
run_case 0 1:2 dangling
run_case 0 -h 1:2 dangling
run_case 0 -f 0 missing
run_case 0 -v 0 missing
run_case 0 -c 0 missing
run_case 0 0 f missing g
run_case 0 0 f --help
run_case 1 0 f --help
run_case 0 f --version
run_case 1 f --version
run_case 0 -- 0 -x
run_case 0 0:0 'space name'

# Compare status/output plus uid/gid/type/mode effects in independent trees.
run_effect()
{
    local label=$1
    shift
    local effect=$root/effect-$label base
    mkdir -p "$effect/g/d/sub" "$effect/g/e" "$effect/r/d/sub" "$effect/r/e"
    for base in "$effect/g" "$effect/r"; do
        touch "$base/f" "$base/g" "$base/ref" "$base/d/a" \
            "$base/d/sub/b" "$base/e/out"
        ln -s f "$base/s"
        ln -s d "$base/sd"
        ln -s ../e "$base/d/to-e"
        ln -s nowhere "$base/dangling"
        "$gnu" 0:0 "$base/f" "$base/g" "$base/d" "$base/d/a" \
            "$base/d/sub" "$base/d/sub/b" "$base/e" "$base/e/out"
        "$gnu" 2:3 "$base/ref"
    done
    set +e
    (cd "$effect/g" && "$gnu" "$@") >"$effect/g.stdout" 2>"$effect/g.stderr"; local gs=$?
    (cd "$effect/r" && "$rbox" chown "$@") >"$effect/r.stdout" 2>"$effect/r.stderr"; local rs=$?
    set -e
    for base in g r; do
        (cd "$effect/$base" && find . -mindepth 1 -print0 | sort -z \
            | xargs -0 "$gnu_stat" -c '%n|%u|%g|%f|%N') >"$effect/$base.meta"
    done
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$effect/g.stdout" "$effect/r.stdout" \
        && cmp -s "$effect/g.stderr" "$effect/r.stderr" \
        && cmp -s "$effect/g.meta" "$effect/r.meta"; then
        pass=$((pass + 1))
    else
        echo "FAIL chown effect=$label status GNU=$gs Rbox=$rs argv=$*"
        diff -u "$effect/g.stdout" "$effect/r.stdout" || true
        diff -u "$effect/g.stderr" "$effect/r.stderr" || true
        diff -u "$effect/g.meta" "$effect/r.meta" || true
        fail=$((fail + 1))
    fi
}
run_effect owner 1 f
run_effect both 1:2 f
run_effect group :2 f
run_effect empty '' f
run_effect reference --reference=ref f
run_effect from-match --from=0:0 1:2 f
run_effect from-mismatch --from=3:3 1:2 f
run_effect changes -c 1:2 f g
run_effect verbose -v 1:2 f g
run_effect recursive -Rv 1:2 d
run_effect command-link -RHv 1:2 sd
run_effect logical -RLv 1:2 d
run_effect physical -RPv 1:2 sd
run_effect symlink -hv 1:2 s
run_effect dereference --dereference -v 1:2 s
run_effect dangling 1:2 dangling

# GNU 9.11 reads an uninitialized `struct stat` after dereferencing a dangling
# symlink with -v. The safe port deliberately reports no fabricated old IDs.
set +e
(cd "$fixture" && "$rbox" chown -v 1:2 dangling) \
    >"$root/safe-dangling.stdout" 2>"$root/safe-dangling.stderr"
safe_status=$?
set -e
case_number=$((case_number + 1))
if [[ $safe_status == 1 ]] \
    && [[ $(<"$root/safe-dangling.stdout") == "failed to change ownership of 'dangling' to 1:2" ]] \
    && grep -Fqx "chown: cannot dereference 'dangling': No such file or directory" \
        "$root/safe-dangling.stderr"; then
    pass=$((pass + 1))
else
    echo 'FAIL chown safe verbose dangling-symlink regression'
    fail=$((fail + 1))
fi

# Seeded random combinations cover every flag, userspec form, permutation,
# POSIX stopping point, reference/filter interaction, and operand behavior.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
    --recursive --changes --dereference --from --from=0 --from=:0
    --from=0:0 --from=0.0 --no-dereference --no-preserve-root
    --preserve-root --quiet --silent --reference --reference=ref --verbose
    --rec --ch --der --fr=:0 --no-d --no-p --pres --q --s --ref=ref
    --v --r --help --version --help=x --version=x --unknown -x --)
specs=(0 1 2 +0 00 01 +0001 1:2 01:002 +1:+2 :2 :+2 2: root
    root:root :root 4294967295 0:4294967295 bad bad:0 0:bad '' : . 0.0)
# GNU 9.11 reads uninitialized stat fields for `-v` plus a dangling symlink,
# so that nondeterministic oracle-only combination is covered without `-v`
# above and excluded from randomized argv.
operands=(f g ref d s sd missing - '-dash' '--help' 'space name')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 8; option_count=$REPLY
    rand_below 3; spec_count=$REPLY
    rand_below 4; operand_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    for ((i=0; i<spec_count; i++)); do rand_below "${#specs[@]}"; argv+=("${specs[$REPLY]}"); done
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

echo "GNU chown complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
