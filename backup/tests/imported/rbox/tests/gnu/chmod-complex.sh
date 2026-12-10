#!/usr/bin/env bash
# GNU Coreutils 9.11 chmod parser, mode, traversal, effect, and fuzz suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chmod
gnu_stat=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/stat
iterations=${RBOX_GNU_CHMOD_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu && -x $gnu_stat \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-chmod.XXXXXX) || exit 2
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
"$gnu" 0640 "$fixture/f"
"$gnu" 0751 "$fixture/g"
"$gnu" 2750 "$fixture/ref"

pass=0 fail=0 case_number=0
run_case()
{
    local posix=$1
    shift
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_ALLOW_HOST_MUTATING=1
        RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_NATIVE=chmod RBOX_GNU_FIXTURE="$fixture")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" chmod "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL chmod case=%d posix=%s argv=' "$case_number" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete getopt, mode grammar, reporting, reference, and traversal surface.
run_case 0
run_case 0 0
run_case 0 --help
run_case 0 --version
run_case 0 --help=x
run_case 0 --version=x
run_case 0 --unknown
run_case 0 -Z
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
run_case 0 -vc 0755 f
run_case 0 -cv 0755 f
run_case 0 -ffv 0 missing
# Final -P controls traversal, but default top-level following still applies
# through sd using the symlink's FTS metadata rather than d's current mode.
run_case 0 -H -P -c 644 f d sd
run_case 0 0 f
run_case 0 00 f
run_case 0 0000 f
run_case 0 0755 f
run_case 0 7777 f
run_case 0 00755 f
run_case 0 07777 f
run_case 0 10000 f
run_case 0 08 f
run_case 0 '' f
run_case 0 u+x f
run_case 0 ug+rw f
run_case 0 a=rwX f
run_case 0 u+r-w+x f
run_case 0 g=u f
run_case 0 o=g f
run_case 0 u=o f
run_case 0 a+X f
run_case 0 u+s,g+s,o+t f
run_case 0 u-s,g-s,o-t f
run_case 0 =755 f
run_case 0 +111 f
run_case 0 -022 f
run_case 0 u+7 f
run_case 0 u+q f
run_case 0 u+ f
run_case 0 u f
run_case 0 a+r,,g+w f
run_case 0 ,a+r f
run_case 0 a+r, f
run_case 0 -w f
run_case 0 -r f
run_case 0 -wx f
run_case 0 -s,-rwx f
run_case 0 -- -r f
run_case 0 -- --r f
run_case 0 --reference=missing f
run_case 0 --reference=ref f
run_case 0 0755 --reference=ref f
run_case 0 -w --reference=ref f
run_case 0 -R --dereference 0 d
run_case 0 -RP --dereference 0 d
run_case 0 -RH --dereference 0 d
run_case 0 -RL --dereference 0 d
run_case 0 -R --preserve-root 0 /
run_case 0 --preserve-root 0 f
run_case 0 -Rv 0700 d
run_case 0 -RHv 0701 sd
run_case 0 -RLv 0702 sd
run_case 0 -RPv 0703 sd
run_case 0 -RL 0704 cycle-root
run_case 0 -R 0705 s
run_case 0 -h 0600 s
run_case 0 --dereference 0601 s
run_case 0 0602 dangling
run_case 0 -h 0603 dangling
run_case 0 -f 0 missing
run_case 0 -v 0 missing
run_case 0 -c 0 missing
run_case 0 0 f missing g
run_case 0 0 f --help
run_case 1 0 f --help
run_case 0 f --version
run_case 1 f --version
run_case 0 -- 0 -Z
run_case 0 0644 'space name'

# Compare status/output and all mode/type/link effects in independent trees.
run_effect()
{
    local label=$1 initial=$2 mask=$3
    shift 3
    local effect=$root/effect-$label base
    mkdir -p "$effect/g/d/sub" "$effect/g/e" "$effect/r/d/sub" "$effect/r/e"
    for base in "$effect/g" "$effect/r"; do
        touch "$base/f" "$base/g" "$base/ref" "$base/d/a" \
            "$base/d/sub/b" "$base/e/out"
        ln -s f "$base/s"
        ln -s d "$base/sd"
        ln -s ../e "$base/d/to-e"
        ln -s nowhere "$base/dangling"
        "$gnu" "$initial" "$base/f" "$base/g" "$base/d/a" \
            "$base/d/sub/b" "$base/e/out"
        "$gnu" 0755 "$base/d" "$base/d/sub" "$base/e"
        "$gnu" 2750 "$base/ref"
    done
    set +e
    (cd "$effect/g" && umask "$mask" && "$gnu" "$@") \
        >"$effect/g.stdout" 2>"$effect/g.stderr"; local gs=$?
    (cd "$effect/r" && umask "$mask" && "$rbox" chmod "$@") \
        >"$effect/r.stdout" 2>"$effect/r.stderr"; local rs=$?
    set -e
    for base in g r; do
        (cd "$effect/$base" && find . -mindepth 1 -print0 | sort -z \
            | xargs -0 "$gnu_stat" -c '%n|%a|%f|%N') >"$effect/$base.meta"
    done
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$effect/g.stdout" "$effect/r.stdout" \
        && cmp -s "$effect/g.stderr" "$effect/r.stderr" \
        && cmp -s "$effect/g.meta" "$effect/r.meta"; then
        pass=$((pass + 1))
    else
        echo "FAIL chmod effect=$label status GNU=$gs Rbox=$rs argv=$*"
        diff -u "$effect/g.stdout" "$effect/r.stdout" || true
        diff -u "$effect/g.stderr" "$effect/r.stderr" || true
        diff -u "$effect/g.meta" "$effect/r.meta" || true
        fail=$((fail + 1))
    fi
}
run_effect numeric 0644 022 0755 f
run_effect numeric-special 07777 022 0755 f
run_effect numeric-five 07777 022 00755 f
run_effect equals-octal 0644 022 =755 f
run_effect plus-octal 0644 022 +111 f
run_effect minus-octal 0777 022 -022 f
run_effect user-plus 0644 022 u+x f
run_effect copy-user 0640 022 g=u f
run_effect copy-group 0751 022 o=g f
run_effect copy-other 0123 022 u=o f
run_effect conditional-file-no-x 0644 022 a+X f
run_effect conditional-file-x 0641 022 a+X f
run_effect conditional-directory 0644 022 a+X d
run_effect omitted-who 0644 022 +x f
run_effect omitted-who-mask 0644 011 +x f
run_effect equals-mask 0777 077 =rw f
run_effect chained 0644 022 u+r-w+x f
run_effect special-add 0755 022 u+s,g+s,o+t f
run_effect special-remove 07777 022 u-s,g-s,o-t f
run_effect verbose 0644 022 -v 0755 f g
run_effect changes-retain 0644 022 -c 0644 f
run_effect changes-change 0644 022 -c 0755 f
run_effect reference 0644 022 -v --reference=ref f
run_effect recursive 0644 022 -Rv 0700 d
run_effect default-link 0644 022 -Rv 0711 sd
run_effect physical-link 0644 022 -RPv 0712 sd
run_effect command-link 0644 022 -RHv 0713 sd
run_effect logical 0644 022 -RLv 0714 d
run_effect h-link 0644 022 -hv 0600 s
run_effect dereference-link 0644 022 --dereference -v 0601 s
run_effect dangling 0644 022 -v 0600 dangling
run_effect h-dangling 0644 022 -hv 0600 dangling
run_effect h-dereference 0644 022 -RH --dereference -v 0701 d
run_effect l-dereference 0644 022 -RL --dereference -v 0702 d

# Seeded random combinations cover every short and long flag, abbreviations,
# option permutation, POSIX stopping, mode grammar, and operand behavior.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
    --recursive --changes --dereference --no-dereference --no-preserve-root
    --preserve-root --quiet --silent --reference --reference=ref --verbose
    --rec --ch --der --no-d --no-p --pres --q --s --ref=ref --v --r
    --help --version --help=x --version=x --unknown -Z --)
modes=(0 00 0644 0755 7777 00755 10000 08 '' u+x ug+rw a=rwX
    u+r-w+x g=u o=g u=o a+X u+s,g+s,o+t u-s,g-s,o-t =755 +111
    -022 -w -r -wx u+7 u+q u+ a+r,,g+w)
operands=(f g ref d s sd dangling missing - '-dash' '--help' 'space name')
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; option_count=$REPLY
    rand_below 3; mode_count=$REPLY
    rand_below 4; operand_count=$REPLY
    for ((i=0; i<option_count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    for ((i=0; i<mode_count; i++)); do rand_below "${#modes[@]}"; argv+=("${modes[$REPLY]}"); done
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

echo "GNU chmod complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
