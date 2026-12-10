#!/usr/bin/env bash
# GNU Coreutils 9.11 chgrp parser, ownership, traversal, and effect suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

repo=$(cd "$(dirname "$0")/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/chgrp
gnu_stat=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/stat
iterations=${RBOX_GNU_CHGRP_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[[ -x $runner && -x $rbox && -x $gnu && -x $gnu_stat \
    && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-chgrp.XXXXXX) || exit 2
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
"$gnu" 2 "$fixture/ref"
"$gnu" 3 "$fixture/g"

pass=0 fail=0 case_number=0
run_case()
{
    local posix=$1
    shift
    case_number=$((case_number + 1))
    local -a environment=(env RBOX_GNU_ALLOW_HOST_MUTATING=1
        RBOX_GNU_COMPARE_TREE=1 RBOX_GNU_NATIVE=chgrp RBOX_GNU_FIXTURE="$fixture")
    [[ $posix == 1 ]] && environment+=(RBOX_GNU_POSIXLY_CORRECT=1)
    if "${environment[@]}" "$runner" chgrp "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL chgrp case=%d posix=%s argv=' "$case_number" "$posix"
        printf ' %q' "$@"
        printf '\n'
        sed -n '1,180p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete getopt, userspec, filtering, diagnostic, and traversal surface.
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
run_case 0 -vc 1 f
run_case 0 -cv 1 f
run_case 0 -ffv 0 missing
run_case 0 bad f
run_case 0 +0 f
run_case 0 00 f
run_case 0 01 f
run_case 0 +0001 f
run_case 0 4294967294 f
run_case 0 4294967295 f
run_case 0 4294967296 f
run_case 0 '' f
run_case 0 --from=bad 1 f
run_case 0 --from=:bad 1 f
run_case 0 --from=0:bad 1 f
run_case 0 --from=0 1 f
run_case 0 --from=:0 1 f
run_case 0 --from=0: 1 f
run_case 0 --from=: 1 f
run_case 0 --from=0.0 1 f
run_case 0 --from=4294967295 1 f
run_case 0 --from=:4294967295 1 f
run_case 0 --reference=missing f
run_case 0 --reference=ref g
run_case 0 --from=:0 --reference=ref f
run_case 0 -R --dereference 0 d
run_case 0 -R -P --dereference 0 d
run_case 0 -R -H -h 0 d
run_case 0 -R -L -h 0 d
run_case 0 -R --preserve-root 0 /
run_case 0 --preserve-root 0 f
run_case 0 -R -v 1 d
run_case 0 -RH -v 1 sd
run_case 0 -RL -v 1 sd
run_case 0 -RP -v 1 sd
run_case 0 -RL 1 cycle-root
run_case 0 -R 1 s
run_case 0 -h 1 s
run_case 0 --dereference 1 s
run_case 0 0 dangling
run_case 0 -h 1 dangling
run_case 0 -f 0 missing
run_case 0 -v 0 missing
run_case 0 -c 0 missing
run_case 0 0 f missing g
run_case 0 0 f --help
run_case 1 0 f --help
run_case 0 f --version
run_case 1 f --version
run_case 0 -- 0 -x
run_case 0 0 'space name'

# Compare status/output plus uid/gid/type/mode effects in independent trees.
run_effect()
{
    local label=$1 command=$2
    local effect=$root/effect-$label
    mkdir -p "$effect/g/d/sub" "$effect/r/d/sub" "$effect/bin"
    ln -s "$gnu" "$effect/bin/chgrp"
    local base
    for base in "$effect/g" "$effect/r"; do
        touch "$base/f" "$base/g" "$base/ref" "$base/d/a" "$base/d/sub/b"
        ln -s f "$base/s"
        ln -s d "$base/sd"
        "$gnu" 2 "$base/ref"
        "$gnu" 3 "$base/g"
    done
    set +e
    (cd "$effect/g" && env -i PATH="$effect/bin:/usr/bin:/bin" LC_ALL=C \
        /bin/sh -c "$command") >"$effect/g.stdout" 2>"$effect/g.stderr"; local gs=$?
    (cd "$effect/r" && env -i RBOX="$rbox" PATH=/usr/bin:/bin LC_ALL=C \
        /bin/sh -c "${command//chgrp/\"\$RBOX\" chgrp}") \
        >"$effect/r.stdout" 2>"$effect/r.stderr"; local rs=$?
    set -e
    for base in g r; do
        (cd "$effect/$base" && find . -mindepth 1 -print0 | sort -z \
            | xargs -0 "$gnu_stat" -c '%n|%u|%g|%f') >"$effect/$base.meta"
    done
    case_number=$((case_number + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$effect/g.stdout" "$effect/r.stdout" \
        && cmp -s "$effect/g.stderr" "$effect/r.stderr" \
        && cmp -s "$effect/g.meta" "$effect/r.meta"; then
        pass=$((pass + 1))
    else
        echo "FAIL chgrp effect=$label status GNU=$gs Rbox=$rs"
        diff -u "$effect/g.stdout" "$effect/r.stdout" || true
        diff -u "$effect/g.stderr" "$effect/r.stderr" || true
        diff -u "$effect/g.meta" "$effect/r.meta" || true
        fail=$((fail + 1))
    fi
}
run_effect full 'chgrp 1 f'
run_effect empty 'chgrp "" f'
run_effect from-match 'chgrp --from=:0 1 f'
run_effect from-mismatch 'chgrp --from=:3 1 f'
run_effect reference 'chgrp --reference=ref f'
run_effect changes 'chgrp -c 1 f g'
run_effect verbose 'chgrp -v 1 f g'
run_effect recursive 'chgrp -R 1 d'
run_effect command-link 'chgrp -RH 1 sd'
run_effect logical 'chgrp -RL 1 d'
run_effect physical 'chgrp -RP 1 sd'
run_effect symlink 'chgrp -h 1 s'

# GNU 9.11 reads an uninitialized `struct stat` after dereferencing a dangling
# symlink with -v. The safe port deliberately reports no fabricated old gid.
set +e
(cd "$fixture" && "$rbox" chgrp -v 1 dangling) \
    >"$root/safe-dangling.stdout" 2>"$root/safe-dangling.stderr"
safe_status=$?
set -e
case_number=$((case_number + 1))
if [[ $safe_status == 1 ]] \
    && [[ $(<"$root/safe-dangling.stdout") == "failed to change group of 'dangling' to 1" ]] \
    && grep -Fqx "chgrp: cannot dereference 'dangling': No such file or directory" \
        "$root/safe-dangling.stderr"; then
    pass=$((pass + 1))
else
    echo 'FAIL chgrp safe verbose dangling-symlink regression'
    fail=$((fail + 1))
fi

# Seeded random option/argument/operand interactions. Dangling plus -v is
# excluded because the pinned GNU oracle prints an uninitialized gid there.
state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
options=(-H -L -P -R -c -f -h -v -RH -RL -RP -Rv -vc -cv -fh
    --recursive --changes --dereference --from --from=0 --from=:0
    --from=0:0 --from=0.0 --no-dereference --no-preserve-root
    --preserve-root --quiet --silent --reference --reference=ref --verbose
    --rec --ch --der --fr=:0 --no-d --no-p --pres --q --s --ref=ref
    --v --r --help --version --help=x --version=x --unknown -x --)
operands=(0 1 2 +0 00 01 4294967295 bad '' f g ref d s sd missing -
    '-dash' '--help' 'space name')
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

echo "GNU chgrp complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
((fail == 0))
