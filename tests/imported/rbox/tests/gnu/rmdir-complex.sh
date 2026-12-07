#!/bin/bash
# GNU Coreutils 9.11 rmdir filesystem tests and seeded argv fuzzing.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
runner=${RBOX_GNU_RUNNER:-/root/rbox/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/rmdir
iterations=${RBOX_GNU_RMDIR_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260824}
root=$(mktemp -d /tmp/rbox-gnu-rmdir.XXXXXX); trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/empty/a/b" "$fixture/plain-empty" "$fixture/nonempty" "$fixture/two" "$fixture/dir"
printf x >"$fixture/nonempty/file"; ln -s plain-empty "$fixture/link"; ln -s missing "$fixture/dangling"
pass=0 fail=0 cases=0
run_case() {
    local environment=$1; shift; cases=$((cases + 1)); local -a env_args=()
    [[ $environment == posix ]] && env_args=(RBOX_GNU_POSIXLY_CORRECT=1)
    if env "${env_args[@]}" RBOX_GNU_ALLOW_HOST_MUTATING=1 RBOX_GNU_RBOX="$rbox" RBOX_GNU_NATIVE=rmdir RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_COMPARE_TREE=1 "$runner" rmdir "$@" >"$root/result" 2>&1; then pass=$((pass + 1))
    else fail=$((fail + 1)); printf 'FAIL rmdir case=%d environment=%s argv=' "$cases" "$environment"; printf ' %q' "$@"; printf '\n'; sed -n '1,260p' "$root/result"; fi
}

run_case default; run_case default --help; run_case default --version
run_case default -p; run_case default -v; run_case default --parents
run_case default --path; run_case default --verbose; run_case default --ignore-fail-on-non-empty
run_case default --p; run_case default --par; run_case default --i; run_case default --v
run_case default --unknown; run_case default -x; run_case default -pv
run_case default --help=x; run_case default --version=x
run_case default --pa=x; run_case default --he=x; run_case default --ignore=x
run_case default plain-empty; run_case default -v plain-empty
run_case default -p empty/a/b; run_case default --parents --verbose empty/a/b
run_case default nonempty; run_case default --ignore-fail-on-non-empty nonempty
run_case default link; run_case default link/; run_case default dangling/; run_case default missing
run_case default ''; run_case default .; run_case default ..; run_case default /; run_case default //
run_case default plain-empty two
run_case default -- plain-empty; run_case default empty/a/b/; run_case default empty/a/b//
run_case default -p empty//a///b//
run_case posix plain-empty --verbose; run_case posix --verbose plain-empty

run_output_failure() {
    local environment=$1; shift
    [[ -c /dev/full ]] || { echo 'rmdir-complex: /dev/full must be a character device' >&2; exit 2; }
    cases=$((cases + 1))
    local case_root=$root/full-$cases
    mkdir -p "$case_root/gnu/empty" "$case_root/rbox/empty" "$case_root/bin"
    ln -s "$gnu" "$case_root/bin/rmdir"
    local -a posix_env=()
    [[ $environment == posix ]] && posix_env=(POSIXLY_CORRECT=1)
    set +e
    (cd "$case_root/gnu" && env -i PATH="$case_root/bin:/usr/bin:/bin" LC_ALL=C TZ=UTC0 \
        "${posix_env[@]}" rmdir "$@" >/dev/full) 2>"$case_root/gnu.err"; gstatus=$?
    (cd "$case_root/rbox" && env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 \
        _RBOX_TEST_NATIVE_COREUTILS=rmdir "${posix_env[@]}" "$rbox" rmdir "$@" >/dev/full) \
        2>"$case_root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$case_root/gnu.err" "$case_root/rbox.err" \
        && diff --no-dereference -r "$case_root/gnu" "$case_root/rbox" >/dev/null; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL rmdir stdout-full case=$cases GNU=$gstatus Rbox=$rstatus argv=$(printf ' %q' "$@")"
        diff -u "$case_root/gnu.err" "$case_root/rbox.err" || true
        diff --no-dereference -r "$case_root/gnu" "$case_root/rbox" || true
    fi
}
run_output_failure default --help
run_output_failure default --version
run_output_failure default -v empty

state=$((seed & 2147483647))
rand_below() { state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state % $1)); }
options=(-p -v -pv -vp -x --parents --path --verbose --ignore-fail-on-non-empty
    --p --par --i --v --help --version --help=x --version=x --unknown --)
operands=(plain-empty empty/a/b empty/a empty nonempty missing dir link '' - --help two)
for ((round=0; round<iterations; round++)); do
    argv=(); rand_below 7; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#options[@]}"; argv+=("${options[$REPLY]}"); done
    rand_below 5; count=$REPLY
    for ((i=0; i<count; i++)); do rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}"); done
    if ((${#argv[@]} > 1 && round % 3 == 0)); then last=${argv[-1]}; unset 'argv[-1]'; argv=("$last" "${argv[@]}"); fi
    if ((round % 2)); then environment=posix; else environment=default; fi
    run_case "$environment" "${argv[@]}"
done
printf 'rmdir complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
