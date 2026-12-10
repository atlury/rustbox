#!/bin/bash
# GNU Coreutils 9.11 stat full option grammar, format language, and seeded argv fuzz.
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
[[ -e /proc/self/status ]] || { echo "stat-complex: procfs must be mounted" >&2; exit 2; }

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=$gnu_prefix/bin/stat
seed=${RBOX_GNU_SEED:-20260824}
iterations=${RBOX_GNU_FUZZ_CASES:-1000}
format_iterations=${RBOX_GNU_STAT_FORMAT_FUZZ_ITERATIONS:-1000}
root=$(mktemp -d /tmp/rbox-gnu-stat-complex.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir "$fixture" "$fixture/dir" "$fixture/dir/sub"
printf '0123456789abcdefghijklmnopqrstuvwxyz\n' >"$fixture/file"
: >"$fixture/empty"
: >"$fixture/pre-epoch"
ln -s file "$fixture/link"
ln -s ../file "$fixture/dir/link-up"
chmod 6754 "$fixture/file"
"$gnu_prefix/bin/touch" -d '1969-12-31 23:59:59.123456789 UTC' "$fixture/pre-epoch"

pass=0 fail=0 case_number=0
run_case() {
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=stat RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_FIXTURE="$fixture" RBOX_GNU_SAME_CWD=1 \
        "$runner" stat "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL stat case=%d seed=%s argv=' "$case_number" "$seed"
        printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}
run_posix() {
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=stat RBOX_GNU_ALLOW_HOST=1 RBOX_GNU_POSIXLY_CORRECT=1 RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_SAME_CWD=1 "$runner" stat "$@" >"$root/result" 2>&1; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL stat POSIX case=%d argv=' "$case_number"; printf ' %q' "$@"; printf '\n'; cat "$root/result"
    fi
}

# Every public option, exact and uniquely abbreviated long spellings, clusters,
# required arguments, permutation, -- termination, and last-format-wins behavior.
run_case -L -f -t -c '%T|%s|%S|%i|%n' file
run_case -Lft -c '%T|%s|%S|%i|%n' file
run_case --dereference --file-system --terse --format='%T|%s|%S|%i|%n' file
run_case --der --file-s --ter --for='%T|%s|%S|%i|%n' file
run_case --pri='%F\n' file
run_case file --cached=always -L -c '%F|%s'
run_case file --cached=never -c '%F|%s' -L
run_case --cached=default --printf='%F:%s\n' file empty dir
run_case -c '%s' --printf='%F\n' -c '%A' file
run_case -- file -L
run_posix file -L -c %F
run_posix -L -c %F file

# Dense printf flag, width, precision, modifier, escape, and invalid-directive matrix.
for conversion in a b B d D f g h i o r R s t T u X Y Z W; do
    run_case -c "%${conversion}|%1${conversion}|%8${conversion}|%-8${conversion}|%08${conversion}|%.0${conversion}|%.3${conversion}|%8.3${conversion}|%#${conversion}|%+${conversion}|% ${conversion}" file
done
for conversion in A F G m n N U w x y z; do
    run_case -c "%${conversion}|%1${conversion}|%16${conversion}|%-16${conversion}|%.0${conversion}|%.4${conversion}|%16.4${conversion}|%016${conversion}|%#${conversion}|%+${conversion}" file
done
for conversion in i l n s S t T; do
    run_case -f -c "%${conversion}|%1${conversion}|%16${conversion}|%-16${conversion}|%016${conversion}|%.3${conversion}|%16.3${conversion}|%#${conversion}|%+${conversion}" file
done
run_case -c '%Hd|%Ld|%Hr|%Lr|%H|%L|%Hq|%Lq|%HHd|%LLd' file
run_case -c '%%%q%9%%999s' file
run_case -c '%' file
run_case -c '%N|%1N|%-7.3N|%07.9N|%%N' file
run_case -c '%N|%20N|%-20N|%.3N|%20.3N|%020.3N|%+20.3N|%+020.3N|%-020.3N|%-+020.3N|%I20.3N' link
run_case -c "%'d|%'16d|%'016i|%'#16x|%'16.3s" file
run_case -f -c '%Hd|%Ld|%Hr|%Lr|%HHd|%LLd' file
run_case --printf='a\0b\00c\000d\001e\077f\100g\377h\x1i\x12j\xFFk\xZl\8m\qm\\' file
run_case -c 'literal\n\t\\%s' file
run_case -c '%C' file
run_case -c '%m' file
run_case -c '%Y|%.Y|%.0Y|%.1Y|%.3Y|%.6Y|%.9Y|%.12Y|%13.6Y|%013.6Y|%-13.6Y|%18.10Y' pre-epoch
run_case -c '%n|%m' / /proc /dev/shm
run_case -f -c '%i|%l|%s|%S|%t|%T' / /proc /dev/shm
run_case /dev/null
run_case -c '%F|%Hr|%Lr|%t|%T' /dev/null

run_output_failure() {
    case_number=$((case_number + 1))
    [[ -c /dev/full ]] || { echo 'stat-complex: /dev/full must be a character device' >&2; exit 2; }
    set +e
    env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 "$gnu" "$@" \
        >/dev/full 2>"$root/gnu.err"; gstatus=$?
    env -i PATH=/usr/bin:/bin LC_ALL=C TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=stat \
        "$rbox" stat "$@" >/dev/full 2>"$root/rbox.err"; rstatus=$?
    set -e
    if [[ $gstatus == "$rstatus" ]] && cmp -s "$root/gnu.err" "$root/rbox.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL stat stdout-full case=$case_number GNU=$gstatus Rbox=$rstatus argv=$(printf ' %q' "$@")"
        diff -u "$root/gnu.err" "$root/rbox.err" || true
    fi
}
run_output_failure --help
run_output_failure --version
run_output_failure -c %s /

# Seeded combinations cover all flags in varying order, clusters, attached and
# separate formats, cache policies, long forms, multiple operands, and symlinks.
state=$((seed & 2147483647))
next_random() { state=$(((state * 1103515245 + 12345) & 2147483647)); }
file_formats=('%F|%s|%a|%A' '%n|%N|%i|%h' '%d|%D|%Hd|%Ld' '%u|%U|%g|%G' '%b|%B|%o|%f' '%w|%W|%y|%.6Y|%z|%Z' '%#a|%012i|%-14.6A' '%%|%q|%Hq|%Lq')
fs_formats=('%i|%l|%s|%S|%t|%T|%n' '%-16i|%016t|%.4T' '%Hq|%Lq|%q|%%')
for ((iteration=0; iteration<iterations; iteration++)); do
    next_random; bits=$state; argv=(); filesystem=0
    ((bits & 1)) && argv+=(-L)
    ((bits & 2)) && { argv+=(-f); filesystem=1; }
    ((bits & 4)) && argv+=(-t)
    next_random; case $((state % 4)) in 1) argv+=(--cached=default);; 2) argv+=(--cached=always);; 3) argv+=(--cached=never);; esac
    next_random
    if ((filesystem)); then format=${fs_formats[state % ${#fs_formats[@]}]}; else format=${file_formats[state % ${#file_formats[@]}]}; fi
    if ((bits & 8)); then argv+=("--format=$format"); elif ((bits & 16)); then argv+=(--printf "$format\n"); else argv+=(-c "$format"); fi
    next_random; operands=(file empty dir); operand=${operands[state % 3]}
    if ((bits & 32)); then argv=("$operand" "${argv[@]}"); else argv+=("$operand"); fi
    ((bits & 64)) && argv+=(empty)
    run_case "${argv[@]}"
done

# Exercise print_it/print_stat/print_statfs as a grammar rather than selecting
# only from canned formats.  This reaches every flag, width, precision,
# H/L-state, valid conversion, unknown conversion, and escaped-percent path.
format_flags=('' '-' '+' ' ' '#' '0' "'" "-'" '-0' '+0' ' #' "-+' #0I" 'I' '00' '--')
format_widths=('' 0 1 2 7 16 31 040)
format_precisions=('' . .0 .1 .3 .9 .12)
format_modifiers=('' H L HH LL)
file_conversions=(a A b B C d D f F g G h i m n N o r R s t T u U w W x X y Y z Z q % H L)
fs_conversions=(a b c d f i l n s S t T q % H L)
for ((iteration=0; iteration<format_iterations; iteration++)); do
    next_random; format_flag=${format_flags[state % ${#format_flags[@]}]}
    next_random; format_width=${format_widths[state % ${#format_widths[@]}]}
    next_random; format_precision=${format_precisions[state % ${#format_precisions[@]}]}
    next_random; format_modifier=${format_modifiers[state % ${#format_modifiers[@]}]}
    next_random
    if ((iteration % 2)); then
        conversion=${fs_conversions[state % ${#fs_conversions[@]}]}
        # procfs counters are stable across the two executions.  Testing a
        # file system that also contains the runner's result files makes
        # free-block/free-inode conversions race the test harness itself.
        run_case -f --printf="pre%${format_flag}${format_width}${format_precision}${format_modifier}${conversion}post" /proc
    else
        conversion=${file_conversions[state % ${#file_conversions[@]}]}
        run_case --printf="pre%${format_flag}${format_width}${format_precision}${format_modifier}${conversion}post" file
    fi
done

echo "GNU stat complex: $pass pass, $fail fail (seed=$seed argv-fuzz=$iterations format-fuzz=$format_iterations)"
(( fail == 0 ))
