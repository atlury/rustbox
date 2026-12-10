#!/usr/bin/env bash
# GNU Coreutils 9.11 date CLI, formatter, parsed-date, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "date-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
iterations=${RBOX_GNU_DATE_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-date.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture"
printf '@0\n@1.5\n@-0.25\n1997-01-19 08:17:48 +0\n' >"$fixture/batch"
printf 'bad\n@2\n' >"$fixture/bad-batch"
/opt/gnu/coreutils-9.11/bin/touch -d @1700000000.123456789 "$fixture/reference"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=date RBOX_GNU_FIXTURE="$fixture" \
        "$runner" date "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL date case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,220p' "$root/result"
        fail=$((fail + 1))
    fi
}

# Complete GNU option table, abbreviations, aliases, required/optional
# arguments, permutation, conflicts, and terminal options.
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -x
run_case -d
run_case -f
run_case -r
run_case -s
run_case --date
run_case --file
run_case --reference
run_case --set
run_case --rfc-3339
run_case --debug=x
run_case --resolution=x
run_case --utc=x
run_case --iso-8601=bad
run_case --rfc-3339=bad
run_case --iso-8601=hours -d @0
run_case --iso-8601=minutes -d @0
run_case --iso-8601=seconds -d @0
run_case --iso-8601=ns -d @0
run_case --iso -d @0
run_case --rfc-3339=date -d @0
run_case --rfc-3339=seconds -d @0
run_case --rfc-3339=ns -d @0
run_case --rfc-email -d @0
run_case --rfc-822 -d @0
run_case --rfc-2822 -d @0
run_case --uct -d @0
run_case --utc -d @0
run_case --universal -d @0
run_case +%F -u -d @0
run_case -ud@0 +%s
run_case -uIseconds -d @0
run_case -d@0 +%s
run_case -rreference +%s.%N
run_case --date=@0 --reference=reference
run_case --date=@0 --file=batch
run_case --reference=reference --resolution
run_case --set=bad --date=@0
run_case --date=@0 missing-format
run_case --date=@0 +%F +%T
run_case -- --help

# Every documented formatter conversion, all flags, widths, modifiers, wide
# output, nanoseconds, signed epochs, and colonized zones.
formats=(
    '+%%|%a|%A|%b|%B|%c|%C|%d|%D|%e|%F|%g|%G|%h|%H|%I|%j'
    '+%k|%l|%m|%M|%n|%N|%3N|%-N|%p|%P|%q|%r|%R|%s|%S|%t|%T'
    '+%u|%U|%V|%w|%W|%x|%X|%y|%Y|%z|%:z|%::z|%:::z|%Z'
    '+%_3d|%03d|%_d|%_m|%_H|%_Y|%_C|%_j|%0e|%0k|%0l'
    '+%-d|%-m|%-Y|%+Y|%+6Y|%^c|%#p|%05s|%_5s|%8:z|%:8z'
    '+%EC|%Ec|%Ex|%EX|%Ey|%Od|%Oe|%OH|%OI|%Om|%OM|%OS|%Ou|%OU|%OV|%Ow|%OW|%Oy'
    '+%3004Y'
    '+'
)
for format in "${formats[@]}"; do
    run_case -u -d @1700000000.123456789 "$format"
    run_case -u -d @-22.25 "$format"
done
mkdir "$root/gnu-bin" "$root/rbox-bin"
ln -s /opt/gnu/coreutils-9.11/bin/date "$root/gnu-bin/date"
ln -s /src/target/release/rbox "$root/rbox-bin/date"
for zone in XXX12:34:56 XXX-12:34:56 XXX-1:02:03 XXX-12 XXX0:01 JST-9; do
    case_number=$((case_number + 1))
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ="$zone" "$root/gnu-bin/date" \
        -d @0 +%z_%:z_%::z_%:::z_%Z >"$root/gnu.out" 2>"$root/gnu.err"; gs=$?
    env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL=C TZ="$zone" \
        _RBOX_TEST_NATIVE_COREUTILS=date "$root/rbox-bin/date" \
        -d @0 +%z_%:z_%::z_%:::z_%Z >"$root/rbox.out" 2>"$root/rbox.err"; rs=$?
    if [[ $gs == "$rs" ]] && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err"; then pass=$((pass + 1)); else
        echo "FAIL date zone=$zone GNU=$gs Rbox=$rs"; diff -u "$root/gnu.out" "$root/rbox.out" || :; fail=$((fail + 1))
    fi
done

# Parsed-datetime grammar: calendar, time, zone, relative, nanosecond,
# comments, day names, DST crossing, compact, and locale-independent forms.
dates=(
    '1997-01-19 08:17:48 +0'
    '1997-01-19T08:17:48+0'
    '08/01/97 6:00'
    '24.01.2026'
    '1.2. 3:4:5.6'
    '3:4:5.6 1.2.'
    'May-23-2003'
    'Nov 10 1996'
    'Apr 11 22:59:00 2011'
    '000909'
    '20050101 +1 day'
    '1996-02-29 1 year'
    '1997-01-19 08:17:48 +0 yesterday'
    '1997-01-19 08:17:48 +0 tomorrow'
    '1997-01-19 08:17:48 +0 6 years ago'
    '1997-01-19 08:17:48 +0 7 months ago'
    '1997-01-19 08:17:48 +0 8 weeks ago'
    '1997-01-19 08:17:48 +0 2 hours ago'
    '1970-01-01 UTC +961062237 sec'
    '1970-01-01 00:00:00.1234567 UTC +961062237.987654321 sec'
    '1970-12-31T23:59:59+00:00 - 1 year'
    '2038-01-19 03:14:07.999999999'
    '1969-12-31 13:00:00.00000001-1100'
    '10:30 UTC-05'
    '09:00B'
    '09:00L'
    '09:00N'
    '09:00T'
    '09:00X'
    '09:00Z'
    '2026-01-05(this is a comment'
    '((nested))2026-01-05'
    '1(ignore this comment'
    '2016-10-31 -1 month'
)
for value in "${dates[@]}"; do
    run_case -u -d "$value" +%Y-%m-%d_%T_%s.%N_%z
    run_case -u -Iseconds -d "$value"
    run_case -u --rfc-3339=ns -d "$value"
done
for day in sun mon tue wed thu fri sat; do
    run_case -u -d "$day" +%a_%F
    run_case -u -d "next $day" +%a_%F
done
for day in {1..364}; do run_case -d "2005-01-01 +$day day" +%Y; done

# Batch/reference/resolution and exact epoch debug traces.
run_case -u -f batch +%s.%N
run_case -u -f bad-batch +%s.%N
run_case -u -r reference +%s.%N
run_case --resolution
run_case --debug -u -d @0 +%F
run_case --debug -u -d @1.25 +%F_%T
run_case --debug -u -f batch +%s.%N

# Seeded random combinations cover every flag family without touching the
# system clock.  Both valid and invalid combinations are differential cases.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
inputs=(-d@0 '-d@1.25' '-d@-22.25' '--date=1999-06-01 05:00:00' '--date=2005-01-01 +2 days')
outputs=(-I -Ihours -Iminutes -Iseconds -Ins --iso=date --iso=seconds --iso=ns
    --rfc-email --rfc-3339=date --rfc-3339=seconds --rfc-3339=ns)
random_formats=(+%F +%s.%N +%Y_%j_%V +%05s +%_5s +%:::z +%^c +%300Y)
extras=(-u --utc --universal --debug --resolution --reference=reference --file=batch
    --unknown -x --help --version --iso=bad --rfc-3339=bad)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below "${#inputs[@]}"; argv+=("${inputs[$REPLY]}")
    rand_below 3; count=$REPLY
    for ((pick=0; pick<count; pick++)); do rand_below "${#extras[@]}"; argv+=("${extras[$REPLY]}"); done
    rand_below 2; if ((REPLY)); then rand_below "${#outputs[@]}"; argv+=("${outputs[$REPLY]}"); fi
    rand_below "${#random_formats[@]}"; argv+=("${random_formats[$REPLY]}")
    run_case "${argv[@]}"
done

echo "GNU date complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
