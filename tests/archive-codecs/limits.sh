#!/bin/bash
# Run in an isolated Linux developer guest with the staged tools on PATH.
set -euo pipefail
export LC_ALL=C
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'sample\n' >sample
tar cf sample.tar sample
gzip -c sample >sample.gz
mkfifo input

check_limits() (
    local soft=$1 hard=$2 want=$3 max=$4 data=$5
    shift 5
    exec 5<>input
    (ulimit -St "$soft" && ulimit -Ht "$hard" && exec "$@") <input 5>&- >output &
    pid=$!
    # The reader must have finished startup and blocked on the empty pipe.
    for ((i=0;i<100;i++)); do
        if [[ /proc/$pid/exe -ef $(command -v "$1") ]] &&
            [[ $(</proc/$pid/stat) == *') S '* ]]; then
            break
        fi
        sleep 0.05
    done
    ((i<100))
    cpu= memory=
    while read -r first second third low high units; do
        case "$first $second $third" in
            'Max cpu time') cpu="$low $high" ;;
            'Max address space') memory="$low $high" ;;
        esac
    done <"/proc/$pid/limits"
    cat "$data" >&5
    exec 5>&-
    wait "$pid"
    cmp sample output
    printf '%s CPU %s AS %s\n' "$1" "$cpu" "$memory"
    [[ $cpu == "$want $max" && $memory == '8589934592 8589934592' ]]
)

check_limits 260 321 260 321 sample.tar tar tf -
check_limits 10 35 10 35 sample.tar tar tf -
check_limits 260 321 260 321 sample.gz gzip -dc
check_limits 260 321 260 321 sample gawk '{print}'
check_limits 10 35 10 35 sample awk '{print}'
check_limits 260 321 120 120 sample cat
echo ARCHIVE_LIMITS_PASS
