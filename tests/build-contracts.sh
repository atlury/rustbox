#!/bin/bash
# Run on Linux. Capture the trace for proofs/BuildContracts.lean.
set -euo pipefail
shopt -s inherit_errexit
export LC_ALL=C
# Use the Linux host for the independent fixture and reference operations.
export PATH=/usr/bin:/bin
bin=$(realpath "${1:?expected installed bin directory}")
for tool in cp mv install stat; do
    ref=$(realpath "/usr/bin/$tool")
    if [[ $ref == *rustbox* || $ref -ef "$bin/$tool" || $("$ref" --version) != *"(GNU coreutils)"* ]]; then
        echo "expected independent GNU $tool, found $ref" >&2
        exit 2
    fi
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
printf new >new
printf old >old
caps=$(/usr/bin/grep '^CapEff:' /proc/self/status)
if [[ ${caps##*$'\t'} =~ ^0+$ ]]; then
    echo 'Caller has no effective capabilities. Run with a nonzero mask to detect unintended drops.' >&2
fi
observe() {
    if [[ ! -e $1 && ! -L $1 ]]; then printf absent
    elif [[ -f $1 && ! -L $1 ]] && cmp -s "$1" ../new; then printf new
    elif [[ -f $1 && ! -L $1 ]] && cmp -s "$1" ../old; then printf old
    else printf unexpected
    fi
}
trial() (
    mkdir "$1"
    cd "$1"
    cp ../new src
    dest=dest
    case $kind in
        directory) mkdir dest; dest=dest/src ;;
        regular|source) cp ../old dest ;;
    esac
    snapshot() {
        stat -c '%d:%i:%f:%s:%y:%z' src
        if [[ -e $dest || -L $dest ]]; then stat -c '%d:%i:%f:%s:%y:%z' "$dest"; fi
    }
    before=$(snapshot)
    rc=0
    shift
    if [[ $kind == source ]]; then
        "$@" "src$suffix" dest 2>err || rc=$?
    else
        "$@" src "dest$suffix" 2>err || rc=$?
    fi
    if ((rc)); then
        after=$(snapshot)
        [[ $before == "$after" ]] || { echo "$tool $kind $suffix changed state on failure" >&2; exit 1; }
    fi
    if [[ $kind == directory ]]; then [[ -d dest && ! -L dest ]]; fi
    printf '%s %s %s' "$rc" "$(observe src)" "$(observe "$dest")"
)
for route in link group; do
    for tool in cp mv install; do
        cmd=("$bin/$tool")
        if [[ $route == group ]]; then cmd=("$bin/rustbox-fs" "$tool"); fi
        for kind in regular missing directory source; do
            for suffix in '' / // /. /./ //./. /.///; do
                actual=$(trial candidate "${cmd[@]}")
                ref=$(trial reference "/usr/bin/$tool")
                [[ $actual == "$ref" ]] || { echo "$route $tool $kind '$suffix': $actual vs GNU $ref" >&2; exit 1; }
                printf '%s %s %s [%s] %s\n' "$route" "$tool" "$kind" "$suffix" "$actual"
                rm -rf candidate reference
            done
        done
    done
    for tool in env nice nohup timeout; do
        cmd=("$bin/$tool")
        if [[ $route == group ]]; then cmd=("$bin/rustbox-env" "$tool"); fi
        if [[ $tool == timeout ]]; then cmd+=(10); fi
        # Use an inherited pipe and compare both soft and hard limits to the parent.
        check='read -r token <&9 && echo "$token"; ulimit -St; ulimit -Ht; ulimit -Sv; ulimit -Hv'
        expected=$(bash -c "$check" 9<<<inherited)
        actual=$("${cmd[@]}" /bin/bash -c "$check" 9<<<inherited 2>err)
        if [[ $actual == "$expected" ]]; then result=preserved; else result=changed; fi
        printf '%s %s %s\n' "$route" "$tool" "$result"
        # Use the same host reader in both processes, independent of Rustbox grep startup.
        actual=$("${cmd[@]}" /usr/bin/grep '^CapEff:' /proc/self/status 2>err)
        if [[ $actual == "$caps" ]]; then result=preserved; else result=changed; fi
        printf '%s %s capabilities %s\n' "$route" "$tool" "$result"
    done
done
# Real pipe jobserver on GNU Make 4.3 and 4.4.
printf 'all:\n\t+"$(WRAP)" $(MAKE) -f Sub\n' >Makefile
printf 'all:\n\t@echo "child $(MAKEFLAGS)"\n' >Sub
flags=()
if [[ $(make --help) == *--jobserver-style* ]]; then flags+=(--jobserver-style=pipe); fi
make -j2 "${flags[@]}" WRAP="$bin/env" >log 2>&1
grep -q 'child .* -j2 .*--jobserver-auth=' log || { cat log >&2; exit 1; }
echo 'jobserver preserved'
