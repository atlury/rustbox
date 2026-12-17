#!/bin/bash
# Observe actual inode identities and bytes in a disposable Linux directory.
set -euo pipefail
export LC_ALL=C
bin=$(cd "$1" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
trap 'echo "failed at line $LINENO on $route" >&2' ERR

invoke() {
    if [[ $route == link ]]; then "$bin/$1" "${@:2}"
    else "$bin/rustbox-fs" "$@"
    fi
}

for route in link group; do
    cd "$root"
    invoke mkdir "$route"
    cd "$route"
    printf old >empty
    invoke cp /dev/null empty
    [[ -f empty && ! -s empty ]]
    invoke install -m 644 /dev/null installed
    [[ -f installed && ! -s installed ]]
    leaf=$'a\xff'
    printf first >"$leaf"
    printf 'longer old value' >b
    invoke ln b witness
    invoke cp "$leaf" b
    [[ ! b -ef witness && $(<b) == first && $(<witness) == 'longer old value' ]]
    invoke unlink witness
    invoke ln b witness
    invoke install -D "$leaf" 'tree//./level/installed'
    [[ $(<tree/level/installed) == first ]]
    printf old >tree/level/out
    invoke cp --backup=numbered "$leaf" tree//level/./out
    [[ $(<tree/level/out) == first && $(<tree/level/out.~1~) == old ]]
    invoke cp --backup=numbered "$leaf" tree/level/out
    [[ $(<tree/level/out.~2~) == first && $(<tree/level/out.~1~) == old ]]
    if invoke install -D "$leaf" tree/level/out/blocked 2>/dev/null; then exit 1; fi
    [[ -f tree/level/out && $(<tree/level/out) == first ]]
    printf second >b
    invoke mv --exchange "$leaf" b
    [[ $leaf -ef witness && $(<"$leaf") == second && $(<b) == first ]]
    invoke mv -n "$leaf" b
    [[ $leaf -ef witness && $(<b) == first ]]
    for suffix in / // /. /.///; do
        if invoke mv --exchange "$leaf" "b$suffix" 2>/dev/null; then exit 1; fi
        [[ $leaf -ef witness && $(<b) == first && $(<"$leaf") == second ]]
    done
    invoke ln -s "$leaf" sym
    [[ -L sym && $leaf -ef sym && $("$bin/readlink" sym) == "$leaf" ]]
    invoke unlink sym
    [[ ! -L sym && $leaf -ef witness ]]
    invoke mkfifo pipe
    [[ -p pipe ]]
    invoke unlink pipe
    [[ ! -e pipe ]]
    invoke mkdir sub
    if invoke unlink sub 2>/dev/null; then exit 1; fi
    [[ -d sub ]]
    invoke rmdir sub
    [[ ! -e sub ]]
    invoke mv "$leaf" moved
    [[ moved -ef witness && ! -e $leaf && $(<moved) == second ]]
    echo "FILE_EFFECTS_PASS $route"
done
