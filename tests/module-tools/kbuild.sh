#!/bin/bash
# Run inside a disposable Linux build environment. Pass the staged bin and Linux 6.12 output tree.
set -euo pipefail
bin=$(realpath "$1")
root=$(realpath "$2")
work=$(mktemp -d)
trap 'cd / && rm -rf "$work"' EXIT
cd "$root"
release=$(cat include/config/kernel.release)
tree="$work/boot/lib/modules/$release"
test -s System.map && test -s modules.order
mkdir -p "$tree" "$work/bootstrap"
ln -s /bin/bash "$work/bootstrap/sh"
export INSTALL_MOD_PATH="$work/boot" DEPMOD="$bin/depmod"
# Force the staged binary because scripts/depmod.sh appends /sbin and may skip indexing.
PATH="$bin:$work/bootstrap" /usr/bin/make -s -j4 -f source/scripts/Makefile.modinst \
    MODORDER=modules.order srctree="$(realpath source)" KERNELRELEASE="$release" \
    MODLIB="$tree" SHELL=/bin/bash quiet=silent_ >"$work/log" 2>&1 || { tail "$work/log"; exit 1; }
if grep -E 'unknown symbol|Warning:|not found|unsupported' "$work/log"; then exit 1; fi
cd "$tree"
test -s modules.dep
wc -l modules.dep modules.symbols modules.alias modules.order
cmp <(cut -d : -f1 modules.dep|LC_ALL=C sort) <(LC_ALL=C sort modules.order)
file=$(head -1 modules.order)
name=$("$bin/modinfo" -F name "$file")
test "$("$bin/modinfo" -b "$work/boot" -k "$release" -F filename "$name")" = "$tree/$file"
if command -v depmod >/dev/null; then
    for index in dep alias symbols softdep; do cp "modules.$index" "$work/rb.$index"; done
    depmod -ae -F "$root/System.map" -b "$work/boot" "$release"
    python3 - "$work" <<'PY'
from pathlib import Path
import sys
d=Path(sys.argv[1])
def rows(f):
    return {n:frozenset(s.split()) for line in f.read_text().splitlines() for n,s in [line.split(':',1)]}
rb=rows(d/'rb.dep')
ref=rows(Path("modules.dep"))
assert rb==ref
print(len(rb),"dependency sets matched")
def records(p):
    return {r for r in p.read_text().splitlines() if r and not r.startswith('#')}
for f in ['alias','symbols','softdep']:
    x=records(d/('rb.'+f))
    y=records(Path('modules.'+f))
    assert x==y,(f,len(x-y),len(y-x))
    print(f,len(x),"matched")
PY
fi
