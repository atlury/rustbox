#!/bin/sh
# Compare two standalone generators with GNU Bison and Flex using real Kbuild.
# Usage: sh tests/kconfig-generators.sh LINUX_SOURCE BISON_EXE FLEX_EXE
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 LINUX_SOURCE BISON_EXE FLEX_EXE" >&2
    exit 2
fi
kernel=$(realpath "$1")
bison=$(realpath "$2")
flex=$(realpath "$3")
test -x "$bison" && test -x "$flex" || exit 2
ref_bison=$(command -v bison)
ref_flex=$(command -v flex)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset MAKEFLAGS KBUILD_OUTPUT KBUILD_KCONFIG KCONFIG_CONFIG KCONFIG_DEFCONFIG_LIST KCONFIG_ALLCONFIG
export LC_ALL=C

build_conf() {
    output=$1
    make -s -C "$kernel" O="$output" YACC="$2" LEX="$3" defconfig
    test -s "$output/scripts/kconfig/parser.tab.c"
    test -s "$output/scripts/kconfig/parser.tab.h"
    test -s "$output/scripts/kconfig/lexer.lex.c"
    test -x "$output/scripts/kconfig/conf"
    test -s "$output/.config"
}

build_conf "$work/reference" "$ref_bison" "$ref_flex"
build_conf "$work/candidate" "$bison" "$flex"
cmp "$work/reference/.config" "$work/candidate/.config"

# Upstream's pytest fixtures resolve scripts/kconfig/conf relative to the cwd.
(cd "$work/candidate" && PYTHONDONTWRITEBYTECODE=1 python3 -m pytest \
    -q -p no:cacheprovider "$kernel/scripts/kconfig/tests")
