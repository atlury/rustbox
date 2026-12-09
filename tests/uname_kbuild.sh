#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run on Linux with an extracted kernel tree and the candidate multicall ELF.
set -eu
kernel=$(realpath "${1:?kernel source directory required}")
candidate=$(realpath "${2:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset ARCH SUBARCH KBUILD_OUTPUT KCONFIG_CONFIG MAKEFLAGS
export LC_ALL=C
mkdir "$work/bin"
ln -s "$candidate" "$work/bin/uname"
make -s -C "$kernel" -j4 O="$work/reference" defconfig
PATH="$work/bin:$PATH" strace -f -qq -e trace=execve -o "$work/exec" \
    make -s -C "$kernel" -j4 O="$work/candidate" defconfig
grep -F "execve(\"$work/bin/uname\", [\"uname\", \"-m\"]" "$work/exec" | grep -q '= 0$'
cmp "$work/reference/.config" "$work/candidate/.config"
sha256sum "$work/candidate/.config"
