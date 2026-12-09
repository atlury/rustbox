#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the generated Linux Kconfig scanner and parser through Kbuild.
set -eu
kernel=$(realpath "${1:?Linux source directory required}")
rustbox=$(realpath "${2:?Rustbox Linux executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
ln -s "$rustbox" "$work/bin/flex"
ln -s "$rustbox" "$work/bin/bison"
cat >"$work/Kconfig" <<'EOF'
mainmenu "Kbuild generator test"
config BUILD
    bool "Build"
    default y
config TARGET
    string "Target"
    depends on BUILD
    default "rustbox"
config COUNT
    int "Jobs"
    depends on BUILD
    range 1 8
    default 3
EOF
unset ARCH SUBARCH KBUILD_OUTPUT KCONFIG_CONFIG MAKEFLAGS HOSTLEX HOSTYACC
export LC_ALL=C KBUILD_KCONFIG="$work/Kconfig"
for mode in alldefconfig allnoconfig allyesconfig; do
 make -s -C "$kernel" -j4 O="$work/reference" "$mode"
 strace -f -qq -e trace=execve -o "$work/$mode.trace" \
     make -s -C "$kernel" -j4 O="$work/candidate" HOSTLEX="$work/bin/flex" HOSTYACC="$work/bin/bison" "$mode"
 cmp "$work/reference/.config" "$work/candidate/.config"
 sha256sum "$work/candidate/.config"
done
for applet in bison flex; do
 grep -F "execve(\"$work/bin/$applet\"" "$work/alldefconfig.trace" | grep -q '= 0$'
done
