#!/bin/sh
# Build the two static providers missing from the x86_64 Ubuntu build image.
# Usage in a fresh container: sh scripts/build_static_link_providers.sh SOURCE_DIR OUTPUT_DIR [both|econf|xtables]
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
test "$#" -ge 2 && test "$#" -le 3
which_lib=${3:-both}
case "$which_lib" in both|econf|xtables) ;; *) exit 2 ;; esac
builder_dir=$(realpath "$(dirname "$0")")
sources=$(realpath "$1")
mkdir -p "$2"
output=$(realpath "$2")
manifest=$(realpath "$(dirname "$0")/../batches/static-link-provider-sources.sha256")
(cd "$sources" && sha256sum --strict --check "$manifest")
# This fixed path is recorded in the iptables archive's DWARF information.
mkdir /tmp/rustbox-static-inputs
cd /tmp/rustbox-static-inputs
if [ "$which_lib" != xtables ]; then
    dpkg-source --no-check -x "$sources/libeconf_0.6.1+dfsg1-1.dsc" libeconf
    CC="$builder_dir/static_econf_cc.sh" meson setup econf-build libeconf --prefix=/usr --libdir=lib/x86_64-linux-gnu -Ddefault_library=static -Dbuildtype=release
    ninja -C econf-build -j2 libeconf.a
    cp econf-build/libeconf.a "$output/"
fi
if [ "$which_lib" != econf ]; then
    dpkg-source --no-check -x "$sources/iptables_1.8.10-3ubuntu2.dsc" iptables
    cd iptables
    ./configure --prefix=/usr --libdir=/usr/lib/x86_64-linux-gnu --disable-libipq --disable-nftables --disable-connlabel --enable-devel --enable-shared --enable-static
    make -C libxtables -j2 libxtables.la
    cp libxtables/.libs/libxtables.a "$output/"
fi
