#!/bin/sh
# Build the GSS client archives pulled into the Linux multicall by libtirpc.
# Run in a fresh pinned Linux build container as root, with a local build volume.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
test "$#" -eq 4
manifest=$(realpath "$(dirname "$0")/../batches/static-gss-client-sources.sha256")
sources=$(realpath "$1")
dev=$(realpath "$2")
mkdir -p "$3" "$4"
build=$(realpath "$3")
output=$(realpath "$4")
# Source archives and the distro development package can have separate mounts.
for dir in "$sources" "$dev"; do
    (cd "$dir" && sha256sum --ignore-missing --strict --check "$manifest")
done
test -f "$sources/krb5_1.20.1-6ubuntu2.10.dsc"
test -f "$sources/krb5_1.20.1.orig.tar.gz"
test -f "$sources/krb5_1.20.1-6ubuntu2.10.debian.tar.xz"
package="$dev/libkeyutils-dev_1.6.3-3build1_amd64.deb"
test "$(dpkg-query -W -f='${Version}' libkeyutils1:amd64)" = 1.6.3-3build1
dpkg-deb -x "$package" /
cd "$build"
if ! test -f source.ready; then
    dpkg-source --no-check -x "$sources/krb5_1.20.1-6ubuntu2.10.dsc" source
    touch source.ready
fi
mkdir -p obj
cd obj
if ! test -f config.status; then
    ../source/src/configure --prefix=/usr --libdir=/usr/lib/x86_64-linux-gnu \
        --disable-shared --enable-static --with-keyutils --with-system-et --disable-rpath \
        --without-tcl --sysconfdir=/etc --localstatedir=/etc
fi
grep -qx '#define USE_KEYRING_CCACHE 1' include/autoconf.h
# The GSS client uses profile and crypto. The KDC, admin servers and their
# database plugins are separate upstream build targets.
for dir in util/support util/profile include lib/crypto lib/krb5 lib/gssapi; do
    make -j4 -C "$dir"
done
# Publish the support archive last because it signals a complete provider set.
for name in gssapi_krb5 krb5 k5crypto; do cp -L "lib/lib$name.a" "$output/"; done
cp /usr/lib/x86_64-linux-gnu/libkeyutils.a "$output/"
cp -L lib/libkrb5support.a "$output/"
