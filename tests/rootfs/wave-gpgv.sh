#!/bin/sh
# Public GnuPG vectors from openpgp-fixture.sh.
set -eu
cd "${1:-/fixture}"
work=$(mktemp -d /tmp/gpgv.XXXXXX)
trap 'rm -rf "$work"' EXIT
deny() {
    rc=0
    /rb/gpgv "$@" 2>"$work/log" || rc=$?
    [ "$rc" -gt 0 ] && [ "$rc" -lt 126 ] || exit 1
}
head -c 32769 /dev/zero >"$work/stream"
for k in ed25519 rsa2048; do
    /rb/gpgv --keyring "$k.gpg" "$k.sig" payload
    /rb/gpgv --keyring="$k.asc" "$k.sig.asc" - <payload
    /rb/gpgv --keyring "$k.asc" - payload <"$k.sig"
    /rb/gpgv --keyring "$k.gpg" "$k.stream.sig" "$work/stream"
    deny --keyring "$k.gpg" "$k.expired.sig" payload
    grep -q 'validity period' "$work/log"
    deny --keyring "$k.gpg" "$k.sig" "$k.gpg"
    cat "$k.gpg" "$k.gpg" >"$work/double"
    deny --keyring "$work/double" "$k.sig" payload
    cat "$k.sig" "$k.sig" >"$work/double"
    deny --keyring "$k.gpg" "$work/double" payload
    for part in sig gpg; do
        # Alter an MPI, leaving the document and hash prefix untouched.
        n=$(wc -c <"$k.$part")
        cp "$k.$part" "$work/$part"
        dd if=/dev/zero of="$work/$part" bs=1 count=8 seek=$((n-8)) conv=notrunc 2>/dev/null
    done
    deny --keyring "$k.gpg" "$work/sig" payload
    deny --keyring "$work/gpg" "$k.sig" payload
    head -c 5 "$k.sig" >"$work/short"
    deny --keyring "$k.gpg" "$work/short" payload
done
deny --keyring ed25519.gpg rsa2048.sig payload
deny --keyring rsa2048.gpg --keyring ed25519.gpg ed25519.sig payload
deny ed25519.sig payload
deny --keyring ed25519.gpg --help payload
echo GPGV_PASS
