#!/bin/sh
# Test-only GnuPG fixture generation. Run in an offline disposable guest or
# container. Only the public key packets, detached signatures and data leave.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'Rustbox\000detached signature test\n' >payload
head -c 32769 /dev/zero >stream
for algo in rsa2048 ed25519; do
    export GNUPGHOME="$work/keys-$algo"
    mkdir "$GNUPGHOME"
    gpg_test() {
        gpg --batch --no-options --pinentry-mode loopback --passphrase '' --faked-system-time 1700000000 "$@"
    }
    gpg_test --quick-gen-key "Test $algo <test@example.invalid>" "$algo" sign 0
    gpg_test --export >"$algo.gpg"
    gpg_test --armor --export >"$algo.asc"
    gpg_test --detach-sign --digest-algo SHA256 --output "$algo.sig" payload
    gpg_test --armor --detach-sign --digest-algo SHA512 --output "$algo.sig.asc" payload
    gpg_test --detach-sign --digest-algo SHA384 --output "$algo.stream.sig" stream
    gpg_test --detach-sign --default-sig-expire 1d --digest-algo SHA256 --output "$algo.expired.sig" payload
    gpgv --keyring "$work/$algo.gpg" "$algo.stream.sig" stream
    gpgv --keyring "$work/$algo.gpg" "$algo.sig" payload
    gpgv --keyring "$work/$algo.gpg" "$algo.sig.asc" payload
done
tar cf - payload *.gpg *.sig *.asc
