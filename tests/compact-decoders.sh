#!/bin/bash
# Compare against the original dual-architecture decoder without network access.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git archive 4155c1a9 engines/{binbun-x86,farm64} | tar xf - -C "$tmp"
for root in "$tmp" "$PWD"; do
    rustc --edition=2024 -O --crate-name binbun_x86 --crate-type=rlib \
        "$root/engines/binbun-x86/src/lib.rs" -o "$tmp/libx.rlib"
    rustc --edition=2021 -O --crate-name fARM64 --crate-type=rlib \
        --cfg 'feature="fmt-gnu"' --cfg 'feature="crypto"' --cfg 'feature="sve"' --cfg 'feature="sme"' \
        "$root/engines/farm64/src/lib.rs" -o "$tmp/liba.rlib"
    rustc --edition=2024 -O tests/compact-decoders.rs --extern fARM64="$tmp/liba.rlib" \
        --extern binbun_x86="$tmp/libx.rlib" -o "$tmp/driver"
    if [[ $root == "$tmp" ]]; then
        "$tmp/driver" >"$tmp/reference"
    else
        "$tmp/driver" | cmp "$tmp/reference" -
    fi
done
echo "Matched 2,621,440 x86 and 4,194,304 AArch64 decoder observations"
