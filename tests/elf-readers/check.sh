#!/bin/sh
# Usage: sh tests/elf-readers/check.sh VMLINUX [VMLINUX ...]
set -eu
test "$#" -gt 0 || { echo 'expected at least one vmlinux file' >&2; exit 2; }
export LC_ALL=C
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo build --locked --release --manifest-path "$here/Cargo.toml" --target-dir "$work/target"
for image do
    "${LLVM_READELF:-llvm-readelf}" -Ws "$image" > "$work/readelf"
    # Fail if this rendering cannot unambiguously represent a kernel function name.
    awk '$4=="FUNC" && $5=="GLOBAL" && $7!="UND" {
        if (NF != 8) exit 1
        print $2,$3,$8
        count++
    } END {if (!count) exit 1}' "$work/readelf" > "$work/reference"
    sort "$work/reference" > "$work/reference.sorted"
    for reader in elf object; do
        "$work/target/release/rustbox-elf-reader-trial" "$reader" "$image" > "$work/result"
        sort "$work/result" > "$work/result.sorted"
        cmp "$work/reference.sorted" "$work/result.sorted"
    done
    printf '%s matched %s defined global function symbols\n' "$image" "$(awk 'END {print NR}' "$work/reference")"
done
