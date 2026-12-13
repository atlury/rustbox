#!/bin/bash
# Replace the module tree and, for the extended profile, the test probe.
set -euo pipefail
export COPYFILE_DISABLE=1 RUSTBOX_TEST_VOLUME=1
arch=${1:?architecture}
fixture=$(cd "${2:?extracted Linux qualification archive}" && pwd)
product=$(cd "${3:?collected kernel products}" && pwd)
out=${4:?new boot directory}
mkdir "$out"
rustc --edition=2024 -O "$fixture/tests/pkgconf-boot.rs" -o "$out/boot"
exclude=()
extra=()
if [[ ${EXTENDED_MODULES:-0} == 1 ]]; then
    mkdir -p "$out/usr/bin"
    # macOS discards DYLD_LIBRARY_PATH when starting the system shell.
    tools=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    DYLD_LIBRARY_PATH="$tools/lib" rustc --edition=2024 -O --target "$arch-unknown-linux-musl" -C linker="$tools/lib/rustlib/$host/bin/rust-lld" \
        -C strip=symbols "$(dirname "$0")/../../pkgconf-boot.rs" -o "$out/usr/bin/probe"
    exclude=(--exclude usr/bin/probe)
    extra=(-C "$(cd "$out" && pwd)" usr/bin/probe)
fi
for profile in full compact; do
    before=$fixture/$profile.cpio.gz
    after=$out/$profile.cpio.gz
    bsdtar -cf - --format=newc --exclude lib/modules/6.12.0 ${exclude[@]+"${exclude[@]}"} "@$before" |
        bsdtar -cf - --format=newc --uid 0 --gid 0 @- -C "$product" lib/modules/6.12.0 ${extra[@]+"${extra[@]}"} |
        gzip -n >"$after"
    python3 -B - "$(dirname "$0")/../../rootfs" "$before" "$after" "$product" "$out" <<'PY'
import gzip
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from release import newc
expected, actual = [newc(gzip.decompress(Path(p).read_bytes())) for p in sys.argv[2:4]]
root = Path(sys.argv[4])
probe = Path(sys.argv[5]) / "usr/bin/probe"
if probe.exists():
    expected["usr/bin/probe"] = (0o100755, probe.read_bytes())
for path in (root / "lib/modules").rglob("*"):
    name = str(path.relative_to(root))
    if path.is_file():
        expected[name] = (0o100644, path.read_bytes())
    else:
        expected[name] = (0o40755, b"")
assert expected == actual
print("matched", len(actual), "guest entries with rebuilt modules")
PY
    for kind in DISK SWAP; do
        run=$out/$profile-$kind
        env "RUSTBOX_TEST_$kind=1" "$out/boot" --image "$arch" "$product/kernel" "$after" "$run"
        for tag in "$kind" MODULE DEPENDENCY MOUNT VOLUME NETWORK GATEWAY DELIVERY NAMESPACE ZPK BOOT; do
            grep -q "^RUSTBOX_${tag}_PASS " "$run/serial.log"
        done
    done
done
if [[ ${EXTENDED_MODULES:-0} == 1 ]]; then
    lean --run "$(dirname "$0")/../../../proofs/ModuleChain.lean" "$out"/*/serial.log
fi
