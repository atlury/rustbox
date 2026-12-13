#!/bin/bash
# Replace only the module tree in the release's automated guest fixtures.
set -euo pipefail
export COPYFILE_DISABLE=1 RUSTBOX_TEST_VOLUME=1
arch=${1:?architecture}
fixture=$(cd "${2:?extracted Linux qualification archive}" && pwd)
product=$(cd "${3:?collected kernel products}" && pwd)
out=${4:?new boot directory}
mkdir "$out"
rustc --edition=2024 -O "$fixture/tests/pkgconf-boot.rs" -o "$out/boot"
for profile in full compact; do
    before=$fixture/$profile.cpio.gz
    after=$out/$profile.cpio.gz
    bsdtar -cf - --format=newc --exclude lib/modules/6.12.0 "@$before" |
        bsdtar -cf - --format=newc --uid 0 --gid 0 @- -C "$product" lib/modules/6.12.0 |
        gzip -n >"$after"
    python3 -B - "$(dirname "$0")/../../rootfs" "$before" "$after" "$product" <<'PY'
import gzip
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from release import newc
expected, actual = [newc(gzip.decompress(Path(p).read_bytes())) for p in sys.argv[2:4]]
root = Path(sys.argv[4])
for path in (root / "lib/modules").rglob("*"):
    if path.is_file():
        name = str(path.relative_to(root))
        expected[name] = (expected[name][0], path.read_bytes())
assert expected == actual
print("matched", len(actual), "guest entries with rebuilt modules")
PY
    for kind in DISK SWAP; do
        run=$out/$profile-$kind
        env "RUSTBOX_TEST_$kind=1" "$out/boot" --image "$arch" "$product/kernel" "$after" "$run"
        for tag in "$kind" MODULE DEPENDENCY MOUNT VOLUME NETWORK GATEWAY NAMESPACE ZPK BOOT; do
            grep -q "^RUSTBOX_${tag}_PASS " "$run/serial.log"
        done
    done
done
