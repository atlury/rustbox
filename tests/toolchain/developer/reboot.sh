#!/bin/bash
# Replace the module tree and, for the extended profile, the test probe.
set -euo pipefail
umask 022
export COPYFILE_DISABLE=1 RUSTBOX_TEST_VOLUME=1
arch=${1:?architecture}
fixture=$(cd "${2:?extracted Linux qualification archive}" && pwd)
product=$(cd "${3:?collected kernel products}" && pwd)
out=${4:?new boot directory}
mkdir "$out"
rustc --edition=2024 -O "$fixture/tests/pkgconf-boot.rs" -o "$out/boot"
profiles=${5:-}
if [[ ${EXTENDED_MODULES:-0} == 1 || -n $profiles ]]; then
    mkdir -p "$out/usr/bin"
    # macOS discards DYLD_LIBRARY_PATH when starting the system shell.
    tools=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    DYLD_LIBRARY_PATH="$tools/lib" rustc --edition=2024 -O --target "$arch-unknown-linux-musl" -C linker="$tools/lib/rustlib/$host/bin/rust-lld" \
        -C strip=symbols "$(dirname "$0")/../../pkgconf-boot.rs" -o "$out/usr/bin/probe"
fi
if [[ -n $profiles ]]; then
    mkdir -p "$out/etc/tmpfiles.d"
    cat >"$out/etc/modules" <<'EOF'
brd rd_nr=3 rd_size=12345 # verify both parameters
vfat
msdos
dummy
EOF
    cat >"$out/etc/tmpfiles.d/rustbox-test.conf" <<'EOF'
f /run/preserve 0600 0 0 - first
f /run/preserve 0640 1234 2345 - second
f /run/replace 0600 0 0 - original
F /run/replace 0604 3456 4567 - new
EOF
fi
for profile in full compact; do
    exclude=()
    extra=()
    stage=
    if [[ -f $out/usr/bin/probe ]]; then
        exclude+=(--exclude usr/bin/probe)
        extra+=(-C "$(cd "$out" && pwd)" usr/bin/probe)
    fi
    if [[ -n $profiles ]]; then
        stage=$(cd "$profiles/$profile" && pwd)
        test -x "$stage/usr/bin/rust-init"
        exclude+=(--exclude etc/modules)
        extra+=(etc/modules etc/tmpfiles.d -C "$stage")
        for file in "$stage"/usr/bin/* "$stage"/sbin/*; do
            [[ -f $file ]] || exit 1
            name=${file#"$stage"/}
            exclude+=(--exclude "$name")
            extra+=("$name")
        done
    fi
    before=$fixture/$profile.cpio.gz
    after=$out/$profile.cpio.gz
    bsdtar -cf - --format=newc --exclude lib/modules/6.12.0 ${exclude[@]+"${exclude[@]}"} "@$before" |
        bsdtar -cf - --format=newc --uid 0 --gid 0 @- -C "$product" lib/modules/6.12.0 ${extra[@]+"${extra[@]}"} |
        gzip -n >"$after"
    python3 -B - "$(dirname "$0")/../../rootfs" "$before" "$after" "$product" "$out" "$stage" <<'PY'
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
if sys.argv[6]:
    stage = Path(sys.argv[6])
    for path in stage.rglob("*"):
        name = str(path.relative_to(stage))
        if name in ("bin/mount", "bin/umount"):
            # The boot archive already maps /bin to usr/bin.
            assert expected["bin"] == (0o120777, b"usr/bin")
            assert path.readlink().as_posix() == "../usr/bin/rustbox-primitives"
            assert (stage / "usr" / name).readlink().as_posix() == "rustbox-primitives"
        elif path.is_symlink() and name.startswith(("usr/bin/", "sbin/")):
            expected[name] = path.lstat().st_mode, path.readlink().as_posix().encode()
        elif path.is_symlink():
            assert expected[name] == (0o120777, path.readlink().as_posix().encode()), name
        elif path.is_file():
            expected[name] = path.stat().st_mode, path.read_bytes()
    assert {n for n in actual if n.startswith("usr/bin/")} == {
        "usr/bin/" + p.name for p in (stage / "usr/bin").iterdir()
    } | {"usr/bin/probe", "usr/bin/zpk"}
    expected["etc/tmpfiles.d"] = (0o40755, b"")
    for name in ("etc/modules", "etc/tmpfiles.d/rustbox-test.conf"):
        expected[name] = (0o100644, (Path(sys.argv[5]) / name).read_bytes())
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
        if [[ -n $stage ]]; then grep -q '^RUSTBOX_INIT_PASS ' "$run/serial.log"; fi
        if [[ ${EXTENDED_MODULES:-0} == 1 ]]; then
            grep -q '^RUSTBOX_EXTENDED_PASS 26 modules' "$run/serial.log"
        fi
        for tag in "$kind" MODULE DEPENDENCY MOUNT VOLUME NETWORK GATEWAY DELIVERY NAMESPACE ZPK BOOT; do
            grep -q "^RUSTBOX_${tag}_PASS " "$run/serial.log"
        done
    done
done
if [[ ${EXTENDED_MODULES:-0} == 1 ]]; then
    lean --run "$(dirname "$0")/../../../proofs/ModuleChain.lean" "$out"/*/serial.log
fi
