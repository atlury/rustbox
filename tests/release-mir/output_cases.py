"""Observe errors with each installed ELF, including failed diagnostics."""
from pathlib import Path
import os, subprocess, sys
from offline_guest import run

bins = "awk bc bison flex jq m4 pkgconf rust-init rustbox-accounts rustbox-archive rustbox-elf rustbox-primitives sed"
if (Path(sys.argv[1])/"aarch64/full/usr/bin/objdump").exists():
    bins += " objdump"
aliases = "agetty crontab getty klogd logger syslogd udhcpc"


def prepare(root, build):
    if sys.platform == "darwin":
        os.environ["DYLD_LIBRARY_PATH"] = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()+"/lib"
    binary = (root/"rb/rust-init").read_bytes()
    arch = {183:"aarch64", 62:"x86_64"}[int.from_bytes(binary[18:20], "little")]
    target = arch + "-unknown-linux-musl"
    deps = build/target/"release/deps"
    if (deps.parent/"rust-init").read_bytes() != binary:
        raise ValueError("init ABI build mismatch")
    lib, = deps.glob("librustbox_init_abi-*.rlib")
    subprocess.run(["rustc", "--edition=2024", "--target", target, "-C", "panic=abort",
                    "-C", "linker=rust-lld", "-C", "lto=fat", "-C", "opt-level=s",
                    "-L", f"dependency={deps}", "--extern", f"rustbox_init_abi={lib}",
                    str(Path(__file__).with_name("output.rs")), "-o", root/"writer"], check=True)
    return """
cd /tmp
check() {
    want=$1; shift
    rc=0
    "$@" </dev/null || rc=$?
    test "$rc" = "$want"
}
for size in 0 1 511 512 513 4097; do
    i=writer-$size
    : >later
    check 0 /writer "$size" >out 2>/dev/full
    test "$(busybox wc -c <out)" = "$size"
    test "$(busybox cat later)" = suffixdone
    : >later
    if test "$size" = 0; then code=0; wanted=suffixdone; else code=1; wanted=done; fi
    check "$code" /writer "$size" >/dev/full 2>err
    test "$(busybox cat err)" = cleanup
    test "$(busybox cat later)" = "$wanted"
done
for cmd in """ + bins + """; do
    i=invalid-$cmd
    case $cmd in awk) code=2;; jq) code=3;; *) code=1;; esac
    check "$code" /rb/$cmd --rb-invalid >out 2>err
    test ! -s out && test -s err || exit 1
    check "$code" /rb/$cmd --rb-invalid >out 2>/dev/full
    test ! -s out
    case $cmd in jq|rustbox-*) continue;; esac
    i=version-$cmd
    check 0 /rb/$cmd --version >out 2>err
    test -s out && test ! -s err || exit 1
    check "$code" /rb/$cmd --version >/dev/full 2>/dev/full
    check "$code" /rb/$cmd --version 1>&- 2>/dev/null
    check 0 /rb/$cmd --version >out 2>&-
    test -s out
done
for cmd in env nice; do
    i=closed-$cmd
    check 0 /rb/$cmd /bin/sh -c 'test ! -e /proc/self/fd/1' 1>&-
    check 0 /rb/$cmd /bin/sh -c 'echo inherited' >out
    test "$(busybox cat out)" = inherited
done
i=closed-output
check 0 /rb/true 1>&-
check 1 /rb/true --version 1>&- 2>&-
check 1 /rb/printf x 1>&- 2>&-
check 1 /rb/cat /proc/version 1>&- 2>&-
check 1 /rb/rust-init status 1>&- 2>&-
check 2 /rb/rust-init "$(busybox printf '\\377')" >out 2>err
test ! -s out && test ! -s err || exit 1
for cmd in true rust-init; do
    /rb/$cmd --version <&- >out 2>&-
    test -s out
done
for cmd in rust-init """ + aliases + """; do
    i=alias-$cmd
    check 0 /rb/$cmd --version >out 2>err
    printf 'rust-init 1.0.2\\n' >expected
    busybox cmp out expected
    test ! -s err
    check 1 /rb/$cmd --version >/dev/full 2>err
    check 1 /rb/$cmd --version 1>&- 2>err
done
for cmd in true false; do
    i=diagnostic-$cmd
    for flag in --version --help; do
        check 1 /rb/$cmd "$flag" >/dev/full 2>/dev/full
    done
done
"""


run("output", bins + " " + aliases + " true false env nice printf cat", prepare)
