"""Verify the chosen upstream providers in an isolated, diskless guest."""
from pathlib import Path
import shutil
import sys
import tempfile
from provider import HERE, PROFILES, overlay, providers
from nine import boot, fixture

def prepare(root, arch, stage, packages):
    fixture(packages, root, arch, ("af_packet", "veth", "dummy"))
    # Remove the reference guest's network binaries and libraries before staging.
    for path in ("usr/sbin/sshd", "usr/bin/ssh-keygen", "usr/lib/ssh/sshd-auth",
                 "usr/lib/ssh/sshd-session", "usr/lib/libcrypto.so.3", "usr/lib/libz.so.1",
                 "usr/lib/libz.so.1.4", "lib/libc.musl-" + arch + ".so.1", "lib/ld-musl-" + arch + ".so.1"):
        (root / path).unlink()
    providers.install(overlay(arch, cache, PROFILES), root)
    providers.install(providers.build(arch, cache, HERE / "fixture.sha256",
                                      {"dnsmasq": {"usr/sbin/dnsmasq": "usr/sbin/dnsmasq"}}), root)
    for name in ("rustbox-accounts", "rustbox-primitives", "rust-init"):
        shutil.copy(stage / name, root / "rb")
    for name in ("useradd", "passwd", "agetty", "ssh", "ssh-keygen", "ip"):
        (root / "rb" / name).symlink_to((stage / name).readlink())
    shutil.copy(HERE / "guest.sh", root / "init")

if __name__ == "__main__":
    arch, stage, packages, cache, log = sys.argv[1:]
    with tempfile.TemporaryDirectory() as tmp:
        boot(Path(tmp), arch, Path(stage), Path(packages), Path(log), prepare, console_login=True, lan=False)
        output = Path(log).read_text()
        if "root account is locked" not in output or "sulogin: Timed out" not in output:
            raise SystemExit("expected locked-account rescue timeout")
        if output.count("DHCPACK(srv0)") < 3:
            raise SystemExit("missing lease acknowledgement")
