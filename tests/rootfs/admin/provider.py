"""Build optional upstream admin and network overlays for a staged Rustbox root."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import providers

def keep(*paths):
    return {path: path for path in paths}

def libs(*names):
    return {"usr/lib/" + name + ".*": "usr/lib/" + name for name in names}

PROFILES = {
    "admin": {
        "shadow": {**keep("etc/login.defs", "usr/bin/chage"),
                   **{"usr/sbin/" + name: "usr/bin/" + name for name in
                      "groupadd groupdel groupmod usermod userdel pwck grpck".split()}},
        "shadow-login": keep("bin/login"),
        "util-linux-login": keep("sbin/sulogin"),
        "musl-utils": keep("usr/bin/getent"),
        "linux-pam": {**libs("libpam.so.0", "libpam_misc.so.0"),
                      **keep("usr/lib/security/pam_unix.so", "usr/lib/security/pam_nologin.so",
                             "usr/lib/security/pam_deny.so", "usr/sbin/unix_chkpwd")},
        "libbsd": libs("libbsd.so.0"),
        "libmd": libs("libmd.so.0"),
        "logrotate": {"usr/sbin/logrotate": "usr/bin/logrotate"},
        "popt": libs("libpopt.so.0"),
        "acl-libs": libs("libacl.so.1"),
    },
    "lan": {
        "dhcpcd": keep("sbin/dhcpcd", "etc/dhcpcd.conf", "usr/lib/dhcpcd/dhcpcd-run-hooks",
                       "usr/lib/dhcpcd/dhcpcd-hooks/20-resolv.conf"),
        "iproute2-minimal": {"sbin/ip": "usr/bin/ip-full"},
        "libelf": {"usr/lib/libelf-*.so": "usr/lib/libelf.so.1"},
        "libmnl": libs("libmnl.so.0"),
        "libcap2": libs("libcap.so.2"),
        "zstd-libs": libs("libzstd.so.1"),
        "zlib": libs("libz.so.1"),
    },
    "wifi": {
        "iw": {"usr/sbin/iw": "usr/bin/iw"},
        "wpa_supplicant": keep("sbin/wpa_supplicant", "sbin/wpa_cli"),
        "libnl3": libs("libnl-3.so.200", "libnl-genl-3.so.200"),
        "libssl3": keep("usr/lib/libssl.so.3"),
        "libcrypto3": keep("usr/lib/libcrypto.so.3"),
        "dbus-libs": libs("libdbus-1.so.3"),
        "pcsc-lite-libs": keep("usr/lib/libpcsclite.so.1", "usr/lib/libpcsclite_real.so.1"),
    },
    "openssh": {
        "openssh-client-default": {"usr/bin/ssh": "usr/bin/openssh"},
        "openssh-server": keep("usr/sbin/sshd", "usr/lib/ssh/sshd-session", "usr/lib/ssh/sshd-auth"),
        "libcrypto3": keep("usr/lib/libcrypto.so.3"),
        "zlib": libs("libz.so.1"),
    },
}

def overlay(arch, cache, profiles, download=False):
    files = dict(providers.MUSL)
    for name in profiles:
        files.update(PROFILES[name])
    lock = HERE / "SHA256SUMS"
    if download:
        providers.fetch(arch, cache, lock, community={"shadow", "shadow-login"})
    entries = providers.build(arch, cache, lock, files, providers.MUSL_LINK)
    if "admin" in profiles:
        entries["etc/pam.d/login"] = (HERE / "login.pam").read_bytes()
        entries["etc/pam.d/other"] = b"".join(kind + b" required pam_deny.so\n" for kind in
                                             (b"auth", b"account", b"password", b"session"))
    return entries

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("arch", choices=["x86_64", "aarch64"])
    p.add_argument("cache", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("profiles", nargs="+", choices=PROFILES)
    p.add_argument("--fetch", action="store_true")
    args = p.parse_args()
    entries = overlay(args.arch, args.cache, args.profiles, args.fetch)
    providers.pack(entries, args.output)
    print(args.arch, len(entries), "paths,", sum(len(v) for v in entries.values() if isinstance(v, bytes)), "file bytes")
