#!/usr/bin/env python3
"""Compare credential-free GSS operations against the pinned Linux shared library."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().with_name("gss.c")
NAMES = ("", "HTTP@localhost", "host", "user", "user@EXAMPLE.TEST", "a/b@EXAMPLE.TEST",
         r"a\@b@EXAMPLE.TEST", "http@127.0.0.1")
SHARED = Path("/usr/lib/x86_64-linux-gnu/libgssapi_krb5.so.2")
LIBRARIES = ("gssapi_krb5", "krb5", "k5crypto", "krb5support", "keyutils")


def check(build, providers):
    counts, outputs = {}, sha256()
    archives = [providers / f"lib{name}.a" for name in LIBRARIES] if providers else []
    def hashes():
        return {p.name: sha256(p.read_bytes()).hexdigest() for p in archives}
    pinned = hashes()
    shared_digest = sha256(SHARED.read_bytes()).hexdigest()
    with TemporaryDirectory() as temp:
        stage = Path(temp)
        headers = stage / "include/gssapi"
        headers.mkdir(parents=True)
        for directory, name in (("generic", "gssapi_ext.h"), ("krb5", "gssapi_krb5.h")):
            (headers / name).symlink_to((build / "source/src/lib/gssapi" / directory / name).resolve(strict=True))
        config = stage / "krb5.conf"
        config.write_text("[libdefaults]\n default_realm = EXAMPLE.TEST\n dns_lookup_kdc = false\n"
                          " dns_lookup_realm = false\n rdns = false\n")
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", KRB5_CONFIG=str(config), KRB5CCNAME="MEMORY:tests")
        for cc in ("gcc", "clang-18"):
            executables = []
            for mode in (("shared", "static") if providers else ("shared",)):
                exe = stage / (cc + mode)
                flags = [SHARED] if mode == "shared" else [
                    "-static", "-Wl,--start-group", *(providers / f"lib{name}.a" for name in LIBRARIES),
                    "-lcom_err", "-lresolv", "-ldl", "-lpthread", "-Wl,--end-group"]
                subprocess.run([cc, "-I" + str(headers.parent), "-I" + str(build / "obj/include"),
                                "-I" + str(build / "source/src/include"), "-O2", "-Wall", "-Wextra", "-Werror",
                                SOURCE, *flags, "-o", exe], check=True)
                dynamic = subprocess.check_output(["readelf", "-d", exe])
                if (b"libgssapi_krb5.so" in dynamic) != (mode == "shared") or (mode == "static" and b"NEEDED" in dynamic):
                    raise ValueError(f"unexpected dependency set for {mode}")
                executables.append(exe)
            count = 0
            for kind, name in product(("", "x", "xx"), NAMES):
                results = [subprocess.run([exe, kind, name], env=env, capture_output=True) for exe in executables]
                oracle = results[0]
                if any(r.returncode or (r.stdout, r.stderr) != (oracle.stdout, oracle.stderr) for r in results):
                    raise ValueError(f"{cc} GSS name comparison failed for {kind!r}, {name!r}: "
                                     f"{[(r.returncode, r.stdout, r.stderr) for r in results]}")
                outputs.update(oracle.stdout + b"\0" + oracle.stderr)
                count += 1
            counts[cc] = count
    if pinned != hashes() or sha256(SHARED.read_bytes()).hexdigest() != shared_digest:
        raise ValueError("a client library changed during the GSS comparisons")
    result = dict(cases=counts, compared_static=bool(providers), output_sha256=outputs.hexdigest(),
                headers_build=str(build), shared_sha256=shared_digest,
                c_source_sha256=sha256(SOURCE.read_bytes()).hexdigest())
    if providers:
        result["provider_sha256"] = pinned
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("build", type=Path, help="directory containing the matching source and configured obj trees")
    cli.add_argument("--providers", type=Path, help="compare the five static provider archives with shared GSS")
    a = cli.parse_args()
    print(json.dumps(check(a.build, a.providers), indent=2, sort_keys=True))
