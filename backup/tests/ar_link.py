#!/usr/bin/env python3
"""Linux differential archive and linker regression. Run with the path to rustbox."""
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile


def run(args, data=None):
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def inspect(path):
    has_map = Path(path).read_bytes()[8:24].rstrip() == b"/"
    return has_map, run(["ar", "t", path]), run(["nm", "-s", path])


def check(binary):
    def compile_object(name, source):
        run(["cc", "-x", "c", "-c", "-", "-o", name], source)

    local = "only_local_symbols.o"
    public = "api.o"
    compile_object(local, b"static int value __attribute__((used)) = 1;")
    compile_object(public, b"int api(void) { return 7; }")
    compile_object("main.o", b"int main(void) { return 0; }")
    compile_object("caller.o", b"int api(void); int main(void) { return api() != 7; }")
    run(["strip", "-s", "-o", "stripped.o", local])
    Path("odd").write_bytes(b"odd")
    Path("data").write_bytes(b"\x7fELFordinary data")
    rng = random.Random(713)
    pool = [local, public, "stripped.o", "odd", "data"]
    cases = [[], [local], [public], ["stripped.o"], ["data"], ["odd", public, local]]
    cases.extend(rng.sample(pool, rng.randrange(len(pool) + 1)) for _ in range(64))
    for i, members in enumerate(cases):
        flags = ["rcs", "rc", "rcS", "rcSs", "rcsS"][i % 5]
        for prefix, path in [([], "gnu.a"), ([binary], "rb.a")]:
            Path(path).unlink(missing_ok=True)
            run(prefix + ["ar", flags, path, *members])
        for rebuild in (False, True):
            if rebuild:
                for prefix, path in [([], "gnu.a"), ([binary], "rb.a")]:
                    cmd = ["ranlib", "-D", path] if i % 2 else ["ar", "ts", path]
                    assert run(prefix + cmd) == b""
            assert inspect("gnu.a") == inspect("rb.a"), (i, flags, members, rebuild)
            if rebuild:
                main = "caller.o" if public in members else "main.o"
                results = []
                for archive in ["gnu.a", "rb.a"]:
                    proc = subprocess.run(["cc", main, archive, "-o", "linked"], capture_output=True)
                    results.append((proc.returncode, proc.stderr.replace(archive.encode(), b"lib.a")))
                    if proc.returncode == 0:
                        run(["./linked"])
                assert results[0] == results[1], (i, members, results)
                if any(name.endswith(".o") for name in members):
                    assert results[1][0] == 0, (i, members, results[1])
    print(f"{len(cases)} archive workloads, each checked before and after index rebuilding")
    for flags, members in [("cDPrsT", [public, local]), ("rcT", [local]), ("rcsT", ["data"])]:
        results = []
        for prefix in [[], [binary]]:
            run(prefix + ["ar", flags, "thin.a", *members])
            results.append(inspect("thin.a"))
            if public in members:
                run(["ld", "-r", "caller.o", "thin.a", "-o", "resolved.o"])
                run(["cc", "resolved.o", "-o", "linked"])
                run(["./linked"])
            os.unlink("thin.a")
        assert results[0] == results[1], flags

    Path("kernel").mkdir()
    os.link(public, "kernel/api.o")
    run([binary, "ar", "cDPrST", "kernel/built-in.a", "kernel/api.o"])
    run([binary, "ar", "cDPrST", "vmlinux.a", "kernel/built-in.a", local])
    os.unlink("kernel/built-in.a")
    run([binary, "ar", "mPiT", "kernel/api.o", "vmlinux.a"])
    assert run(["ar", "t", "vmlinux.a"]).splitlines() == [b"kernel/api.o", os.fsencode(local)]
    run(["ld", "-r", "--whole-archive", "vmlinux.a", "--no-whole-archive", "-o", "vmlinux.o"])
    run(["cc", "caller.o", "vmlinux.o", "-o", "linked"])
    run(["./linked"])


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    os.environ["LC_ALL"] = "C"
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        check(binary)
