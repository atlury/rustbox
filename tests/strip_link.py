#!/usr/bin/env python3
"""Compare GNU and Rustbox strip -x on a relocatable object and an archive."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args, source=None):
    return subprocess.run(args, input=source, check=True, stdout=subprocess.PIPE).stdout


def check(binary):
    run("cc", "-g", "-O0", "-x", "c", "-c", "-", "-o", "library.o", source=b"""
static int values[] = {2, 19, 35};
static int *selected = &values[2];
extern int increment(int);
int value(void) { return increment(*selected); }
""")
    run("cc", "-x", "c", "-c", "-", "-o", "main.o", source=b"""
int value(void);
int increment(int n) { return n + 2; }
int main(void) { return value() != 37; }
""")
    run("ar", "rcs", "library.a", "library.o")
    for source in ("library.o", "library.a"):
        stripped = "stripped" + Path(source).suffix
        for prefix in ([], [binary]):
            run(*prefix, "strip", "-x", "-o", stripped, source)
            run("cc", "main.o", stripped, "-o", "linked")
            run("./linked")
            assert b".debug_info" not in run("readelf", "-SW", stripped)
    print("GNU and Rustbox stripped objects and archives linked and ran")


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    os.environ["LC_ALL"] = "C"
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        check(binary)
