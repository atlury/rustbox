"""Compare GMP 6.3.0 C test identities with the upstream Automake sources."""
import hashlib
from pathlib import Path
import re
import sys
import tarfile


def programs(source):
    digest = hashlib.sha256(Path(source).read_bytes()).hexdigest()
    if digest != "a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898":
        sys.exit("expected the pinned GMP 6.3.0 tar.xz")
    paths = set()
    with tarfile.open(source, "r:xz") as tar:
        for group in ("", "mpn", "mpz", "mpq", "mpf", "rand", "misc"):
            root = Path("tests") / group
            data = tar.extractfile(f"gmp-6.3.0/{root}/Makefile.am").read().decode()
            data = data.replace("\\\n", " ")
            lists = re.findall(r"^check_PROGRAMS\s*=\s*(.+)$", data, re.M)
            if len(lists) != 1 or "TESTS = $(check_PROGRAMS)" not in data.splitlines():
                sys.exit(f"unexpected test declarations in {root}")
            paths.update(str(root / name) for name in lists[0].split())
    if len(paths) != 178:
        sys.exit(f"unexpected suite size {len(paths)}")
    return paths


def check(names, arch, trace):
    actual = {}
    for row in Path(trace).read_text().splitlines():
        if not row.startswith("GMP_RESULT "):
            continue
        _, name, outcome = row.split()
        if name in actual:
            sys.exit(f"duplicate {arch} result for {name}")
        actual[name] = outcome
    expected = dict.fromkeys(names, "PASS")
    if arch == "aarch64":
        expected["tests/mpn/t-addaddmul"] = "SKIP"
    if actual != expected:
        sys.exit(f"{arch} mismatches {sorted(expected.items() ^ actual.items())}")
    print(arch, len(names), "upstream test identities and outcomes matched")


if __name__ == "__main__":
    source, arm, x86 = sys.argv[1:]
    names = programs(source)
    check(names, "aarch64", arm)
    check(names, "x86_64", x86)
