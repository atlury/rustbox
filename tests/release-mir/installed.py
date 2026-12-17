"""Compare staged binaries and count the subset of full MIR present in compact."""
import csv
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys


def artifacts(build):
    result = {}
    for mir in (build / "deps").glob("*.mir"):
        decl = build / "declarations" / (mir.stem + ".rs")
        # Cargo distinguishes e.g. the primitives library and dispatcher with
        # different hashes. Keep each declaration paired with its own MIR.
        result[mir.name] = (mir.stem.rsplit("-", 1)[0], sha256(mir.read_bytes()).digest(),
                            sha256(decl.read_bytes()).digest())
    if not result or len(set(result.values())) != len(result):
        sys.exit(f"missing or ambiguous compiler output in {build}")
    return result


if len(sys.argv) != 6 or sys.argv[1] not in ("aarch64", "x86_64"):
    sys.exit("installed.py ARCH FULL_PROOF COMPACT_BUILD FULL_USR_BIN COMPACT_USR_BIN")
arch = sys.argv[1]
proof, compact, full_bin, small_bin = map(Path, sys.argv[2:])
release = Path(arch + "-unknown-linux-musl/release")
full = proof / "build" / release
small = compact / release
for build, stage, count in ((full, full_bin, 14), (small, small_bin, 13)):
    files = [f for f in stage.iterdir() if not f.is_symlink()]
    if len(files) != count:
        sys.exit(f"unexpected executable count in {stage}")
    for f in files:
        if f.read_bytes() != (build / f.name).read_bytes():
            sys.exit(f"build mismatch for {f}")
    print(arch, count, "binaries matched,", sum(f.stat().st_size for f in files), "bytes")
inputs = artifacts(full)
subset = set(artifacts(small).values())
excluded = Counter(item[0] for item in set(inputs.values()) - subset)
if not subset < set(inputs.values()) or excluded != Counter(("rustbox_objdump", "objdump", "binbun_x86", "fARM64")):
    sys.exit("compact compiler inputs differ from full proof build")
expected = Counter((name, line, sig.rstrip(), "1") for name, item in inputs.items() if item in subset
                   for line, sig in enumerate((full / "deps" / name).read_text().splitlines(), 1)
                   if sig.startswith("fn "))
with (proof / (arch + ".tsv")).open() as table:
    actual = Counter((r["mir"], int(r["line"]), r["signature"], r["checked_here"])
                     for r in csv.DictReader(table, delimiter="\t", quoting=csv.QUOTE_NONE)
                     if inputs[r["mir"]] in subset)
if not expected or actual != expected:
    sys.exit("incomplete compact coverage in full inventory")
print(arch, len(subset), "matching compact artifact pairs,", len(actual), "of",
      len(expected), "emitted bodies checked")
