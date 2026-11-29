#!/usr/bin/env python3
"""Compare the bounded xattr header traversal with the loop extracted from canonical E2fsprogs."""
# SPDX-License-Identifier: LGPL-2.0-only
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
UPSTREAM = HERE.parents[1] / "work/upstream/e2fsprogs-1.47.4/lib"
source = (UPSTREAM / "ext2fs/ext_attr.c").read_bytes()
if sha256(source).hexdigest() != "8b875e69b1d277df0997159fb31130982e5e3fed517b9b6154544b1812276356":
    raise ValueError("unexpected E2fsprogs canonical source")
start = source.index(b"end = entries;", source.index(b"static errcode_t read_xattrs_from_buffer("))
loop = source[start:source.index(b"entry = entries;", start)]
profiles = {}
with TemporaryDirectory() as temp:
    root = Path(temp)
    c = root / "check.c"
    c.write_bytes((HERE / "compare.c").read_bytes().replace(b"/* UPSTREAM_FIND_END */", loop))
    for rust in ("1.99.0", "nightly-2023-04-15"):
        lib = root / "probe.a"
        subprocess.run(["rustc", "+" + rust, "--edition=2021", "--crate-type=staticlib", "-C", "opt-level=2",
                        "-C", "panic=abort", HERE / "probe.rs", "-o", lib], check=True)
        for cc in ("gcc", "clang-18"):
            headers = Path("/oracle") / ("oracle-" + cc) / "lib"
            flags = ["-I" + str(d) for d in (headers, headers / "ext2fs", UPSTREAM, UPSTREAM / "ext2fs")]
            exe = root / "compare"
            subprocess.run([cc, "-O2", "-Wall", "-Wextra", "-Werror", *flags, c, lib, "-ldl", "-lpthread", "-lm", "-o", exe], check=True)
            result = subprocess.check_output([exe])
            checked = subprocess.check_output(["valgrind", "--quiet", "--error-exitcode=121", exe])
            if result != checked:
                raise ValueError("Memcheck and native xattr walk disagree")
            profiles[rust + "/" + cc] = int(result)
print(json.dumps(profiles, sort_keys=True, indent=2))
