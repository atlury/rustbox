#!/usr/bin/env python3
"""Compare bounded cp transfer, sparse-block, and special-output cases."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile


def main():
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    payloads = {
        "empty": b"",
        "short": b"copy data\n",
        "zeros": bytes(131073),
        "mixed": b"a" * 512 + bytes(65536) + b"b" * 512 + bytes(131072),
        "unaligned": b"head" + bytes(65536) + b"tail" + bytes(65537),
        "sparse-empty-extents": bytes(262144),
        "sparse-leading": bytes(131072) + b"a" * 4096,
        "sparse-trailing": b"a" * 4096 + bytes(131072),
        "sparse-between": b"a" * 4096 + bytes(131072) + b"z" * 4096 + bytes(65536),
    }
    policies = [[], ["--reflink=never"], ["--sparse=always"], ["--sparse=never"]]
    cases = [(name, payload, options, "destination")
             for name, payload in payloads.items() for options in policies]
    for output in ["/dev/null", "/dev/full"]:
        if Path(output).exists():
            cases.extend((output, payloads["mixed"], options, output) for options in policies)
            cases.extend(("sparse-to-" + output, payloads["sparse-leading"], options, output)
                         for options in policies)
    passed = 0
    for name, payload, options, output in cases:
        results = []
        for command in ([str(oracle)], [str(candidate), "cp"]):
            with tempfile.TemporaryDirectory(prefix="rbox-cp-data-") as work:
                root = Path(work)
                # Write every byte so the input starts as an allocated file;
                # this exercises the zero scanner independently of SEEK_HOLE.
                if name.startswith("sparse-"):
                    with (root / "source").open("wb") as source:
                        source.truncate(len(payload))
                        for position in range(0, len(payload), 4096):
                            block = payload[position:position + 4096]
                            if any(block):
                                source.seek(position)
                                source.write(block)
                else:
                    (root / "source").write_bytes(payload)
                result = subprocess.run(command + ["--debug", *options, "source", output],
                                        cwd=root, capture_output=True, timeout=15,
                                        env={**os.environ, "LC_ALL": "C", "TZ": "UTC0"})
                snapshot = None
                if output == "destination" and (root / output).exists():
                    st = (root / output).stat()
                    snapshot = (st.st_size, st.st_blocks, (root / output).read_bytes())
                results.append((result.returncode, result.stdout, result.stderr, snapshot))
        ok = results[0] == results[1]
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'} {name} {' '.join(options)}")
        if not ok:
            for label, result in zip(["GNU", "Rbox"], results):
                print(label, "status/output:", result[:3])
                if result[3] is not None:
                    print(label, "size/blocks:", result[3][:2])
            if results[0][3] and results[1][3]:
                print("Contents equal:", results[0][3][2] == results[1][3][2])
    print(f"GNU cp data: {passed} pass, {len(cases) - passed} fail")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
