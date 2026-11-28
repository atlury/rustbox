#!/usr/bin/env python3
"""Compile byte-string conversions composed with FFI sharing and check the C caller's bytes."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path
import os
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import legacy_checked_c_strings as legacy
from build_ffi_cohort import NAME, LEGACY_LITERALS, NATIVE_LITERALS, transform
from check_cargo_private_inlines import digest

LEAF = r'''
type Number = ::core::ffi::c_uint;
type Count = Number;
extern "C" { fn inspect(n: *const Count, bytes: *const ::core::ffi::c_char) -> Count; }
#[no_mangle]
pub unsafe extern "C" fn NAME() -> Count {
    let count: Count = 17;
    inspect(&count, b"x\xffBYTE_RANGE\0" as *const u8 as *const ::core::ffi::c_char)
}
'''
CALLER = """
#include <assert.h>
extern unsigned left(void), right(void);
unsigned inspect(const unsigned *n, const unsigned char *s) {
    assert(*n == 17 && s[0] == 'x' && s[1] == 255);
    for (unsigned byte = 1; byte <= 255; ++byte)
        assert(s[byte + 1] == byte);
    assert(s[257] == 0);
    return *n;
}
int main(void) { assert(left() == 17 && right() == 17); }
"""


def check(mode, existing):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        header = b"#![allow(dead_code)]\npub mod left;\npub mod right;\n"
        (root / "lib.rs").write_bytes(legacy.crate_root(header, header) if existing else header)
        byte_range = "".join(f"\\x{byte:02x}" for byte in range(1, 256))
        for name in ("left", "right"):
            (root / (name + ".rs")).write_text(LEAF.replace("NAME", name).replace("BYTE_RANGE", byte_range))
        (root / "caller.c").write_text(CALLER)
        sources = {p.name:digest(p) for p in root.glob("*.rs")}
        env = dict(os.environ)
        if mode == LEGACY_LITERALS:
            env["RUSTUP_TOOLCHAIN"] = legacy.MODE
        for side in ("control", "candidate"):
            if side == "candidate":
                edits, receipt = transform(root, sources, None, [NAME, mode])
                facts = receipt["ffi_passes"][mode]["facts"]
                assert facts["raw_pointer_types_removed"] == 4 and facts["raw_ffi_pointer_extractions"] == 2
                assert receipt["raw_pointer_types_removed"] > 4
                for name, data in edits.items():
                    (root / name).write_bytes(data)
                if mode == LEGACY_LITERALS:
                    assert (root / "lib.rs").read_bytes().count(legacy.MACRO) == 1
            subprocess.run(["rustc", "--edition=2021", "-O", "--crate-type=staticlib", "lib.rs", "-o", "fixture.a"], cwd=root, env=env, check=True)
            subprocess.run(["cc", "caller.c", "fixture.a", "-o", "check"], cwd=root, check=True)
            subprocess.run([root / "check"], cwd=root, check=True)
    print(mode, "existing validator" if existing else "fresh crate", "passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    check(NATIVE_LITERALS, False)
    if args.legacy:
        check(LEGACY_LITERALS, False)
        check(LEGACY_LITERALS, True)
