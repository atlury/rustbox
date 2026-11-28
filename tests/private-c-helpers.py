#!/usr/bin/env python3
"""Remove private C functions at rustc diagnostics and exercise the surviving C export."""
# SPDX-License-Identifier: 0BSD
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_closed_inlines import direct_sites
from build_private_c_helpers import apply
from check_cargo_private_inlines import digest

MODULE = b"""
unsafe extern "C" fn old(p: *const u8) -> u8 { other(p) }
unsafe extern "C" fn other(p: *const u8) -> u8 { p.read() }
unsafe extern "C" fn live(value: u8) -> u8 { value.rotate_left(1) }
#[no_mangle]
pub unsafe extern "C" fn public(value: u8) -> u8 { live(value) }
"""
DRIVER = """
#include <stdint.h>
extern uint8_t public(uint8_t);
int main(void) {
    for (unsigned i = 0; i < 256; ++i)
        if (public(i) != (uint8_t)((i << 1) | (i >> 7))) return 1;
    return 0;
}
"""


def check():
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "lib.rs").write_bytes(b"mod leaf;\n")
        leaf = root / "leaf.rs"
        leaf.write_bytes(MODULE)
        (root / "check.c").write_text(DRIVER)
        sources = {name: digest(root / name) for name in ("lib.rs", "leaf.rs")}
        rustc = ["rustc", "--crate-name", "fixture", "--crate-type", "staticlib", "--edition=2021"]
        sites = direct_sites(root, sources, rustc, root)
        changes, facts = apply(root, sources, sites)
        assert set(changes) == {"leaf.rs"} and facts["raw_pointer_types_removed"] == 2
        assert set(facts["dead_sites"]["leaf.rs"]) == {"old", "other"}
        for data in (MODULE, changes["leaf.rs"]):
            leaf.write_bytes(data)
            subprocess.run([*rustc, "-Awarnings", "-O", "lib.rs", "-o", "libfixture.a"], cwd=root, check=True)
            subprocess.run(["cc", "check.c", "libfixture.a", "-o", "check"], cwd=root, check=True)
            subprocess.run([root / "check"], check=True)
        print(json.dumps(dict(cases=256, raw_pointer_types_removed=2, versions_tested=2)))


if __name__ == "__main__":
    check()
