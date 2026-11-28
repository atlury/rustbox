#!/usr/bin/env python3
"""Exercise scalar aliases, a shared C layout and mutable C storage through the same mixed program."""
# SPDX-License-Identifier: 0BSD
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_ffi_cohort import NAME, SHARED, STATICS, ORDER, transform
from check_cargo_private_inlines import digest
from qualify_ffi_cohort import finished

ROOT = """
#[repr(C)] pub struct State { pub value: ::core::ffi::c_uint }
pub mod objects { pub use crate::State; }
pub mod left;
pub mod right;
"""
LEAF = """
pub use crate::objects::State;
type Basic = ::core::ffi::c_uint;
type Count = Basic;
extern "C" {
    fn add(p: *mut Count, n: Count);
    fn inspect(p: *const State) -> Count;
    static mut active: *mut State;
}
"""
DRIVER = """
#include <assert.h>
#include <stdint.h>
struct State { unsigned value; };
struct State *active;
void add(unsigned *p, unsigned n) { *p += n; }
unsigned inspect(const struct State *p) { return p->value; }
unsigned left(struct State *);
unsigned right(struct State *);
int main(void) {
    for (unsigned i = 0; i < 256; ++i) {
        struct State a = {i}, b = {i + 7};
        assert(left(&a) == i + 1 && active == &a);
        assert(right(&b) == i + 9 && active == &b);
    }
}
"""


def verify_batch_progress(root):
    groups = [["first", "second"], ["third"]]
    assert finished(root, groups) == 0
    receipt = root / "cohort-1.json"
    rows = dict(verified={"first": {}}, unchanged={}, failures={})
    receipt.write_text(json.dumps(rows))
    assert finished(root, groups) == 0
    rows["failures"]["second"] = "compiler failure"
    receipt.write_text(json.dumps(rows))
    assert finished(root, groups) == 1
    rows["unchanged"]["first"] = "conflicting archive status"
    receipt.write_text(json.dumps(rows))
    try:
        finished(root, groups)
    except ValueError:
        pass
    else:
        raise AssertionError("conflicting statuses counted as a complete batch")


def run(cc):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        verify_batch_progress(root)
        (root/"lib.rs").write_text(ROOT)
        for i, name in enumerate(("left", "right"), start=1):
            body = f"""
#[no_mangle]
pub unsafe extern "C" fn {name}(p: *mut State) -> Count {{
    active = p;
    add(&mut (*p).value, {i});
    inspect(active)
}}
"""
            (root/(name+".rs")).write_text(LEAF + body)
        (root/"driver.c").write_text(DRIVER)
        sources = {p.name:digest(p) for p in root.glob("*.rs")}
        for compiled in ("control","candidate"):
            if compiled == "candidate":
                edits, result = transform(root, sources, None, ORDER)
                passes = result["ffi_passes"]
                assert [passes[k]["facts"]["raw_pointer_types_removed"] for k in ORDER] == [1,1,1]
                assert passes[NAME]["after"] == passes[SHARED]["before"]
                assert passes[SHARED]["after"] == passes[STATICS]["before"]
                assert result["raw_pointer_types_removed"] == 3
                assert all(sources[k] == digest(root/k) for k in sources)
                for k,data in edits.items():
                    (root/k).write_bytes(data)
            subprocess.run(["rustc","--edition=2021","-O","--crate-type=staticlib","lib.rs","-o","fixture.a"],cwd=root,check=True)
            subprocess.run([cc,"driver.c","fixture.a","-o","observe"],cwd=root,check=True)
            subprocess.run([root/"observe"],check=True)
        print("256 mixed C/Rust cases passed on both control and combined sources")


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cc",default="cc")
    run(cli.parse_args().cc)
