#!/usr/bin/env python3
"""Link both Rust modules against the same C objects and test cross-module writes and storage identity."""
# SPDX-License-Identifier: 0BSD
import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_scalar_alias_chains import STATICS, transform
from check_cargo_private_inlines import digest

LEAF = """
pub use crate::objects::State;
type Context = State;
extern "C" {
    static mut cursor: *mut *mut Context;
    static mut current: *mut u8;
    static first_byte: *const u8;
}
"""
DRIVER = """
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
struct State { unsigned char n; };
static unsigned char bytes[2] = {255, 0};
unsigned char *current;
const unsigned char * const first_byte = bytes;
struct State **cursor;
extern void owner_set(unsigned char *, struct State **);
extern unsigned int consumer_read(void);
extern void consumer_clear(void);
extern void *owner_address(void);
extern void *consumer_address(void);
static unsigned int observe(void) {
    return *current + 256u * (*cursor)->n + 65536u * *first_byte;
}
int main(void) {
    assert(owner_address() == &current && consumer_address() == &current);
    for (unsigned int i=0; i<256; ++i) {
        bytes[1]=(unsigned char)i;
        struct State state={(unsigned char)(255-i)}, *item=&state;
        owner_set(bytes+1, &item);
        assert(current == bytes+1 && cursor == &item);
        assert(consumer_read() == observe());
        consumer_clear();
        assert(current == NULL && cursor == NULL);
    }
    puts("256 shared-storage cases passed");
}
"""


def check(cc):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "lib.rs").write_text('pub mod first; pub mod second; pub mod objects { #[repr(C)] pub struct State { pub n:u8 } }')
        (root / "first.rs").write_text(LEAF + """
#[no_mangle] pub unsafe extern "C" fn owner_set(p: *mut u8, s: *mut *mut State) {current=p;cursor=s;}
#[no_mangle] pub unsafe extern "C" fn owner_address() -> *mut *mut u8 {&raw mut current}
""")
        (root / "second.rs").write_text(LEAF + """
#[no_mangle] pub unsafe extern "C" fn consumer_read() -> u32 {
    *current as u32 + 256 * (**cursor).n as u32 + 65536 * *first_byte as u32
}
#[no_mangle] pub unsafe extern "C" fn consumer_clear() {current=core::ptr::null_mut();cursor=core::ptr::null_mut();}
#[no_mangle] pub unsafe extern "C" fn consumer_address() -> *mut *mut u8 {&raw mut current}
""")
        (root / "driver.c").write_text(DRIVER)
        observed = []
        for modified in (False, True):
            if modified:
                sources = {p.name: digest(p) for p in root.glob("*.rs")}
                edits, receipt = transform(root, sources, name=STATICS)
                assert receipt["raw_pointer_types_removed"] == 4
                assert set(receipt["scalar_ffi"]) == {"current","cursor","first_byte"}
                for name, data in edits.items():
                    (root / name).write_bytes(data)
            subprocess.run(["rustc","--edition=2021","-O","--crate-type=staticlib","lib.rs","-o","fixture.a"], cwd=root, check=True)
            subprocess.run([cc,"driver.c","fixture.a","-o","observe"], cwd=root, check=True)
            observed.append(subprocess.check_output([root / "observe"]))
        assert observed[0] == observed[1] == b"256 shared-storage cases passed\n"
        print("256 C storage identity and mutation cases passed before and after sharing")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--cc", default="cc")
    check(cli.parse_args().cc)
