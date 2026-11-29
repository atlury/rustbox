#!/usr/bin/env python3
"""Check libcurl's form/list ABI and cross-module uses with the canonical C header."""
# SPDX-License-Identifier: curl
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from check_cargo_private_inlines import digest
from share_curl_form_layouts import FORM, HEADERS, LIST, OFF_T, declarations, substitute

CRATE = ROOT / "work/analysis/curl-8.23.0/translations/c2rust-0.22.1/curl-8.23.0-stable"
CURL = ROOT / "work/upstream/curl-8.23.0/include"
DRIVER = Path(__file__).with_name("probe.c")


def check():
    source = (CRATE / "src/lib/altsvc.rs").read_bytes()
    decl = declarations(source)
    assert decl.keys() == {FORM, LIST}
    list_type, form_type = decl[LIST][0], decl[FORM][0]
    records = []
    for name in (LIST, FORM):
        fields = re.findall(rb"^    pub (\w+): (.*),$", decl[name][0], re.M)
        records.extend([f"size_of::<{name}>()", f"align_of::<{name}>()"])
        for field, ty in fields:
            records.extend([f"offset_of!({name}, {field.decode()})", f"size_of::<{ty.decode()}>()"])
    counts = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for mode in ("local", "shared-list"):
            folder = root / mode
            folder.mkdir()
            modules = ["first.rs", "second.rs", "third.rs"]
            prefix = OFF_T + b"\n"
            for i, module in enumerate(modules):
                node = list_type if i == 0 or mode == "local" else b"pub use crate::first::curl_slist;\n"
                (folder / module).write_bytes(prefix + node + form_type)
            (folder / "lib.rs").write_text("#![allow(non_camel_case_types)]\npub mod first; pub mod second; pub mod third;\n")
            inputs = {m: digest(folder / m) for m in modules}
            edits, proof = substitute(folder, inputs)
            assert proof["raw_pointer_types_removed"] == (22 if mode == "local" else 18)
            for module, data in edits.items():
                (folder / module).write_bytes(data)
            # A second pass cannot count either of the removed definitions again.
            assert not substitute(folder, {m: digest(folder / m) for m in modules})[0]
            entry = folder / "lib.rs"
            with entry.open("a") as stream:
                stream.write("use std::mem::{align_of, offset_of, size_of};\nuse first::{curl_slist, curl_httppost, curl_off_t};\n")
                stream.write("#[no_mangle] pub extern \"C\" fn layout(i: usize) -> usize { [" + ", ".join(records) + "].get(i).copied().unwrap_or(usize::MAX) }\n")
                stream.write("""
#[no_mangle]
pub extern "C" fn visit(form: &mut second::curl_httppost, list: &mut third::curl_slist) -> i64 {
    let same_form: &mut first::curl_httppost = form;
    let same_list: &mut second::curl_slist = list;
    if same_form.contentheader != same_list || same_form.contentslength != 9 { return -1; }
    same_form.more = same_form.next;
    same_form.flags += 1;
    same_list.data = same_form.name;
    same_form.contentlen
}
""")
            obj = folder / "layout.o"
            subprocess.run(["rustc", "+1.99.0", "--edition=2021", "--crate-type=lib", "--emit=obj", "-C", "opt-level=2",
                            "-C", "panic=abort", entry, "-o", obj], check=True)
            for cc in ("gcc", "clang-18"):
                exe = folder / cc
                subprocess.run([cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-deprecated-declarations",
                                "-I" + str(CURL), DRIVER, obj, "-o", exe], check=True)
                observed = int(subprocess.check_output([exe]))
                if observed != len(records):
                    raise ValueError("canonical C and Rust fields differ")
                counts[mode + "/" + cc] = dict(layout_measurements=observed, linked_record_cases=4)
    return dict(headers=HEADERS, profiles=counts, rustc="1.99.0", c_driver_sha256=digest(DRIVER))


if __name__ == "__main__":
    print(json.dumps(check(), indent=2, sort_keys=True))
