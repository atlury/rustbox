#!/usr/bin/env python3
"""Check the shared translated msghdr/iovec layouts against glibc and live local socket I/O."""
# SPDX-License-Identifier: 0BSD
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from share_socket_message_layouts import definitions, HEADER, VECTOR, substitute, PINS
from verify_unused_type_rebase import ROOT, digest

FIXTURE = ROOT / "tests/socket-message-layouts"
INPUT = ROOT / "work/analysis/curl-8.23.0/translations/c2rust-0.22.1/curl-8.23.0-stable/src/lib/cshutdn.rs"


def verify():
    raw = INPUT.read_bytes()
    layouts = definitions(raw)
    header, vector = (layouts[n][0] for n in (HEADER, VECTOR))
    aliases = b"pub type size_t = usize;\npub type __socklen_t = ::core::ffi::c_uint;\npub type socklen_t = __socklen_t;\n"
    with TemporaryDirectory() as tmp:
        crate = Path(tmp)
        shutil.copyfile(FIXTURE / "probe.rs", crate / "lib.rs")
        for name in ("a", "b", "c"):
            v = b"pub use crate::a::iovec;\n" if name == "c" else vector
            (crate / (name + ".rs")).write_bytes(aliases + v + header)
        sources = {p.name:digest(p) for p in crate.glob("*.rs")}
        edits, record = substitute(crate,sources)
        if set(edits) != {"b.rs","c.rs"} or record["raw_pointer_types_removed"] != 7:
            raise ValueError("unexpected three-module layout projection")
        for module,data in edits.items():
            (crate/module).write_bytes(data)
        result={}
        for rust in ("1.99.0","nightly-2023-04-15"):
            obj = crate / (rust + ".a")
            subprocess.run(["rustc","+"+rust,"--edition=2021","--crate-type=staticlib","-Cpanic=abort","-Copt-level=2",
                            "-Dunsafe-op-in-unsafe-fn",crate/"lib.rs","-o",obj],check=True)
            for cc in ("gcc","clang-18"):
                exe=crate / cc
                subprocess.run([cc,"-std=c11","-O2","-Wall","-Wextra","-Werror",FIXTURE/"compare.c",obj,
                                "-ldl","-lpthread","-lm","-o",exe],check=True)
                data = subprocess.check_output([exe])
                checked = subprocess.check_output(["valgrind","--quiet","--error-exitcode=95",exe])
                if data != checked or data.split() != [b"561",b"13"]:
                    raise ValueError("incomplete socket message ABI or data checks")
                result[rust+"/"+cc] = dict(datagrams=561, layout_properties=13, memcheck=True)
        multi = subprocess.check_output(["gcc","-print-multiarch"],text=True).strip()
        headers = Path("/usr/include")/multi
        return dict(compilers=result, declaration_sha256=PINS, driver_sha256=digest(FIXTURE/"compare.c"),
                    probe_sha256=digest(FIXTURE/"probe.rs"),headers={f:digest(headers/f) for f in
                    ("bits/socket.h","bits/types/struct_iovec.h")})


if __name__ == "__main__":
    print(json.dumps(verify(),sort_keys=True,indent=2))
