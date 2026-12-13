#!/usr/bin/env python3
"""Reject unsafe target code in the codec graph, including registry dependencies."""
import os, sys

rustc, *args = sys.argv[1:]
if "--target" in args and "--crate-name" in args:
    name = args[args.index("--crate-name") + 1]
    if name not in {"libc", "rustbox_sys", "rustbox_init_abi", "rustbox_generator_abi"}:
        if "--cap-lints" in args:
            i = args.index("--cap-lints")
            del args[i:i+2]
        args = [x for x in args if not x.startswith("--cap-lints=")]
        args.extend(["-F", "unsafe_code"])
if os.getenv("RUSTBOX_LLVM_LIB"):
    os.environ["DYLD_LIBRARY_PATH"] = os.environ["RUSTBOX_LLVM_LIB"]
os.execvp(rustc, [rustc, *args])
