#!/usr/bin/env python3
"""Symlink as rust-lld and set RUSTBOX_LLD to the actual linker."""
import os
import sys

args = sys.argv[1:]
output = args[args.index("-o") + 1]
if "RUSTBOX_LLVM_LIB" in os.environ:
    os.environ["DYLD_LIBRARY_PATH"] = os.environ["RUSTBOX_LLVM_LIB"]
os.execv(os.environ["RUSTBOX_LLD"], ["rust-lld", *args, "-Map=" + output + ".map", "--cref"])
