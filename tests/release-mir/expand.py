#!/usr/bin/env python3
"""Collect type declarations separately from the unchanged strict release build."""
import os
from pathlib import Path
import subprocess
import sys

rustc, *args = sys.argv[1:]
if "--target" in args and "--crate-name" in args and "--out-dir" in args:
    name = args[args.index("--crate-name")+1]
    stem = name + next(a.split("=", 1)[1] for a in args if a.startswith("extra-filename="))
    directory = Path(args[args.index("--out-dir")+1]).parent / "declarations"
    directory.mkdir(exist_ok=True)
    # Only the print-only invocation uses the unstable pretty-printer.
    env = dict(os.environ, RUSTC_BOOTSTRAP=name)
    if "RUSTBOX_LLVM_LIB" in env:
        env["DYLD_LIBRARY_PATH"] = env["RUSTBOX_LLVM_LIB"]
    with (directory / (stem + ".rs")).open("wb") as out:
        subprocess.run([rustc, *[a for a in args if not a.startswith("--emit=")],
                        "-Zunpretty=expanded"], env=env, stdout=out, close_fds=False, check=True)
strict = Path(__file__).resolve().parents[1] / "archive-codecs/strict.py"
os.execv(strict, [str(strict), rustc, *args])
