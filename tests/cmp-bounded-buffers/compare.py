#!/usr/bin/env python3
"""Compare bounded Rust cmp helpers with the two original GNU C functions."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from build_cmp_buffers import CANONICAL, HELPER
from check_cargo_private_inlines import digest

SETUP = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef ptrdiff_t idx_t;
typedef struct incomplete *word;
#ifndef __linux__
static void *rawmemchr(const void *src, int byte) {
    const unsigned char *p=src;
    while (*p != (unsigned char)byte) ++p;
    return (void *)p;
}
#endif
"""
WRAPPER = r"""
size_t reference(const unsigned char *left, size_t n, const unsigned char *right, size_t m, size_t *lines) {
    size_t common=n<m?n:m, capacity=common+sizeof(word)+1;
    char *a=calloc(capacity,1), *b=calloc(capacity,1);
    assert(a && b);
    memcpy(a,left,common); memcpy(b,right,common);
    size_t first=memcmp(a,b,common) ? (size_t)block_compare((word const *)a,(word const *)b) : common;
    *lines=(size_t)count_newlines(a,(idx_t)first);
    assert(memcmp(a,left,common)==0 && a[common]==0);
    free(a);free(b);
    return first;
}
"""


def compare(cc):
    src = CANONICAL.read_text()
    if digest(CANONICAL) != "9fc2b64cecfaa008fde27ec0ee177b8a17ac3b05d851e06e40f6db62e276d42c":
        raise ValueError("unexpected canonical GNU cmp source")
    start = src.index("static idx_t\nblock_compare (")
    end = src.index("/* Put into BUF", start)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "reference.c").write_text(SETUP + src[start:end] + WRAPPER)
        subprocess.run([cc, "-O2", "-c", "reference.c", "-o", "reference.o"], cwd=root, check=True)
        subprocess.run(["rustc", "--edition=2021", "-O", Path(__file__).with_name("compare.rs").resolve(),
                        "-C", "link-arg=reference.o", "-o", "compare"], cwd=root,
                       env=dict(os.environ, RUSTBOX_CMP_HELPER=str(HELPER)), check=True)
        total = int(subprocess.check_output([root / "compare"]))
        if total != 341**2 + 140:
            raise ValueError(f"incomplete GNU cmp comparison: {total}")
        return dict(cases=total, compiler=cc, canonical_sha256=digest(CANONICAL), helper_sha256=digest(HELPER))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default="cc")
    print(json.dumps(compare(parser.parse_args().cc), sort_keys=True))
