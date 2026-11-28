#!/usr/bin/env python3
"""Replace GNU diff's two sentinel-based edit-script walks with bounded Rust slices."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path

from build_checked_errno import replay
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER

MODULE = "src/normalized_source/src/analyze.rs"
MARKER = ".rustbox-diff-script-runs"
HELPER = ROOT / "compat/diffutils/script_runs.rs"
CANONICAL = ROOT / "work/upstream/diffutils-3.12/src/analyze.c"

BRIDGE = b"""
unsafe fn diff_changed_lines(file: &file_data) -> &[bool] {
    // diff_2_files allocates and initializes both flag arrays before shift_boundaries.
    unsafe { core::slice::from_raw_parts(file.changed, file.buffered_lines as usize) }
}

unsafe fn diff_build_script(files: &[file_data; 2], ed: bool) -> *mut change {
    let old = unsafe { diff_changed_lines(&files[0]) };
    let new = unsafe { diff_changed_lines(&files[1]) };
    let mut script = core::ptr::null_mut();
    diff_script_runs(old, new, ed, |i, j, removed, inserted| {
        script = unsafe { add_change(i as lin, j as lin, removed as lin, inserted as lin, script) };
    });
    script
}
"""
CALL = b"""        let mut script = diff_build_script(&(*cmp).file, output_style == OUTPUT_ED);
"""


def substitute(crate, sources):
    path = crate / MODULE
    if MODULE not in sources or digest(path) != sources[MODULE]:
        raise ValueError("expected the selected diff analysis module")
    src = path.read_bytes()
    first = src.index(b'unsafe extern "C" fn build_reverse_script(')
    last = src.index(b'unsafe extern "C" fn briefly_report(', first)
    dispatch = src.index(b'        let mut script: *mut change = if output_style', last)
    end = src.index(b'        if ignore_blank_lines ', dispatch)
    if (sha256(src[first:last]).hexdigest() != "0c5f615f4e45cedc2576e2b167814855cc1422550e1bd7b33c369fb8195ddaf9"
            or sha256(src[dispatch:end]).hexdigest() != "a9daf51ebc71fe8ad44969e35c72617db123429b000d430896b557d5523cb5c8"
            or b"pub file: [file_data; 2]" not in src):
        raise ValueError("unrecognized edit-script functions, caller or fixed-size file pair")
    helper = HELPER.read_bytes()
    result = src[:first] + helper + BRIDGE + src[last:dispatch] + CALL + src[end:]
    return {MODULE: result}, dict(raw_pointer_types_removed=len(POINTER.findall(src)) - len(POINTER.findall(result)),
                                  old_offset_calls=src[first:last].count(b".offset("),
                                  helper_sha256=digest(HELPER), canonical_sha256=digest(CANONICAL))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("mounted", "link", "output"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.mounted:
        compile_mounted_sources(args.mounted, substitute, MARKER, allow_identical=False)
    elif args.link and args.output:
        inputs = json.loads(args.link.read_bytes())["source_library_sha256"]
        key, = (k for k in inputs if k.endswith("/libdiffutils_3_12_normalized_audit.a"))
        stage_selected_archive(args.link, args.output, key, MARKER, Path(__file__).name, linux_scratch=True)
        replay(args.link, key, args.output, transform=substitute)
    else:
        parser.error("supply --link and --output")
