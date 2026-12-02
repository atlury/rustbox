#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Extract POSIX BRE/ERE regex and fnmatch test vectors from Sortix os-test into rustbox-core."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OS_TEST = ROOT / "work" / "standards" / "os-test"
OUT_RS = ROOT / "crates" / "rustbox-core" / "tests" / "os_test_posix.rs"


def unescape_c_str(raw: str) -> bytes:
    """Decode concatenated C string literals cleanly to raw bytes."""
    # Join adjacent "..." "..." chunks
    chunks = re.findall(r'"((?:\\.|[^"\\])*)"', raw, flags=re.S)
    out = bytearray()
    for chunk in chunks:
        i = 0
        while i < len(chunk):
            b = chunk[i]
            if b != "\\":
                out.extend(chunk[i].encode("utf-8"))
                i += 1
                continue
            i += 1
            if i >= len(chunk):
                break
            c = chunk[i]
            i += 1
            if c == "n":
                out.append(0x0A)
            elif c == "r":
                out.append(0x0D)
            elif c == "t":
                out.append(0x09)
            elif c == "a":
                out.append(0x07)
            elif c == "b":
                out.append(0x08)
            elif c == "f":
                out.append(0x0C)
            elif c == "v":
                out.append(0x0B)
            elif c in ("\\", '"', "'", "?"):
                out.append(ord(c))
            elif c in "01234567":
                oct_s = c
                for _ in range(2):
                    if i < len(chunk) and chunk[i] in "01234567":
                        oct_s += chunk[i]
                        i += 1
                    else:
                        break
                out.append(int(oct_s, 8) & 0xFF)
            elif c == "x":
                hex_s = ""
                while i < len(chunk) and chunk[i] in "0123456789abcdefABCDEF" and len(hex_s) < 2:
                    hex_s += chunk[i]
                    i += 1
                out.append(int(hex_s or "0", 16) & 0xFF)
            else:
                out.append(ord(c))
    return bytes(out)


def rust_byte_lit(b: bytes) -> str:
    parts = []
    for x in b:
        if x == 0x5C:
            parts.append(r"\\")
        elif x == 0x22:
            parts.append(r'\"')
        elif x == 0x0A:
            parts.append(r"\n")
        elif x == 0x0D:
            parts.append(r"\r")
        elif x == 0x09:
            parts.append(r"\t")
        elif 0x20 <= x <= 0x7E:
            parts.append(chr(x))
        else:
            parts.append(f"\\x{x:02x}")
    return 'b"' + "".join(parts) + '"'


def extract_fnmatch() -> tuple[list[tuple[str, bytes, bytes, bool]], list[str]]:
    fdir = OS_TEST / "fnmatch"
    cases: list[tuple[str, bytes, bytes, bool]] = []
    skipped_files: list[str] = []
    for p in sorted(fdir.glob("*.c")):
        txt = p.read_text(encoding="utf-8", errors="replace")
        # fnmatch_noflags covers C-locale flags=0 tests (skip non-C utf8, casefold, FNM_*, nonstandard extensions, collating symbols [=..=]/[. .] not yet implemented if unsupported - track cleanly)
        if any(k in txt for k in ("FNM_", "setlocale", "/*[nonstandard]*/")):
            skipped_files.append(p.name)
            continue
        if p.name.startswith("utf8-") or "casefold" in p.name or "noescape" in p.name or "periodslash" in p.name:
            skipped_files.append(p.name)
            continue
        # Only parse simple match("...", "...") and reject("...", "...") calls
        for m in re.finditer(
            r'\b(match|reject)\(\s*((?:"(?:\\.|[^"\\])*"\s*)+),\s*((?:"(?:\\.|[^"\\])*"\s*)+)\s*\)\s*;',
            txt,
            flags=re.S,
        ):
            fn, p_raw, t_raw = m.group(1), m.group(2), m.group(3)
            cases.append((p.name, unescape_c_str(p_raw), unescape_c_str(t_raw), fn == "match"))
    return cases, skipped_files


def extract_regex() -> tuple[list[tuple[str, str, bool, bytes, bytes, tuple[int, int] | None]], list[str]]:
    rdir = OS_TEST / "regex"
    cases: list[tuple[str, str, bool, bytes, bytes, tuple[int, int] | None]] = []
    skipped_files: list[str] = []
    for p in sorted(rdir.glob("*.c")):
        txt = p.read_text(encoding="utf-8", errors="replace")
        if "/*[nonstandard]*/" in txt or "setlocale" in txt or p.name.startswith("utf8-"):
            skipped_files.append(p.name)
            continue
        if "REG_NOSUB" in txt or "REG_NOTBOL" in txt or "REG_NOTEOL" in txt or "eflags" in txt:
            skipped_files.append(p.name)
            continue
        # Inspect cflags
        cm = re.search(r"cflags\s*=\s*([^;]+);", txt)
        cflags_s = cm.group(1) if cm else "0"
        if re.search(r"for\s*\(|bad\(|regcomp|#if", txt):
            # Only track top-level deterministic match/reject/partial in clean files without multiple cflags mutations
            pass
        if len(re.findall(r"cflags\s*=", txt)) > 1:
            skipped_files.append(p.name)
            continue
        is_ere = "REG_EXTENDED" in cflags_s
        is_nl = "REG_NEWLINE" in cflags_s
        is_icase = "REG_ICASE" in cflags_s
        syntax = (
            ("PosixExtendedNewline" if is_nl else "PosixExtended")
            if is_ere
            else ("PosixBasicNewline" if is_nl else "PosixBasic")
        )
        # match("...", "...") and reject("...", "...")
        for m in re.finditer(
            r'\b(match|reject)\(\s*((?:"(?:\\.|[^"\\])*"\s*)+),\s*((?:"(?:\\.|[^"\\])*"\s*)+)\s*\)\s*;',
            txt,
            flags=re.S,
        ):
            kind = m.group(1)
            pat = unescape_c_str(m.group(2))
            hay = unescape_c_str(m.group(3))
            span = (0, len(hay)) if kind == "match" else None
            cases.append((p.name, syntax, is_icase, pat, hay, span))
        # partial("...", "...", m(so, eo))
        for m in re.finditer(
            r'\bpartial\(\s*((?:"(?:\\.|[^"\\])*"\s*)+),\s*((?:"(?:\\.|[^"\\])*"\s*)+),\s*m\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\)\s*\)\s*;',
            txt,
            flags=re.S,
        ):
            pat = unescape_c_str(m.group(1))
            hay = unescape_c_str(m.group(2))
            so, eo = int(m.group(3)), int(m.group(4))
            cases.append((p.name, syntax, is_icase, pat, hay, (so, eo)))
    return cases, skipped_files


def main() -> int:
    fn_cases, fn_skips = extract_fnmatch()
    re_cases, re_skips = extract_regex()

    lines = [
        "// SPDX-License-Identifier: GPL-3.0-or-later",
        "// Generated deterministically by scripts/extract_os_test_vectors.py from Sortix os-test.",
        f"// Excluded non-C-locale / flag-variant files: fnmatch={len(fn_skips)}, regex={len(re_skips)}.",
        "",
        "use rustbox_core::fnmatch_glob::fnmatch_noflags;",
        "use rustbox_core::regex_bre::{RegexSyntax, compile_regex_icase};",
        "",
        "#[test]",
        "fn os_test_fnmatch_c_locale_noflags() {",
        "    let cases: &[(&str, &[u8], &[u8], bool)] = &[",
    ]
    for src, pat, txt, expect in fn_cases:
        lines.append(
            f'        ("{src}", {rust_byte_lit(pat)}, {rust_byte_lit(txt)}, {"true" if expect else "false"}),'
        )
    lines.extend([
        "    ];",
        "    let mut failures = Vec::new();",
        "    for &(src, pat, txt, expect) in cases {",
        "        let got = fnmatch_noflags(pat, txt);",
        "        if got != expect {",
        '            failures.push(format!("{src}: fnmatch({:?}, {:?}) = {got}, expected {expect}", String::from_utf8_lossy(pat), String::from_utf8_lossy(txt)));',
        "        }",
        "    }",
        '    assert!(failures.is_empty(), "{} fnmatch failures:\\n{}", failures.len(), failures.join("\\n"));',
        "}",
        "",
        "#[test]",
        "fn os_test_regex_posix_c_locale() {",
        "    let cases: &[(&str, RegexSyntax, bool, &[u8], &[u8], Option<(usize, usize)>)] = &[",
    ])
    for src, syntax, icase, pat, hay, span in re_cases:
        span_rs = f"Some(({span[0]}, {span[1]}))" if span is not None else "None"
        lines.append(
            f'        ("{src}", RegexSyntax::{syntax}, {"true" if icase else "false"}, {rust_byte_lit(pat)}, {rust_byte_lit(hay)}, {span_rs}),'
        )
    lines.extend([
        "    ];",
        "    let mut failures = Vec::new();",
        "    for &(src, syntax, icase, pat, hay, expect) in cases {",
        "        let nl_anchor = matches!(syntax, RegexSyntax::PosixBasicNewline | RegexSyntax::PosixExtendedNewline);",
        "        let compiled = compile_regex_icase(pat, syntax, icase);",
        "        match (compiled, expect) {",
        "            (Err(e), _) => {",
        '                failures.push(format!("{src}: compile {:?} failed: {}", String::from_utf8_lossy(pat), String::from_utf8_lossy(e)));',
        "            }",
        "            (Ok(re), Some((eso, eeo))) => {",
        "                match re.find_next_captures(hay, 0, nl_anchor) {",
        "                    Some((gso, geo, _)) if (gso, geo) == (eso, eeo) => {}",
        "                    other => failures.push(format!(",
        '                        "{src}: match({:?}, {:?}) got {other:?}, expected Some(({eso}, {eeo}))",',
        "                        String::from_utf8_lossy(pat), String::from_utf8_lossy(hay)",
        "                    )),",
        "                }",
        "            }",
        "            (Ok(re), None) => {",
        "                if let Some((gso, geo, _)) = re.find_next_captures(hay, 0, nl_anchor) {",
        "                    failures.push(format!(",
        '                        "{src}: reject({:?}, {:?}) unexpectedly matched ({gso}, {geo})",',
        "                        String::from_utf8_lossy(pat), String::from_utf8_lossy(hay)",
        "                    ));",
        "                }",
        "            }",
        "        }",
        "    }",
        '    assert!(failures.is_empty(), "{} regex failures:\\n{}", failures.len(), failures.join("\\n"));',
        "}",
    ])
    OUT_RS.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_RS}: fnmatch={len(fn_cases)} cases (skipped {len(fn_skips)} files), regex={len(re_cases)} cases (skipped {len(re_skips)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
