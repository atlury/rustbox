#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Deterministically parse POSIX.1-2024 [XBD | XSH | XCU | XRAT] HTML + os-test .api into specs/posix-2024/."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POSIX_DIR = ROOT / "work" / "standards" / "posix-2024"
OS_TEST_INCLUDE = ROOT / "work" / "standards" / "os-test" / "include"
OUT_DIR = ROOT / "specs" / "posix-2024"


def strip_tags(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def strip_preserve_lines(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", "\n", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    lines = [re.sub(r"[ \t]+", " ", l).strip() for l in s.splitlines()]
    return "\n".join(l for l in lines if l)


def split_mansect(doc: str) -> dict[str, str]:
    """Split a POSIX function/utility HTML page into {SECTION_NAME: body_html}."""
    matches = list(
        re.finditer(r"<h4[^>]*>(.*?)</h4>", doc, flags=re.I | re.S)
    )
    sections: dict[str, str] = {}
    for idx, m in enumerate(matches):
        name = strip_tags(m.group(1)).upper()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(doc)
        sections[name] = doc[start:end]
    return sections


def extract_headings(doc: str) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for m in re.finditer(r"<h[2-5][^>]*>(.*?)</h[2-5]>", doc, flags=re.I | re.S):
        inner = m.group(1)
        am = re.search(r'(?:id|name)="([^"]+)"', inner)
        anchor = am.group(1) if am else ""
        title = strip_tags(inner)
        if title:
            items.append({"anchor": anchor, "title": title})
    return items


def extract_dl_pairs(section_html: str) -> list[tuple[str, str]]:
    """Extract top-level (dt_text, dd_text) pairs inside a section."""
    pairs: list[tuple[str, str]] = []
    # Match <dt ...>...</dt> followed by <dd ...>...</dd> cleanly
    for m in re.finditer(
        r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)(?=<dt\b|</dl>)",
        section_html,
        flags=re.I | re.S,
    ):
        dt = strip_tags(m.group(1))
        dd = strip_tags(m.group(2))
        if dt:
            pairs.append((dt, dd))
    return pairs


def rustbox_applets() -> set[str]:
    lib_rs = ROOT / "src" / "lib.rs"
    return set(re.findall(r'native_applet!\("([^"]+)"\)', lib_rs.read_text(encoding="utf-8")))


def header_to_api_name(header: str) -> str:
    return header.replace("/", "_").removesuffix(".h") + ".api"


def parse_api_file(path: Path) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        kind = "declaration"
        if line.startswith("macro "):
            kind = "macro"
        elif line.startswith("type "):
            kind = "type"
        elif line.startswith("struct "):
            kind = "struct"
        elif line.startswith("union "):
            kind = "union"
        elif "struct_member" in line or "union_member" in line:
            kind = "member"
        elif line.startswith("function "):
            kind = "function"
        elif line.startswith("variable "):
            kind = "variable"
        entries.append({"kind": kind, "raw": line})
    return entries


def build_xbd() -> dict:
    bdir = POSIX_DIR / "basedefs"
    chapters = []
    for p in sorted(bdir.glob("V1_chap*.html")):
        doc = p.read_text(encoding="utf-8", errors="replace")
        heads = extract_headings(doc)
        chapters.append(
            {
                "file": p.name,
                "title": heads[0]["title"] if heads else p.stem,
                "sections": heads[1:],
            }
        )

    headers = []
    for p in sorted(bdir.glob("*.h.html")):
        doc = p.read_text(encoding="utf-8", errors="replace")
        hname = p.name.removesuffix(".html").replace("_", "/", 1) if (
            p.name.startswith(("sys_", "arpa_", "netinet_", "net_"))
        ) else p.name.removesuffix(".html")
        api_name = p.name.removesuffix(".h.html") + ".api"
        api_path = OS_TEST_INCLUDE / api_name
        api_entries = parse_api_file(api_path) if api_path.exists() else []
        secs = split_mansect(doc)
        headers.append(
            {
                "header": hname,
                "file": p.name,
                "sections": sorted(secs.keys()),
                "has_issue8_changes": "issue 8" in secs.get("CHANGE HISTORY", "").lower() or "ISSUE 8" in secs,
                "os_test_api_file": api_name if api_path.exists() else None,
                "os_test_declaration_count": len(api_entries),
            }
        )

    return {
        "schema": 1,
        "volume": "XBD (Base Definitions, POSIX.1-2024)",
        "chapters": chapters,
        "key_cross_cutting_rules": {
            "pathname_resolution": "V1_chap04.html#tag_04_16",
            "locale_posix_c": "V1_chap07.html",
            "environment_variables": "V1_chap08.html",
            "regular_expressions_bre_ere": "V1_chap09.html",
            "utility_syntax_guidelines_12_2": "V1_chap12.html#tag_12_02",
        },
        "headers": headers,
        "header_count": len(headers),
    }


def build_xsh() -> dict:
    fdir = POSIX_DIR / "functions"
    concepts = []
    for p in sorted(fdir.glob("V2_chap*.html")):
        doc = p.read_text(encoding="utf-8", errors="replace")
        heads = extract_headings(doc)
        concepts.append(
            {
                "file": p.name,
                "title": heads[0]["title"] if heads else p.stem,
                "sections": heads[1:],
            }
        )

    functions = []
    for p in sorted(fdir.glob("*.html")):
        if p.name.startswith("V2_chap") or p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        secs = split_mansect(doc)
        syn = secs.get("SYNOPSIS", "")
        headers = sorted(set(re.findall(r"#include\s*&lt;([^&\s>]+)&gt;", strip_preserve_lines(syn).replace("<", "&lt;").replace(">", "&gt;"))))
        if not headers:
            headers = sorted(set(re.findall(r"&lt;([a-zA-Z0-9_./-]+\.h)&gt;", syn)))
        errs_raw = secs.get("ERRORS", "")
        errnos = sorted(set(re.findall(r"\[(E[A-Z0-9_]+)\]", strip_tags(errs_raw))))
        functions.append(
            {
                "name": p.stem,
                "file": p.name,
                "headers": headers,
                "synopsis": strip_preserve_lines(syn),
                "errno_codes": errnos,
                "has_issue8_changes": "ISSUE 8" in secs or "issue 8" in secs.get("CHANGE HISTORY", "").lower(),
            }
        )

    return {
        "schema": 1,
        "volume": "XSH (System Interfaces, POSIX.1-2024)",
        "concepts": concepts,
        "function_count": len(functions),
        "functions": functions,
    }


def build_xcu() -> dict:
    udir = POSIX_DIR / "utilities"
    shipped = rustbox_applets()
    # Map canonical POSIX utility names onto rustbox equivalents where aliased
    alias_map = {"awk": "awk", "[": "[", "sh": "sh"}

    concepts = []
    for p in sorted(udir.glob("V3_chap*.html")):
        doc = p.read_text(encoding="utf-8", errors="replace")
        heads = extract_headings(doc)
        concepts.append(
            {
                "file": p.name,
                "title": heads[0]["title"] if heads else p.stem,
                "sections": heads[1:],
            }
        )

    utilities = []
    for p in sorted(udir.glob("*.html")):
        if p.name.startswith("V3_chap") or p.name in {"contents.html", "toc.html", "builtins-redirector.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        secs = split_mansect(doc)
        name = p.stem

        opt_sec = secs.get("OPTIONS", "")
        conforms_12_2 = "12.2 Utility Syntax Guidelines" in strip_tags(opt_sec)
        options = []
        for dt, dd in extract_dl_pairs(opt_sec):
            flags = re.findall(r"(-[A-Za-z0-9@#?])", dt)
            options.append(
                {
                    "syntax": dt,
                    "flags": flags,
                    "takes_arg": bool(re.search(r"<i\b|\[|=", dt) or len(dt.split()) > 1),
                    "summary": dd[:240],
                }
            )

        stdin_sec = strip_tags(secs.get("STDIN", ""))
        ops_sec = strip_tags(secs.get("OPERANDS", ""))
        stdin_dash = ("'-'" in stdin_sec) or ("'-'" in ops_sec) or ("standard input" in stdin_sec.lower())

        env_vars = [dt for dt, _ in extract_dl_pairs(secs.get("ENVIRONMENT VARIABLES", ""))]
        exit_sec = strip_tags(secs.get("EXIT STATUS", ""))
        conseq_sec = strip_tags(secs.get("CONSEQUENCES OF ERRORS", ""))
        ex_sec = secs.get("EXAMPLES", "")
        examples = [
            strip_preserve_lines(m.group(1))
            for m in re.finditer(r"<pre[^>]*>(.*?)</pre>", ex_sec, flags=re.I | re.S)
        ]
        rat_sec = strip_tags(secs.get("RATIONALE", ""))
        has_rat = bool(rat_sec and rat_sec.lower() not in {"none.", "none"})

        target_name = alias_map.get(name, name)
        in_rb = target_name in shipped
        utilities.append(
            {
                "name": name,
                "file": p.name,
                "in_rustbox": in_rb,
                "synopsis": strip_preserve_lines(secs.get("SYNOPSIS", "")),
                "conforms_xbd_12_2": conforms_12_2,
                "options_count": len(options),
                "options": options,
                "stdin_dash_supported": stdin_dash,
                "env_vars": env_vars,
                "exit_status": exit_sec[:400],
                "consequences_of_errors": conseq_sec[:320],
                "examples_count": len(examples),
                "examples": examples[:5],
                "has_inline_rationale": has_rat,
                "has_issue8_changes": "ISSUE 8" in secs or "issue 8" in secs.get("CHANGE HISTORY", "").lower(),
            }
        )

    return {
        "schema": 1,
        "volume": "XCU (Shell and Utilities, POSIX.1-2024)",
        "concepts": concepts,
        "utility_count": len(utilities),
        "rustbox_overlap_count": sum(1 for u in utilities if u["in_rustbox"]),
        "utilities": utilities,
    }


def build_xrat() -> dict:
    rdir = POSIX_DIR / "xrat"
    chapters = []
    for p in sorted(rdir.glob("*.html")):
        if p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        heads = extract_headings(doc)
        vol = "GENERAL"
        if "_xbd_" in p.name:
            vol = "XBD"
        elif "_xsh_" in p.name:
            vol = "XSH"
        elif "_xcu_" in p.name:
            vol = "XCU"
        chapters.append(
            {
                "file": p.name,
                "volume": vol,
                "title": heads[0]["title"] if heads else p.stem,
                "section_count": max(0, len(heads) - 1),
                "sections": heads[1:],
            }
        )

    # Also cross-index utility rationale chapters mentioned in XCU
    return {
        "schema": 1,
        "volume": "XRAT (Rationale, POSIX.1-2024)",
        "chapter_count": len(chapters),
        "chapters": chapters,
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    xbd = build_xbd()
    xsh = build_xsh()
    xcu = build_xcu()
    xrat = build_xrat()

    for name, payload in (
        ("xbd.json", xbd),
        ("xsh.json", xsh),
        ("xcu.json", xcu),
        ("xrat.json", xrat),
    ):
        p = OUT_DIR / name
        p.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {p} ({p.stat().st_size} bytes)")

    print(
        f"Summary: XBD headers={xbd['header_count']}, XSH functions={xsh['function_count']}, "
        f"XCU utilities={xcu['utility_count']} (in rustbox: {xcu['rustbox_overlap_count']}), "
        f"XRAT chapters={xrat['chapter_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
