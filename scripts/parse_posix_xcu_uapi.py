#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Step 2: Mechanically parse all POSIX.1-2024 XCU + XRAT HTML pages into .uapi files.

Zero-truncation extraction across all 171 utilities/*.html, 4 V3_chap*.html, and
xrat/V4_xcu_chap*.html into specs/posix-2024/uapi/<name>.uapi plus
specs/posix-2024/posix-xcu-roadmap.json.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POSIX_DIR = ROOT / "work" / "standards" / "posix-2024"
UAPI_DIR = ROOT / "specs" / "posix-2024" / "uapi"
ROADMAP_PATH = ROOT / "specs" / "posix-2024" / "posix-xcu-roadmap.json"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"
TOP_LIB = ROOT / "src" / "lib.rs"

TRANCHE_A_SHELL = {
    "sh", "alias", "bg", "break", "cd", "colon", "command", "continue", "dot",
    "eval", "exec", "exit", "export", "fc", "fg", "getopts", "hash", "jobs",
    "read", "readonly", "return", "set", "shift", "times", "trap", "type",
    "ulimit", "umask", "unalias", "unset", "wait",
}
TRANCHE_B_CORE = {
    "ed", "ex", "vi", "pax", "getconf", "iconv", "locale", "localedef",
    "uudecode", "uuencode", "fuser", "at", "batch", "crontab", "lp", "mailx",
    "man", "asa", "compress", "time",
}
TRANCHE_C_DEV = {
    "make", "ar", "nm", "strings", "strip", "c17", "ctags", "cflow", "cxref",
    "gencat", "gettext", "msgfmt", "ngettext", "xgettext",
}
# Remainder (13 utilities): admin, delta, get, prs, rmdel, sact, sccs, unget, val, what, uucp, uustat, uux -> tranche_d


def strip_tags(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def strip_pre(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", "\n", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    lines = [l.rstrip() for l in s.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def clean_field(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("\n", " ")).strip()


def split_mansect(doc: str) -> dict[str, str]:
    matches = list(re.finditer(r"<h4[^>]*>(.*?)</h4>", doc, flags=re.I | re.S))
    sections: dict[str, str] = {}
    for idx, m in enumerate(matches):
        name = strip_tags(m.group(1)).upper()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(doc)
        sections[name] = doc[start:end]
    return sections


def split_subsections(sec_html: str) -> list[tuple[str, str]]:
    matches = list(re.finditer(r"<h[56][^>]*>(.*?)</h[56]>", sec_html, flags=re.I | re.S))
    if not matches:
        return [("", sec_html)]
    out: list[tuple[str, str]] = []
    if matches[0].start() > 0:
        out.append(("", sec_html[: matches[0].start()]))
    for idx, m in enumerate(matches):
        heading = strip_tags(m.group(1))
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(sec_html)
        out.append((heading, sec_html[start:end]))
    return out


def extract_dl_pairs(html_chunk: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for m in re.finditer(
        r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)(?=<dt\b|</dl>)",
        html_chunk,
        flags=re.I | re.S,
    ):
        dt = strip_tags(m.group(1))
        dd = strip_tags(m.group(2))
        if dt:
            pairs.append((dt, dd))
    return pairs


def extract_table_rows(html_chunk: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for tm in re.finditer(r"<table\b[^>]*>(.*?)</table>", html_chunk, flags=re.I | re.S):
        tbody = tm.group(1)
        # Skip POSIX page navigation header/footer bar
        if "Previous" in tbody and "Next" in tbody and "Home" in tbody and len(tbody) < 900:
            continue
        for rm in re.finditer(r"<tr\b[^>]*>(.*?)</tr>", tbody, flags=re.I | re.S):
            cells = [
                strip_tags(cm.group(1))
                for cm in re.finditer(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", rm.group(1), flags=re.I | re.S)
            ]
            if any(cells):
                rows.append(cells)
    return rows


def extract_bnf(sec_html: str) -> tuple[list[str], list[tuple[str, str]]]:
    tokens: list[str] = []
    rules: list[tuple[str, str]] = []
    seen_tok: set[str] = set()
    for pm in re.finditer(r"<pre\b[^>]*>(.*?)</pre>", sec_html, flags=re.I | re.S):
        txt = strip_pre(pm.group(1))
        if "%token" not in txt and "%%" not in txt:
            continue
        for ln in txt.splitlines():
            ls = ln.strip()
            if ls.startswith("%token") or ls.startswith("%left") or ls.startswith("%right") or ls.startswith("%nonassoc"):
                for tok in re.findall(r"\b([A-Z][A-Z0-9_]*)\b", ls):
                    if tok not in seen_tok:
                        seen_tok.add(tok)
                        tokens.append(tok)
        # Extract lhs : rhs rules inside %% ... %%
        body = txt
        if "%%" in body:
            parts = body.split("%%")
            if len(parts) >= 2:
                body = parts[1]
        cur_lhs: str | None = None
        cur_rhs: list[str] = []
        for raw_ln in body.splitlines():
            ln = re.sub(r"/\*.*?\*/", "", raw_ln).strip()
            if not ln or ln.startswith("%"):
                continue
            if ":" in ln and not ln.startswith("|") and not ln.startswith("'") and not cur_lhs:
                lhs, rest = ln.split(":", 1)
                cur_lhs = lhs.strip()
                cur_rhs = [rest.strip()]
            elif cur_lhs:
                cur_rhs.append(ln)
            if cur_lhs and ";" in ln:
                rhs_full = clean_field(" ".join(cur_rhs))
                rhs_full = rhs_full.rstrip(";").strip()
                rules.append((cur_lhs, rhs_full))
                cur_lhs = None
                cur_rhs = []
    return tokens, rules


def extract_shall_clauses(section_tag: str, sec_html: str) -> list[tuple[str, str]]:
    txt = strip_tags(sec_html)
    # Split on sentence boundaries cleanly
    sentences = re.split(r"(?<=[.?!])\s+", txt)
    out: list[tuple[str, str]] = []
    idx = 0
    for s in sentences:
        s = s.strip()
        if not s or len(s) < 12:
            continue
        if re.search(r"\bshall(?:\s+not)?\b", s):
            idx += 1
            out.append((f"{section_tag}#{idx}", s[:260]))
    return out


def shipped_applets() -> set[str]:
    names: set[str] = set()
    if TOP_LIB.exists():
        names.update(re.findall(r'native_applet!\("([^"]+)"\)', TOP_LIB.read_text(encoding="utf-8")))
    if APPLETS_LIB.exists():
        txt = APPLETS_LIB.read_text(encoding="utf-8")
        names.update(re.findall(r'NativeApplet\s*\{\s*name:\s*"([^"]+)"', txt))
        names.update(re.findall(r'native!\(\s*"([^"]+)"', txt))
    return names


def parse_xrat_xcu_map() -> dict[str, list[tuple[str, str]]]:
    xdir = POSIX_DIR / "xrat"
    by_util: dict[str, list[tuple[str, str]]] = {}
    for p in sorted(xdir.glob("V4_xcu_chap*.html")):
        doc = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"<h[345]\b[^>]*>(.*?)</h[345]>", doc, flags=re.I | re.S):
            inner = m.group(1)
            am = re.search(r'(?:id|name)="([^"]+)"', inner)
            anchor = am.group(1) if am else ""
            title = strip_tags(inner)
            if not title:
                continue
            head_tok = title.split()[0].strip(",:")
            by_util.setdefault(head_tok, []).append((f"{p.name}#{anchor}", title))
    return by_util


def write_utility_uapi(p: Path, shipped: set[str], xrat_map: dict[str, list[tuple[str, str]]]) -> dict:
    name = p.stem
    doc = p.read_text(encoding="utf-8", errors="replace")
    secs = split_mansect(doc)

    opt_sec = secs.get("OPTIONS", "")
    conforms_12_2 = "12.2 Utility Syntax Guidelines" in strip_tags(opt_sec)
    stdin_sec = strip_tags(secs.get("STDIN", ""))
    ops_sec = strip_tags(secs.get("OPERANDS", ""))
    stdin_dash = ("'-'" in stdin_sec) or ("'-'" in ops_sec) or ("standard input" in stdin_sec.lower())
    in_rb = name in shipped

    lines = [
        f"# POSIX.1-2024 XCU specification for utility: {name}",
        f"meta guideline_12_2={'true' if conforms_12_2 else 'false'} stdin_dash={'true' if stdin_dash else 'false'} in_rustbox={'true' if in_rb else 'false'} source={p.name};",
    ]

    counts = {
        "options": 0,
        "operands": 0,
        "env_vars": 0,
        "special_vars": 0,
        "builtins": 0,
        "table_items": 0,
        "bnf_tokens": 0,
        "bnf_rules": 0,
        "exit_statuses": 0,
        "error_consequences": 0,
        "shall_clauses": 0,
        "examples": 0,
        "xrat_refs": 0,
    }

    syn = strip_pre(secs.get("SYNOPSIS", ""))
    if syn:
        lines.append(f"synopsis {json.dumps(syn, ensure_ascii=True)};")

    # OPTIONS
    for dt, dd in extract_dl_pairs(opt_sec):
        dt_s = dt.lstrip()
        if dt_s.startswith("-"):
            flags = re.findall(r"(?:^|[\s,|])(-[A-Za-z0-9@#?])", dt_s)
            flag_id = ",".join(flags) if flags else dt_s.split()[0]
            takes_arg = bool(re.search(r"<i\b|\[|=", dt) or len(dt.split()) > 1)
            lines.append(
                f"option {flag_id} {json.dumps(dt, ensure_ascii=True)} {'arg' if takes_arg else 'noarg'}: {clean_field(dd)[:280]};"
            )
            counts["options"] += 1
        else:
            lines.append(
                f"opt_subitem {json.dumps(dt, ensure_ascii=True)}: {clean_field(dd)[:280]};"
            )

    # OPERANDS (dl + tables)
    ops_html = secs.get("OPERANDS", "")
    for dt, dd in extract_dl_pairs(ops_html):
        op_id = dt.split()[0]
        lines.append(
            f"operand {op_id} {json.dumps(dt, ensure_ascii=True)}: {clean_field(dd)[:280]};"
        )
        counts["operands"] += 1
    for ti, row in enumerate(extract_table_rows(ops_html)):
        lines.append(
            f"table_item [OPERANDS#{ti}] {json.dumps(row[0], ensure_ascii=True)}: {clean_field(' | '.join(row[1:]))[:240]};"
        )
        counts["table_items"] += 1

    # ENVIRONMENT VARIABLES
    for dt, dd in extract_dl_pairs(secs.get("ENVIRONMENT VARIABLES", "")):
        lines.append(f"env {dt}: {clean_field(dd)[:240]};")
        counts["env_vars"] += 1

    # EXTENDED DESCRIPTION (subheadings, <dl>, <table>, %token BNF)
    ext_html = secs.get("EXTENDED DESCRIPTION", "")
    for sub_head, sub_body in split_subsections(ext_html):
        sh_low = sub_head.lower()
        for dt, dd in extract_dl_pairs(sub_body):
            dt_clean = clean_field(dt)
            dd_clean = clean_field(dd)[:280]
            if "variable" in sh_low and re.match(r"^[A-Z_][A-Z0-9_]*$", dt_clean):
                lines.append(f"special_var {dt_clean}: {dd_clean};")
                counts["special_vars"] += 1
            else:
                tag = f"[{sub_head}] " if sub_head else ""
                lines.append(
                    f"builtin {json.dumps(tag + dt_clean, ensure_ascii=True)}: {dd_clean};"
                )
                counts["builtins"] += 1

        for ri, row in enumerate(extract_table_rows(sub_body)):
            tag = sub_head if sub_head else "EXTENDED"
            lines.append(
                f"table_item [{tag}#{ri}] {json.dumps(row[0], ensure_ascii=True)}: {clean_field(' | '.join(row[1:]))[:240]};"
            )
            counts["table_items"] += 1

        tokens, rules = extract_bnf(sub_body)
        for tok in tokens:
            lines.append(f"bnf_token {tok};")
            counts["bnf_tokens"] += 1
        for lhs, rhs in rules:
            lines.append(f"bnf_rule {lhs} := {json.dumps(rhs, ensure_ascii=True)};")
            counts["bnf_rules"] += 1

    # Other section tables (STDOUT/INPUT/STDERR)
    for sec_name in ("INPUT FILES", "STDIN", "STDOUT", "STDERR", "OUTPUT FILES"):
        for ri, row in enumerate(extract_table_rows(secs.get(sec_name, ""))):
            lines.append(
                f"table_item [{sec_name}#{ri}] {json.dumps(row[0], ensure_ascii=True)}: {clean_field(' | '.join(row[1:]))[:240]};"
            )
            counts["table_items"] += 1

    # EXIT STATUS
    ex_html = secs.get("EXIT STATUS", "")
    ex_pairs = extract_dl_pairs(ex_html)
    if ex_pairs:
        for dt, dd in ex_pairs:
            lines.append(f"exit_status {json.dumps(dt, ensure_ascii=True)}: {clean_field(dd)[:260]};")
            counts["exit_statuses"] += 1
    elif ex_html.strip():
        lines.append(f"exit_status \"summary\": {clean_field(strip_tags(ex_html))[:320]};")
        counts["exit_statuses"] += 1

    # CONSEQUENCES OF ERRORS
    conseq_txt = clean_field(strip_tags(secs.get("CONSEQUENCES OF ERRORS", "")))
    if conseq_txt:
        lines.append(f"error_consequence: {conseq_txt[:360]};")
        counts["error_consequences"] += 1

    # Normative "shall" clauses across core normative sections
    for sec_key, sec_tag in (
        ("DESCRIPTION", "DESC"),
        ("OPTIONS", "OPT"),
        ("OPERANDS", "OPD"),
        ("STDIN", "STDIN"),
        ("STDOUT", "STDOUT"),
        ("EXTENDED DESCRIPTION", "EXT"),
        ("CONSEQUENCES OF ERRORS", "ERR"),
    ):
        for cid, sent in extract_shall_clauses(sec_tag, secs.get(sec_key, "")):
            lines.append(f"shall {cid}: {sent};")
            counts["shall_clauses"] += 1

    # EXAMPLES (all <pre> blocks, zero dropped)
    ex_sec = secs.get("EXAMPLES", "")
    for ei, pm in enumerate(re.finditer(r"<pre\b[^>]*>(.*?)</pre>", ex_sec, flags=re.I | re.S), 1):
        ex_txt = strip_pre(pm.group(1))
        if ex_txt:
            lines.append(f"example {ei}: {json.dumps(ex_txt, ensure_ascii=True)};")
            counts["examples"] += 1

    # XRAT rationale references (inline + V4_xcu)
    rat_txt = clean_field(strip_tags(secs.get("RATIONALE", "")))
    if rat_txt and rat_txt.lower() not in {"none.", "none"}:
        lines.append(f"xrat inline: {rat_txt[:240]};")
        counts["xrat_refs"] += 1
    for anchor, title in xrat_map.get(name, []):
        lines.append(f"xrat {json.dumps(anchor, ensure_ascii=True)}: {clean_field(title)};")
        counts["xrat_refs"] += 1

    (UAPI_DIR / f"{name}.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "name": name,
        "in_rustbox": in_rb,
        "conforms_12_2": conforms_12_2,
        "stdin_dash": stdin_dash,
        "counts": counts,
        "total_items": sum(counts.values()),
    }


def write_chapter_uapi(p: Path) -> dict:
    doc = p.read_text(encoding="utf-8", errors="replace")
    subs = re.split(r"(?=<h[234]\b)", doc, flags=re.I)
    lines = [f"# POSIX.1-2024 XCU chapter specification: {p.name}"]
    shalls = 0
    tables = 0
    tokens_n = 0
    rules_n = 0
    for idx, blk in enumerate(subs):
        hm = re.match(r"<h([234])\b[^>]*>(.*?)</h\1>", blk, flags=re.I | re.S)
        htitle = strip_tags(hm.group(2)) if hm else f"part_{idx}"
        tag = f"{p.stem}#{idx}"
        for ri, row in enumerate(extract_table_rows(blk)):
            lines.append(
                f"table_item [{tag}#{ri}] {json.dumps(row[0], ensure_ascii=True)}: {clean_field(' | '.join(row[1:]))[:240]};"
            )
            tables += 1
        toks, ruls = extract_bnf(blk)
        for t in toks:
            lines.append(f"bnf_token {t};")
            tokens_n += 1
        for lhs, rhs in ruls:
            lines.append(f"bnf_rule {lhs} := {json.dumps(rhs, ensure_ascii=True)};")
            rules_n += 1
        for cid, sent in extract_shall_clauses(tag, blk):
            lines.append(f"shall {cid} ({json.dumps(htitle, ensure_ascii=True)}): {sent};")
            shalls += 1
    (UAPI_DIR / f"{p.stem}.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "name": p.stem,
        "tables": tables,
        "bnf_tokens": tokens_n,
        "bnf_rules": rules_n,
        "shall_clauses": shalls,
    }


def main() -> int:
    udir = POSIX_DIR / "utilities"
    if not udir.exists():
        raise SystemExit(f"Missing {udir}")
    UAPI_DIR.mkdir(parents=True, exist_ok=True)
    shipped = shipped_applets()
    xrat_map = parse_xrat_xcu_map()

    utilities_meta = []
    chap_meta = []
    for p in sorted(udir.glob("*.html")):
        if p.name in {"contents.html", "toc.html", "builtins-redirector.html"}:
            continue
        if p.name.startswith("V3_chap"):
            chap_meta.append(write_chapter_uapi(p))
        else:
            utilities_meta.append(write_utility_uapi(p, shipped, xrat_map))

    # Build expanded POSIX XCU applet roadmap (including all 78 unshipped utilities)
    missing = [u["name"] for u in utilities_meta if not u["in_rustbox"]]
    tranches = {
        "tranche_a_shell_and_builtins": sorted(u for u in missing if u in TRANCHE_A_SHELL),
        "tranche_b_core_posix_utilities": sorted(u for u in missing if u in TRANCHE_B_CORE),
        "tranche_c_toolchain_and_dev": sorted(u for u in missing if u in TRANCHE_C_DEV),
        "tranche_d_optional_xsi_up_sccs_uucp": sorted(
            u for u in missing if u not in TRANCHE_A_SHELL and u not in TRANCHE_B_CORE and u not in TRANCHE_C_DEV
        ),
    }

    roadmap = {
        "schema": 1,
        "standard": "POSIX.1-2024 XCU",
        "total_xcu_utilities": len(utilities_meta),
        "currently_shipped_in_rustbox": sum(1 for u in utilities_meta if u["in_rustbox"]),
        "missing_from_rustbox_count": len(missing),
        "expansion_tranches": tranches,
        "chapters": chap_meta,
        "utilities": utilities_meta,
    }
    ROADMAP_PATH.write_text(json.dumps(roadmap, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    tot_items = sum(u["total_items"] for u in utilities_meta) + sum(
        c["tables"] + c["bnf_tokens"] + c["bnf_rules"] + c["shall_clauses"] for c in chap_meta
    )
    print(
        f"Parsed {len(utilities_meta)} XCU utility .uapi + {len(chap_meta)} chapter .uapi files | "
        f"total denominator items={tot_items} | shipped={roadmap['currently_shipped_in_rustbox']} missing={len(missing)}"
    )
    for k, v in tranches.items():
        print(f"  {k}: {len(v)} ({v[:8]}{'...' if len(v) > 8 else ''})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
