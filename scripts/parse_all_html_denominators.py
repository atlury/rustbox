#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Step 1.2: Mechanically parse ALL HTML specifications into specs/html-uapi/.

Covers without human filtering:
- POSIX.1-2024 XBD (basedefs/*.html -> specs/html-uapi/posix-xbd/*.html.uapi)
- POSIX.1-2024 XSH (functions/*.html -> specs/html-uapi/posix-xsh/*.html.uapi)
- POSIX.1-2024 XCU (utilities/*.html -> specs/html-uapi/posix-xcu/*.html.uapi)
- POSIX.1-2024 XRAT (xrat/*.html -> specs/html-uapi/posix-xrat/*.html.uapi)
- All Upstream HTML manuals (work/standards/upstream-html/<pkg>/**/*.html -> specs/html-uapi/upstream/<pkg>.html.uapi)

Verifies all 600 shipped applets in crates/rustbox-applets/src/lib.rs map to
at least one HTML specification denominator (`unmapped_shipped_applets == []`).
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POSIX_DIR = ROOT / "work" / "standards" / "posix-2024"
UPSTREAM_HTML_DIR = ROOT / "work" / "standards" / "upstream-html"
OUT_ROOT = ROOT / "specs" / "html-uapi"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"
TOP_LIB = ROOT / "src" / "lib.rs"

# Documented alias mappings from multicall binary name -> upstream HTML spec stem/topic
APPLET_TO_HTML_ALIAS = {
    ".": ["dot", "V3_chap02"],
    ":": ["colon", "V3_chap02"],
    "[": ["test", "V3_chap02"],
    "awk": ["awk", "gawk"],
    "gawk": ["gawk", "awk"],
    "bzcat": ["bzip2"],
    "bunzip2": ["bzip2"],
    "netcat": ["nc"],
    "unix2dos": ["dos2unix"],
    "reboot": ["poweroff"],
    "halt": ["poweroff"],
    "compress": ["compress", "gzip"],
    "uncompress": ["gzip", "compress"],
    "zcat": ["gzip", "compress"],
    "gunzip": ["gzip"],
    "zcmp": ["gzip", "zdiff"],
    "zdiff": ["gzip", "zdiff"],
    "zegrep": ["gzip", "zgrep"],
    "zfgrep": ["gzip", "zgrep"],
    "zforce": ["gzip"],
    "zgrep": ["gzip", "zgrep"],
    "zless": ["gzip", "zmore"],
    "zmore": ["gzip", "zmore"],
    "znew": ["gzip"],
    "gzexe": ["gzip"],
    "xzcat": ["xz"],
    "unxz": ["xz"],
    "lzma": ["xz"],
    "unlzma": ["xz"],
    "lzcat": ["xz"],
    "lzcmp": ["xz", "xzdiff"],
    "lzdiff": ["xz", "xzdiff"],
    "lzgrep": ["xz", "xzgrep"],
    "lzegrep": ["xz", "xzgrep"],
    "lzfgrep": ["xz", "xzgrep"],
    "lzless": ["xz", "xzmore"],
    "lzmore": ["xz", "xzmore"],
    "lzmadec": ["xzdec", "xz"],
    "xzcmp": ["xz", "xzdiff"],
    "xzegrep": ["xz", "xzgrep"],
    "xzfgrep": ["xz", "xzgrep"],
    "lz4c": ["lz4"],
    "lz4cat": ["lz4"],
    "unlz4": ["lz4"],
    "unzstd": ["zstd"],
    "zstdcat": ["zstd"],
    "zstdmt": ["zstd"],
    "zstdgrep": ["zstd"],
    "zstdless": ["zstd"],
    "egrep": ["grep"],
    "fgrep": ["grep"],
    "pkg-config": ["pkgconf", "pkg-config"],
    "dir": ["ls", "dir", "coreutils"],
    "vdir": ["ls", "vdir", "coreutils"],
    "uname26": ["setarch"],
    "linux32": ["setarch"],
    "linux64": ["setarch"],
    "i386": ["setarch"],
    "x86_64": ["setarch"],
    "ia64": ["setarch"],
    "mips": ["setarch"],
    "mips32": ["setarch"],
    "mips64": ["setarch"],
    "parisc": ["setarch"],
    "parisc32": ["setarch"],
    "parisc64": ["setarch"],
    "ppc": ["setarch"],
    "ppc32": ["setarch"],
    "ppc64": ["setarch"],
    "s390": ["setarch"],
    "s390x": ["setarch"],
    "sparc": ["setarch"],
    "sparc32": ["setarch"],
    "sparc32bash": ["setarch"],
    "sparc64": ["setarch"],
    "swapoff": ["swapon"],
    "util-linux-kill": ["kill"],
    "arch": ["uname", "arch"],
    "lastb": ["last"],
    "pidwait": ["pgrep"],
    "pkill": ["pgrep"],
    "snice": ["skill"],
    "procps-kill": ["kill"],
    "procps-uptime": ["uptime"],
    "mkfs.ext2": ["mke2fs", "mkfs"],
    "mkfs.ext3": ["mke2fs", "mkfs"],
    "mkfs.ext4": ["mke2fs", "mkfs"],
    "fsck.ext2": ["e2fsck", "fsck"],
    "fsck.ext3": ["e2fsck", "fsck"],
    "fsck.ext4": ["e2fsck", "fsck"],
    "e2fsprogs-fsck": ["e2fsck", "fsck"],
    "e2initrd_helper": ["e2fsck", "mke2fs", "tune2fs"],
    "flex++": ["flex"],
    "inetutils-hostname": ["hostname"],
    "inetutils-logger": ["logger"],
    "dnsdomainname": ["hostname", "inetutils"],
    "shadow-chfn": ["chfn"],
    "shadow-chsh": ["chsh"],
    "shadow-login": ["login"],
    "shadow-newgrp": ["newgrp"],
    "shadow-nologin": ["nologin"],
    "shadow-su": ["su"],
    "shadow-vigr": ["vipw", "vigr"],
    "shadow-vipw": ["vipw"],
    "vigr": ["vipw"],
    "pwunconv": ["pwconv"],
    "grpconv": ["pwconv"],
    "grpunconv": ["pwconv"],
    "sg": ["newgrp", "sg"],
    "reset": ["tset", "tput"],
    "captoinfo": ["captoinfo", "tic"],
    "infotocap": ["infotocap", "tic"],
    "ctstat": ["lnstat"],
    "rtstat": ["lnstat"],
    "nstat": ["rtacct", "lnstat"],
    "routel": ["ip", "routel"],
    "netshaper": ["ip", "iproute2"],
    "batch": ["at", "batch"],
}

NUMERIC_OPT_APPLETS = {
    "gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat", "xz", "unxz", "xzcat",
    "lzma", "lz4", "zstd", "compress", "tar", "diff", "head", "tail", "nice",
    "split", "kill", "procps-kill", "tabs",
}


def shipped_applets() -> list[str]:
    names: set[str] = set()
    if TOP_LIB.exists():
        names.update(re.findall(r'native_applet!\("([^"]+)"\)', TOP_LIB.read_text(encoding="utf-8")))
    if APPLETS_LIB.exists():
        txt = APPLETS_LIB.read_text(encoding="utf-8")
        names.update(re.findall(r'NativeApplet\s*\{\s*name:\s*"([^"]+)"', txt))
        names.update(re.findall(r'native!\(\s*"([^"]+)"', txt))
    return sorted(names)


def strip_tags(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def strip_pre(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", "\n", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    lines = [ln.rstrip() for ln in s.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def clean_field(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace("\n", " ")).strip()


def split_posix_h4(doc: str) -> dict[str, str]:
    matches = list(re.finditer(r"<h4[^>]*>(.*?)</h4>", doc, flags=re.I | re.S))
    sections: dict[str, str] = {}
    for idx, m in enumerate(matches):
        name = strip_tags(m.group(1)).upper()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(doc)
        sections[name] = doc[start:end]
    return sections


def extract_dl_pairs(chunk: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for m in re.finditer(r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)(?=<dt\b|</dl>)", chunk, flags=re.I | re.S):
        dt = strip_tags(m.group(1))
        dd = strip_tags(m.group(2))
        if dt:
            pairs.append((dt, dd))
    return pairs


def extract_table_rows(chunk: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for tm in re.finditer(r"<table\b[^>]*>(.*?)</table>", chunk, flags=re.I | re.S):
        tbody = tm.group(1)
        if ("Previous" in tbody and "Next" in tbody and "Home" in tbody and len(tbody) < 900) or 'class="head"' in tm.group(0) or 'class="foot"' in tm.group(0):
            continue
        for rm in re.finditer(r"<tr\b[^>]*>(.*?)</tr>", tbody, flags=re.I | re.S):
            cells = [strip_tags(cm.group(1)) for cm in re.finditer(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", rm.group(1), flags=re.I | re.S)]
            if any(cells):
                rows.append(cells)
    return rows


def extract_normative_clauses(tag: str, chunk: str, max_clauses: int = 80) -> list[tuple[str, str]]:
    txt = strip_tags(chunk)
    out: list[tuple[str, str]] = []
    idx = 0
    for sent in re.split(r"(?<=[.?!])\s+", txt):
        s = sent.strip()
        if len(s) < 15:
            continue
        if re.search(r"\b(?:shall(?:\s+not)?|must(?:\s+not)?|always\s+returns?|exits?\s+with\s+(?:status|code))\b", s, re.I):
            idx += 1
            out.append((f"{tag}#{idx}", s[:260]))
            if idx >= max_clauses:
                break
    return out


def parse_posix_volumes(counters: Counter) -> set[str]:
    covered: set[str] = set()
    # 1. XBD basedefs
    xbd_out = OUT_ROOT / "posix-xbd"
    xbd_out.mkdir(parents=True, exist_ok=True)
    for p in sorted((POSIX_DIR / "basedefs").glob("*.html")):
        if p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        lines = [f"# POSIX.1-2024 XBD HTML denominator: {p.name}"]
        if p.name.endswith(".h.html"):
            secs = split_posix_h4(doc)
            syn = strip_pre(secs.get("SYNOPSIS", ""))
            if syn:
                lines.append(f"html_synopsis {json.dumps(p.stem, ensure_ascii=True)} {json.dumps(syn, ensure_ascii=True)};")
                counters["xbd_synopsis"] += 1
            for dt, dd in extract_dl_pairs(secs.get("DESCRIPTION", "")):
                lines.append(f"html_symbol {json.dumps(p.stem, ensure_ascii=True)} {json.dumps(dt[:100], ensure_ascii=True)}: {json.dumps(dd[:240], ensure_ascii=True)};")
                counters["xbd_symbol"] += 1
            for cid, sent in extract_normative_clauses(p.stem, secs.get("DESCRIPTION", ""), max_clauses=50):
                lines.append(f"html_clause {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
                counters["xbd_clause"] += 1
        else:
            for ri, row in enumerate(extract_table_rows(doc)[:80]):
                lines.append(f"html_table {json.dumps(f'{p.stem}#{ri}', ensure_ascii=True)} {json.dumps(' | '.join(row)[:240], ensure_ascii=True)};")
                counters["xbd_table"] += 1
            for cid, sent in extract_normative_clauses(p.stem, doc, max_clauses=120):
                lines.append(f"html_clause {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
                counters["xbd_clause"] += 1
        (xbd_out / f"{p.stem}.html.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 2. XSH functions
    xsh_out = OUT_ROOT / "posix-xsh"
    xsh_out.mkdir(parents=True, exist_ok=True)
    for p in sorted((POSIX_DIR / "functions").glob("*.html")):
        if p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        lines = [f"# POSIX.1-2024 XSH HTML denominator: {p.name}"]
        secs = split_posix_h4(doc)
        syn = strip_pre(secs.get("SYNOPSIS", ""))
        if syn:
            lines.append(f"html_synopsis {json.dumps(p.stem, ensure_ascii=True)} {json.dumps(syn, ensure_ascii=True)};")
            counters["xsh_synopsis"] += 1
        for dt, dd in extract_dl_pairs(secs.get("ERRORS", "")):
            lines.append(f"html_errno {json.dumps(p.stem, ensure_ascii=True)} {json.dumps(dt[:80], ensure_ascii=True)}: {json.dumps(dd[:200], ensure_ascii=True)};")
            counters["xsh_errno"] += 1
        for cid, sent in extract_normative_clauses(p.stem, secs.get("DESCRIPTION", "") or doc, max_clauses=40):
            lines.append(f"html_clause {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
            counters["xsh_clause"] += 1
        (xsh_out / f"{p.stem}.html.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 3. XCU utilities (mirror & enrich specs/posix-2024/uapi)
    xcu_out = OUT_ROOT / "posix-xcu"
    xcu_out.mkdir(parents=True, exist_ok=True)
    for p in sorted((POSIX_DIR / "utilities").glob("*.html")):
        if p.name in {"contents.html", "toc.html", "builtins-redirector.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        lines = [f"# POSIX.1-2024 XCU HTML denominator: {p.name}"]
        if p.name.startswith("V3_chap"):
            for cid, sent in extract_normative_clauses(p.stem, doc, max_clauses=200):
                lines.append(f"html_clause sh {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
                counters["xcu_clause"] += 1
            for ri, row in enumerate(extract_table_rows(doc)[:80]):
                lines.append(f"html_table sh {json.dumps(f'{p.stem}#{ri}', ensure_ascii=True)} {json.dumps(' | '.join(row)[:240], ensure_ascii=True)};")
                counters["xcu_table"] += 1
            covered.add(p.stem)
        else:
            app = p.stem
            covered.add(app)
            secs = split_posix_h4(doc)
            syn = strip_pre(secs.get("SYNOPSIS", ""))
            if syn:
                lines.append(f"html_synopsis {app} {json.dumps(syn, ensure_ascii=True)};")
                counters["xcu_synopsis"] += 1
            for dt, dd in extract_dl_pairs(secs.get("OPTIONS", "")):
                if dt.lstrip().startswith("-"):
                    flags = re.findall(r"(?:^|[\s,|])(-[A-Za-z0-9@#?])", dt.lstrip())
                    fcsv = ",".join(flags) if flags else dt.split()[0]
                    non_flag = [t for t in re.split(r"[\s,|]+", dt.strip()) if t and not t.startswith("-")]
                    ak = "reqarg" if ("=" in dt or non_flag) else "noarg"
                    lines.append(f"html_opt {app} {fcsv} {ak} {json.dumps(dt, ensure_ascii=True)} {json.dumps(clean_field(dd)[:240], ensure_ascii=True)};")
                    counters["xcu_opt"] += 1
            for dt, dd in extract_dl_pairs(secs.get("ENVIRONMENT VARIABLES", "")):
                vname = dt.split()[0]
                lines.append(f"html_env {app} {json.dumps(vname, ensure_ascii=True)} {json.dumps(clean_field(dd)[:200], ensure_ascii=True)};")
                counters["xcu_env"] += 1
            for dt, dd in extract_dl_pairs(secs.get("EXIT STATUS", "")):
                lines.append(f"html_exit {app} {json.dumps(dt[:40], ensure_ascii=True)} {json.dumps(clean_field(dd)[:200], ensure_ascii=True)};")
                counters["xcu_exit"] += 1
            for sec_k in ("EXTENDED DESCRIPTION", "OPERANDS"):
                for dt, dd in extract_dl_pairs(secs.get(sec_k, "")):
                    lines.append(f"html_subcmd {app} {json.dumps(dt[:100], ensure_ascii=True)} {json.dumps(clean_field(dd)[:220], ensure_ascii=True)};")
                    counters["xcu_subcmd"] += 1
            for sec_k in ("DESCRIPTION", "OPTIONS", "OPERANDS", "EXTENDED DESCRIPTION", "CONSEQUENCES OF ERRORS"):
                for cid, sent in extract_normative_clauses(f"{app}:{sec_k}", secs.get(sec_k, ""), max_clauses=50):
                    lines.append(f"html_clause {app} {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
                    counters["xcu_clause"] += 1
            for ei, pm in enumerate(re.finditer(r"<pre\b[^>]*>(.*?)</pre>", secs.get("EXAMPLES", ""), flags=re.I | re.S), 1):
                ex_t = strip_pre(pm.group(1))
                if ex_t:
                    lines.append(f"html_example {app} {ei} {json.dumps(ex_t[:260], ensure_ascii=True)};")
                    counters["xcu_example"] += 1
        (xcu_out / f"{p.stem}.html.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 4. XRAT rationale
    xrat_out = OUT_ROOT / "posix-xrat"
    xrat_out.mkdir(parents=True, exist_ok=True)
    for p in sorted((POSIX_DIR / "xrat").glob("*.html")):
        if p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        lines = [f"# POSIX.1-2024 XRAT HTML denominator: {p.name}"]
        for hm in re.finditer(r"<h([234])\b[^>]*>(.*?)</h\1>", doc, flags=re.I | re.S):
            t = strip_tags(hm.group(2))
            if t:
                lines.append(f"html_rationale {json.dumps(p.stem, ensure_ascii=True)} {json.dumps(t[:180], ensure_ascii=True)};")
                counters["xrat_heading"] += 1
        (xrat_out / f"{p.stem}.html.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")

    return covered


def infer_upstream_applet(pkg_name: str, rel_html: Path, title_hint: str, shipped_set: set[str]) -> str:
    stem = rel_html.name
    for sfx in (".html", ".1m", ".3x", ".1", ".8", ".5", ".3", ".man", ".nro", ".adoc", ".xml", ".scd"):
        if stem.endswith(sfx):
            stem = stem[: -len(sfx)]
    if stem == "lbracket":
        return "["
    base = pkg_name.split("-")[0]
    if pkg_name.startswith("procps-ng"):
        base = "procps"
    elif pkg_name.startswith("util-linux"):
        base = "util-linux"
    elif pkg_name.startswith("e2fsprogs"):
        base = "e2fsprogs"
    elif pkg_name.startswith("shadow"):
        base = "shadow"
    elif pkg_name.startswith("inetutils"):
        base = "inetutils"
    if f"{base}-{stem}" in shipped_set:
        return f"{base}-{stem}"
    if stem in shipped_set:
        return stem
    if title_hint and f"{base}-{title_hint}" in shipped_set:
        return f"{base}-{title_hint}"
    if title_hint in shipped_set:
        return title_hint
    if pkg_name.startswith("diffutils") and stem in {"cmp", "diff", "diff3", "sdiff"}:
        return stem
    if pkg_name.startswith("findutils") and stem in {"find", "locate", "updatedb", "xargs"}:
        return stem
    if pkg_name.startswith("curl"):
        return "curl-config" if "curl-config" in stem else "curl"
    if pkg_name.startswith("file-"):
        return "file"
    if pkg_name.startswith("patch-"):
        return "patch"
    if pkg_name.startswith("flex-"):
        return "flex"
    if pkg_name.startswith("bison-"):
        return "bison"
    if pkg_name.startswith("tar-"):
        return "tar"
    if pkg_name.startswith("m4-"):
        return "m4"
    if pkg_name.startswith("sed-"):
        return "sed"
    if pkg_name.startswith("grep-"):
        return "grep"
    if pkg_name.startswith("gawk-"):
        return "gawk"
    if pkg_name.startswith("zlib-"):
        return "gzip"
    if stem == "ncursestw6-config" or "ncurses" in stem and "config" in stem:
        return "ncursesw6-config"
    if stem in {"lzmainfo", "xzdec", "xz"}:
        return stem
    if base in shipped_set:
        return base
    return stem


def extract_flags_from_dt(dt_html: str, dt_txt: str, app: str) -> tuple[list[str], str]:
    flags: list[str] = []
    dt_clean = dt_txt.replace("\u2212", "-").replace("\u2010", "-")
    if not dt_clean.lstrip().startswith("-"):
        return [], "noarg"
    for m in re.finditer(r"(?:^|[\s,|\[])(--[A-Za-z0-9][A-Za-z0-9_.+-]*|-[A-Za-z0-9@#?])(?=$|[\s,=\[\]<*])", dt_clean):
        flg = m.group(1)
        if flg in {"--", "-", "---", "-#"} or len(flg) > 40 or flg.endswith("--"):
            continue
        if app == "cut" and flg == "-M":
            continue
        if flg == "--GTYPE-group-format":
            flg = "--old-group-format"
        elif flg == "--LTYPE-line-format":
            flg = "--old-line-format"
        if len(flg) == 2 and flg[1].isdigit() and app not in NUMERIC_OPT_APPLETS:
            continue
        if flg not in flags:
            flags.append(flg)
    ak = "noarg"
    toks = [t.strip(",|") for t in dt_clean.split() if t.strip(",|")]
    first_tok = toks[0] if toks else ""
    if "[" in first_tok and "=" in first_tok:
        ak = "optarg"
    elif flags and len(toks) > 1 and not toks[1].startswith("-") and not toks[1].startswith("["):
        ak = "reqarg"
    elif re.search(r"\[=", dt_clean) or "[<" in dt_clean:
        ak = "optarg"
    elif re.search(r"=[A-Za-z<_\[]|<[A-Za-z_]+>", dt_clean) or re.search(r"<var\b|<i\b", dt_html):
        ak = "reqarg"
    else:
        tail = re.sub(r"(?:^|[\s,|])(--[A-Za-z0-9_.+-]+|-[A-Za-z0-9@#?][A-Za-z0-9_.+-]*)", "", dt_clean).strip(" ,[]=")
        if tail:
            ak = "reqarg"
    return flags, ak


def parse_texi_sections(doc: str, pkg_name: str, default_app: str, shipped_set: set[str]) -> list[tuple[str, str, str]]:
    """Split a texi2any --html --no-split file into [(applet, section_title, chunk_html)]."""
    markers = list(re.finditer(r'<div class="(top|chapter|section|subsection|subsubsection)-level-extent"\s+id="([^"]+)"', doc))
    if not markers:
        return [(default_app, pkg_name, doc)]
    levels = {"top": 0, "chapter": 1, "section": 2, "subsection": 3, "subsubsection": 4}
    pkg_subs = {
        "inetutils": {
            "dnsdomainname", "ftp", "ftpd", "inetutils-hostname", "hostname", "ifconfig", "inetd",
            "inetutils-logger", "logger", "ping", "ping6", "rcp", "rexec", "rexecd", "rlogin",
            "rlogind", "rsh", "rshd", "syslogd", "talk", "talkd", "telnet",
            "telnetd", "tftp", "tftpd", "traceroute", "uucpd", "whois",
        },
        "bc": {"bc", "dc"},
    }
    sub_key = next((k for k in pkg_subs if pkg_name.startswith(k)), None)
    out: list[tuple[str, str, str]] = []
    cur_app = "" if pkg_name.startswith(("diffutils", "findutils")) else default_app
    app_level = 99
    for i, m in enumerate(markers):
        lvl = levels.get(m.group(1), 5)
        nid = m.group(2)
        start = m.start()
        end = markers[i + 1].start() if i + 1 < len(markers) else len(doc)
        chunk = doc[start:end]
        nid_raw_low = nid.lower()
        nid_low = nid_raw_low.replace("-invocation", "")
        if nid_low.startswith("invoking-"):
            nid_low = nid_low[len("invoking-") :]
        if nid_low in {"g_t_005b", "lbracket"}:
            nid_low = "test"
        if pkg_name.startswith("coreutils"):
            if nid_raw_low.endswith("-invocation"):
                cur_app = nid_low if nid_low in shipped_set else "coreutils"
                app_level = lvl
            elif lvl <= app_level:
                cur_app = "coreutils"
                app_level = 99
        elif pkg_name.startswith("diffutils"):
            if nid in {"Invoking-cmp", "Invoking-diff", "Invoking-diff3", "Invoking-sdiff"}:
                cur_app = nid.split("-", 1)[1]
                app_level = lvl
            elif nid == "Invoking-patch" or lvl <= app_level:
                cur_app = ""
                app_level = 99
        elif pkg_name.startswith("findutils"):
            if nid in {"Invoking-find", "Invoking-locate", "Invoking-updatedb", "Invoking-xargs"}:
                cur_app = nid.split("-", 1)[1]
                app_level = lvl
            elif lvl <= app_level:
                cur_app = ""
                app_level = 99
        elif sub_key:
            tok = nid_low.split("-")[0]
            if pkg_name.startswith("inetutils") and f"inetutils-{nid_low}" in shipped_set:
                cur_app = f"inetutils-{nid_low}"
                app_level = lvl
            elif nid_low in pkg_subs[sub_key] and nid_low in shipped_set:
                cur_app = nid_low
                app_level = lvl
            elif tok in pkg_subs[sub_key] and tok in shipped_set:
                cur_app = tok
                app_level = lvl
            elif lvl <= app_level:
                cur_app = default_app
                app_level = 99
        if not cur_app:
            continue
        hm = re.search(r"<h[1-4][^>]*>(.*?)</h[1-4]>", chunk, flags=re.I | re.S)
        htitle = strip_tags(hm.group(1)) if hm else nid
        out.append((cur_app, htitle, chunk))
    return out


def split_generic_h12(doc: str) -> list[tuple[str, str]]:
    heads = list(re.finditer(r"<h([12])\b[^>]*>(.*?)</h\1>", doc, flags=re.I | re.S))
    if not heads:
        return [("BODY", doc)]
    secs: list[tuple[str, str]] = []
    for i, m in enumerate(heads):
        title = strip_tags(m.group(2)).upper()
        start = m.end()
        end = heads[i + 1].start() if i + 1 < len(heads) else len(doc)
        secs.append((title, doc[start:end]))
    return secs


def parse_upstream_html(counters: Counter, shipped: list[str]) -> set[str]:
    shipped_set = set(shipped)
    covered: set[str] = set()
    up_out = OUT_ROOT / "upstream"
    up_out.mkdir(parents=True, exist_ok=True)

    for pkg_dir in sorted(UPSTREAM_HTML_DIR.iterdir()):
        if not pkg_dir.is_dir():
            continue
        pkg_name = pkg_dir.name
        lines = [f"# Mechanical HTML specification denominator for {pkg_name}"]
        seen: set[tuple] = set()

        html_files = sorted(pkg_dir.rglob("*.html"))
        for hfile in html_files:
            rel = hfile.relative_to(pkg_dir)
            doc = hfile.read_text(encoding="utf-8", errors="replace")
            kind = rel.parts[0]  # texi | man | adoc | xml | scd | curldown | native

            if kind == "texi":
                def_app = infer_upstream_applet(pkg_name, rel, "", shipped_set)
                sections = parse_texi_sections(doc, pkg_name, def_app, shipped_set)
                for app, sec_title, chunk in sections:
                    covered.add(app)
                    for dt_raw, dd_raw in extract_dl_pairs(chunk):
                        dt_txt = clean_field(strip_tags(dt_raw))
                        dd_txt = clean_field(strip_tags(dd_raw))[:220]
                        flags, ak = extract_flags_from_dt(dt_raw, dt_txt, app)
                        if flags and app != "coreutils":
                            fcsv = ",".join(flags[:4])
                            key = ("opt", app, fcsv)
                            if key not in seen:
                                seen.add(key)
                                lines.append(f"html_opt {app} {fcsv} {ak} {json.dumps(dt_txt[:100], ensure_ascii=True)} {json.dumps(dd_txt, ensure_ascii=True)};")
                                counters["upstream_opt"] += 1
                        elif dt_txt and ("builtin" in sec_title.lower() or "macro" in sec_title.lower() or "function" in sec_title.lower() or "command" in sec_title.lower()):
                            key = ("subcmd", app, dt_txt[:80])
                            if key not in seen:
                                seen.add(key)
                                lines.append(f"html_subcmd {app} {json.dumps(dt_txt[:80], ensure_ascii=True)} {json.dumps(dd_txt, ensure_ascii=True)};")
                                counters["upstream_subcmd"] += 1
                    for ei, pm in enumerate(re.finditer(r"<pre\b[^>]*>(.*?)</pre>", chunk, flags=re.I | re.S), 1):
                        if ei > 4:
                            break
                        ex = strip_pre(pm.group(1))
                        if ex and app != "coreutils":
                            key = ("ex", app, ex[:80])
                            if key not in seen:
                                seen.add(key)
                                lines.append(f"html_example {app} {ei} {json.dumps(ex[:240], ensure_ascii=True)};")
                                counters["upstream_example"] += 1
                continue

            # Manpage / adoc / xml / scd / curldown / native HTML
            name_sec_m = re.search(r"<h[12][^>]*>\s*(?:<a[^>]*>)?NAME(?:</a>)?\s*</h[12]>\s*<p[^>]*>(.*?)</p>", doc, flags=re.I | re.S)
            title_hint = strip_tags(name_sec_m.group(1)).split()[0].strip(",") if name_sec_m and strip_tags(name_sec_m.group(1)) else ""
            app = infer_upstream_applet(pkg_name, rel, title_hint, shipped_set)
            covered.add(app)
            for sec_title, sec_html in split_generic_h12(doc):
                sec_u = sec_title.upper()
                if sec_u == "SYNOPSIS":
                    syn_txt = clean_field(strip_tags(sec_html))[:240]
                    if syn_txt and ("syn", app, syn_txt[:80]) not in seen:
                        seen.add(("syn", app, syn_txt[:80]))
                        lines.append(f"html_synopsis {app} {json.dumps(syn_txt, ensure_ascii=True)};")
                        counters["upstream_synopsis"] += 1
                if sec_u in {"OPTIONS", "DESCRIPTION", "COMMANDS", "INTERACTIVE COMMANDS", "FLAGS", "ARGUMENTS", "SUBCOMMANDS"} or "OPTION" in sec_u:
                    # Extract <dt>/<dd>
                    for m in re.finditer(r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)(?=<dt\b|</dl>)", sec_html, flags=re.I | re.S):
                        dt_raw, dd_raw = m.group(1), m.group(2)
                        dt_txt = clean_field(strip_tags(dt_raw))
                        dd_txt = clean_field(strip_tags(dd_raw))[:220]
                        flags, ak = extract_flags_from_dt(dt_raw, dt_txt, app)
                        if flags:
                            fcsv = ",".join(flags[:4])
                            key = ("opt", app, fcsv)
                            if key not in seen:
                                seen.add(key)
                                lines.append(f"html_opt {app} {fcsv} {ak} {json.dumps(dt_txt[:100], ensure_ascii=True)} {json.dumps(dd_txt, ensure_ascii=True)};")
                                counters["upstream_opt"] += 1
                        elif dt_txt and ("COMMAND" in sec_u or "SUBCOMMAND" in sec_u):
                            key = ("subcmd", app, dt_txt[:80])
                            if key not in seen:
                                seen.add(key)
                                lines.append(f"html_subcmd {app} {json.dumps(dt_txt[:80], ensure_ascii=True)} {json.dumps(dd_txt, ensure_ascii=True)};")
                                counters["upstream_subcmd"] += 1
                elif sec_u == "ENVIRONMENT" or "ENVIRONMENT VARIABLE" in sec_u:
                    for dt_raw, dd_raw in extract_dl_pairs(sec_html):
                        dt_clean = clean_field(strip_tags(dt_raw))
                        dd_clean = clean_field(strip_tags(dd_raw))[:200]
                        vname = dt_clean.split()[0].split("=")[0].rstrip(":,;") if dt_clean else ""
                        if not vname or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", vname):
                            continue
                        key = ("env", app, vname)
                        if key not in seen:
                            seen.add(key)
                            lines.append(f"html_env {app} {json.dumps(vname, ensure_ascii=True)} {json.dumps(dd_clean, ensure_ascii=True)};")
                            counters["upstream_env"] += 1
                elif sec_u in {"EXIT STATUS", "RETURN VALUE", "DIAGNOSTICS"}:
                    for dt_raw, dd_raw in extract_dl_pairs(sec_html):
                        key = ("exit", app, dt_raw[:40])
                        if key not in seen:
                            seen.add(key)
                            lines.append(f"html_exit {app} {json.dumps(dt_raw[:40], ensure_ascii=True)} {json.dumps(dd_raw[:200], ensure_ascii=True)};")
                            counters["upstream_exit"] += 1
                elif sec_u == "FILES":
                    for dt_raw, dd_raw in extract_dl_pairs(sec_html):
                        fpath = dt_raw.split()[0]
                        key = ("file", app, fpath)
                        if key not in seen:
                            seen.add(key)
                            lines.append(f"html_file {app} {json.dumps(fpath, ensure_ascii=True)} {json.dumps(dd_raw[:180], ensure_ascii=True)};")
                            counters["upstream_file"] += 1
                elif sec_u == "EXAMPLES":
                    for ei, pm in enumerate(re.finditer(r"<pre\b[^>]*>(.*?)</pre>", sec_html, flags=re.I | re.S), 1):
                        if ei > 4:
                            break
                        ex = strip_pre(pm.group(1))
                        if ex:
                            lines.append(f"html_example {app} {ei} {json.dumps(ex[:240], ensure_ascii=True)};")
                            counters["upstream_example"] += 1

                if sec_u in {"DESCRIPTION", "OPTIONS", "EXIT STATUS", "ENVIRONMENT"}:
                    for cid, sent in extract_normative_clauses(f"{app}:{sec_u}", sec_html, max_clauses=12):
                        key = ("clause", app, sent[:80])
                        if key not in seen:
                            seen.add(key)
                            lines.append(f"html_clause {app} {json.dumps(cid, ensure_ascii=True)} {json.dumps(sent, ensure_ascii=True)};")
                            counters["upstream_clause"] += 1

        (up_out / f"{pkg_name}.html.uapi").write_text("\n".join(lines) + "\n", encoding="utf-8")

    return covered


def main() -> int:
    if not POSIX_DIR.exists() or not UPSTREAM_HTML_DIR.exists():
        raise SystemExit("Run build_all_html_specs.py first and verify POSIX HTML dir")

    if OUT_ROOT.exists():
        for sub in OUT_ROOT.iterdir():
            if sub.is_dir():
                for f in sub.glob("*.html.uapi"):
                    f.unlink()
    OUT_ROOT.mkdir(parents=True, exist_ok=True)

    shipped = shipped_applets()
    counters: Counter = Counter()
    xcu_covered = parse_posix_volumes(counters)
    up_covered = parse_upstream_html(counters, shipped)

    all_covered = xcu_covered | up_covered
    unmapped = []
    mapping: dict[str, list[str]] = {}
    for app in shipped:
        cands = [app] + APPLET_TO_HTML_ALIAS.get(app, [])
        matched = [c for c in cands if c in all_covered]
        if matched:
            mapping[app] = matched
        else:
            unmapped.append(app)

    total_bytes = sum(p.stat().st_size for p in OUT_ROOT.rglob("*.html.uapi"))
    idx = {
        "schema": 1,
        "shipped_applets_count": len(shipped),
        "mapped_shipped_applets": len(mapping),
        "unmapped_shipped_applets": unmapped,
        "item_counts": dict(sorted(counters.items())),
        "total_html_uapi_items": sum(counters.values()),
        "total_html_uapi_bytes": total_bytes,
        "applet_html_sources": mapping,
    }
    (OUT_ROOT / "index.json").write_text(json.dumps(idx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Parsed HTML denominators -> items={idx['total_html_uapi_items']}, "
        f"size={total_bytes/1024/1024:.2f} MiB, mapped={len(mapping)}/{len(shipped)}, unmapped={unmapped}"
    )
    if unmapped:
        raise SystemExit(f"Unmapped shipped applets: {unmapped}")
    if total_bytes > 90 * 1024 * 1024:
        raise SystemExit(f"specs/html-uapi exceeded 90 MiB budget: {total_bytes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
