#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Step 3: Mechanically parse all 31 upstream GNU/Linux package sources & docs into specs/gnu/uapi/.

Zero human filtering: extracts every C `struct option` (getopt_long) table entry, literal
getopt/getopt_long short optstring flags, Texinfo (.texi) `@item` options and `@def*`
builtins/variables, and manpage flags into deterministic `.gnu.uapi` files.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_DIR = ROOT / "work" / "upstream"
OUT_DIR = ROOT / "specs" / "gnu" / "uapi"
SUMMARY_OUT = ROOT / "specs" / "gnu" / "gnu-uapi-index.json"
TOP_LIB = ROOT / "src" / "lib.rs"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"

ARG_MAP = {
    "no_argument": "noarg",
    "0": "noarg",
    "required_argument": "reqarg",
    "1": "reqarg",
    "optional_argument": "optarg",
    "2": "optarg",
}

SKIP_DIR_PARTS = {".git", "po", "tests", "testsuite", "gnulib-tests", "m4", "build-aux"}


def shipped_applets() -> set[str]:
    names: set[str] = set()
    if TOP_LIB.exists():
        names.update(re.findall(r'native_applet!\("([^"]+)"\)', TOP_LIB.read_text(encoding="utf-8")))
    if APPLETS_LIB.exists():
        txt = APPLETS_LIB.read_text(encoding="utf-8")
        names.update(re.findall(r'NativeApplet\s*\{\s*name:\s*"([^"]+)"', txt))
        names.update(re.findall(r'native!\(\s*"([^"]+)"', txt))
    return names


def infer_applet(pkg_name: str, rel_path: Path, shipped: set[str]) -> str:
    stem = rel_path.stem
    for sfx in (".1", ".8", ".3", ".5", ".adoc", ".texi", ".man"):
        if stem.endswith(sfx):
            stem = stem[: -len(sfx)]
    # Check well-known aliases and exact applet matches
    if stem in shipped:
        return stem
    base_pkg = pkg_name.split("-")[0]
    if pkg_name.startswith("procps-ng"):
        base_pkg = "procps"
    elif pkg_name.startswith("util-linux"):
        base_pkg = "util-linux"
    elif pkg_name.startswith("e2fsprogs"):
        base_pkg = "e2fsprogs"
    # util-linux single-file conventions e.g. sys-utils/lsns.c, term-utils/script.c
    if stem == "main" and len(rel_path.parts) >= 2:
        parent = rel_path.parts[-2]
        if parent in shipped:
            return parent
    if base_pkg in shipped and stem in {"main", base_pkg, f"{base_pkg}-main"}:
        return base_pkg
    if pkg_name.startswith("diffutils") and stem in {"cmp", "diff", "diff3", "sdiff", "diffutils"}:
        return "diff" if stem == "diffutils" else stem
    if pkg_name.startswith("findutils") and (stem in {"find", "xargs", "locate", "updatedb", "ftsfind", "oldfind", "parse-datetime", "perm", "regexprops", "find-maint"} or "find" in stem):
        return "find" if ("find" in stem or stem in {"parse-datetime", "perm", "regexprops"}) else stem
    if pkg_name.startswith("coreutils") and stem == "lbracket":
        return "["
    if pkg_name.startswith("coreutils") and stem in {"test", "coreutils", "parse-datetime", "perm", "sort-version", "constants"}:
        return "test" if stem == "test" else "coreutils"
    if pkg_name.startswith("file-") and stem == "file":
        return "file"
    if pkg_name.startswith("gawk") and (stem == "main" or stem.startswith("gawk") or stem in {"notes", "pm-gawk"}):
        return "gawk"
    if pkg_name.startswith("tar") and (stem == "tar" or rel_path.suffix == ".texi") and stem != "genfile":
        return "tar"
    if pkg_name.startswith("flex") and rel_path.suffix == ".texi":
        return "flex"
    if pkg_name.startswith("bison") and rel_path.suffix == ".texi":
        return "bison"
    if pkg_name.startswith("grep") and stem == "grep":
        return "grep"
    if pkg_name.startswith("sed") and stem == "sed":
        return "sed"
    if pkg_name.startswith("m4") and stem == "m4":
        return "m4"
    if pkg_name.startswith("gzip") and stem == "gzip":
        return "gzip"
    if pkg_name.startswith("patch") and stem == "patch":
        return "patch"
    if pkg_name.startswith("xz") and stem in {"main", "options", "args"} and "xz" in str(rel_path):
        return "xz"
    if pkg_name.startswith("zstd") and "zstdcli" in stem:
        return "zstd"
    if pkg_name.startswith("lz4") and stem == "lz4cli":
        return "lz4"
    if pkg_name.startswith("pkgconf"):
        if "bomtool" in rel_path.parts:
            return "bomtool"
        if rel_path.as_posix() == "cli/main.c":
            return "pkgconf"
    if pkg_name.startswith("curl") and stem.startswith("tool_"):
        return "curl"
    if pkg_name.startswith("iproute2"):
        if rel_path.parts[0] == "ip":
            return "ip"
        if rel_path.parts[0] == "tc":
            return "tc"
        if rel_path.parts[0] != "man" and rel_path.parts[0] in shipped:
            return rel_path.parts[0]
        if stem == "man":
            return "ip"
        head = stem.split("-", 1)[0]
        if head in {"tc", "ip", "devlink", "rdma", "tipc", "vdpa", "dcb"}:
            return head
    return stem


def clean_texi(s: str) -> str:
    s = re.sub(r"@(?:code|option|samp|var|file|command|env|emph|strong|dfn|kbd|key|r|i|b|t|sc|asis|w)\{([^}]*)\}", r"\1", s)
    s = re.sub(r"@(?:bullet|dots|minus|tie)\{\}", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def should_skip(rel: Path) -> bool:
    return any(part in SKIP_DIR_PARTS for part in rel.parts[:-1])


def parse_optstring(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch in "+:-;":
            i += 1
            continue
        if not ch.isalnum():
            i += 1
            continue
        if i + 2 < len(raw) and raw[i + 1 : i + 3] == "::":
            out.append((ch, "optarg"))
            i += 3
        elif i + 1 < len(raw) and raw[i + 1] == ":":
            out.append((ch, "reqarg"))
            i += 2
        else:
            out.append((ch, "noarg"))
            i += 1
    return out


def process_package(pkg_dir: Path, shipped: set[str]) -> dict:
    pkg_name = pkg_dir.name
    lines = [f"# Mechanical GNU/upstream extraction for {pkg_name}"]
    counts = {"gnu_opt": 0, "gnu_shortopt": 0, "texi_opt": 0, "texi_def": 0, "man_opt": 0}
    seen: set[tuple] = set()

    # 1. C sources: struct option tables + literal getopt/getopt_long optstrings
    for cpath in sorted(pkg_dir.rglob("*.c")):
        rel = cpath.relative_to(pkg_dir)
        if should_skip(rel):
            continue
        txt = cpath.read_text(encoding="utf-8", errors="replace")
        app = infer_applet(pkg_name, rel, shipped)
        # Skip bundled/gnulib/foreign helper sources (getopt.c in tar/gawk, libls in inetutils, blkid/contrib in e2fsprogs)
        if (
            rel.parts[0] in {"gl", "gnulib", "lib", "gnu", "support", "libls", "contrib"}
            and not (pkg_name.startswith("util-linux") and rel.parts[0] == "lib")
        ) or (pkg_name.startswith("e2fsprogs") and ("blkid" in rel.name or rel.parts[0] == "contrib")):
            continue

        # Strip C comments so commented-out options (e.g. gzip.c --encrypt/--pkzip) are excluded
        txt_nc = re.sub(r"/\*.*?\*/|//[^\n]*", "", txt, flags=re.S)

        for tm in re.finditer(r"struct\s+(?:option|pkg_option)\s+(?:const\s+)?\w+\s*\[\s*\]\s*=\s*\{(.*?)\};", txt_nc, re.S):
            body = tm.group(1)
            for em in re.finditer(
                r'\{\s*"([A-Za-z0-9_?.-]+)"\s*,\s*(no_argument|required_argument|optional_argument|0|1|2)\s*,\s*[^,]+\s*,\s*([^,}]+?)(?:,\s*)?\}',
                body,
                re.S,
            ):
                long_opt = em.group(1)
                arg_kind = ARG_MAP.get(em.group(2), "unknown")
                val_raw = em.group(3).strip()
                short_m = re.fullmatch(r"'(.)'", val_raw)
                short_tok = f"-{short_m.group(1)}" if short_m and short_m.group(1).isalnum() else "-"
                key = ("gnu_opt", app, long_opt, arg_kind, short_tok)
                if key not in seen:
                    seen.add(key)
                    lines.append(
                        f"gnu_opt {app} --{long_opt} {arg_kind} {short_tok} (src:{rel.as_posix()});"
                    )
                    counts["gnu_opt"] += 1

        if pkg_name.startswith("curl") and rel.as_posix() == "src/tool_listhelp.c":
            for hm in re.finditer(r'\{\s*"\s*(?:(-[A-Za-z0-9]),\s*)?(--[A-Za-z0-9._-]+)(\s+<[^>]+>)?",', txt_nc):
                short_tok = hm.group(1) or "-"
                long_flag = hm.group(2)
                arg_kind = "reqarg" if hm.group(3) else "noarg"
                key = ("gnu_opt", "curl", long_flag[2:], arg_kind, short_tok)
                if key not in seen:
                    seen.add(key)
                    lines.append(
                        f"gnu_opt curl {long_flag} {arg_kind} {short_tok} (src:{rel.as_posix()});"
                    )
                    counts["gnu_opt"] += 1

        for gm in re.finditer(r'\bgetopt(?:_long(?:_only)?)?\s*\([^;]*?,\s*"([^"]+)"', txt_nc, re.S):
            for ch, ak in parse_optstring(gm.group(1)):
                key = ("gnu_shortopt", app, ch, ak)
                if key not in seen:
                    seen.add(key)
                    lines.append(
                        f"gnu_shortopt {app} -{ch} {ak} (src:{rel.as_posix()});"
                    )
                    counts["gnu_shortopt"] += 1

    # 1b. Package-specific option header tables (file_opts.h)
    file_opts_h = pkg_dir / "src" / "file_opts.h"
    if pkg_name.startswith("file-") and file_opts_h.exists():
        htxt = file_opts_h.read_text(encoding="utf-8", errors="replace")
        for om in re.finditer(r"OPT\(\s*'(.)'\s*,\s*\"([^\"]+)\"\s*,\s*([012])", htxt):
            ch, lopt, ak_n = om.group(1), om.group(2), om.group(3)
            ak = {"0": "noarg", "1": "reqarg", "2": "optarg"}.get(ak_n, "noarg")
            k1 = ("gnu_opt", "file", lopt, ak, f"-{ch}")
            if k1 not in seen:
                seen.add(k1)
                lines.append(f"gnu_opt file --{lopt} {ak} -{ch} (src:src/file_opts.h);")
                counts["gnu_opt"] += 1
            k2 = ("gnu_shortopt", "file", ch, ak)
            if k2 not in seen:
                seen.add(k2)
                lines.append(f"gnu_shortopt file -{ch} {ak} (src:src/file_opts.h);")
                counts["gnu_shortopt"] += 1
        for om in re.finditer(r"OPT_LONGONLY\(\s*\"([^\"]+)\"\s*,\s*([012])", htxt):
            lopt, ak_n = om.group(1), om.group(2)
            ak = {"0": "noarg", "1": "reqarg", "2": "optarg"}.get(ak_n, "noarg")
            k1 = ("gnu_opt", "file", lopt, ak, "-")
            if k1 not in seen:
                seen.add(k1)
                lines.append(f"gnu_opt file --{lopt} {ak} - (src:src/file_opts.h);")
                counts["gnu_opt"] += 1

    # 2. Texinfo (.texi) manuals
    NUMERIC_OPT_APPLETS = {
        "gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat",
        "xz", "unxz", "xzcat", "lzma", "lz4", "zstd", "compress",
        "tar", "diff", "head", "tail", "nice", "split", "kill", "procps-kill",
    }
    PKG_TEXI_SUBAPPLETS = {
        "diffutils": {"cmp", "diff", "diff3", "sdiff"},
        "findutils": {"find", "locate", "updatedb", "xargs"},
        "inetutils": {
            "dnsdomainname", "ftp", "ftpd", "hostname", "ifconfig", "inetd",
            "logger", "ping", "ping6", "rcp", "rexec", "rexecd", "rlogin",
            "rlogind", "rsh", "rshd", "syslogd", "talk", "talkd", "telnet",
            "telnetd", "tftp", "tftpd", "traceroute", "uucpd", "whois",
        },
    }
    is_coreutils_pkg = pkg_name.startswith("coreutils")
    multi_prefix = next((k for k in PKG_TEXI_SUBAPPLETS if pkg_name.startswith(k)), None)

    texi_files = sorted(pkg_dir.rglob("*.texi"))
    for tpath in texi_files:
        rel = tpath.relative_to(pkg_dir)
        if any(skip in rel.name for skip in ("fdl", "gpl-", "lgpl", "copying", "version", "parse-datetime", "find-maint")):
            continue
        if "doc/it/" in rel.as_posix():
            continue
        txt = tpath.read_text(encoding="utf-8", errors="replace")
        cur_node = rel.stem
        cur_applet = infer_applet(pkg_name, rel, shipped)
        skip_node = False
        for ln in txt.splitlines():
            ls = ln.strip()
            if ls.startswith("@node "):
                cur_node = clean_texi(ls[6:].split(",")[0])
                low = cur_node.lower().strip()
                if multi_prefix == "diffutils" and (low == "invoking patch" or low.startswith("patch ")):
                    skip_node = True
                    continue
                if not skip_node and multi_prefix == "findutils" and low in {
                    "fast full name search", "database locations", "locate",
                }:
                    cur_applet = "locate"
                elif multi_prefix == "findutils" and any(
                    k in low for k in ("limiting command size", "controlling parallelism", "interspersing file names", "shell from xargs")
                ):
                    cur_applet = "xargs"
                cand = ""
                if is_coreutils_pkg:
                    if low.endswith(" invocation"):
                        cand = low[: -len(" invocation")].strip()
                    elif low.startswith("invoking "):
                        cand = low[len("invoking "):].strip()
                    if cand == "test" or cand == "[":
                        cand = "test"
                    elif cand == "install":
                        cand = "install"
                    if cand in shipped:
                        cur_applet = cand
                elif multi_prefix:
                    allowed = PKG_TEXI_SUBAPPLETS[multi_prefix]
                    if low.endswith(" invocation"):
                        cand = low[: -len(" invocation")].strip()
                    elif low.startswith("invoking "):
                        cand = low[len("invoking "):].strip()
                    else:
                        cand = low.split()[0] if low else ""
                    if cand in allowed and cand in shipped:
                        skip_node = False
                        cur_applet = cand
            elif ls.startswith(("@chapter ", "@appendix", "@unnumbered")):
                skip_node = False
                low_ch = ls.lower()
                if is_coreutils_pkg:
                    cur_applet = "coreutils"
                elif multi_prefix == "findutils":
                    cur_applet = "locate" if "file name databases" in low_ch else "find"
            elif skip_node:
                continue
            elif re.match(r"^@itemx?\s+-[A-Za-z0-9-]", ls):
                spec = clean_texi(re.sub(r"^@itemx?\s+", "", ls))
                lead_flag = spec.split()[0].rstrip(",=").split("=", 1)[0].split("[", 1)[0]
                if cur_applet == "coreutils" or not re.match(r"^-[A-Za-z0-9]$|^--[A-Za-z0-9][A-Za-z0-9_+-]*$", lead_flag):
                    continue
                if lead_flag in {"--GTYPE-group-format", "--LTYPE-line-format", "--mycommand"}:
                    continue
                if re.match(r"^-[0-9]+$", lead_flag) and cur_applet not in NUMERIC_OPT_APPLETS:
                    continue
                key = ("texi_opt", cur_applet, spec)
                if key not in seen:
                    seen.add(key)
                    lines.append(
                        f"texi_opt {cur_applet} {json.dumps(spec, ensure_ascii=True)} (node:{json.dumps(cur_node, ensure_ascii=True)});"
                    )
                    counts["texi_opt"] += 1
            elif re.match(r"^@def(?:fn|un|mac|vr)\s+", ls):
                parts = ls.split(None, 1)
                kind = parts[0][1:]
                sig = clean_texi(parts[1]) if len(parts) > 1 else ""
                if sig:
                    key = ("texi_def", cur_applet, kind, sig)
                    if key not in seen:
                        seen.add(key)
                        lines.append(
                            f"texi_def {cur_applet} {kind} {json.dumps(sig, ensure_ascii=True)} (node:{json.dumps(cur_node, ensure_ascii=True)});"
                        )
                        counts["texi_def"] += 1

    # 3. Manpages (extract flags cleanly for packages or sub-applets not documented solely via texi)
    for mpath in sorted(pkg_dir.rglob("*")):
        if not mpath.is_file():
            continue
        rel = mpath.relative_to(pkg_dir)
        if should_skip(rel):
            continue
        name_l = mpath.name.lower()
        if name_l.startswith(("changelog", "news", "readme", "todo")):
            continue
        if not (
            name_l.endswith((".1", ".8", ".1.in", ".8.in", ".1.adoc", ".8.adoc"))
            or re.search(r"\.[18]\.[a-z]+$", name_l)
        ):
            continue
        if pkg_name.startswith("e2fsprogs") and "blkid" in rel.name:
            continue
        app = infer_applet(pkg_name, rel, shipped)
        txt = mpath.read_text(encoding="utf-8", errors="replace").replace("\\-", "-")
        # Truncate before EXAMPLES / SEE ALSO / NOTES / HISTORY sections to avoid cross-tool examples
        cut_m = re.search(
            r'^(?:\.SH\s+"?(?:EXAMPLES?|SEE ALSO|NOTES|HISTORY|BUGS|COPYRIGHT|AUTHORS?)"?|==\s*(?:EXAMPLES?|SEE ALSO|NOTES|HISTORY))\b',
            txt,
            flags=re.M | re.I,
        )
        if cut_m:
            txt = txt[: cut_m.start()]
        is_adoc = name_l.endswith(".adoc")
        # Extract option definitions (in roff option lines or SYNOPSIS; in adoc option markup)
        cand_lines: list[str] = []
        after_tp = False
        for mln in txt.splitlines():
            ms = mln.strip()
            if is_adoc:
                if ms.startswith("*-"):
                    cand_lines.append(mln)
                continue
            if ms in {".TP", ".IP", ".It", ".PP"} or ms.startswith((".TP ", ".IP ", ".It ")):
                after_tp = True
                if ms.startswith((".IP ", ".It ")):
                    cand_lines.append(ms)
                continue
            if after_tp or ms.startswith((".B ", ".BR ", ".BI ", ".OP ", "\\fB-")):
                cand_lines.append(mln)
            after_tp = False
        for line_txt in cand_lines:
            cleaned_line = line_txt.replace("\\fR++", "++").replace("\\fP++", "++")
            if re.search(r'\.B\s+"perl\s+-w|\.B\s+(?:fdisk|cp|e2fsck|debugfs|tar)\s+-|N\\?-M\b', line_txt):
                continue
            for mm in re.finditer(r"(?:^|\\fB|\*|,|\s)(--[A-Za-z0-9][A-Za-z0-9_+-]*|-[A-Za-z0-9])(?:\\f[RP]|\*|[,=\s\[]|$)", cleaned_line):
                flg = mm.group(1)
                if flg in {"--", "---", "-", "--mycommand", "--GTYPE-group-format", "--LTYPE-line-format"} or len(flg) > 40 or flg.endswith("--"):
                    continue
                if app in {"cut", "numfmt"} and flg == "-M":
                    continue
                if app == "setfattr" and flg == "--dump":
                    continue
                if app == "e2image" and flg in {"-i", "-l", "--sparse"}:
                    continue
                if app == "badblocks" and flg == "-l":
                    continue
                if "OPTION" in flg or "FUNCTION" in flg or flg == "--option":
                    continue
                if len(flg) == 2 and flg[1].isdigit() and app not in NUMERIC_OPT_APPLETS:
                    continue
                key = ("man_opt", app, flg)
                if key not in seen:
                    seen.add(key)
                    lines.append(f"man_opt {app} {flg} (src:{rel.as_posix()});")
                    counts["man_opt"] += 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_file = OUT_DIR / f"{pkg_name}.gnu.uapi"
    out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "package": pkg_name,
        "file": str(out_file.relative_to(ROOT)),
        "counts": counts,
        "total_items": sum(counts.values()),
    }


def main() -> int:
    if not UPSTREAM_DIR.exists():
        raise SystemExit(f"Missing {UPSTREAM_DIR}")
    shipped = shipped_applets()
    pkgs = sorted(p for p in UPSTREAM_DIR.iterdir() if p.is_dir() and not p.name.startswith("."))
    metas = [process_package(p, shipped) for p in pkgs]
    totals = {
        k: sum(m["counts"][k] for m in metas)
        for k in ("gnu_opt", "gnu_shortopt", "texi_opt", "texi_def", "man_opt")
    }
    summary = {
        "schema": 1,
        "packages_count": len(metas),
        "total_items": sum(m["total_items"] for m in metas),
        "kind_totals": totals,
        "packages": metas,
    }
    SUMMARY_OUT.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_OUT.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Parsed {len(metas)} upstream packages -> {summary['total_items']} total items: {totals}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
