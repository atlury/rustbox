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
    if pkg_name.startswith("diffutils") and stem in {"cmp", "diff", "diff3", "sdiff"}:
        return stem
    if pkg_name.startswith("findutils") and stem in {"find", "xargs", "locate", "updatedb", "ftsfind", "oldfind"}:
        return "find" if "find" in stem else stem
    if pkg_name.startswith("coreutils") and stem == "lbracket":
        return "["
    if pkg_name.startswith("coreutils") and stem == "test":
        return "test"
    if pkg_name.startswith("file-") and stem == "file":
        return "file"
    if pkg_name.startswith("gawk") and stem == "main":
        return "gawk"
    if pkg_name.startswith("tar") and stem == "tar":
        return "tar"
    if pkg_name.startswith("grep") and stem == "grep":
        return "grep"
    if pkg_name.startswith("sed") and stem == "sed":
        return "sed"
    if pkg_name.startswith("m4") and stem == "m4":
        return "m4"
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
    if pkg_name.startswith("iproute2") and rel_path.parts[0] == "ip":
        return "ip"
    if pkg_name.startswith("iproute2") and rel_path.parts[0] == "tc":
        return "tc"
    if pkg_name.startswith("iproute2") and rel_path.parts[0] in shipped:
        return rel_path.parts[0]
    return stem


def clean_texi(s: str) -> str:
    s = re.sub(r"@(?:code|option|samp|var|file|command|env|emph|strong|dfn|kbd|key)\{([^}]*)\}", r"\1", s)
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
        # Skip gnulib internals (including getopt.c #ifdef TEST harnesses) outside util-linux
        if rel.parts[0] in {"gl", "gnulib", "lib"} and (
            ("getopt" in rel.name and not pkg_name.startswith("util-linux"))
            or (app not in shipped and not pkg_name.startswith("coreutils"))
        ):
            continue

        for tm in re.finditer(r"struct\s+(?:option|pkg_option)\s+(?:const\s+)?\w+\s*\[\s*\]\s*=\s*\{(.*?)\};", txt, re.S):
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
            for hm in re.finditer(r'\{\s*"\s*(?:(-[A-Za-z0-9]),\s*)?(--[A-Za-z0-9._-]+)(\s+<[^>]+>)?",', txt):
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

        for gm in re.finditer(r'\bgetopt(?:_long(?:_only)?)?\s*\([^;]*?,\s*"([^"]+)"', txt, re.S):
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
    texi_files = sorted(pkg_dir.rglob("*.texi"))
    for tpath in texi_files:
        rel = tpath.relative_to(pkg_dir)
        if any(skip in rel.name for skip in ("fdl", "gpl-", "lgpl", "copying")):
            continue
        txt = tpath.read_text(encoding="utf-8", errors="replace")
        cur_node = rel.stem
        cur_applet = infer_applet(pkg_name, rel, shipped)
        for ln in txt.splitlines():
            ls = ln.strip()
            if ls.startswith("@node "):
                cur_node = clean_texi(ls[6:].split(",")[0])
                cand = cur_node.split()[0].lower() if cur_node else ""
                if cand in shipped:
                    cur_applet = cand
            elif re.match(r"^@itemx?\s+-[A-Za-z0-9-]", ls):
                spec = clean_texi(re.sub(r"^@itemx?\s+", "", ls))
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
        if not (
            name_l.endswith((".1", ".8", ".1.in", ".8.in", ".1.adoc", ".8.adoc"))
            or re.search(r"\.[18]\.[a-z]+$", name_l)
        ):
            continue
        app = infer_applet(pkg_name, rel, shipped)
        txt = mpath.read_text(encoding="utf-8", errors="replace").replace("\\-", "-")
        # Extract roff (.TP \n \fB-x\fR / .B -x / .IP) or asciidoc (*-x*, *--foo*) CLI flags (avoid English -th/-based)
        for mm in re.finditer(r"(?:^|\\fB|\*|,|\s)(--[A-Za-z0-9][A-Za-z0-9_-]*|-[A-Za-z0-9])(?:\\f[RP]|\*|[,=\s\[]|$)", txt):
            flg = mm.group(1)
            if flg in {"--", "---", "-"} or len(flg) > 40:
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
