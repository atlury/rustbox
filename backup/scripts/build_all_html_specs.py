#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Compile all 31 upstream packages' documentation into semantic HTML specifications.

Outputs git-ignored HTML specs under work/standards/upstream-html/<pkg>/:
- texi/*.html   : GNU Texinfo manuals rendered with texi2any --html --no-split
- man/*.html    : Roff manpages rendered with mandoc -T html
- adoc/*.html   : util-linux AsciiDoc manpages rendered to semantic HTML
- xml/*.html    : shadow DocBook XML manpages rendered to semantic HTML
- scd/*.html    : kmod scdoc manpages rendered to semantic HTML
- curldown/*.html: curl & curl-config curldown markdown option specs rendered to HTML
- native/*.html : Pre-shipped upstream HTML documentation (e.g. ncurses, zstd, lz4, zlib)
"""

from __future__ import annotations

import concurrent.futures
import html
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import io
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_DIR = ROOT / "work" / "upstream"
OUT_ROOT = ROOT / "work" / "standards" / "upstream-html"
DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"

SKIP_PARTS = {"tests", "testsuite", "gnulib-tests", "po", ".git", "build-aux", "m4", "contrib"}


def is_english_manpath(rel: Path) -> bool:
    parts = rel.parts
    if any(p in SKIP_PARTS for p in parts[:-1]):
        return False
    # Exclude translated man subdirs like man/de, man/fr, doc/it, man/ru, man/pt_BR, etc.
    lang_dirs = {
        "cs", "da", "de", "es", "fi", "fr", "hu", "id", "it", "ja", "ko", "nl",
        "pl", "pt", "pt_BR", "ro", "ru", "sr", "sv", "tr", "uk", "vi", "zh_CN", "zh_TW",
    }
    if any(p in lang_dirs for p in parts[:-1]):
        return False
    return True


def inline_adoc_to_html(text: str) -> str:
    s = html.escape(text, quote=False)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"\*([^*\n]+)\*", r"<b>\1</b>", s)
    s = re.sub(r"\b_([^_\n]+)_\b", r"<i>\1</i>", s)
    s = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", s)
    return s


def resolve_adoc_includes(path: Path, text: str, pkg_dir: Path, depth: int = 0) -> str:
    if depth > 4:
        return text
    out_lines: list[str] = []
    for ln in text.splitlines():
        m = re.match(r"^\s*include::([^\[]+)\[", ln)
        if m:
            inc_rel = m.group(1).strip()
            candidates = [
                path.parent / inc_rel,
                pkg_dir / inc_rel,
                pkg_dir / "man-common" / Path(inc_rel).name,
            ]
            inc_file = next((c for c in candidates if c.is_file()), None)
            if inc_file is not None:
                inc_txt = inc_file.read_text(encoding="utf-8", errors="replace")
                out_lines.append(resolve_adoc_includes(inc_file, inc_txt, pkg_dir, depth + 1))
                continue
        out_lines.append(ln)
    return "\n".join(out_lines)


def convert_adoc_file(args: tuple[str, str, str]) -> tuple[str, str]:
    pkg_dir_s, adoc_s, out_s = args
    pkg_dir = Path(pkg_dir_s)
    p = Path(adoc_s)
    out_p = Path(out_s)
    raw = p.read_text(encoding="utf-8", errors="replace")
    raw = resolve_adoc_includes(p, raw, pkg_dir)
    lines = raw.splitlines()
    title = p.stem
    for ln in lines[:12]:
        if ln.startswith("= "):
            title = ln[2:].strip()
            break

    body: list[str] = [
        "<!DOCTYPE html>",
        f"<html><head><meta charset='utf-8'><title>{html.escape(title)}</title></head><body>",
        f"<h1>{html.escape(title)}</h1>",
    ]
    in_dl = False
    in_pre = False
    pre_buf: list[str] = []
    para_buf: list[str] = []
    dd_buf: list[str] = []

    def flush_para() -> None:
        nonlocal para_buf
        if para_buf:
            txt = " ".join(para_buf).strip()
            if txt:
                body.append(f"<p>{inline_adoc_to_html(txt)}</p>")
            para_buf = []

    def flush_dd() -> None:
        nonlocal dd_buf
        if dd_buf:
            txt = " ".join(dd_buf).strip()
            body.append(f"<dd>{inline_adoc_to_html(txt)}</dd>")
            dd_buf = []

    def close_dl() -> None:
        nonlocal in_dl
        flush_dd()
        if in_dl:
            body.append("</dl>")
            in_dl = False

    def close_sec() -> None:
        flush_para()
        close_dl()

    for ln in lines:
        st = ln.strip()
        if in_pre:
            if st in {"----", "....", "===="}:
                in_pre = False
                pre_txt = "\n".join(pre_buf)
                body.append(f"<pre>{html.escape(pre_txt)}</pre>")
                pre_buf = []
            else:
                pre_buf.append(ln)
            continue
        if st.startswith(("//", ":")) or re.match(r"^\[.*\]$", st):
            continue
        if st in {"----", "...."}:
            flush_para()
            in_pre = True
            pre_buf = []
            continue
        if st.startswith("== "):
            close_sec()
            body.append(f"<h2>{html.escape(st[3:].strip())}</h2>")
            continue
        if st.startswith("=== "):
            close_sec()
            body.append(f"<h3>{html.escape(st[4:].strip())}</h3>")
            continue
        if st.startswith("= "):
            continue
        if st.endswith("::") and len(st) > 2:
            flush_para()
            flush_dd()
            if not in_dl:
                body.append("<dl>")
                in_dl = True
            term = st[:-2].strip()
            body.append(f"<dt>{inline_adoc_to_html(term)}</dt>")
            continue
        if st == "+":
            if in_dl and dd_buf:
                dd_buf.append(" ")
            continue
        if not st:
            flush_para()
            if in_dl and dd_buf:
                flush_dd()
            continue
        if in_dl:
            dd_buf.append(st)
        else:
            para_buf.append(st)

    close_sec()
    body.append("</body></html>")
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text("\n".join(body) + "\n", encoding="utf-8")
    return p.stem, out_s


def convert_shadow_xml_file(args: tuple[str, str, str]) -> tuple[str, str]:
    man_dir_s, xml_s, out_s = args
    man_dir = Path(man_dir_s)
    p = Path(xml_s)
    out_p = Path(out_s)
    raw = p.read_text(encoding="utf-8", errors="replace")

    # Resolve external entities in DOCTYPE (login.defs.d/*.xml) and strip DOCTYPE
    entities: dict[str, str] = {}
    for em in re.finditer(r'<!ENTITY\s+([A-Za-z0-9_.-]+)\s+SYSTEM\s+"([^"]+)"\s*>', raw):
        ename, erel = em.group(1), em.group(2)
        epath = man_dir / erel
        if epath.is_file():
            etxt = epath.read_text(encoding="utf-8", errors="replace")
            etxt = re.sub(r"<\?xml[^>]*\?>", "", etxt).strip()
            entities[ename] = etxt
        else:
            entities[ename] = ""
    raw = re.sub(r"<!DOCTYPE\b.*?\]>", "", raw, flags=re.S)
    raw = re.sub(r"<!DOCTYPE\b[^>]*>", "", raw, flags=re.S)
    for k, v in entities.items():
        raw = raw.replace(f"&{k};", v)
    raw = raw.replace("&SHADOW_UTILS_VERSION;", "4.20.4")
    raw = raw.replace("&nbsp;", " ")
    raw = re.sub(r"&([A-Za-z0-9_.-]+);", lambda m: html.unescape(f"&{m.group(1)};") if m.group(1) in {"lt", "gt", "amp", "quot", "apos"} else m.group(1), raw)

    title = p.stem
    body: list[str] = ["<!DOCTYPE html>"]
    try:
        root = ET.fromstring(raw)
        rmeta = root.find("refmeta")
        if rmeta is not None:
            rt = rmeta.findtext("refentrytitle") or title
            mv = rmeta.findtext("manvolnum") or ""
            title = f"{rt}({mv})" if mv else rt
        body.append(f"<html><head><meta charset='utf-8'><title>{html.escape(title)}</title></head><body>")
        body.append(f"<h1>{html.escape(title)}</h1>")

        def elem_text(el: ET.Element) -> str:
            return re.sub(r"\s+", " ", "".join(el.itertext())).strip()

        def render_block(el: ET.Element) -> None:
            tag = el.tag.split("}")[-1]
            if tag == "refnamediv":
                body.append("<h2>NAME</h2>")
                rname = elem_text(el.find("refname")) if el.find("refname") is not None else ""
                rpurp = elem_text(el.find("refpurpose")) if el.find("refpurpose") is not None else ""
                body.append(f"<p>{html.escape(rname)} - {html.escape(rpurp)}</p>")
            elif tag == "refsynopsisdiv":
                body.append("<h2>SYNOPSIS</h2>")
                for child in el:
                    if child.tag in {"cmdsynopsis", "funcsynopsis", "para", "simpara"}:
                        body.append(f"<p><code>{html.escape(elem_text(child))}</code></p>")
            elif tag in {"refsect1", "refsect2", "refsection"}:
                h_tag = "h2" if tag == "refsect1" else "h3"
                t_el = el.find("title")
                if t_el is not None:
                    body.append(f"<{h_tag}>{html.escape(elem_text(t_el).upper())}</{h_tag}>")
                for child in el:
                    if child.tag != "title":
                        render_block(child)
            elif tag == "variablelist":
                body.append("<dl>")
                for entry in el.findall("varlistentry"):
                    terms = [elem_text(t) for t in entry.findall("term") if elem_text(t)]
                    li = entry.find("listitem")
                    dd_txt = elem_text(li) if li is not None else ""
                    if terms:
                        body.append(f"<dt>{html.escape(', '.join(terms))}</dt><dd>{html.escape(dd_txt)}</dd>")
                body.append("</dl>")
            elif tag in {"para", "simpara"}:
                for sub in el:
                    if sub.tag == "variablelist":
                        render_block(sub)
                txt = elem_text(el)
                if txt and el.find("variablelist") is None:
                    body.append(f"<p>{html.escape(txt)}</p>")
            elif tag in {"programlisting", "screen", "literallayout"}:
                body.append(f"<pre>{html.escape(''.join(el.itertext()))}</pre>")
            else:
                for child in el:
                    render_block(child)

        for child in root:
            render_block(child)
        body.append("</body></html>")
    except ET.ParseError:
        txt = html.escape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)))
        body = [
            "<!DOCTYPE html>",
            f"<html><head><meta charset='utf-8'><title>{html.escape(title)}</title></head><body>",
            f"<h1>{html.escape(title)}</h1>",
            f"<p>{txt}</p></body></html>",
        ]
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text("\n".join(body) + "\n", encoding="utf-8")
    return p.stem, out_s


def convert_scd_file(args: tuple[str, str]) -> tuple[str, str]:
    scd_s, out_s = args
    p = Path(scd_s)
    out_p = Path(out_s)
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    title = lines[0].strip() if lines else p.stem
    body = [
        "<!DOCTYPE html>",
        f"<html><head><meta charset='utf-8'><title>{html.escape(title)}</title></head><body>",
        f"<h1>{html.escape(title)}</h1>",
    ]
    in_dl = False
    dd_buf: list[str] = []
    para_buf: list[str] = []

    def flush_dd() -> None:
        nonlocal dd_buf
        if dd_buf:
            body.append(f"<dd>{inline_adoc_to_html(' '.join(dd_buf))}</dd>")
            dd_buf = []

    def close_dl() -> None:
        nonlocal in_dl
        flush_dd()
        if in_dl:
            body.append("</dl>")
            in_dl = False

    def flush_para() -> None:
        nonlocal para_buf
        if para_buf:
            body.append(f"<p>{inline_adoc_to_html(' '.join(para_buf))}</p>")
            para_buf = []

    for ln in lines[1:]:
        st = ln.strip()
        if st.startswith("## "):
            flush_para()
            close_dl()
            body.append(f"<h3>{html.escape(st[3:].strip())}</h3>")
        elif st.startswith("# "):
            flush_para()
            close_dl()
            body.append(f"<h2>{html.escape(st[2:].strip())}</h2>")
        elif (ln.startswith("*-") or ln.startswith("*--")) and not ln.startswith(("\t", " ")):
            flush_para()
            flush_dd()
            if not in_dl:
                body.append("<dl>")
                in_dl = True
            body.append(f"<dt>{inline_adoc_to_html(st)}</dt>")
        elif in_dl and ln.startswith(("\t", "  ")):
            dd_buf.append(st)
        elif not st:
            flush_para()
            if in_dl and dd_buf:
                flush_dd()
        else:
            if in_dl and not dd_buf:
                dd_buf.append(st)
            else:
                close_dl()
                para_buf.append(st)
    flush_para()
    close_dl()
    body.append("</body></html>")
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text("\n".join(body) + "\n", encoding="utf-8")
    return p.stem, out_s


def build_curl_html(curl_dir: Path, out_dir: Path) -> int:
    count = 0
    out_dir.mkdir(parents=True, exist_ok=True)
    opts_dir = curl_dir / "docs" / "cmdline-opts"
    if opts_dir.is_dir():
        body = [
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>curl(1)</title></head><body>",
            "<h1>curl(1)</h1><h2>OPTIONS</h2><dl>",
        ]
        for md in sorted(opts_dir.glob("*.md")):
            if md.name in {"mainpage.idx", "CMakeLists.txt"} or md.name.startswith("_"):
                continue
            txt = md.read_text(encoding="utf-8", errors="replace")
            if not txt.startswith("---"):
                continue
            parts = txt.split("---", 2)
            if len(parts) < 3:
                continue
            fm, prose = parts[1], parts[2]
            short = re.search(r"^Short:\s*(\S+)", fm, re.M)
            long_m = re.search(r"^Long:\s*(\S+)", fm, re.M)
            arg_m = re.search(r"^Arg:\s*(.+)$", fm, re.M)
            help_m = re.search(r"^Help:\s*(.+)$", fm, re.M)
            if not (short or long_m):
                continue
            flags = []
            if short:
                flags.append(f"-{short.group(1).strip()}")
            if long_m:
                flags.append(f"--{long_m.group(1).strip()}")
            dt = ", ".join(flags)
            if arg_m:
                dt += f" <{arg_m.group(1).strip()}>"
            desc = (help_m.group(1).strip() + ". " if help_m else "") + re.sub(r"\s+", " ", prose).strip()
            body.append(f"<dt>{html.escape(dt)}</dt><dd>{html.escape(desc)}</dd>")
        body.append("</dl></body></html>")
        (out_dir / "curl.html").write_text("\n".join(body) + "\n", encoding="utf-8")
        count += 1

    cc_md = curl_dir / "docs" / "curl-config.md"
    if cc_md.is_file():
        txt = cc_md.read_text(encoding="utf-8", errors="replace")
        body = [
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>curl-config(1)</title></head><body>",
            "<h1>curl-config(1)</h1><h2>OPTIONS</h2><dl>",
        ]
        for m in re.finditer(r"^##\s+`?(--[A-Za-z0-9_-]+)`?\s*\n(.*?)(?=^##\s|\Z)", txt, re.M | re.S):
            desc_c = html.escape(re.sub(r"\s+", " ", m.group(2)).strip())
            body.append(f"<dt>{html.escape(m.group(1))}</dt><dd>{desc_c}</dd>")
        body.append("</dl></body></html>")
        (out_dir / "curl-config.html").write_text("\n".join(body) + "\n", encoding="utf-8")
        count += 1
    return count


def build_texi_html_via_docker() -> dict[str, int]:
    """Render all non-Italian GNU Texinfo manuals to HTML using texi2any in Docker."""
    jobs: list[tuple[str, str, str]] = []
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for pkg in sorted(UPSTREAM_DIR.iterdir()):
            if not pkg.is_dir() or pkg.name.startswith("."):
                continue
            texi_files = []
            for p in sorted(pkg.rglob("*.texi")):
                rel = p.relative_to(pkg)
                if not is_english_manpath(rel):
                    continue
                if rel.name == "find-maint.texi":
                    continue
                tf.add(p, arcname=f"{pkg.name}/{rel.as_posix()}")
                head = p.read_text(encoding="utf-8", errors="replace")[:4096]
                if "@settitle" in head or "\\input texinfo" in head:
                    texi_files.append(rel.as_posix())
            for inc_name in pkg.rglob("*.texinfo"):
                rel = inc_name.relative_to(pkg)
                if is_english_manpath(rel):
                    tf.add(inc_name, arcname=f"{pkg.name}/{rel.as_posix()}")
            for rel_s in texi_files:
                jobs.append((pkg.name, rel_s, Path(rel_s).stem + ".html"))

    # Add an orchestrator script inside the tar stream
    runner_py = r"""
import concurrent.futures, json, os, re, subprocess, sys
from pathlib import Path

IN_ROOT = Path("/tmp/texi-in")
OUT_ROOT = Path("/tmp/texi-out")
JOBS = json.loads(os.environ["TEXI_JOBS"])

# Create missing version*.texi stubs referenced by @include
for texi in IN_ROOT.rglob("*.texi"):
    txt = texi.read_text(encoding="utf-8", errors="replace")
    for inc in re.findall(r"^@include\s+(\S+)", txt, re.M):
        cand = texi.parent / inc
        if not cand.exists():
            cand.parent.mkdir(parents=True, exist_ok=True)
            cand.write_text("@set EDITION 1.0\n@set VERSION 1.0\n@set UPDATED today\n@set UPDATED-MONTH today\n", encoding="utf-8")

def run_job(job):
    pkg, rel_s, out_name = job
    src = IN_ROOT / pkg / rel_s
    out_dir = OUT_ROOT / pkg / "texi"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / out_name
    subprocess.run(
        ["texi2any", "--html", "--no-split", "--force", "--no-warn",
         "-I", str(src.parent), "-I", str(IN_ROOT / pkg / "doc"),
         "-o", str(out_file), str(src)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    return pkg, out_file.is_file()

counts = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
    for pkg, ok in ex.map(run_job, JOBS):
        if ok:
            counts[pkg] = counts.get(pkg, 0) + 1
print(json.dumps(counts), file=sys.stderr)
subprocess.run(["tar", "-cf", "-", "-C", str(OUT_ROOT), "."], check=True)
"""
    raw_tar = tar_buf.getvalue()
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--platform", "linux/amd64",
            "-e", f"TEXI_JOBS={json.dumps(jobs)}",
            DOCKER_IMAGE,
            "sh", "-c",
            "rm -rf /tmp/texi-in /tmp/texi-out && mkdir -p /tmp/texi-in /tmp/texi-out && "
            "tar -xf - -C /tmp/texi-in && python3 -c " + shlex.quote(runner_py),
        ],
        input=raw_tar,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"texi2any batch failed: {proc.stderr.decode(errors='replace')}")
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:*") as tf:
        tf.extractall(OUT_ROOT)
    for line in reversed(proc.stderr.decode(errors="replace").splitlines()):
        if line.strip().startswith("{"):
            return json.loads(line.strip())
    return {}


def render_mandoc_one(args: tuple[str, str, str]) -> tuple[str, bool]:
    pkg, src_s, out_s = args
    p = Path(src_s)
    out_p = Path(out_s)
    txt = p.read_text(encoding="utf-8", errors="replace")
    if txt.lstrip().startswith(".so ") and len(txt.splitlines()) <= 3:
        return pkg, False
    txt = txt.replace("@VERSION@", "1.0").replace("@PACKAGE@", pkg).replace("@PACKAGE_NAME@", pkg)
    proc = subprocess.run(
        ["/usr/bin/mandoc", "-T", "html"],
        input=txt.encode("utf-8", errors="replace"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    if not proc.stdout:
        return pkg, False
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(proc.stdout)
    return pkg, True


def main() -> int:
    if not shutil.which("/usr/bin/mandoc"):
        raise SystemExit("Host /usr/bin/mandoc not found")
    if OUT_ROOT.exists():
        shutil.rmtree(OUT_ROOT)
    OUT_ROOT.mkdir(parents=True, exist_ok=True)

    texi_counts = build_texi_html_via_docker()

    man_jobs: list[tuple[str, str, str]] = []
    adoc_jobs: list[tuple[str, str, str]] = []
    xml_jobs: list[tuple[str, str, str]] = []
    scd_jobs: list[tuple[str, str]] = []
    manifest: dict[str, dict[str, int]] = {}

    for pkg in sorted(UPSTREAM_DIR.iterdir()):
        if not pkg.is_dir() or pkg.name.startswith("."):
            continue
        pname = pkg.name
        m_entry = {"texi_html": texi_counts.get(pname, 0), "man_html": 0, "adoc_html": 0, "xml_html": 0, "scd_html": 0, "curldown_html": 0, "native_html": 0}
        manifest[pname] = m_entry

        for p in sorted(pkg.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(pkg)
            if not is_english_manpath(rel):
                continue
            low = p.name.lower()
            if low.endswith(".html") and "test" not in rel.as_posix():
                dst = OUT_ROOT / pname / "native" / rel.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dst)
                m_entry["native_html"] += 1
            elif low.endswith(".adoc") and "man-common" not in rel.parts:
                stem = p.name[:-5]
                dst = OUT_ROOT / pname / "adoc" / f"{stem}.html"
                adoc_jobs.append((str(pkg), str(p), str(dst)))
            elif low.endswith(".scd"):
                stem = p.name[:-4]
                dst = OUT_ROOT / pname / "scd" / f"{stem}.html"
                scd_jobs.append((str(p), str(dst)))
            elif pname.startswith("shadow") and rel.parent == Path("man") and re.search(r"\.[158]\.xml$", low):
                stem = p.name[:-4]
                dst = OUT_ROOT / pname / "xml" / f"{stem}.html"
                xml_jobs.append((str(pkg / "man"), str(p), str(dst)))
            elif (
                re.search(r"\.(?:1|5|8|3|1m|3x|man|nro)(?:\.in)?$", low)
                and not low.endswith(("makefile.in", "config.h.in", ".pc.in", ".texi.in"))
                and "lib/Makefile" not in rel.as_posix()
            ):
                stem = p.name[:-3] if low.endswith(".in") else p.name
                dst = OUT_ROOT / pname / "man" / f"{stem}.html"
                man_jobs.append((pname, str(p), str(dst)))

        if pname.startswith("curl"):
            m_entry["curldown_html"] = build_curl_html(pkg, OUT_ROOT / pname / "curldown")

    with concurrent.futures.ProcessPoolExecutor(max_workers=16) as ex:
        for pkg, ok in ex.map(render_mandoc_one, man_jobs):
            if ok:
                manifest[pkg]["man_html"] += 1
        for _, out_s in ex.map(convert_adoc_file, adoc_jobs):
            pkg = Path(out_s).parts[-3]
            manifest[pkg]["adoc_html"] += 1
        for _, out_s in ex.map(convert_shadow_xml_file, xml_jobs):
            pkg = Path(out_s).parts[-3]
            manifest[pkg]["xml_html"] += 1
        for _, out_s in ex.map(convert_scd_file, scd_jobs):
            pkg = Path(out_s).parts[-3]
            manifest[pkg]["scd_html"] += 1

    totals = {k: sum(v[k] for v in manifest.values()) for k in next(iter(manifest.values())).keys()}
    (OUT_ROOT / "manifest.json").write_text(
        json.dumps({"schema": 1, "totals": totals, "packages": manifest}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Built upstream HTML specs -> {totals}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
