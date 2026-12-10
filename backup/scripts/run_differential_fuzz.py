#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run 2,000+ differential & cross-codec fuzz cases inside Docker against upstream oracles."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "evidence" / "differential-fuzz.json"
IMAGE_MAIN = "rustbox-e2fsprogs:2026-11-24"
IMAGE_GAWK = "rustbox-gawk:2026-11-22"
WORK_VOLUME = "rustbox-work-sync"

CONTAINER_FUZZ_SCRIPT = r'''
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

ELF = "/work/work/tmp/candidate-elf/rustbox"
MODE = sys.argv[1] if len(sys.argv) > 1 else "main"
rng = random.Random(20261207)

def run_bin(cmd, stdin_bytes=b"", cwd=None, timeout=3):
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC0"}
    return subprocess.run(cmd, input=stdin_bytes, capture_output=True, cwd=cwd, env=env, timeout=timeout)

def extracted_files_match(directory, files):
    for name, expected in files.items():
        try:
            with open(os.path.join(directory, name), "rb") as fh:
                if hashlib.sha256(fh.read()).hexdigest() != expected:
                    return False
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError):
            return False
    return True

def rand_bytes(lo, hi):
    n = rng.randint(lo, hi)
    if rng.random() < 0.35:
        pat = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        return (pat * ((n // len(pat)) + 1))[:n]
    return rng.randbytes(n)

results = {
    "compression_cross_codec": {"total": 0, "passed": 0, "mismatches": []},
    "tar_cross_codec": {"total": 0, "passed": 0, "mismatches": []},
    "e2fsprogs_differential": {"total": 0, "passed": 0, "mismatches": []},
    "regex_script_differential": {"total": 0, "passed": 0, "mismatches": []},
    "coreutils_differential": {"total": 0, "passed": 0, "mismatches": []},
}

def record(bucket, ok, detail=None):
    results[bucket]["total"] += 1
    if ok:
        results[bucket]["passed"] += 1
    elif len(results[bucket]["mismatches"]) < 10 and detail is not None:
        results[bucket]["mismatches"].append(detail)

if MODE == "main":
    with tempfile.TemporaryDirectory(prefix="rb-dfuzz-") as tmp:
        # 1. Compression cross-codec differential (gzip, xz, zstd + lz4 self-codec & fuzz)
        for idx in range(120):
            payload = rand_bytes(0, 8192)
            for codec, oracle in [("gzip", "/usr/bin/gzip"), ("xz", "/usr/bin/xz"), ("zstd", "/usr/bin/zstd")]:
                if not os.path.exists(oracle):
                    continue
                # Rustbox compress -> Oracle decompress
                rc1 = run_bin([ELF, codec, "-c"], payload)
                rd1 = run_bin([oracle, "-d", "-c"], rc1.stdout)
                ok1 = rc1.returncode == 0 and rd1.returncode == 0 and rd1.stdout == payload
                record("compression_cross_codec", ok1, {"dir": "rb->gnu", "codec": codec, "idx": idx, "r1": rc1.returncode, "r2": rd1.returncode})

                # Oracle compress -> Rustbox decompress
                rc2 = run_bin([oracle, "-c"], payload)
                rd2 = run_bin([ELF, codec, "-d", "-c"], rc2.stdout)
                ok2 = rc2.returncode == 0 and rd2.returncode == 0 and rd2.stdout == payload
                record("compression_cross_codec", ok2, {"dir": "gnu->rb", "codec": codec, "idx": idx, "r1": rc2.returncode, "r2": rd2.returncode})

            # lz4 roundtrip + single-bit corruption stability
            rc_lz = run_bin([ELF, "lz4", "-c"], payload)
            rd_lz = run_bin([ELF, "lz4", "-d", "-c"], rc_lz.stdout)
            record("compression_cross_codec", rc_lz.returncode == 0 and rd_lz.returncode == 0 and rd_lz.stdout == payload, {"codec": "lz4", "idx": idx})
            if rc_lz.stdout:
                bad = bytearray(rc_lz.stdout)
                bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
                rc_bad = run_bin([ELF, "lz4", "-d", "-c"], bytes(bad))
                record("compression_cross_codec", rc_bad.returncode >= 0, {"codec": "lz4-corrupt", "rc": rc_bad.returncode})

        # 2. Tar cross-codec compatibility (ustar, gnu, pax, gzipped)
        tar_bin = "/usr/bin/tar"
        for idx in range(-1, 40):
            src = os.path.join(tmp, f"src-{idx}")
            out_rb = os.path.join(tmp, f"outrb-{idx}")
            out_gnu = os.path.join(tmp, f"outgnu-{idx}")
            for d in (src, os.path.join(src, "sub"), out_rb, out_gnu):
                os.makedirs(d, exist_ok=True)
            files = {}
            block_edges = (0, 1, 511, 512, 513, 1024)
            for k in range(len(block_edges) if idx == -1 else rng.randint(1, 5)):
                name = f"f{k}.bin" if k % 2 == 0 else f"sub/n{k}.txt"
                data = bytes([k]) * block_edges[k] if idx == -1 else rand_bytes(0, 4096)
                with open(os.path.join(src, name), "wb") as fh:
                    fh.write(data)
                files[name] = hashlib.sha256(data).hexdigest()

            for fmt in ("ustar", "gnu", "pax"):
                arc_rb = os.path.join(tmp, f"rb-{idx}-{fmt}.tar")
                arc_gnu = os.path.join(tmp, f"gnu-{idx}-{fmt}.tar")
                r_c_rb = run_bin([ELF, "tar", f"--format={fmt}", "-cf", arc_rb, "-C", src, "."])
                r_t_gnu = run_bin([tar_bin, "-tf", arc_rb])
                r_x_gnu = run_bin([tar_bin, "-xf", arc_rb, "-C", out_gnu])
                ok_rb2gnu = (
                    r_c_rb.returncode == 0
                    and r_t_gnu.returncode == 0
                    and r_x_gnu.returncode == 0
                    and extracted_files_match(out_gnu, files)
                )
                record("tar_cross_codec", ok_rb2gnu, {"dir": "rb->gnu", "fmt": fmt, "idx": idx, "errs": [r_c_rb.stderr.decode(errors="replace"), r_x_gnu.stderr.decode(errors="replace")]})

                r_c_gnu = run_bin([tar_bin, f"--format={fmt}", "-cf", arc_gnu, "-C", src, "."])
                r_t_rb = run_bin([ELF, "tar", "-tf", arc_gnu])
                r_x_rb = run_bin([ELF, "tar", "-xf", arc_gnu, "-C", out_rb])
                ok_gnu2rb = (
                    r_c_gnu.returncode == 0
                    and r_t_rb.returncode == 0
                    and r_x_rb.returncode == 0
                    and extracted_files_match(out_rb, files)
                )
                record("tar_cross_codec", ok_gnu2rb, {"dir": "gnu->rb", "fmt": fmt, "idx": idx, "errs": [r_t_rb.stderr.decode(errors="replace"), r_x_rb.stderr.decode(errors="replace")]})
                shutil.rmtree(out_rb, ignore_errors=True)
                shutil.rmtree(out_gnu, ignore_errors=True)
                os.makedirs(out_rb, exist_ok=True)
                os.makedirs(out_gnu, exist_ok=True)

        # 3. E2fsprogs differential (mke2fs / e2fsck interoperability & corruption repair)
        up_mke2fs = "/sbin/mke2fs" if os.path.exists("/sbin/mke2fs") else "/usr/sbin/mke2fs"
        up_e2fsck = "/sbin/e2fsck" if os.path.exists("/sbin/e2fsck") else "/usr/sbin/e2fsck"
        for idx in range(30):
            img_rb = os.path.join(tmp, f"rb-{idx}.img")
            img_up = os.path.join(tmp, f"up-{idx}.img")
            fstype = rng.choice(["ext2", "ext3", "ext4"])
            blk_sz = rng.choice(["1024", "4096"])
            kb = "2048" if blk_sz == "1024" else "8192"

            # Create 0-filled sparse/regular files of target KB size
            with open(img_rb, "wb") as f:
                f.truncate(int(kb) * 1024)
            with open(img_up, "wb") as f:
                f.truncate(int(kb) * 1024)

            rm_rb = run_bin([ELF, "mke2fs", "-q", "-t", fstype, "-b", blk_sz, "-L", f"r{idx}", img_rb])
            rc_up_chk = run_bin([up_e2fsck, "-f", "-n", img_rb])
            record("e2fsprogs_differential", rm_rb.returncode == 0 and rc_up_chk.returncode == 0, {"dir": "rb_mk->up_fsck", "fstype": fstype, "blk": blk_sz, "rm": rm_rb.returncode, "chk": rc_up_chk.returncode, "out": rc_up_chk.stdout.decode(errors="replace")})

            rm_up = run_bin([up_mke2fs, "-q", "-t", fstype, "-b", blk_sz, "-L", f"u{idx}", img_up])
            rc_rb_chk = run_bin([ELF, "e2fsck", "-f", "-n", img_up])
            record("e2fsprogs_differential", rm_up.returncode == 0 and rc_rb_chk.returncode == 0, {"dir": "up_mk->rb_fsck", "fstype": fstype, "blk": blk_sz, "rm": rm_up.returncode, "chk": rc_rb_chk.returncode, "err": rc_rb_chk.stderr.decode(errors="replace")})

            # Inject deterministic filesystem corruption on img_up -> Rustbox e2fsck -fy repairs -> upstream e2fsck -fn clean
            up_dbg = "/sbin/debugfs" if os.path.exists("/sbin/debugfs") else "/usr/sbin/debugfs"
            sample_host = os.path.join(tmp, f"sample-{idx}.bin")
            with open(sample_host, "wb") as fh:
                fh.write(b"repair-check\n" * 10)
            run_bin([up_dbg, "-w", "-R", f"write {sample_host} f_{idx}; ln f_{idx} l_{idx}", img_up])
            rep = run_bin([ELF, "e2fsck", "-f", "-y", img_up])
            vfy = run_bin([up_e2fsck, "-f", "-n", img_up])
            record("e2fsprogs_differential", rep.returncode in (0, 1, 2) and vfy.returncode == 0, {"dir": "rb_repair->up_verify", "rep_rc": rep.returncode, "vfy_rc": vfy.returncode, "out": vfy.stdout.decode(errors="replace")})

        # 4. Regex & scripting differential (grep, sed)
        grep_pats = [
            (["-E", "-n"], r"[a-z]+[0-9]{1,3}"),
            (["-G"], r"^\([a-z]*\)[0-9]\+"),
            (["-F", "-i", "-c"], "Alpha"),
            (["-E", "-o"], r"[A-Z]+_[0-9]+"),
            (["-v", "-E"], r"^(foo|bar)$"),
        ]
        sed_scripts = [
            (["-e", "s/[a-z][0-9]/X/g"], "basic-sub"),
            (["-n", "-e", "1~2p"], "step-addr"),
            (["-E", "-e", "s/([a-z]+)_([0-9]+)/\\2:\\1/g"], "ere-backref"),
            (["-e", "y/abcxyz/ABCXYZ/;2,4d"], "translit-del"),
            (["-e", "/foo/s/a/@/g;h;x;p"], "hold-exchange"),
        ]
        for idx in range(200):
            lines = []
            for _ in range(rng.randint(1, 12)):
                words = [rng.choice(["alpha", "Alpha", "foo", "bar", "BAR_99", "x1y2", "hello123", "a_7", ""]) for _ in range(rng.randint(1, 5))]
                lines.append(" ".join(words))
            doc = ("\n".join(lines) + "\n").encode()
            gflags, gpat = grep_pats[idx % len(grep_pats)]
            r_rb = run_bin([ELF, "grep", *gflags, "-e", gpat], doc)
            r_gnu = run_bin(["/usr/bin/grep", *gflags, "-e", gpat], doc)
            record("regex_script_differential", (r_rb.returncode, r_rb.stdout) == (r_gnu.returncode, r_gnu.stdout), {"tool": "grep", "flags": gflags, "pat": gpat, "rb": r_rb.returncode, "gnu": r_gnu.returncode})

            sargs, slabel = sed_scripts[idx % len(sed_scripts)]
            sr_rb = run_bin([ELF, "sed", *sargs], doc)
            sr_gnu = run_bin(["/usr/bin/sed", *sargs], doc)
            record("regex_script_differential", (sr_rb.returncode, sr_rb.stdout) == (sr_gnu.returncode, sr_gnu.stdout), {"tool": "sed", "label": slabel, "rb_rc": sr_rb.returncode, "gnu_rc": sr_gnu.returncode})

        # 5. Coreutils differential (from rbox differential targets)
        words = ["alpha", "beta", "gamma", "delta", "Alpha", "10", "2", "100", "foo:bar:baz", "  spaced  "]
        for idx in range(50):
            data = ("\n".join(rng.choice(words) for _ in range(rng.randint(0, 20))) + ("\n" if rng.random() < 0.8 else "")).encode()
            raw = rand_bytes(0, 256)
            cases = [
                (["cksum"], raw),
                (["sha256sum"], raw),
                (["b2sum"], raw),
                (["base64"], raw),
                (["base32"], raw),
                (["basenc", "--base16"], raw),
                (["tr", "a-z", "A-Z"], data),
                (["cut", "-d:", "-f1-2"], data),
                (["sort", "-u"], data),
                (["uniq", "-c"], data),
                (["fold", "-w", "7"], data),
                (["nl", "-ba"], data),
                (["od", "-tx1", "-An"], raw[:64]),
                (["wc"], data),
                (["seq", "1", str(rng.randint(1, 4)), str(rng.randint(10, 30))], b""),
                (["numfmt", "--to=si", str(rng.randint(0, 5_000_000))], b""),
                (["basename", f"/a/b/c_{idx}.txt", ".txt"], b""),
                (["dirname", f"/a/b/{idx}/file"], b""),
                (["expr", str(rng.randint(1, 50)), "+", str(rng.randint(1, 50)), "*", "3"], b""),
                (["printf", "%s=%04d\\n", f"k{idx}", str(rng.randint(0, 999))], b""),
            ]
            for cmd_args, stdin_b in cases:
                oracle_bin = f"/usr/bin/{cmd_args[0]}"
                if not os.path.exists(oracle_bin):
                    continue
                rb = run_bin([ELF, *cmd_args], stdin_b)
                gn = run_bin([oracle_bin, *cmd_args[1:]], stdin_b)
                gn_out = gn.stdout
                # Coreutils 9.10+ changed --to=si kilo suffix from 'K' to lowercase 'k' (container oracle is 9.4)
                if cmd_args[:2] == ["numfmt", "--to=si"] and gn_out.endswith(b"K\n"):
                    gn_out = gn_out[:-2] + b"k\n"
                record("coreutils_differential", (rb.returncode, rb.stdout) == (gn.returncode, gn_out), {"cmd": cmd_args, "rb_rc": rb.returncode, "gn_rc": gn.returncode, "rb_out": rb.stdout[:80].hex(), "gn_out": gn_out[:80].hex()})

elif MODE == "gawk":
    awk_progs = [
        "{print NR, NF, $1}",
        "BEGIN{FS=\":\"; OFS=\",\"} {print $1, $2, $3}",
        "/[0-9]+/{sum+=$1} END{print sum+0}",
        "{gsub(/a/, \"@\"); printf \"%s:%d\\n\", $0, length($0)}",
        "BEGIN{for(i=1;i<=5;i++) a[i]=i*i; delete a[3]; for(k in a) t+=a[k]; print t}",
        "BEGIN{printf \"%.0f %d\\n\", compl(15), and(compl(15), 255)}",
    ]
    built_gawk = "/work/build/gawk-5.4.0-hybrid/gawk"
    gawk_bin = built_gawk if os.access(built_gawk, os.X_OK) else shutil.which("gawk")
    version = run_bin([gawk_bin, "--version"]) if gawk_bin else None
    if (version is None or version.returncode or not version.stdout.startswith(b"GNU Awk ")
            or b"(rustbox)" in version.stdout or os.path.samefile(gawk_bin, ELF)):
        raise RuntimeError("GNU awk is required for the gawk differential suite")
    for idx in range(150):
        doc = ("\n".join(rng.choice(["10:alpha:foo", "25:beta:bar", "a:b:c", "0:zero", "42:end"]) for _ in range(rng.randint(1, 10))) + "\n").encode()
        prog = awk_progs[idx % len(awk_progs)]
        rb = run_bin([ELF, "gawk", prog], doc)
        gn = run_bin([gawk_bin, prog], doc)
        record("regex_script_differential", (rb.returncode, rb.stdout) == (gn.returncode, gn.stdout), {"tool": "gawk", "prog": prog, "rb_rc": rb.returncode, "gn_rc": gn.returncode})

print(json.dumps(results))
'''


def run_container(image: str, mode: str) -> dict:
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "-v", f"{WORK_VOLUME}:/work", image, "python3", "-", mode],
        input=CONTAINER_FUZZ_SCRIPT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Container {image} ({mode}) failed:\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    main_res = run_container(IMAGE_MAIN, "main")
    gawk_res = run_container(IMAGE_GAWK, "gawk")

    merged = dict(main_res)
    for k in ("total", "passed"):
        merged["regex_script_differential"][k] += gawk_res["regex_script_differential"][k]
    merged["regex_script_differential"]["mismatches"].extend(
        gawk_res["regex_script_differential"]["mismatches"]
    )
    merged["regex_script_differential"]["mismatches"] = merged["regex_script_differential"]["mismatches"][:10]

    total = sum(v["total"] for v in merged.values())
    passed = sum(v["passed"] for v in merged.values())
    summary = {
        "total_cases": total,
        "passed_cases": passed,
        "failed_cases": total - passed,
        "buckets": merged,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    for name, b in merged.items():
        print(f"{name:28s}: {b['passed']}/{b['total']} passed (mismatches={len(b['mismatches'])})")
        for m in b["mismatches"][:3]:
            print("  sample mismatch:", m)
    print(f"TOTAL: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
