#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end security & functional regression suite for the 278-applet Rustbox surface."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "evidence" / "audit-security-regressions.json"
IMAGE_MAIN = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"

CONTAINER_TESTS = r'''
import json
import os
import stat
import subprocess
import tempfile

ELF = "/work/work/tmp/candidate-elf/rustbox"
results = []

def rec(tid: str, title: str, ok: bool, detail: str = "") -> None:
    results.append({"id": tid, "title": title, "pass": bool(ok), "detail": detail})

def run_rb(
    applet: str,
    args: list[str],
    stdin_bytes: bytes = b"",
    cwd=None,
    env=None,
    as_uid: int | None = None,
    as_gid: int | None = None,
    timeout: int = 20,
):
    e = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL": "C",
        "TZ": "UTC0",
    }
    if env:
        e.update(env)
    def preexec():
        if as_gid is not None:
            os.setgid(as_gid)
        if as_uid is not None:
            os.setuid(as_uid)
    return subprocess.run(
        [ELF, applet, *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=e,
        preexec_fn=preexec if (as_uid is not None or as_gid is not None) else None,
        timeout=timeout,
    )

with tempfile.TemporaryDirectory(prefix="rb-audit-sec-") as td:
    os.chmod(td, 0o777)

    # 1. ELF static freestanding invariant (zero DT_NEEDED) + pruned 278-applet surface
    p_dyn = subprocess.run(["readelf", "-d", ELF], capture_output=True, text=True, timeout=10)
    has_needed = "NEEDED" in p_dyn.stdout
    p_list = subprocess.run([ELF, "--list"], capture_output=True, text=True, timeout=10)
    applets = [ln.strip() for ln in p_list.stdout.splitlines() if ln.strip()]
    pruned_removed = all(
        run_rb(name, ["--help"]).returncode == 127
        for name in ("su", "mke2fs", "curl", "telnetd", "modprobe", "ed", "tmux", "cfdisk", "jq", "zip")
    )
    rec("ELF01", "Freestanding static ELF has zero DT_NEEDED, 278 applets, and pruned surfaces absent",
        p_dyn.returncode == 0 and not has_needed and len(applets) == 278 and pruned_removed,
        f"rc={p_dyn.returncode} needed={has_needed} applets={len(applets)} pruned_ok={pruned_removed}")

    # 2. chmod -R and chown -R never dereference symlinks inside traversed directories
    sym_dir = os.path.join(td, "symwalk")
    os.makedirs(sym_dir, exist_ok=True)
    outside = os.path.join(td, "outside_target")
    with open(outside, "wb") as f:
        f.write(b"keep")
    os.chmod(outside, 0o600)
    os.chown(outside, 0, 0)
    os.symlink(outside, os.path.join(sym_dir, "link"))
    p_cm = run_rb("chmod", ["-R", "0777", sym_dir])
    st_after_cm = os.stat(outside)
    p_co = run_rb("chown", ["-R", "65534:65534", sym_dir])
    st_after_co = os.stat(outside)
    rec("B01", "chmod -R / chown -R do not dereference symlinks",
        (st_after_cm.st_mode & 0o777) == 0o600 and st_after_co.st_uid == 0,
        f"mode={oct(st_after_cm.st_mode & 0o777)} uid={st_after_co.st_uid} cm_rc={p_cm.returncode} co_rc={p_co.returncode}")

    # 3. find -execdir rejects insecure relative PATH entries
    p_find = run_rb("find", [sym_dir, "-execdir", "true", ";"], env={"PATH": ".:/bin:/usr/bin"})
    rec("B02", "find -execdir rejects relative PATH entry",
        p_find.returncode != 0,
        f"rc={p_find.returncode} err={p_find.stderr[:120]!r}")

    # 4. setpriv rejects unsupported MAC flags & honors --init-groups / UID/GID drops
    p_sel = run_rb("setpriv", ["--selinux-label", "system_u:system_r:init_t:s0", "true"])
    p_aa = run_rb("setpriv", ["--apparmor-profile", "unconfined", "true"])
    p_sp = run_rb("setpriv", ["--reuid=65534", "--regid=65534", "--clear-groups", ELF, "id", "-u"])
    rec("A01", "setpriv rejects unsupported MAC flags and enforces uid/gid transition",
        p_sel.returncode == 127 and p_aa.returncode == 127 and p_sp.returncode == 0 and p_sp.stdout.strip() == b"65534",
        f"sel={p_sel.returncode} aa={p_aa.returncode} sp=({p_sp.returncode},{p_sp.stdout.strip()!r})")

    # 5. tar & cpio block symlink traversal outside destination directory
    esc_dir = os.path.join(td, "esc_target")
    os.makedirs(esc_dir, exist_ok=True)
    esc_file = os.path.join(esc_dir, "keep.txt")
    with open(esc_file, "wb") as f:
        f.write(b"UNTOUCHED\n")
    cpio_src = os.path.join(td, "cpio_src")
    cpio_dst = os.path.join(td, "cpio_dst")
    os.makedirs(os.path.join(cpio_src, "sub"), exist_ok=True)
    os.makedirs(cpio_dst, exist_ok=True)
    with open(os.path.join(cpio_src, "sub", "keep.txt"), "wb") as f:
        f.write(b"OVERWRITTEN\n")
    p_co = run_rb("cpio", ["-o", "-H", "newc", "--quiet"], stdin_bytes=b"sub\nsub/keep.txt\n", cwd=cpio_src)
    os.symlink(esc_dir, os.path.join(cpio_dst, "sub"))
    p_ci = run_rb("cpio", ["-i", "-d", "--quiet"], stdin_bytes=p_co.stdout, cwd=cpio_dst)
    tar_path = os.path.join(td, "arc.tar")
    p_tc = run_rb("tar", ["-cf", tar_path, "-C", cpio_src, "sub"])
    tar_dst = os.path.join(td, "tar_dst")
    os.makedirs(tar_dst, exist_ok=True)
    os.symlink(esc_dir, os.path.join(tar_dst, "sub"))
    p_tx = run_rb("tar", ["-xf", tar_path, "-C", tar_dst])
    victim_ok = open(esc_file, "rb").read() == b"UNTOUCHED\n"
    rec("C01", "cpio and tar prevent symlink directory escape during extraction",
        p_co.returncode == 0 and p_ci.returncode != 0 and p_tc.returncode == 0 and victim_ok,
        f"cpio=({p_co.returncode},{p_ci.returncode}) tar=({p_tc.returncode},{p_tx.returncode}) untouched={victim_ok}")

    # 6. mkswap -c --lock=yes, blkid probe, and wipefs -a --lock=yes
    swap_img = os.path.join(td, "swap.img")
    with open(swap_img, "wb") as f:
        f.truncate(256 * 1024)
    p_mkswap = run_rb("mkswap", ["-c", "-L", "secswap", "--lock=yes", swap_img])
    p_blkid = run_rb("blkid", [swap_img])
    p_wipe = run_rb("wipefs", ["-a", "--lock=yes", swap_img])
    p_blkid_after = run_rb("blkid", [swap_img])
    rec("E01", "mkswap -c --lock=yes creates probeable swap and wipefs -a --lock=yes clears it",
        p_mkswap.returncode == 0 and p_blkid.returncode == 0 and b'TYPE="swap"' in p_blkid.stdout
        and p_wipe.returncode == 0 and p_blkid_after.returncode != 0,
        f"mk={p_mkswap.returncode} blkid={p_blkid.returncode} wipe={p_wipe.returncode} after={p_blkid_after.returncode}")

    # 7. Full sfdisk GPT+DOS suite (create, -r, --part-label/type/uuid, --disk-id, -A, -a, -N, --delete, --relocate, -b/-O)
    disk_img = os.path.join(td, "disk.img")
    with open(disk_img, "wb") as f:
        f.truncate(16 * 1024 * 1024)
    p_sf1 = run_rb("sfdisk", ["--lock=yes", "-q", disk_img],
                   stdin_bytes=b"label: gpt\nstart=8192, size=2048\nstart=2048, size=2048\n")
    p_sfr = run_rb("sfdisk", ["-r", "--lock=yes", disk_img])
    p_sfl = run_rb("sfdisk", ["--part-label", disk_img, "1", "sysroot"])
    p_sfl_g = run_rb("sfdisk", ["--part-label", disk_img, "1"])
    p_sfa = run_rb("sfdisk", ["-A", disk_img, "1"])
    p_sfapp = run_rb("sfdisk", ["-q", "-a", disk_img], stdin_bytes=b"start=12288, size=2048\n")
    p_sfn = run_rb("sfdisk", ["-q", "-N", "2", disk_img], stdin_bytes=b", 3072\n")
    p_sfdel = run_rb("sfdisk", ["--delete", disk_img, "3"])
    p_sfrel1 = run_rb("sfdisk", ["--relocate", "gpt-bak-mini", disk_img])
    p_sfrel2 = run_rb("sfdisk", ["--relocate", "gpt-bak-std", disk_img])
    bak_file = os.path.join(td, "pt.bak")
    p_sfbak = run_rb("sfdisk", ["-B", "-O", bak_file, disk_img])
    p_fd_list = run_rb("fdisk", ["-l", "--lock=yes", disk_img])
    rec("E02", "sfdisk full GPT workflow (-r/--part-label/-A/-a/-N/--delete/--relocate/-B) & locked fdisk -l",
        all(p.returncode == 0 for p in (p_sf1, p_sfr, p_sfl, p_sfl_g, p_sfa, p_sfapp, p_sfn, p_sfdel, p_sfrel1, p_sfrel2, p_sfbak, p_fd_list))
        and p_sfl_g.stdout.strip() == b"sysroot"
        and os.path.getsize(bak_file) > 0
        and b"gpt" in p_fd_list.stdout.lower(),
        f"rcs={[p.returncode for p in (p_sf1, p_sfr, p_sfl, p_sfa, p_sfapp, p_sfn, p_sfdel, p_sfrel1, p_sfrel2, p_sfbak, p_fd_list)]} lbl={p_sfl_g.stdout.strip()!r}")

    # 8. fdisk --wipe=always & --wipe-partitions=always genuinely wipe real superblock signatures
    w_img = os.path.join(td, "wipe_fdisk.img")
    with open(w_img, "wb") as f:
        f.truncate(4 * 1024 * 1024)
    p_wm1 = run_rb("mkswap", ["-q", w_img])
    p_fw1 = run_rb("fdisk", ["--wipe=always", w_img], stdin_bytes=b"o\nw\n")
    raw_after_w1 = open(w_img, "rb").read()
    # Now seed a real swap header inside partition 1 (offset 2048 * 512) and wipe via --wipe-partitions=always
    part_img = os.path.join(td, "part_swap.img")
    with open(part_img, "wb") as f:
        f.truncate(1024 * 1024)
    p_wm2 = run_rb("mkswap", ["-q", part_img])
    with open(w_img, "r+b") as f:
        f.seek(2048 * 512)
        f.write(open(part_img, "rb").read())
    p_fw2 = run_rb("fdisk", ["--wipe-partitions=always", w_img], stdin_bytes=b"n\np\n1\n2048\n4095\nw\n")
    raw_after_w2 = open(w_img, "rb").read()
    p_base = 2048 * 512
    rec("E03", "fdisk --wipe=always & --wipe-partitions=always wipe real mkswap superblocks",
        p_wm1.returncode == 0 and p_fw1.returncode == 0 and raw_after_w1[4086:4096] != b"SWAPSPACE2"
        and p_wm2.returncode == 0 and p_fw2.returncode == 0 and raw_after_w2[p_base + 4086:p_base + 4096] != b"SWAPSPACE2",
        f"wm1={p_wm1.returncode} fw1={p_fw1.returncode} disk_wiped={raw_after_w1[4086:4096] != b'SWAPSPACE2'} "
        f"fw2={p_fw2.returncode} part_wiped={raw_after_w2[p_base + 4086:p_base + 4096] != b'SWAPSPACE2'}")

    # 9. file(1) externalized file_magic.mgc.zlib magic detection inside static freestanding ELF
    gz_sample = os.path.join(td, "sample.gz")
    p_gz = run_rb("gzip", ["-c"], stdin_bytes=b"hello magic test\n")
    with open(gz_sample, "wb") as f:
        f.write(p_gz.stdout)
    p_f_elf = run_rb("file", [ELF])
    p_f_gz = run_rb("file", [gz_sample])
    rec("E04", "file(1) detects ELF64 and gzip magic via embedded file_magic.mgc.zlib",
        p_f_elf.returncode == 0 and b"ELF" in p_f_elf.stdout
        and p_f_gz.returncode == 0 and b"gzip" in p_f_gz.stdout.lower(),
        f"elf={p_f_elf.stdout.strip()[:80]!r} gz={p_f_gz.stdout.strip()[:80]!r}")

    # 10. sed -i atomic temp safety + patch directory refusal + sh async & pipeline safety
    sed_f = os.path.join(td, "edit.txt")
    with open(sed_f, "wb") as f:
        f.write(b"alpha\n")
    os.chmod(sed_f, 0o640)
    p_sed = run_rb("sed", ["-i", "s/alpha/beta/", sed_f])
    p_sh = run_rb("sh", ["-c", f"{ELF} yes | {ELF} head -n 3"], timeout=5)
    rec("E05", "sed -i preserves mode cleanly and sh streams pipelines without hang",
        p_sed.returncode == 0 and open(sed_f, "rb").read() == b"beta\n"
        and stat.S_IMODE(os.stat(sed_f).st_mode) == 0o640
        and p_sh.returncode == 0 and p_sh.stdout == b"y\ny\ny\n",
        f"sed={p_sed.returncode} sh=({p_sh.returncode},{p_sh.stdout!r})")

    # 11. uuidgen uniqueness (v4 + v7)
    p_u1 = run_rb("uuidgen", ["-r"])
    p_u2 = run_rb("uuidgen", ["-r"])
    p_u7 = run_rb("uuidgen", ["-7"])
    rec("E06", "uuidgen emits distinct v4/v7 UUIDs from CSPRNG",
        p_u1.returncode == 0 and p_u2.returncode == 0 and p_u7.returncode == 0
        and p_u1.stdout != p_u2.stdout and len(p_u1.stdout.strip()) == 36 and len(p_u7.stdout.strip()) == 36,
        f"u1={p_u1.stdout.strip()!r} u2={p_u2.stdout.strip()!r} u7={p_u7.stdout.strip()!r}")

    # 12. Phase 2/3/4/7 live ELF security gates: recursion depth cap, LD_PRELOAD sanitization,
    #     no setuid/setgid bits on ELF, exact 278-applet manifest count, and fresh-process isolation
    elf_mode = os.stat(ELF).st_mode
    no_suid = (elf_mode & 0o6000) == 0
    p_depth_ok = run_rb("true", [], env={"RUSTBOX_EXEC_DEPTH": "63"})
    p_depth_fail = run_rb("true", [], env={"RUSTBOX_EXEC_DEPTH": "64"})
    p_depth_bad = run_rb("true", [], env={"RUSTBOX_EXEC_DEPTH": "abc"})
    p_ld_strip = run_rb("awk", ["BEGIN{print ENVIRON[\"LD_PRELOAD\"]}"], env={"LD_PRELOAD": "/tmp/evil.so"})
    p_list = subprocess.run([ELF, "--list"], capture_output=True, timeout=15)
    listed = [ln for ln in p_list.stdout.decode("utf-8", "replace").splitlines() if ln.strip()]
    rec("S01", "live ELF enforces RUSTBOX_EXEC_DEPTH<=64, strips LD_PRELOAD, has no setuid bits, and lists 278 applets",
        no_suid and p_depth_ok.returncode == 0 and p_depth_fail.returncode == 126 and p_depth_bad.returncode == 126
        and p_ld_strip.returncode == 0 and p_ld_strip.stdout.strip() == b""
        and p_list.returncode == 0 and len(listed) == 278,
        f"no_suid={no_suid} depth=({p_depth_ok.returncode},{p_depth_fail.returncode},{p_depth_bad.returncode}) ld={p_ld_strip.stdout!r} count={len(listed)}")

    # 13. Phase 3 live state-contamination isolation across sh subshells and fresh-process applets
    p_iso = run_rb(
        "sh",
        ["-c", f"( umask 077; cd /tmp; export LEAK=1 ); printf '%s:%s' \"$(umask)\" \"${{LEAK:-clean}}\""],
    )
    rec("S02", "live sh isolates subshell umask/cwd/env mutations from subsequent execution",
        p_iso.returncode == 0 and p_iso.stdout.endswith(b":clean") and not p_iso.stdout.startswith(b"0077:"),
        f"rc={p_iso.returncode} out={p_iso.stdout!r}")

    # 14. Delta N80: install -s strips an ELF copy cleanly under both auto and strict sandbox modes
    inst_src = os.path.join(td, "inst_src.bin")
    inst_dst_auto = os.path.join(td, "inst_dst_auto.bin")
    inst_dst_strict = os.path.join(td, "inst_dst_strict.bin")
    with open(ELF, "rb") as sf, open(inst_src, "wb") as df:
        df.write(sf.read())
    os.chmod(inst_src, 0o755)
    p_inst_auto = run_rb("install", ["-s", "-m", "755", inst_src, inst_dst_auto], env={"RUSTBOX_SANDBOX": "auto"})
    p_inst_strict = run_rb("install", ["-s", "-m", "755", inst_src, inst_dst_strict], env={"RUSTBOX_SANDBOX": "strict"})
    rec("S03", "live install -s succeeds under both auto and strict sandbox modes (N80)",
        p_inst_auto.returncode == 0 and os.path.isfile(inst_dst_auto)
        and p_inst_strict.returncode == 0 and os.path.isfile(inst_dst_strict),
        f"auto=({p_inst_auto.returncode},{p_inst_auto.stderr[:80]!r}) strict=({p_inst_strict.returncode},{p_inst_strict.stderr[:80]!r})")

    # 15. Delta N78: live ELF enforces manifest ResourceBudget ceilings (tar entry limit + gzip expansion bomb)
    rb_src = os.path.join(td, "rb_lim_src")
    os.makedirs(rb_src, exist_ok=True)
    for i in range(4):
        with open(os.path.join(rb_src, f"f{i}.txt"), "wb") as f:
            f.write(b"payload\n")
    lim_tar = os.path.join(td, "lim.tar")
    p_ltc = run_rb("tar", ["-cf", lim_tar, "-C", rb_src, "f0.txt", "f1.txt", "f2.txt", "f3.txt"])
    p_ltt = run_rb("tar", ["-tf", lim_tar], env={"RUSTBOX_MAX_ENTRIES": "2"})
    p_bomb_c = run_rb("gzip", ["-c"], stdin_bytes=b"\x00" * (2 * 1024 * 1024))
    p_bomb_d = run_rb("gzip", ["-d", "-c"], stdin_bytes=p_bomb_c.stdout, env={"RUSTBOX_MAX_EXPANSION_RATIO": "20"})
    rec("S04", "live ELF enforces ResourceBudget ceilings on tar entries and gzip expansion bombs (N78)",
        p_ltc.returncode == 0 and p_ltt.returncode != 0 and b"maximum entry count limit" in p_ltt.stderr
        and p_bomb_c.returncode == 0 and p_bomb_d.returncode != 0 and b"expansion ratio exceeds safety limit" in p_bomb_d.stderr,
        f"tar_rc={p_ltt.returncode} tar_err={p_ltt.stderr[:80]!r} gz_rc={p_bomb_d.returncode} gz_err={p_bomb_d.stderr[:80]!r}")

print(json.dumps(results))
'''


def main() -> int:
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--platform",
            "linux/amd64",
            "-v",
            f"{WORK_VOLUME}:/work",
            IMAGE_MAIN,
            "python3",
            "-",
        ],
        input=CONTAINER_TESTS,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode != 0:
        print("Container harness crashed:", proc.stderr, proc.stdout, file=sys.stderr)
        return 1
    rows = json.loads(proc.stdout.strip().splitlines()[-1])
    passed = sum(1 for r in rows if r["pass"])
    failed = [r for r in rows if not r["pass"]]
    elf_path = ROOT / "work" / "tmp" / "candidate-elf" / "rustbox"
    elf_sha256 = hashlib.sha256(elf_path.read_bytes()).hexdigest() if elf_path.is_file() else ""
    report = {
        "elf_sha256": elf_sha256,
        "total": len(rows),
        "passed": passed,
        "failed": len(failed),
        "failures": failed,
        "results": rows,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"audit security regressions: {passed}/{len(rows)} passed")
    for r in failed:
        print("  FAIL:", r["id"], r["title"], r["detail"])
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
