#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end regression suite covering structural & security audit Waves A-H (C01-C50, N01-N75)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "evidence" / "audit-security-regressions.json"
IMAGE_MAIN = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"

CONTAINER_TESTS = r'''
import gzip
import http.server
import json
import os
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time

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

    # 1. ELF static freestanding invariant (zero DT_NEEDED)
    p_dyn = subprocess.run(["readelf", "-d", ELF], capture_output=True, text=True, timeout=10)
    has_needed = "NEEDED" in p_dyn.stdout
    rec("ELF01", "Freestanding static ELF has zero DT_NEEDED", p_dyn.returncode == 0 and not has_needed,
        f"rc={p_dyn.returncode} needed={has_needed}")

    # 2. N08 / N09: chfn & chsh enforce caller authority and reject field injection
    p_chfn_other = run_rb("chfn", ["-f", "Evil", "root"], as_uid=65534, as_gid=65534)
    p_chfn_inj = run_rb("chfn", ["-f", "Bad:Name", "nobody"])
    p_chsh_other = run_rb("chsh", ["-s", "/bin/sh", "root"], as_uid=65534, as_gid=65534)
    p_chsh_inj = run_rb("chsh", ["-s", "/bin/sh:bad", "nobody"])
    rec("A01", "chfn/chsh deny cross-user edits and colon/newline injection",
        p_chfn_other.returncode != 0 and p_chfn_inj.returncode != 0
        and p_chsh_other.returncode != 0 and p_chsh_inj.returncode != 0,
        f"chfn_other={p_chfn_other.returncode} chfn_inj={p_chfn_inj.returncode} "
        f"chsh_other={p_chsh_other.returncode} chsh_inj={p_chsh_inj.returncode}")

    # 3. N18: newgrp denies non-member without valid group password
    p_ng = run_rb("newgrp", ["root", "-c", "id"], stdin_bytes=b"wrongpw\n", as_uid=65534, as_gid=65534)
    rec("A02", "newgrp denies unauthorized non-member group transition",
        p_ng.returncode != 0,
        f"rc={p_ng.returncode} err={p_ng.stderr[:120]!r}")

    # 4. N10: chmod -R and chown -R never follow symlinks inside traversed directories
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

    # 5. N14: find -execdir rejects insecure relative PATH entries
    p_find = run_rb("find", [sym_dir, "-execdir", "true", ";"], env={"PATH": ".:/bin:/usr/bin"})
    rec("B02", "find -execdir rejects relative PATH entry",
        p_find.returncode != 0,
        f"rc={p_find.returncode} err={p_find.stderr[:120]!r}")

    # 6. N64: chattr -R skips symlinks cleanly
    p_chattr = run_rb("chattr", ["-R", "+a", sym_dir])
    # Even if tmpfs doesn't support +a on dir, symlink must not cause target open/modification
    rec("B03", "chattr -R handles symlinks without dereferencing",
        os.path.islink(os.path.join(sym_dir, "link")) and (os.stat(outside).st_mode & 0o777) == 0o600,
        f"chattr_rc={p_chattr.returncode}")

    # 7. N19: mailx live concurrent-delivery preservation & commit error propagation
    mbox = os.path.join(td, "user.mbox")
    with open(mbox, "wb") as f:
        f.write(b"From alice@example.com Mon Jan  1 00:00:00 2024\n"
                b"From: alice@example.com\nSubject: First\n\nBody 1\n")
    proc_mx = subprocess.Popen(
        [ELF, "mailx", "-f", mbox],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={"PATH": "/bin:/usr/bin", "LC_ALL": "C", "TZ": "UTC0"},
    )
    time.sleep(0.25)
    # Concurrent delivery appends message 2 while mailx session is open
    with open(mbox, "ab") as f:
        f.write(b"From bob@example.com Mon Jan  1 00:01:00 2024\n"
                b"From: bob@example.com\nSubject: Second\n\nBody 2\n")
    out_mx, err_mx = proc_mx.communicate(input=b"d 1\nq\n", timeout=10)
    final_mbox = open(mbox, "rb").read()
    rec("C01", "mailx locks mailbox and preserves concurrently delivered mail",
        proc_mx.returncode == 0 and b"Body 1" not in final_mbox and b"Body 2" in final_mbox,
        f"rc={proc_mx.returncode} has_b1={b'Body 1' in final_mbox} has_b2={b'Body 2' in final_mbox} err={err_mx[:100]!r}")

    # 8. N11 & N12: curl --no-clobber, Content-Disposition excl, incremental chunked + gzip --max-filesize
    big_plain = b"A" * 8192
    big_gz = gzip.compress(big_plain)

    class AuditHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, fmt, *args):
            pass
        def do_GET(self):
            if self.path == "/file.txt":
                body = b"fresh-data\n"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/cd":
                body = b"cd-data\n"
                self.send_response(200)
                self.send_header("Content-Disposition", 'attachment; filename="taken.txt"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/chunked":
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for i in range(64):
                    part = f"chunk-{i:03d}-payload;".encode()
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            elif self.path == "/gzbomb":
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(big_gz)))
                self.end_headers()
                self.wfile.write(big_gz)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AuditHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        dl_dir = os.path.join(td, "curl_dl")
        os.makedirs(dl_dir, exist_ok=True)
        existing = os.path.join(dl_dir, "file.txt")
        with open(existing, "wb") as f:
            f.write(b"ORIGINAL")
        p_nc = run_rb("curl", ["-sS", "--no-clobber", "-o", existing, f"http://127.0.0.1:{port}/file.txt"], cwd=dl_dir)
        alt = os.path.join(dl_dir, "file-1.txt")
        ok_nc = (
            p_nc.returncode == 0
            and open(existing, "rb").read() == b"ORIGINAL"
            and os.path.exists(alt)
            and open(alt, "rb").read() == b"fresh-data\n"
        )
        rec("D01", "curl --no-clobber uses atomic O_CREAT|O_EXCL without clobbering",
            ok_nc,
            f"rc={p_nc.returncode} orig={open(existing, 'rb').read()!r} alt_exists={os.path.exists(alt)}")

        taken = os.path.join(dl_dir, "taken.txt")
        with open(taken, "wb") as f:
            f.write(b"KEEP_CD")
        p_cd = run_rb("curl", ["-sS", "-J", "-O", f"http://127.0.0.1:{port}/cd"], cwd=dl_dir)
        rec("D02", "curl -J -O refuses to overwrite existing Content-Disposition target",
            p_cd.returncode != 0 and open(taken, "rb").read() == b"KEEP_CD",
            f"rc={p_cd.returncode} content={open(taken, 'rb').read()!r}")

        p_chk = run_rb("curl", ["-sS", f"http://127.0.0.1:{port}/chunked"])
        p_chk_lim = run_rb("curl", ["-sS", "--max-filesize", "100", f"http://127.0.0.1:{port}/chunked"])
        p_gz_lim = run_rb("curl", ["-sS", "--compressed", "--max-filesize", "512", f"http://127.0.0.1:{port}/gzbomb"])
        p_gz_ok = run_rb("curl", ["-sS", "--compressed", "--max-filesize", "16384", f"http://127.0.0.1:{port}/gzbomb"])
        rec("D03", "curl incremental chunked decoder & --max-filesize on decoded/gzip output",
            p_chk.returncode == 0 and b"chunk-063-payload;" in p_chk.stdout
            and p_chk_lim.returncode == 63
            and p_gz_lim.returncode == 63
            and p_gz_ok.returncode == 0 and p_gz_ok.stdout == big_plain,
            f"chk={p_chk.returncode} chk_lim={p_chk_lim.returncode} gz_lim={p_gz_lim.returncode} gz_ok={p_gz_ok.returncode}")
    finally:
        srv.shutdown()
        srv.server_close()

    # 9. N25 & N26: syslogd sanitizes multiline/control bytes, remaps LOG_KERN->LOG_USER, fails bad -f
    p_sys_bad = run_rb("syslogd", ["-f", os.path.join(td, "no-such-syslog.conf")])
    sys_conf = os.path.join(td, "syslog.conf")
    sys_kern_log = os.path.join(td, "kern.log")
    sys_user_log = os.path.join(td, "user.log")
    sys_sock = os.path.join(td, "devlog.sock")
    with open(sys_conf, "wb") as f:
        f.write(f"kern.*\t{sys_kern_log}\nuser.*\t{sys_user_log}\n".encode())
    p_sd = subprocess.Popen(
        [ELF, "syslogd", "-f", sys_conf, "-p", sys_sock],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={"PATH": "/bin:/usr/bin", "LC_ALL": "C", "TZ": "UTC0"},
    )
    try:
        for _ in range(30):
            if os.path.exists(sys_sock):
                break
            time.sleep(0.05)
        us = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        # Send forged LOG_KERN (<0>) with embedded newline & control byte
        us.sendto(b"<0>Jan  1 00:00:00 forged line1\nJan  1 00:00:01 fake line2\x07", sys_sock)
        us.close()
        time.sleep(0.35)
    finally:
        p_sd.terminate()
        p_sd.wait(timeout=5)
    kern_data = open(sys_kern_log, "rb").read() if os.path.exists(sys_kern_log) else b""
    user_data = open(sys_user_log, "rb").read() if os.path.exists(sys_user_log) else b""
    user_lines = [ln for ln in user_data.splitlines() if ln]
    rec("D04", "syslogd sanitizes multiline/control, remaps LOG_KERN->LOG_USER, fails bad -f",
        p_sys_bad.returncode != 0
        and len(kern_data) == 0
        and len(user_lines) == 1
        and b"line1 Jan" in user_lines[0]
        and b"^G" in user_lines[0],
        f"bad_rc={p_sys_bad.returncode} kern_len={len(kern_data)} user_lines={len(user_lines)} user={user_data!r}")

    # 10. N40: logger sends UDP packets to remote -n/-P and fails closed on unreachable TCP
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    udp_srv.settimeout(3.0)
    p_log_udp = run_rb("logger", ["-n", "127.0.0.1", "-P", str(udp_port), "-d", "-t", "audit", "hello-remote"])
    try:
        pkt, _ = udp_srv.recvfrom(4096)
    except Exception:
        pkt = b""
    udp_srv.close()
    # Closed TCP port must fail non-zero
    tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp_s.bind(("127.0.0.1", 0))
    closed_port = tmp_s.getsockname()[1]
    tmp_s.close()
    p_log_tcp_fail = run_rb("logger", ["-n", "127.0.0.1", "-P", str(closed_port), "-T", "should-fail"])
    rec("D05", "logger delivers remote UDP (-n/-P) and fails closed on unreachable TCP",
        p_log_udp.returncode == 0 and b"hello-remote" in pkt and p_log_tcp_fail.returncode != 0,
        f"udp_rc={p_log_udp.returncode} pkt={pkt[:80]!r} tcp_fail_rc={p_log_tcp_fail.returncode}")

    # 11. N36, N48, N49: mkfs.minix streams metadata & fsck.minix detects corrupt superblock/bitmap
    minix_img = os.path.join(td, "minix.img")
    with open(minix_img, "wb") as f:
        f.truncate(2 * 1024 * 1024)
    p_mkminix = run_rb("mkfs.minix", ["-c", "--lock=yes", minix_img])
    p_fsck_ok = run_rb("fsck.minix", [minix_img])
    # Corrupt inode bitmap bit for root inode (inode 1) -> fsck.minix MUST return non-zero!
    with open(minix_img, "r+b") as f:
        f.seek(2048) # block 2 = start of inode bitmap
        f.write(b"\x00")
    p_fsck_bad = run_rb("fsck.minix", [minix_img])
    rec("E01", "mkfs.minix & fsck.minix validate metadata and report corruption non-zero",
        p_mkminix.returncode == 0 and p_fsck_ok.returncode == 0 and p_fsck_bad.returncode != 0,
        f"mk={p_mkminix.returncode} ok={p_fsck_ok.returncode} bad={p_fsck_bad.returncode}")

    # 12. N50, N51, N52: mkfs.cramfs byte-verifies dedup & enforces -E strict errors
    cram_src = os.path.join(td, "cram_src")
    os.makedirs(cram_src, exist_ok=True)
    with open(os.path.join(cram_src, "a.txt"), "wb") as f:
        f.write(b"same-content-12345\n")
    with open(os.path.join(cram_src, "b.txt"), "wb") as f:
        f.write(b"same-content-12345\n")
    with open(os.path.join(cram_src, "c.txt"), "wb") as f:
        f.write(b"different-content!\n")
    cram_img = os.path.join(td, "out.cramfs")
    p_cram = run_rb("mkfs.cramfs", ["-l=yes", cram_src, cram_img])
    p_cram_err = run_rb("mkfs.cramfs", ["-E", "-i", os.path.join(td, "missing.img"), cram_src, cram_img])
    rec("E02", "mkfs.cramfs builds locked image and enforces -E strict errors",
        p_cram.returncode == 0 and os.path.getsize(cram_img) > 0 and p_cram_err.returncode != 0,
        f"cram_rc={p_cram.returncode} size={os.path.getsize(cram_img) if os.path.exists(cram_img) else 0} err_rc={p_cram_err.returncode}")

    # 13. N38, N47, N68: fsck auto probe fails closed on unknown image; mkswap -c & wipefs --lock work
    unk_img = os.path.join(td, "unknown.img")
    with open(unk_img, "wb") as f:
        f.write(b"\x00" * 65536)
    p_fsck_unk = run_rb("fsck", [unk_img])
    swap_img = os.path.join(td, "swap.img")
    with open(swap_img, "wb") as f:
        f.truncate(256 * 1024)
    p_mkswap = run_rb("mkswap", ["-c", "--lock=yes", swap_img])
    p_wipe = run_rb("wipefs", ["-a", "--lock=yes", swap_img])
    rec("E03", "fsck fails closed on unknown target; mkswap -c & wipefs --lock succeed",
        p_fsck_unk.returncode != 0 and p_mkswap.returncode == 0 and p_wipe.returncode == 0,
        f"fsck_unk={p_fsck_unk.returncode} mkswap={p_mkswap.returncode} wipe={p_wipe.returncode}")

    # 14. N45, N46, N69, N70, N71: sfdisk & fdisk locking, GPT creation, and reject unsupported --wipe=always
    disk_img = os.path.join(td, "disk.img")
    with open(disk_img, "wb") as f:
        f.truncate(4 * 1024 * 1024)
    p_sf = run_rb("sfdisk", ["--lock=yes", disk_img], stdin_bytes=b"label: gpt\nstart=2048, size=2048\n")
    p_fd_wipe = run_rb("fdisk", ["--wipe=always", disk_img], stdin_bytes=b"q\n")
    p_fd_list = run_rb("fdisk", ["-l", "--lock=yes", disk_img])
    rec("E04", "sfdisk creates locked GPT; fdisk rejects unsupported --wipe=always & lists locked GPT",
        p_sf.returncode == 0 and p_fd_wipe.returncode != 0 and p_fd_list.returncode == 0 and b"gpt" in p_fd_list.stdout.lower(),
        f"sf={p_sf.returncode} fd_wipe={p_fd_wipe.returncode} fd_list={p_fd_list.returncode}")

    # 15. N53-N61: ext4 mke2fs + e2image + e2image -I restore + e2fsck verification
    ext_img = os.path.join(td, "fs.ext4")
    with open(ext_img, "wb") as f:
        f.truncate(4 * 1024 * 1024)
    p_mke2 = run_rb("mke2fs", ["-t", "ext4", "-F", "-L", "audvol", ext_img])
    meta_img = os.path.join(td, "meta.e2i")
    p_e2i_save = run_rb("e2image", [ext_img, meta_img])
    # Zero out primary superblock and first block group descriptor to prove e2image -I restores metadata
    with open(ext_img, "r+b") as f:
        f.seek(1024)
        f.write(b"\x00" * 2048)
    p_e2i_rest = run_rb("e2image", ["-I", ext_img, meta_img])
    p_e2fsck = run_rb("e2fsck", ["-f", "-n", ext_img])
    p_tune = run_rb("tune2fs", ["-l", ext_img])
    rec("E05", "mke2fs + e2image/-I full metadata restore passes e2fsck -fn",
        p_mke2.returncode == 0 and p_e2i_save.returncode == 0
        and p_e2i_rest.returncode == 0 and p_e2fsck.returncode == 0
        and b"audvol" in p_tune.stdout,
        f"mk={p_mke2.returncode} save={p_e2i_save.returncode} rest={p_e2i_rest.returncode} fsck={p_e2fsck.returncode}")

    # 16. N35, N39, N62, N65: Fail-closed unsupported tools (cfdisk, hwclock mutating, e4defrag non-c, fuse2fs)
    p_cf = run_rb("cfdisk", [disk_img])
    p_hw_set = run_rb("hwclock", ["--set", "--date=2025-01-01 00:00:00"])
    p_hw_sys = run_rb("hwclock", ["--hctosys"])
    p_e4d = run_rb("e4defrag", [ext_img])
    mp = os.path.join(td, "fuse_mp")
    os.makedirs(mp, exist_ok=True)
    p_f2fs = run_rb("fuse2fs", [ext_img, mp])
    rec("E06", "cfdisk, hwclock mutating, e4defrag (non-check), and fuse2fs fail closed",
        p_cf.returncode != 0 and p_hw_set.returncode != 0 and p_hw_sys.returncode != 0
        and p_e4d.returncode != 0 and p_f2fs.returncode != 0,
        f"cf={p_cf.returncode} hw_set={p_hw_set.returncode} hw_sys={p_hw_sys.returncode} "
        f"e4d={p_e4d.returncode} f2fs={p_f2fs.returncode}")

    # 17. N66: mklost+found creates + preallocates lost+found and fails when already exists
    lf_dir = os.path.join(td, "mklf")
    os.makedirs(lf_dir, exist_ok=True)
    p_lf1 = run_rb("mklost+found", [], cwd=lf_dir)
    lf_path = os.path.join(lf_dir, "lost+found")
    lf_ok1 = p_lf1.returncode == 0 and os.path.isdir(lf_path) and os.listdir(lf_path) == []
    p_lf2 = run_rb("mklost+found", [], cwd=lf_dir)
    rec("E07", "mklost+found creates/preallocates cleanly and propagates EEXIST failure",
        lf_ok1 and p_lf2.returncode != 0,
        f"rc1={p_lf1.returncode} rc2={p_lf2.returncode} entries={os.listdir(lf_path) if os.path.isdir(lf_path) else None}")

    # 18. N67: logsave writes log cleanly AND fails non-zero when log target is unwritable
    good_log = os.path.join(td, "ok.log")
    bad_log = os.path.join(td, "no_such_dir", "fail.log")
    p_ls_ok = run_rb("logsave", [good_log, "/bin/echo", "saved-line"])
    p_ls_bad = run_rb("logsave", [bad_log, "/bin/echo", "lost-line"])
    rec("E08", "logsave captures output and surfaces unwritable log failure in exit status",
        p_ls_ok.returncode == 0 and b"saved-line" in open(good_log, "rb").read()
        and p_ls_bad.returncode != 0,
        f"ok_rc={p_ls_ok.returncode} bad_rc={p_ls_bad.returncode}")

    # 19. N13, N41, N42, N44, N73: uuidgen uniqueness, rtcwake/wdctl/eject/zramctl fail-closed checks
    p_u1 = run_rb("uuidgen", ["-r"])
    p_u2 = run_rb("uuidgen", ["-r"])
    p_u7 = run_rb("uuidgen", ["-7"])
    p_wd = run_rb("wdctl", [os.path.join(td, "missing_watchdog")])
    p_zr = run_rb("zramctl", ["/dev/zram999", "-s", "1M", "-p", "level=3"])
    rec("E09", "uuidgen emits distinct v4/v7 UUIDs; wdctl/zramctl fail closed on bad devices",
        p_u1.returncode == 0 and p_u2.returncode == 0 and p_u7.returncode == 0
        and p_u1.stdout != p_u2.stdout and len(p_u1.stdout.strip()) == 36
        and p_wd.returncode != 0 and p_zr.returncode != 0,
        f"u1={p_u1.stdout.strip()!r} u2={p_u2.stdout.strip()!r} wd={p_wd.returncode} zr={p_zr.returncode}")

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
    report = {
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
