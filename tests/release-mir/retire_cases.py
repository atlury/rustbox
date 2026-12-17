"""Fault-inject the production retire function. Only a successfully claimed sibling is private."""
from pathlib import Path
import os
import re
import sys
import subprocess
import tempfile


def harness(backend):
    src = Path(__file__).resolve().parents[2] / "applets/archive/src"

    def function(file, name):
        body, = re.findall(rf"^fn {name}\(.*?^}}", (src / file).read_text(), re.M | re.S)
        return body

    return "\n".join([*(function("lib.rs", n) for n in ("ident", "err", "label")),
                      function("compress.rs", "retire"), backend])


MOCK = r'''
use std::{cell::RefCell, collections::BTreeMap};
type Result = std::result::Result<(), String>;
type Io<T> = std::result::Result<T, i32>;
mod libc { pub const EEXIST: i32 = 17; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStat { st_dev: u64, st_ino: u64, st_nlink: u64, st_size: i64, st_mtime: i64, st_mtime_nsec: i64 }
const SOURCE: FileStat = FileStat { st_dev: 1, st_ino: 2, st_nlink: 1, st_size: 4, st_mtime: 9, st_mtime_nsec: 7 };
const LINKED: FileStat = FileStat { st_nlink: 2, ..SOURCE };
const OTHER: FileStat = FileStat { st_ino: 3, ..SOURCE };
const NEW: FileStat = FileStat { st_ino: 4, ..SOURCE };
const PATH: &[u8] = b"dir/\xff.input";
fn slot(n: usize) -> Vec<u8> { [PATH, format!(".~{n}~").as_bytes()].concat() }

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault { Clean, Claim, Stat, Unlink, Restore }
use Fault::*;
struct State {
    names: BTreeMap<Vec<u8>, FileStat>,
    attempts: usize,
    steps: String,
}
struct Files {
    state: RefCell<State>,
    capture: Option<FileStat>,
    fault: Fault,
    rebind: char,
}
impl Files {
    fn step(&self, s: &mut State, op: char) {
        s.steps.push(op);
        // Inject a new binding after Claim or Stat, or immediately before Unlink or Restore.
        if self.rebind == op {
            assert_eq!(s.names.insert(PATH.to_vec(), NEW), None);
        }
    }
    fn rename_noreplace(&self, from: &[u8], to: &[u8], no: bool) -> Io<()> {
        assert!(no);
        let mut s = self.state.borrow_mut();
        if from == PATH {
            s.attempts += 1;
            assert_eq!(to, slot(s.attempts));
            if s.names.contains_key(to) { return Err(libc::EEXIST); }
            if self.fault == Claim { return Err(13); }
            // The original binding can change immediately before the atomic claim.
            if self.capture.map(|st| ident(&st)) != Some(ident(&SOURCE)) || self.capture == Some(LINKED) {
                let mut moved = s.names.remove(PATH).unwrap();
                if self.capture == Some(LINKED) { moved.st_nlink += 1; }
                s.names.insert(b"elsewhere".to_vec(), moved);
            }
            if let Some(st) = self.capture { s.names.insert(PATH.to_vec(), st); }
        } else {
            assert_eq!(from, slot(s.attempts));
            assert_eq!(to, PATH);
            self.step(&mut s, 'R');
            if self.fault == Restore { return Err(30); }
            if s.names.contains_key(to) { return Err(libc::EEXIST); }
        }
        let st = s.names.remove(from).ok_or(2)?;
        assert_eq!(s.names.insert(to.to_vec(), st), None);
        if from == PATH { self.step(&mut s, 'C'); }
        Ok(())
    }
    fn stat(&self, name: &[u8], follow: bool) -> Io<FileStat> {
        let mut s = self.state.borrow_mut();
        assert!(!follow);
        assert_eq!(name, slot(s.attempts));
        let result = if self.fault == Stat { Err(5) } else { Ok(s.names[name]) };
        self.step(&mut s, 'S');
        result
    }
    fn unlink(&self, name: &[u8]) -> Io<()> {
        let mut s = self.state.borrow_mut();
        assert_eq!(name, slot(s.attempts));
        assert_eq!(s.names[name], SOURCE, "unrelated unlink attempted");
        self.step(&mut s, 'U');
        if self.fault == Unlink { return Err(1); }
        s.names.remove(name);
        Ok(())
    }
}

fn check(used: usize, capture: Option<FileStat>, fault: Fault, rebind: char, steps: &str, reason: &str) {
    let mut names = BTreeMap::new();
    for n in 1..=used {
        names.insert(slot(n), FileStat { st_ino: n as u64 + 100, ..OTHER });
    }
    let mut expected = names.clone();
    if capture.map(|st| ident(&st)) != Some(ident(&SOURCE)) || capture == Some(LINKED) {
        expected.insert(b"elsewhere".to_vec(), if capture == Some(LINKED) { LINKED } else { SOURCE });
    }
    names.insert(PATH.to_vec(), SOURCE);
    let fs = Files { capture, fault, rebind, state: RefCell::new(State { names, attempts: 0, steps: String::new() }) };
    let result = retire(&fs, PATH, &SOURCE);
    let state = fs.state.into_inner();
    assert_eq!(state.steps, steps);
    assert_eq!(state.attempts, (used + 1).min(256));
    if rebind != '-' { expected.insert(PATH.to_vec(), NEW); }
    if reason.is_empty() {
        assert_eq!(result, Ok(()));
    } else {
        let mut message = reason.to_string();
        let name = if steps.ends_with('R') && (fault == Restore || rebind != '-') {
            let held = slot(used + 1);
            let errno = if fault == Restore { 30 } else { 17 };
            message = format!("{}: {reason}, restore failed (Linux errno {errno}), check this path",
                              String::from_utf8_lossy(&held));
            held
        } else { PATH.to_vec() };
        if let Some(st) = capture { assert_eq!(expected.insert(name, st), None); }
        assert_eq!(result, Err(message));
    }
    assert_eq!(state.names, expected);
}

fn main() {
    let mut count = 0;
    for used in [0, 1, 255] {
        for (capture, fault, steps, reason) in [
            (Some(SOURCE), Clean, "CSU", ""),
            (Some(OTHER), Clean, "CSR", "input changed"),
            (Some(FileStat { st_dev: 7, ..SOURCE }), Clean, "CSR", "input changed"),
            (Some(FileStat { st_size: 5, ..SOURCE }), Clean, "CSR", "input changed"),
            (Some(FileStat { st_mtime: 10, ..SOURCE }), Clean, "CSR", "input changed"),
            (Some(FileStat { st_mtime_nsec: 8, ..SOURCE }), Clean, "CSR", "input changed"),
            (Some(LINKED), Clean, "CSR", "input changed"),
            (Some(SOURCE), Stat, "CSR", "Linux errno 5"),
            (Some(SOURCE), Unlink, "CSUR", "Linux errno 1"),
            (Some(OTHER), Restore, "CSR", "input changed"),
            (Some(SOURCE), Claim, "", "Linux errno 13"),
            (None, Clean, "", "Linux errno 2"),
        ] {
            for rebind in std::iter::once('-').chain(steps.chars()) {
                check(used, capture, fault, rebind, steps, reason);
                count += 1;
            }
        }
    }
    check(256, Some(SOURCE), Clean, '-', "", "no unused input staging name");
    println!("retire: {} deterministic schedules passed", count + 1);
}
'''


# Use real Linux syscalls for each operation. Inject the second writer at
# precise boundaries, before the initial rename and after the held stat.
LIVE = r'''
use rustbox_sys::primitives::{Access,Sys,Files as Inner,Job,FileStat};
type Result = std::result::Result<(), String>;
type Io<T> = std::result::Result<T, i32>;
struct Files<'a>(Inner<'a>,bool);
impl Files<'_> {
    fn rename_noreplace(&self, a: &[u8], b: &[u8], no: bool) -> Io<()> {
        self.0.rename_noreplace(a,b,no)
    }
    fn stat(&self, p: &[u8], follow: bool) -> Io<FileStat> {
        let st = self.0.stat(p,follow)?;
        if self.1 { self.0.rename_noreplace(b"new",b"src",true)?; }
        Ok(st)
    }
    fn unlink(&self, p: &[u8]) -> Io<()> { self.0.unlink(p) }
}
fn main() {
    let mode = std::env::args().nth(1).unwrap();
    let mut sys = Sys::confine(Access::NamedInputs).unwrap();
    let mut inner = Inner::new(&mut sys,Job::Install).unwrap();
    let outputs = ["src","kept","new","other"].map(|s| s.as_bytes().to_vec());
    inner.prepare(&[b"src"], &outputs, b"", false, None).unwrap();
    inner.sync_parent(b"src").unwrap();
    assert!(inner.sync_parent(b"unlisted").is_err());
    let fs = Files(inner, matches!(mode.as_str(), "delete" | "conflict"));
    let reference = fs.0.stat(b"src",true).unwrap();
    if matches!(mode.as_str(), "edit" | "overwrite") {
        let fd = fs.0.open_truncate_target(b"src",false).unwrap();
        fs.0.write_fd(fd,if mode=="edit" { b"changed" } else { b"new\n" }).unwrap();
        fs.0.fsync_fd(fd,false).unwrap();
        fs.0.close_fd(fd).unwrap();
        if mode == "overwrite" {
            let time = (reference.st_mtime, reference.st_mtime_nsec ^ 1);
            fs.0.utimensat_path(None,Some(b"src"),Some([time;2]),true).unwrap();
            let updated = fs.0.stat(b"src",false).unwrap();
            assert_eq!(updated.st_size,reference.st_size);
            assert_eq!((updated.st_mtime,updated.st_mtime_nsec),time);
        }
    } else if mode!="delete" {
        fs.0.rename_noreplace(b"src",b"kept",true).unwrap();
        fs.0.rename_noreplace(b"other",b"src",true).unwrap();
    }
    let outcome = retire(&fs,b"src",&reference);
    match mode.as_str() {
        "restore" | "edit" | "overwrite" => assert_eq!(outcome.unwrap_err(),"input changed"),
        "delete" => outcome.unwrap(),
        _ => assert!(outcome.unwrap_err().starts_with("src.~1~: input changed, restore failed")),
    }
}
'''


def linux(build, packages, logs):
    from stream_cases import boot, fixture

    def prepare(root, arch, stage, pkgs):
        fixture(pkgs, root, arch)
        target = arch + "-unknown-linux-musl"
        deps = build / target / "release/deps"
        args = ["rustc", "--edition=2024", "-O", "-Cpanic=abort", "-Clinker=rust-lld",
                "--target", target, "-L", f"dependency={deps}"]
        for crate in ("rustbox_sys", "libc"):
            path, = deps.glob(f"lib{crate}-*.rlib")
            args.extend(["--extern", f"{crate}={path}"])
        env = os.environ.copy()
        if "RUSTBOX_LLVM_LIB" in env:
            env["DYLD_LIBRARY_PATH"] = env["RUSTBOX_LLVM_LIB"]
        for name, backend in (("mock", MOCK), ("live", LIVE)):
            subprocess.run([*args, "-", "-o", root / name], input=harness(backend),
                           text=True, check=True, env=env)
        (root / "init").write_text('''#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
/mock
for m in restore delete conflict edit overwrite; do
 $B mkdir /$m
 cd /$m
 for name in src new other;do echo "$name" >"$name";done
 /live "$m"
 case "$m" in
  restore) test "$($B cat src)" = other;test "$($B cat kept)" = src;test ! -e src.~1~;;
  overwrite) test "$($B cat src)" = new;test ! -e src.~1~;;
  edit) test "$($B cat src)" = changed;test ! -e src.~1~;;
  delete) test "$($B cat src)" = new;test ! -e src.~1~;;
  conflict) test "$($B cat src)" = new;test "$($B cat kept)" = src;test "$($B cat src.~1~)" = other;;
 esac
 echo RETIRE "$m"
done
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
''')

    for arch in ("aarch64", "x86_64"):
        with tempfile.TemporaryDirectory(dir=logs) as tmp:
            log = logs / f"{arch}-retire.log"
            boot(Path(tmp), arch, Path(), packages / ("virt-" + arch), log, prepare, lan=False)
            serial = log.read_text()
            for marker in ("130 deterministic schedules passed", "RETIRE restore", "RETIRE delete",
                           "RETIRE conflict", "RETIRE edit", "RETIRE overwrite", "WAVE_PASS"):
                if serial.count(marker) != 1 or "WAVE_FAIL" in serial:
                    raise ValueError((log, marker))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "retire"
        subprocess.run(["rustc", "--edition=2024", "-O", "-", "-o", binary],
                       input=harness(MOCK), text=True, check=True)
        subprocess.run([binary], check=True, timeout=30)
    if len(sys.argv) > 1:
        linux(*map(Path, sys.argv[1:]))
