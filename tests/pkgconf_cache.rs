//! Check physical reads (--debug) separately from dependency visits (audit log).
use super::{fixture, run};
use std::{env, fs, io::Write, path::Path, process::Output};

fn reads(out: &Output, dir: &Path) -> Vec<String> {
    let prefix = format!("pkgconf: lookup {}/", dir.display());
    std::str::from_utf8(&out.stderr)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .collect()
}

fn special_cases(bin: &Path, oracle: &Path, base: &Path, cert: &mut fs::File) {
    let db = base.join("special");
    fs::create_dir(&db).unwrap();
    let deps = db.join("deps");
    fs::create_dir(&deps).unwrap();
    fixture(&db, "p", "Provides: virt = 1");
    fs::write(db.join("bad.pc"), b"Name: incomplete\n").unwrap();
    let entries: Vec<_> = fs::read_dir(&db)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".pc"))
        .collect();
    writeln!(
        cert,
        r#"private def disk (name : String) (scanning : Bool) : PkgDirectory.Slot × Disk :=
  ((0,name),if name == "virt.pc" then .absent else .file scanning [] [] (name != "bad.pc"))
private def providerReads (reuse : Bool) (entries : List String) := do
  let warm := PkgCache.run reuse [disk "p.pc" false,disk "virt.pc" false] {{}}
  let (_,s) ← warm.result
  let (first,result) := discover reuse (entries.map (disk · true)) none s
  let (ids,t) ← result
  let miss := PkgCache.run reuse [disk "virt.pc" false] t
  let (_,u) ← miss.result
  let (again,result) := discover reuse (entries.map (disk · true)) (some ids) u
  let (_,w) ← result
  let last := PkgCache.run reuse [disk "p.pc" false] w
  return (warm.reads ++ first ++ miss.reads ++ again ++ last.reads).map Prod.snd"#
    )
    .unwrap();
    fixture(&deps, "p", "Version: 2");
    let other = deps.join("p.pc");
    let here = db.join("p.pc");
    let more = [("PKG_CONFIG_PATH", deps.to_str().unwrap())];
    for reuse in [true, false] {
        let mut args = vec!["--no-uninstalled", "--debug", "--exists"];
        if !reuse {
            args.push("--no-cache");
        }
        let base_len = args.len();
        args.extend(["p", "virt", "virt", "p"]);
        let out = run(bin, &args, &db, &[]);
        assert!(out.status.success());
        assert!(
            run(oracle, &["--exists", "p", "virt", "virt", "p"], &db, &[])
                .status
                .success()
        );
        writeln!(
            cert,
            "#guard providerReads {reuse} {entries:?} == some {:?}",
            reads(&out, &db)
        )
        .unwrap();
        args.truncate(base_len);
        args.extend([
            other.to_str().unwrap(),
            here.to_str().unwrap(),
            other.to_str().unwrap(),
        ]);
        let out = run(bin, &args, &db, &more);
        assert!(out.status.success());
        let observed = reads(&out, &db);
        writeln!(cert,r#"#guard (((PkgCache.run {reuse} ([0,1,0].map fun i => ((i,"p.pc"),Disk.file false [] [] true)) {{}}).reads.map fun (i,f) => if i == 0 then "deps/" ++ f else f)) == {observed:?}"#).unwrap();
    }
    // Entries 0 and 1 are builtins. Repeated named dependencies allocate a
    // fresh entry only in no-cache mode. Exercise the last available slot.
    for count in [1020, 1021, 1022] {
        fixture(
            &db,
            "many",
            &format!("Requires: {}", vec!["p"; count].join(" ")),
        );
        for reuse in [true, false] {
            let mut args = vec![
                "--no-uninstalled",
                "--no-provides",
                "--print-errors",
                "--exists",
                "many",
            ];
            if !reuse {
                args.push("--no-cache");
            }
            let out = run(bin, &args, &db, &[]);
            let ok = reuse || count <= 1021;
            assert_eq!(out.status.code(), Some(i32::from(!ok)));
            if !ok {
                assert!(
                    String::from_utf8_lossy(&out.stderr)
                        .contains("package graph exceeds 1024 entries")
                );
            }
            writeln!(cert,r#"#guard (PkgCache.run {reuse} (disk "many.pc" false :: List.replicate {count} (disk "p.pc" false)) {{}}).answers.isSome == {ok}"#).unwrap();
        }
    }
}

// Two static archives make linker order observable. The entry object refers
// to aaa in liba, which in turn needs bbb in libb.
fn provider_cycle(bin: &Path, oracle: &Path, db: &Path) {
    use std::process::Command;
    let invoke = |tool: &str, args: &[&str]| {
        let out = Command::new(tool)
            .current_dir(db)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    for (name, symbol, value) in [
        ("entry", "entry", "aaa"),
        ("a", "aaa", "bbb"),
        ("b", "bbb", "0"),
    ] {
        let source = format!("{name}.s");
        let object = format!("{name}.o");
        fs::write(
            db.join(&source),
            format!(".data\n.globl {symbol}\n{symbol}: .quad {value}\n"),
        )
        .unwrap();
        invoke("as", &["-o", &object, &source]);
        if name != "entry" {
            invoke("ar", &["crs", &format!("lib{name}.a"), &object]);
        }
    }
    fixture(db, "a", "Requires: b, b\nLibs: -la");
    fixture(db, "b", "Provides: v = 1\nRequires: a\nLibs: -lb");
    let log = db.join("cycle.log");
    let logarg = format!("--log-file={}", log.display());
    for reuse in [true, false] {
        let mut args = vec!["--maximum-traverse-depth=4", "a", "v", "b"];
        if !reuse {
            args.push("--no-cache");
        }
        let n = args.len();
        args.extend(["--exists", &logarg]);
        let audit = |exe| {
            assert!(run(exe, &args, db, &[]).status.success());
            fs::read_to_string(&log).unwrap()
        };
        let visits = audit(bin);
        assert_eq!(visits, audit(oracle));
        assert_eq!(visits.lines().count(), if reuse { 9 } else { 21 });
        args.truncate(n);
        args.push("--libs");
        let out = run(bin, &args, db, &[]);
        assert!(out.status.success());
        let flags = std::str::from_utf8(&out.stdout).unwrap();
        let reference = run(oracle, &args, db, &[]);
        assert!(reference.status.success());
        assert_eq!(
            flags.trim_end(),
            std::str::from_utf8(&reference.stdout).unwrap().trim_end()
        );
        if !reuse {
            let env_depth = run(
                bin,
                &args[1..],
                db,
                &[("PKG_CONFIG_MAXIMUM_TRAVERSE_DEPTH", "4")],
            );
            assert!(env_depth.status.success());
            assert_eq!(env_depth.stdout, out.stdout);
            let mut link = vec!["-e", "entry", "-L", ".", "entry.o"];
            link.extend(flags.split_ascii_whitespace());
            link.extend(["-o", "linked"]);
            invoke("ld", &link);
        }
    }
}

// Named, uninstalled and virtual aliases can all select the same file but
// acquire different dependency objects. Check object reuse across root edges.
fn aliases(bin: &Path, oracle: &Path, base: &Path, cert: &mut fs::File) {
    let db = base.join("aliases");
    fs::create_dir(&db).unwrap();
    writeln!(
        cert,
        r#"private def aliasRequest : String → Nat × Lookup
  | "a" => (0,.named) | "b" => (2,.named) | "q" => (1,.uninstalled)
  | "q-uninstalled" => (1,.named) | _ => (1,.detached)
private def aliasAudit (deps : List (List String)) :=
  ((bounded (fun f => ((deps[f]?).getD []).map aliasRequest) 5 [] 0
    (["a","virt","q-uninstalled"].map aliasRequest)).run {{}}).map Prod.fst"#
    )
    .unwrap();
    let log = db.join("audit");
    let logarg = format!("--log-file={}", log.display());
    let packages = ["a", "q-uninstalled", "b"];
    for a in [
        "q q-uninstalled",
        "q-uninstalled q",
        "q",
        "q-uninstalled",
        "virt",
        "a",
        "b",
        "b virt",
        "virt b",
    ] {
        for q in ["a", "q", "virt", "b", "b q-uninstalled", "q q-uninstalled"] {
            for b in ["q", "virt", "q-uninstalled"] {
                let deps = [a, q, b];
                for (name, req) in packages.into_iter().zip(deps) {
                    let offer = if name == "q-uninstalled" {
                        "Provides: virt = 1"
                    } else {
                        ""
                    };
                    fixture(&db, name, &format!("Requires: {req}\n{offer}"));
                }
                let args = [
                    "--maximum-traverse-depth=5",
                    "--exists",
                    &logarg,
                    "a",
                    "virt",
                    "q-uninstalled",
                ];
                let audit = |exe| {
                    assert!(run(exe, &args, &db, &[]).status.success());
                    fs::read_to_string(&log).unwrap()
                };
                let visits = audit(bin);
                assert_eq!(visits, audit(oracle), "{deps:?}");
                let visits: Vec<_> = visits
                    .lines()
                    .map(|line| {
                        packages
                            .iter()
                            .position(|p| Some(*p) == line.strip_suffix(" [1.2]"))
                            .unwrap()
                    })
                    .collect();
                let deps = deps.map(|s| s.split_whitespace().collect::<Vec<_>>());
                writeln!(cert, "#guard aliasAudit {deps:?} == some {visits:?}").unwrap();
            }
        }
    }
}

fn limits(bin: &Path, dir: &Path) {
    fixture(dir, "cycle", "Requires: cycle");
    for args in [
        &["--exists", "--no-cache", "cycle"][..],
        &[
            "--no-cache",
            "--maximum-traverse-depth=64",
            "--exists",
            "cycle",
        ],
    ] {
        assert!(run(bin, args, dir, &[]).status.success());
    }
    let failure = |args: &[&str], reason: &str| {
        let out = run(bin, args, dir, &[]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains(reason));
    };
    failure(
        &[
            "--no-cache",
            "--maximum-traverse-depth=200",
            "--print-errors",
            "--exists",
            "cycle",
        ],
        "depth exceeds 64",
    );
    fixture(dir, "branch", "Provides: alias = 1\nRequires: alias alias");
    failure(
        &[
            "--maximum-traverse-depth=18",
            "--print-errors",
            "--exists",
            "alias",
        ],
        "package traversal limit exceeded",
    );
}

pub(super) fn fuzz(bin: &Path, oracle: &Path, dir: &Path, seed: &[u8]) {
    let bits = seed.first().copied().unwrap_or_default();
    let db = dir.join("cache");
    fs::create_dir(&db).unwrap();
    let deps: Vec<_> = ["q", "virt", "q"]
        .into_iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, name)| name)
        .collect();
    fixture(
        &db,
        "p",
        &format!("Requires: {}\nLibs: -lp", deps.join(" ")),
    );
    let cycle = seed.get(1).copied().unwrap_or_default();
    let back = match cycle % 3 {
        1 => "Requires: p",
        2 => "Requires.private: p",
        _ => "",
    };
    fixture(&db, "q", &format!("Provides: virt = 1\nLibs: -lq\n{back}"));
    let file = db.join("p.pc");
    let root = if bits & 8 == 0 {
        "p"
    } else {
        file.to_str().unwrap()
    };
    let log = db.join("audit");
    let logarg = format!("--log-file={}", log.display());
    let mut args = vec!["--maximum-traverse-depth=4", root, "p", &logarg];
    if bits & 16 != 0 {
        args.push("--no-cache");
    }
    if cycle & 4 != 0 {
        args.push("--static");
    }
    args.push(if bits & 32 == 0 { "--exists" } else { "--libs" });
    let run_with_log = |tool| {
        let out = run(tool, &args, &db, &[]);
        assert!(out.status.success());
        (super::normalized(&out), fs::read(&log).unwrap())
    };
    assert_eq!(run_with_log(bin), run_with_log(oracle), "{args:?}");
}

pub(super) fn certificate(bin: &Path, oracle: &Path, dest: &Path) {
    let dir = env::temp_dir().join(format!("rustbox-cache-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .unwrap();
    writeln!(
        cert,
        r#"import PkgCache
open PkgCache
private def edges (mask n : Nat) :=
  [(0,1),(0,2),(1,3),(2,3),(3,0),(1,1)].zipIdx.filterMap fun ((a,b),i) =>
    if a == n % 4 && mask.testBit i then some b else none
private def file (n : Nat) := "n" ++ toString (n % 4) ++ ".pc"
private def report (mask : Nat) (explicit reuse : Bool) :=
  let trace := [if explicit then 4 else 0,0].flatMap (route (fun n => reuse && n < 4) (edges mask) 4 [])
  let probes := trace.map fun (n,_) => ((0,file n), Disk.file false [] [] true)
  let observed := PkgCache.run reuse probes {{}}
  (observed.reads.map Prod.snd, trace.filterMap fun (n,v) => if v then some (file n) else none)"#
    )
    .unwrap();
    let log = dir.join("audit");
    let logarg = format!("--log-file={}", log.display());
    let explicit = dir.join("n0.pc");
    let pairs = [(0, 1), (0, 2), (1, 3), (2, 3), (3, 0), (1, 1)];
    for mask in 0..64 {
        for i in 0..4 {
            let deps = pairs
                .iter()
                .enumerate()
                .filter(|(j, (a, _))| *a == i && mask & (1 << j) != 0)
                .map(|(_, (_, b))| format!("n{b}"))
                .collect::<Vec<_>>()
                .join(" ");
            fixture(&dir, &format!("n{i}"), &format!("Requires: {deps}"));
        }
        for path in [false, true] {
            for reuse in [false, true] {
                let root = if path {
                    explicit.to_str().unwrap()
                } else {
                    "n0"
                };
                let mut args = vec![
                    "--no-uninstalled",
                    "--no-provides",
                    "--maximum-traverse-depth=4",
                    "--exists",
                    root,
                    "n0",
                ];
                if !reuse {
                    args.push("--no-cache");
                }
                args.push(&logarg);
                // Limit reference traversal too. Fresh package objects in an
                // uncached cycle can cause pkgconf 1.8.1 to revisit ancestors.
                let reference = run(oracle, &args, &dir, &[]);
                assert!(reference.status.success());
                let reference_log = fs::read_to_string(&log).unwrap();
                args.push("--debug");
                let out = run(bin, &args, &dir, &[]);
                assert!(out.status.success() && out.stdout == reference.stdout);
                let visits = fs::read_to_string(&log).unwrap();
                assert_eq!(visits, reference_log);
                let visits: Vec<_> = visits
                    .lines()
                    .map(|s| format!("{}.pc", s.strip_suffix(" [1.2]").unwrap()))
                    .collect();
                writeln!(
                    cert,
                    "#guard report {mask} {path} {reuse} == ({:?}, {visits:?})",
                    reads(&out, &dir)
                )
                .unwrap();
            }
        }
    }
    special_cases(bin, oracle, &dir, &mut cert);
    provider_cycle(bin, oracle, &dir);
    limits(bin, &dir);
    aliases(bin, oracle, &dir, &mut cert);
    fs::remove_dir_all(dir).unwrap();
}
