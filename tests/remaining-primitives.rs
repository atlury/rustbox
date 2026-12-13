//! GNU 9.12 comparisons through both the installed links and their dispatchers.
#![forbid(unsafe_code)]
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn call(bin: &Path, dir: &Path, name: &str, args: &[&str], group: bool) -> Output {
    let family = if name == "split" {
        "rustbox-text"
    } else {
        "rustbox-fs"
    };
    let mut c = Command::new(bin.join(if group { family } else { name }));
    if group {
        c.arg(name);
    }
    c.current_dir(dir)
        .env("LC_ALL", "C")
        .args(args)
        .output()
        .unwrap()
}
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let st = fs::symlink_metadata(&path).unwrap();
            if st.is_dir() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let bytes = if st.is_file() {
                fs::read(&path).unwrap()
            } else if st.is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else {
                Vec::new()
            };
            out.insert(
                path.strip_prefix(base).unwrap().to_owned(),
                (st.permissions().mode(), bytes),
            );
            if st.is_dir() {
                walk(base, &path, out);
            }
        }
    }
    let mut o = BTreeMap::new();
    walk(dir, dir, &mut o);
    o
}
fn split_case(root: &Path, gnu: &Path, bin: &Path, mode: &str, bytes: &[u8], group: bool) {
    let mut expected = None;
    for (b, g) in [(gnu, false), (bin, group)] {
        let dir = root.join("fuzz");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("in"), bytes).unwrap();
        let out = call(b, &dir, "split", &[&mode, "in", "frag"], g);
        assert!(out.status.success(), "split {mode} {:?}", out.stderr);
        let got = snapshot(&dir);
        if let Some(r) = &expected {
            assert_eq!(r, &got, "split {mode} len {} input {bytes:?}", bytes.len())
        } else {
            expected = Some(got)
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
fn main() {
    let mut args = std::env::args_os().skip(1);
    let bin = fs::canonicalize(args.next().unwrap()).unwrap();
    let gnu = fs::canonicalize(args.next().unwrap()).unwrap();
    let root = std::env::temp_dir().join(format!("rb-entries-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let reference_arg = args.next().expect("ACL and attr bin directory, or --fuzz");
    if reference_arg == "--fuzz" {
        let bytes = fs::read(args.next().expect("corpus file")).unwrap();
        if let [kind, n, rest @ ..] = bytes.as_slice() {
            let n = usize::from(*n % 16) + 1;
            let mode = match kind % 6 {
                0 => format!("-b{n}"),
                1 => format!("-C{n}"),
                2 => format!("-l{n}"),
                3 => format!("-n{n}"),
                4 => format!("-nl/{n}"),
                _ => format!("-nr/{n}"),
            };
            split_case(&root, &gnu, &bin, &mode, rest, false);
        }
        fs::remove_dir_all(root).unwrap();
        return;
    }
    let mut count = 0;
    let mut compare = |name: &str, args: &[&str]| {
        let mut outcomes = Vec::new();
        for (i, (b, group)) in [(&gnu, false), (&bin, false), (&bin, true)]
            .into_iter()
            .enumerate()
        {
            let dir = root.join(i.to_string());
            fs::create_dir_all(dir.join("outer/inner")).unwrap();
            fs::write(dir.join("input"), b"one\ntwo123\n3\nlast").unwrap();
            let o = call(b, &dir, name, args, group);
            let stdout = if matches!(name, "mkdir" | "rmdir") {
                String::from_utf8(o.stdout)
                    .unwrap()
                    .lines()
                    .map(|l| {
                        let (label, body) = l.split_once(": ").unwrap();
                        assert_eq!(Path::new(label).file_name().unwrap(), name);
                        format!("{name}: {body}\n")
                    })
                    .collect::<String>()
                    .into_bytes()
            } else {
                o.stdout
            };
            outcomes.push((o.status.code(), stdout, o.stderr.is_empty(), snapshot(&dir)));
            fs::remove_dir_all(dir).unwrap();
        }
        assert!(
            outcomes.windows(2).all(|w| w[0] == w[1]),
            "{name} {args:?}: {outcomes:?}"
        );
        count += 1;
    };
    for args in [
        &["-b4", "input", "outer/x"][..],
        &["-l2", "input", "x"],
        &["-C4", "input", "x"],
        &["-n3", "input", "x"],
        &["-nl/3", "input", "x"],
        &["-nr/3", "input", "x"],
        &["-nr/2/3", "input"],
        &["-n2/3", "input"],
        &["-d", "--additional-suffix=.part", "-b1", "input", "outer/p"],
        &["-b0", "input"],
    ] {
        compare("split", args);
    }
    for args in [
        &["new"][..],
        &["-p", ""],
        &["-pv", "new/a/b", "new/a/c"],
        &["-m", "0750", "new"],
        &["-p", "-m", "u=rwx,go=", "new/a"],
        &["-p", "outer/inner"],
        &["outer"],
        &["missing/dir"],
        &["input/a"],
        &[""],
    ] {
        compare("mkdir", args);
    }
    for args in [
        &["outer/inner"][..],
        &["-pv", "outer/inner"],
        &["outer"],
        &["--ignore-fail-on-non-empty", "outer"],
        &["missing"],
        &["input"],
    ] {
        compare("rmdir", args);
    }
    for args in [
        &["640", "input"][..],
        &["g+w", "input"],
        &["-R", "u+rwx", "outer"],
        &["--reference=input", "outer"],
        &["invalid", "input"],
        &["700", "missing"],
    ] {
        compare("chmod", args);
    }
    for name in ["chown", "chgrp"] {
        for args in [
            &["--reference=input", "outer"][..],
            &["--reference=input", "missing"],
            &["--reference=missing", "input"],
            &["--reference=input", "-R", "outer"],
        ] {
            compare(name, args);
        }
    }
    for args in [
        &["new"][..],
        &["-c", "missing"],
        &["-m", "input"],
        &["-r", "input", "new"],
        &["-d", "2020-01-01 UTC", "new"],
        &["-t", "202201010101.01", "new"],
        &["-r", "missing", "new"],
        &["-d", "nonsense", "new"],
        &["new", "new"],
    ] {
        compare("touch", args);
    }
    for group in [false, true] {
        use std::os::unix::fs::MetadataExt;
        let t = root.join("stamp");
        let o = call(
            &bin,
            &root,
            "touch",
            &["-d", "@1234567890.123456789", "stamp"],
            group,
        );
        assert!(o.status.success(), "{:?}", o.stderr);
        let st = fs::metadata(&t).unwrap();
        assert_eq!((st.mtime(), st.mtime_nsec()), (1234567890, 123456789));
        assert!(
            call(&bin, &root, "touch", &["-a", "-d", "@100", "stamp"], group)
                .status
                .success()
        );
        let st = fs::metadata(&t).unwrap();
        assert_eq!((st.atime(), st.mtime()), (100, 1234567890));
        fs::remove_file(t).unwrap();
    }
    for args in [
        &["input"][..],
        &["-f", "missing"],
        &["-r", "outer"],
        &["-d", "outer/inner"],
        &["-d", "outer"],
        &["outer"],
        &["-rv", "outer"],
        &["outer/."],
        &["-r", "outer/.."],
        &["missing"],
        &["input/"],
    ] {
        compare("rm", args);
    }
    for args in [
        &["input", "out"][..],
        &["input", "outer"],
        &["-R", "outer", "new"],
        &["-a", "outer", "new"],
        &["-p", "input", "copy"],
        &["-s", "input", "link"],
        &["-l", "input", "hard"],
        &["input", "input"],
        &["--parents", "outer/inner", "outer"],
        &["missing", "out"],
        &["-T", "input", "outer"],
    ] {
        compare("cp", args);
    }
    for args in [
        &["input", "out"][..],
        &["input", "outer"],
        &["outer", "another"],
        &["missing", "out"],
        &["-T", "input", "outer"],
        &["input", "input"],
    ] {
        compare("mv", args);
    }
    for args in [
        &["input", "out"][..],
        &["missing", "out"],
        &["-s", "missing", "out"],
        &["-sr", "input", "outer/rel"],
        &["-s", "input", "outer"],
        &["-sf", "else", "input"],
        &["input", "input"],
    ] {
        compare("ln", args);
    }
    for args in [
        &["input", "out"][..],
        &["input", "outer"],
        &["-m640", "input", "out"],
        &["-d", "made/a"],
        &["-D", "input", "a/b/d"],
        &["-t", "outer", "input"],
        &["-p", "input", "out"],
        &["-C", "input", "out"],
        &["missing", "out"],
        &["input", "input"],
    ] {
        compare("install", args);
    }
    let refs = fs::canonicalize(reference_arg).unwrap();
    for group in [false, true] {
        let dir = root.join("attrs");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("f"), []).unwrap();
        for (name, args) in [
            ("setfattr", &["-n", "user.a", "-v", "hello", "f"][..]),
            ("getfattr", &["-d", "f"]),
            ("attr", &["-q", "-g", "a", "f"]),
            ("setfacl", &["-m", "u:991:r--", "f"]),
            ("getfacl", &["-cn", "f"]),
            ("chacl", &["-l", "f"]),
            ("setfacl", &["-b", "f"]),
            ("getfacl", &["-cn", "f"]),
            ("setfattr", &["-x", "user.a", "f"]),
        ] {
            let set = matches!(name, "setfacl" | "setfattr");
            let before = if set {
                None
            } else {
                Some(call(&refs, &dir, name, args, false))
            };
            let o = call(&bin, &dir, name, args, group);
            assert!(
                o.status.success(),
                "{name} {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            if let Some(r) = before {
                assert!(r.status.success());
                assert_eq!(o.stdout, r.stdout, "{name} {args:?}");
            }
        }
        for (file, perm) in [("f", 0o644), ("exec", 0o755)] {
            fs::write(dir.join(file), []).unwrap();
            fs::set_permissions(dir.join(file), fs::Permissions::from_mode(perm)).unwrap();
            let args = ["-m", "u:991:rX", file];
            assert!(call(&refs, &dir, "setfacl", &args, false).status.success());
            let expected = call(&refs, &dir, "getfacl", &["-cn", file], false).stdout;
            assert!(
                call(&refs, &dir, "setfacl", &["-b", file], false)
                    .status
                    .success()
            );
            assert!(call(&bin, &dir, "setfacl", &args, group).status.success());
            assert_eq!(
                call(&refs, &dir, "getfacl", &["-cn", file], false).stdout,
                expected
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
    for group in [false, true] {
        for (arg, mode) in [("-d", 0o700), ("-u", 0), ("--suffix=.tmp", 0o600)] {
            let o = call(&bin, &root, "mktemp", &[arg, "rb.XXXXXX"], group);
            assert!(o.status.success(), "mktemp {arg}: {:?}", o.stderr);
            let leaf = std::str::from_utf8(&o.stdout).unwrap().trim_end();
            assert!(leaf.starts_with("rb.") && !leaf.contains('/'));
            let p = root.join(leaf);
            if mode == 0 {
                assert!(!p.exists());
            } else {
                assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, mode);
            }
        }
    }
    // Vary bytes, separators, limits and chunk boundaries with a reproducible seed.
    let mut seed = 421u32;
    for i in 0..96 {
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            seed
        };
        let len = (next() % 89) as usize;
        let bytes = (0..len)
            .map(|_| match next() % 7 {
                0 | 1 => b'\n',
                2 => 0,
                n => n as u8 + b'A',
            })
            .collect::<Vec<_>>();
        let n = next() % 12 + 1;
        let mode = match i % 6 {
            0 => format!("-b{n}"),
            1 => format!("-C{n}"),
            2 => format!("-l{n}"),
            3 => format!("-n{n}"),
            4 => format!("-nl/{n}"),
            _ => format!("-nr/{n}"),
        };
        split_case(&root, &gnu, &bin, &mode, &bytes, i % 2 == 0);
    }
    // A hard link presented as a destination must never destroy its own input.
    for group in [false, true] {
        use std::os::unix::fs::{MetadataExt, symlink};
        let dir = root.join("links");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("in"), b"saved input").unwrap();
        assert!(
            call(&bin, &dir, "ln", &["in", "hard"], group)
                .status
                .success()
        );
        assert_eq!(
            fs::metadata(dir.join("in")).unwrap().ino(),
            fs::metadata(dir.join("hard")).unwrap().ino()
        );
        assert!(
            !call(&bin, &dir, "cp", &["in", "hard"], group)
                .status
                .success()
        );
        assert_eq!(fs::read(dir.join("in")).unwrap(), b"saved input");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(dir.join("outside"), b"keep").unwrap();
        symlink("../outside", tree.join("in")).unwrap();
        assert!(
            !call(&bin, &dir, "cp", &["in", "tree"], group)
                .status
                .success()
        );
        assert_eq!(fs::read(dir.join("outside")).unwrap(), b"keep");
        assert!(
            call(&bin, &dir, "rm", &["-r", "tree"], group)
                .status
                .success()
        );
        assert_eq!(fs::read(dir.join("outside")).unwrap(), b"keep");
        let exec = bin.join("rustbox-env");
        let input = exec.to_str().unwrap();
        assert!(
            call(&bin, &dir, "install", &["-s", input, "env-tool"], group)
                .status
                .success()
        );
        fs::rename(dir.join("env-tool"), dir.join("rustbox-env")).unwrap();
        assert!(
            Command::new(dir.join("rustbox-env"))
                .arg("true")
                .status()
                .unwrap()
                .success()
        );
        fs::remove_dir_all(dir).unwrap();
    }
    let denied = root.join("unreadable");
    fs::create_dir(&denied).unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0)).unwrap();
    if fs::read_dir(&denied).is_err() {
        for tool in ["getfacl", "getfattr"] {
            let out = call(&bin, &root, tool, &["-R", "unreadable"], false);
            assert!(!out.status.success(), "{tool} lost a directory read error");
            assert!(!out.stderr.is_empty(), "{tool} omitted the diagnostic");
        }
    }
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(root.join("xaa"), b"keep").unwrap();
    std::os::unix::fs::symlink("xaa", root.join("yaa")).unwrap();
    for (file, prefix) in [("xaa", "x"), ("xaa", "y")] {
        assert!(
            !call(&bin, &root, "split", &["-b1", file, prefix], false)
                .status
                .success()
        );
        assert_eq!(fs::read(root.join("xaa")).unwrap(), b"keep");
    }
    fs::remove_dir_all(root).unwrap();
    println!(
        "{count} filesystem comparisons plus 96 generated split comparisons and ACL, xattr, installation and confinement checks passed"
    );
}
