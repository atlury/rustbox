//! Run on Linux with the installed and GNU 9.12 bin directories.
#![forbid(unsafe_code)]
use std::{
    env,
    ffi::OsStr,
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(bin: &Path, name: &str, group: bool, args: &[&str], dir: &Path) -> Output {
    let mut cmd = Command::new(bin.join(if group { "rustbox-fs" } else { name }));
    if group {
        cmd.arg(name);
    }
    cmd.args(args)
        .current_dir(dir)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC0")
        .env("PATH", "/bin:/usr/bin")
        .output()
        .unwrap()
}
// Run with a third argument containing an AFL++ input. Panic=abort exposes mismatches.
fn differential_seed(bin: &Path, gnu: &Path, root: &Path, seed: &[u8]) {
    let Some((&flags, rest)) = seed.split_first() else {
        return;
    };
    let name: Vec<_> = b"f"
        .iter()
        .copied()
        .chain(
            rest.iter()
                .take(120)
                .copied()
                .filter(|b| !matches!(b, 0 | b'/')),
        )
        .collect();
    fs::write(root.join(OsStr::from_bytes(&name)), rest).unwrap();
    let app = ["ls", "dir", "vdir"][usize::from(flags) % 3];
    let opts = [
        "-1",
        "--zero",
        "-b",
        "-q",
        "-Q",
        "--quoting-style=shell-escape",
        "-n",
        "-C",
    ];
    let opt = opts[usize::from(flags >> 3) % opts.len()];
    let expected = run(gnu, app, false, &[opt], root);
    let actual = run(bin, app, false, &[opt], root);
    assert_eq!(
        (actual.status.code(), actual.stdout),
        (expected.status.code(), expected.stdout),
        "{app} {opt} {name:?}"
    );
    let prefix = ["", "+", "-", "<", ">", "/", "%"][usize::from(flags) % 7];
    let size = format!("-s{prefix}{}", rest.first().copied().unwrap_or(0));
    let mut result = None;
    for b in [gnu, bin] {
        fs::write(root.join("operand"), rest).unwrap();
        let o = run(b, "truncate", false, &[&size, "operand"], root);
        let got = (o.status.code(), fs::read(root.join("operand")).unwrap());
        if let Some(expected) = &result {
            assert_eq!(&got, expected, "truncate {size}");
        } else {
            result = Some(got);
        }
    }
}
fn main() {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|p| fs::canonicalize(p).unwrap())
        .collect();
    let root = Scratch(env::temp_dir().join(format!("rb-ls-truncate-{}", std::process::id())));
    fs::create_dir(&root.0).unwrap();
    if let [bin, gnu, input] = args.as_slice() {
        differential_seed(bin, gnu, &root.0, &fs::read(input).unwrap());
        return;
    }
    let [bin, gnu] = args.as_slice() else {
        panic!("usage: listing-truncate INSTALLED_BIN GNU_BIN [SEED]")
    };
    for n in ["ls", "dir", "vdir", "truncate"] {
        let o = run(gnu, n, false, &["--version"], gnu);
        assert!(
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .contains("9.12"),
            "{n} is not GNU 9.12"
        );
    }
    let dir = root.0.join("list");
    fs::create_dir_all(dir.join("sub/leaf")).unwrap();
    for (name, bytes) in [
        ("a b", b"ab".as_slice()),
        ("line\nbreak", b"lf"),
        ("z", b"zzzz"),
        (".dot", b""),
        ("file2", b"hi"),
        ("file10", b"x"),
        ("exec", b"x"),
        ("sub/file", b"hello"),
        ("backup~", b"x"),
    ] {
        fs::write(dir.join(name), bytes).unwrap();
    }
    fs::set_permissions(dir.join("exec"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join(OsStr::from_bytes(b"raw\xff")), b"").unwrap();
    symlink("sub", dir.join("symdir")).unwrap();
    symlink("absent", dir.join("dangling")).unwrap();
    // The long format must show the ACL marker as well as the mode bits.
    let acl = run(bin, "setfacl", false, &["-m", "u:991:r--", "exec"], &dir);
    assert!(acl.status.success(), "{:?}", acl.stderr);
    let acl_line = run(gnu, "ls", false, &["-ln", "exec"], &dir);
    assert_eq!(acl_line.stdout.get(10), Some(&b'+'));
    let cases: &[&[&str]] = &[
        &[],
        &["-1"],
        &["-a"],
        &["-A"],
        &["-l"],
        &["-la"],
        &["-li"],
        &["-n"],
        &["-F"],
        &["-p"],
        &["-b"],
        &["-B"],
        &["-Q"],
        &["-q"],
        &["-d", "sub", "symdir"],
        &["-dl", "symdir"],
        &["-H", "symdir"],
        &["-L", "symdir"],
        &["-l", "dangling"],
        &["-R", "sub"],
        &["-U", "sub"],
        &["-Ur", "sub"],
        &["-Ua", "sub"],
        &["--sort=size", "sub/leaf", "sub"],
        &["--literal"],
        &["--show-control-chars"],
        &["--hyperlink=always", "sub/file"],
        &["-R"],
        &["-S"],
        &["-v"],
        &["-r"],
        &["-X"],
        &["-m"],
        &["-C", "-w40"],
        &["-x", "-w40"],
        &["--group-directories-first"],
        &["--hide=file*"],
        &["--ignore=.*"],
        &["--zero"],
        &["--color=never"],
        &["--time-style=full-iso", "-l"],
        &["--quoting-style=shell-escape"],
        &["sub/", "z"],
        &["sub", "sub/leaf"],
        &["missing", "z"],
        &["--invalid-option"],
    ];
    let mut bad = 0;
    let mut checked = 0;
    for n in ["ls", "dir", "vdir"] {
        for aa in cases {
            let expected = run(gnu, n, false, aa, &dir);
            for group in [false, true] {
                let got = run(bin, n, group, aa, &dir);
                if (got.status.code(), &got.stdout, got.stderr.is_empty())
                    != (
                        expected.status.code(),
                        &expected.stdout,
                        expected.stderr.is_empty(),
                    )
                {
                    if !group {
                        eprintln!(
                            "{n} {aa:?} GNU {} {:?}; Rustbox {} {:?} {:?}",
                            expected.status,
                            String::from_utf8_lossy(&expected.stdout),
                            got.status,
                            String::from_utf8_lossy(&got.stdout),
                            String::from_utf8_lossy(&got.stderr)
                        );
                    }
                    bad += 1;
                }
            }
            checked += 1;
        }
    }
    // script supplies a pseudoterminal. Pass the executable through the environment
    // so the shell never interprets bytes from a pathname.
    for n in ["ls", "dir", "vdir"] {
        let pty = |b: &Path| {
            Command::new("script")
                .args(["-qec", "exec \"$TOOL\" --color=auto .", "/dev/null"])
                .current_dir(&dir)
                .env_clear()
                .env("TOOL", b.join(n))
                .env("PATH", "/usr/bin:/bin")
                .env("LS_COLORS", "di=34:ln=35:ex=32")
                .env("TERM", "xterm")
                .env("LC_ALL", "C")
                .env("TZ", "UTC0")
                .output()
                .unwrap()
        };
        let expected = pty(gnu);
        let got = pty(bin);
        assert!(expected.status.success() && got.status.success());
        assert_eq!(got.stdout, expected.stdout, "{n} on tty");
    }
    let cases: &[&[&str]] = &[
        &["-s0", "file"],
        &["-s2", "file"],
        &["-s16", "file"],
        &["-s+3", "file", "./file"],
        &["-s-90", "file"],
        &["-s<4", "file"],
        &["-s>20", "file"],
        &["-s/4", "file"],
        &["-s%4", "file"],
        &["-s1KB", "file"],
        &["-o", "-s1", "file"],
        &["-r", "ref", "file"],
        &["-r", "ref", "-s+4", "file"],
        &["-s+1", "new", "./new"],
        &["-cs12", "new"],
        &["-s2", "alias"],
        &["-s2", "linked"],
        &["-s3", "absent/f", "new"],
        &["-s%0", "file"],
        &["-s9223372036854775808", "file"],
        &["-s0", "subdir"],
        &["-r", "missing", "file"],
        &["-s1"],
        &[],
    ];
    for aa in cases {
        let mut expected = None;
        for (i, (b, group)) in [(gnu, false), (bin, false), (bin, true)]
            .into_iter()
            .enumerate()
        {
            let d = root.0.join(format!("tr{i}"));
            fs::create_dir(&d).unwrap();
            fs::write(d.join("file"), b"abcdefghij").unwrap();
            fs::write(d.join("ref"), b"reference data").unwrap();
            symlink("file", d.join("alias")).unwrap();
            fs::hard_link(d.join("file"), d.join("linked")).unwrap();
            fs::create_dir(d.join("subdir")).unwrap();
            let o = run(b, "truncate", group, aa, &d);
            let res = (
                o.status.code(),
                o.stdout,
                o.stderr.is_empty(),
                fs::read(d.join("file")).unwrap(),
                fs::read(d.join("new")).ok(),
            );
            if let Some(r) = &expected {
                assert_eq!(&res, r, "truncate {aa:?}")
            } else {
                expected = Some(res)
            }
            fs::remove_dir_all(d).unwrap();
        }
        checked += 1;
    }
    fs::create_dir(root.0.join("outside")).unwrap();
    fs::write(root.0.join("outside/PRIVATE"), b"protected").unwrap();
    symlink("../outside", dir.join("escape")).unwrap();
    for group in [false, true] {
        let o = run(bin, "ls", group, &["-RL", "list"], &root.0);
        assert!(!o.status.success());
        assert!(!String::from_utf8_lossy(&o.stdout).contains("PRIVATE"));
        let o = run(bin, "truncate", group, &["-s1", "list/dangling"], &root.0);
        assert!(!o.status.success());
        assert!(!dir.join("absent").exists());
    }
    for group in [false, true] {
        let o = run(bin, "truncate", group, &["-s4294967297", "huge"], &root.0);
        assert!(o.status.success(), "{:?}", o.stderr);
        let mut f = fs::File::open(root.0.join("huge")).unwrap();
        let st = f.metadata().unwrap();
        assert_eq!(st.len(), 4294967297);
        assert!(st.blocks() * 512 < st.len());
        f.seek(SeekFrom::End(-1)).unwrap();
        let mut end = [1];
        f.read_exact(&mut end).unwrap();
        assert_eq!(end, [0]);
        let o = run(bin, "nm", false, &["-n", "huge"], &root.0);
        assert!(
            !o.status.success()
                && o.stdout.is_empty()
                && String::from_utf8_lossy(&o.stderr).contains("ELF exceeds 4 GiB")
        );
        fs::remove_file(root.0.join("huge")).unwrap();
    }
    assert_eq!(bad, 0, "listing comparisons");
    println!("{checked} GNU 9.12 cases via both entry points; sparse nm fixture passed");
}
