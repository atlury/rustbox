//! Run on Linux as: sed-test SED MKSYSMAP NM-TEXT EXPECTED-SYSTEM-MAP
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(binary: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(binary)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input);
        });
        child.wait_with_output().unwrap()
    })
}

fn check(binary: &Path, flags: &[&str], input: &[u8], expected: &[u8]) {
    let got = run(binary, flags, input);
    assert!(
        got.status.success(),
        "{flags:?}: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(got.stdout, expected, "{flags:?}");
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 4);
    let sed = Path::new(&args[0]);
    // Expected bytes come from the meaning of each assertion, independent of libc regex.
    check(sed, &["-n", r"N;/\`b/Mp"], b"a\nb\n", b""); // 1
    check(sed, &["-n", r"N;/^b/Mp"], b"a\nb\n", b"a\nb\n");
    check(sed, &["-n", r"/x\>*/p"], b"x\nx*\n", b"x*\n"); // 2
    check(sed, &[r"s/x\>*/Q/"], b"x\nx*\n", b"x\nQ\n");
    check(sed, &["-E", "s/(^b){1,2}/Q/"], b"bb\n", b"Qb\n"); // 3
    check(sed, &[r"s/ *\B/Q/"], b"a- b\n", b"a-Q b\n"); // 4
    check(sed, &["-E", "s/a..|.b+/Q/"], b"a1abb\n", b"Qbb\n"); // 5
    check(sed, &["-E", "s/((a*|b)*)*/Q/"], b"abba\n", b"Q\n"); // 6
    check(sed, &["-E", "N;s/a$./Q/"], b"a\nb\n", b"a\nb\n"); // 7
    // 9, 10, 12, 13 and 14. Expected bytes follow the valid capture path,
    // not the known broken register results of gnulib's matcher.
    check(
        sed,
        &["-E", r"s/(a*|b)*(c)\2/[\1][\2]/"],
        b"bcc\n",
        b"[b][c]\n",
    );
    check(sed, &["-E", r"s/(a*)*(b)\2/[\1][\2]/"], b"bb\n", b"[][b]\n");
    check(sed, &["-E", r"s/(a?)*\1/[\1]/"], b"ab\n", b"[]b\n");
    check(sed, &["-E", r"s/(.*)*\1/[\1]/"], b"ab\n", b"[]\n");
    check(sed, &["-E", r"s/(b(a*)*)*/[\1][\2]/"], b"bb\n", b"[b][]\n");
    check(sed, &["-E", r"s/((a*)\2b)*\2/Q/"], b"ab\n", b"aQ\n");
    check(sed, &["-E", r"s/()(\1\1)+/Q/"], b"a\n", b"Qa\n");
    check(sed, &["-E", r"s/((x*)|a)*/[\1][\2]/"], b"a\n", b"[a][]\n");
    let dir = env::temp_dir().join(format!("rustbox-sed-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let input = dir.join(std::ffi::OsStr::from_bytes(b"in-\xff"));
    fs::write(&input, b"abc\nxyz").unwrap();
    let out = Command::new(sed).arg("F").arg(&input).output().unwrap();
    assert!(out.status.success());
    let name = input.as_os_str().as_bytes();
    assert_eq!(out.stdout, [name, b"\nabc\n", name, b"\nxyz"].concat());
    let target = dir.join("target");
    fs::write(&target, b"original").unwrap();
    for script in [
        format!("w {}", target.display()),
        format!("s/x/y/w {}", target.display()),
        format!("r {}", target.display()),
        "e true".into(),
        "s/x/true/e".into(),
    ] {
        let out = run(sed, &[&script], b"x\n");
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    assert!(
        !Command::new(sed)
            .args(["-i", "s/a/b/"])
            .arg(&target)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(target).unwrap(), b"original");
    check(sed, &["", "/dev/null"], b"", b"");
    check(sed, &["-f", "/dev/null"], b"input\n", b"input\n");
    check(sed, &["s/h/H/", "/dev/stdin"], b"hi\n", b"Hi\n");
    let alias = dir.join("unknown-name");
    std::os::unix::fs::symlink(fs::canonicalize(sed).unwrap(), &alias).unwrap();
    assert!(!run(&alias, &["--version"], b"").status.success());
    // A regular-file /dev/stdin opens a fresh file description at offset zero.
    let mut file = fs::File::open(&input).unwrap();
    let mut first = [0; 4];
    file.read_exact(&mut first).unwrap();
    let reopened = Command::new(sed)
        .args(["", "/dev/stdin"])
        .stdin(file)
        .output()
        .unwrap();
    assert!(reopened.status.success());
    assert_eq!(reopened.stdout, b"abc\nxyz");
    assert!(!run(sed, &["1q", "/dev/zero"], b"").status.success());
    let mut shared = fs::File::open(&input).unwrap();
    let out = Command::new(sed)
        .arg("q")
        .stdin(shared.try_clone().unwrap())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"abc\n");
    let mut rest = Vec::new();
    shared.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"xyz");
    assert_eq!(run(sed, &["q17"], b"x\n").status.code(), Some(17));
    let out = Command::new(sed)
        .arg("p")
        .arg(dir.join("missing"))
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!out.stdout.is_empty());

    let mut corpus = Vec::new();
    for i in 0..512u32 {
        for j in 0..9 {
            corpus.push(if i & (1 << j) == 0 { b'a' } else { b'b' });
        }
        corpus.push(b'\n');
    }
    corpus.extend_from_slice(b"\xff\0\nc");
    for flags in [
        vec!["-E", "s/(ab+)(a*)/[\\2\\1]/g"],
        vec!["-n", "1~3p; $p"],
        vec!["-n", "h;n;G;s/\\n/:/;p"],
        vec!["/bb/,/aaa/d"],
        vec!["-z", "y/ab/ba/"],
        vec!["-ne", "s/a/B/", "-e", "t end;d;:end;p"],
        vec!["N;P;D"],
    ] {
        let reference = run(Path::new("/usr/bin/sed"), &flags, &corpus);
        assert!(reference.status.success());
        check(sed, &flags, &corpus, &reference.stdout);
    }
    let out = Command::new(sed)
        .arg("-f")
        .arg(&args[1])
        .arg(&args[2])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected = fs::read(&args[3]).unwrap();
    assert!(out.stdout == expected, "System.map differs");
    fs::remove_dir_all(dir).unwrap();
    println!(
        "12 report profiles, confinement, streaming, GNU differential corpus and {} System.map bytes passed",
        expected.len()
    );
}
