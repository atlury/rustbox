//! Run on Linux with the candidate grep path and GNU grep path.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn run(bin: &Path, args: &[&str], input: &[u8], dir: &Path) -> (i32, Vec<u8>, bool) {
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out = std::thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(input);
        });
        child.wait_with_output().unwrap()
    });
    (
        out.status.code().unwrap(),
        out.stdout,
        !out.stderr.is_empty(),
    )
}

fn main() {
    let mut args = env::args_os().skip(1);
    // Keep the grep command name when the installed file is a symlink to sed.
    let candidate = std::path::absolute(args.next().expect("candidate grep")).unwrap();
    let reference = fs::canonicalize(args.next().expect("reference grep")).unwrap();
    let kernel = args.next().map(|s| fs::canonicalize(s).unwrap());
    let dir = env::temp_dir().join(format!("rb-grep-tests-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("patterns"), b"arch/x86/\nhead.o").unwrap();
    fs::write(dir.join("empty"), b"").unwrap();
    fs::write(dir.join("a"), b"alpha\nbeta").unwrap();
    fs::write(dir.join("b"), b"beta\nalpha\n").unwrap();
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    fs::create_dir_all(dir.join("sub/deeper")).unwrap();
    fs::write(dir.join("sub/deeper/Makefile"), b"LDLIBS += -lm\n").unwrap();
    fs::write(dir.join("sub/deeper/M2"), b"LDLIBS += -lm\n").unwrap();
    fs::write(
        dir.join("sub/deeper")
            .join(std::ffi::OsStr::from_bytes(b"raw-\xff")),
        b"raw\n",
    )
    .unwrap();
    symlink("deeper/Makefile", dir.join("sub/skip-link")).unwrap();
    symlink("../sub", dir.join("sub/loop")).unwrap();
    symlink("sub/deeper", dir.join("explicit-dir-link")).unwrap();
    for name in ["sub/deeper/ordered", "sub/ordered", "sub/sibling/ordered"] {
        let file = dir.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"order").unwrap();
    }
    fs::write(dir.join("outside"), b"outside-only").unwrap();
    symlink("../outside", dir.join("sub/escape")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(dir.join("sub/named-pipe"))
            .status()
            .unwrap()
            .success()
    );
    let mut cases = 0;
    let mut check = |opts: &[&str], data: &[u8]| {
        let expected = run(&reference, opts, data, &dir);
        let actual = run(&candidate, opts, data, &dir);
        assert_eq!(actual, expected, "{opts:?}");
        cases += 1;
    };
    for opts in [
        &["-ob", "U"][..], &["-nbo", "U"], &["--byte-offset", "U"], &["-bv", "U"],
        &["-bc", "U"], &["-boE", "U+"], &["-Hnbo", "a", "a", "b"],
    ] {
        check(opts, b":iUUiU\n\nno match\nU");
    }
    let long = [vec![b'.'; 16383], b"UU\nU".to_vec()].concat();
    check(&["-nob", "U"], &long);
    for opts in [
        &["-r", "outside-only", "sub"][..],
        &["-r", "--include=ordered", "order", "sub"],
        &["-r", "--include=Makefile", "^LDLIBS", "sub"][..],
        &["-r", "--include=Makefile", "^LDLIBS"],
        &[
            "--recursive",
            "--include",
            "M[[:digit:]]",
            "LDLIBS",
            "explicit-dir-link",
        ],
        &["-rh", "--include=Makefile", "--include=M?", "LDLIBS", "sub"],
        &["-rl", "--include=raw-?", "raw", "sub"],
        &["-r", "--include=*/Makefile", "LDLIBS", "sub"],
        &["--include=deeper/M*", "LDLIBS", "sub/deeper/Makefile"],
        &[
            "--include=Makefile",
            "^LDLIBS",
            "sub/deeper/Makefile",
            "missing",
        ],
        &["-r", "--include=Makefile", "-f", "patterns", "sub"],
    ] {
        check(opts, b"");
    }
    check(
        &["-F", "-f", "patterns"],
        b"init/main.o\narch/x86/head_64.o\ndrivers/acpi.o\nhead.o",
    );
    check(
        &["-E", "^[0-9A-Fa-fXx]+[[:space:]]+(common|64)"],
        b"0\tcommon\tread\n1 x32 no\n",
    );
    check(&["-E", r"\<R_"], b" R_X86\nXR_BAD\n");
    check(
        &["-Fwv", "weak_symbol"],
        b"weak_symbol\naweak_symbol\nweak_symbol_1\n",
    );
    check(
        &["-m1", "-o", r"libdw-[0-9]\+\.[0-9]\+"],
        b"libdw-0.19 libdw-1.0\nlibdw-2.0\n",
    );
    check(&["-Eo", "a|aa"], b"aaa\naa\na");
    check(&["-Eox", "a*"], b"xa\naa\n\naab\n");
    check(&["-io", r"^\(a\)\1$"], b"aa\nAb\naA\n");
    check(&["-oin", "-e", "x", "-e", "xy", "-e", ""], b"XyX\nZ");
    check(&["-F", "["], b"[\n.\n");
    check(&["-H", "alpha", "-"], b"alpha\n");
    check(&["-n", "alpha", "a", "b"], b"");
    check(&["-c", "alpha", "empty", "b"], b"");
    check(&["-l", "alpha", "a", "b"], b"");
    // -L changes which filenames are printed. Exit status still reports
    // whether any line was selected, even when stdout is empty.
    for opts in [
        &["-L", "alpha", "a"][..],
        &["-L", "absent", "b", "a", "empty"],
        &["--files-without-match", "alpha", "empty", "a", "empty"],
        &["-Ll", "alpha", "a", "empty"],
        &["--files-with-matches", "-L", "alpha", "a", "empty"],
        &["-vL", "alpha", "a", "-"],
        &["-Lq", "alpha", "a", "empty"],
        &["-qL", "absent", "a", "empty"],
        &["-cnoL", "alpha", "empty", "a"],
        &["-Lm0", "alpha", "a", "empty"],
        &["-L", "-f", "empty", "a"],
        &["-L", "alpha", "missing", "empty", "a"],
    ] {
        check(opts, b"alpha\n");
    }
    check(&["-L", "x"], b"no\0match");
    check(&["-L", "x"], b"yes\0x");
    check(&["-F", "-f", "empty"], b"x\n");
    check(&["-v", "-f", "empty"], b"\nx");
    check(&["-q", "alpha", "missing", "b"], b"");
    check(&["alpha", "missing", "b"], b"");
    check(&["-E", "["], b"x\n");
    check(&["-aFo", "x"], b"\xff\0x\n");
    for opts in [
        &["alpha", "a", "/dev/null"][..],
        &["x", "/dev/null"],
        &["-f", "/dev/null", "a"],
        &["alpha", "/dev/stdin"],
        &["alpha", "/proc/self/fd/0"],
    ] {
        check(opts, b"alpha\n");
    }
    for opts in [
        &["x"][..],
        &["-qx", "x"],
        &["-q", "missing"],
        &["-a", "x"],
        &["-o", "x"],
        &["-l", "x"],
        &["-c", "^x$"],
        &["-vc", "x"],
    ] {
        check(opts, b"before\nx\0x\nend\n");
    }
    fs::copy(env::current_exe().unwrap(), dir.join("probe.elf")).unwrap();
    for opts in [
        &["BIGenDianSyS", "probe.elf"][..],
        &["-q", "BIGenDianSyS", "probe.elf"],
    ] {
        // Ensure the compiled marker actually occurs in this ELF on this target.
        assert_eq!(run(&reference, opts, b"", &dir).0, 0);
        check(opts, b"");
    }
    let absent = "Z".repeat(1031);
    check(&["-q", &absent, "probe.elf"], b"");
    check(&["-x", &absent, "probe.elf"], b"");
    check(&["-w", "__versions"], b". __versions x__versions\n");
    check(&["-Eow", "a-|a"], b"a-x\n");
    check(&["-ow", "@"], b"@ a@ @b #@#\n");
    check(&["-iow", r"\(a\)\1"], b"Aa aAX aaa aa\n");
    let mut long = vec![b'a'; 32767];
    long.extend_from_slice(b"needle\nnext");
    check(&["-no", "needle"], &long);
    // Exhaust all short byte lines over this alphabet in one process per pattern.
    let mut lines = Vec::new();
    for len in 0..=4 {
        for mut i in 0..4usize.pow(len) {
            for _ in 0..len {
                lines.push(b"ab _"[i % 4]);
                i /= 4;
            }
            lines.push(b'\n');
        }
    }
    for pat in [
        "",
        "^",
        "$",
        "[[:alpha:]]+",
        "(a|ab)*",
        "a*b?",
        "(a*)b\\1",
        "[^a]*",
        r"\<a\>",
    ] {
        for flags in ["-E", "-Eo", "-Ex", "-Eiv", "-Enc", "-Ew", "-Ewo", "-Ewx"] {
            check(&[flags, pat], &lines);
        }
    }
    if let Some(kernel) = kernel {
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        std::os::unix::fs::symlink(&candidate, bin.join("grep")).unwrap();
        let original = env::var_os("PATH").unwrap();
        let paths =
            env::join_paths(std::iter::once(bin).chain(env::split_paths(&original))).unwrap();
        for script in ["syscallhdr.sh", "syscalltbl.sh"] {
            let header = dir.join("syscalls.h");
            let generate = |path: &std::ffi::OsStr| {
                let status = Command::new("sh")
                    .arg(kernel.join("scripts").join(script))
                    .args(["--abis", "common,64"])
                    .arg(kernel.join("arch/x86/entry/syscalls/syscall_64.tbl"))
                    .arg(&header)
                    .env("PATH", path)
                    .env("LC_ALL", "C")
                    .status()
                    .unwrap();
                assert!(status.success(), "{script}");
                let bytes = fs::read(&header).unwrap();
                fs::remove_file(&header).unwrap();
                assert!(bytes.len() > 1000, "{script}");
                bytes
            };
            assert_eq!(generate(&original), generate(&paths), "{script}");
            println!("{script} output matched");
        }
    }
    fs::remove_dir_all(dir).unwrap();
    println!("{cases} GNU grep differential cases passed");
}
