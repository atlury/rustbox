//! Compare against GNU coreutils 9.12. Run with the installed bin directory and optionally a Linux source tree
//! containing scripts/syscallhdr.sh and arch/x86/entry/syscalls/syscall_64.tbl.
//! For an AFL++ black-box comparison pass BIN_DIR --seed FILE instead.
//! Set RUSTBOX_GNU_BIN to the absolute bin directory of a versioned GNU installation.
#![forbid(unsafe_code)]
use std::{
    env,
    ffi::OsStr,
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn run(exe: &Path, args: &[&OsStr]) -> Output {
    let mut cmd = Command::new(exe);
    cmd.env_remove("POSIXLY_CORRECT")
        .env_remove("QUOTING_STYLE");
    if matches!(
        exe.file_name().and_then(OsStr::to_str),
        Some("wc" | "gnuwc")
    ) {
        // GNU 9.7 treats byte 0xa0 as an extra separator in its default C locale.
        cmd.env("POSIXLY_CORRECT", "1");
    }
    cmd.env("TZ", "UTC0")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(fs::File::open("stdin-data").unwrap())
        .output()
        .unwrap()
}

static COMPARISONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn compare(bin: &Path, name: &str, args: &[&OsStr]) {
    COMPARISONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let gnu = PathBuf::from(format!("/usr/bin/gnu{name}"));
    let pinned = env::var_os("RUSTBOX_GNU_BIN").map(|dir| PathBuf::from(dir).join(name));
    let reference = if let Some(path) = pinned {
        path
    } else if gnu.exists() {
        gnu
    } else {
        PathBuf::from("/usr/bin").join(name)
    };
    let expected = run(&reference, args);
    let mut grouped = vec![OsStr::new(name)];
    grouped.extend_from_slice(args);
    for actual in [
        run(&bin.join(name), args),
        run(
            &bin.join(
                if !matches!(
                    name,
                    "basename" | "dirname" | "readlink" | "realpath" | "stat"
                ) {
                    "rustbox-text"
                } else {
                    "rustbox-fs"
                },
            ),
            &grouped,
        ),
    ] {
        assert_eq!(
            (actual.status.code(), actual.stderr.is_empty()),
            (expected.status.code(), expected.stderr.is_empty()),
            "{name} {args:?}: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert!(
            actual.stdout == expected.stdout,
            "{name} {args:?}: output differs at {:?} (lengths {}, {})",
            actual
                .stdout
                .iter()
                .zip(&expected.stdout)
                .position(|(a, b)| a != b),
            actual.stdout.len(),
            expected.stdout.len()
        );
    }
}
fn syscall_header(bin: &Path, tree: &Path) {
    let script = tree.join("scripts/syscallhdr.sh");
    let table = tree.join("arch/x86/entry/syscalls/syscall_64.tbl");
    for (dir, path) in [
        ("reference", OsStr::new("/usr/bin").to_owned()),
        (
            "candidate",
            env::join_paths([bin, Path::new("/usr/bin")]).unwrap(),
        ),
    ] {
        fs::create_dir(dir).unwrap();
        let out = Command::new("/bin/sh")
            .arg(&script)
            .args(["--emit-nr", "--abis", "common,64"])
            .arg(&table)
            .arg("unistd_64.h")
            .env("LC_ALL", "C")
            .env("PATH", path)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    }
    let header = fs::read("candidate/unistd_64.h").unwrap();
    assert!(header.starts_with(b"#ifndef _UAPI_ASM_UNISTD_64_H"));
    assert_eq!(header, fs::read("reference/unistd_64.h").unwrap());
    println!("Kernel syscall header matched");
}

fn main() {
    let bin = fs::canonicalize(env::args_os().nth(1).unwrap()).unwrap();
    let mode = env::args_os().nth(2);
    let fuzz = mode.as_deref() == Some(OsStr::new("--seed"));
    let seed = fuzz.then(|| fs::read(env::args_os().nth(3).unwrap()).unwrap());
    let kernel = mode.filter(|_| !fuzz).map(|p| fs::canonicalize(p).unwrap());
    let scratch = env::temp_dir().join(format!("rb-build-primitives-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    env::set_current_dir(&scratch).unwrap();
    fs::write("stdin-data", b"S\0\n").unwrap();
    if let Some(bytes) = seed {
        let flags = bytes.first().copied().unwrap_or_default();
        let mut cat_flags = vec![b'-', b'u'];
        for (bit, flag) in b"bsETven".iter().enumerate() {
            if flags & (1 << bit) != 0 {
                cat_flags.push(*flag);
            }
        }
        fs::write("stdin-data", &bytes).unwrap();
        compare(&bin, "cat", &[OsStr::from_bytes(&cat_flags)]);
        let paths: Vec<_> = bytes
            .split(|&b| b == 0)
            .take(4)
            .map(|p| OsStr::from_bytes(&p[..p.len().min(4096)]))
            .collect();
        let mut args = vec![OsStr::new("-az"), OsStr::new("--")];
        args.extend_from_slice(&paths);
        compare(&bin, "basename", &args);
        args[0] = OsStr::new("-z");
        compare(&bin, "dirname", &args);
        let amount = format!("{}", flags % 19);
        let mut fixture = Vec::new();
        for &b in &bytes {
            fixture.push(match b % 5 {
                0 => b'\n',
                1 => b' ',
                _ => b'a' + b % 5,
            });
        }
        fs::write("text", &fixture).unwrap();
        let entry = match flags % 15 {
            0 => ("head", vec!["-n", amount.as_str(), "text"]),
            1 => ("tail", vec!["-c", amount.as_str(), "text"]),
            2 => ("cut", vec!["-d", " ", "-f1,3", "text"]),
            3 => ("paste", vec!["text", "text"]),
            4 => ("comm", vec!["--nocheck-order", "text", "text"]),
            5 => ("uniq", vec!["-ic", "text"]),
            6 => ("wc", vec!["-lwL", "text"]),
            7 => ("sort", vec!["-S1K", "-sfu", "text"]),
            8 => ("od", vec!["-An", "-tx2z", "text"]),
            9 => ("tr", vec!["-ds", "ab", "[:space:]"]),
            10 => ("join", vec!["--nocheck-order", "text", "text"]),
            11 => ("stat", vec!["-c", "%s|%a|%F", "text"]),
            12 => ("realpath", vec!["-m", "./x/../text"]),
            13 => ("readlink", vec!["-f", "text"]),
            _ => ("tsort", vec!["text"]),
        };
        compare(
            &bin,
            entry.0,
            &entry.1.into_iter().map(OsStr::new).collect::<Vec<_>>(),
        );
        fs::remove_dir_all(scratch).unwrap();
        return;
    }
    for name in ["basename", "dirname"] {
        for path in [
            b"".as_slice(),
            b"/",
            b"////",
            b".",
            b"..",
            b"-z",
            b"//usr///src/a.o///",
            b"obj/\xff\n.o",
        ] {
            for flag in ["-z", "--zero"] {
                compare(
                    &bin,
                    name,
                    &[flag.as_ref(), "--".as_ref(), OsStr::from_bytes(path)],
                );
            }
        }
        compare(&bin, name, &[]);
    }
    for args in [
        &["-a", "a/foo", "b/bar"][..],
        &["-zs.o", "a.o", "foo/a.o", ".o"],
        &["a/foo", "foo"],
        &["file", "-z"],
        &["--suffix=.o", "x.o"],
        &["a", "b", "c"],
        &["-s"],
    ] {
        compare(
            &bin,
            "basename",
            &args.iter().map(OsStr::new).collect::<Vec<_>>(),
        );
    }
    compare(
        &bin,
        "dirname",
        &["a/b".as_ref(), "-z".as_ref(), "c/d".as_ref()],
    );
    let mut data = vec![b'x'; 65535];
    data.extend_from_slice(b"\r\n\n\n");
    data.extend(0..=255);
    fs::write("a", &data).unwrap();
    fs::write("b", b"\n\n\n\t\rZ\r").unwrap();
    for flags in [
        "-u",
        "-b",
        "-e",
        "-E",
        "-n",
        "-s",
        "-t",
        "-T",
        "-v",
        "-A",
        "-snbET",
        "--number",
        "--number-nonblank",
        "--squeeze-blank",
        "--show-all",
        "--show",
    ] {
        compare(
            &bin,
            "cat",
            &[
                flags.as_ref(),
                "a".as_ref(),
                "-".as_ref(),
                "b".as_ref(),
                "-".as_ref(),
            ],
        );
    }
    fs::write("cr", b"\r").unwrap();
    fs::write("lf", b"\n").unwrap();
    compare(&bin, "cat", &["-E".as_ref(), "cr".as_ref(), "lf".as_ref()]);
    // Force many reader and file boundaries in a deterministic byte corpus.
    let mut seed = 31337u32;
    let mut corpus = Vec::new();
    for _ in 0..131075 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        corpus.push(match seed >> 30 {
            0 => b'\n',
            1 => b'\r',
            _ => (seed >> 16) as u8,
        });
    }
    fs::write("bytes", &corpus).unwrap();
    for (i, part) in corpus.chunks(16383).enumerate() {
        fs::write(format!("chunk{i}"), part).unwrap();
    }
    let chunks: Vec<_> = (0..corpus.chunks(16383).len())
        .map(|i| format!("chunk{i}"))
        .collect();
    for flag in ["-nEs", "-Ab", "-vT"] {
        let mut args = vec![OsStr::new(flag)];
        args.extend(chunks.iter().map(OsStr::new));
        compare(&bin, "cat", &args);
        let split = run(&bin.join("cat"), &args);
        let whole = run(&bin.join("cat"), &[flag.as_ref(), "bytes".as_ref()]);
        assert!(whole.status.success() && whole.stdout == split.stdout);
    }
    for name in ["head", "tail"] {
        for count in [
            "0", "1", "2", "10", "+0", "+2", "-0", "-1", "-3", "1K", "1000000",
        ] {
            for unit in ["-n", "-c"] {
                compare(
                    &bin,
                    name,
                    &[unit.as_ref(), count.as_ref(), "bytes".as_ref()],
                );
                compare(
                    &bin,
                    name,
                    &[
                        "-z".as_ref(),
                        unit.as_ref(),
                        count.as_ref(),
                        "a".as_ref(),
                        "b".as_ref(),
                    ],
                );
            }
        }
        for args in [
            &["-1", "a"][..],
            &["--lines=2", "-", "-"],
            &["-v", "/dev/null"],
            &["-q", "missing", "b"],
            &["-c2", "-n1", "a"],
            &["-n", "bad", "a"],
        ] {
            compare(&bin, name, &args.iter().map(OsStr::new).collect::<Vec<_>>());
        }
    }
    // Check C-locale filename quoting, including all legal filename bytes
    // following a single quote, through both headers and stat's %N.
    let names: Vec<Vec<u8>> = (1..=255u8)
        .filter(|&b| b != b'/')
        .map(|b| vec![b'q', b'\'', b, b'z'])
        .chain([
            b"a:b".to_vec(),
            b"#start".to_vec(),
            b"end~".to_vec(),
            b"\n\t'!".to_vec(),
        ])
        .collect();
    for chunk in names.chunks(16) {
        for name in chunk {
            fs::write(OsStr::from_bytes(name), b"x\n").unwrap();
        }
        for (tool, opts) in [
            ("head", &["-v"][..]),
            ("tail", &["-v"][..]),
            ("stat", &["-c", "%N"][..]),
        ] {
            let mut args: Vec<_> = opts.iter().map(OsStr::new).collect();
            args.extend(chunk.iter().map(|n| OsStr::from_bytes(n)));
            compare(&bin, tool, &args);
        }
    }
    fs::write("wc-text", b"two words\tand tabs\r\nline\x0bthree\x0c").unwrap();
    let binary_wc = run(&bin.join("wc"), &["-w".as_ref(), "a".as_ref()]);
    assert!(binary_wc.status.success());
    assert_eq!(binary_wc.stdout, b"4 a\n");
    for args in [
        &[][..],
        &["wc-text", "b"],
        &["-lw", "-"],
        &["-cL", "wc-text", "/dev/null", "b"],
        &["-m", "wc-text"],
        &["-lwmcL", "wc-text", "b"],
        &["--total=only", "wc-text", "b"],
        &["--total=always", "-c", "b"],
        &["--total=never", "wc-text", "b"],
    ] {
        compare(&bin, "wc", &args.iter().map(OsStr::new).collect::<Vec<_>>());
    }
    for data in [
        b"".as_slice(),
        b"x x",
        b"a b b d a c c d",
        b"x y y x",
        b"a b a b b c c b d d",
        b"odd",
    ] {
        fs::write("pairs", data).unwrap();
        compare(&bin, "tsort", &["pairs".as_ref()]);
    }
    fs::write("fields", b"abc:def:ghi\none\n:start\nend:\n\n\xff:a:b").unwrap();
    for flags in [
        &["-f", "1,3", "-d", ":"][..],
        &["-sf2-", "-d:"],
        &["--complement", "-b2-3"],
        &["-c1,2", "--output-delimiter=::"],
        &["-b-2,4-9", "--output-delimiter="],
        &["-zf2", "-d:"],
        &["-f2", "-d", "\n"],
        &["-b1", "-c2"],
        &["-b0"],
        &["-c2-1"],
    ] {
        let mut args = flags.iter().map(OsStr::new).collect::<Vec<_>>();
        args.push("fields".as_ref());
        compare(&bin, "cut", &args);
    }
    for args in [
        &["-s", "a", "b"][..],
        &["-", "-"],
        &["-s", "/dev/null", "fields"],
        &["-d", r"\0:\t", "a", "b", "fields"],
        &["-z", "a", "b"],
        &["-sd", r"\0", "fields"],
        &["missing", "b"],
        &["-s", "missing", "b"],
    ] {
        compare(
            &bin,
            "paste",
            &args.iter().map(OsStr::new).collect::<Vec<_>>(),
        );
    }
    fs::write("runs", b"a x\na X\nb x\nc y\nc y\nb\n\n").unwrap();
    for flags in [
        &[][..],
        &["-c"],
        &["-d"],
        &["-u"],
        &["-df1"],
        &["-cif1"],
        &["-sw"],
        &["-ws"],
        &["-D"],
        &["--all-repeated=separate"],
        &["--group"],
        &["--group=both"],
        &["--group=append"],
        &["-uD"],
        &["-w1", "-s1"],
        &["-zw0"],
        &["-du"],
    ] {
        let mut args = flags.iter().map(OsStr::new).collect::<Vec<_>>();
        args.push("runs".as_ref());
        compare(&bin, "uniq", &args);
    }
    fs::write("sorted1", b"a\na\nc\nd").unwrap();
    fs::write("sorted2", b"a\nb\nc\nz").unwrap();
    for args in [
        &["sorted1", "sorted2"][..],
        &["-12", "sorted1", "sorted2"],
        &["--total", "sorted1", "sorted2"],
        &[
            "-123",
            "--total",
            "--output-delimiter=",
            "sorted1",
            "sorted2",
        ],
        &["--check-order", "runs", "sorted1"],
        &["--nocheck-order", "runs", "sorted2"],
        &["runs", "sorted2"],
        &["-z", "a", "b"],
    ] {
        compare(
            &bin,
            "comm",
            &args.iter().map(OsStr::new).collect::<Vec<_>>(),
        );
    }
    let shared = run(&bin.join("comm"), &["-".as_ref(), "-".as_ref()]);
    assert!(shared.status.success() && shared.stderr.is_empty());
    assert_eq!(shared.stdout, b"S\0\n");
    fs::create_dir("spool").unwrap();
    let mut keys = Vec::new();
    for i in (0..1700).rev() {
        keys.extend_from_slice(format!("{}:item{}:{}\n", (i * 13) % 41, i % 19, i).as_bytes());
    }
    fs::write("keys", &keys).unwrap();
    for flags in [
        &[][..],
        &["-r"],
        &["-un"],
        &["-s", "-t:", "-k2,2V"],
        &["-t:", "-k1nr,1", "-k2.5,2n"],
        &["-k1,1n", "-u"],
        &["-V"],
        &["-dfr"],
        &["-c"],
        &["-C"],
        &["--check=quiet"],
        &["-z"],
    ] {
        let mut args = vec![OsStr::new("-S1K"), OsStr::new("-Tspool")];
        args.extend(flags.iter().map(OsStr::new));
        args.push("keys".as_ref());
        compare(&bin, "sort", &args);
        assert_eq!(fs::read_dir("spool").unwrap().count(), 0);
    }
    compare(&bin, "sort", &["-c".as_ref(), "sorted1".as_ref()]);
    compare(&bin, "sort", &["-cu".as_ref(), "sorted1".as_ref()]);
    let denied = run(
        &bin.join("sort"),
        &["-S1K".as_ref(), "-Tmissing".as_ref(), "keys".as_ref()],
    );
    assert_eq!(denied.status.code(), Some(2));
    assert!(denied.stdout.is_empty());
    let stdin = fs::read("stdin-data").unwrap();
    fs::write("stdin-data", &data).unwrap();
    for args in [
        &["a-z", "A-Z"][..],
        &["[:lower:]", "[:upper:]"],
        &["-d", "[:space:]"],
        &["-s", "x"],
        &["-cd", "[:alnum:]"],
        &["-ds", "xyz", "[:space:]"],
        &["-s", "a-z", "[x*]"],
        &["-t", "abc", "xy"],
        &["-C", "xyz", "!"],
        &["[x*040]y", "[a*8][b*]"],
        &[r"\000-\377", "[Z*]"],
        &["abc", ""],
        &["z-a", "abc"],
        &["[x*]", "y"],
        &["-ds", "ab"],
        &["-s", "xy", "[=z=]"],
    ] {
        compare(&bin, "tr", &args.iter().map(OsStr::new).collect::<Vec<_>>());
    }
    fs::write("stdin-data", stdin).unwrap();
    fs::write("left", b"a  1\na  2\nc  3\nz\n").unwrap();
    fs::write("right", b"a  alpha\na  beta\nb  gamma\nz  end").unwrap();
    for flags in [
        &[][..],
        &["-a1", "-a2"],
        &["-v2"],
        &["-o", "auto", "-a1", "-a2", "-e", "NA"],
        &["-o", "2.2,0,1.2", "-e", "X"],
        &["-i"],
        &["--header"],
        &["-j1", "-t", " "],
        &["-t", ""],
        &["-1", "1", "-2", "1"],
    ] {
        let mut args = flags.iter().map(OsStr::new).collect::<Vec<_>>();
        args.extend([OsStr::new("left"), OsStr::new("right")]);
        compare(&bin, "join", &args);
    }
    // GNU 9.4 emits an extra empty field for a final newline in a -z record.
    // Use the 9.7 blank-field behavior on both targets.
    let zjoin = run(
        &bin.join("join"),
        &["-z".as_ref(), "left".as_ref(), "right".as_ref()],
    );
    assert!(zjoin.status.success());
    assert_eq!(zjoin.stdout, b"a 1 a 2 c 3 z alpha a beta b gamma z end\0");
    // AFL++ found the same 9.4/9.7 difference with ordinary trailing blanks.
    fs::write("trailing", b"\ned \n\nc \n").unwrap();
    let trailing = run(
        &bin.join("join"),
        &[
            "--nocheck-order".as_ref(),
            "trailing".as_ref(),
            "trailing".as_ref(),
        ],
    );
    assert!(trailing.status.success());
    assert_eq!(trailing.stdout, b"\ned\n\nc\n");
    fs::write("zleft", b"a x\nb y\0q u\0").unwrap();
    fs::write("zright", b"a z\nz\0q w\0").unwrap();
    compare(
        &bin,
        "join",
        &["-z".as_ref(), "zleft".as_ref(), "zright".as_ref()],
    );
    for flags in [
        &[][..],
        &["-An", "-tx1", "-N32"],
        &["-Ax", "-j0x10", "-N033", "-tu4z"],
        &["-Ad", "-N71", "-td8"],
        &["-b", "-x", "-N81", "-w8"],
        &["-c", "-a", "-j65531", "-N200"],
        &["--endian=big", "-t", "o2x4d4"],
        &["-v", "-w32", "-t", "x1z", "-N71"],
        &["-N0"],
        &["-j1000000000"],
        &["-w3", "-tx2", "-N6"],
    ] {
        let mut args = flags.iter().map(OsStr::new).collect::<Vec<_>>();
        args.extend([OsStr::new("a"), OsStr::new("b")]);
        compare(&bin, "od", &args);
    }
    fs::create_dir_all("tree/sub/leaf").unwrap();
    fs::write("tree/sub/data", b"meta").unwrap();
    std::os::unix::fs::symlink("sub/leaf", "tree/link").unwrap();
    std::os::unix::fs::symlink("absent", "tree/dangling").unwrap();
    for path in [
        "tree/link",
        "tree/link/../data",
        "tree/dangling",
        "tree/nonexistent",
        "tree/no/k",
        "tree/sub/data/",
        "tree/sub/data/.",
        "tree/sub/data//..",
        "tree/sub/data///./x",
        "tree/sub/",
        "",
    ] {
        for opt in ["-e", "-m", "-f"] {
            compare(&bin, "readlink", &[opt.as_ref(), path.as_ref()]);
        }
        compare(&bin, "readlink", &[path.as_ref()]);
        for opt in [
            "-e",
            "-m",
            "-L",
            "-P",
            "-s",
            "-z",
            "--relative-to=tree/sub",
            "--relative-base=tree",
        ] {
            compare(&bin, "realpath", &[opt.as_ref(), path.as_ref()]);
        }
    }
    for flags in [
        &["-c", "%a %04a %A %s %F %f %g %u %h %i %b %B %o"][..],
        &["-c", "%Hd %Ld %Hr %Lr %d %D %r %R %t %T %n"],
        &["--printf", r"%n\0%s\n"],
        &["-c", "%X %Y %Z %W %x %y %z %w"],
        &["--cached=never", "-c", "%s"],
        &["-L", "-c", "%s|%F"],
        &["-f", "-c", "%i %l %s %S %b %c %t %T"],
        &["-t"],
    ] {
        let mut args = flags.iter().map(OsStr::new).collect::<Vec<_>>();
        args.extend([OsStr::new("tree/sub/data"), OsStr::new("tree/link")]);
        compare(&bin, "stat", &args);
    }
    compare(
        &bin,
        "stat",
        &[
            "-c".as_ref(),
            "%s".as_ref(),
            "missing".as_ref(),
            "tree/sub/data".as_ref(),
        ],
    );
    let raw = OsStr::from_bytes(b"\xff.bin");
    fs::write(raw, b"\xff\0").unwrap();
    for args in [
        vec![],
        vec![raw],
        vec!["a".as_ref(), "missing".as_ref(), "b".as_ref()],
        vec!["/dev/null".as_ref()],
        vec!["-".as_ref(), "-".as_ref()],
    ] {
        compare(&bin, "cat", &args);
    }
    fs::write("self", b"original\n").unwrap();
    fs::hard_link("self", "alias").unwrap();
    let out = fs::OpenOptions::new().append(true).open("self").unwrap();
    let result = Command::new(bin.join("cat"))
        .arg("alias")
        .stdout(Stdio::from(out))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(fs::read("self").unwrap(), b"original\n");
    for (family, foreign) in [("rustbox-fs", "cat"), ("rustbox-text", "dirname")] {
        assert_eq!(
            run(&bin.join(family), &[foreign.as_ref()]).status.code(),
            Some(1)
        );
    }
    if let Some(kernel) = kernel {
        syscall_header(&bin, &kernel);
    }
    fs::remove_dir_all(scratch).unwrap();
    println!(
        "{} GNU comparisons passed through installed links and group dispatchers",
        COMPARISONS.load(std::sync::atomic::Ordering::Relaxed)
    );
}
