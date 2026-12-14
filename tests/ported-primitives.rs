//! Run on Linux with the installed Rustbox and GNU coreutils 9.12 bin directories.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
};
fn cmd(path: &Path) -> Command {
    let mut c = Command::new(path);
    c.env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .env("TZ", "UTC0");
    c
}
fn main() {
    let mut argv = env::args_os().skip(1);
    let bin = fs::canonicalize(argv.next().unwrap()).unwrap();
    let gnu = fs::canonicalize(argv.next().unwrap()).unwrap();
    let dir = env::temp_dir().join(format!("rustbox-ports-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    env::set_current_dir(&dir).unwrap();
    fs::write("a", b"data").unwrap();
    std::os::unix::fs::symlink("a", "link").unwrap();
    let mut count = 0;
    let mut compare = |name: &str, args: &[&str]| {
        // GNU arch is an optional build of uname -m.
        let mut reference = if name == "arch" && !gnu.join(name).exists() {
            let mut c = cmd(&gnu.join("uname"));
            c.arg("-m");
            c
        } else {
            cmd(&gnu.join(name))
        };
        let r = reference.args(args).output().unwrap();
        for group in [false, true] {
            let family = if matches!(name, "base32" | "base64") {
                "rustbox-encode"
            } else if name.ends_with("sum") {
                "rustbox-hash"
            } else if matches!(
                name,
                "fold"
                    | "seq"
                    | "expand"
                    | "unexpand"
                    | "echo"
                    | "printf"
                    | "yes"
                    | "dd"
                    | "tee"
                    | "split"
            ) {
                "rustbox-text"
            } else {
                "rustbox-env"
            };
            let mut c = cmd(&bin.join(if group { family } else { name }));
            if group {
                c.arg(name);
            }
            let o = c.args(args).output().unwrap();
            assert_eq!(
                (o.status.code(), &o.stdout, o.stderr.is_empty()),
                (r.status.code(), &r.stdout, r.stderr.is_empty()),
                "{name} {args:?}: {:?}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
        count += 1;
    };
    for (name, cases) in [
        (
            "echo",
            &[
                &[][..],
                &["-en", "a\\nb", "\\0377"],
                &["-E", "-q", "x"],
                &["-e", "x\\c", "lost"],
            ][..],
        ),
        (
            "printf",
            &[
                &["%06d %s\\n", "34", "hi"][..],
                &["%.3f", "2.25"],
                &["%b", "hi\\n"],
                &["%d", "bad"],
                &["%x", "255"],
            ],
        ),
        ("true", &[&[][..], &["ignored"]]),
        ("false", &[&[][..], &["ignored"]]),
        (
            "test",
            &[
                &[][..],
                &["x"],
                &["-f", "link"],
                &["-h", "link"],
                &["-r", "a"],
                &["-x", "a"],
                &["a", "-ef", "link"],
                &["9", "-gt", "11"],
                &["a", "-eq", "b"],
            ],
        ),
        ("[", &[&["x", "]"][..], &["x"], &["-s", "a", "]"]]),
        (
            "expr",
            &[
                &["00"][..],
                &["345678901234567890", "*", "345678901234567890"],
                &["hello", ":", r"he\(.*\)"],
                &["index", "abc", "b"],
                &["1", "/", "0"],
            ],
        ),
        ("sleep", &[&["0"][..], &["0.0001s", "0m"], &["garbage"]]),
        ("nproc", &[&[][..], &["--ignore=999999"], &["--all"]]),
        ("uname", &[&["-srm"][..], &["-n"], &["--operating-system"]]),
        (
            "date",
            &[
                &["-ud", "@123456780", "+%s %F %T"][..],
                &["-r", "a", "+%s"],
                &["-ud", "yesterday 2000-01-02", "+%F"],
                &["-f", "dates", "+%F"],
                &["-d", "bogus"],
            ],
        ),
        (
            "id",
            &[
                &[][..],
                &["-u"],
                &["-Gn"],
                &["nobody"],
                &["absent-rustbox-user"],
            ],
        ),
        (
            "env",
            &[
                &["-i", "FOO=bar"][..],
                &["-i", "-0", "A=b", "C=d"],
                &["-i", "PATH=/bin", "A=B", "sh", "-c", "printf %s \"$A\""],
                &["-i", "missing-rustbox-command"],
                &["-S", "-i B=two"],
            ],
        ),
    ] {
        fs::write("dates", b"2000-01-02\n2001-02-03\n").unwrap();
        for args in cases {
            compare(name, args)
        }
    }
    fs::write("binary", [0, 1, 2, 127, 128, 255]).unwrap();
    fs::write("empty", []).unwrap();
    for name in [
        "cksum",
        "md5sum",
        "sha1sum",
        "sha224sum",
        "sha256sum",
        "sha384sum",
        "sha512sum",
        "b2sum",
    ] {
        compare(name, &["a", "empty", "binary"]);
        compare(name, &["absent"]);
        if name == "cksum" {
            continue;
        }
        let manifest = cmd(&gnu.join(name)).args(["a", "binary"]).output().unwrap();
        fs::write("manifest", &manifest.stdout).unwrap();
        compare(name, &["--check", "manifest"]);
        fs::write("binary", b"changed").unwrap();
        compare(name, &["--check", "manifest"]);
        fs::write("binary", [0, 1, 2, 127, 128, 255]).unwrap();
    }
    fs::write("long", [255; 16385]).unwrap();
    for args in [
        &["a", "long", "empty"][..],
        &["-s", "long", "binary"],
        &["-sr", "long"],
        &["--sysv", "absent", "a"],
        &["-", "a"],
        &[],
    ] {
        compare("sum", args);
    }
    for name in ["base32", "base64"] {
        for w in ["0", "1", "7", "76", "99"] {
            compare(name, &["-w", w, "long"]);
            compare(name, &["-w", w, "empty"]);
        }
        let data = cmd(&gnu.join(name)).arg("long").output().unwrap();
        fs::write("encoded", &data.stdout).unwrap();
        compare(name, &["-d", "encoded"]);
        let fixtures: &[&[u8]] = if name == "base64" {
            &[
                b"YQ",
                b"YQ=",
                b"YQ==",
                b"YR==",
                b"Y?==",
                b"YWJjZA",
                b"YQ==YQ==",
                b"AA =",
                b"YQ!=",
                b"YQ==\xff",
            ]
        } else {
            &[
                b"MY",
                b"MY=",
                b"MY======",
                b"MZ======",
                b"MY=====!",
                b"MZXW6YQ=",
                b"MY======MY======",
                b"MY !",
                b"MY======\xff",
                b"A=======ABCD1234",
            ]
        };
        for bytes in fixtures {
            fs::write("encoded", bytes).unwrap();
            compare(name, &["-d", "encoded"]);
            compare(name, &["-di", "encoded"]);
        }
    }
    fs::write("tabs", b"a\tb c\n        hi  \n\t123456\tZ\n").unwrap();
    for name in ["expand", "unexpand"] {
        for args in [
            &["tabs"][..],
            &["-t4", "tabs", "tabs"],
            &["-t", "2,4,+8", "tabs"],
            &["-t", "0", "tabs"],
            &["absent", "tabs"],
        ] {
            compare(name, args);
        }
    }
    compare("expand", &["-i", "-t", "8193", "tabs"]);
    compare("unexpand", &["-a", "tabs"]);
    for args in [
        &["tabs"][..],
        &["-w3", "tabs", "tabs"],
        &["-bs", "-w", "6", "tabs"],
    ] {
        compare("fold", args);
    }
    for args in [
        &["10"][..],
        &["-w", "8", "12"],
        &["-s,", "0", ".25", "1"],
        &["1", "0", "4"],
    ] {
        compare("seq", args);
    }
    // One sparse input just above the previous whole-file ceiling also exercises --check.
    let big = fs::File::create("large-image").unwrap();
    big.set_len((128 << 20) + 1).unwrap();
    drop(big);
    compare("cksum", &["large-image"]);
    compare("sha1sum", &["large-image"]);
    let manifest = cmd(&gnu.join("md5sum"))
        .arg("large-image")
        .output()
        .unwrap();
    fs::write("image.md5", &manifest.stdout).unwrap();
    compare("md5sum", &["--check", "image.md5"]);
    for name in ["sha224sum", "sha256sum", "sha384sum", "sha512sum"] {
        compare(name, &["long"]);
    }
    for algo in [
        "crc", "crc32b", "bsd", "sysv", "md5", "sha1", "sha2", "blake2b", "sm3",
    ] {
        compare("cksum", &["-a", algo, "binary"]);
    }
    compare("dd", &["if=a", "bs=1", "count=2", "skip=1", "status=none"]);
    compare("tee", &[]);
    for exe in [bin.join("tee"), gnu.join("tee")] {
        let output = cmd(&exe)
            .arg("tee-copy")
            .stdin(fs::File::open("binary").unwrap())
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, fs::read("binary").unwrap());
        assert_eq!(fs::read("tee-copy").unwrap(), output.stdout);
        let appended = cmd(&exe)
            .args(["-a", "tee-copy"])
            .stdin(fs::File::open("a").unwrap())
            .output()
            .unwrap();
        assert!(appended.status.success());
        assert_eq!(
            fs::read("tee-copy").unwrap(),
            [output.stdout, fs::read("a").unwrap()].concat()
        );
    }
    for exe in [bin.join("dd"), gnu.join("dd")] {
        let copied = cmd(&exe)
            .args(["if=a", "of=dd-copy", "bs=1", "seek=2", "status=none"])
            .output()
            .unwrap();
        assert!(
            copied.status.success(),
            "{exe:?}: {:?}",
            String::from_utf8_lossy(&copied.stderr)
        );
        assert_eq!(fs::read("dd-copy").unwrap(), b"\0\0data");
        fs::remove_file("dd-copy").unwrap();
    }
    for forbidden in ["of=a", "of=link", "of=/dev/full"] {
        let out = cmd(&bin.join("dd"))
            .args(["if=a", forbidden, "status=none"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{forbidden}");
        assert_eq!(fs::read("a").unwrap(), b"data");
    }
    let absolute = dir.join("a");
    std::os::unix::fs::symlink(&absolute, "escape-link").unwrap();
    for forbidden in [absolute.to_str().unwrap(), "escape-link"] {
        let line = format!("8d777f385d3dfec8815d20f7496026dc  {forbidden}\n");
        fs::write("manifest", line).unwrap();
        let result = cmd(&bin.join("md5sum"))
            .args(["-c", "manifest"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{forbidden}");
    }
    for name in ["arch", "groups", "whoami"] {
        compare(name, &[]);
    }
    compare("groups", &["nobody"]);
    compare("printenv", &["PATH"]);
    compare("printenv", &["-0", "LC_ALL", "missing-variable", "TZ"]);
    for args in [&["--set", "@0"][..], &["010100002000"]] {
        let out = cmd(&bin.join("date")).args(args).output().unwrap();
        assert!(!out.status.success() && !out.stderr.is_empty());
    }
    for exe in [bin.join("yes"), gnu.join("yes")] {
        let mut child = cmd(&exe)
            .args(["a", "b"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut bytes = [0; 8192];
        child.stdout.take().unwrap().read_exact(&mut bytes).unwrap();
        assert!(bytes.chunks_exact(4).all(|s| s == b"a b\n"));
        child.wait().unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
    println!(
        "{count} reference cases passed via both entry points, plus yes and read-only date checks"
    );
}
