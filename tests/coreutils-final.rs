//! Compare the installed Coreutils applets with GNU 9.12. Run on Linux.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::Write,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn run(
    bin: &Path,
    group: Option<&str>,
    tool: &str,
    args: &[&str],
    cwd: &Path,
    input: &[u8],
) -> Output {
    let mut c = Command::new(bin.join(group.unwrap_or(tool)));
    if group.is_some() {
        c.arg(tool);
    }
    let mut child = c
        .args(args)
        .current_dir(cwd)
        .env("LC_ALL", "C")
        .env("TZ", "UTC0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        child.stdin.take().unwrap().write_all(input).unwrap();
    } else {
        drop(child.stdin.take());
    }
    child.wait_with_output().unwrap()
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let bin = fs::canonicalize(&args[0]).unwrap();
    let reference = fs::canonicalize(&args[1]).unwrap();
    let tmp = Scratch(env::temp_dir().join(format!("rb-final-{}", std::process::id())));
    fs::create_dir(&tmp.0).unwrap();
    let mut count = 0;
    let mut failures = 0;
    for route in [false, true] {
        let group = |s| route.then_some(s);
        let text = b"R1 one two words.  Alpha Alpha?\nref2 Three & four!   End.\nlast 12\n";
        for (name, bytes) in [
            ("a", text.as_slice()),
            ("b", b"alpha\nbeta\n"),
            ("ignore", b"one\ntwo\n"),
            ("only", b"four\nEnd\n"),
            ("breaks", b" .!?\t\n"),
        ] {
            fs::write(tmp.0.join(name), bytes).unwrap();
        }
        for (tool, cases) in [
            (
                "pr",
                vec![
                    vec![],
                    vec!["-t"],
                    vec!["-2", "-t"],
                    vec!["-3", "-a", "-t"],
                    vec!["-2", "-s:", "-t"],
                    vec!["-2", "-J", "-S::", "-t"],
                    vec!["-t", "-W4"],
                    vec!["-t", "-n:3", "-N14"],
                    vec!["-t", "-c", "-e4"],
                    vec!["-t", "-v", "-i4"],
                    vec!["-d", "-l12", "-h", "TITLE"],
                    vec!["-t", "-o2", "-d"],
                    vec!["-F", "-l13"],
                    vec!["+2:3", "-l2", "-n"],
                    vec!["-T"],
                    vec!["-m", "-t", "a", "b"],
                    vec!["-m", "-J", "-S::", "-t", "a", "b"],
                    vec!["-tm", "-n:3", "a", "b"],
                    vec!["-t", "-W0"],
                    vec!["-t", "missing", "b"],
                    vec!["-t", "-n:3", "-N-1"],
                    vec!["-t", "-e:3", "-i_4"],
                    vec!["-t", "-W9", "-v"],
                    vec!["-F", "-o3", "-l12", "a"],
                ],
            ),
            (
                "ptx",
                vec![
                    vec![],
                    vec!["-O"],
                    vec!["-T"],
                    vec!["-A"],
                    vec!["-AR"],
                    vec!["-r"],
                    vec!["-rR"],
                    vec!["-f"],
                    vec!["-w24", "-g2", "-F..."],
                    vec!["-M", "index", "-O"],
                    vec!["-S", "\\n"],
                    vec!["-W", "[a-zA-Z0-9]+"],
                    vec!["-b", "breaks"],
                    vec!["-i", "ignore"],
                    vec!["-o", "only"],
                    vec!["--format=tex", "-r"],
                    vec!["-S", "\\x00a", "-O"],
                    vec!["-f", "-W", "[a-z]+"],
                    vec!["-GA"],
                    vec!["-A", "a", "b"],
                    vec!["-G", "a", "index"],
                ],
            ),
        ] {
            for mut args in cases {
                if tool == "pr" {
                    args.insert(0, "-DDATE");
                }
                let stdin = if tool == "pr" {
                    b"One two words\na\tb\n\x0cThree\x01\n\nlast ".as_slice()
                } else {
                    text.as_slice()
                };
                let sample = |p: &Path, g| {
                    let _ = fs::remove_file(tmp.0.join("index"));
                    let o = run(p, g, tool, &args, &tmp.0, stdin);
                    (
                        o.status.code(),
                        o.stdout,
                        fs::read(tmp.0.join("index")).ok(),
                    )
                };
                let rb = sample(&bin, group("rustbox-text"));
                let oracle = sample(&reference, None);
                if rb != oracle {
                    failures += 1;
                    eprintln!(
                        "{tool} {args:?}: rb={:?} {:?}, gnu={:?} {:?}",
                        rb.0,
                        String::from_utf8_lossy(&rb.1),
                        oracle.0,
                        String::from_utf8_lossy(&oracle.1)
                    );
                }
                count += 1;
            }
        }
        for fifo in ["ignore.pipe", "input.pipe"] {
            assert!(
                Command::new("mkfifo")
                    .current_dir(&tmp.0)
                    .arg(fifo)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let dir = tmp.0.clone();
        let writer = std::thread::spawn(move || {
            let mut first = fs::OpenOptions::new()
                .write(true)
                .open(dir.join("ignore.pipe"))
                .unwrap();
            first.write_all(&b"skip\n".repeat(65536)).unwrap();
            drop(first);
            fs::OpenOptions::new()
                .write(true)
                .open(dir.join("input.pipe"))
                .unwrap()
                .write_all(b"skip keep\n")
                .unwrap();
        });
        let mut cmd = Command::new("timeout");
        cmd.current_dir(&tmp.0)
            .arg("10")
            .arg(bin.join(group("rustbox-text").unwrap_or("ptx")));
        if route {
            cmd.arg("ptx");
        }
        let result = cmd
            .args(["-G", "-i", "ignore.pipe", "input.pipe", "fifo.index"])
            .output()
            .unwrap();
        assert!(result.status.success(), "ordered FIFO inputs: {:?}", result);
        writer.join().unwrap();
        assert_eq!(
            fs::read(tmp.0.join("fifo.index")).unwrap(),
            b".xx \"\" \"skip\" \"keep\" \"\"\n"
        );
        for fifo in ["ignore.pipe", "input.pipe", "fifo.index"] {
            fs::remove_file(tmp.0.join(fifo)).unwrap();
        }
        let mut seed = 7331u32;
        for i in 0..32 {
            let mut data = Vec::new();
            for _ in 0..i + 1 {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                data.extend_from_slice(
                    [
                        b" ".as_slice(),
                        b"Alpha",
                        b"?",
                        b"  ",
                        b"beta",
                        b"\n",
                        b"123",
                        b"Gamma",
                        b".",
                        b"\t",
                    ][(seed >> 16) as usize % 10],
                );
            }
            for (tool, opts) in [
                ("pr", ["-t", "-2", "-S::"].as_slice()),
                ("ptx", ["-f", "-A"].as_slice()),
            ] {
                let rb = run(&bin, group("rustbox-text"), tool, opts, &tmp.0, &data);
                let gnu = run(&reference, None, tool, opts, &tmp.0, &data);
                if rb.status.code() != gnu.status.code() || rb.stdout != gnu.stdout {
                    failures += 1;
                    eprintln!(
                        "{tool} seed case {i}: {:?}\nrb {:?}\ngnu {:?}",
                        String::from_utf8_lossy(&data),
                        String::from_utf8_lossy(&rb.stdout),
                        String::from_utf8_lossy(&gnu.stdout)
                    );
                }
                count += 1;
            }
        }
        for args in [
            vec!["-n0", "-z", "-x", "target"],
            vec!["-n0", "-z", "target"],
            vec!["-n1", "--random-source=rng", "-x", "target"],
            vec!["-n3", "--random-source=/dev/zero", "-s10", "target"],
            vec!["--remove=unlink", "-n0", "target"],
            vec!["-uz", "-n0", "target"],
            vec!["--remove=wipe", "-n0", "target"],
            vec!["-n1", "--random-source=empty", "-x", "target"],
            vec!["-n0", "missing", "target"],
        ] {
            let sample = |root: &Path, g, sub: &str| {
                let d = tmp.0.join(sub);
                fs::create_dir(&d).unwrap();
                fs::write(d.join("target"), b"1234567").unwrap();
                fs::write(
                    d.join("rng"),
                    (0..=255).cycle().take(16384).collect::<Vec<u8>>(),
                )
                .unwrap();
                fs::write(d.join("empty"), b"").unwrap();
                let r = run(root, g, "shred", &args, &d, &[]);
                let contents = fs::read(d.join("target")).ok();
                let n = fs::read_dir(&d).unwrap().count();
                fs::remove_dir_all(&d).unwrap();
                (r.status.code(), contents, n)
            };
            assert_eq!(
                sample(&bin, group("rustbox-fs"), "rb"),
                sample(&reference, None, "gnu"),
                "shred {args:?}"
            );
            count += 1;
        }
        fs::write(tmp.0.join("inode"), b"abcdef").unwrap();
        fs::hard_link(tmp.0.join("inode"), tmp.0.join("second")).unwrap();
        assert!(
            run(
                &bin,
                group("rustbox-fs"),
                "shred",
                &["-n0", "-zxu", "inode"],
                &tmp.0,
                &[]
            )
            .status
            .success()
        );
        assert!(fs::read(tmp.0.join("second")).unwrap().is_empty());
        fs::remove_file(tmp.0.join("second")).unwrap();
        fs::write(tmp.0.join("original"), b"untouched").unwrap();
        symlink("original", tmp.0.join("alias")).unwrap();
        assert!(
            !run(
                &bin,
                group("rustbox-fs"),
                "shred",
                &["-uz", "alias"],
                &tmp.0,
                &[]
            )
            .status
            .success()
        );
        assert_eq!(fs::read(tmp.0.join("original")).unwrap(), b"untouched");
        fs::remove_file(tmp.0.join("alias")).unwrap();
        for setting in ["-g", "-a", "", "size", "speed", "invalid"] {
            let sample = |p: &Path, g| {
                let line = if g {
                    r#""$RB_DIR/rustbox-env" stty"#
                } else {
                    r#""$RB_DIR/stty""#
                };
                let cmd = format!("set -e; stty sane; stty rows 31 cols 90; {line} {setting}");
                let output = Command::new("script")
                    .env("RB_DIR", p)
                    .env("REFERENCE", &reference)
                    .env("LC_ALL", "C")
                    .env("COLUMNS", "80")
                    .args(["-qec", &cmd, "/dev/null"])
                    .output()
                    .unwrap();
                (
                    output.status.code(),
                    if setting == "invalid" {
                        vec![]
                    } else {
                        output.stdout
                    },
                )
            };
            assert_eq!(
                sample(&bin, route),
                sample(&reference, false),
                "stty {setting}"
            );
            count += 1;
        }
        for op in [
            "-echo",
            "raw",
            "min 2 time 3",
            "intr '^]'",
            "rows 19 cols 46",
            "9600",
            "sane",
            "-icanon echoctl",
            "intr x eol x raw sane",
            "-F \"$(tty)\" -echo",
            "ispeed 9600 ospeed 19200 speed",
        ] {
            let sample = |p: &Path, g| {
                let t = if g {
                    r#""$RB_DIR/rustbox-env" stty"#
                } else {
                    r#""$RB_DIR/stty""#
                };
                let cmd = format!(
                    "set -e; stty sane; {t} {op}; \"$REFERENCE/stty\" -g; \"$REFERENCE/stty\" size"
                );
                let o = Command::new("script")
                    .env("RB_DIR", p)
                    .env("REFERENCE", &reference)
                    .env("LC_ALL", "C")
                    .args(["-qec", &cmd, "/dev/null"])
                    .output()
                    .unwrap();
                (o.status.code(), o.stdout)
            };
            assert_eq!(
                sample(&bin, route),
                sample(&reference, false),
                "stty state after {op}"
            );
            count += 1;
        }
    }
    assert_eq!(failures, 0);
    println!("{count} GNU comparisons passed, plus shred symlink checks");
}
