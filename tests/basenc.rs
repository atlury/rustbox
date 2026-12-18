//! Exercise the installed encoding group against native GNU Coreutils 9.12.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
};
fn run(bin: &Path, group: bool, args: &[&str], input: &[u8]) -> (i32, Vec<u8>) {
    let mut cmd = Command::new(bin.join(if group { "rustbox-encode" } else { "basenc" }));
    if group {
        cmd.arg("basenc");
    }
    let mut child = cmd
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut fd = child.stdin.take().unwrap();
    let result = thread::scope(|s| {
        s.spawn(move || {
            if let Err(e) = fd.write_all(input) {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
            }
        });
        child.wait_with_output().unwrap()
    });
    (result.status.code().unwrap(), result.stdout)
}
const ENCODINGS: [&str; 9] = [
    "--base64",
    "--base64url",
    "--base32",
    "--base32hex",
    "--base16",
    "--base2msbf",
    "--base2lsbf",
    "--z85",
    "--base58",
];
// Keep GNU's error status. Complete streaming groups have already been
// delivered when a later partial Z85 group or a foreign URL byte is rejected.
// Compute those bytes independently with GNU on the complete prefix.
fn expected(gnu: &Path, opts: &[&str], input: &[u8]) -> (i32, Vec<u8>) {
    let result = run(gnu, false, opts, input);
    if opts == ["--z85", "-w7"] && input.len() % 4 != 0 {
        assert_eq!(result.0, 1);
        let (rc, mut bytes) = run(gnu, false, opts, &input[..input.len() / 4 * 4]);
        assert_eq!(rc, 0);
        if !bytes.is_empty() {
            assert_eq!(bytes.pop(), Some(b'\n')); // no successful EOF newline
        }
        return (1, bytes);
    }
    if opts == ["--base64url", "-d"]
        && let Some(i) = input.iter().position(|&b| matches!(b, b'+' | b'/'))
    {
        assert_eq!(result.0, 1);
        let mut prefix = input[..i].to_vec();
        prefix.retain(|&b| b != b'\n');
        prefix.truncate(prefix.len() / 4 * 4);
        return (1, run(gnu, false, opts, &prefix).1);
    }
    // GNU 9.12 interprets W..Z as standard Base32 digits even for
    // Base32hex. Use an unambiguous non-digit at each such position.
    if opts == ["--base32hex", "-d"] && input.iter().any(|b| matches!(b, b'W'..=b'Z')) {
        let mut invalid = input.to_vec();
        for b in &mut invalid {
            if matches!(*b, b'W'..=b'Z') {
                *b = b'!';
            }
        }
        let expected = run(gnu, false, opts, &invalid);
        assert_eq!(expected.0, 1);
        return expected;
    }
    // NUL is outside the Z85 alphabet. Keep GNU's checks on the
    // remaining stream, including overflow and incomplete groups.
    if opts == ["--z85", "-di"] && input.contains(&0) {
        let filtered: Vec<_> = input.iter().copied().filter(|&b| b != 0).collect();
        return run(gnu, false, opts, &filtered);
    }
    result
}
fn seed_case(bin: &Path, gnu: &Path, seed: &[u8]) {
    let Some((&selector, input)) = seed.split_first() else {
        return;
    };
    let enc = ENCODINGS[usize::from(selector) % ENCODINGS.len()];
    let mode = if selector & 0x40 != 0 { "-di" } else { "-d" };
    let opts = if selector & 0x80 == 0 {
        vec![enc, mode]
    } else {
        vec![enc, "-w7"]
    };
    assert_eq!(
        run(bin, false, &opts, input),
        expected(gnu, &opts, input),
        "{opts:?} {input:?}"
    );
}
// An interactive writer can submit one quantum and wait for its result.
fn pipe_response(bin: &Path, name: &str, opts: &[&str], input: &[u8], expected: &[u8]) {
    let mut child = Command::new(bin.join(name))
        .args(opts)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let len = expected.len();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::scope(|s| {
        s.spawn(move || {
            let mut bytes = vec![0; len];
            let result = stdout.read_exact(&mut bytes).map(|()| bytes);
            let _ = tx.send(result);
        });
        for &b in input {
            stdin.write_all(&[b]).unwrap();
        }
        let out = rx.recv_timeout(std::time::Duration::from_secs(3));
        drop(stdin);
        assert!(child.wait().unwrap().success());
        assert_eq!(out.expect("encoder waited for EOF").unwrap(), expected);
    });
}
fn main() {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|p| fs::canonicalize(p).unwrap())
        .collect();
    if let [bin, gnu, file] = args.as_slice() {
        seed_case(bin, gnu, &fs::read(file).unwrap());
        return;
    }
    let [bin, gnu] = args.as_slice() else {
        panic!("expected installed and GNU bin directories")
    };
    let version = run(gnu, false, &["--version"], b"");
    assert!(version.1.starts_with(b"basenc (GNU coreutils) 9.12"));
    let mut count = 0;
    let mut check = |opts: &[&str], input: &[u8]| {
        let expected = expected(gnu, opts, input);
        for group in [false, true] {
            let actual = run(bin, group, opts, input);
            assert!(
                actual == expected,
                "args={opts:?} input length {} prefix {:?}, expected rc {} len {} prefix {:?}, got rc {} len {} prefix {:?}",
                input.len(),
                &input[..input.len().min(16)],
                expected.0,
                expected.1.len(),
                &expected.1[..expected.1.len().min(16)],
                actual.0,
                actual.1.len(),
                &actual.1[..actual.1.len().min(16)]
            );
            count += 1;
        }
        expected
    };
    let long: Vec<u8> = (0..30728).map(|i| (i * 107 + i / 113) as u8).collect();
    for enc in ENCODINGS {
        for len in [0, 1, 2, 3, 4, 5, 8, 17, 79, 256] {
            let source = &long[..len];
            let encoded = check(&[enc, "-w7"], source);
            if encoded.0 == 0 {
                let decoded = check(&["-d", enc], &encoded.1);
                assert_eq!(decoded.1, source);
                let mut noisy = encoded.1;
                noisy.insert(0, 0xff);
                assert_eq!(check(&[enc, "-di"], &noisy).1, source);
            }
        }
        if enc != "--base58" {
            let (_, encoded) = check(&[enc, "-w0"], &long);
            assert_eq!(check(&[enc, "-d"], &encoded).1, long);
        } else {
            let zero = vec![0; 32768];
            let (_, encoded) = check(&[enc], &zero);
            assert_eq!(check(&[enc, "-d"], &encoded).1, zero);
        }
        for malformed in [
            b"AB*C".as_slice(),
            b"0\n",
            b"===",
            b"AA=",
            b"HelloWorld~",
            b"#####",
            b"AB\0C",
            b"A",
            b"123456789",
        ] {
            check(&[enc, "-d"], malformed);
        }
    }
    for opts in [
        vec![],
        vec!["--base"],
        vec!["--base64", "--base16"],
        vec!["--z85", "--base58"],
        vec!["--base2m"],
        vec!["--base16", "--wrap=-1"],
    ] {
        check(&opts, b"1234");
    }
    check(&["--base64url", "-d"], b"-___+");
    check(&["--base64url", "-d"], b"-___/");
    assert_eq!(check(&["--base32hex", "-d"], b"WWWWWWWW"), (1, vec![]));
    assert_eq!(check(&["--base32hex", "-d"], b"W0======"), (1, vec![]));
    assert_eq!(check(&["--z85", "-di"], b"He\0llo"), (0, vec![0x86, 0x4f, 0xd2, 0x6f]));
    assert_eq!(check(&["--z85", "-di"], b"He\0ll").0, 1);
    let scratch = env::temp_dir().join(format!("rb-basenc-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let input = scratch.join("input");
    fs::write(&input, &long[..256]).unwrap();
    check(&["--base16", input.to_str().unwrap()], b"");
    check(
        &["--base16", scratch.join("missing").to_str().unwrap()],
        b"",
    );
    check(&["--base16", "-", "-"], b"");
    fs::remove_file(input).unwrap();
    fs::remove_dir(scratch).unwrap();
    pipe_response(bin, "base32", &["-w0"], b"abcde", b"MFRGGZDF");
    pipe_response(bin, "base64", &["-w0"], b"abc", b"YWJj");
    pipe_response(
        bin,
        "basenc",
        &["--z85", "-w0"],
        &[0x86, 0x4f, 0xd2, 0x6f],
        b"Hello",
    );
    pipe_response(
        bin,
        "basenc",
        &["--base64url", "-d"],
        b"-___",
        &[0xfb, 0xff, 0xff],
    );
    let mut rng = 143u32;
    let alphabet = b"0123456789ABCFWXYZafyz=-_/+!\x00\n";
    for tag in 0..=255 {
        let mut seed = vec![tag];
        for _ in 0..(1 + tag % 20) {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            seed.push(alphabet[(rng >> 16) as usize % alphabet.len()]);
        }
        seed_case(bin, gnu, &seed);
    }
    println!("{count} installed basenc comparisons and 256 generated cases passed");
}
