//! AFL++ input file. Compare the port's match span with GNU sed on a bounded ERE subset.
#![forbid(unsafe_code)]
use rustbox_sedes::{
    parse::parse,
    regex::{Mode, Occ, Regex, Regs},
};
use std::{
    env, fs,
    io::Write,
    process::{Command, Stdio},
};

fn main() {
    let seed = fs::read(env::args_os().nth(1).expect("input file")).unwrap();
    let Some((&flags, bytes)) = seed.split_first() else {
        return;
    };
    let count = usize::from(flags % 9).min(bytes.len());
    let mut pattern = String::new();
    for &b in &bytes[..count] {
        pattern.push_str(["a", "b", ".", "[ab]", "(ab|b)", "[[:digit:]]"][(b as usize / 4) % 6]);
        pattern.push_str(["", "+", "?", "*"][b as usize % 4]);
    }
    if pattern.is_empty() {
        pattern.push('b');
    }
    if flags & 64 != 0 {
        pattern.insert(0, '^');
    }
    if flags & 128 != 0 {
        pattern.push('$');
    }
    let input: Vec<_> = bytes[count..]
        .iter()
        .take(128)
        .map(|b| b"ab1 _"[*b as usize % 5])
        .collect();
    let parsed = parse(pattern.as_bytes(), true, false, false).unwrap();
    let mut re = Regex::new(parsed, false, false);
    let mut regs = Regs::new();
    let matched = re.exec(&input, 0, Mode::Span, &mut regs, &mut Occ::new());
    let mut expected = input.clone();
    if matched {
        let (a, b) = regs[0];
        expected.splice(a as usize..b as usize, [b'!']);
    }
    expected.push(b'\n');
    let mut child = Command::new("/usr/bin/sed")
        .env("LC_ALL", "C")
        .args(["-E", &format!("s/{pattern}/!/")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&input).unwrap();
    stdin.write_all(b"\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, expected, "{pattern} on {input:?}");
}
