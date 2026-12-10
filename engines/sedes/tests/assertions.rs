//! Independent definitions of match spans for the newly accepted assertions.
#![forbid(unsafe_code)]
use rustbox_sedes::{
    parse::parse,
    regex::{Mode, Occ, Regex, Regs},
    script::{Opts, Parser},
};

#[test]
fn assertions_agree_at_every_offset() {
    let cases = [
        (r"\`b", true),
        (r"b\'", true),
        ("(^b){1,2}", false),
        (r" *\B", false),
        ("a$.", false),
        ("((a*|b)*)*", false),
    ];
    for (case, (expression, multi)) in cases.into_iter().enumerate() {
        let p = parse(expression.as_bytes(), true, false, multi).unwrap();
        let mut re = Regex::new(p, multi, false);
        let mut occ = Occ::new();
        let mut regs = Regs::new();
        for length in 0..=4 {
            for mut bits in 0..4usize.pow(length) {
                let text: Vec<_> = (0..length)
                    .map(|_| {
                        let b = b"ab \n"[bits % 4];
                        bits /= 4;
                        b
                    })
                    .collect();
                occ.changed();
                for from in 0..=text.len() {
                    let expected = (from..=text.len()).find_map(|i| {
                        let word =
                            |k: usize| text.get(k).is_some_and(|b| b.is_ascii_alphanumeric());
                        let border = |k: usize| (k > 0 && word(k - 1)) != word(k);
                        let end = match case {
                            0 if i == 0 && text.first() == Some(&b'b') => 1,
                            1 if text.get(i) == Some(&b'b') && i + 1 == text.len() => i + 1,
                            2 if i == 0 && text.first() == Some(&b'b') => 1,
                            3 => {
                                let spaces = text[i..].iter().take_while(|&&b| b == b' ').count();
                                (i..=i + spaces).rev().find(|&k| !border(k))?
                            }
                            5 => {
                                i + text[i..]
                                    .iter()
                                    .take_while(|&&b| matches!(b, b'a' | b'b'))
                                    .count()
                            }
                            _ => return None,
                        };
                        Some((i as isize, end as isize))
                    });
                    let matched = re.exec(&text, from, Mode::Span, &mut regs, &mut occ);
                    assert_eq!(
                        matched.then(|| regs[0]),
                        expected,
                        "{expression} {text:?} {from}"
                    );
                    assert_eq!(
                        re.exec(&text, from, Mode::Bool, &mut regs, &mut occ),
                        expected.is_some()
                    );
                }
            }
        }
    }
}

#[test]
fn corrected_capture_profiles_compile() {
    for (expression, replacement) in [
        (r"(a*|b)*(c)\2", r"[\1\2]"),
        (r"(a*)*(b)\2", r"[\1\2]"),
        (r"(a?)*\1", r"[\1]"),
        (r"(.*)*\1", r"[\1]"),
        (r"(b(a*)*)*", r"[\1\2]"),
        (r"((a*)\2b)*\2", r"[\1\2]"),
        (r"()(\1\1)+", r"[\1\2]"),
        (r"((x*)|a)*", r"[\1\2]"),
    ] {
        let mut parser = Parser::new(Opts {
            ere: true,
            null_data: false,
        });
        let script = format!("s/{expression}/{replacement}/").into_bytes();
        let quiet = match parser.parse_all(&[script]) {
            Ok(quiet) => quiet,
            Err(_) => panic!("{expression} did not parse"),
        };
        assert!(parser.finish(quiet).is_ok(), "{expression} did not finish");
    }
}

fn captures(expression: &str, text: &[u8]) -> Option<Vec<(isize, isize)>> {
    let parsed = parse(expression.as_bytes(), true, false, false).unwrap();
    let mut regex = Regex::new(parsed, false, false);
    let mut registers = Regs::new();
    regex
        .exec(text, 0, Mode::Caps, &mut registers, &mut Occ::new())
        .then_some(registers)
}

#[test]
fn corrected_capture_register_transitions() {
    let cases = [
        (
            r"(a*|b)*(c)\2",
            b"bcc".as_slice(),
            vec![(0, 3), (0, 1), (1, 2)],
        ),
        (
            r"(a*)*(b)\2",
            b"bb".as_slice(),
            vec![(0, 2), (0, 0), (0, 1)],
        ),
        (r"(a?)*\1", b"ab".as_slice(), vec![(0, 1), (1, 1)]),
        (r"(.*)*\1", b"ab".as_slice(), vec![(0, 2), (2, 2)]),
        (r"(b(a*)*)*", b"bb".as_slice(), vec![(0, 2), (1, 2), (2, 2)]),
        (
            r"((a*)\2b)*\2",
            b"ab".as_slice(),
            vec![(1, 2), (1, 2), (1, 1)],
        ),
        (r"()(\1\1)+", b"".as_slice(), vec![(0, 0), (0, 0), (0, 0)]),
        (
            r"((x*)|a)*",
            b"a".as_slice(),
            vec![(0, 1), (0, 1), (-1, -1)],
        ),
        (r"(()b)?\2", b"xb".as_slice(), vec![(1, 2), (1, 2), (1, 1)]),
        (r"^(a)*\1", b"aa".as_slice(), vec![(0, 2), (0, 1)]),
        (r"(a){2}\1", b"aaa".as_slice(), vec![(0, 3), (1, 2)]),
        (r".$|(a)", b"ca".as_slice(), vec![(1, 2), (-1, -1)]),
    ];
    for (expression, text, expected) in cases {
        assert_eq!(captures(expression, text), Some(expected), "{expression}");
    }
}
