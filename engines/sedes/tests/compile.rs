#![forbid(unsafe_code)]

use rustbox_sedes::{
    nfa::{Nfa, St},
    parse::{parse, set_has},
};

#[test]
fn byte_classes_preserve_every_input_byte() {
    let parsed = parse(br"[[:digit:]]", false, false, false).unwrap();
    let nfa = Nfa::new(&parsed.ast, parsed.nsub, false, false);
    let St::Byte(set, next) = nfa.st[nfa.start as usize] else {
        panic!("expected a byte transition");
    };
    assert!(matches!(nfa.st[next as usize], St::Match));
    for byte in 0..=u8::MAX {
        let class = nfa.cls[byte as usize] as usize;
        for value in [byte, nfa.rep[class]] {
            assert_eq!(
                set_has(&nfa.sets[set as usize], value),
                byte.is_ascii_digit()
            );
        }
    }
}

#[test]
fn basic_and_extended_groups_compile_the_first_backreference() {
    for (expr, extended) in [
        (br"\(a\)\1".as_slice(), false),
        (br"(a)\1".as_slice(), true),
    ] {
        let parsed = parse(expr, extended, false, false).unwrap();
        assert_eq!(parsed.nsub, 1);
        assert!(parsed.has_backref);
        let nfa = Nfa::new(&parsed.ast, parsed.nsub, false, false);
        assert!(nfa
            .st
            .iter()
            .any(|state| matches!(state, St::Backref(0, _))));
    }
    assert!(parse(br"\(a", false, false, false).is_err());
    assert!(parse(br"[", true, false, false).is_err());
}

#[test]
fn parser_bounds_nested_groups_and_expanded_intervals() {
    let nested = format!("{}a{}", "(".repeat(65), ")".repeat(65));
    for expr in [nested.as_bytes(), b"a{2000}"] {
        assert!(parse(expr, true, false, false)
            .err()
            .unwrap()
            .starts_with("refused:"));
    }
}
