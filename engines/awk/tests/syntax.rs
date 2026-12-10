#![forbid(unsafe_code)]
use rustbox_awk_syntax::{
    ast::{Expr, Pattern, Program, Stmt},
    parse_full,
};

#[test]
fn control_flow_and_print_arguments() {
    let source = r#"
        BEGIN { print 1 }
        function emit(n)
        {
            if (n)
                while (n--)
                    printf("%d:%d", n,
                           2)
            else
                return 1
        }
        END { emit(3) }
    "#;
    let (funcs, Program::Rules(rules)) = parse_full(source).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].params, ["n"]);
    let Stmt::Block(body) = &*funcs[0].body else {
        panic!("function body")
    };
    let [Stmt::If(_, yes, Some(no))] = body.as_slice() else {
        panic!("if body")
    };
    let Stmt::While(_, statement) = &**yes else {
        panic!("while body")
    };
    let Stmt::Printf(args, None) = &**statement else {
        panic!("printf arguments")
    };
    assert!(matches!(args.as_slice(), [Expr::Str(_), Expr::Var(n), Expr::Num(2.0)] if n == "n"));
    assert!(matches!(&**no, Stmt::Return(Some(Expr::Num(1.0)))));
}

#[test]
fn scanner_preserves_regex_bytes_and_division() {
    for regex in [
        r"\/[^/]+$",
        "[]/]+",
        "[^]/]",
        "[[:alpha:]/]",
        "[[.x.]/]",
        r"[\]/]",
        "=a",
        "[}]",
    ] {
        let (_, Program::Rules(rules)) =
            parse_full(&format!("/{regex}/ {{ x /= 2; print x / 3 }}")).unwrap();
        assert!(matches!(&rules[0].pattern, Some(Pattern::Expr(Expr::Regex(p))) if p == regex));
        let Some(Stmt::Block(body)) = &rules[0].action else {
            panic!("action")
        };
        assert!(matches!(&body[0], Stmt::Expr(Expr::DivAssign(_, _))));
        assert!(
            matches!(&body[1], Stmt::Print(v,None) if matches!(v.as_slice(), [Expr::Div(_, _)]))
        );
    }
}

#[test]
fn rejects_truncated_syntax_and_unbounded_nesting() {
    for source in [
        "function f(x,) {}",
        "function f(x)\n",
        "BEGIN",
        "BEGIN {f(1,\n)}",
        "/[unterminated/",
        "function f() {",
        "BEGIN {print /a\\",
    ] {
        assert!(parse_full(source).is_err(), "{source}");
    }
    for statement in [
        format!("print {}1{}", "(".repeat(500), ")".repeat(500)),
        format!("print {}1", "!".repeat(5000)),
        format!("{} print 1", "if (1) ".repeat(500)),
        format!("print 1{}", "+1".repeat(5000)),
    ] {
        assert!(parse_full(&format!("BEGIN {{ {statement} }}")).is_err());
    }
}

#[test]
#[ignore = "set LINUX_SOURCE to a Linux 6.12 checkout"]
fn kernel_awk_sources() {
    let root = std::path::PathBuf::from(std::env::var_os("LINUX_SOURCE").expect("LINUX_SOURCE"));
    for path in [
        "arch/arm64/tools/gen-cpucaps.awk",
        "arch/arm64/tools/gen-sysreg.awk",
        "arch/x86/tools/gen-insn-attr-x86.awk",
        "arch/x86/tools/objdump_reformat.awk",
        "scripts/generate_builtin_ranges.awk",
        "scripts/verify_builtin_ranges.awk",
    ] {
        let source = std::fs::read_to_string(root.join(path)).unwrap();
        let expected_functions = source
            .lines()
            .filter(|line| line.starts_with("function "))
            .count();
        let (functions, Program::Rules(rules)) =
            parse_full(&source).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(functions.len(), expected_functions, "{path}");
        assert!(!rules.is_empty(), "{path}");
    }
}
