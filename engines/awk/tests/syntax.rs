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

#[test]
fn concatenation_and_assignable_operands() {
    let (_, Program::Rules(rules)) =
        parse_full(r#"BEGIN { print "L" ++n, "L" --n, "a" !0, a[i]++, ++$1^2 }"#).unwrap();
    let Some(Stmt::Block(stmts)) = &rules[0].action else {
        panic!()
    };
    let [Stmt::Print(args, None)] = stmts.as_slice() else {
        panic!()
    };
    assert!(matches!(&args[0], Expr::Concat(_, rhs) if matches!(**rhs, Expr::PreInc(_))));
    assert!(matches!(&args[1], Expr::Concat(_, rhs) if matches!(**rhs, Expr::PreDec(_))));
    assert!(matches!(&args[2], Expr::Concat(_, rhs) if matches!(**rhs, Expr::Not(_))));
    assert!(matches!(&args[3], Expr::PostInc(v) if matches!(**v, Expr::Index(..))));
    assert!(matches!(&args[4], Expr::Pow(lhs,_) if matches!(**lhs, Expr::PreInc(_))));
    for bad in [
        "1 = 2",
        "a = 1 b = 2",
        "++1",
        "f()--",
        "(x)++",
        "(x) = 1",
        "print 1 print 2",
        "while (1) { break continue }",
        "if (1) print 1 else print 2",
    ] {
        assert!(parse_full(&format!("BEGIN {{ {bad} }}")).is_err(), "{bad}");
    }
    for valid in [
        "if (x) print 1; else print 2",
        "if(x){print 1} print 2",
        "for (;;) if (x) break; print 2",
        "do i++; while(i<2); print i",
        "a=b=c=3",
    ] {
        parse_full(&format!("BEGIN {{ {valid} }}")).unwrap();
    }
}

#[test]
fn pipeline_getline_comparison_and_print_redirection() {
    let (_,Program::Rules(rules)) = parse_full(r#"BEGIN { while ("echo hi" | getline d > 0) print d; if ("cmd" | getline a[i] == 1) print a[i] | "cat" }"#).unwrap();
    let Some(Stmt::Block(stmts)) = &rules[0].action else {
        panic!()
    };
    let [
        Stmt::While(Expr::Gt(read, _), _),
        Stmt::If(Expr::Eq(indexed, _), output, None),
    ] = stmts.as_slice()
    else {
        panic!()
    };
    assert!(
        matches!(&**read, Expr::Call(s, args) if s=="getline" && matches!(&args[..], [Expr::Var(v),Expr::Call(p,_)] if v=="d" && p=="|"))
    );
    assert!(matches!(&**indexed, Expr::Call(_,args) if matches!(args[0], Expr::Index(..))));
    assert!(matches!(
        **output,
        Stmt::Print(_, Some(rustbox_awk_syntax::ast::Redir::Pipe(_)))
    ));
}

#[test]
fn concatenate_command_before_piping_and_add_to_read_status() {
    let (_, Program::Rules(rules)) =
        parse_full(r#"BEGIN { x = "printf " arg | getline row + 2 }"#).unwrap();
    let Some(Stmt::Block(body)) = &rules[0].action else {
        panic!()
    };
    let [Stmt::Expr(Expr::Assign(_, rhs))] = body.as_slice() else {
        panic!()
    };
    let Expr::Add(status, _) = &**rhs else {
        panic!()
    };
    assert!(
        matches!(&**status, Expr::Call(_, args) if matches!(&args[1],
        Expr::Call(pipe,cmd) if pipe=="|" && matches!(cmd[0], Expr::Concat(..))))
    );
}
