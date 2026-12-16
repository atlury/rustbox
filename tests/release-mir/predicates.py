"""Directory predicates, argument batching, LOCATE02 and shell expressions."""
import re
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "ports::findutils::FollowMode": "Never CommandLine Always",
        "ports::findutils::CmpKind": "Lt Eq Gt",
        "ports::findutils::PermKind": "Exact AtLeast Any",
        "ports::findutils::TimeField": "Atime Ctime Mtime Btime",
        "ports::findutils::GlobKind": "Name Path LName",
        "ports::findutils::OutTarget": "Stdout Stderr File1",
        "ports::findutils::Input": "named reader buf pos end",
        "ports::findutils::LineState": "Space Norm Quote1 Backslash",
        "ports::findutils::XargsExcl": "MaxArgs MaxLines Replace",
        "ports::findutils::XargsRunner": "named trace interactive locale input max_procs running status",
        "ports::expr::Value": "Int1 Str1",
        "ports::test_applet::TestMode": "Test Lbracket",
    })
    names = ("rank join effects table names openFile flushFiles typeMask number size permission relative "
             "iso digits frac validate expression comma orExpr andExpr refStat unary relativePath "
             "dirname basename field findTime typeY render fmtFirst fmtSecond fmtThird listLine splitDir "
             "braces child batch glob diagnose ensure timeField evaluate walk find exclusive byte "
             "pushByte quoteError readLine delimited outcome reap finish submit xargs record locate "
             "locateFilter update arithmetic chars offset span substring require colon disjunction "
             "conjunction compare sum product matchExpr function atom expr beyond integer mtime "
             "unaryTest binaryTest two three term testAnd testOr mode").split()
    scope = ("ensure_stat eval_find_expr expr find_basename_f find_dirname_h find_relative_p findutils "
             "flush_exec_batch format_field format_find_time_char format_ls_line format_printf locate "
             "logical_char_len logical_cspn logical_substr match_glob offset_to_chars parse_and "
             "parse_comma parse_find_expr parse_frac_ns parse_id_table parse_iso_timestamp "
             "parse_num_pred parse_or parse_perm_pred parse_relative_ts parse_size_pred parse_type_mask "
             "parse_unary push_xargs_byte read_xargs_delim_token read_xargs_line_token record "
             "resolve_time_field resolve_type_y run_find_applet run_find_child run_mode run_xargs_applet "
             "set_xargs_excl split_execdir_path stat_for_pred stat_with_diag subst_braces test_applet "
             "unmatched_quote_err updatedb validate_printf_fmt walk_find").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn run_find_applet(" in p.read_text()]
    path, = files
    text = path.read_text()
    # stat has a target-specific Rust path and field order. Seven signatures
    # include the type. Check each layout's full operations separately.
    stat = [(crates[0], sig.replace("libc::x86_64::stat", "libc::aarch64::stat"), sig)
            for _, sig, _ in bodies(text) if "libc::x86_64::stat" in sig and
            sig[3:].split("(",1)[0] in scope]
    variants = ("openFile refStat unary typeY render listLine diagnose ensure timeField evaluate "
                "walk find locate update mtime unaryTest binaryTest").split()
    hits = certify(arch, out, files, "predicates", "Predicates", "PredicatesConstants",
                   crates, 103, names, variants, scope, stat)
    checks = {"size": ("u64", [512, 1 << 30, 1 << 20, 1024, 2, 1, 512]),
              "outcome": ("i32", [123, 124, 125, 127, 126]),
              "frac": ("i64", [0, 100000000, 10])}
    pending = {s: n for (_, _, s), (_, n) in hits.items() if n in checks}
    for _, sig, body in bodies(text):
        if sig in pending:
            kind, expected = checks[pending.pop(sig)]
            values = [int(n) for n in re.findall(r"\b(\d+)_"+kind, graph(body))]
            if values != expected:
                raise ValueError((sig, values))
    if pending:
        raise ValueError("missing predicate checks")
    return hits
