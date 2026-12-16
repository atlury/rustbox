"""Macro evaluation, input locations, diversion and restore contracts."""
import re
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "m4::MacroValue": "Builtin1 Text1",
        "m4::Chunk": "named bytes pos is_file reader read_failed orig_file line pending_nl builtin_token",
        "m4::EvalParser": "named s i last_i depth warned_assign",
        "m4::EvalErr": ("Ok DivZero ModZero NegExp Syntax MissingRight UnknownInput ExcessInput "
                        "InvalidNumber InvalidOperator"),
        "m4::EvalTok": ("Eot Number1 BadNum BadOp Err LeftP RightP LNot Not Plus Minus Times Divide "
                        "Modulo Exponent LShift RShift Gt Gteq Ls Lseq Assign Eq NotEq And Xor Or LAnd LOr"),
    })
    names = ("entry emptyText debugMask debugChange chunkAt cursor advance initial currentFile "
             "currentLine define warnAt pattern sequence flushDebug setDebug pending debugMsg "
             "removeDiversion drain emit pushText pushFile popFinished nextByte startsAt consume quoted "
             "comment word ident collect subst intArg lex primary expression parse radix translit "
             "replace search hexFloat format warnSpec precision arity numeric decimal tempFile debug "
             "dump dumpEntry builtin moveDiv eat traceSlice location traceHeader traceText invoke stream "
             "wraps freeze appendPart record reload skipDirectives unsigned signed regexSyntax run "
             "invalidFlag").split()
    scope = ("advance_file_slice append_debug_location bad_argc_check change_debug_flags "
             "collect_args_stream debug_mask drain_m4_wraps dump_definitions eat_to_newline emit_debug "
             "eval_builtin expand_macro_invocation expand_replacement expand_translit_set "
             "format_hex_float_m4 format_m4 format_radix_i32 m4 mkstemp_m4 open_with_search parse_m4_i32 "
             "parse_m4_regex_syntax parse_numeric_arg parse_strict_dec_i32 process_stream "
             "push_trace_slice reload_frozen_state run_m4 scan_comment_stream scan_ident_into "
             "scan_quoted_stream subst_user_macro try_scan_word_regexp write_frozen_records").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn m4(" in p.read_text()]
    hits = certify(arch, out, files, "macros", "MacroStream", "MacroStreamConstants",
                   crates, 83, names, scope=scope)
    path, = files
    checks = {"chunkAt": "8192_usize", "appendPart": "8192_usize", "primary": "1024_usize",
              "invoke": "4096_usize", "stream": "65536_usize", "radix": "4096_u32",
              "cursor": "(*_3) = const true; _0 = const 0_usize", "invalidFlag": "_0 = const 0_u16"}
    pending = {s: n for (_, _, s), (_, n) in hits.items() if n in checks or n == "debugMask"}
    for _, sig, body in bodies(path.read_text()):
        if sig not in pending:
            continue
        name = pending.pop(sig)
        rows = graph(body).splitlines()
        if name == "debugMask":
            # Follow the flag byte switch to its value, including the verbose alias.
            flags = {int(k): int(re.search(r"const (\d+)_u16", rows[int(v)])[1])
                     for k,v in re.findall(r"(\d+): bb(\d+)", rows[8])}
            if flags != {**{b: 1 << i for i,b in enumerate(b"aeqtlfpicx")}, ord("V"): 1023}:
                raise ValueError("debug flags")
        elif not any(checks[name] in row for row in rows):
            raise ValueError(("M4 bound or error", name))
    if pending:
        raise ValueError("missing M4 checks")
    return hits
