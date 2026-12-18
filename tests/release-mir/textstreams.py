"""Text filters, record boundaries, pagination and line breaks."""
import operator, re
from abi import graph
from graph_group import certify, check_layouts
from values import bodies


def cat_byte(blocks, tabs, byte):
    regs, out, pc = {"_1": int(tabs), "_2": byte}, bytearray(), 0
    for _ in blocks:
        for ins in blocks[pc].split("; "):
            if ins == "return;":
                return out
            if m := re.fullmatch(r"goto -> bb(\d+);", ins):
                pc = int(m[1])
            elif m := re.fullmatch(r"switchInt\(\w+ (_\d+)\) -> \[(\d+): bb(\d+), otherwise: bb(\d+)\];", ins):
                pc = int(m[3] if regs[m[1]] == int(m[2]) else m[4])
            elif m := re.fullmatch(r"(_\d+) = (\w+)\(\w+ (_\d+), const (\d+_u8|u8::MAX)\)", ins):
                op = dict(Add=operator.add, Sub=operator.sub, Ge=operator.ge, Lt=operator.lt)[m[2]]
                regs[m[1]] = op(regs[m[3]], 255 if m[4] == "u8::MAX" else int(m[4][:-3]))
            elif m := re.fullmatch(r'(_\d+) = const b"([^"]*)" as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\)', ins):
                regs[m[1]] = m[2].encode()
            elif m := re.fullmatch(r"_\d+ = alloc::vec::Vec::<u8>::(push|extend_from_slice)\(\w+ _3, "
                                   r"(?:move (_\d+)|const (\d+)_u8)\) -> \[return: bb(\d+), unwind unreachable\];", ins):
                (out.append if m[1] == "push" else out.extend)(regs[m[2]] if m[2] else int(m[3]))
                pc = int(m[4])
            else:
                raise ValueError(ins)
    raise ValueError("unexpected cycle in cat byte encoder")


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "cat::LineCounter": "named buf print_start digit_start digit_end",
        "pager::Document": "named input text ends carry col width eof",
        "cut::Cursor": "named position range emitted",
        "cut::Range": "named lo hi",
        "csplit::Suffix": "named left right flags width precision conv",
        "fmt::FmtOptions": "named crown tagged split_only prefix uniform width goal tabwidth",
        "pr::Record": "Line1 Break End",
        "ptx::Hit": "named file context key reference line",
        "ptx::Format": "Plain Roff Tex",
    })
    names = ("showByte nextPush catChunk cat fill search pattern pager showPage extend repeated decimalPoint "
             "quoteStyle partialChar stream readError yesNo locale tz walk sig mode select positions ranges "
             "delimiter cut matchDelim suffixParse digits filename patterns atIndex create write finish "
             "rest untilLine splitFile splitRun count limit front previous copyRange reverseLines back "
             "ends linebreak spacing breaks penalties matchPrefix indent nextLine paragraph tabs "
             "nextWord writeAll fmt emit formats odSize unsigned render block od rows delimiters paste "
             "nextPage width cell row header pages pr read unescape next step field output ptx positive "
             "order backward reverseRecords tac").split()
    scope = ("attr_walk_inner break_knuth_plass cat cat_show_byte char_width common compute_demerits "
             "csplit cut delimiters ends find_kp_breakpoints find_literal_backward fmt fmt_u64_stack "
             "formats incomplete_mb_tail inherited_locale inherited_tz locale_decimal_point od pager "
             "parasplit parse_sig_or_err paste pattern patterns positions pr prefix ptx ranges "
             "read_yesno resolve_creation_mode resolve_quoting_style reverse_records rows same_delimiter "
             "stream_mb_files stream_range suffix tac unescape").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn cat_show_byte(" in p.read_text()]
    hits = certify(arch, out, files, "textstreams", "TextStreams", "TextStreamsConstants",
                   crates, 69, names, ["walk"], scope)
    path, = files
    check_cat_bytes(path.read_text())
    return hits


def check_cat_bytes(text):
    blocks, = [graph(b).splitlines() for _, s, b in bodies(text) if s.startswith("fn cat_show_byte(")]
    # The caller handles line ends. Compare the encoder itself on its entire domain.
    for tabs in (False, True):
        for b in range(256):
            lo = b & 127
            body = bytes([lo]) if 32 <= lo < 127 or b == 9 and not tabs else bytes([94, lo ^ 64])
            want = (b"M-" if b >= 128 else b"") + body
            if cat_byte(blocks, tabs, b) != want:
                raise ValueError(("cat display", tabs, b))
