"""I/O loops over finite prefixes of OS replies, including errors and EOF.
Trust validated MIR, core Result/indexing/Vec operations and returning calls.
Assume Linux count bounds, stable thread errno between consecutive samples,
and successful allocation. No eventual progress assumption for EINTR.
"""
import re
from json import dumps

from fs_ops import call, result
from sys_calls import check
from values import bodies, check_lean, here, instructions

slice_u8 = "core::slice::<impl [u8]>"
range_op = "core::ops::RangeFrom<usize>"
ret = ["return;"]
fd = "(_1: &File, _2: &[u8])"
unit = result + "<(), io::Error>"
header = [
    ["goto -> bb1;"],
    ["_4 = copy _2;", call(f"_3 = {slice_u8}::is_empty(move _4)", 2)],
    ["switchInt(move _3) -> [0: bb4, otherwise: bb3];"]
]


def advance(begin, reg, target):
    return [f"_{reg+1} = core::ops::RangeFrom::<usize> {{ start: {begin} }};",
            call(f"_{reg} = <[u8] as Index<{range_op}>>::index(move _2, move _{reg+1})", target)]


def sys_write(g):
    retry, = re.findall(r"\[(\d+): bb10,", g[9][0])
    zero, = re.findall(r"const (\d+)_i32;", g[15][0])
    check(g == header + [
        ["_0 = const Result::<(), i32>::Ok(());", "goto -> bb19;"],
        ["_8 = copy _2;", call(f"_7 = {slice_u8}::as_ptr(move _8)", 5)],
        [call("_6 = core::ptr::const_ptr::<impl *const u8>::cast::<c_void>(move _7)", 6)],
        ["_10 = copy _2;", "_9 = PtrMetadata(copy _10);", call("_5 = libc::write(copy _1, move _6, move _9)", 7)],
        ["_11 = Lt(copy _5, const 0_isize);", "switchInt(move _11) -> [0: bb12, otherwise: bb8];"],
        [call("_12 = errno()", 9)],
        [f"switchInt(copy _12) -> [{retry}: bb10, otherwise: bb11];"],
        ["goto -> bb1;"], ["goto -> bb12;"],
        ["_13 = Le(copy _5, const 0_isize);", "switchInt(move _13) -> [0: bb14, otherwise: bb13];"],
        ["switchInt(copy _5) -> [0: bb15, otherwise: bb16];"],
        ["_17 = copy _5 as usize (IntToInt);", *advance("move _17", 15, 18)],
        [f"_14 = const {zero}_i32;", "goto -> bb17;"], [call("_14 = errno()", 17)],
        ["_0 = Result::<(), i32>::Err(move _14);", "goto -> bb19;"],
        ["_2 = copy _15;", "goto -> bb1;"], ret
    ], "sys write_all")
    return retry, f"(.os {zero})"


def init_write(g, text):
    promoted, = re.findall(r"^const io::<impl at [^>]+>::write_all::promoted\[0\]: &io::ErrorKind = \{\n(.*?)^}", text, re.M | re.S)
    check(instructions(promoted) == [["_1 = io::ErrorKind::Interrupted;", "_0 = &_1;", "return;"]], promoted)
    msg, = re.findall(r'const "([a-z ]+)"', g[10][0])
    check(g == header + [
        [f"_0 = {result}::<(), io::Error>::Ok(const ());", "goto -> bb19;"],
        ["_6 = copy _2;", call("_5 = File::write(copy _1, move _6)", 5)],
        ["_7 = discriminant(_5);", "switchInt(move _7) -> [0: bb7, 1: bb8, otherwise: bb6];"],
        ["unreachable;"], ["switchInt(copy ((_5 as Ok).0: usize)) -> [0: bb10, otherwise: bb9];"],
        ["_13 = &((_5 as Err).0: io::Error);", call("_16 = io::Error::kind(move _13)", 13)],
        ["_9 = copy ((_5 as Ok).0: usize);", *advance("copy _9", 10, 12)],
        [call(f'_8 = io::Error::other::<&str>(const "{msg}")', 11)],
        [f"_0 = {result}::<(), io::Error>::Err(move _8);", "goto -> bb18;"],
        ["_2 = copy _10;", "goto -> bb1;"],
        ["_15 = &_16;", call("_14 = <io::ErrorKind as PartialEq>::eq(move _15, const io::File::write_all::promoted[0])", 14)],
        ["switchInt(move _14) -> [0: bb16, otherwise: bb15];"],
        ["_12 = move ((_5 as Err).0: io::Error);", call("drop(_12)", 17)],
        ["_17 = move ((_5 as Err).0: io::Error);", f"_0 = {result}::<(), io::Error>::Err(copy _17);", "goto -> bb18;"],
        ["goto -> bb1;"], ["goto -> bb19;"], ret
    ], "init write_all")
    # io::Error::kind's Interrupted branch is bound in fs_ops.
    return "4", f"(.other {dumps(msg)})"


def limited(g, text):
    token, = set(re.findall(r"\{closure@[^}]+\}", g[3][0]))
    closure, = re.findall(r"^fn read_limited::\{closure#0\}\(_1: " + re.escape(token)
                          + r", _2: alloc::string::String\) -> i32 \{\n(.*?)^}", text, re.M | re.S)
    check(instructions(closure) == [["_0 = const 5_i32;", call("drop(_2)", 1)], ret], closure)
    cmp, = re.findall(r"_15 = (Gt|Ge)\(", g[12][1])
    big, = re.findall(r"const (\d+)_i32", g[13][0])
    vec = "alloc::vec::Vec"
    check(g == [
        [call(f"_3 = {vec}::<u8>::new()", 1)],
        ["_24 = const true;", "_4 = [const 0_u8; 8192];", "goto -> bb2;"],
        ["_8 = &_1;", "_10 = &mut _4;", "_9 = copy _10 as &mut [u8] (PointerCoercion(Unsize, Implicit));",
         call("_7 = stream::Reader::read(move _8, move _9)", 3)],
        [call(f"_6 = Result::<usize, alloc::string::String>::map_err::<i32, {token}>(move _7, const ZeroSized: {token})", 4)],
        [call("_5 = <Result<usize, i32> as Try>::branch(move _6)", 5)],
        ["_11 = discriminant(_5);", "switchInt(move _11) -> [0: bb7, 1: bb8, otherwise: bb6];"],
        ["unreachable;"],
        ["_13 = copy ((_5 as Continue).0: usize);", "switchInt(copy _13) -> [0: bb10, otherwise: bb11];"],
        [f"_12 = copy ((_5 as Break).0: {result}<core::convert::Infallible, i32>);",
         call(f"_0 = <Result<{vec}<u8>, i32> as FromResidual<Result<Infallible, i32>>>::from_residual(move _12)", 9)],
        ["goto -> bb17;"], ["_14 = move _3;", f"_0 = Result::<{vec}<u8>, i32>::Ok(move _14);", "goto -> bb18;"],
        ["_18 = &_3;", call(f"_17 = {vec}::<u8>::len(move _18)", 12)],
        ["_16 = Sub(copy _2, move _17);", f"_15 = {cmp}(copy _13, move _16);", "switchInt(move _15) -> [0: bb14, otherwise: bb13];"],
        [f"_0 = Result::<{vec}<u8>, i32>::Err(const {big}_i32);", "goto -> bb17;"],
        ["_20 = &mut _3;", "_22 = &_4;", "_23 = RangeTo::<usize> { end: copy _13 };",
         call("_21 = <[u8; 8192] as Index<RangeTo<usize>>>::index(move _22, move _23)", 15)],
        [call(f"_19 = {vec}::<u8>::extend_from_slice(move _20, move _21)", 16)], ["goto -> bb2;"],
        ["switchInt(copy _24) -> [0: bb18, otherwise: bb20];"], [call("drop(_1)", 19)], ret, [call("drop(_3)", 18)]
    ], "read_limited")
    return f"readLoop (fun n room => decide (n {('>' if cmp == 'Gt' else '≥')} room)) 5 {big}"


def raw(g, write):
    raw_call = ([
        ["_4 = copy ((*_1).0: i32);", call(f"_6 = {slice_u8}::as_ptr(copy _2)", 1)],
        [call("_5 = core::ptr::const_ptr::<impl *const u8>::cast::<libc::c_void>(move _6)", 2)],
        ["_7 = PtrMetadata(copy _2);", call("_3 = libc::write(move _4, move _5, move _7)", 3)]
    ] if write else [
        [call(f"_5 = {slice_u8}::as_mut_ptr(copy _2)", 1)],
        ["_4 = copy _5 as *mut libc::c_void (PtrToPtr);", "_6 = PtrMetadata(copy _2);",
         call("_3 = libc::read(move _1, move _4, move _6)", 2)]
    ])
    n = len(raw_call)
    cmp, = re.findall(r"= (Lt|Le)\(", g[n][0])
    check(g == raw_call + [
        [f"_{n+5} = {cmp}(copy _3, const 0_isize);", f"switchInt(move _{n+5}) -> [0: bb{n+3}, otherwise: bb{n+1}];"],
        [call(f"_{n+6} = io::Error::last_os_error()", n+2)],
        [f"_0 = {result}::<usize, io::Error>::Err(move _{n+6});", f"goto -> bb{n+4};"],
        [f"_{n+7} = copy _3 as usize (IntToInt);", f"_0 = {result}::<usize, io::Error>::Ok(move _{n+7});", f"goto -> bb{n+4};"],
        ret
    ], "raw transfer")
    return f"transfer (fun n => decide (n {('<' if cmp == 'Lt' else '≤')} 0))"


def validate(arch, files, out):
    hits, proofs, progress = {}, {}, {}
    files = tuple(files)
    for crate in ("rustbox_sys", "rustbox_init_abi"):
        path, = [p for p in files if p.name.startswith(crate + "-")]
        text = path.read_text()

        def take(sig, proof):
            (pos, sig, body), = [(i, s, b) for i, s, b in bodies(text)
                                 if re.sub(r"<impl at [^>]+>::", "", s) == f"fn {sig} {{"]
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "file_results", proof
            return body

        sys = crate == "rustbox_sys"
        proof = "write_all_sys" if sys else "write_all_init"
        sig = "write_all(_1: i32, _2: &[u8]) -> Result<(), i32>" if sys else "io::write_all" + fd + " -> " + unit
        body = take(sig, proof)
        retry, zero = sys_write(instructions(body)) if sys else init_write(instructions(body), text)
        expect = "(.os 5)" if sys else '(.other "short write")'
        proofs[proof] = (f"(rs : List Reply) (input : Bytes) : writeLoop {retry} {zero} rs input = "
                         f"writeSpec {expect} input rs 0 := by simpa using write_offset {expect} input rs 0 (Nat.zero_le _)")
        progress[proof+"_bound"] = (
            f"(rs : List Reply) (b : Bytes) : let calls := (writeLoop {retry} {zero} rs b).1.length; "
            f"calls ≤ b.length + interrupts (rs.take calls) := write_budget {zero} rs b")
        progress[proof+"_failure"] = (
            f"(e : Int) (h : e ≠ 4) (extra rs : List Reply) (n : Nat) (p : WritePrefix rs n) "
            f"(b : Bytes) (lt : n < b.length) : let r := writeLoop {retry} {zero} (rs ++ .error e :: extra) b; "
            f"r.2 = .failed (.os e) ∧ r.1.length = rs.length + 1 ∧ "
            f"accepted r.1 (rs ++ .error e :: extra) = b.take n := prefix_error {zero} e h extra p b lt")
        if sys:
            wrong, _ = sys_write(instructions(body.replace("4: bb10,", "11: bb10,")))
            progress["would_block"] = (
                f": (writeLoop {retry} {zero} [.error 11, .count 1] [65]).2 = .failed (.os 11) ∧ "
                f"(writeLoop {wrong} {zero} [.error 11, .count 1] [65]).2 = .done := by decide +kernel")
            stream(take, text, proofs)
            bad, zero = sys_write(instructions(body.replace("4: bb10,", "5: bb10,")))
            proofs["lost_retry"] = (f": writeLoop {bad} {zero} [.error 4, .count 1] [65] ≠ "
                                    "writeSpec (.os 5) [65] [.error 4, .count 1] 0 := by decide")
            body = take("read_limited(_1: stream::Reader, _2: usize) -> Result<alloc::vec::Vec<u8>, i32>", "read_limited")
            read = limited(instructions(body), text)
            proofs["read_limited"] = (f"(rs : List Read) (limit : Nat) : {read} limit rs [] = readSpec limit rs [] ∧\n"
                                      f"  (∀ bytes, {read} limit rs [] = .complete bytes → bytes.length ≤ limit) := by\n"
                                      "  rw [bounded_read limit rs [] (Nat.zero_le _)]\n"
                                      "  exact ⟨rfl, fun bytes => completed_bound limit rs [] bytes (Nat.zero_le _)⟩")
            bad = limited(instructions(body.replace("Gt(copy _13,", "Ge(copy _13,")), text)
            proofs["rejects_at_limit"] = (f": {bad} 1 [.chunk [65], .chunk []] [] ≠ "
                                          "readSpec 1 [.chunk [65], .chunk []] [] := by decide")
            continue
        files_api(take, text, proofs)
        for method, sig in (("raw_read", "read_raw(_1: i32, _2: &mut [u8])"), ("raw_write", "io::write" + fd)):
            body = take(sig + " -> " + result + "<usize, io::Error>", method)
            fn = raw(instructions(body), method == "raw_write")
            proofs[method] = f"(rc errno : Int) : {fn} rc errno = expected rc errno := transfer_result rc errno"
        bad = raw(instructions(body.replace("Lt(copy _3,", "Le(copy _3,")), True)
        proofs["zero_transfer"] = f": {bad} 0 9 ≠ expected 0 9 := by decide"
    names = [n for _, n in hits.values()]
    check(len(hits) == len(set(names)) == 13 and set(names) == proofs.keys() - {"rejects_at_limit", "lost_retry", "zero_transfer"}, names)
    proofs.update(progress)
    proof = out / (arch + "-file-results.lean")
    source = (here / "file_results.lean.in").read_text() + "".join(f"theorem {n} {s}\n" for n, s in proofs.items())
    proof.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(proof, proofs)
    print(arch, len(hits), "I/O bodies and three disagreement witnesses")
    return hits


def stream(take, text, proofs):
    reader = "_1: &stream::Reader, _2: &mut [u8]"
    output = " -> Result<usize, alloc::string::String>"
    g = instructions(take(f"stream::read_until({reader}, _3: impl Fn() -> bool)" + output, "read_until"))
    token = r"\{closure@crates/rustbox-sys/src/stream\.rs:[\d: ]+\}"
    field, = set(re.findall(token, g[5][0]))
    retry, = re.findall(r"\[(\d+): bb15,", g[12][0])
    check(g == [
        ["goto -> bb1;"],
        ["_5 = &_3;", call("_4 = <impl Fn() -> bool as Fn<()>>::call(move _5, const ())", 2)],
        ["switchInt(move _4) -> [0: bb4, otherwise: bb3];"],
        ["_0 = Result::<usize, alloc::string::String>::Ok(const 0_usize);", "goto -> bb17;"],
        ["_9 = &((*_1).0: core::option::Option<Fd>);", call("_8 = Option::<Fd>::as_ref(move _9)", 5)],
        [call(f"_7 = Option::<&Fd>::map_or::<i32, {field}>(move _8, const 0_i32, const ZeroSized: {field})", 6)],
        [call(f"_11 = {slice_u8}::as_mut_ptr(copy _2)", 7)],
        [call("_10 = core::ptr::mut_ptr::<impl *mut u8>::cast::<c_void>(move _11)", 8)],
        ["_12 = PtrMetadata(copy _2);", call("_6 = libc::read(move _7, move _10, move _12)", 9)],
        ["_13 = Ge(copy _6, const 0_isize);", "switchInt(move _13) -> [0: bb11, otherwise: bb10];"],
        ["_14 = copy _6 as usize (IntToInt);", "_0 = Result::<usize, alloc::string::String>::Ok(move _14);", "goto -> bb16;"],
        [call("_15 = errno()", 12)], [f"switchInt(copy _15) -> [{retry}: bb15, otherwise: bb13];"],
        [call('_16 = failure(const "read")', 14)],
        ["_0 = Result::<usize, alloc::string::String>::Err(move _16);", "goto -> bb16;"],
        ["goto -> bb1;"], ["goto -> bb17;"], [call("drop(_3)", 18)], ret
    ], "read_until")
    g = instructions(take(f"stream::read({reader})" + output, "reader_read"))
    flag, = set(re.findall(token, g[0][0]))
    check(g == [[call(f"_0 = stream::Reader::read_until::<{flag}>(move _1, move _2, const ZeroSized: {flag})", 1)], ret], g)
    for tok, sig, body in ((field, ", _2: &Fd) -> i32", "_0 = copy ((*_2).0: i32);"),
                           (flag, ") -> bool", "_0 = const false;")):
        suffix = ("&" if tok == flag else "") + tok + sig + " {"
        dep, = [b for _, s, b in bodies(text) if s.endswith("(_1: " + suffix)]
        check(instructions(dep) == [[body, "return;"]], tok)
    proofs["read_until"] = f"(events : List Probe) : untilLoop {retry} events = events.findSome? terminal := first_terminal _"
    proofs["reader_read"] = ("(rs : List Reply) : untilLoop 4 (rs.map Probe.read) = "
                             "(rs.map Probe.read).findSome? terminal := first_terminal _")


def residual(dst, reg, flow, bb):
    return [f"_{reg} = move ((_{flow} as Break).0: {result}<core::convert::Infallible, io::Error>);",
            call(f"_0 = <{result}<{dst}, io::Error> as FromResidual<{result}<Infallible, io::Error>>>::from_residual(move _{reg})", bb)]


def branch(ty, flow, tag, bb):
    return [[call(f"_{flow} = <{result}<{ty}, io::Error> as Try>::branch(move _{flow+1})", bb)],
            [f"_{tag} = discriminant(_{flow});", f"switchInt(move _{tag}) -> [0: bb{bb+2}, 1: bb{bb+3}, otherwise: bb{bb+1}];"],
            ["unreachable;"]]


def files_api(take, text, proofs):
    drop = instructions(take("io::drop(_1: &mut File) -> ()", "close_once"))
    check(drop == [["_3 = copy ((*_1).0: i32);", call("_2 = close_fd(move _3)", 1)],
                   [call("drop(_2)", 2)], ret], drop)
    proofs["close_once"] = ("{E S : Type} (close : Int → S × (E ⊕ Unit)) (fd : Int) : "
                            "(match close fd with | (s, .inl _) | (s, .inr _) => s) = (close fd).1 := by "
                            "generalize close fd = pair; rcases pair with ⟨s, e | u⟩ <;> rfl")
    check(instructions(take("io::read(_1: &File, _2: &mut [u8]) -> " + result + "<usize, io::Error>", "file_descriptor_read")) ==
          [["_3 = copy ((*_1).0: i32);", call("_0 = read_raw(move _3, move _2)", 1)], ret], "file read")
    proofs["file_descriptor_read"] = ("(sys : Int → Nat → Int × Int) (fd : Int) (buf : Nat) : "
                           "let r := sys fd buf; transfer (fun n => decide (n < 0)) r.1 r.2 = expected r.1 r.2 "
                           ":= transfer_result _ _")
    path = "impl AsRef<[u8]>"
    common = "{E A S : Type} (opened : E ⊕ Int) (close : Int → S × (E ⊕ Unit))"
    for method, target, ty in (("read", "read_bytes", "Vec<u8>"), ("read_to_string", "read_text", "String")):
        name = "file_" + method
        g = instructions(take(f"fs::{method}(_1: {path}) -> {result}<{ty}, io::Error>", name))
        check(g == [[call(f"_5 = fs::<impl File>::open::<{path}>(move _1)", 1)], *branch("File", 4, 6, 2),
                    ["_8 = move ((_4 as Continue).0: io::File);", "_3 = move _8;", "_2 = &_3;",
                     call(f"_0 = File::{target}(move _2, const usize::MAX)", 7)],
                    residual(ty, 7, 4, 6), ["goto -> bb9;"], [call("drop(_3)", 8)], ["goto -> bb9;"], ret], method)
        proofs[name] = (f"{common} (read : Int → BitVec 64 → E ⊕ A) : "
                        "withFile opened (fun f => read f 18446744073709551615) close = "
                        "fileSpec opened (fun f => read f (-1)) close := with_file _ _ _")
    g = instructions(take(f"fs::write(_1: {path}, _2: {path}) -> {unit}", "file_write"))
    flags = [re.fullmatch(r".*const (true|false)\).*", g[i][-1])[1] for i in range(1, 4)]
    w, c, t = flags
    check(g == [
        [call("_12 = OpenOptions::new()", 1)], ["_11 = &mut _12;", call(f"_10 = OpenOptions::write(move _11, const {w})", 2)],
        [call(f"_9 = OpenOptions::create(move _10, const {c})", 3)], [call(f"_8 = OpenOptions::truncate(move _9, const {t})", 4)],
        ["_7 = &(*_8);", call(f"_6 = OpenOptions::open::<{path}>(move _7, move _1)", 5)], *branch("File", 5, 13, 6),
        ["_15 = move ((_5 as Continue).0: io::File);", "_4 = move _15;", "_3 = &_4;", "_17 = &_2;",
         call(f"_16 = <{path} as AsRef<[u8]>>::as_ref(move _17)", 11)],
        residual("()", 14, 5, 10), [call("drop(_2)", 14)], [call("_0 = File::write_all(move _3, move _16)", 12)],
        [call("drop(_4)", 13)], [call("drop(_2)", 14)], ret
    ], "file write")
    proofs["file_write"] = ("{E S : Type} (openFile : Bool → Bool → Bool → E ⊕ Int) "
                            "(write : Int → Bytes → E ⊕ Unit) (b : Bytes) (close : Int → S × (E ⊕ Unit)) : "
                            f"withFile (openFile {w} {c} {t}) (fun f => write f b) close = "
                            "fileSpec (openFile true true true) (fun f => write f b) close := with_file _ _ _")
    g = instructions(take(f"io::read_text(_1: &File, _2: usize) -> {result}<String, io::Error>", "file_text"))
    tok, = set(re.findall(r"\{closure@crates/rustbox-init-abi/src/io\.rs:[\d: ]+\}", g[7][0]))
    dep, = [b for _, s, b in bodies(text) if s.endswith(f"(_1: {tok}, _2: FromUtf8Error) -> io::Error {{")]
    check(instructions(dep) == [
        [call("_0 = <io::ErrorKind as Into<io::Error>>::into(const io::ErrorKind::InvalidData)", 1)],
        [call("drop(_2)", 2)], ret], tok)
    check(g == [[call("_5 = File::read_bytes(move _1, move _2)", 1)], *branch("Vec<u8>", 4, 6, 2),
                ["_8 = move ((_4 as Continue).0: alloc::vec::Vec<u8>);", call("_3 = String::from_utf8(move _8)", 7)],
                residual("String", 7, 4, 6), ["goto -> bb9;"],
                [call(f"_0 = {result}::<String, FromUtf8Error>::map_err::<io::Error, {tok}>(move _3, const ZeroSized: {tok})", 8)],
                ["goto -> bb9;"], ret], "read_text")
    proofs["file_text"] = ("{E : Type} (invalid : E) (utf8 : Bytes → Unit ⊕ String) (r : E ⊕ Bytes) :\n"
                           "  r.elim Sum.inl (fun b => Sum.map (fun _ => invalid) id (utf8 b)) =\n"
                           "    match r with\n"
                           "    | .inl err => Sum.inl err\n"
                           "    | .inr bytes => match utf8 bytes with\n"
                           "      | .inl _ => Sum.inl invalid\n"
                           "      | .inr text => Sum.inr text := by\n"
                           "  cases r with\n  | inl => rfl\n  | inr b => simp; cases utf8 b <;> rfl")
