"""Recognize complete positional transfer loops on validated release MIR.

Assume standard slice, integer, Try and Option semantics, two ScratchSide
variants in declaration order, Disk size from a successful nonnegative
lseek, and returning Linux calls with counts in [0, requested] or errno.
Results are request ranges, progress and error classes on finite traces,
not filesystem contents, eventual progress or formatted diagnostics.
"""
import re
from file_results import ret, slice_u8
from fs_ops import call
from sys_calls import check
from values import bodies, check_lean, here, instructions

size = "Result<usize, alloc::string::String>"
unit = "Result<(), alloc::string::String>"
ptr = "core::ptr::mut_ptr::<impl *mut u8>::cast::<c_void>"
read = ", _2: u64, _3: &mut [u8]) -> " + size
scratch = "(_1: &SortScratch, _2: ScratchSide, _3: "


def side(r, bb):
    return [f"_{r+1} = discriminant(_2);", f"_{r} = move _{r+1} as usize (IntToInt);",
            f"_{r+2} = Lt(copy _{r}, const 2_usize);",
            f'assert(move _{r+2}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f'const 2_usize, copy _{r}) -> [success: bb{bb}, unwind unreachable];']


def graphs(retry):
    yield "disk_range", "read_at(_1: &stream::Disk" + read, [
        ["_7 = copy ((*_1).1: u64);", call("_6 = core::num::<impl u64>::saturating_sub(move _7, copy _2)", 1)],
        ["_9 = PtrMetadata(copy _3);", "_8 = move _9 as u64 (IntToInt);", call("_5 = <u64 as Ord>::min(move _6, move _8)", 2)],
        ["_4 = move _5 as usize (IntToInt);", "_10 = const 0_usize;", "goto -> bb3;"],
        ["_12 = copy _10;", "_11 = Lt(move _12, copy _4);", "switchInt(move _11) -> [0: bb18, otherwise: bb4];"],
        ["_15 = copy _10;", "_14 = core::ops::Range::<usize> { start: move _15, end: copy _4 };",
         call("_13 = <[u8] as IndexMut<core::ops::Range<usize>>>::index_mut(copy _3, move _14)", 5)],
        ["_18 = &((*_1).0: stream::Reader);", call("_17 = stream::Reader::descriptor(move _18)", 6)],
        [call(f"_20 = {slice_u8}::as_mut_ptr(copy _13)", 7)], [call(f"_19 = {ptr}(move _20)", 8)],
        ["_21 = PtrMetadata(copy _13);", "_25 = copy _10;", "_24 = move _25 as u64 (IntToInt);",
         "_23 = Add(copy _2, move _24);", "_22 = move _23 as i64 (IntToInt);",
         call("_16 = pread(move _17, move _19, move _21, move _22)", 9)],
        ["_26 = Lt(copy _16, const 0_isize);", "switchInt(copy _26) -> [0: bb21, otherwise: bb10];"],
        [call("_27 = errno()", 11)], [f"switchInt(copy _27) -> [{retry}: bb12, otherwise: bb13];"], ["goto -> bb3;"],
        [call('_28 = failure(const "read disk")', 14)], ["_0 = Result::<usize, alloc::string::String>::Err(move _28);", "goto -> bb19;"],
        [call('_29 = <&str as Into<alloc::string::String>>::into(const "short disk read")', 17)],
        ["_30 = copy _16 as usize (IntToInt);", "_10 = Add(copy _10, move _30);", "goto -> bb3;"],
        ["_0 = Result::<usize, alloc::string::String>::Err(move _29);", "goto -> bb19;"],
        ["_0 = Result::<usize, alloc::string::String>::Ok(move _10);", "goto -> bb20;"],
        ["goto -> bb20;"], ret, ["switchInt(copy _16) -> [0: bb15, otherwise: bb16];"]]
    yield "reader_range", "read_at(_1: &stream::Reader" + read, [
        ["_8 = &((*_1).0: core::option::Option<Fd>);", call("_7 = Option::<Fd>::as_ref(move _8)", 1)],
        [call('_6 = Option::<&Fd>::ok_or::<&str>(move _7, const "cannot pread stdin")', 2)],
        [call("_5 = <Result<&Fd, &str> as Try>::branch(move _6)", 3)],
        ["_9 = discriminant(_5);", "switchInt(move _9) -> [0: bb5, 1: bb6, otherwise: bb4];"], ["unreachable;"],
        ["_11 = copy ((_5 as Continue).0: &Fd);", "_4 = copy ((*_11).0: i32);", "_12 = const 0_usize;", "goto -> bb8;"],
        ["_10 = copy ((_5 as Break).0: core::result::Result<core::convert::Infallible, &str>);",
         call(f"_0 = <{size} as FromResidual<Result<Infallible, &str>>>::from_residual(move _10)", 7)], ["goto -> bb29;"],
        ["_14 = &(*_3);", call(f"_13 = {slice_u8}::is_empty(move _14)", 9)],
        ["switchInt(move _13) -> [0: bb11, otherwise: bb10];"], ["goto -> bb28;"],
        ["_19 = copy _12;", "_18 = move _19 as u64 (IntToInt);", call("_17 = core::num::<impl u64>::saturating_add(copy _2, move _18)", 12)],
        [call("_16 = <i64 as TryFrom<u64>>::try_from(move _17)", 13)],
        ["_20 = discriminant(_16);", "switchInt(move _20) -> [0: bb14, 1: bb15, otherwise: bb4];"],
        ["_15 = copy ((_16 as Ok).0: i64);", "_24 = no_retag copy _3;", call(f"_23 = {slice_u8}::as_mut_ptr(move _24)", 16)],
        ["goto -> bb28;"], [call(f"_22 = {ptr}(move _23)", 17)],
        ["_26 = &(*_3);", "_25 = PtrMetadata(copy _26);", call("_21 = pread(copy _4, move _22, move _25, move _15)", 18)],
        ["_27 = Lt(copy _21, const 0_isize);", "switchInt(move _27) -> [0: bb24, otherwise: bb19];"],
        [call("_28 = errno()", 20)], [f"switchInt(copy _28) -> [{retry}: bb21, otherwise: bb22];"], ["goto -> bb8;"],
        [call('_29 = failure(const "pread")', 23)], ["_0 = Result::<usize, alloc::string::String>::Err(move _29);", "goto -> bb29;"],
        ["switchInt(copy _21) -> [0: bb25, otherwise: bb26];"], ["goto -> bb28;"],
        ["_30 = copy _21 as usize (IntToInt);", "_12 = Add(copy _12, copy _30);",
         "_32 = core::ops::RangeFrom::<usize> { start: copy _30 };",
         call("_31 = <[u8] as IndexMut<core::ops::RangeFrom<usize>>>::index_mut(move _3, move _32)", 27)],
        ["_3 = copy _31;", "goto -> bb8;"], ["_0 = Result::<usize, alloc::string::String>::Ok(move _12);", "goto -> bb30;"],
        ["goto -> bb30;"], ret]
    yield "scratch_read", "read_at" + scratch + "i64, _4: &mut [u8]) -> " + size, [
        ["goto -> bb1;"], side(7, 2),
        ["_6 = copy (((*_1).0: [Fd; 2])[_7].0: i32);", call(f"_11 = {slice_u8}::as_mut_ptr(copy _4)", 3)],
        [call(f"_10 = {ptr}(move _11)", 4)],
        ["_12 = PtrMetadata(copy _4);", call("_5 = pread(move _6, move _10, move _12, copy _3)", 5)],
        ["_13 = Ge(copy _5, const 0_isize);", "switchInt(move _13) -> [0: bb7, otherwise: bb6];"],
        ["_14 = copy _5 as usize (IntToInt);", "_0 = Result::<usize, alloc::string::String>::Ok(move _14);", "goto -> bb12;"],
        [call("_15 = errno()", 8)], [f"switchInt(copy _15) -> [{retry}: bb11, otherwise: bb9];"],
        [call('_16 = failure(const "read sort scratch")', 10)],
        ["_0 = Result::<usize, alloc::string::String>::Err(move _16);", "goto -> bb12;"], ["goto -> bb1;"], ret]
    yield "scratch_write", "write_at" + scratch + "&mut i64, _4: &[u8]) -> " + unit, [
        ["goto -> bb1;"], ["_6 = copy _4;", call(f"_5 = {slice_u8}::is_empty(move _6)", 2)],
        ["switchInt(move _5) -> [0: bb4, otherwise: bb3];"],
        ["_0 = Result::<(), alloc::string::String>::Ok(const ());", "goto -> bb26;"], side(9, 5),
        ["_8 = copy (((*_1).0: [Fd; 2])[_9].0: i32);", "_14 = copy _4;", call(f"_13 = {slice_u8}::as_ptr(move _14)", 6)],
        [call("_12 = core::ptr::const_ptr::<impl *const u8>::cast::<c_void>(move _13)", 7)],
        ["_16 = copy _4;", "_15 = PtrMetadata(copy _16);", "_17 = copy (*_3);",
         call("_7 = pwrite(move _8, move _12, move _15, move _17)", 8)],
        ["_18 = Lt(copy _7, const 0_isize);", "switchInt(move _18) -> [0: bb13, otherwise: bb9];"],
        [call("_19 = errno()", 10)], [f"switchInt(copy _19) -> [{retry}: bb11, otherwise: bb12];"], ["goto -> bb1;"], ["goto -> bb13;"],
        ["_20 = Le(copy _7, const 0_isize);", "switchInt(move _20) -> [0: bb15, otherwise: bb14];"],
        [call('_21 = failure(const "write sort scratch")', 16)],
        ["_25 = copy (*_3);", "_26 = copy _7 as i64 (IntToInt);", call("_24 = core::num::<impl i64>::checked_add(move _25, move _26)", 17)],
        ["_0 = Result::<(), alloc::string::String>::Err(move _21);", "goto -> bb25;"],
        [call('_23 = Option::<i64>::ok_or::<&str>(move _24, const "sort scratch offset overflow")', 18)],
        [call("_22 = <Result<i64, &str> as Try>::branch(move _23)", 19)],
        ["_27 = discriminant(_22);", "switchInt(move _27) -> [0: bb21, 1: bb22, otherwise: bb20];"], ["unreachable;"],
        ["_29 = copy ((_22 as Continue).0: i64);", "(*_3) = copy _29;", "_32 = copy _7 as usize (IntToInt);",
         "_31 = core::ops::RangeFrom::<usize> { start: move _32 };",
         call("_30 = <[u8] as Index<core::ops::RangeFrom<usize>>>::index(move _4, move _31)", 24)],
        ["_28 = copy ((_22 as Break).0: core::result::Result<core::convert::Infallible, &str>);",
         call(f"_0 = <{unit} as FromResidual<Result<Infallible, &str>>>::from_residual(move _28)", 23)],
        ["goto -> bb25;"], ["_4 = copy _30;", "goto -> bb1;"], ["goto -> bb26;"], ret]


def lower(name, body):
    g = instructions(body)
    retry, = [n for bb in g for line in bb for n in re.findall(r"\[([1-9][0-9]*): bb\d+, otherwise:", line)]
    expected, = [graph for key, _, graph in graphs(retry) if key == name]
    check(g == expected, name)
    return retry


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_sys-")]
    text = path.read_text()
    methods = [(i, s, b, s.split(">::", 1)[1]) for i, s, b in bodies(text)
               if s.startswith("fn stream::<impl at crates/rustbox-sys/src/stream.rs:")]
    hits, proofs = {}, {}

    def take(sig, name):
        (i, s, body), = [(i, s, b) for i, s, b, method in methods if method == sig + " {"]
        hits[path.name, text.count("\n", 0, i)+1, s] = "stream_ops", name
        return body

    for name, sig, _ in graphs(4):
        body = take(sig, name)
        retry = lower(name, body)
        bad = lower(name, re.sub(r"\[4: bb", "[5: bb", body))
        rs = "[.err 4, .count 1]"
        if name == "scratch_read":
            proofs[name] = f"(rs : List Reply) : once {retry} rs = rs.find? (fun r => decide (r ≠ .err 4)) := first rs"
            proofs[name+"_lost_retry"] = f": once {bad} {rs} ≠ some (.count 1) := by decide"
            continue
        mode = {"reader_range": ".reader", "disk_range": ".disk", "scratch_write": ".writer"}[name]
        proofs[name+"_lost_retry"] = (f": loop {mode} {bad} {rs} 0 0 1 ≠ contract {mode} 0 1 {rs} 0 := by decide")
        args = "(rs : List Reply) (width : Nat)"
        proofs[name+"_bounded"] = (f"{args} (base : Int) : fits base width (loop {mode} {retry} rs base 0 width) "
                                   f":= bounded {mode} base width rs")
        if name == "reader_range":
            proofs[name] = (f"{args} (fd : Option Int) (off : Nat) : "
                            f"(if fd.isSome then loop {mode} {retry} rs off 0 width else ([], 0, .stdin)) = "
                            "fd.elim ([], 0, .stdin) (fun _ => contract .reader off width rs 0) := by\n"
                            "  cases fd <;> simp [start]")
        elif name == "disk_range":
            proofs[name] = (f"{args} (off size : Nat) (h : size ≤ 9223372036854775807) :\n"
                            f"  loop {mode} {retry} rs off 0 (min (size - off) width) =\n"
                            "    contract .disk off (min width (size - off)) rs 0 ∧\n"
                            "  (∀ i, i < min (size - off) width → off + i < size ∧ off + i ≤ 9223372036854775807) := by\n"
                            "  rw [start, Nat.min_comm width]\n  exact ⟨rfl, by intro i hi; omega⟩")
        else:
            proofs[name] = (f"{args} (off : Int) : loop {mode} {retry} rs off 0 width = "
                            "contract .writer off width rs 0 := start _ _ _ _")
    stdio(take, text, proofs)
    names = [n for _, n in hits.values()]
    check(len(set(names)) == len(names) and set(names) <= proofs.keys(), names)
    proof = out / (arch + "-stream-ops.lean")
    src = (here / "stream_ops.lean.in").read_text()
    proof.write_text(src + "".join(f"theorem {n} {s}\n#print axioms {n}\n" for n, s in proofs.items()) + "end Checked\n")
    check_lean(proof, proofs)
    print(arch, len(hits), "stream operations, four positional loops")
    return hits


def stdio(take, text, proofs):
    g = instructions(take("descriptor(_1: &stream::Reader) -> i32", "descriptor"))
    token, = set(re.findall(r"\{closure@crates/rustbox-sys/src/stream\.rs:[\d: ]+\}", g[1][0]))
    default, = re.findall(r"const (\d+)_i32,", g[1][0])
    check(g == [["_3 = &((*_1).0: core::option::Option<Fd>);", call("_2 = Option::<Fd>::as_ref(move _3)", 1)],
                [call(f"_0 = Option::<&Fd>::map_or::<i32, {token}>(move _2, const {default}_i32, const ZeroSized: {token})", 2)], ret], g)
    dep, = [b for _, s, b in bodies(text) if s.endswith(f"(_1: {token}, _2: &Fd) -> i32 {{")]
    check(instructions(dep) == [["_0 = copy ((*_2).0: i32);", "return;"]], token)
    proofs["descriptor"] = (f"(fd : Option Int) : fd.elim {default} id = fd.getD 0 := by cases fd <;> rfl")
    check(instructions(take("stdin() -> stream::Reader", "reader_stdin")) ==
          [["_0 = const stream::Reader(Option::<Fd>::None);", "return;"]], "stdin reader")
    proofs["reader_stdin"] = f": (none : Option Int).elim {default} id = 0 := by rfl"
    check(instructions(take("stdin() -> Operand", "operand_stdin")) ==
          [["_1 = Result::<Option<Fd>, alloc::string::String>::Ok(const Option::<Fd>::None);", "_0 = Operand(move _1);", "return;"]],
          "stdin operand")
    proofs["operand_stdin"] = (f": (Sum.inr none : String ⊕ Option Int).map id (fun fd => fd.elim {default} id) = "
                               "Sum.inr 0 := by rfl")
    body = take("rewind_stdin(_1: &stream::Reader, _2: usize) -> ()", "rewind_stdin")

    def seek(body):
        g = instructions(body)
        fd, origin = re.findall(r"const (\d+)_i32", g[3][-1])
        check(g == [["_4 = &((*_1).0: core::option::Option<Fd>);", call("_3 = Option::<Fd>::is_none(move _4)", 1)],
                    ["switchInt(move _3) -> [0: bb5, otherwise: bb2];"], ["switchInt(copy _2) -> [0: bb6, otherwise: bb3];"],
                    ["_7 = copy _2 as i64 (IntToInt);", "_6 = Neg(move _7);",
                     call(f"_5 = lseek(const {fd}_i32, move _6, const {origin}_i32)", 4)],
                    ["goto -> bb6;"], ["goto -> bb6;"], ret], g)
        return f"seek {fd} {origin}"

    proofs["rewind_stdin"] = (f"(fd : Option Int) (n : BitVec 64) : {seek(body)} fd n = "
                              "(if fd = none ∧ n ≠ 0 then some (0, -n, 1) else none) := by\n"
                              "  cases fd <;> by_cases zero : n = 0 <;> simp [seek, zero]")
    bad = seek(body.replace("const 1_i32)", "const 0_i32)"))
    proofs["absolute_seek"] = f": {bad} none 4 ≠ some (0, -4, 1) := by decide"

    check(instructions(take("explicit(_1: &[u8]) -> Operand", "operand_explicit")) ==
          [[call("_2 = pin_input(move _1)", 1)], ["_0 = Operand(move _2);", "return;"]], "pin input")
    proofs["operand_explicit"] = ("(pin : List UInt8 → Input) (path : List UInt8) (reopen : Int → Input) : "
                                  "openInput reopen (pin path) = inputSpec reopen (pin path) := opened _ _")
    ty = "alloc::string::String"
    clone = f"<{ty} as Clone>::clone"
    g = instructions(take("open(_1: &Operand) -> Result<stream::Reader, alloc::string::String>", "operand_open"))
    check(g == [
        [f"_5 = &((*_1).0: core::result::Result<core::option::Option<Fd>, {ty}>);",
         call(f"_4 = Result::<Option<Fd>, {ty}>::as_ref(move _5)", 1)],
        [call(f"_3 = Result::<&Option<Fd>, &{ty}>::map_err::<{ty}, for<'a> fn(&'a {ty}) -> {ty} {{{clone}}}>(move _4, {clone})", 2)],
        [call(f"_2 = <Result<&Option<Fd>, {ty}> as Try>::branch(move _3)", 3)],
        ["_6 = discriminant(_2);", "switchInt(move _6) -> [0: bb5, 1: bb6, otherwise: bb4];"], ["unreachable;"],
        ["_8 = copy ((_2 as Continue).0: &core::option::Option<Fd>);", "_9 = discriminant((*_8));",
         "switchInt(move _9) -> [0: bb8, 1: bb9, otherwise: bb4];"],
        [f"_7 = move ((_2 as Break).0: core::result::Result<core::convert::Infallible, {ty}>);",
         call(f"_0 = <Result<stream::Reader, {ty}> as FromResidual<Result<Infallible, {ty}>>>::from_residual(move _7)", 7)],
        ["goto -> bb13;"], [call("_11 = stream::Reader::stdin()", 11)],
        ["_10 = &(((*_8) as Some).0: Fd);", call("_0 = stream::reopen(move _10)", 10)], ["goto -> bb12;"],
        [f"_0 = Result::<stream::Reader, {ty}>::Ok(move _11);", "goto -> bb12;"], ["goto -> bb13;"], ret
    ], "operand open")
    proofs["operand_open"] = ("(reopen : Int → Input) (p : Input) : "
                              "openInput reopen p = inputSpec reopen p := opened _ _")

    def lower_measure(body):
        g = instructions(body)
        sector, cmd = [n for i in [5, 7] for s in g[i] for n in re.findall(r"const (\d+)_i32", s)]
        check(g == [
            ["_5 = &_1;", call("_4 = stream::Reader::descriptor(move _5)", 1)],
            [call("_3 = lseek(move _4, const 0_i64, const 2_i32)", 2)],
            ["_6 = Lt(copy _3, const 0_i64);", "switchInt(move _6) -> [0: bb5, otherwise: bb3];"],
            [call('_7 = failure(const "disk size")', 4)], [f"_0 = Result::<stream::Disk, {ty}>::Err(move _7);", "goto -> bb13;"],
            [f"_8 = const {sector}_i32;", "switchInt(copy _2) -> [0: bb12, otherwise: bb6];"],
            ["_12 = &_1;", call("_11 = stream::Reader::descriptor(move _12)", 7)],
            ["_13 = &raw mut _8;", call(f"_10 = ioctl(move _11, const {cmd}_i32, move _13)", 8)],
            ["_9 = Lt(move _10, const 0_i32);", "switchInt(move _9) -> [0: bb11, otherwise: bb9];"],
            [call('_14 = failure(const "BLKSSZGET")', 10)], [f"_0 = Result::<stream::Disk, {ty}>::Err(move _14);", "goto -> bb13;"],
            ["goto -> bb12;"], ["_16 = move _1;", "_17 = copy _3 as u64 (IntToInt);", "_18 = copy _8;",
             "_15 = stream::Disk(move _16, move _17, move _18);", f"_0 = Result::<stream::Disk, {ty}>::Ok(move _15);", "goto -> bb14;"],
            [call("drop(_1)", 14)], ret], "disk measure")
        return f"measure {sector} {cmd}"

    body = take("measure(_1: stream::Reader, _2: bool) -> Result<stream::Disk, alloc::string::String>", "disk_measure")
    fn = lower_measure(body)
    proofs["disk_measure"] = (f"(b : Bool) (rc code unit : Int) (h : rc ≤ high) : {fn} b rc code unit = measurement b rc code unit ∧ "
                              f"(∀ n s, ({fn} b rc code unit).2 = .inr (n, s) → n ≤ 9223372036854775807) := measured _ _ _ _ h")
    bad = lower_measure(body.replace("const 512_i32", "const 4096_i32"))
    proofs["sector_change"] = f": {bad} false 8192 0 0 ≠ measurement false 8192 0 0 := by decide"
