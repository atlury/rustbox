"""Recognize ElfBytes queries, including all failure and join edges.

Selector closures are checked in elf_records. Ranges, scalar conversions,
Try and constructors use the contracts described in the ELF checks.
"""
import re
from elf_records import check, match
from fs_ops import call
from values import bodies, check_lean, declarations, here, instructions

E = "ElfBytes::<'_, E>"
T = "ParsingTable<'_, E, "
S = "StringTable<'_>"
D = T + "Dyn>"
Y = f"({T}Symbol>, {S})"
B = "(&[u8], Option<CompressionHeader>)"
P = "(&[u8], core::option::Option<compression::CompressionHeader>)"
R = "(usize, usize)"
args = "_1: &ElfBytes<'_, E>"
sec = ", _2: &SectionHeader"
adapters = {"strtab": (S, 3), "rels": ("ParsingIterator<'_, E, Rel>", 9),
            "relas": ("ParsingIterator<'_, E, Rela>", 4), "dynamic": (D, 6)}
methods = {"section_data": (sec, B), "dynamic": ("", f"Option<{D}>"),
           "section_data_as_symbol_table": (sec + ", _3: &SectionHeader", Y),
           **{"section_data_as_"+n: (sec,t) for n,(t,_) in adapters.items()},
           **{n: ("", f"Option<{Y}>") for n in ("symbol_table","dynamic_symbol_table")}}


def go(n):
    return f"goto -> bb{n};"


def header(n):
    return [f"_{n} = copy (((*_1).0: file::FileHeader<E>).1: E);", cls(n+1)]


def cls(n):
    return f"_{n} = copy (((*_1).0: file::FileHeader<E>).0: file::Class);"


def val(dst, src, ty, mode="copy", tag="Continue"):
    return f"_{dst} = {mode} ((_{src} as {tag}).0: {ty});"


def pair(n, src, data=False):
    typ, mode, parts = (P,"move",("&[u8]", P[8:-1])) if data else (R,"copy",("usize","usize"))
    return [f"_{n+i} = {mode} (((_{src} as Continue).0: {typ}).{i}: {part});" for i,part in enumerate(parts)]


class Graph:
    def __init__(self, ty, end, dead):
        self.ty, self.dead = ty, dead
        self.blocks = {end: ["return;"], dead: ["unreachable;"]}

    def at(self, i, *body):
        check(i not in self.blocks, i)
        self.blocks[i] = list(body)

    def ok(self, x, end):
        return [f"_0 = Result::<{self.ty}, ParseError>::Ok(move _{x});", go(end)]

    def case(self, i, tag, reg, zero, one, reverse=False):
        a,b = f"0: bb{zero}", f"1: bb{one}"
        if reverse:
            a,b = b,a
        self.at(i, f"_{tag} = discriminant(_{reg});",
                f"switchInt(move _{tag}) -> [{a}, {b}, otherwise: bb{self.dead}];")


    def attempt(self, i, reg, ty, tag, good, join, convert=False):
        err, long, mode = (("TryFromIntError","core::num::TryFromIntError","copy") if convert else
                           ("ParseError","parse::ParseError","move"))
        self.at(i, call(f"_{reg} = <Result<{ty}, {err}> as Try>::branch(move _{reg+1})", i+1))
        self.case(i+1, tag, reg, good, good+1)
        self.at(good+1, val(tag+1,reg,f"core::result::Result<core::convert::Infallible, {long}>",mode,"Break"),
                call(f"_0 = <Result<{self.ty}, ParseError> as FromResidual<Result<Infallible, {err}>>>"
                     f"::from_residual(move _{tag+1})", good+2))
        self.at(good+2, go(join))

    def validate_size(self, i, n, typ, join):
        self.at(i, cls(n+2), f"_{n+5} = copy ((*_2).9: u64);",
                call(f"_{n+4} = <u64 as TryInto<usize>>::try_into(move _{n+5})",i+1))
        self.attempt(i+1,n+3,"usize",n+6,i+4,join,True)
        self.at(i+4, val(n+8,n+3,"usize"),
                call(f"_{n+1} = <{typ} as ParseAt>::validate_entsize(move _{n+2}, move _{n+8})",i+7))
        self.attempt(i+7,n,"usize",n+9,i+9,join)

    def read(self, i, n, data, start, join, fail, skip=0):
        k = n + skip
        self.at(i, *pair(start,n), f"_{data} = no_retag copy ((*_1).1: &[u8]);",
            f"_{k+6} = core::ops::Range::<usize> {{ start: copy _{start}, end: copy _{start+1} }};",
            call(f"_{k+5} = <&[u8] as ReadBytesExt<'_>>::get_bytes(move _{data}, move _{k+6})",i+3))
        self.attempt(i+3,k+4,"&[u8]",k+7,join,fail)

    def check(self, g):
        check(set(self.blocks) == set(range(len(g))), (self.ty,len(g), self.blocks.keys()))
        for i,b in enumerate(g):
            check(b == self.blocks[i], (self.ty,i,b,self.blocks[i]))


def adapter(kind, g):
    ty, expected = adapters[kind]
    code, = match(r"switchInt\(copy _3\) -> \[(\d+): bb2, otherwise: bb1\];", g[0][1])
    err, = match(r"_5 = \(copy _3, const (\d+)_u32\);", g[1][0])
    dyn = ty == D
    end = 21 if dyn else 10
    x = Graph(ty,end,5)
    x.at(0,"_3 = copy ((*_2).1: u32);",g[0][1])
    x.at(1,g[1][0],"_4 = ParseError::UnexpectedSectionType(move _5);",
         f"_0 = Result::<{ty}, ParseError>::Err(move _4);",go(end))
    if dyn:
        x.validate_size(2,6,"Dyn",20)
    n, tag, i, ok = (18,20,11,16) if dyn else (6,8,2,6)
    mode = "move" if ty == S else "copy"
    x.at(i,*([val(17,6,"usize")] if dyn else []),call(f"_{n+1} = {E}::section_data({mode} _1, move _2)",ok-2 if dyn else i+1))
    x.attempt(ok-2 if dyn else i+1,n,B,tag,ok,end)
    out = tag+2
    params = f"move _{out+1}" if ty == S else f"move _{out+1}, move _{out+2}, move _{out+3}"
    x.at(ok, *pair(out+(1 if ty == S else 3),n,True), *([] if ty == S else header(out+1)),
         call(f"_{out} = {ty.replace('<','::<')}::new({params})",ok+3))
    x.at(ok+3,*x.ok(out,end))
    if dyn:
        x.at(20,go(end))
    x.check(g)
    return code, err, expected


def symbols(g):
    x = Graph(Y,36,3)
    x.validate_size(0,4,"Symbol",35)
    for i,n,reg,addr,start,err in [(9,16,2,41,43,36),(19,26,3,42,45,34)]:
        prev = val(15,4,"usize") if i == 9 else val(25,20,"&[u8]")
        x.at(i,prev,call(f"_{n+1} = SectionHeader::get_data_range(move _{reg})",i+3))
        x.attempt(i+3,n,R,n+2,i+5,err)
        x.read(i+5,n,addr,start,i+10,34)
    x.at(29,val(35,30,"&[u8]"),*header(37),
         call("_36 = ParsingTable::<'_, E, Symbol>::new(move _37, move _38, move _25)",32))
    x.at(32,call("_39 = StringTable::<'_>::new(move _35)",33))
    x.at(33,"_40 = (copy _36, copy _39);",*x.ok(40,36))
    x.at(34,go(36))
    x.at(35,go(36))
    x.check(g)


def section(g):
    kind, = match(r"switchInt\(copy _3\) -> \[(\d+): bb1, otherwise: bb2\];",g[0][1])
    mask, = match(r"_17 = BitAnd\(move _18, const (\d+)_u64\);",g[11][2])
    x = Graph(B,36,5)
    x.at(0,"_3 = copy ((*_2).1: u32);",g[0][1])
    x.at(1,f"_5 = const elf_bytes::{E}::section_data::promoted[0] as &[u8] (PointerCoercion(Unsize, Implicit));",
         "_6 = Option::<CompressionHeader>::None;", "_4 = (copy _5, move _6);",*x.ok(4,36))
    x.at(2,call("_8 = SectionHeader::get_data_range(copy _2)",3))
    x.attempt(3,7,R,9,6,36)
    x.read(6,7,49,50,11,35)
    x.at(11,val(16,11,"&[u8]"),"_18 = copy ((*_2).2: u64);",g[11][2],
         "switchInt(copy _17) -> [0: bb14, otherwise: bb15];")
    x.at(14,"_20 = Option::<CompressionHeader>::None;", "_19 = (copy _16, move _20);",*x.ok(19,32))
    x.at(15,"_21 = const 0_usize;",*header(24),"_26 = &mut _21;",
         call("_23 = <CompressionHeader as ParseAt>::parse_at::<E>(move _24, move _25, move _26, copy _16)",16))
    x.attempt(16,22,"CompressionHeader",27,18,34)
    x.at(18,val(29,22,"compression::CompressionHeader","move"),"_34 = copy _21;",
         "_33 = core::ops::RangeFrom::<usize> { start: move _34 };",
         call("_32 = slice::<impl [u8]>::get::<core::ops::RangeFrom<usize>>(move _16, move _33)",21))
    x.at(21,"_37 = copy _21;", "_40 = copy ((*_2).5: u64);",call("_39 = <u64 as TryInto<usize>>::try_into(move _40)",22))
    x.attempt(22,38,"usize",41,24,33,True)
    x.at(24,val(43,38,"usize"),"_36 = (move _37, copy _43);","_35 = ParseError::SliceReadError(move _36);",
         call("_31 = Option::<&[u8]>::ok_or::<ParseError>(move _32, move _35)",27))
    x.attempt(27,30,"&[u8]",44,29,33)
    x.at(29,val(46,30,"&[u8]"),"_48 = Option::<CompressionHeader>::Some(copy _29);",
         "_47 = (copy _46, move _48);",*x.ok(47,32))
    for i,to in enumerate([36,34,35,36],32):
        x.at(i,go(to))
    x.check(g)
    return kind,mask


def select(g, name, closures):
    dyn = name == "dynamic"
    ty = D if dyn else Y
    x = Graph(f"Option<{ty}>",37 if dyn else 21,8 if dyn else 2)
    for i,n,typ,fn,to,none,missing in ([(0,2,"SectionHeader","section_headers",5,13,12),
                                         (13,18,"ProgramHeader","segments",18,31,30)] if dyn else
                                        [(0,3,"SectionHeader","section_headers",8,3,7)]):
        mod = "section" if not i else "segment"
        cb = closures[name,int(i != 0)]
        x.at(i,call(f"_{n} = {E}::{fn}(copy _1)",i+1))
        x.case(i+1,n+1,n,none,i+2 if dyn else 4,dyn)
        dst, ref, it = (n+2,n+2,n+5) if dyn else (5,2,10)
        k = to-3 if dyn else 4
        x.at(k,val(dst,n,f"parse::{T}{mod}::{typ}>","copy","Some"), *([] if dyn else ["_2 = copy _5;"]),
             f"_{it+1} = &_{ref};",call(f"_{it} = ParsingTable::<'_, E, {typ}>::iter(move _{it+1})",k+1))
        x.at(k+1,f"_{it-1} = &mut _{it};",
             call(f"_{it-2} = <ParsingIterator<'_, E, {typ}> as Iterator>::find::<{cb}>"
                  f"(move _{it-1}, const ZeroSized: {cb})",k+2))
        x.case(k+2,it+2,it-2,missing,to,dyn)
    def empty(i,reg,end):
        x.at(i,f"_{reg} = Option::<{ty}>::None;",*x.ok(reg,end))
    if dyn:
        x.at(5,val(10,5,"section::SectionHeader","copy","Some"),"_14 = &_10;",
             call(f"_13 = {E}::section_data_as_dynamic(move _1, move _14)",6))
        x.attempt(6,12,D,15,9,35)
        x.at(9,val(17,12,"parse::ParsingTable<'_, E, dynamic::Dyn>","move"),
             f"_11 = Option::<{D}>::Some(copy _17);",*x.ok(11,35))
        x.at(18,val(26,21,"segment::ProgramHeader","copy","Some"),"_29 = &_26;",
             call("_28 = ProgramHeader::get_file_data_range(move _29)",19))
        x.attempt(19,27,R,30,21,34)
        x.read(21,27,43,44,26,33,1)
        x.at(26,val(37,32,"&[u8]"),*header(40),
             call("_39 = ParsingTable::<'_, E, Dyn>::new(move _40, move _41, move _37)",29))
        x.at(29,f"_38 = Option::<{D}>::Some(move _39);",*x.ok(38,33))
        empty(32,42,37)
        for i,j in [(12,32),(30,31),(31,32),(33,34),(34,36),(35,36),(36,37)]:
            x.at(i,go(j))
    else:
        empty(3,6,20)
        empty(7,14,19)
        x.at(8,val(13,8,"section::SectionHeader","copy","Some"),"_7 = copy _13;","_18 = &_2;",
             "_20 = copy (_13.6: u32);","_19 = move _20 as usize (IntToInt);",
             call("_17 = ParsingTable::<'_, E, SectionHeader>::get(move _18, move _19)",9))
        x.attempt(9,16,"SectionHeader",21,11,19)
        x.at(11,val(23,16,"section::SectionHeader"),"_15 = copy _23;","_27 = &_7;","_28 = &_15;",
             call(f"_26 = {E}::section_data_as_symbol_table(move _1, move _27, move _28)",14))
        x.attempt(14,25,Y,29,16,21)
        x.at(16,val(31,25,"(parse::ParsingTable<'_, E, symbol::Symbol>, string_table::StringTable<'_>)","move"),
             f"_24 = Option::<{Y}>::Some(copy _31);",*x.ok(24,21))
        x.at(19,go(20))
        x.at(20,go(21))
    x.check(g)


def graphs(text):
    bodies_by_name, closures = {}, {}
    for pos,sig,body in bodies(text):
        if not sig.startswith("fn elf_bytes::<impl at engines/elf/src/elf_bytes.rs:"):
            continue
        name,params = sig.split(">::",1)[1].split("(",1)
        if m := re.fullmatch(r"(dynamic|dynamic_symbol_table|symbol_table)::\{closure#([01])\}",name):
            cb, = re.findall(r"\{closure@[^}]+\}",params)
            closures[m[1],int(m[2])] = cb
        if name in methods:
            extra,ty = methods[name]
            check(params == f"{args}{extra}) -> Result<{ty}, ParseError> {{" and name not in bodies_by_name,sig)
            bodies_by_name[name] = (text.count("\n",0,pos)+1,sig,instructions(body))
    check(bodies_by_name.keys()==methods.keys(),bodies_by_name.keys())
    check(len(set(closures.values())) == len(closures) == 4,closures)
    promoted, = re.findall(r"^const elf_bytes::<impl at engines/elf/src/elf_bytes.rs:[\d: ]+>::"
                           r"section_data::promoted\[0\]: &\[u8; 0\] = \{\n(.*?)^}",text,re.S|re.M)
    check(instructions(promoted)==[["_1 = [];","_0 = &_1;","return;"]],promoted)
    return bodies_by_name, closures


def validate(arch,files,out):
    path, = [p for p in files if p.name.startswith("elf-")]
    decl = declarations(out / (arch+".types"))[path.stem]
    for ty, fields in [("file::FileHeader","class endianness"),("elf_bytes::ElfBytes","ehdr data"),
                       ("section::SectionHeader","sh_name sh_type sh_flags sh_addr sh_offset sh_size sh_link sh_info sh_addralign sh_entsize")]:
        [[names]] = decl[ty]
        check(names.split()[:len(fields.split())+1] == ["named"] + fields.split(), ty)
    group,closures = graphs(path.read_text())
    src = (here / "elf_sections.lean.in").read_text()
    hits = {}
    for name,(line,sig,g) in group.items():
        hits[path.name,line,sig] = "elf_sections",name
        if name == "section_data":
            k,m = section(g)
            src += f"""
theorem section_data (a b n : Nat) (r : R Bytes) (p : Header) :
    readSection {k} {m} a b n r p = expected a b n r p := section_ok _ _ _ _ _
"""
            bad = section([[s.replace("2048_u64","1024_u64") for s in bb] for bb in g])[1]
            src += f"""
theorem wrong_mask : readSection {k} {bad} 1 2048 1 (.ok [1]) (fun _ => .ok (0,1)) ≠
    expected 1 2048 1 (.ok [1]) (fun _ => .ok (0,1)) := by intro eq; cases eq
"""
        elif name == "section_data_as_symbol_table":
            symbols(g)
        elif name.startswith("section_data_as_"):
            kind = name.removeprefix("section_data_as_")
            code,err,tag = adapter(kind,g)
            valid = "v" if kind == "dynamic" else "(.ok ())"
            arg = " (v : R Unit)" if kind == "dynamic" else ""
            src += f"""
theorem {name} (n : Nat){arg} (d : R Body) :
    adapt {code} {err} n {valid} d = accepted {tag} n {valid} d := adapter _ _ _ _
"""
        else:
            select(g,name,closures)
            if name != "dynamic":
                tag = 2 if name == "symbol_table" else 11
                src += f"theorem {name} : sym {tag} = linked {tag} := symbols _\n"
    names = [name for _,name in hits.values()] + ["wrong_mask"]
    dest = out / (arch+"-elf-sections.lean")
    dest.write_text(src + "".join(f"#print axioms {n}\n" for n in names) + "end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"ELF section contracts and compression mask witness")
    return hits
