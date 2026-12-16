"""Execute the seven release table initializers and their runtime counterparts."""
import re
from fixed import replay
from values import bodies, check_lean, declarations, here, instructions


def initializer(text, name):
    body, = re.findall(r"^(?:const|static) "+re.escape(name)+r": [^\n]+ = \{\n(.*?)^}", text, re.M|re.S)
    return body.replace(" (cleanup): {", ": {")


def literal(text, name):
    (row, end), = instructions(initializer(text, name))
    if end != "return;" or not re.fullmatch(r"_0 = \[const -?\d+_(?:u8|i16|u32)(?:, const -?\d+_(?:u8|i16|u32))*\];", row):
        raise ValueError(name)
    return tuple(map(int, re.findall(r"const (-?\d+)_", row)))


def widths(body):
    return dict(re.findall(r"let (?:mut )?(_\d+): \[?(usize|isize|i16|bool|u(?:8|16|32))\b", body))


def cases(text, core, fn):
    def check(name, expected):
        code = " ".join(x for b in instructions(initializer(text, name)) for x in b)
        code = re.sub(r"\{(alloc\d+): &\[\w+; \d+\]\}",
                      lambda m: statics[m[1]], code)
        code = re.sub(r"<static\(DefId\(\d+:\d+ ~ zrip_core\[\w+\]::fse::(\w+)\)\)>", r"\1", code)
        if code != expected:
            raise ValueError((name, code))
    statics = dict(re.findall(r"^(alloc\d+) \(static: (\w+)\)$", text, re.M))
    if fn == "build_predefined":
        for tag, log in (("LL", 6), ("ML", 6), ("OF", 5)):
            if core.count(f"const {tag}_DEFAULT_ACCURACY: u8 = const {log}_u8;") != 1:
                raise ValueError(tag)
            tables = tag != "OF"
            data = f"_4 = const {tag}_DEFAULT_DIST; _3 = &(*_4); _2 = &(*_3); _1 = move _2 as &[i16] (PointerCoercion(Unsize, Implicit)); "
            data += (f"_9 = const {tag}_BITS_TABLE; _8 = &(*_9); _7 = &(*_8); _6 = move _7 as &[u8] (PointerCoercion(Unsize, Implicit)); "
                     f"_13 = const {tag}_BASELINE_TABLE; _12 = &(*_13); _11 = &(*_12); _10 = move _11 as &[u32] (PointerCoercion(Unsize, Implicit)); "
                     "_5 = Extra::Tables(move _6, move _10); " if tables else "_5 = Extra::Offset; ")
            check("PREDEFINED_"+tag, data+f"ConstEvalCounter; _0 = {fn}::<{1<<log}>(move _1, const zrip_core::fse::{tag}_DEFAULT_ACCURACY, move _5) -> [return: bb1, unwind: bb2]; return; resume;")
            extra = (literal(core,tag+"_BITS_TABLE"), literal(core,tag+"_BASELINE_TABLE")) if tables else None
            yield tag, 1<<log, literal(core,tag+"_DEFAULT_DIST"), (log, extra)
        return
    rows = fn == "code_rows"
    for tag,n in ((("LL",64),("ML",128)) if rows else (("LIT",288),("DIST",32))):
        target = tag+"_ROWS" if rows else "FIXED_"+tag+"_REV"
        source = tag+"_CODE_TABLE" if rows else "FIXED_"+tag+"_LENGTHS"
        module = "block_encoder" if rows else "deflate::encoder"
        provider = module if rows else "deflate::tables"
        check(target, f"_4 = const {module}::{target}::promoted[0]; _2 = &(*_4); _1 = &(*_2); ConstEvalCounter; _0 = {fn}::<{n}>(move _1) -> [return: bb1, unwind: bb2]; return; resume;")
        check(target+"::promoted[0]", f"_1 = const {provider}::{source}; _0 = &_1; return;")
        if rows:
            values = literal(text, source)
        else:
            body = initializer(text, source)
            values = tuple(replay(instructions(body), None, set(), True, widths=widths(body)))
        if len(values) != n:
            raise ValueError(source)
        yield target, n, values, ()


def validate(arch, files, out):
    def get(crate):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        return path, path.read_text()
    _, core = get("zrip_core")
    hits, arrays = {}, {}
    for crate, fn, claim in [("compcol","compute_canonical_reversed","deflate"),
                             ("zrip_encode","code_rows","runs"),
                             ("zrip_decode","build_predefined","states")]:
        path, text = get(crate)
        if crate == "zrip_decode":
            types = declarations(out/(arch+".types"))[path.stem]
            if types["seq_table::Extra"] != [["Tables","0","tuple 0 1"],["Offset","1","unit"]]:
                raise ValueError("sequence inputs")
        samples = list(cases(text, core, fn))
        forms = set()
        for pos,sig,body in bodies(text):
            if not sig.startswith("fn "+fn+"("):
                continue
            ctfe = text.endswith("// MIR FOR CTFE\n",0,pos)
            forms.add(ctfe)
            seen, graph = set(), instructions(body)
            for tag,n,values,args in samples:
                result = replay(graph, values, seen, ctfe, size=n, extra=args, widths=widths(body))
                if len(result) != n or arrays.setdefault(tag,result) != result:
                    raise ValueError((sig,tag))
            # Unused zero lengths, assertion failures and impossible enum tags.
            missed = {"deflate": [set(), {6,24}], "runs": [set(),set()],
                      "states": [{2,26,27,35},{2,28,29,37}]}[claim][ctfe]
            count = {"deflate": (25,27), "runs": (21,21), "states": (44,46)}[claim][ctfe]
            if len(graph) != count or set(range(count))-seen != missed:
                raise ValueError((sig, seen))
            hits[path.name,text.count("\n",0,pos)+1,sig] = "codebooks",claim
        if len(forms) != 2:
            raise ValueError(fn)
    if len(hits) != 6 or len(arrays) != 7:
        raise ValueError(hits)
    lean = (here/"Codebooks.lean.in").read_text()
    dest = out/(arch+"-codebooks.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: str(arrays[m[1]]), lean))
    check_lean(dest, ["deflate","runs","states","bounded","transition"])
    print(arch, len(hits), "codebook constructors, 672 entries in each emission")
    return hits
