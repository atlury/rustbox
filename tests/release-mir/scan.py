"""Check every block of the eight-byte scans before instantiating Scan.lean.in."""
import re

from abi import graph, capture
from values import bodies, here


def loads(name):
    """Expand the seven remaining guarded loads after checking the first index."""
    first, arg, base, dest, bound = {
        "memchr": (3, 2, 4, 11, 5),
        "memchr2": (7, 3, 7, 14, 8),
        "memchr3": (5, 4, 8, 15, 9),
        "memrchr": (3, 2, 7, 10, 11),
    }[name]
    reverse = name == "memrchr"
    idx = base if reverse else dest + 1
    for i in range(1, 8):
        load = f"_{dest} = copy (*_{arg})[_{idx}]; "
        dest += 3 if reverse or i == 1 else 4
        idx = dest + 1
        if reverse:
            advance = f"_{idx} = Add(copy _{base}, const {i}_usize); "
        else:
            advance = f"_{idx+1} = copy _{base}; _{idx} = Add(move _{idx+1}, const {i}_usize); "
        guard = idx + (1 if reverse else 2)
        yield (load + advance + f"_{guard} = Lt(copy _{idx}, copy _{bound}); "
               f"assert(move _{guard}, $bounds, copy _{bound}, copy _{idx}) "
               f"-> [success: bb{first+i+1}, unwind unreachable];")


def translate(path, text):
    filter_span, = re.findall(r"^fn count_byte::\{closure#0\}\(_1: &mut "
                              r"(\{closure@engines/sedes/src/bytes\.rs:[\d: ]+\}), _2: &&u8\)", text, re.M)
    rows = list(bodies(text))
    # The value reader checks source agreement separately. Counting needs
    # equality even if the source and MIR were both changed to inequality.
    pred, = [graph(b) for _, s, b in rows if s.startswith("fn count_byte::{closure#0}(")]
    if pred != ("_5 = no_retag copy (*_2); _3 = copy (*_5); _6 = no_retag copy ((*_1).0: &u8); "
                "_4 = copy (*_6); _0 = Eq(copy _3, move _4); return;"):
        raise ValueError("unexpected remainder predicate")
    hits, params = {}, {}
    for template in (here / "Scan.mir.in").read_text().strip().split("\n\n"):
        sig, pattern = template.split("\n", 1)
        name = sig[3:].split("(")[0]
        (pos, _, body), = [r for r in rows if r[1] == sig]
        if "$loads" in pattern:
            pattern = pattern.replace("$loads", "\n".join(loads(name)))
        pattern = (pattern.replace("$filter", filter_span).replace("$opt", "core::option::Option::<usize>::")
                   .replace("$u64", "core::num::<impl u64>::")
                   .replace("$bounds", '"index out of bounds: the length is {} but the index is {}"'))
        m = capture(pattern, graph(body))
        if m is None:
            raise ValueError(("unexpected scan graph", sig))
        params.update(m)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "scan", "word_" + name
    return hits, params


def generate(path):
    text = path.read_text()
    hits, params = translate(path, text)
    for before, after, key, bad in (("_4 = Add(copy _4, const 8_usize);",
                                     "_4 = Add(copy _4, const 9_usize);", "memchrStep", "bad_step"),
                                    ("_6 = const 0_usize;", "_6 = const 1_usize;", "seed", "bad_seed")):
        _, new = translate(path, text.replace(before, after, 1))
        if {k for k in new if new[k] != params[k]} != {key}:
            raise ValueError(("missed scan mutation", key))
        params[bad] = new[key]
    order = "_10 = [move _11, move _14, move _18,"
    try:
        translate(path, text.replace(order, "_10 = [move _14, move _11, move _18,", 1))
    except ValueError as error:
        if not isinstance(error.args[0], tuple) or error.args[0][0] != "unexpected scan graph":
            raise
    else:
        raise ValueError("missed load order change")
    source = (here / "Scan.lean.in").read_text()
    for key, value in params.items():
        source = source.replace("@" + key + "@", value)
    return hits, source
