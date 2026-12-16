"""Check release discriminants against named variants and field declarations."""
import json
import re
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations


def eq(ref, slot):
    return f"_{slot} = discriminant({ref}); _0 = Eq(copy _{slot}, const @a@_isize); return;"


def any_of(ref, slot):
    return f"""_{slot} = discriminant({ref}); switchInt(move _{slot}) -> [@a@: bb2, @b@: bb2, @c@: bb2, otherwise: bb1];
_0 = const false; goto -> bb3;
_0 = const true; goto -> bb3;
return;"""


double = "_4 = no_retag copy (*_2); "+eq("(*_4)", 3)
patterns = {
    "rustbox_awk_syntax": [
        ("is_lvalue(_1: &ast::Expr)", "ast::Expr", "Var Field Index", any_of("(*_1)", 2))],
    "rustbox_awk": [
        ("::is_array(_1: &Value)", "value::Value", "Array", eq("(*_1)", 2)),
        ("::run_phases::{closure#0}(", "machine::VPat", "!Begin",
         "_4 = discriminant(((*_2).0: machine::VPat)); _3 = Eq(copy _4, const @a@_isize); _0 = Not(move _3); return;")],
    "rustbox_sedes": [("::take_up::{closure#0}(", "nfa::St", "Split", double)],
    "rustbox_primitives": [("run_m4::{closure#9}(", "m4::CliAction", "File", eq("(*_2)", 3))],
    "compcol": [
        ("encode_optimal::{closure#0}(", "lzma::engine::Decision", "Match", double),
        ("phase_rank(_1: full::DecPhase)", "gzip::full::DecPhase", "rank",
         "_2 = discriminant(_1); _0 = copy _2 as u8 (IntToInt); return;"),
        ("::is_complete(_1: &deflate::decoder::Decoder)", "deflate::decoder::DecState", "Done",
         """_3 = discriminant(((*_1).9: deflate::decoder::DecState)); _2 = Eq(copy _3, const @a@_isize); switchInt(move _2) -> [0: bb4, otherwise: bb1];
_4 = copy ((*_1).5: usize); switchInt(copy _4) -> [0: bb2, otherwise: bb3];
_5 = copy ((*_1).11: bool); _0 = Not(move _5); goto -> bb5;
goto -> bb4;
_0 = const false; goto -> bb5;
return;""")],
    "rust_init": [
        ("::find_active_conflict::{closure#0}(", "service::ServiceState", "Starting Running Oneshot",
         any_of("((*_2).14: service::ServiceState)", 3)),
        ("::finalize_service_exit::{closure#0}(", "service::PendingAction", "Remove Replace",
         """_3 = discriminant(((*_2).23: service::PendingAction)); switchInt(move _3) -> [@a@: bb2, @b@: bb2, otherwise: bb1];
_0 = const PendingAction::None; goto -> bb4;
_4 = &mut ((*_2).23: service::PendingAction); _0 = core::mem::replace::<PendingAction>(move _4, const PendingAction::None) =>
goto -> bb4;
return;"""),
        ("::new::{closure#0}(_1: &mut {closure@applets/rust-init/src/condition.rs:", "condition::ConditionKind", "Cmdline",
         """_4 = discriminant(((*_2).0: condition::ConditionKind)); _3 = Eq(copy _4, const @a@_isize); switchInt(move _3) -> [0: bb1, otherwise: bb2];
_0 = const true; goto -> bb5;
_8 = no_retag copy ((*_1).0: &mut rustbox_init_core::Gate); _6 = copy ((*_2).1: bool); _7 = Condition::check(move _2) =>
_5 = Gate::observe(move _8, move _6, move _7) =>
_0 = const false; goto -> bb5;
return;""")],
    "rustbox_jq": [
        ("::as_bool(_1: &V)", "value::V", "truth",
         """_3 = discriminant((*_1)); switchInt(move _3) -> [@a@: bb3, @b@: bb2, otherwise: bb1];
_2 = const false; goto -> bb4;
_4 = no_retag copy (((*_1) as Bool).0: bool); _2 = Eq(copy _4, const false); goto -> bb4;
_2 = const true; goto -> bb4;
_0 = Not(move _2); return;""")],
}

# An enum projected from a struct needs both the declaration of the
# parent field and the enum discriminants. The other inputs are direct.
owners = {
    "machine::VPat": ("machine::VRule", {0: "pat"}),
    "service::ServiceState": ("service::RunningService", {14: "state"}),
    "service::PendingAction": ("service::RunningService", {23: "pending_action"}),
    "condition::ConditionKind": ("condition::Condition", {0: "kind", 1: "blocking"}),
    "deflate::decoder::DecState": ("deflate::decoder::Decoder", {5: "pending", 9: "state", 11: "poisoned"}),
}


def check_input(sig, ty, table):
    if ty in owners:
        parent, slots = owners[ty]
        row, = table[parent]
        if any(row[0].split()[i+1] != field for i, field in slots.items()):
            raise ValueError(parent)
    else:
        parent = ty
    if "{closure@" in sig:
        ref = {"nfa::St": "&&nfa::St", "lzma::engine::Decision": "&&Decision",
               "service::PendingAction": "&mut RunningService"}.get(ty, "&"+parent.split("::")[-1])
        if not sig.endswith(f", _2: {ref}) -> " + ("PendingAction {" if ty == "service::PendingAction" else "bool {")):
            raise ValueError(sig)


def claim(ty, rows, want, tags):
    names = [name for i, (name, tag, _) in enumerate(rows) if tag == str(i)]
    if not names or len(set(names)) != len(rows):
        raise ValueError(ty)
    # Enumerate only the discriminant. No payload range is presumed.
    v = f"({json.dumps(names)} : List String)[i.val]!"
    if want == "rank":
        order = "FixedHeader ExtraLen ExtraData Name Comment HeaderCrc Deflate Trailer BetweenMembers Done".split()
        body = f"i.val % 256 = {json.dumps(order)}.idxOf {v}"
        if set(order) != set(names):
            raise ValueError(names)
    elif want == "truth":
        if rows[int(tags["b"])] != ["Bool", tags["b"], "tuple 0"]:
            raise ValueError(ty)
        body = (f'∀ b : Bool, (!(if i.val = {tags["a"]} then true else if i.val = {tags["b"]} then b == false else false)) = '
                f'({v} != "Null" && ({v} != "Bool" || b))')
    else:
        options = want.lstrip("!").split()
        if not set(options) <= set(names):
            raise ValueError(options)
        actual = f"{list(map(int, tags.values()))}.contains i.val"
        spec = f"{json.dumps(options)}.contains {v}"
        if want.startswith("!"):
            body = f"(!{actual}) = decide ({v} ≠ {json.dumps(options[0])})"
        elif want == "Remove Replace":
            if "None" not in names:
                raise ValueError(names)
            body = (f'(if {actual} then ({v}, "None") else ("None", {v})) = '
                    f'(if {spec} then ({v}, "None") else ("None", {v}))')
        elif want == "Cmdline":
            body = f"(if {actual} then (true, false) else (false, true)) = ({spec}, !{spec})"
        elif want == "Done":
            body = (f"∀ empty poisoned : Bool, (if {actual} then (if empty then !poisoned else false) else false) "
                    f"= (empty && !poisoned && {spec})")
        else:
            body = actual+" = "+spec
    return f"∀ i : Fin {len(rows)}, {body} := by decide +kernel"


def jq(path, table, hits):
    for ty, order in (
        ("value::V", "Null Bool* Num* Wide* Str* Array* Object*"),
        ("filter::BinOp", "Pipe* Comma Assign Update UpdateMath* UpdateAlt Alt Or And Cmp* Math*"),
        ("filter::MathOp", "Add Sub Mul Div Rem"),
    ):
        expected = [[k.rstrip("*"), str(i), "tuple 0" if k.endswith("*") else "unit"]
                    for i, k in enumerate(order.split())]
        if table[ty] != expected:
            raise ValueError(ty)
    here = Path(__file__).parent
    patterns, params = {}, {}
    for item in (here/"Jq.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        patterns[sig] = name, expected
    text = path.read_text()
    for pos, sig, body in bodies(text):
        if sig in patterns:
            name, expected = patterns.pop(sig)
            found = capture(expected, graph(body))
            if found is None or not params.keys().isdisjoint(found):
                raise ValueError(sig)
            params.update(found)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "variants", name
    lean = (here/"Jq.lean.in").read_text()
    if patterns or set(re.findall(r"@(\w+)@", lean)) != params.keys():
        raise ValueError("jq parameter binding")
    return re.sub(r"@(\w+)@", lambda m: params[m[1]], lean)


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    hits, proofs = {}, []
    lean = "import Std\nnamespace Checked\n"
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in patterns:
            continue
        table = tables[path.stem]
        text = path.read_text()
        for pos, sig, body in bodies(text):
            for key, ty, want, pattern in patterns[crate]:
                if key not in sig:
                    continue
                tags = capture(pattern, graph(body))
                if tags is None:
                    raise ValueError(sig)
                check_input(sig, ty, table)
                name = "tag"+ty.split("::")[-1]
                lean += f"theorem {name} : {claim(ty,table[ty],want,tags)}\n#print axioms {name}\n"
                hits[path.name, text.count("\n", 0, pos)+1, sig] = "variants", name
                proofs.append(name)
    if len(set(proofs)) != sum(map(len, patterns.values())) or len(hits) != len(proofs):
        raise ValueError(proofs)
    path, = [p for p in files if p.name.startswith("rustbox_jq-")]
    lean += jq(path, tables[path.stem], hits)
    proofs.extend(("valueOrder", "precedence", "term"))
    if len(hits) != len(proofs):
        raise ValueError("jq coverage")
    dest = out/(arch+"-variants.lean")
    dest.write_text(lean+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "named variant checks")
    return hits
