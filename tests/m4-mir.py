"""Translate a restricted subset of rustc 1.99 release MIR into Lean.

The trusted reader below only accepts the specified instruction forms.
Storage markers do not affect values. Rust's u8 ASCII predicates, slices,
iterator count, discriminant numbering and GNU's builtin table are inputs
to this check. Use the repository root as the working directory.
"""
from pathlib import Path
import re, subprocess as sp, sys, tempfile

if len(sys.argv) != 2:
    sys.exit("usage: python3 tests/m4-mir.py GNU_M4_1_4_21_SOURCE")

out = Path("target/qualify")
out.mkdir(parents=True, exist_ok=True)
source = Path("applets/primitives/ports/m4.rs").read_text()
gnu = (Path(sys.argv[1]) / "src/builtin.c").read_text().split("{NULL, false, false, false, NULL}")[0]
flags = dict((name, (ext, macro, blind)) for name, ext, macro, blind in re.findall(
    r'\{"([\w]+)", (true|false), (true|false), (true|false), m4_', gnu))
builtins = re.findall(r'=> b"(\w+)"', source.split('m4_builtins! {')[1].split('}')[0])
tokens = [s.strip().split('(')[0] for s in source.split('enum EvalTok {')[1].split('}')[0].split(',') if s.strip()]
if not (len(builtins) == len(flags) == 45 and set(builtins) == flags.keys()
        and len(set(tokens)) == len(tokens) == 29):
    raise ValueError("unexpected builtin or token inventory")

def blocks(mir, name):
    bodies = re.findall(r'^(?:fn |const )(?:m4::<impl at [^\n]+?>::)?' + re.escape(name)
                        + r'(?:\(|: )[^\n]*\n(.*?)^}', mir, re.S | re.M)
    if len(bodies) != 1:
        raise ValueError((name, len(bodies)))
    return {n: [s.strip() for s in body.splitlines() if not re.fullmatch(r"Storage(?:Live|Dead)\(_\d+\);", s.strip())]
            for n, body in re.findall(r'^    (bb\d+): \{\n(.*?)^    }', bodies[0], re.S | re.M)}

def translate(cfg, block, env, path=()):
    if block in path:
        raise ValueError("cycle in scalar MIR")
    path += (block,)
    def jump(label):
        return translate(cfg, label, env.copy(), path)
    for line in cfg[block]:
        if line == 'return;':
            return env.get('_0', f"({env['line']}, {env['pending']})" if 'line' in env else None)
        if m := re.fullmatch(r'goto -> (bb\d+);', line):
            return jump(m[1])
        if m := re.fullmatch(r'switchInt\((?:copy|move) (_\d+)\) -> \[(.*)\];', line):
            key = env[m[1]]
            targets = dict(t.split(': ') for t in m[2].split(', '))
            default = jump(targets.pop("otherwise"))
            if isinstance(key, int):
                return jump(targets[str(key)]) if str(key) in targets else default
            if list(targets) != ['0']:
                raise ValueError(line)
            return f"(if {key} then {default} else {jump(targets['0'])})"
        target, expr = line.removesuffix(';').split(' = ', 1)
        call = re.fullmatch(r'(.*) -> \[return: (bb\d+), unwind unreachable\]', expr)
        if call:
            expr = call[1]
        target = {'(*_1)':'line', '(*_2)':'pending'}.get(target, target)
        if not re.fullmatch(r"_\d+|line|pending", target):
            raise ValueError(line)
        if m := re.fullmatch(r'const (true|false|\d+_u8)', expr):
            value = m[1].removesuffix('_u8')
        elif m := re.fullmatch(r'(?:&|copy |move |no_retag copy |&\(\*)(_\d+)\)?', expr):
            value = env[m[1]]
        elif expr == 'discriminant(_1)':
            value = env['_1']
        elif m := re.fullmatch(r'Not\(move (_\d+)\)', expr):
            value = f"(!{env[m[1]]})"
        elif m := re.fullmatch(r'Eq\(copy (_\d+), const (\d+)_u8\)', expr):
            value = f"({env[m[1]]} == {m[2]})"
        elif m := re.fullmatch(r'core::num::<impl u8>::is_ascii_(alphabetic|alphanumeric)\(move (_\d+)\)', expr):
            value = f"({m[1]} {env[m[2]]})"
        elif expr == 'copy (*_2)':
            value = env['pending']
        elif expr == 'copy (*_4)':
            value = env['_4']
        elif expr == 'no_retag copy (*_2)':
            value = env['_2']
        elif expr == 'core::slice::<impl [u8]>::is_empty(copy _3)':
            value = 'xs.isEmpty'
        elif expr == 'core::slice::<impl [u8]>::last(copy _3)':
            value = 'xs.getLast?'
        elif expr == 'core::option::Option::<&u8>::Some(move _2)':
            value = f"(some {env['_2']})"
        elif expr == '<core::option::Option<&u8> as PartialEq>::eq(move _7, const m4::advance_file_slice::promoted[0])':
            value = f"({env['_7']} == {env['last']})"
        elif expr == 'core::slice::<impl [u8]>::iter(move _3)':
            value = 'xs'
        elif re.fullmatch(r"<core::slice::Iter<'_, u8> as Iterator>::filter::<\{closure@[^}]+\}>\(move _11, const ZeroSized: \{closure@[^}]+\}\)", expr):
            value = f"({env['_11']}.filter (fun c => {env['test']}))"
        elif re.fullmatch(r"<Filter<core::slice::Iter<'_, u8>, \{closure@[^}]+\}> as Iterator>::count\(move _10\)", expr):
            value = env['_10'] + '.length'
        elif m := re.fullmatch(r'core::num::<impl usize>::saturating_sub\(move (_\d+), const (\d+)_usize\)', expr):
            value = f"({env[m[1]]} - {m[2]})"
        elif m := re.fullmatch(r'Add\(copy \(\*_1\), (?:const (\d+)_usize|(?:copy|move) (_\d+))\)', expr):
            value = f"(add64 {env['line']} {m[1] or env[m[2]]})"
        else:
            raise ValueError(line)
        env[target] = value
        if call:
            return jump(call[2])
    raise ValueError(("missing terminator", block))

def generate(mir):
    cfg = {}
    def tr(name, **args):
        if name not in cfg:
            cfg[name] = blocks(mir, name)
        return translate(cfg[name], 'bb0', args)
    yield Path("proofs/M4Refinement.lean").read_text()
    yield """open MacroSpec
def alphabetic (n : Nat) : Bool := (n - 65 < 26 && 65 ≤ n) || (n - 97 < 26 && 97 ≤ n)
def alphanumeric (n : Nat) : Bool := alphabetic n || (48 ≤ n && n < 58)
"""
    for name, ref in [('is_ident_start','initial'), ('is_ident_cont','rest')]:
        yield f"def {name} (n : Nat) : Bool := {tr(name, _1='n')}"
        yield f"theorem {name}_correct (n : Nat) : {name} n = {ref} n := by"
        extra = 'rest, alphanumeric, ' if ref == 'rest' else ''
        yield f"  apply Bool.eq_iff_iff.mpr\n  simp [{name}, {extra}alphabetic, initial] <;> omega"
    for i, name in enumerate(['gnu_extension','builtin_groks_macro','needs_parens']):
        got = ','.join(tr(name, _1=j) for j in range(len(builtins)))
        want = ','.join(flags[b][i] for b in builtins)
        yield f"theorem {name}_correct : [{got}] = [{want}] := by decide"
    for j, op in enumerate(tokens):
        yield f'theorem prec_{op} : {tr("prec", _1=j)} = precedence "{op}" := by decide'
    last = tr("advance_file_slice::promoted[0]")
    test = tr("advance_file_slice::{closure#0}", _2='c')
    body = tr("advance_file_slice", line="p.1", pending="p.2", last=last, test=test)
    yield f"def advance (p : Position) (xs : List Nat) : Position := {body}"
    yield """theorem advanceCorrect (p : Position) (xs : List Nat)
    (h : cursor p + xs.length < 2^64) : advance p xs = xs.foldl step p := by
  rw [← bulkCorrect]
  have hn := fits64 p xs h (xs.count 10) (by omega)
  have hs := fits64 p xs h (xs.count 10 - 1) (by omega)
  cases p with
  | mk line pending =>
    cases pending <;> simp [advance, bulk, cursor, ← List.count_eq_length_filter]
      at hn hs ⊢ <;> simp [add64_assoc, hn, hs]
"""

for arch in ("aarch64", "x86_64"):
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        mir = (Path(tmp) / (arch + ".mir")).resolve()
        sp.run(["cargo","rustc","--frozen","--target",arch+"-unknown-linux-musl","--release",
                "-p","rustbox-primitives","--","--emit=mir="+str(mir)],check=True)
        proof = out / ("M4_" + arch + ".lean")
        compiled = mir.read_text()
        if compiled.count("fn advance_file_slice::{closure#") != 1:
            raise ValueError("expected a single line-counting predicate")
        proof.write_text("\n".join(generate(compiled)))
    sp.run(["lean", str(proof)], check=True)
    print(arch, "seven Rust functions checked against the M4 contracts")

# Replay the old bug on a copy of the last target's MIR. Force changeword
# down the same branch as changecom, which permits a call without parens.
prefix, rest = compiled.split("::needs_parens(_1: Builtin) -> bool {")
body, rest = rest.split("\n}", 1)
allow = f"{builtins.index('changecom')}: bb2,"
if body.count(allow) != 1:
    raise ValueError("unexpected needs_parens dispatch")
body = body.replace(allow, allow + f" {builtins.index('changeword')}: bb2,")
mutant = prefix + "::needs_parens(_1: Builtin) -> bool {" + body + "\n}" + rest
with tempfile.TemporaryDirectory(dir=out) as tmp:
    probe = Path(tmp) / "Regression.lean"
    text = "\n".join(generate(mutant))
    probe.write_text(text)
    line = text[:text.index("theorem needs_parens_correct")].count("\n") + 1
    result = sp.run(["lean", str(probe)], capture_output=True, text=True)
    if (result.returncode != 1 or f"Regression.lean:{line}:" not in result.stdout
            or "decide" not in result.stdout):
        raise RuntimeError("expected Lean to reject the changeword regression", result.stdout, result.stderr)
    print("Lean rejected the old changeword dispatch")
