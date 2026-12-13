"""Check supported Rust 1.99 release MIR against the independent Lean contract.

Trusted inputs are rustc, this fail-closed subset translator, the semantics of
slice length, starts_with, TryInto and the 64-bit target layout. Each supported
input probe has an explicit out-of-bounds tag. Unrecognized code fails the run.
"""
from pathlib import Path
import re, subprocess as sp, os

out=Path("target/archive-codecs/mir").resolve()
contract=Path("proofs/ArchiveSpec.lean").read_text()

def blocks(source, name):
    body, = re.findall(r'^fn '+name+r'\(.*?\n(.*?)^}',source,re.S|re.M)
    return {n: [s.strip() for s in b.splitlines()
                if not re.fullmatch(r"Storage(?:Live|Dead)\(_\d+\);",s.strip())]
            for n,b in re.findall(r'^    (bb\d+): \{\n(.*?)^    }',body,re.S|re.M)}

def require(condition):
    if not condition: raise ValueError("unexpected MIR")

def padding(source):
    b=blocks(source,"pad")
    require(list(b)==['bb0','bb1','bb2'])
    require(b["bb0"][0]=="_6 = Eq(copy _2, const 0_u64);")
    env={"_1":"n","_2":"a"}
    for i in range(2):
        require(b[f"bb{i}"][-1]==f'assert(!copy _6, "attempt to calculate the remainder of `{{}}` with a divisor of zero", copy {["_1","_4"][i]}) -> [success: bb{i+1}, unwind unreachable];')
    require(len(b["bb0"])==2 and b["bb2"][-2:]==["_0 = move _3 as usize (IntToInt);","return;"])
    for line in b["bb1"][:-1]+b["bb2"][:-2]:
        dest,op,l,r=re.fullmatch(r'(_\d+) = (Rem|Sub)\((?:copy|move) (_\d+), (?:copy|move) (_\d+)\);',line).groups()
        require(dest not in env)
        if op=="Rem":
            require(r=="_2")
            env[dest]=f'({env[l]} % a)'
        else:
            env[dest]=f'(({env[l]} + 18446744073709551616 - {env[r]}) % 18446744073709551616)'
    return f"""
def rustPad (n a : Nat) := {env['_3']}
theorem pad_refines (n : Nat) (a : Nat) (ha : a = 4 ∨ a = 512) :
    n + rustPad n a = aligned n a ∧ rustPad n a < a := by
  rcases ha with h|h <;> subst a <;> unfold rustPad aligned <;> omega
"""

def field(source):
    b=blocks(source,"field")
    require(list(b)==["bb0","bb1","bb2"] and b["bb2"]==["return;"])
    op,=b["bb0"]
    width,=re.fullmatch(r'_2 = <u64 as TryInto<u(\d+)>>::try_into\(move _1\) -> \[return: bb1, unwind unreachable\];',op).groups()
    msg,=b["bb1"]
    require(re.fullmatch(r'_0 = core::result::Result::<u32, TryFromIntError>::map_err::<String, \{closure@[^}]+\}>\(move _2, const ZeroSized: \{closure@[^}]+\}\) -> \[return: bb2, unwind unreachable\];',msg))
    closure=blocks(source,r'field::\{closure#0\}')
    require(closure=={"bb0":['_0 = <&str as Into<String>>::into(const "newc field exceeds 32 bits") -> [return: bb1, unwind unreachable];'],"bb1":["return;"]})
    return f"""
def rustField (n : Nat) := if n < 2^{width} then some n else none
theorem field_refines (n : Nat) :
    (rustField n = some n ↔ n ≤ 4294967295) ∧
    (rustField n = none ↔ n > 4294967295) := by
  unfold rustField
  split <;> simp_all <;> omega
"""

def recognize(source):
    b=blocks(source,"detect")
    word,=re.findall(r'const LEGACY: \[u8; 4\] = \{[^}]+to_le_bytes\(const (\d+)_u32\)',source)
    require(re.search(r'const detect::promoted\[0\]: &\[u8; 4\] = \{[^}]+_1 = const LEGACY;\s+_0 = &_1;\s+return;',source))
    labels="Plain Gzip Xz Bzip2 Zstd Lz4 Legacy".split()
    require(b["bb0"].pop(0)=="_5 = PtrMetadata(copy _1);")
    require(b["bb31"]==["return;"])
    del b["bb31"]
    lines=[]
    visiting=set()
    done=set()
    def emit(node):
        require(node not in visiting)
        if node in done: return node
        visiting.add(node)
        stmts=b[node]
        if stmts[-1]=="goto -> bb31;":
            instr,_=stmts
            tag,=re.fullmatch(r'_0 = const Format::(\w+);',instr).groups()
            expr=str(labels.index(tag))
        elif node=="bb22":
            require(stmts==["_8 = const detect::promoted[0] as &[u8] (PointerCoercion(Unsize, Implicit));",
                "_7 = core::slice::<impl [u8]>::starts_with(move _1, move _8) -> [return: bb28, unwind unreachable];"])
            test,=b["bb28"]
            no,yes=re.fullmatch(r'switchInt\(move _7\) -> \[0: (bb\d+), otherwise: (bb\d+)\];',test).groups()
            done.add('bb28')
            cond=" ∧ ".join(f"{c} = {v}" for c,v in zip("abcd",int(word).to_bytes(4,"little")))
            expr=f"if n >= 4 ∧ {cond} then {emit(yes)} else {emit(no)}"
        elif len(stmts)==2:
            name,size=re.fullmatch(r'(_\d+) = Ge\(copy _5, const (\d+)_usize\);',stmts[0]).groups()
            no,yes=re.fullmatch(r'switchInt\(move '+name+r'\) -> \[0: (bb\d+), otherwise: (bb\d+)\];',stmts[1]).groups()
            expr=f"if n >= {size} then {emit(yes)} else {emit(no)}"
        else:
            stmt,=stmts
            i,minimum,arms=re.fullmatch(r'switchInt\(copy \(\*_1\)\[(\d+) of (\d+)\]\) -> \[(.*)\];',stmt).groups()
            require(int(i)<int(minimum))
            choices=arms.split(", ")
            default,=re.fullmatch(r'otherwise: (bb\d+)',choices.pop()).groups()
            expr=emit(default)
            for choice in reversed(choices):
                val,dest=re.fullmatch(r'(\d+): (bb\d+)',choice).groups()
                expr=f"if {'abcdef'[int(i)]} = {val} then {emit(dest)} else {expr}"
            expr=f"if n < {minimum} then 15 else {expr}"
        lines.append(f"  let {node} : Tag := {expr}")
        done.add(node)
        visiting.remove(node)
        return node
    emit("bb0")
    require(done==set(b))
    return """
def rustDetect (n : BitVec 64) (a b c d e f : Byte) : Tag :=
"""+"\n".join(lines)+"""
  bb0

theorem detect_refines (n : BitVec 64) (a b c d e f : Byte) :
    rustDetect n a b c d e f = signature n a b c d e f := by
  unfold rustDetect signature
  bv_decide
"""

def endings(tar,cpio):
    # Interpret the exact slice construction and the single returned sink call.
    call="_0 = <dyn for<'a> FnMut(&'a [u8]) -> core::result::Result<(), String> as FnMut<(&[u8],)>>::call_mut(move _1, move _{}) -> [return: bb{}, unwind unreachable];"
    t=blocks(tar,"finish")
    require(t=={"bb0":["_3 = const finish::promoted[0] as &[u8] (PointerCoercion(Unsize, Implicit));",
                        "_2 = (copy _3,);",call.format(2,1)],"bb1":["return;"]})
    value,size=re.findall(r"const finish::promoted\[0\]: &\[u8; \d+\] = \{[^}]*bb0: \{\s+_1 = \[const (\d+)_u8; (\d+)\];\s+_0 = &_1;\s+return;\s+\}",tar)[0]
    c=blocks(cpio,"finish")
    require(list(c)==[f"bb{i}" for i in range(8)])
    init,w=re.fullmatch(r'_2 = \[const (\d+)_u8; (\d+)\];',c["bb0"].pop(0)).groups()
    require(w=="124")
    buf=[int(init)]*int(w)
    for k in (0,2,4):
        lines=c["bb"+str(k)]
        while len(lines)>2:
            index,bound,byte=map(int,re.fullmatch(r"_2\[(\d+) of (\d+)\] = const (\d+)_u8;",lines.pop(0)).groups())
            require(index<bound<=len(buf))
            buf[index]=byte
        r,b=4+2*k,5+2*k
        require(lines[0]==f"_{b} = &mut _2;")
        expr=lines[1]
        prefix,limits=re.fullmatch(rf"_{r} = <\[u8; 124\] as IndexMut<([\w:]+)<usize>>>::index_mut\(move _{b}, const \1::<usize> (.*)\) -> \[return: bb{k+1}, unwind unreachable\];",expr).groups()
        bounds={key:int(n) for key,n in re.findall(r"(start|end): (\d+)_usize",limits)}
        require(set(bounds)=={"RangeTo":{"end"},"core::ops::Range":{"start","end"},"core::ops::RangeFrom":{"start"}}[prefix])
        start,end=bounds.get("start",0),bounds.get("end",len(buf))
        require(0<=start<=end<=len(buf))
        operations=c[f"bb{k+1}"]
        if len(operations)==2:
            data,=re.fullmatch(rf'_{r+2} = const b"([A-Z0-9!]+)" as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\);',operations[0]).groups()
            require(operations[1]==f"_{r-1} = core::slice::<impl [u8]>::copy_from_slice(move _{r}, move _{r+2}) -> [return: bb{k+2}, unwind unreachable];")
            require(len(data)==end-start)
            buf[start:end]=data.encode()
        else:
            fill,=re.fullmatch(rf"_{r-1} = core::slice::<impl \[u8\]>::fill\(move _{r}, const (\d+)_u8\) -> \[return: bb{k+2}, unwind unreachable\];",operations[0]).groups()
            require(len(operations)==1)
            buf[start:end]=[int(fill)]*(end-start)
    require(c["bb6"]==["_16 = &_2;","_15 = copy _16 as &[u8] (PointerCoercion(Unsize, Implicit));",
                        "_14 = (copy _15,);",call.format(14,7)] and c["bb7"]==["return;"])
    return f"""
def rustTarEnd : List UInt8 := List.replicate {size} {value}
def rustNewcEnd : List UInt8 := {buf}
theorem tar_finish_refines {{α : Type}} (sink : List UInt8 → α) :
    sink rustTarEnd = sink tarEnd := by rfl
theorem newc_finish_refines {{α : Type}} (sink : List UInt8 → α) :
    sink rustNewcEnd = sink newcEnd := by
  have same : rustNewcEnd = newcEnd := by decide +kernel
  rw [same]
"""

for arch in ("aarch64","x86_64"):
    triple=arch+"-unknown-linux-musl"
    def mir(package):
        sp.run(["cargo","rustc","--quiet","--release","--frozen","-p","rustbox-"+package,
                "--target",triple,"--","--emit=mir"],check=True,env=dict(os.environ,CARGO_TARGET_DIR=str(out)))
        path,=(out/triple/"release/deps").glob("rustbox_"+package.replace("-","_")+"-*.mir")
        return path.read_text()
    cpio=mir("cpio")
    compression=mir("compression")
    prelude=(contract+"\nnamespace ArchiveSpec\n"+padding(mir("primitive-core"))
             +field(cpio)+endings(mir("tar"),cpio))
    generated=prelude+recognize(compression)+"\nend ArchiveSpec\n"
    proof=out/(arch+".lean")
    proof.write_text(generated)
    sp.run(["lean","+leanprover/lean4:v4.36.0",str(proof)],check=True)
    print(arch,"passed Rust MIR refinement of pad, field, tar finish, cpio finish and detect")

    # Negative control. Keep the specification fixed and change only the first
    # byte recognized by the gzip decision in the emitted MIR.
    changed=compression.replace("[31: bb3, otherwise: bb2]", "[30: bb3, otherwise: bb2]",1)
    mutant=prelude+recognize(changed)+"\nend ArchiveSpec\n"
    require(generated!=mutant)
    negative=out/(arch+"-negative.lean")
    negative.write_text(mutant)
    result=sp.run(["lean","+leanprover/lean4:v4.36.0",str(negative)],stdout=sp.PIPE,stderr=sp.STDOUT)
    (out/(arch+"-negative.log")).write_bytes(result.stdout)
    require(result.returncode!=0 and b"counterexample" in result.stdout)
    print(arch,"Lean rejected the altered gzip signature")
