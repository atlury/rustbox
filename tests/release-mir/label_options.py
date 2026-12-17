"""Check the compiled file mutation tables and their option-error exits."""
import re
from compose import require
from flow import edges
from values import bodies, check_lean, instructions


def validate(arch, files, out):
    system, = [p.read_text() for p in files if p.name.startswith('rustbox_primitive_core-')]
    text, = [t for p in files if p.name.startswith('rustbox_primitives-')
             and 'fn apply_preserve_attr(' in (t := p.read_text())]

    def table(src, name, count):
        body, = re.findall(r'^const '+re.escape(name)+r': [^\n]* = \{\n(.*?)^}',src,re.M|re.S)
        # Every constructor must use literal option spellings. Include even
        # literal u8 return values in the conservative short-name check.
        longs = re.findall(r'= const "([a-z-]+)";',body)
        shorts = re.findall(r'const (\d+)_u8',body)
        calls = re.findall(r"OptSpec::<'_>::(\w+)\(",body)
        require(len(calls),count)
        require(set(calls) <= {'flag','req','new','short_flag','long_flag','long_req','long_opt'},True)
        require(len(longs),sum(not k.startswith('short_') for k in calls))
        require(len(shorts),sum(not k.startswith('long_') for k in calls))
        return [list(x.encode()) for x in longs],list(map(int,shorts))

    common,keys = table(system,'STANDARD_OPTIONS',2)
    attrs, = re.findall(r'^const PRESERVE_ENTRIES: [^\n]+ = \{\n(.*?)^}',text,re.M|re.S)
    names = re.findall(r'= const b"([a-z]+)";',attrs)
    require(len(names),6)
    source = ['import Std','namespace Checked',"""
def accepts (names : List (List Nat)) (key : List Nat) : Bool :=
  names.any fun name => name.take key.length == key
"""]
    proofs = []
    def claim(name,expr):
        proofs.append(name)
        source.append(f'theorem {name} : {expr} := by decide +kernel')

    def absent(names,word):
        return f'accepts {names} {list(word.encode())} = false'

    claim('attributes',absent([list(x.encode()) for x in names],'context'))
    for cmd,key,n in [('cp','cp::SPECS::promoted[0]',33),('mv','mv::SPECS',14),
                      ('install','install::SPECS',17),('mkdir','mkdir::SPECS',3),
                      ('nodes','MODE_SPECS',1),('id','id::SPECS',7),('listing','ls::SPECS',58)]:
        longs,shorts = table(text,key,n)
        claim(cmd,' ∧ '.join([f'(90 : Nat) ∉ {shorts+keys}',absent(longs+common,'context'),
                              absent(longs+common,'preserve-context')]))

    # The full graphs bind the calls and promoted tables. Follow the error
    # successors to return, permitting only cleanup after the status assignment.
    code = {sig.split('(')[0][3:]: instructions(body) for _,sig,body in bodies(text)
            if sig.startswith(('fn parse_cli(', 'fn cp::run(', 'fn mv::run(', 'fn install::run(',
                               'fn id::run(', 'fn run_with_personality(', 'fn mkdir::run(', 'fn mkfifo::run(', 'fn mknod::run('))}
    def finish(g,pc):
        require(len(g[pc]),2)
        seen = set()
        while True:
            require(pc in seen,False)
            seen.add(pc)
            op, = g[pc][-1:] if len(seen)==1 else g[pc]
            if op=='return;':
                return
            pc = int(re.fullmatch(r'(?:goto -> bb|drop\(_\d+\) -> \[return: bb)(\d+)(?:, unwind unreachable\])?;',op)[1])

    for cmd in ('cp','mv','install','mkdir','mkfifo','mknod','id','run_with_personality','parse_cli'):
        g = code[cmd if cmd in ('parse_cli','run_with_personality') else cmd+'::run']
        pc, = [i for i,row in enumerate(g) if re.search(r' = parse_(cli|getopt_long)\(',row[-1])]
        dst = g[pc][-1].split()[0]
        test, = edges(g[pc])
        disc,switch = g[test]
        tag = disc.split()[0]
        require(disc,f'{tag} = discriminant({dst});')
        require(switch.startswith(f'switchInt(move {tag}) -> [0: bb'),True)
        err = int(re.search(r', 1: bb(\d+)',switch)[1])
        if cmd in ('install','parse_cli'):
            calls = ['<alloc::vec::Vec<u8> as Deref>::deref','emit_stderr']
            if cmd=='install':
                calls.insert(0,"<Files<'_> as DerefMut>::deref_mut")
            for call in calls:
                require(f' = {call}(' in g[err][-1],True)
                err, = edges(g[err])
            require(g[err][0], '_0 = const 1_i32;' if cmd=='install' else
                    "_0 = core::result::Result::<ParsedArgs<'_>, i32>::Err(copy _6);")
        else:
            status = 2 if cmd=='run_with_personality' else 1
            require(f'const {status}_i32' in g[pc][-1],True)
            require(g[err][0],f'_0 = copy (({dst} as Err).0: i32);')
        finish(g,err)
    cp = code['cp::run']
    require(cp[74][-1].startswith('_69 = apply_preserve_attr('),True)
    require(edges(cp[74]),[75])
    require(cp[75],['_68 = &_69;', '_67 = core::result::Result::<(), ()>::is_err(move _68) -> [return: bb76, unwind unreachable];'])
    require(cp[76][-1],'switchInt(move _67) -> [0: bb78, otherwise: bb77];')
    require(cp[77][0],'_0 = const 1_i32;')
    finish(cp,77)
    path = out/(arch+'-labels.lean')
    path.write_text('\n'.join(source+[f'#print axioms {n}' for n in proofs]+['end Checked']))
    check_lean(path,proofs)
    print(arch,len(proofs),'label exclusions and ten failure exits checked')
