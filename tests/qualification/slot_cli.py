"""Exercise the shared map across growth, repeated keys and marker boundaries."""
from hashlib import sha256
from pathlib import Path
import subprocess


def check(stage,workspace,snapshot,record,env):
    with workspace():
        def run(cmd,data,expected,tag,route=()):
            before = snapshot()
            argv = [*route,*cmd]
            p = subprocess.run([stage/argv[0],*argv[1:]],input=data,capture_output=True,env=env,timeout=8)
            good = expected(p.stdout) if callable(expected) else p.stdout==expected
            intact = snapshot()==before
            # Long matching prefixes otherwise hide duplicate names or missing macros.
            offset = 0
            if not good and isinstance(expected,bytes):
                offset = next((i for i,(a,b) in enumerate(zip(p.stdout,expected)) if a!=b),
                              min(len(p.stdout),len(expected)))
            record(cmd[0],tag,good and not p.returncode and not p.stderr and intact,
                   (p.returncode,intact,offset,p.stdout[offset:offset+32],p.stderr[:64]))

        for name in ('rustbox-primitives','awk','bc','flex','m4','sed'):
            print('SLOTS',stage.parts[1],name,sha256((stage/name).read_bytes()).hexdigest())
        for n in (254,255,256):
            names = [b'x'+bytes([97+k//26,97+k%26]) for k in range(n)]
            words = b'\n'.join(names)+b'\n'
            Path('words').write_bytes(words)
            pairs = b'\n'.join(a+b' '+a for a in names)
            for i,prefix in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
                tag = f'{i}-{n}'
                run(['tsort'],pairs,words,tag,prefix)
                run(['ptx','-i','words'],names[-1]+b'\n',b'',tag,prefix)
            tag = str(n)
            for name in ('awk','gawk'):
                run([name,'BEGIN {for(i=1;i<='+tag+';i++) a[i]=i; print a['+tag+']}'],b'',tag.encode()+b'\n',tag)
            run(['bc'],f'for(i=1;i<={n};i++) a[i]=i\na[{n}]\n'.encode(),tag.encode()+b'\n',tag)
            definitions = b''.join(b'D'+str(i).encode()+b' a\n' for i in range(n))
            scan = definitions + b'%%\n{D'+str(n-1).encode()+b'} return 78901;\n%%\n'
            run(['flex','-t'],scan,lambda out:b'yylex' in out and b'return 78901;' in out,tag)
        data = b''.join(b"define(`"+a+b"',`ok')dnl\n" for a in names)
        run(['m4'],data+words,b'ok\n'*len(names),'macros')
        run(['sed','-n',';'.join('/^'+a.decode()+'$/p' for a in names)],words,words,'patterns')

        for name in ('awk','gawk'):
            run([name,'BEGIN {for (i=1;i<=254;i++) a[i]=i; delete a[1]; a[255]=7; print a[254],a[255]}'],
                b'',b'254 7\n','move')
        # The first choice swaps 0 and 1. Every following offset is zero.
        Path('random').write_bytes(b'\0\0\1'+bytes(4096))
        expected = b''.join(f'{x}\n'.encode() for x in [1,0,*range(2,254)])
        run(['shuf','--random-source=random','-i','0-131071','-n','254'],b'',expected,'sparse')
