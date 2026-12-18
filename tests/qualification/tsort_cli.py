"""Check the surviving edges and every cycle witness, independently of queue order."""
from hashlib import sha256
from itertools import permutations
from pathlib import Path
import os, subprocess
import boundary
from standard_cli import fail_call


def ordered(p, nodes, edges):
    # Each witness names a cycle in the remaining multigraph. Its closing
    # edge is removed once. The final order must respect every other edge.
    header = b'tsort: -: input contains a loop:\n'
    if p.returncode!=int(bool(p.stderr)) or p.stdout[-1:]!=b'\n':
        return False
    first,*cycles = p.stderr.split(header)
    if first:
        return False
    for group in cycles:
        cycle = [s.removeprefix(b'tsort: ') for s in group.split(b'\n')[:-1]]
        if not cycle or group!=b''.join(b'tsort: '+s+b'\n' for s in cycle) or len(set(cycle))!=len(cycle):
            return False
        if any(pair not in edges for pair in zip(cycle,cycle[1:]+cycle[:1])):
            return False
        edges.remove((cycle[-1],cycle[0]))
    order = p.stdout[:-1].split(b'\n')
    return sorted(order)==sorted(nodes) and all(order.index(a)<order.index(b) for a,b in edges)


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    nodes = (b'a',b'b',b'\xff')
    chain = b'a b b c'
    out = b'a\nb\nc\n'
    with workspace():
        files()
        Path('-f').write_bytes(b' '*16383+chain)
        Path('cycle').write_bytes(b'a b b a')
        cycle = b'tsort: cycle: input contains a loop:\ntsort: a\ntsort: b\n'
        before = snapshot()
        for i,prefix in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
            cmd = [*prefix,'tsort']
            cmd[0] = stage/cmd[0]
            print('TSORT',arch,stage.parts[1],i,cmd[0].name,sha256(cmd[0].read_bytes()).hexdigest())

            def result(label,ok,detail):
                record('tsort',f'{i}-{label}',ok and snapshot()==before,detail)

            def invoke(data,args=(),**opts):
                return subprocess.run([*cmd,*args],input=data,capture_output=True,env=env,timeout=6,**opts)

            for mask in range(64):
                edges = [e for k,e in enumerate(permutations(nodes,2)) if mask>>k&1]
                edges += edges[::2]
                data = b'\n'.join(a+b'\t'+b for a,b in [*zip(nodes,nodes),*edges])
                p = invoke(data)
                result(str(mask),ordered(p,nodes,edges),p)

            def test(label,data=b'',args=(),stdout=b'',err=b'',**opts):
                p = invoke(data,args,**opts)
                result(label,(p.returncode,p.stdout,p.stderr)==(int(bool(err)),stdout,err),p)
            test('empty')
            test('file',args=['--','-f'],stdout=out)
            test('stdin',chain,['-'],out)
            test('odd',chain+b' d',err=b'tsort: odd number of tokens\n')
            test('extra',args=['src','dst'],err=b'tsort: extra operand\n')
            test('missing',args=['absent'],err=b'pin input: Linux errno 2\n')
            test('directory',args=['dir'],err=b'expected a regular file, FIFO or null device\n')
            test('invalid',args=['-q'],err=b'unknown short option\n')
            test('cycle',args=['cycle'],stdout=b'a\nb\n',err=cycle)
            test('bytes',b'a\rb b\x00c',stdout=b'a\rb\nb\x00c\n')
            names = [str(k).encode() for k in range(4097)]
            test('chain',b' '.join(a+b' '+b for a,b in zip(names,names[1:])),stdout=b'\n'.join(names)+b'\n')
            with open('/dev/full','wb') as full:
                for flag,text in [('help',b'tsort [FILE]\n'),('version',b'Rustbox 0.1.0\n')]:
                    test(flag,args=['--'+flag,'absent'],stdout=text)
                    p = subprocess.run([*cmd,'--'+flag],stdout=full,stderr=subprocess.PIPE,env=env,timeout=6)
                    result(flag+'-sink',(p.returncode,p.stderr)==(1,b'write: Linux errno 28\n'),p)
            def fail_read():
                fail_call(63 if arch=='aarch64' else 0,read_size=16384)
            test('read',args=['-'],data=chain,err=b'read: Linux errno 5\n',preexec_fn=fail_read)
            with boundary.deadline(cmd) as stack:
                reader,writer = boundary.pipe(stack)
                os.set_blocking(reader.fileno(),False)
                writer.write(chain)
                p = subprocess.run(cmd,stdin=reader,capture_output=True,env=env,timeout=6)
                result('late',(p.returncode,p.stdout,p.stderr)==(1,b'',b'read: Linux errno 11\n'),p)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,chain,env,1,True,order)
                result(order,ok==[0,out,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
            prefix = boundary.partial(cmd,chain,env,1,out)
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',out[:1]),prefix)
            for order in boundary.schedules(True):
                ok,bad = boundary.paired(cmd+['cycle'],b'',env,2,True,order)
                result('cycle-'+order,ok==[1,b'a\nb\n',cycle] and bad==[1,b'a\nb\n',b''],(ok,bad))
            short = boundary.partial(cmd+['cycle'],b'',env,2,cycle)
            result('cycle-prefix',short==(True,1,b'a\nb\n',b'',b't'),short)
            for label in ('resume','disconnect'):
                ok,detail = boundary.replace_input(cmd,env,label,[],chain,out,b'c\nb\na\n',b'c b b a')
                result(label,ok,detail)
