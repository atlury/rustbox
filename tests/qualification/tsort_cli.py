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
            def fail_read():
                fail_call(63 if arch=='aarch64' else 0,read_size=16384)
            test('read',args=['-'],data=chain,err=b'read: Linux errno 5\n',preexec_fn=fail_read)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,chain,env,1,True,order)
                result(order,ok==[0,out,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
            prefix = boundary.partial(cmd,chain,env,1,out)
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',out[:1]),prefix)
