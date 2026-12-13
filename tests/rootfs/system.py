"""Read-only comparisons and single-snapshot identities on Linux."""
import os
from pathlib import Path
from subprocess import PIPE, run
import sys

root = Path(sys.argv[1]).resolve()
def lines(exe, *args):
    p = run([exe, *args], stdout=PIPE, stderr=PIPE, text=True,
            env=dict(os.environ, LC_ALL='C'), timeout=30)
    assert p.returncode == 0, (exe, args, p)
    return [r.split() for r in p.stdout.splitlines() if r and not r.startswith('#')]

checks = [
    ('lsmem','-rnb','-o','RANGE,SIZE,STATE,REMOVABLE,BLOCK'),
    ('lsmem','-arnb','-o','BLOCK,SIZE,STATE'),
    ('lsmem','-b','--summary=only'),
    ('lscpu','-p=CPU,CORE,SOCKET,ONLINE'),
    ('lscpu','-b','-p=SOCKET,CPU'),
    ('lscpu','-a','-p=CPU,ONLINE'),
]
for cmd,*args in checks:
    oracle = lines(Path('/usr/bin') / cmd, *args)
    actual = lines(root / cmd, *args)
    assert oracle and oracle == actual, (args,oracle[:3],actual[:3])
summary = lines(root / 'lscpu')
assert ['Architecture:', os.uname().machine] in summary
assert ['On-line','CPU(s)','list:',Path('/sys/devices/system/cpu/online').read_text().strip()] in summary
info = {line.split(':')[0]:int(line.split()[1])*1024 for line in Path('/proc/meminfo').read_text().splitlines()}
for unit,scale in [('b',1),('k',1024),('m',1<<20),('g',1<<30)]:
    for wide in [False, True]:
        header,mem,swap,total=lines(root/'free','-t'+unit+('w' if wide else ''))
        assert len(mem) == len(header)+1 == 7 + int(wide)
        assert mem[0]=='Mem:' and swap[0]=='Swap:' and total[0]=='Total:'
        m,s,t = (list(map(int,row[1:])) for row in [mem,swap,total])
        assert m[0]==info['MemTotal']//scale and s[0]==info['SwapTotal']//scale
        # The snapshot values may change between launches. For each output,
        # floor division loses at most one unit in a two-term sum.
        slack=int(scale>1)
        assert 0 <= m[0]-m[1]-m[-1] <= slack
        assert 0 <= s[0]-s[1]-s[2] <= slack
        for i in range(3):
            assert 0 <= t[i]-m[i]-s[i] <= slack
for cmd,flags in [('free',['-bm']),('lscpu',['-p','-e']),('lsmem',['--summary=invalid'])]:
    p=run([root/cmd,*flags], stdout=PIPE,stderr=PIPE,timeout=5)
    assert p.returncode == 1 and not p.stdout
print('6 util-linux comparisons, architecture, online list, 8 free snapshots and 3 rejection cases passed')
