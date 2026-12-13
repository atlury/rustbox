"""Compare read-only queries and bound changing counters with adjacent snapshots."""
from pathlib import Path
import os
from subprocess import run, PIPE
import sys

root = Path(sys.argv[1]).resolve()
ref = Path(sys.argv[2]).resolve()
def output(exe, *args):
    p=run([exe,*args],stdout=PIPE,stderr=PIPE,env=dict(os.environ,LC_ALL='C'),timeout=15)
    return p.returncode,p.stdout
def report(*args):
    status,data=output(root/'vmstat',*args)
    assert not status,(args,status,data)
    return [line.split() for line in data.decode().splitlines()]
def read(name):
    return {k: list(map(int,v)) for k,*v in map(str.split,Path('/proc/'+name).read_text().splitlines())}
for args in [('kernel.ostype',),('kernel/osrelease','vm.swappiness'),
             ('-n','kernel.pid_max','kernel.ostype'),('-N','vm/swappiness'),
             ('-b','kernel.ostype','kernel.osrelease'),
             ('kernel.nonexistent_rustbox_key','kernel.ostype')]:
    expected=output(ref/'sbin/sysctl',*args)
    assert expected[1] and expected[0]==int('nonexistent' in args[0]),expected
    actual=output(root/'sysctl',*args)
    assert actual==expected,(args,expected,actual)
for args in [('kernel.ostype=Linux',),('../stat',),('kernel//osrelease',),('-w','vm.swappiness')]:
    assert output(root/'sysctl',*args)==(1,b''),args

mem={k:int(v) for k,v,*_ in map(str.split,Path('/proc/meminfo').read_text().splitlines())}
before,vm=read('stat'),read('vmstat')
short=report('-f')
stats=report('-s')
table=report()
after,vm2=read('stat'),read('vmstat')
assert short[0][1:]==['forks'] and before['processes'][0]<=int(short[0][0])<=after['processes'][0]
status,data=output(ref/'bin/vmstat','-s')
assert status==0
expected=[line.split()[1:] for line in data.decode().splitlines()]
assert [line[1:] for line in stats]==expected,(stats,expected)
values=[int(row[0]) for row in stats]
assert values[0]==mem['MemTotal:'] and values[7]==mem['SwapTotal:']==sum(values[8:10])
for i,(n,key) in enumerate(zip(values[10:],['cpu']*10+['pgpgin','pgpgout','pswpin','pswpout','intr','ctxt','btime','processes'])):
    a,b=(vm,vm2) if key in vm else (before,after)
    col=i if key=='cpu' else 0
    # Linux iowait can decrease when tasks move between CPUs.
    if i!=4:
        assert a[key][col]<=n<=b[key][col],(key,i,a[key][col],n,b[key][col])
status,data=output(ref/'bin/vmstat')
assert status==0 and table[1]==data.decode().splitlines()[1].split()
row=list(map(int,table[2]))
assert len(row)==18 and min(row)>=0 and abs(sum(row[-6:])-100)<=3
ticks=after['cpu']
u,n,s,idle,w,irq,soft,st,g,gn=ticks
for part,pct in zip([u+n-g-gn,s+irq+soft,idle,w,st,g+gn],row[-6:]):
    assert abs(part*100/sum(ticks[:8])-pct)<1
secs=float(Path('/proc/uptime').read_text().split()[0])
for rate,k in zip(row[8:12],['pgpgin','pgpgout','intr','ctxt']):
    a,b=(vm,vm2) if k in vm else (before,after)
    assert a[k][0]/secs-1 <= rate <= b[k][0]/max(1,secs-2)+1,(k,rate)
print('6 sysctl comparisons, 4 rejected queries and 3 live vmstat reports passed')
