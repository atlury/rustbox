"""Compare only queries on our own process and policy applied to new children."""
import os,resource,sys
from pathlib import Path
from subprocess import PIPE,run

root=Path(sys.argv[1]).resolve()
ref=Path('/usr/bin')
pid=str(os.getpid())
cpus=sorted(os.sched_getaffinity(0))
before=resource.getrlimit(resource.RLIMIT_NOFILE)
count=0
def call(base,cmd,*args):
    p=run([base/cmd,*args],stdout=PIPE,stderr=PIPE,timeout=20,env=dict(os.environ,LC_ALL='C'))
    assert p.returncode==0,(cmd,args,p.returncode,p.stderr)
    return p.stdout
def compare(cmd,*args):
    global count
    a,b=call(ref,cmd,*args),call(root,cmd,*args)
    assert a and a.split()==b.split(),(cmd,args,a,b)
    count+=1

for opt in ['-pc','-p']:
    compare('taskset',opt,pid)
for cmd in ['ionice','chrt']:
    compare(cmd,'-p',pid)
for opts in [[],['--cpu','--as','--nofile'],['--core','--stack','--nproc']]:
    compare('prlimit','-p',pid,'--noheadings','--raw','-o','RESOURCE,SOFT,HARD',*opts)
    compare('prlimit','-p',pid,*opts)
def child(code):
    return [sys.executable,'-c',code]
inspect=child('import os;print(sorted(os.sched_getaffinity(0)))')
for selected in [cpus[:1],cpus[:2],cpus[::2],cpus]:
    compare('taskset','-c',','.join(map(str,selected)),*inspect)
    compare('taskset',hex(sum(1<<n for n in selected)),*inspect)
if cpus==list(range(len(cpus))):
    compare('taskset','-c',f'0-{cpus[-1]}:2',*inspect)
for opt in ['-o','-b','-i']:
    compare('chrt',opt,'0',*child('import os;print(os.sched_getscheduler(0))'))
for opts in [['-n3'],['-c3'],['-c2','-n3'],['-c2'],['-c0']]:
    compare('ionice',*opts,'/usr/bin/ionice')
for opts in [['--nofile=128:'],['--nofile=128:256'],['--core=0','--nofile=96']]:
    compare('prlimit',*opts,*child('import resource as r;print(r.getrlimit(r.RLIMIT_NOFILE),r.getrlimit(r.RLIMIT_CORE))'))
for cmd,args in [('taskset',['-c','4-0']),('taskset',['0']),('chrt',['-b','4']),('prlimit',['--nofile=300:200']),('ionice',['-c2','-n9'])]:
    p=run([root/cmd,*args,'/bin/echo','wrong'],stdout=PIPE,stderr=PIPE,timeout=10)
    assert p.returncode==1 and not p.stdout,(cmd,args,p)
assert sorted(os.sched_getaffinity(0))==cpus and resource.getrlimit(resource.RLIMIT_NOFILE)==before
print(count,'util-linux comparisons, 5 rejected launches and unchanged parent limits and affinity passed')

if len(sys.argv)>2:
    assert cpus[:4]==list(range(4))
    observed=[]
    for mask in range(1,16):
        indexes=[i for i in range(4) if mask&(1<<i)]
        for flags in [[hex(mask)],['-c',','.join(map(str,indexes))]]:
            out=call(root,'taskset',*flags,*child('import os;print(*sorted(os.sched_getaffinity(0)))'))
            assert list(map(int,out.split()))==indexes
            observed.append(out)
    Path(sys.argv[2]).write_bytes(b''.join(observed))
