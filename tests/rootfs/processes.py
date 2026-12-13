"""Compare procfs output on isolated child processes we own."""
from pathlib import Path
import os
from subprocess import PIPE, Popen, run
import sys
import time

root = Path(sys.argv[1]).resolve()
ref = Path(sys.argv[2]).resolve()
parent = str(os.getpid())
count = 0
def compare(name, *args):
    global count
    def output(base):
        p = run([base/name, *args], stdout=PIPE, stderr=PIPE, timeout=15)
        assert p.returncode in (0,1), (p.args, p.returncode,p.stderr)
        return p.returncode,[line.split() for line in p.stdout.splitlines()]
    expected = output(ref)
    actual = output(root)
    assert actual == expected, (name, args,expected,actual)
    count += 1

children=[]
try:
    for n in range(3):
        code='import time;open("/proc/self/comm","w").write("rb) worker");print("ok",flush=True);time.sleep(360)'
        child=Popen([sys.executable,'-c',code,'item '+str(n)], stdout=PIPE)
        children.append(child)
        assert child.stdout.readline()==b'ok\n'
        time.sleep(.03)
    pids=','.join(str(c.pid) for c in children)
    for fields in ['pid=,ppid=,sid=,pgid=,nlwp=,uid=,s=,comm=', 'pid=,comm=', 'pid=,args=']:
        compare('ps','-p',pids,'-o',fields)
    compare('ps', '-p','2147483647','-o','pid=')
    compare('ps', '--no-headers','-p',pids,'-o','pid,ppid,comm')
    for flags in [[],['-c'],['-d',':'],['-n'],['-o'],['-l'],['-a']]:
        compare('pgrep','-P',parent,*flags,'-x',r'rb\) worker')
    compare('pgrep','-P',parent,'-i','WORKER')
    compare('pgrep','-P',parent,'-f','item [12]$')
    compare('pgrep','-P',parent,'-x','worker')
    compare('pgrep','-P',parent,'-c','absent')
    assert all(c.poll() is None for c in children)
    print(count, 'procps comparisons on three owned children passed')
finally:
    for c in children:
        if c.poll() is None:
            c.terminate()
        c.wait()
