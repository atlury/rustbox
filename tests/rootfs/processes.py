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
    compare('pkill','-0','-c','-P',parent,'-x',r'rb\) worker')
    compare('pkill','-0','-P',parent,'-x','absent')
    assert all(c.poll() is None for c in children)
    # Only the newest one of these three children may receive TERM.
    output=run([root/'pkill','--signal','TERM','-P',parent,'-n','-x',r'rb\) worker'],
               stdout=PIPE, stderr=PIPE, timeout=15)
    assert output.returncode == 0 and not output.stdout,output
    assert children[-1].wait(timeout=5) == -15
    assert all(c.poll() is None for c in children[:-1])
    print(count, 'procps comparisons and selected-child termination passed')
finally:
    for c in children:
        if c.poll() is None:
            c.terminate()
        c.wait()

# Keep the observer outside the selected subtree, so that the observer's
# PID does not appear in either rendering.
fixture = """
import subprocess as s, sys
children=[]
try:
    for i in range(3):
        cmd='sleep 90 & one=$!; sleep 90 & two=$!; echo ready; read done; kill "$one" "$two"; wait' if i==1 else 'sleep 90 & one=$!; echo ready; read done; kill "$one"; wait'
        c=s.Popen(['/bin/bash','-c',cmd],stdin=s.PIPE,stdout=s.PIPE)
        children.append(c)
        assert c.stdout.readline()==b'ready\\n'
    print('ready',flush=True)
    sys.stdin.readline()
finally:
    for c in children:
        c.communicate(b'end\\n')
"""
with Popen([sys.executable,'-c',fixture],stdin=PIPE,stdout=PIPE) as top:
    try:
        assert top.stdout.readline()==b'ready\n'
        time.sleep(.15)
        for flags in ['-AclnpT','-AclnT']:
            def tree(base):
                return run([base/'pstree',flags,str(top.pid)],stdout=PIPE,check=True,
                           env=dict(os.environ,LC_ALL='C'),timeout=10).stdout
            expected,actual=tree(Path(sys.argv[3]) if len(sys.argv)>3 else ref),tree(root)
            assert expected.count(b'sleep')==4 and actual==expected,(expected,actual)
        print('2 exact psmisc process trees passed')
    finally:
        top.communicate(b'end\n',timeout=10)
