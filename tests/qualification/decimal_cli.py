"""Leading decimal zeros and balanced exponents on installed command routes."""
import fcntl, hashlib, os, signal, subprocess, time
from boundary import waiting
from standard_cli import fail_call


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    nr,clock = {'aarch64':(101,115),'x86_64':(35,230)}[arch]
    for entry in ('printf','seq','m4','sleep','timeout','watch','flock','rustbox-text','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('DECIMAL',arch,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace():
        files()
        before = snapshot()

        def run(name,label,cmd,expected,code=0,err=b'',data=b'',**options):
            cmd[0] = stage/cmd[0]
            p = subprocess.run(cmd,input=data,capture_output=True,env=env,timeout=5,**options)
            got = p.returncode,p.stdout,p.stderr
            want = code,expected,err
            record(name,label,got==want and snapshot()==before,(got,want))

        zeros = '0'*800
        one = zeros+'1'
        half = '0.'+zeros+'5e800'
        quarter = '25'+'0'*99999+'e-100001'
        for i,route in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
            run('printf',f'{i}-values',[*route,'printf','%.2f\n',one,half,quarter,'-'+half,'1.25'],
                b'1.00\n0.50\n0.25\n-0.50\n1.25\n')
            run('seq',f'{i}-one',[*route,'seq','-f','%.2f',one,one],b'1.00\n')
            run('seq',f'{i}-end',[*route,'seq','-f','%.2f','0','.25',half],b'0.00\n0.25\n0.50\n')
        run('m4','values',['m4'],b'1.00 0.50 0.25\n',
            data=("format(\x60%.2f %.2f %.2f',\x60"+one+"',\x60"+half+"',\x60"+quarter+"')\n").encode())

        for i,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            for key,arg in [('one',one),('half',half),('plain','.5')]:
                run('sleep',f'{i}-{key}',[*route,'sleep',arg],b'',1,b'sleep: cannot sleep: Input/output error\n',
                    preexec_fn=lambda:fail_call(nr))
            # An underflow can still issue a one-nanosecond syscall. Check
            # that the long interval remains pending before cancellation.
            for key,arg in [('padded',zeros+'60'),('plain','60')]:
                cmd = [*route,'sleep',arg]
                cmd[0] = stage/cmd[0]
                with subprocess.Popen(cmd,stdin=subprocess.DEVNULL,env=env,stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as task:
                    try:
                        limit = time.monotonic()+4
                        seen = False
                        while task.poll() is None and time.monotonic()<limit:
                            if waiting(task.pid,str(nr)):
                                time.sleep(.02)
                                seen = waiting(task.pid,str(nr))
                                break
                            time.sleep(.001)
                        if task.poll() is None:
                            task.terminate()
                        out,err = task.communicate(timeout=4)
                        got = seen,task.returncode,out,err
                        record('sleep',f'{i}-wait-{key}',got==(True,-signal.SIGTERM,b'',b'') and snapshot()==before,got)
                    finally:
                        if task.poll() is None:
                            task.kill()
                            task.wait()
                run('timeout',f'{i}-{key}',[*route,'timeout',arg,'/bin/busybox','sleep','0.1'],b'')
            run('timeout',f'{i}-fraction',[*route,'timeout',zeros+'.00001','/bin/busybox','sleep','.4'],b'',124)
            for key,arg,want in [('one',one,'1.000'),('half',half,'0.500'),('plain','1','1.000')]:
                run('watch',f'{i}-{key}',[*route,'watch','-n',arg,'-x','-e','/bin/busybox','false'],
                    f'Every {want}s: /bin/busybox false\n\n'.encode(),1)
            # Open twice so the child waits on a separate file description.
            # Keep the lock until an observed retry sleep, then let it acquire.
            for key,arg in [('padded',zeros+'60'),('plain','60')]:
                with open('src','rb') as blocker, open('src','rb') as target:
                    fcntl.flock(blocker,fcntl.LOCK_EX)
                    fd = target.fileno()
                    cmd = [*route,'flock','-E','23','-w',arg,str(fd)]
                    cmd[0] = stage/cmd[0]
                    with subprocess.Popen(cmd,pass_fds=(fd,),env=env,stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as task:
                        try:
                            limit = time.monotonic()+4
                            seen = False
                            while task.poll() is None and time.monotonic()<limit:
                                if waiting(task.pid,str(nr)) or waiting(task.pid,str(clock)):
                                    seen = True
                                    break
                                time.sleep(.001)
                            fcntl.flock(blocker,fcntl.LOCK_UN)
                            out,err = task.communicate(timeout=4)
                            try:
                                fcntl.flock(blocker,fcntl.LOCK_EX | fcntl.LOCK_NB)
                                held = False
                            except BlockingIOError:
                                held = True
                            got = seen,held,task.returncode,out,err
                            record('flock',f'{i}-{key}',got==(True,True,0,b'',b'') and snapshot()==before,got)
                        finally:
                            if task.poll() is None:
                                task.kill()
                                task.wait()
