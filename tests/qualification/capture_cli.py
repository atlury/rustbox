"""Check captured output and distinguish launch errors from child exit codes."""
import hashlib, os, re, subprocess
from pathlib import Path
from standard_cli import fail_call


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    for name in ('watch','ldd','curl','wget','flock','xargs','find','time','run-parts','rustbox-env','rustbox-primitives','m4'):
        print('CAPTURE',arch,stage.parts[1],name,hashlib.sha256((stage/name).read_bytes()).hexdigest())

    def fault():
        fail_call(63 if arch=='aarch64' else 0,read_size=1)

    def lost_write():
        fail_call(64 if arch=='aarch64' else 1,read_size=4)

    def no_memory():
        fail_call(222 if arch=='aarch64' else 9,arg1=4,error=12)

    def run(prefix,name,label,args,want,data=b'',inject=fault):
        args = [*prefix,name,*args]
        args[0] = stage/args[0]
        try:
            p = subprocess.run(args,input=data,capture_output=True,env=env,timeout=4,
                               preexec_fn=inject)
            err = p.stderr
            if name=='time':
                err = re.sub(rb'real [0-9]+\.[0-9]{3}\nuser [0-9]+\.[0-9]{3}\nsys [0-9]+\.[0-9]{3}\n\Z', b'',err)
                if err==p.stderr:
                    err = b'missing timing results'
            got = p.returncode,p.stdout,err
            record(name,label,got==want and snapshot()==before,(p.returncode,len(p.stdout),p.stdout[:16],p.stderr))
        except subprocess.TimeoutExpired:
            record(name,label,False,'command timed out')

    with workspace():
        payload = b'x'*524287+b'\n'
        Path('payload').write_bytes(payload)
        Path('out').write_bytes(b'unchanged')
        marker = 'echo launched >>out; exit 17'
        for kind in ('missing','memory','126','127'):
            folder = Path('p'+kind)
            folder.mkdir()
            program = folder/'job'
            script = marker if kind=='memory' else 'exit '+kind
            program.write_text('#!/missing-interpreter\n' if kind=='missing' else '#!/bin/sh\n'+script+'\n')
            program.chmod(0o755)
        before = snapshot()
        routes = ([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])
        child = ['/bin/busybox','cat','payload']
        script = 'exec '+' '.join(child)
        for i,prefix in enumerate(routes):
            for kind,cmd in [('direct',['-x',*child]),('shell',[script])]:
                label = str(i)+'-'+kind
                run(prefix,'watch',label,['-t','-e',*cmd],(1,b'',b'watch command: Linux errno 5\n'))
                run(prefix,'watch',label+'-ok',['-t','-q','1','-n','0.1',*cmd],(0,payload*2,b''),inject=None)
            run(prefix,'ldd',str(i),['/bin/busybox'],(1,b'',b'ldd: cannot invoke system loader (Linux errno 5)\n'))
            for name,flag in [('curl','-o'),('wget','-O')]:
                run(prefix,name,str(i),[flag,'out','http://box.invalid/'],(1,b'',b'no valid DNS response\n'*2+b'host lookup failed\n'))
        data = f"esyscmd(`{script}')sysval\n".encode()
        message = f"m4:stdin:1: cannot run command `{script}': Input/output error\n".encode()
        run([],'m4','capture',[],(0,b'127\n',message),data)
        run([],'m4','capture-ok',[],(0,payload+b'0\n',b''),data,None)

        for i,prefix in enumerate(routes):
            for label,hook,e in [('missing',None,2),('write',lost_write,2),('memory',no_memory,12),
                                 ('126',lost_write,0),('127',lost_write,0)]:
                # On allocation failure the child must never run.
                script = marker if label=='memory' else 'exit '+label
                cmd = ['./missing'] if e==2 else ['/bin/sh','-c',script]
                suffix = f'Linux errno {e}'.encode()
                key = str(i)+'-'+label
                code = 0 if e else int(label)
                run(prefix,'watch',key,['-xte',*cmd],
                    (1,b'',b'watch command: '+suffix+b'\n') if e else (code,b'',b''),inject=hook)
                run(prefix,'flock',key,['out',*cmd],
                    (69,b'',b'flock: cannot run command ('+suffix+b')\n') if e else (code,b'',b''),inject=hook)
                run(prefix,'xargs',key,cmd,
                    (127 if e==2 else 126,b'',cmd[0].encode()+b': cannot execute\n') if e else (123,b'',b''),b'item\n',hook)
                run(prefix,'find',key,['out','-exec',*cmd,'{}','+'],(1,b'',b''),inject=hook)
                if i in (0,2):
                    run(prefix,'time',key,cmd,
                        (127 if e==2 else 126,b'',b'time: exec: '+suffix+b'\n') if e else (code,b'',b''),inject=hook)
                    folder = 'pmissing' if e==2 else 'p'+label
                    reason = suffix if e else b'exit status '+label.encode()
                    run(prefix,'run-parts',key,[folder],
                        (1,b'',b'run-parts: '+folder.encode()+b'/job: '+reason+b'\n'),inject=hook)

        cmd = ['/bin/sh','-c','echo launched >ran']
        size = sum(len(a)+1 for a in cmd)
        for i,prefix in enumerate(routes):
            for label,flags,data in [('empty',[],b''),('space',[],b'  \n'),('eof',['-E','STOP'],b'STOP\n')]:
                run(prefix,'xargs',f'{i}-{label}',[f'-s{size-1}',*flags,*cmd],
                    (1,b'',b'xargs: argument list too long\n'),data,None)
                Path('ran').unlink(missing_ok=True)
            run(prefix,'xargs',f'{i}-skip',['-r','-s1',*cmd],(0,b'',b''),inject=None)
            run(prefix,'xargs',f'{i}-exact',['-s5'],(0,b'\n',b''),inject=None)
            run(prefix,'xargs',f'{i}-short',['-s4'],(1,b'',b'xargs: argument list too long\n'),inject=None)
