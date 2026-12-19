"""Check captured output when the parent loses the exec status reply."""
import hashlib, os, subprocess
from pathlib import Path
from standard_cli import fail_call


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    for name in ('watch','ldd','curl','wget','rustbox-env','rustbox-primitives','m4'):
        print('CAPTURE',arch,stage.parts[1],name,hashlib.sha256((stage/name).read_bytes()).hexdigest())

    def fault():
        fail_call(63 if arch=='aarch64' else 0,read_size=4)

    def run(prefix,name,label,args,want,data=b'',inject=True):
        args = [*prefix,name,*args]
        args[0] = stage/args[0]
        try:
            p = subprocess.run(args,input=data,capture_output=True,env=env,timeout=4,
                               preexec_fn=fault if inject else None)
            got = p.returncode,p.stdout,p.stderr
            record(name,label,got==want and snapshot()==before,(p.returncode,len(p.stdout),p.stdout[:16],p.stderr))
        except subprocess.TimeoutExpired:
            record(name,label,False,'command timed out')

    with workspace():
        payload = b'x'*524287+b'\n'
        Path('payload').write_bytes(payload)
        Path('out').write_bytes(b'unchanged')
        before = snapshot()
        child = ['/bin/busybox','cat','payload']
        script = 'exec '+' '.join(child)
        for i,prefix in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            for kind,cmd in [('direct',['-x',*child]),('shell',[script])]:
                label = str(i)+'-'+kind
                run(prefix,'watch',label,['-t','-e',*cmd],(1,b'',b'watch command: Linux errno 5\n'))
                run(prefix,'watch',label+'-ok',['-t','-q','1','-n','0.1',*cmd],(0,payload*2,b''),inject=False)
            run(prefix,'ldd',str(i),['/bin/busybox'],(1,b'',b'ldd: cannot invoke system loader (Linux errno 5)\n'))
            for name,flag in [('curl','-o'),('wget','-O')]:
                run(prefix,name,str(i),[flag,'out','http://box.invalid/'],(1,b'',b'no valid DNS response\n'*2+b'host lookup failed\n'))
        data = f"esyscmd(`{script}')sysval\n".encode()
        message = f"m4:stdin:1: cannot run command `{script}': Input/output error\n".encode()
        run([],'m4','capture',[],(0,b'127\n',message),data)
        run([],'m4','capture-ok',[],(0,payload+b'0\n',b''),data,False)
