"""Observe a two-frame encode and controlled native worker creation failure."""
from pathlib import Path
import base64, hashlib, os, resource, subprocess
from compression_cli import ALIASES, ENCODERS, WRAPPERS

UID = 59513
DATA = b'A'*(1<<20) + b'B\0end\xff'


def drop():
    os.setgroups([])
    os.setgid(UID)
    os.setuid(UID)


def one_task():
    # Apply this after dropping privileges. Linux exempts real UID zero.
    drop()
    resource.setrlimit(resource.RLIMIT_NPROC,(1,1))


def check(stage,workspace,files,snapshot,record,env):
    for name in (*ALIASES,*WRAPPERS):
        binary = (stage/name).resolve(strict=True)
        print('WORKER',os.uname().machine,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    for name in ALIASES:
        for entry in (name,*WRAPPERS):
            cmd = [stage/entry]+([] if name==entry else [name])
            flags = [] if name in ENCODERS else ['--compress']
            prefix = '' if entry==name else name+'-'
            with workspace():
                files()
                os.chown('.',UID,UID)
                Path('src').write_bytes(DATA)
                os.chown('src',UID,UID)
                before = snapshot()

                def run(label,args,status,reason,setup=drop):
                    p = subprocess.run([*cmd,*flags,*args],input=b'',capture_output=True,timeout=30,
                                       env=env,preexec_fn=setup)
                    diag = (name+': '+reason+'\n').encode() if reason else b''
                    ok = (p.returncode==status and p.stderr==diag and snapshot()==before
                          and bool(p.stdout)==(status==0))
                    record(entry,prefix+label,ok,(p.returncode,len(p.stdout),p.stderr))
                    return p.stdout

                run('bad-count',['-T9','-c','src'],1,'expected 0 to 8 worker threads')
                run('denied',['--threads=2','-c','src'],1,'src: compression worker: Linux errno 11',one_task)
                if not name.endswith('cat'):
                    run('staged',['-T','2','-f','--rm','-o','dst','src'],1,
                        'src: dst: compression worker: Linux errno 11',one_task)
                data = run('ordered',['-T2','-c','src'],0,'')
                print('ENCODE',entry,name,base64.b64encode(data).decode('ascii'))
