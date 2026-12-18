"""Exercise the sleep syscall boundary in the disposable Linux guest."""
import hashlib, os, signal, subprocess, time
from boundary import waiting
from standard_cli import fail_call


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    nr = {'aarch64':101,'x86_64':35}[arch]
    for entry in ('sleep','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('PAUSE',arch,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    hint = b"Try 'sleep --help' for more information.\n"
    invalid = b"sleep: invalid time interval 'bad'\n"
    error = b'sleep: cannot sleep: Input/output error\n'
    with workspace():
        files()
        before = snapshot()
        for idx,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            prefix = [*route,'sleep']
            prefix[0] = stage/prefix[0]

            def case(label,args,err=b'',inject=True):
                opts = dict(preexec_fn=lambda:fail_call(nr)) if inject else {}
                p = subprocess.run([*prefix,*args],input=b'',env=env,capture_output=True,timeout=4,**opts)
                got = p.returncode,p.stdout,p.stderr
                want = int(bool(err)),b'',err
                record('sleep',str(idx)+'-'+label,got==want and snapshot()==before,(got,want))

            case('missing',[],b'sleep: missing operand\n'+hint)
            case('invalid',['30','bad','30','bad'],invalid*2+hint)
            case('zero',['0','0s','0m','0h','0d','0x0.0'])
            case('negative-zero',['--','-0'])
            case('finite',['0.001','0.001s'],inject=False)
            for label,args in [('whole',['1']),('nano',['1e-9']),('carry',['.5','.5']),
                               ('minute',['1m']),('hour',['1h']),('day',['1d']),
                               ('hex',['0x0.08']),('saturate',['1e300','1e300'])]:
                case(label,args,error)

            # Synchronize cancellation with an observed wait, independently of
            # the watchdog. Reap the process even if the observation fails.
            with subprocess.Popen(prefix+['60'],stdin=subprocess.DEVNULL,env=env,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE) as task:
                try:
                    limit = time.monotonic()+4
                    while task.poll() is None and time.monotonic()<limit:
                        if waiting(task.pid,str(nr)):
                            break
                        time.sleep(.001)
                    else:
                        raise RuntimeError(('no nanosleep observed',prefix,task.poll()))
                    task.terminate()
                    out,err = task.communicate(timeout=4)
                    got = task.returncode,out,err
                    record('sleep',str(idx)+'-cancel',got==(-signal.SIGTERM,b'',b'') and snapshot()==before,got)
                finally:
                    if task.poll() is None:
                        task.kill()
                        task.wait()
