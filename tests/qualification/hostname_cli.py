"""UTS reads and changes inside the disposable Linux guest."""
import hashlib, os, socket, subprocess
import boundary
from standard_cli import fail_call


def concurrent(cmd,env,denied,close):
    # Stop after uname or a rejected setter, while the first process is
    # blocked delivering the result. A peer can change and read the name.
    with boundary.deadline(cmd) as owned:
        reader,writer,pad = boundary.filled(owned)
        args = [*cmd,'rejected'] if denied else cmd
        streams = dict(stderr=writer,stdout=subprocess.PIPE,user=65534,group=65534,extra_groups=[]) if denied else (
            dict(stdout=writer,stderr=subprocess.PIPE))
        task = owned.enter_context(subprocess.Popen(args,env=env,restore_signals=False,**streams))
        owned.callback(task.kill)
        writer.close()
        boundary.stalled(task,'hostname',2 if denied else 1)
        if os.uname().nodename!='before':
            return False,'blocked caller changed hostname'
        for extra,want in [(['after'],b''),([],b'after\n')]:
            p = subprocess.run(cmd+extra,env=env,capture_output=True,timeout=4)
            if (p.returncode,p.stdout,p.stderr)!=(0,want,b''):
                return False,(p.returncode,p.stdout,p.stderr)
        boundary.stalled(task,'hostname',2 if denied else 1)
        if close:
            reader.close()
            body = b''
        else:
            body = boundary.drain(reader,pad)
        out,err = task.communicate()
        got = task.returncode,out if denied else body,body if denied else err
        if denied:
            want = 1,b'',b'' if close else b'hostname: sethostname: Linux errno 1\n'
        else:
            want = (1,b'',b'write: Linux errno 32\n') if close else (0,b'before\n',b'')
        return got==want,(got,want)


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    uname,setname,prctl = (160,161,167) if arch=='aarch64' else (63,170,157)
    def current():
        return os.fsencode(os.uname().nodename)
    for name in ('hostname','rustbox-env','rustbox-primitives'):
        binary = (stage/name).resolve(strict=True)
        print('HOSTNAME',arch,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    prior = current()
    try:
        with workspace(),open('/dev/full','wb') as full:
            files()
            before = snapshot()
            for i,prefix in enumerate(('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')):
                entry,*args = (prefix+'hostname').split()
                cmd = [stage/entry,*args]
                def report(label,ok,detail):
                    observed = current()
                    record('hostname',f'{i}-{label}',ok and observed==expected and snapshot()==before,
                           (detail,observed,expected))
                expected = b'before'
                socket.sethostname(expected)
                test = boundary.session_command(cmd,env,report,b'hostname [NAME]\nPrint or set the Linux hostname.\n',full)
                test('extra',args=['a','b'],error=b'hostname: extra operand\n')
                test('read',out=b'before\n')
                test('end',args=['--'],out=b'before\n')
                test('uname',preexec_fn=lambda:fail_call(uname),error=b'hostname: uname: Linux errno 5\n')
                test('set',args=['new'],preexec_fn=lambda:fail_call(setname),error=b'hostname: sethostname: Linux errno 5\n')
                for label,args in [('read',[]),('set',['new'])]:
                    test('confine-'+label,args=args,preexec_fn=lambda:fail_call(prctl,arg1=2),
                         error=b'seccomp: Linux errno 5\n')
                test('long',args=['x'*65],error=b'hostname: sethostname: Linux errno 22\n')
                test('sink',stdout=full,error=b'write: Linux errno 28\n')
                partial = boundary.partial(cmd,b'',env,1,b'before\n')
                report('prefix',partial==(True,1,b'',b'write: Linux errno 27\n',b'b'),partial)
                ok,bad = boundary.paired(cmd,b'',env,1,True,'nonblock')
                report('read-nonblock',ok==[0,b'before\n',b''] and bad==[1,b'',b'write: Linux errno 11\n'],(ok,bad))
                for label,args in [('empty',[b'']),('dash',[b'-']),('literal',[b'--',b'--help']),
                                   ('bytes',[b'x\xff\n']),('limit',[b'y'*64])]:
                    expected = args[-1]
                    test(label,args=args)
                    test(label+'-read',out=expected+b'\n')
                for label,name in [('trailing',b'node'),('dash-end',b'-'),('empty-end',b'')]:
                    expected = name
                    test(label,args=[name,b'--'])
                expected = b'--'
                test('double-end',args=['--','--'])
                test('post-option',args=['node','--bogus'],error=b'unknown long option\n')
                test('post-help',args=['node','--help'],out=b'hostname [NAME]\nPrint or set the Linux hostname.\n')
                test('post-extra',args=['node','--','other'],error=b'hostname: extra operand\n')
                for denied,kind in ((False,'reader'),(True,'denied')):
                    for close,action in ((False,'resume'),(True,'close')):
                        socket.sethostname(b'before')
                        expected = b'after'
                        report(kind+'-'+action,*concurrent(cmd,env,denied,close))
    finally:
        socket.sethostname(prior)
