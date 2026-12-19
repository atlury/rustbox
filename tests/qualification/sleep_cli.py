"""Exercise the sleep syscall boundary in the disposable Linux guest."""
import hashlib, os, resource, signal, subprocess, tempfile, time
from pathlib import Path
from boundary import deadline, drain, filled, stalled, waiting
from standard_cli import fail_call


def observe(task,nr):
    while not waiting(task.pid,str(nr)):
        if task.poll() is not None:
            raise RuntimeError(('no nanosleep observed',task.args,task.returncode))
        time.sleep(.001)


def stop(task):
    task.send_signal(signal.SIGSTOP)
    _,status = os.waitpid(task.pid,os.WUNTRACED)
    if not os.WIFSTOPPED(status) or os.WSTOPSIG(status)!=signal.SIGSTOP:
        raise RuntimeError(('missing stop',status))


def reports(stage,nr,env,record,snapshot,before):
    # Each command must publish the second sample after resuming. Watch
    # uses the same wait wrapper with a different process policy.
    path = Path('follow')
    for group,request,marker in (
            ('fs','free -s 0.5 -c 2',b'Mem:'),
            ('fs','vmstat 1 2',None),
            ('','iostat -c 1 2',b'avg-cpu:'),
            ('','top -bn2 -d 0.5 -p 1',b'top - load average:'),
            ('text','tail -n 0 -f follow',None),
            ('env','watch -xt -q 1 -n 0.5 /bin/echo checked',b'checked')):
        name,*args = request.split()
        routes = [[],['rustbox-primitives']]
        if group:
            wrapper = 'rustbox-'+group
            routes.extend([[wrapper],['rustbox-primitives',wrapper]])
        for idx,route in enumerate(routes):
            cmd = [*route,name,*args]
            cmd[0] = stage/cmd[0]
            with deadline(cmd) as stack:
                if name=='tail':
                    path.touch(exist_ok=False)
                    stack.callback(path.unlink)
                task = stack.enter_context(subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                stack.callback(task.kill)
                observe(task,nr)
                stop(task)
                if name=='tail':
                    path.write_bytes(b'appended\n')
                task.send_signal(signal.SIGCONT)
                if name=='tail':
                    line = task.stdout.readline()
                    if line:
                        observe(task,nr)
                        task.terminate()
                    rest,err = task.communicate()
                    out = line+rest
                    ok = task.returncode==-signal.SIGTERM and out==path.read_bytes()==b'appended\n'
                else:
                    out,err = task.communicate()
                    if name=='vmstat':
                        count = sum(len(row.split())==18 and row.split()[0].isdigit() for row in out.splitlines())
                    else:
                        count = out.count(marker)
                    ok = task.returncode==0 and count==2
            record(name,f'{idx}-resume',ok and not err and snapshot()==before,(task.returncode,err,out[:100]))


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    nr = {'aarch64':101,'x86_64':35}[arch]
    for entry in ('sleep','rustbox-env','rustbox-primitives','rustbox-fs','rustbox-text',
                  'free','vmstat','iostat','top','tail','watch'):
        binary = (stage/entry).resolve(strict=True)
        print('PAUSE',arch,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    fixture = Path('/interrupt-'+stage.parts[1])
    print('INTERRUPT',arch,stage.parts[1],hashlib.sha256(fixture.read_bytes()).hexdigest())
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

            def report(label,ok,detail):
                record('sleep',str(idx)+'-'+label,ok and snapshot()==before,detail)

            def start(stack,length,**opts):
                task = stack.enter_context(subprocess.Popen(prefix+[length],stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,env=env,**opts))
                stack.callback(task.kill)
                return task

            def result(task):
                out,err = task.communicate()
                return task.returncode,out,err

            for label in ('cancel','resume','stop','interrupt','interrupt-cancel'):
                with deadline((prefix,label)) as stack:
                    handled = label.startswith('interrupt')
                    finite = label in ('resume','interrupt')
                    duration = '1e300' if label=='stop' else '.5' if finite else '60'
                    begin = time.monotonic_ns()
                    task = start(stack,duration,stderr=subprocess.PIPE,executable=fixture if handled else None)
                    observe(task,nr)
                    if handled:
                        for _ in range(2):
                            task.send_signal(signal.SIGUSR1)
                            if task.stdout.read(1)!=b'I':
                                raise RuntimeError(('missing signal acknowledgement',prefix))
                            observe(task,nr)
                    if label in ('resume','stop'):
                        stop(task)
                        peer = start(stack,'.01',stderr=subprocess.PIPE)
                        if result(peer)!=(0,b'',b'') or task.poll() is not None:
                            raise RuntimeError(('peer failed or stopped wait ended',prefix))
                        if label=='stop':
                            task.terminate()  # pending until continued
                        task.send_signal(signal.SIGCONT)
                    if not finite and label!='stop':
                        task.terminate()
                    got = result(task)
                    elapsed = time.monotonic_ns()-begin
                    ok = (got==(0,b'',b'') and elapsed>=500_000_000 if finite
                          else got==(-signal.SIGTERM,b'',b''))
                    report(label,ok,(got,elapsed))

            def fail():
                fail_call(nr)

            for label in ('drain','disconnect','nonblock'):
                with deadline((prefix,label)) as stack:
                    reader,writer,pad = filled(stack)
                    if label=='nonblock':
                        os.set_blocking(writer.fileno(),False)
                    failed = start(stack,'1',stderr=writer,preexec_fn=fail,restore_signals=False)
                    writer.close()
                    if label=='nonblock':
                        failed.wait()
                    else:
                        stalled(failed,'sleep',2)
                        peer = start(stack,'60',stderr=subprocess.PIPE)
                        observe(peer,nr)
                        peer.terminate()
                        if result(peer)!=(-signal.SIGTERM,b'',b''):
                            raise RuntimeError(('cancellation during diagnostic',prefix))
                        stalled(failed,'sleep',2)
                    if label=='disconnect':
                        reader.close()
                        diagnostic = b''
                    else:
                        diagnostic = drain(reader,pad)
                    got = result(failed),diagnostic
                    report(label,got==((1,b'',None),error if label=='drain' else b''),got)

            def limit():
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE,(1,1))
                fail()

            with tempfile.TemporaryFile() as dest:
                p = subprocess.run(prefix+['1'],input=b'',stdout=subprocess.PIPE,stderr=dest,
                                   env=env,preexec_fn=limit,timeout=4)
                dest.seek(0)
                got = p.returncode,p.stdout,dest.read()
                report('prefix',got==(1,b'',error[:1]),got)

        reports(stage,nr,env,record,snapshot,before)
