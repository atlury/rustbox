"""Named and inherited flock targets, clock failures and contention in the disposable Linux guest."""
import errno, fcntl, hashlib, os, resource, subprocess
from pathlib import Path
from standard_cli import fail_call
from boundary import deadline, drain, fifo_readers, filled, pinned, stalled


def error(code):
    return 66,b'',f'flock: cannot open lock file (Linux errno {code})\n'.encode()


def replacement(cmd,env):
    # Observe the kernel wait before moving the locked inode away and
    # replacing the name. Hold the command open to check the acquired lock.
    with deadline(cmd) as stack:
        first = stack.enter_context(open('src','rb'))
        peer = stack.enter_context(open('src','rb'))
        fcntl.flock(first,fcntl.LOCK_EX)
        task = stack.enter_context(subprocess.Popen([*cmd,'src','/bin/sh','-c','echo ready; read line'],
                                  env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        stack.callback(task.kill)
        stalled(task,'flock',None,lock=True)
        os.rename('src','held')
        try:
            os.mkfifo('src')
            fcntl.flock(first,fcntl.LOCK_UN)
            ready = task.stdout.readline()
            try:
                fcntl.flock(peer,fcntl.LOCK_EX|fcntl.LOCK_NB)
                held = False
            except BlockingIOError:
                held = True
            out,err = task.communicate(b'done\n')
            fcntl.flock(peer,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return ready,held,task.returncode,out,err
        finally:
            os.replace('held','src')


def available(peer,probe):
    try:
        probe(peer,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    probe(peer,fcntl.LOCK_UN)
    return True


def lifetime(cmd,env,result):
    for kind,options,probe in [('bsd',[],fcntl.flock),('ofd',['--fcntl'],fcntl.lockf)]:
        for label,flags in [('fork',[]),('close',['-o']),('exec',['-F'])]:
            args = [*cmd,*options,*flags,'src']
            # A live command must exclude an independent opener. With -o
            # only the waiting parent retains the lock across exec.
            for end in ('exit','kill'):
                script = 'echo $$; read line; '+('exit 23' if end=='exit' else 'kill -9 $$')
                command = ['/bin/sh','-c',script] if end=='exit' else ['-c',script]
                with deadline(args) as stack:
                    peer = stack.enter_context(open('src','r+b'))
                    task = stack.enter_context(subprocess.Popen([*args,*command],env=env,
                        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                    stack.callback(task.kill)
                    pid = int(task.stdout.readline())
                    inherits = any(f.samefile('src') for f in Path(f'/proc/{pid}/fd').iterdir())
                    during = available(peer,probe)
                    out,err = task.communicate(b'done\n')
                    got = pid==task.pid,inherits,during,task.returncode,out,err,available(peer,probe)
                    status = 23 if end=='exit' else -9 if label=='exec' else 137
                    want = label=='exec',label!='close',False,status,b'',b'',True
                    result(kind+'-'+end+'-'+label,got,want)

        for label,flags in [('fork',[]),('close',['-o']),('exec',['-F']),('pipe',[]),('output',['--verbose'])]:
            # Stop in the error write. The reader must be able to take the
            # lock before it consumes even the first byte from the pipe.
            args = [*cmd,*options,*flags,'src']
            output = label=='output'
            if output:
                args += ['/bin/busybox','touch','unexpected']
            else:
                args += ['./missing']
            with deadline(args) as stack:
                peer = stack.enter_context(open('src','r+b'))
                reader,writer,pad = filled(stack)
                stdout = stack.enter_context(open('/dev/full','wb')) if output else subprocess.PIPE
                limit = (lambda: resource.setrlimit(resource.RLIMIT_NOFILE,(5,5))) if label=='pipe' else None
                task = stack.enter_context(subprocess.Popen(args,env=env,stdout=stdout,stderr=writer,preexec_fn=limit))
                stack.callback(task.kill)
                writer.close()
                stalled(task,'flock',2)
                before = available(peer,probe)
                err = drain(reader,pad)
                out,_ = task.communicate()
                got = before,task.returncode,out or b'',err,available(peer,probe)
                code = errno.EMFILE if limit else errno.ENOENT
                message = f'flock: cannot run command (Linux errno {code})\n'.encode()
                want = (True,1,b'',b'write: Linux errno 28\n',True) if output else (True,69,b'',message,True)
                result(kind+'-error-'+label,got,want)


def clocks(cmd,env,fixture,command,result):
    def call(mode,args,fd=None):
        opts = {} if mode is None else dict(executable=fixture)
        ctx = env if mode is None else dict(env,TEST_CLOCK=mode)
        suffix = ['src',*command] if fd is None else [str(fd)]
        p = subprocess.run([*cmd,*args,*suffix],env=ctx,input=b'',capture_output=True,timeout=5,
                           pass_fds=() if fd is None else (fd,),**opts)
        return p.returncode,p.stdout,p.stderr

    ok = 0,b'',b''
    unknown = b'flock: elapsed time unavailable\n'
    measured = b'flock: getting lock took 0.123456 seconds\n'
    failure = 65,b'',b'flock: lock failed (Linux errno 5)\n'
    for name,flags,probe in [('bsd',[],fcntl.flock),('ofd',['--fcntl'],fcntl.lockf)]:
        # The parent keeps the same open file description. An independent
        # opener can observe both BSD and OFD changes after the child exits.
        for label,mode,args,want in [
            ('lock',None,[],ok),('unlock',None,['-u'],ok),
            ('quiet','!',[],ok),('immediate','!',['-n'],ok),
            ('after','n',[],ok),('release','n',['-u'],ok),
            ('begin','m',['--verbose'],(0,unknown,b'')),
            ('end','n',['--verbose'],(0,unknown,b'')),
            ('measured','t',['--verbose'],(0,measured,b'')),
            ('deadline','m',['-w','1'],failure),
            ('timed','n',['-w','1','--verbose'],(0,unknown,b''))]:
            with open('src','r+b') as target, open('src','r+b') as peer:
                if '-u' in args:
                    assert call(None,flags,target.fileno())==ok
                got = call(mode,flags+args,target.fileno())
                held = not available(peer,probe)
                result(name+'-'+label,(got,held),(want,'-u' not in args and want[0]==0))
    for label,flags in [('fork',[]),('exec',['-F'])]:
        result(label,call('n',[*flags,'--verbose']),(0,unknown+b'ran\n',b''))
    with open('src','rb') as blocker:
        fcntl.flock(blocker,fcntl.LOCK_EX)
        result('busy',call('!',['-n','-E','23']),(23,b'',b''))
        result('zero',call('!',['-w','0','-E','24']),(24,b'',b''))
        result('retry',call('n',['-w','1']),failure)


def check(stage,workspace,files,snapshot,record,env):
    for name in ('flock','rustbox-env','rustbox-primitives'):
        binary = (stage/name).resolve(strict=True)
        print('LOCK',os.uname().machine,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    fixture = Path('/clock-'+stage.parts[1])
    print('CLOCK',os.uname().machine,stage.parts[1],hashlib.sha256(fixture.read_bytes()).hexdigest())
    with workspace():
        files()
        os.mkfifo('fifo')
        Path('link').symlink_to('fifo')
        Path('dangling').symlink_to('absent')
        before = snapshot()
        command = ['/bin/busybox','echo','ran']
        success = 0,b'ran\n',b''
        for i,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            cmd = [*route,'flock']
            cmd[0] = stage/cmd[0]

            def result(label,got,want):
                record('flock',str(i)+'-'+label,got==want and snapshot()==before,got)

            def run(*args,fault=None):
                p = subprocess.run([*cmd,*args,*command],env=env,preexec_fn=fault,input=b'',capture_output=True,timeout=5)
                return p.returncode,p.stdout,p.stderr

            for label,flags,target in [('nonblock',['-n'],'fifo'),('timed',['-w','.05'],'link'),
                                       ('shared',['--fcntl','-s'],'fifo'),('exclusive',['--fcntl'],'link')]:
                got = fifo_readers([*cmd,*flags,target,*command],'fifo',env)
                result(label,got,error(errno.EINVAL))
            result('device',run('/dev/null'),error(errno.EINVAL))
            got = run('dangling')
            created = Path('absent').exists()
            Path('absent').unlink(missing_ok=True)
            result('dangling',(got,created),(error(errno.ENOENT),False))
            nr = 80 if os.uname().machine=='aarch64' else 5
            result('metadata',run('src',fault=lambda:fail_call(nr)),error(errno.EIO))
            result('reopen',run('src',fault=lambda:resource.setrlimit(resource.RLIMIT_NOFILE,(4,4))),
                   error(errno.EMFILE))
            result('directory',run('dir'),success)
            result('regular',run('-o','src'),success)
            result('symlink',run('-F','sym'),success)
            result('range',run('--start','1','--length','2','dst'),success)
            got = run('new')
            empty = Path('new').is_file() and Path('new').read_bytes()==b''
            Path('new').unlink(missing_ok=True)
            result('create',(got,empty),(success,True))
            with open('dst','rb') as blocker:
                fcntl.flock(blocker,fcntl.LOCK_EX)
                result('conflict',run('-E','23','-n','alias'),(23,b'',b''))
                result('expiry',run('-E','24','-w','.03','sym'),(24,b'',b''))
            result('replace',replacement(cmd,env),(b'ready\n',True,0,b'',b''))
            with pinned([*cmd,'-n','src',*command],env,Path('src')) as (owner,task):
                try:
                    out,err = task.communicate(timeout=.5)
                    got = task.returncode,out,err
                except subprocess.TimeoutExpired:
                    owner.close()
                    got = 'waited for lease release',task.communicate()
            result('lease',got,error(errno.EAGAIN))
            clocks(cmd,env,fixture,command,result)
            lifetime(cmd,env,result)
