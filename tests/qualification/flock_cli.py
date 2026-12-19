"""Named flock targets and contention in the disposable Linux guest."""
import errno, fcntl, hashlib, os, resource, subprocess
from pathlib import Path
from standard_cli import fail_call
from boundary import deadline, fifo_readers, pinned, stalled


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


def check(stage,workspace,files,snapshot,record,env):
    for name in ('flock','rustbox-env','rustbox-primitives'):
        binary = (stage/name).resolve(strict=True)
        print('LOCK',os.uname().machine,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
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
