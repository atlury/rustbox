"""Check nproc in a two-CPU Linux guest, with and without affinity limits."""
from contextlib import ExitStack
import hashlib, os, shutil, subprocess, tempfile
import boundary
from pathlib import Path


def check(stage,workspace,files,snapshot,record):
    if (Path('/sys/devices/system/cpu/present').read_bytes()!=b'0-1\n'
            or os.sched_getaffinity(0)!={0,1}):
        raise ValueError('expected two present and available CPUs')
    for entry in ('nproc','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('NPROC',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    routes = ([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])
    with workspace(),ExitStack() as stack:
        full = stack.enter_context(open('/dev/full','wb'))
        empty = stack.enter_context(tempfile.TemporaryDirectory())
        shutil.copy(stage/'nproc',Path(empty)/'nproc')
        for entry in ('rustbox-env','rustbox-primitives'):
            (Path(empty)/entry).symlink_to('nproc')
        def without_sysfs():
            os.chroot(empty)
            os.chdir('/')
            os.sched_setaffinity(0,{0})

        files()
        before = snapshot()
        for index,route in enumerate(routes):
            cmd = [*route,'nproc']
            cmd[0] = stage/cmd[0]
            omp = {'OMP_NUM_THREADS':'7','OMP_THREAD_LIMIT':'3'}
            for label,mask,flags,env,count in [
                    ('online',{0,1},[],{},2),
                    ('installed',{0,1},['--all'],{},2),
                    ('restricted',{1},[],{},1),
                    ('all-restricted',{1},['--all'],{},2),
                    ('override',{1},[],omp,3),
                    ('all-override',{1},['--all'],omp,2),
                    ('ignore',{0},['--all','--ignore=1'],{},1),
                    ('floor',{0},['--ignore=99'],{},1)]:
                p = subprocess.run([*cmd,*flags],env=env,stdin=subprocess.DEVNULL,capture_output=True,
                                   timeout=5,preexec_fn=lambda: os.sched_setaffinity(0,mask))
                actual = p.returncode,p.stdout,p.stderr
                want = (0,str(count).encode()+b'\n',b'')
                record('nproc',str(index)+'-'+label,actual==want and before==snapshot()
                       and os.sched_getaffinity(0)=={0,1},(actual,want))

            for label,args,rc,out,err in [
                    ('unavailable',['--all'],1,b'',b'nproc: cannot determine installed processor count\n'),
                    ('no-sysfs',[],0,b'1\n',b'')]:
                p = subprocess.run(['/'+cmd[0].name,*cmd[1:],*args],env={},stdin=subprocess.DEVNULL,
                                   capture_output=True,timeout=5,preexec_fn=without_sysfs)
                actual = p.returncode,p.stdout,p.stderr
                record('nproc',f'{index}-{label}',actual==(rc,out,err) and snapshot()==before,actual)
            p = subprocess.run([*cmd,'--all'],env={},stdin=subprocess.DEVNULL,stdout=full,
                               stderr=subprocess.PIPE,timeout=5)
            record('nproc',f'{index}-full',p.returncode==1 and snapshot()==before and
                   p.stderr==b'nproc: write error: No space left on device\n',(p.returncode,p.stderr))
            with boundary.deadline((cmd,'peer')) as task:
                reader,writer,pad = boundary.filled(task)
                job = task.enter_context(subprocess.Popen([*cmd,'--all'],env={},stdin=subprocess.DEVNULL,
                    stdout=writer,stderr=subprocess.PIPE,preexec_fn=lambda: os.sched_setaffinity(0,{1})))
                task.callback(job.kill)
                writer.close()
                boundary.stalled(job,'nproc',1)
                peer = subprocess.run(cmd,env={},stdin=subprocess.DEVNULL,capture_output=True,
                                      timeout=5,preexec_fn=lambda: os.sched_setaffinity(0,{0}))
                if (peer.returncode,peer.stdout,peer.stderr,job.poll())!=(0,b'1\n',b'',None):
                    raise ValueError(('peer',cmd,peer))
                data = boundary.drain(reader,pad)
                _,err = job.communicate()
                actual = job.returncode,data,err
                record('nproc',f'{index}-peer',actual==(0,b'2\n',b'') and snapshot()==before,actual)

        # Only in the disposable guest. Each synthetic file covers precisely
        # the sysfs input. Never modify the underlying kernel attribute.
        target = '/sys/devices/system/cpu/present'
        sample = Path('present').resolve()
        for label,raw,count in [
                ('sparse',b'0,2-4,19,24-26\n',8),('single',b'9\n',1),
                ('empty',b'',0),('partial',b'0-1',0),('overlap',b'0-2,2\n',0),
                ('reverse',b'9-4\n',0),('missing',b'1-,3\n',0),
                ('extra',b'0-1\n3\n',0),('overflow',b'2147483648\n',0),
                ('limit',b'0'*65535+b'\n',1),('over-limit',b'0'*65536+b'\n',0)]:
            sample.write_bytes(raw)
            source = snapshot()
            subprocess.run(['/bin/busybox','mount','-o','bind',sample,target],check=True,timeout=5)
            try:
                for index,route in enumerate(routes):
                    cmd = [*route,'nproc']
                    cmd[0] = stage/cmd[0]
                    for suffix,args,expected in [('all',['--all'],count),('available',[],1)]:
                        p = subprocess.run([*cmd,*args],env={},stdin=subprocess.DEVNULL,capture_output=True,
                                           timeout=5,preexec_fn=lambda: os.sched_setaffinity(0,{1}))
                        actual = p.returncode,p.stdout,p.stderr
                        want = ((0,str(expected).encode()+b'\n',b'') if expected else
                                (1,b'',b'nproc: cannot determine installed processor count\n'))
                        record('nproc',f'{index}-{label}-{suffix}',actual==want and source==snapshot(),
                               (actual,want))
            finally:
                subprocess.run(['/bin/busybox','umount',target],check=True,timeout=5)
            sample.unlink()
            if snapshot()!=before or Path(target).read_bytes()!=b'0-1\n':
                raise ValueError('processor fixture changed')
