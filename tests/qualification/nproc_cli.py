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

        # The public minimum must not reduce the available count. An
        # explicit maximum wins if the two settings conflict.
        for index,route in enumerate(routes):
            cmd = [*route,'nproc']
            cmd[0] = stage/cmd[0]
            for label,minimum,maximum,args,expected in [
                    ('minimum','1','',[],2),
                    ('list-minimum',' 1 , 7','4',[],2),
                    ('floor-before-ignore','1','',['--ignore=0'],2),
                    ('raise','5','',[],5),
                    ('ceiling','','1',[],1),
                    ('conflict','6','3',['--ignore','1'],2),
                    ('list-raise',' 5 , 7 ','',[],5),
                    ('bad-list','7,nonsense','',[],2),
                    ('empty-tail','7,','',[],2),
                    ('zero-tail','7,0','',[],2),
                    ('bad-limit','','1,3',[],2),
                    ('too-big','18446744073709551616','',[],2),
                    ('zero','0','0',[],2),
                    ('all-unaffected','9','1',['--all'],2)]:
                env = {'OMP_NUM_THREADS':minimum,'OMP_THREAD_LIMIT':maximum}
                p = subprocess.run([*cmd,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
                actual = p.returncode,p.stdout,p.stderr
                want = (0,str(expected).encode()+b'\n',b'')
                record('nproc',f'{index}-{label}',actual==want and snapshot()==before,(actual,want))

        # Only children move. Exercise the kernel's real unified hierarchy,
        # including an unlimited leaf below a quota-bearing ancestor.
        root = Path('/sys/fs/cgroup')
        parent = root/'nproc-parent'
        leaf = parent/'leaf'
        subprocess.run(['/bin/busybox','mount','-t','cgroup2','none',root],check=True,timeout=5)
        try:
            (root/'cgroup.subtree_control').write_text('+cpu')
            parent.mkdir()
            (parent/'cgroup.subtree_control').write_text('+cpu')
            leaf.mkdir()
            for label,outer,inner in [('parent','100000','max'),('child','max','75000'),
                                      ('fraction','max','150000'),('unlimited','max','max')]:
                for directory,quota in ((parent,outer),(leaf,inner)):
                    (directory/'cpu.max').write_text(quota+' 100000')
                def state():
                    return [(path/'cpu.max').read_bytes() for path in (parent,leaf)]
                limits = [f'{s} 100000\n'.encode() for s in (outer,inner)]
                if state()!=limits:
                    raise ValueError((label,state(),limits))
                def enter():
                    (leaf/'cgroup.procs').write_text('0')
                    if Path('/proc/self/cgroup').read_bytes()!=b'0::/nproc-parent/leaf\n':
                        raise ValueError('wrong CPU hierarchy')
                processors = 1 if label in ('parent','child') else 2
                for index,route in enumerate(routes):
                    cmd = [*route,'nproc']
                    cmd[0] = stage/cmd[0]
                    for suffix,args,settings,expected in [
                            ('default',[],{},processors),('all',['--all'],{},2),
                            ('raised',[],{'OMP_NUM_THREADS':'3'},3),
                            ('limited',[],{'OMP_THREAD_LIMIT':'1'},1),
                            ('ignore',['--ignore=0'],{},processors)]:
                        p = subprocess.run([*cmd,*args],env=settings,stdin=subprocess.DEVNULL,
                                           capture_output=True,timeout=5,preexec_fn=enter)
                        actual = p.returncode,p.stdout,p.stderr
                        want = (0,str(expected).encode()+b'\n',b'')
                        ok = actual==want and state()==limits and snapshot()==before
                        record('nproc',f'{index}-{label}-{suffix}',ok,(actual,want))
            # Bind over the leaf only. The kernel still schedules both
            # groups without a quota. A damaged sample must never turn into
            # an unlimited result, even when an OpenMP minimum is present.
            target = leaf/'cpu.max'
            for label,raw,count in [
                    ('round-up',b'100001 100000\n',2),
                    ('exact',b'100000 100000\n',1),
                    ('truncated',b'1 1',0),('bad-period',b'1 0\n',0),
                    ('bad-max',b'max x\n',0),('bad-size',b'0 1\n',0),
                    ('extra-limit',b'1 2 3\n',0),
                    ('large',b'18446744073709551615 2\n',2),
                    ('too-large',b'18446744073709551616 2\n',0),
                    ('long',b'0'*4096+b'1 1\n',0)]:
                sample.write_bytes(raw)
                source = snapshot()
                subprocess.run(['/bin/busybox','mount','-o','bind',sample,target],check=True,timeout=5)
                try:
                    for index,route in enumerate(routes):
                        cmd = [*route,'nproc']
                        cmd[0] = stage/cmd[0]
                        for suffix,args,expected in [('all',['--all'],2),('available',[],count)]:
                            env = {} if count else {'OMP_NUM_THREADS':'3'}
                            p = subprocess.run([*cmd,*args],env=env,stdin=subprocess.DEVNULL,
                                               capture_output=True,timeout=5,preexec_fn=enter)
                            actual = p.returncode,p.stdout,p.stderr
                            want = ((0,str(expected).encode()+b'\n',b'') if expected else
                                    (1,b'',b'nproc: cannot determine available processor count\n'))
                            record('nproc',f'{index}-quota-{label}-{suffix}',
                                   actual==want and source==snapshot(),(actual,want))
                finally:
                    subprocess.run(['/bin/busybox','umount',target],check=True,timeout=5)
                sample.unlink()
                if snapshot()!=before or state()!=limits:
                    raise ValueError('quota fixture changed')
            if (leaf/'cgroup.procs').read_bytes() or Path('/proc/self/cgroup').read_bytes()!=b'0::/\n':
                raise ValueError('caller moved or process left in test group')
        finally:
            for path in (leaf,parent):
                if path.exists():
                    path.rmdir()
            subprocess.run(['/bin/busybox','umount',root],check=True,timeout=5)
