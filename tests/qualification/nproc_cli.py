"""Check nproc in a two-CPU Linux guest, with and without affinity limits."""
from contextlib import ExitStack
import hashlib, os, resource, shutil, signal, subprocess, tempfile
import booleans, boundary, standard_cli
from pathlib import Path


def affinity_errors(cmd,index,record,snapshot,before):
    import errno
    nr = 123 if os.uname().machine=='aarch64' else 204
    failure = (1,b'',b'nproc: cannot determine available processor count\n')
    for label,args,env,error,want in (
            ('default',[],{},errno.EIO,failure),
            ('minimum',[],{'OMP_NUM_THREADS':'6'},errno.EIO,failure),
            ('limit',[],{'OMP_THREAD_LIMIT':'2'},errno.EIO,failure),
            ('ignore',['--ignore=1'],{},errno.EIO,failure),
            ('retry',[],{},errno.EINVAL,failure),
            ('all',['--all'],{},errno.EIO,(0,b'2\n',b'')),
            ('all-ignore',['--all','--ignore=1'],{},errno.EINVAL,(0,b'1\n',b''))):
        p = subprocess.run([*cmd,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=5,
                           preexec_fn=lambda:standard_cli.fail_call(nr,error=error))
        got = p.returncode,p.stdout,p.stderr
        record('nproc',f'{index}-affinity-{label}',got==want and snapshot()==before
               and os.sched_getaffinity(0)=={0,1},(got,want))


def present_inputs(stage,routes,record,snapshot,before):
    target = Path('/sys/devices/system/cpu')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)/'present'
        subprocess.run(['/bin/busybox','mount','-o','bind',directory,target],check=True,timeout=5)
        try:
            for index,route in enumerate(routes):
                cmd = [*route,'nproc']
                cmd[0] = stage/cmd[0]
                # An implicit input has no cooperating writer. Detect an open
                # directly and release an unexpected reader without a timeout.
                with boundary.input_fixture(path) as inode:
                    for label,args,want in (
                            ('available',[],(0,b'2\n',b'')),
                            ('all',['--all'],(1,b'',b'nproc: cannot determine installed processor count\n')),
                            ('help',['--help'],(0,HELP,b'')),
                            ('version',['--version'],(0,VERSION,b'')),
                            ('invalid',['--ignore=-1'],(1,b'',b"nproc: invalid number: '-1'\n"))):
                        got = boundary.fifo_readers([*cmd,*args],path,{},subprocess.DEVNULL)
                        ok = path.is_fifo() and path.stat().st_ino==inode and snapshot()==before
                        record('nproc',f'{index}-present-fifo-{label}',ok and got==want,got)
                with boundary.input_fixture(path,b'0-2\n'):
                    ok,got = boundary.pinned_replacement([*cmd,'--all'],{},path,b'0,2,4,6\n',
                                                       b'3\n',b'4\n',stdin=subprocess.DEVNULL)
                    record('nproc',f'{index}-present-replace',ok and snapshot()==before,got)
        finally:
            subprocess.run(['/bin/busybox','umount',target],check=True,timeout=5)
    if (target/'present').read_bytes()!=b'0-1\n' or os.sched_getaffinity(0)!={0,1}:
        raise ValueError('processor fixture changed')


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

            affinity_errors(cmd,index,record,snapshot,before)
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

        present_inputs(stage,routes,record,snapshot,before)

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
            # Observe an actual blocked write before changing the parent.
            # The first child must retain its sample. A second child in the
            # same leaf must see the new limit and finish before the first.
            for index,route in enumerate(routes):
                cmd = [*route,'nproc']
                cmd[0] = stage/cmd[0]
                for label,initial,changed,old,new in [
                        ('relax','100000','max',b'1\n',b'2\n'),
                        ('tighten','max','100000',b'2\n',b'1\n')]:
                    with boundary.deadline((cmd,label)) as task:
                        reader,writer,pad = boundary.filled(task)
                        (parent/'cpu.max').write_text(initial+' 100000')
                        job = task.enter_context(subprocess.Popen(cmd,env={},stdin=subprocess.DEVNULL,
                            stdout=writer,stderr=subprocess.PIPE,preexec_fn=enter))
                        task.callback(job.kill)
                        writer.close()
                        boundary.stalled(job,'nproc',1)
                        (parent/'cpu.max').write_text(changed+' 100000')
                        peer = subprocess.run(cmd,env={},stdin=subprocess.DEVNULL,capture_output=True,
                                              timeout=5,preexec_fn=enter)
                        if job.poll() is not None or state()!=[f'{changed} 100000\n'.encode(),limits[1]]:
                            raise ValueError(('quota schedule',label))
                        data = boundary.drain(reader,pad)
                        _,err = job.communicate()
                        actual = job.returncode,data,err,peer.returncode,peer.stdout,peer.stderr
                        (parent/'cpu.max').write_text('max 100000')
                        ok = actual==(0,old,b'',0,new,b'') and state()==limits and snapshot()==before
                        record('nproc',f'{index}-quota-{label}',ok,actual)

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
                        if label=='bad-period':
                            for kind,args,rc,out,err in [
                                    ('help',['--help'],0,HELP,b''),('version',['--version'],0,VERSION,b''),
                                    ('invalid',['--ignore=-1'],1,b'',b"nproc: invalid number: '-1'\n"),
                                    ('extra',['x'],1,b'',standard_cli.error('nproc',"extra operand 'x'")),
                                    ('ignore',['--ignore=999'],1,b'',
                                     b'nproc: cannot determine available processor count\n')]:
                                p = subprocess.run([*cmd,*args],env={},stdin=subprocess.DEVNULL,
                                                   capture_output=True,timeout=5,preexec_fn=enter)
                                actual = p.returncode,p.stdout,p.stderr
                                record('nproc',f'{index}-bad-quota-{kind}',
                                       actual==(rc,out,err) and source==snapshot(),actual)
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

        idle,_ = boundary.pipe(stack)
        for index,route in enumerate(routes):
            cmd = [*route,'nproc']
            cmd[0] = stage/cmd[0]
            options(index,cmd,idle,full,record,snapshot,before)


def options(index,cmd,idle,full,record,snapshot,before):
    def result(label,actual,want):
        ok = actual==want and snapshot()==before and os.sched_getaffinity(0)=={0,1}
        record('nproc',f'{index}-cli-{label}',ok,(actual,want))

    def run(label,args,out=b'2\n',err=b'',rc=0,env=None,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,**kw):
        p = subprocess.run([*cmd,*args],env=env or {},timeout=5,stdin=idle,
                           stdout=stdout,stderr=stderr,**kw)
        result(label,(p.returncode,p.stdout or b'',p.stderr or b''),(rc,out,err))

    def diagnostic(reason):
        return standard_cli.error('nproc',reason)

    def invalid(number):
        return b"nproc: invalid number: '"+number+b"'\n"

    for word,out in [('all',b'2\n'),('help',HELP),('version',VERSION),('ignore',b'1\n')]:
        for size in range(1,len(word)+1):
            flag = '--'+word[:size]
            label = word+str(size)
            if word=='ignore':
                run(label,[flag+'=1'],out)
                run(label+'-separate',[flag,'1'],out)
                run(label+'-missing',[flag],b'',diagnostic("option '--ignore' requires an argument"),1)
            else:
                run(label,[flag],out,env={'OMP_NUM_THREADS':'8'})
                run(label+'-arg',[flag+'=1'],b'',diagnostic(f"option '--{word}' doesn't allow an argument"),1)
    for label,args,want in [
            ('end',['--'],b'2\n'),('leading',['--ignore= \t+0001'],b'1\n'),
            ('repeat',['--ignore=1','--ignore','0'],b'2\n'),
            ('mixed',['--ignore=1','--all','--all','--'],b'1\n'),
            ('limit',['--ignore=18446744073709551615'],b'1\n'),
            ('overflow',['--ignore=18446744073709551616'],b'1\n'),
            ('huge',['--ignore','9'*65536],b'1\n'),
            ('late-help',['operand','--all','--help','--bad'],HELP),
            ('first-info',['--version','--help'],VERSION),
            ('late-version',['--ignore=0','--version','-z'],VERSION)]:
        run(label,args,want)
    high = {'OMP_NUM_THREADS':'18446744073709551615'}
    run('wide',[],b'18446744073709551615\n',env=high)
    run('near',['--ignore=18446744073709551613'],env=high)
    run('bounded',['--ignore=1'],b'4\n',env={**high,'OMP_THREAD_LIMIT':'5'})
    run('all-precedence',['--ignore=1','--all'],b'1\n',env=high)
    run('posix',['--all','--ignore=1'],b'1\n',env={'POSIXLY_CORRECT':'1'})
    errors = [
        ('short',['-x'],diagnostic("invalid option -- 'x'")),
        ('unknown',['--bad'],diagnostic("unrecognized option '--bad'")),
        ('extra',['a','b'],diagnostic("extra operand 'a'")),
        ('dash',['-'],diagnostic("extra operand '-'")),
        ('delimiter',['--','--all'],diagnostic("extra operand '--all'")),
        ('required',['--ignore','--help'],invalid(b'--help')),
        ('prior',['--ignore=x','--version'],invalid(b'x')),
        ('bad-last',['--ignore=1','--ignore=-1'],invalid(b'-1'))]
    for label,args,err in errors:
        run(label,args,b'',err,1)
        run(label+'-lost',args,b'',rc=1,stderr=full)
    for i,number in enumerate((b'',b'-0',b'+',b' ',b'1 ',b'1.0',b'2K',b'0x2',b'1,2',b'2+0',b'++1')):
        run(f'invalid{i}',[b'--ignore='+number],b'',invalid(number),1)

    # Short regular-file writes preserve exactly the accepted prefix.
    for name,args,env,data in [('default',[],{},b'2\n'),('all',['--all'],high,b'2\n'),
                              ('wide',['--ignore=1'],high,b'18446744073709551614\n'),
                              ('help',['--help'],{},HELP),('version',['--version'],{},VERSION)]:
        run('full-'+name,args,b'',b'nproc: write error: No space left on device\n',1,env,stdout=full)
        run('lost-'+name,args,b'',rc=1,env=env,stdout=full,stderr=full)
        for count in sorted({0,1,len(data)//2,len(data)-1}):
            def limit():
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
            with tempfile.TemporaryFile() as output:
                run(f'{name}-limit{count}',args,b'',b'nproc: write error: File too large\n',1,env,
                    stdout=output,preexec_fn=limit)
                output.seek(0)
                if output.read()!=data[:count]:
                    raise ValueError(('wrong write prefix',name,count))
        for order in ('close','drain','nonblock'):
            with boundary.deadline((cmd,name,order)) as task:
                reader,writer,pad = boundary.filled(task)
                if order=='nonblock':
                    os.set_blocking(writer.fileno(),False)
                job = task.enter_context(subprocess.Popen([*cmd,*args],env=env,stdin=idle,
                    stdout=writer,stderr=subprocess.PIPE,restore_signals=False))
                task.callback(job.kill)
                writer.close()
                if order=='nonblock':
                    job.wait(timeout=5)
                else:
                    boundary.stalled(job,'nproc',1)
                    peer = subprocess.run(cmd+['--ignore=1'],env={'OMP_NUM_THREADS':'6'},stdin=idle,
                                          capture_output=True,timeout=5)
                    if (peer.returncode,peer.stdout,peer.stderr,job.poll())!=(0,b'5\n',b'',None):
                        raise ValueError(('peer',cmd,peer))
                if order=='close':
                    reader.close()
                received = b'' if reader.closed else boundary.drain(reader,pad)
                _,err = job.communicate()
                reason = 'Broken pipe' if order=='close' else 'Resource temporarily unavailable'
                want = ((0,data,b'') if order=='drain' else
                        (1,b'',f'nproc: write error: {reason}\n'.encode()))
                result(name+'-'+order,(job.returncode,received,err),want)

    # Hold an invalid-number report on fd 2 and verify an independent
    # caller can finish. Losing stderr cannot convert failure to success.
    for order in ('drain','close','nonblock'):
        with boundary.deadline((cmd,'diagnostic',order)) as task:
            reader,writer,pad = boundary.filled(task)
            if order=='nonblock':
                os.set_blocking(writer.fileno(),False)
            job = task.enter_context(subprocess.Popen(cmd+['--ignore=-1'],env={},stdin=idle,
                stdout=subprocess.PIPE,stderr=writer,restore_signals=False))
            task.callback(job.kill)
            writer.close()
            if order=='nonblock':
                job.wait(timeout=5)
            else:
                boundary.stalled(job,'nproc',2)
                run('diagnostic-peer-'+order,['--all'])
                if job.poll() is not None:
                    raise ValueError('diagnostic did not stay blocked')
            if order=='close':
                reader.close()
            received = b'' if reader.closed else boundary.drain(reader,pad)
            out,_ = job.communicate()
            result('diagnostic-'+order,(job.returncode,out,received),
                   (1,b'',invalid(b'-1') if order=='drain' else b''))


HELP = b"""Usage: nproc [OPTION]...
Print the number of processing units available to the current process,
which may be less than the number of online processors.
If the 'OMP_NUM_THREADS' or 'OMP_THREAD_LIMIT' environment variables are set,
then they will determine the minimum and maximum returned value respectively.

      --all
         print the number of installed processors,
         disregarding any OpenMP environment variables, or CPU quotas.
      --ignore=N
         if possible, exclude N processing units.
         The result is guaranteed to be at least 1.
      --help
         display this help and exit
      --version
         output version information and exit

Report Rustbox nproc issues at https://github.com/atlury/rustbox/issues
"""
VERSION = booleans.information('nproc','--version').replace(b'Jim Meyering',b'Giuseppe Scrivano')
