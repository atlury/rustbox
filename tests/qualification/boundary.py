"""Extra failure or boundary case for every installed name in the Linux guest."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import errno, fcntl, os, resource, shlex, signal, stat, subprocess, tempfile, time


def waiting(pid, syscall, fd=None):
    try:
        with open(f'/proc/{pid}/syscall') as state:
            args = state.read().split()
        return args[:1]==[syscall] and (fd is None or args[1]==hex(fd))
    except (FileNotFoundError, ProcessLookupError):
        return False


def stalled(task, name, fd, lock=False):
    write, flock = ('64','32') if os.uname().machine=='aarch64' else ('1','73')
    while task.poll() is None:
        if waiting(task.pid,flock if lock else write,None if lock else fd):
            return
        if name in ('timeout','xargs'):
            with open(f'/proc/{task.pid}/task/{task.pid}/children') as children:
                if any(waiting(pid,write,fd) for pid in children.read().split()):
                    return
        time.sleep(.001)
    raise RuntimeError(('missing blocked syscall',task.args,task.returncode,lock))


@contextmanager
def deadline(cmd):
    def timeout(*_):
        raise TimeoutError(cmd)
    old = signal.signal(signal.SIGALRM,timeout)
    try:
        signal.alarm(8)
        with ExitStack() as stack:
            yield stack
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,old)


@contextmanager
def pinned(cmd,env,path,fault=None,*,stdin=None):
    # O_PATH does not break a Linux write lease. Reopening for read does.
    old = signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGIO})
    try:
        with deadline(cmd) as stack:
            file = stack.enter_context(path.open('r+b'))
            fcntl.fcntl(file,fcntl.F_SETLEASE,fcntl.F_WRLCK)
            task = stack.enter_context(subprocess.Popen(cmd,env=env,stdin=stdin,preexec_fn=fault,
                                                        stdout=subprocess.PIPE,stderr=subprocess.PIPE))
            stack.callback(task.kill)
            if not signal.sigtimedwait({signal.SIGIO},4):
                raise TimeoutError(('missing lease break',cmd,task.poll()))
            yield file,task
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK,old)


def pinned_replacement(cmd,env,path,new,old_output,new_output,*,stdin=None):
    with pinned(cmd,env,path,stdin=stdin) as (file,task):
        replacement = path.with_suffix('.new')
        replacement.write_bytes(new)
        replacement.replace(path)
        peer = subprocess.run(cmd,env=env,stdin=stdin,capture_output=True,timeout=4)
        file.close()
        out,err = task.communicate()
        got = task.returncode,out,err
        other = peer.returncode,peer.stdout,peer.stderr
        ok = got==(0,old_output,b'') and other==(0,new_output,b'') and path.read_bytes()==new
        return ok,(got,other)


@contextmanager
def input_fixture(path,data=None):
    saved = path.with_name(path.name+'.saved')
    if os.path.lexists(saved):
        raise ValueError(saved)
    if os.path.lexists(path):
        path.rename(saved)
    try:
        if data is None:
            os.mkfifo(path)
        else:
            path.write_bytes(data)
        yield path.stat().st_ino
    finally:
        path.unlink(missing_ok=True)
        if os.path.lexists(saved):
            saved.rename(path)


def private_proc(stack):
    # Use private proc fixtures without losing procfs descriptor links.
    fixture = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    real,fake = fixture/'real',fixture/'proc'
    real.mkdir()
    (fake/'self').mkdir(parents=True)
    (fake/'self/fd').symlink_to(real/'self/fd')
    def mount(*args):
        subprocess.run(['/bin/busybox','mount',*args],check=True)
        stack.callback(subprocess.run,['/bin/busybox','umount',args[-1]],check=True)
    mount('-t','proc','proc',real)
    mount('-o','bind',fake,'/proc')
    return fake


def fifo_readers(cmd,path,env,stdin=None):
    # A nonblocking writer can open only after an unexpected reader arrives.
    # Release any such reader, including a lookup subprocess, and fail the case.
    opened = 0
    with deadline(cmd) as owned:
        p = owned.enter_context(subprocess.Popen(cmd,env=env,stdin=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        owned.callback(p.kill)
        while p.poll() is None:
            try:
                os.close(os.open(path,os.O_WRONLY|os.O_NONBLOCK))
                opened += 1
            except OSError as e:
                if e.errno!=errno.ENXIO:
                    raise
            time.sleep(.005)
        out,err = p.communicate()
        return ('unexpected FIFO reader',opened) if opened else (p.returncode,out,err)


def pipe(stack):
    return [stack.enter_context(os.fdopen(fd,mode,0)) for fd,mode in zip(os.pipe(),('rb','wb'))]


def filled(stack):
    reader,writer = pipe(stack)
    pad = bytes(fcntl.fcntl(writer,fcntl.F_SETPIPE_SZ,4096))
    if writer.write(pad)!=len(pad):
        raise RuntimeError('incomplete pipe fill')
    return reader,writer,pad


def replace_input(cmd,env,label,args,initial,expected,peer_output,replacement=b'new'):
    """Replace a named input while the caller is blocked on stdout."""
    with deadline(cmd) as owned:
        later = Path('later')
        later.write_bytes(initial)
        owned.callback(later.unlink)
        reader,writer,pad = filled(owned)
        task = owned.enter_context(subprocess.Popen([*cmd,*args,later],env=env,
            stdout=writer,stderr=subprocess.PIPE,restore_signals=False))
        owned.callback(task.kill)
        writer.close()
        stalled(task,cmd[-1],1)
        Path('replacement').write_bytes(replacement)
        os.replace('replacement',later)
        peer = subprocess.run([*cmd,later],capture_output=True,env=env,timeout=4)
        if label=='resume':
            body = drain(reader,pad)
            want = 0,expected,b''
        else:
            reader.close()
            body = b''
            want = 1,b'',b'write: Linux errno 32\n'
        _,err = task.communicate(timeout=4)
        got = task.returncode,body,err
        good = (peer.returncode,peer.stdout,peer.stderr)==(0,peer_output,b'') and later.read_bytes()==replacement
        return got==want and good,(got,want,peer)


def drain(reader,pad):
    if reader.read(len(pad))!=pad:
        raise RuntimeError('lost pipe prefix')
    return reader.read()


def paired(cmd, data, env, fault, emits, order):
    """Hold one caller in write while its peer starts."""
    with deadline((cmd,order)) as stack:
        full = stack.enter_context(open('/dev/full','wb'))
        name = cmd[0].name
        locking = name=='flock' and cmd[1:]!=['--help']
        calls = []
        for broken in ([True,False] if order=='close-first' else [False,True]):
            streams = [None]+[stack.enter_context(tempfile.TemporaryFile()) for _ in range(2)]
            if name=='yes':
                streams[1] = full
            reader = None
            if broken and order=='pair':
                streams[fault] = full
            elif emits:
                reader,writer,pad = filled(stack)
                if broken and order=='nonblock':
                    os.set_blocking(writer.fileno(),False)
                streams[fault] = writer
            inp,feed = pipe(stack)
            if len(data)>fcntl.fcntl(feed,fcntl.F_GETPIPE_SZ) or feed.write(data)!=len(data):
                raise ValueError('fixture input exceeds pipe capacity')
            feed.close()
            task = stack.enter_context(subprocess.Popen(cmd,env=env,stdin=inp,
                    stdout=streams[1],stderr=streams[2],restore_signals=False))
            stack.callback(task.kill)
            if reader:
                writer.close()
                if broken and order=='nonblock' and not locking:
                    # A full nonblocking pipe has a live reader but no space.
                    # The failing caller must exit before its peer can resume.
                    task.wait()
                else:
                    stalled(task,name,fault,lock=bool(calls) and locking)
            calls.append((task,streams,broken,reader))

        if emits and order!='pair':
            # Both waits must coexist before either reader is released.
            stalled(calls[0][0],name,fault)
        results = [None,None]
        for task,streams,broken,reader in calls:
            captured = b''
            if reader:
                if broken and order=='nonblock':
                    task.wait()
                    captured = drain(reader,pad)
                else:
                    if locking and task!=calls[0][0]:
                        stalled(task,name,fault)
                    if broken:
                        reader.close()
                    else:
                        captured = drain(reader,pad)
            def read(f):
                if f is full:
                    return b''
                if f.closed:
                    return captured
                f.seek(0)
                return f.read()
            results[broken] = [task.wait(),read(streams[1]),read(streams[2])]
        return results


def partial(cmd,data,env,fault,reference):
    """Leave one byte before the size limit. Other streams stay independent."""
    def limit():
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(65536,65536))
    if len(reference)<2:
        raise ValueError(('short-write case needs two bytes',cmd))
    with tempfile.TemporaryFile() as target, open('/dev/full','wb') as full:
        target.seek(65535)
        stdout = full if cmd[0].name=='yes' else subprocess.PIPE
        p = subprocess.run(cmd,env=env,input=data,timeout=8,preexec_fn=limit,
                           stdout=target if fault==1 else stdout,
                           stderr=target if fault==2 else subprocess.PIPE)
        target.seek(65535)
        prefix = target.read()
    valid = prefix==reference[:1]
    random_hex = (len(cmd)==1 and cmd[0].name in ('mcookie','uuidgen') or
                  cmd[0].name=='rustbox-primitives' and cmd[1:]==['mcookie'])
    if fault==1 and random_hex:
        valid = len(prefix)==1 and prefix[0] in b'0123456789abcdef'
    return valid,p.returncode,p.stdout or b'',p.stderr or b'',prefix


def schedules(emits):
    return ('pair','close-first','drain-first','nonblock') if emits else ('pair',)


def session_command(cmd,env,report,usage,full):
    def test(label,data=None,out=b'',error=b'',args=(),**opts):
        p = subprocess.run([*cmd,*args],env=env,input=data or b'',timeout=5,stderr=subprocess.PIPE,
                           stdout=opts.pop('stdout',subprocess.PIPE),**opts)
        got = p.returncode,p.stdout or b'',p.stderr
        want = int(bool(error)),out,error
        report(label,got==want,(got,want))
    session_options(cmd,env,test,report,usage,full)
    return test


def session_options(cmd,env,test,report,usage,full,*,help_prefix='h'):
    """Check invalid options and the first information flag on session commands."""
    test('short-option',None,error=b'unknown short option\n',args=['-?'])
    test('long-option',None,error=b'unknown long option\n',args=['--bogus','--help'])
    test('attached',None,error=b'unexpected option argument\n',args=['--help=x'])
    for flag,out in [('help',usage),('version',b'Rustbox 0.1.0\n')]:
        prefix = help_prefix if flag=='help' else 'v'
        test(flag,None,out,args=['x','y','--'+prefix,'-x'])
        test(flag+'-sink',None,error=b'write: Linux errno 28\n',args=['--'+flag],stdout=full)
    for order,n in zip(schedules(True),(28,32,32,11),strict=True):
        ok,bad = paired(cmd+['--version'],b'',env,1,True,order)
        report(order,ok==[0,b'Rustbox 0.1.0\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
        ok,bad = paired(cmd+['-x'],b'',env,2,True,order)
        report('diagnostic-'+order,ok==[1,b'',b'unknown short option\n'] and bad==[1,b'',b''],(ok,bad))


def exercise(stage, workspace, files, snapshot, run, record, env):
    def check(names, args='', rc=1, data=b'', out=b'', diag=True, label='boundary'):
        for name in names.split():
            if name=='objdump' and not (stage/name).exists():
                continue
            with workspace() as tmp:
                files()
                if label=='ambiguous':
                    # Two distinct filesystem signatures in a single regular image.
                    with open('disk','wb') as image:
                        image.write(b'hsqs')
                        image.seek(1080)
                        image.write(b'\x53\xef')
                        image.truncate(2<<20)
                before = snapshot()
                argv = shlex.split(args)
                if name=='yes':
                    with open('/dev/full','wb') as sink:
                        p = subprocess.run([stage/name,*argv],env=env,stdout=sink,stderr=subprocess.PIPE,timeout=6)
                else:
                    p = run([name,*argv],data)
                after = snapshot()
                delta = [f for f in before.keys()|after.keys() if before.get(f)!=after.get(f)]
                want = os.fsencode(tmp)+b'\n' if out is None else out
                if label.startswith('info'):
                    prefix = b'Usage: ' if args=='--help' else name.encode()+b' (Rustbox) '
                    if not p.stdout.startswith(prefix):
                        raise ValueError((name,args,p.stdout[:80]))
                    want = p.stdout
                message = diag in p.stderr if isinstance(diag,bytes) else bool(p.stderr)==diag
                record(name,label,p.returncode==rc and (p.stdout or b'')==want and message and not delta,
                       (p.returncode,(p.stdout or b'')[:60],p.stderr[:90],delta))

                if label in ('truncated','missing'):
                    continue
                if name=='flock':
                    argv.remove('-n')  # Both waiters must acquire the lock and release it on failed exec.
                fault = 2 if diag else 1
                kind = 'stderr' if diag else 'stdout' if want else 'silent'
                if label!='boundary':
                    kind = label+'-'+kind
                # Keep an existing error on diagnostic loss. For printenv and tty,
                # distinguish write failure from an unset variable or non-terminal.
                expected = rc
                if diag:
                    expected = rc or 1
                elif want:
                    expected = {'printenv':2,'tty':3}.get(name,1)
                for order in schedules(diag or want):
                    key = order+'-'+kind
                    normal,broken = paired([stage/name,*argv],data,env,fault,diag or want,order)
                    code,stdout,stderr = normal
                    valid = diag in stderr if isinstance(diag,bytes) else bool(stderr)==diag
                    ok = code==rc and stdout==want and valid
                    code,stdout,stderr = broken
                    ok &= code==expected and stdout==(want if diag else b'') and bool(stderr)==bool(not diag and want)
                    record(name,key,ok and before==snapshot(),(normal,broken))
                    if diag or want:
                        print('PRESSURE',name,key,normal[0],broken[0],shlex.join([name,*argv]))

                if diag or want:
                    result = partial([stage/name,*argv],data,env,fault,p.stderr if diag else want)
                    valid,code,outbuf,errbuf,prefix = result
                    record(name,'prefix-'+kind,valid and code==expected and outbuf==(want if diag else b'')
                           and bool(errbuf)==(not diag) and before==snapshot(),result)
                    print('PREFIX',name,kind,code,len(prefix))

    for name in ('id','ls','dir','vdir'):
        for flag in ('-Z','--context','--context=label'):
            args = flag if name=='id' else flag+' src'
            check(name,args,1 if name=='id' else 2,label='label'+flag)
        with workspace():
            p = run([name,'--help'])
            record(name,'label-help',p.returncode==0 and p.stdout and not p.stderr
                   and b'--context' not in p.stdout and b'-Z' not in p.stdout,p.stderr)

    # A requested label must never be silently dropped. Include existing
    # hard-linked targets, creation and a mixed preservation list.
    for name in ('cp','mv','install','ginstall','mkdir','mkfifo','mknod'):
        create = name in ('mkdir','mkfifo','mknod')
        args = 'new p' if name=='mknod' else 'new' if create else 'src dst'
        flags = ['-Z','--context']
        if name!='mv':
            flags.append('--context=label')
        if name in ('install','ginstall'):
            flags.append('--preserve-context')
        if name=='cp':
            flags.extend(['--preserve=context','--preserve=mode,context','--no-preserve=context'])
        for flag in flags:
            check(name,flag+' '+args,label='label'+flag)
        with workspace():
            p = run([name,'--help'])
            ok = p.returncode==0 and p.stdout and not p.stderr and not any(
                opt in p.stdout for opt in (b'--context',b'-Z',b'--preserve-context'))
            record(name,'label-help',ok,p.stderr)
            # Option rejection must stop at the operand separator.
            files()
            operands = ['-Z','p'] if name=='mknod' else ['-Z'] if create else ['src','-Z']
            p = run([name,'--',*operands])
            valid = os.path.lexists('-Z') and (os.path.isdir('-Z') if name=='mkdir' else
                     stat.S_ISFIFO(os.lstat('-Z').st_mode) if create else
                     stat.S_ISREG(os.lstat('-Z').st_mode) and os.path.exists('src')==(name!='mv'))
            if valid and not create:
                with open('-Z','rb') as f:
                    valid = f.read()==b'new'
            record(name,'literal-label',p.returncode==0 and not p.stdout and not p.stderr and valid,
                   (p.returncode,p.stderr))

    check('yes','value')
    check('cat tac rev head tail wc nl hexdump xxd shuf uniq fmt fold pr paste expand unexpand less more column tsort cksum sum md5sum b2sum sha1sum sha224sum sha256sum sha384sum sha512sum base32 base64', 'missing')
    check('basenc','--base64 missing')
    check('od','missing',out=b'0000000\n')
    check('sort ls dir vdir','missing',2)
    check('realpath stat df du find getcap getfattr getfacl sync unlink rm rmdir run-parts','src/child')
    check('file','-E missing')
    check('shred','src/child',diag=b'Not a directory')
    check('shred','-u missing',diag=b'No such file',label='missing')
    check('readlink','missing',diag=False)
    check('cp install ginstall mv link ln rsync', 'missing dst')
    check('rustbox-fs','cp missing dst')
    check('touch mkdir mkfifo','src/child')
    check('truncate','-s 0 src/child')
    check('fallocate','-l 16 src/child')
    check('mktemp','src/child.XXXXXX')
    check('mknod','dst p')
    check('tee','src/child',data=b'x',out=b'x')
    check('dd','if=missing of=dst')
    check('split','missing x')
    check('csplit','missing 2')
    check('chmod','644 missing')
    check('chown chgrp','0 missing')
    check('setcap','cap_net_bind_service=i missing')
    check('setfattr','-n user.demo -v value missing')
    check('setfacl','-m u:42:r-- missing')
    check('attr','-g demo missing')
    check('chacl','-l missing')
    check('comm join','missing src')
    check('cmp diff sdiff','missing src',2)
    check('diff3','missing src dst',2)
    check('patch','dst',2,b'not a patch\n')
    check('grep egrep fgrep','x missing',2)
    check('cut','-f1 missing')
    check('sed','p missing',2)
    check('awk gawk','1 missing',2)
    check('jq','. missing')
    check('m4','missing')
    check('rustbox-text','cat missing')
    check('rustbox-hash','sha256sum missing')
    check('rustbox-encode','base64 missing')
    check('gzip bzip2 lz4 lz4c xz zstd','-dc src')
    check('gunzip bunzip2 unlz4 unxz unzstd','-c src')
    check('zcat bzcat lz4cat xzcat','src')
    check('zstdcat','-',1,b'\x28\xb5\x2f\xfd')
    check('rustbox-compress','gzip -dc src')
    check('rustbox-archive','tar -tf src')
    check('tar','-tf src')
    check('cpio','-t',1,b'new')
    check('zip','dst missing')
    check('unzip lsinitramfs','src')
    check('zipinfo','-1 src')
    check('unmkinitramfs','missing empty')
    check('mkinitramfs','-o dst missing')
    check('nm size ranlib ldd','src')
    check('readelf','-h src')
    check('objdump','-f src')
    check('strip','-o copy src')
    check('objcopy','src copy')
    check('ar','t src')
    check('strings','missing')
    check('addr2line','-e src 0')
    check('rustbox-elf','nm src')
    check('bison flex','-o dst missing')
    check('pkgconf pkg-config','--exists rb-absent',1,diag=False)
    check('blkdiscard fstrim swapon swapoff e2label wdctl','missing')
    check('fsfreeze','-f missing')
    check('dumpe2fs','-h src')
    check('blockdev','--getss missing')
    check('sfdisk','-d src')
    check('fdisk','-l src')
    check('partx','-r src')
    check('blkid','-p src',2,diag=False)
    check('blkid','-p disk',8,diag=b'ambiguous signatures',label='ambiguous')
    check('mkswap','src')
    check('wipefs','-a missing')
    check('findfs','LABEL=rb-missing')
    check('mountpoint','-q src',32,diag=False)
    check('mount','-t tmpfs none src/child',32)
    check('umount','src',32)
    check('modinfo insmod','missing.ko')
    check('modprobe rmmod','rb_nonexistent')
    check('kmod rustbox-kmod','modinfo missing.ko')
    check('depmod','-b missing 6.12.0')
    check('dmidecode','--table src')
    check('renice','1 -p 2147483647')
    check('kill','-0 2147483647')
    check('sysctl','kernel.rustbox_missing')
    check('nice nohup setsid time env','./missing',127)
    check('rustbox-env','env ./missing',127)
    check('rustbox-primitives','env ./missing',127)
    check('time',"/bin/sh -c 'exit 23'",23,diag=b'real ',label='child-failure')
    check('time','/bin/true',0,diag=b'real ',label='child-success')
    check('timeout','1 ./missing',127)
    check('flock','-n src ./missing',69)
    check('prlimit','-n=64 ./missing',127)
    check('ionice','-c 3 ./missing',127)
    check('taskset','-c 0 ./missing',127)
    check('chrt','-o 0 ./missing',127)
    check('setpriv','--no-new-privs ./missing',127)
    check('unshare','-m ./missing',127)
    check('nsenter','-t 2147483647 -m /bin/true')
    check('chroot','src /bin/true',125)
    check('rust-init','restart ../invalid')
    check('getconf','PATH_MAX missing')
    check('pathchk','src/child')
    check('xargs','./missing',127,b'a\n')

    check('id groups','rb_nonexistent')
    check('hostname','extra invalid')
    check('locate','-d missing pattern')
    check('updatedb','-U missing -o index')
    check('which printenv','RB_UNSET',1,diag=False)
    check('pgrep pidof pkill','no_match_here',1,diag=False)
    check('pmap','2147483647')
    check('fuser','missing')
    check('lsof','-p 2147483647',diag=False)
    check('ps','-p no_pid')
    check('pstree','2147483647',diag=b'process not found')
    check('top','-b -n invalid')
    check('watch','-n nan /bin/true')
    check('free','-s invalid')
    check('iostat vmstat','invalid')
    check('lsns','-p invalid')
    check('lsblk','missing')
    check('findmnt','-n /absent',1,diag=False)
    check('lspci','-s invalid')
    check('lsusb','-s 999:999')
    check('lsmem','-o unknown')
    check('lsmod','extra')
    check('lscpu','-e=unknown')
    check('losetup','missing')
    check('zramctl','/dev/absent')
    check('rfkill','--sysfs missing list')
    check('hwclock','-r -r')
    check('keyctl','quota extra')
    check('capsh','--decode=xyz')
    check('ldconfig','-p -C src')
    check('efivar','--efivarfs empty -l',0,diag=False)
    check('efibootmgr','--efivarfs empty -n ffff')
    check('crontab','-',1,b'63 * * * * bad\n')
    check('switch_root pivot_root','missing empty')
    check('gpgv','--keyring missing src dst')
    check('script','-qc true sym',diag=b'create transcript: Linux errno 17')
    check('stty','-a')
    check('logname')
    check('tty','-s',1,diag=False)
    check('logger','-p invalid text')
    check('getty agetty','absent_tty')
    check('passwd','-S rb-missing')
    check('rustbox-accounts','passwd -S rb-missing')
    check('su','rb-missing')
    check('sudo','-u rb-missing /bin/true')
    check('useradd','bad:name')
    check('ssh-keygen','-y -f missing')
    check('ssh','-p 0 nobody@127.0.0.1')
    check('wget','-O dst invalid-url')
    check('curl','-o dst invalid-url')
    check('host nslookup dig','bad..example')
    check('nc','127.0.0.1 65536')
    check('ntpdig','-p 65536 127.0.0.1')
    check('ping','-c invalid 127.0.0.1')
    check('udhcpc','-i rb_missing -q')
    check('ip','link show dev rb_missing')
    check('ethtool','rb_missing')
    check('tc','qdisc show dev rb_missing')
    check('bridge','link show dev rb_missing')
    check('nft','list tables invalid')
    check('ss','-Hntu unexpected')
    check('ed','-s src',1,b'3p\nq\n')
    check('vi','src/child',1,b':q!\n')
    check('man','./missing')
    check('nroff','-man missing')
    check('ptx','missing')
    check('utmpdump','missing')
    check('who users uptime','missing',diag=b'errno 2')
    check('pinky','-l')
    check('numfmt','bad',2)
    check('sleep','invalid')
    check('getopt','-o a -- -x',out=b' --\n')
    check('date','-d invalid')
    check('cal ncal','13 2024')
    check('seq','1 0 2')
    check('factor','invalid')
    check('printf','%d invalid',out=b'0')
    check('expr','5 / 0',2)
    check('bc','',1,b'1/0\n')
    check('dc','',1,b'1 0 / p\n')
    check('tr','-d')
    check('uuidparse','-n -o VARIANT invalid',0,out=b'invalid\n',diag=False)
    check('test','-e missing',1,diag=False)
    check('[','-e missing ]',1,diag=False)
    check('false','ignored',1,diag=False)
    check('true','ignored',0,diag=False)
    check('echo','-n',0,diag=False)
    check('basename','/',0,out=b'/\n',diag=False)
    check('dirname','/',0,out=b'/\n',diag=False)
    check('dircolors','-b missing')
    check('nproc','--ignore=999999',0,out=b'1\n',diag=False)
    check('dmesg','-F missing')
    check('mdev')
    check('klogd syslogd','-n unexpected')
    check('who users uptime','src',diag=b'truncated utmp',label='truncated')
    check('uname','',0,out=b'Linux\n',diag=False)
    check('arch','',0,out=os.uname().machine.encode()+b'\n',diag=False)
    check('pwd','-P',0,out=None,diag=False)
    check('clear reset hostid mcookie uuidgen whoami','unexpected')

    # Exercise a real sink for commands whose primary boundary is silent.
    check('readlink','sym',0,out=b'dst\n',diag=False,label='sink')
    check('pkgconf pkg-config','--modversion rb-absent',label='sink')
    check('mountpoint','/proc',0,out=b'/proc is a mountpoint\n',diag=False,label='sink')
    check('which','cat',0,out=os.fsencode(stage/'cat')+b'\n',diag=False,label='sink')
    check('printenv','LC_ALL',0,out=b'C\n',diag=False,label='sink')
    check('pgrep pkill','-P invalid absent',label='sink')
    check('pidof',label='sink')
    check('lsof','-p invalid',label='sink')
    check('findmnt','-o INVALID',label='sink')
    check('efivar','--efivarfs missing -l',label='sink')
    check('tty','',1,out=b'not a tty\n',diag=False,label='sink')
    check('test','oops -gt 1',2,label='sink')
    check('[','oops -gt 1 ]',2,label='sink')
    check('echo','word',0,out=b'word\n',diag=False,label='sink')
    for name,code in [('true',0),('false',1)]:
        for option in ('--help','--version'):
            check(name,option+' ignored',code,diag=False,label='ignored'+option)
            check(name,option,code,diag=False,label='info'+option)
