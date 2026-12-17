"""Extra failure or boundary case for every installed name in the Linux guest."""
from contextlib import ExitStack
import fcntl, os, shlex, signal, subprocess, tempfile, time


def blocked(pid,number,fd):
    try:
        with open(f'/proc/{pid}/syscall') as state:
            return state.read().split()[:2]==[number,hex(fd)]
    except (FileNotFoundError, ProcessLookupError):
        return False


def paired(cmd, data, env, fault, emits):
    """Release two copies in one workspace. Fail a selected sink on the second."""
    gate, release = os.pipe()
    pending, outputs = [], []
    def timeout(*_):
        raise TimeoutError(cmd)
    old = signal.signal(signal.SIGALRM,timeout)
    try:
        with open('/dev/full','wb') as full, ExitStack() as stack:
            if emits:
                reader,writer = (stack.enter_context(os.fdopen(fd,mode,0))
                                 for fd,mode in zip(os.pipe(),('rb','wb')))
                pad = bytes(fcntl.fcntl(writer,fcntl.F_SETPIPE_SZ,4096))
                writer.write(pad)
            for copy in range(2):
                out,err = (stack.enter_context(tempfile.TemporaryFile()) for _ in range(2))
                outputs.append((out,err))
                inp, feed = os.pipe()
                if len(data)>fcntl.fcntl(feed,fcntl.F_GETPIPE_SZ) or os.write(feed,data)!=len(data):
                    raise ValueError("fixture input exceeds pipe capacity")
                os.close(feed)
                pid = os.fork()
                if not pid:
                    try:
                        os.close(release)
                        os.dup2(inp,0)
                        os.dup2(full.fileno() if cmd[0].name=='yes' or copy and fault==1 else out.fileno(),1)
                        os.dup2(full.fileno() if copy and fault==2 else err.fileno(),2)
                        if emits and not copy:
                            os.dup2(writer.fileno(),fault)
                        os.read(gate,1)
                        os.execve(cmd[0],cmd,env)
                    finally:
                        os._exit(250)
                pending.append(pid)
                os.close(inp)
            os.close(release)
            release = None
            signal.alarm(8)
            if emits:
                # Observe a blocked write before letting the consumer drain the pipe.
                writer.close()
                number = '64' if os.uname().machine=='aarch64' else '1'
                while True:
                    pid = pending[0]
                    if blocked(pid,number,fault):
                        break
                    if os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT):
                        raise RuntimeError(('missing blocked write',cmd))
                    if cmd[0].name in ('timeout','xargs'):
                        # Launchers may delegate the diagnostic to a direct child.
                        with open(f'/proc/{pid}/task/{pid}/children') as children:
                            tasks = children.read().split()
                        if any(blocked(child,number,fault) for child in tasks):
                            break
                    time.sleep(.001)
                if reader.read(len(pad))!=pad:
                    raise RuntimeError('lost pipe prefix')
                captured = reader.read()
            rc = []
            while pending:
                _,status = os.waitpid(pending[0],0)
                pending.pop(0)
                rc.append(os.waitstatus_to_exitcode(status))
            def read(f):
                f.seek(0)
                return f.read()
            result = [[code,read(out),read(err)] for code,(out,err) in zip(rc,outputs)]
            if emits:
                result[0][fault] = captured
            return result
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,old)
        if release is not None:
            os.close(release)
        os.close(gate)
        for pid in pending:
            os.kill(pid,signal.SIGKILL)
            os.waitpid(pid,0)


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
                normal,broken = paired([stage/name,*argv],data,env,fault,diag or want)
                code,stdout,stderr = normal
                valid = diag in stderr if isinstance(diag,bytes) else bool(stderr)==diag
                ok = code==rc and stdout==want and valid
                code,stdout,stderr = broken
                # Keep an existing error on diagnostic loss. For printenv and tty,
                # distinguish write failure from an unset variable or non-terminal.
                expected = rc
                if diag:
                    expected = rc or 1
                elif want:
                    expected = {'printenv':2,'tty':3}.get(name,1)
                kind = 'stderr' if diag else 'stdout' if want else 'silent'
                if label!='boundary':
                    kind = label+'-'+kind
                ok &= code==expected and stdout==(want if diag else b'') and bool(stderr)==bool(not diag and want)
                record(name,'pair-'+kind,ok and before==snapshot(),(normal,broken))
                if diag or want:
                    print('PRESSURE',name,'pair-'+kind,normal[0],broken[0],shlex.join([name,*argv]))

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
