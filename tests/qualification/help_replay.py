"""Replay --help from every installed spelling under independent writer schedules."""
import csv, hashlib, os, subprocess, sys, tempfile
from pathlib import Path


# Digest of the original complete usage message including the final LF.
usage = 'df31da90cd0298fb3bfdcd2cc6e67d934040bbb11894c168cb1fbef309470ac9'

# Direct commands with an unconditional options -> info entry path.
info_names = frozenset("""blkid cal capsh cat comm csplit cut dmesg dmidecode factor findmnt
    free fuser getconf hostid hostname iostat join ldconfig ldd less locate logname lsblk lscpu
    lsmem lsns lsof lspci lsusb mkswap more mount mountpoint ncal od partx paste pidof pinky
    pmap pstree ptx rsync run-parts script setpriv shuf ss stat sum sysctl top tr tsort umount
    updatedb uptime users utmpdump uuidgen uuidparse vi vmstat watch wc which who wipefs zramctl""".split())


def check_messages(digests):
    # Bind the complete, reviewed bytes to each spelling, including shared usage.
    text = ''.join(f'{name} {digests[name]}\n' for name in sorted(info_names))
    if hashlib.sha256(text.encode()).hexdigest()!='a6020223fbdb270bdb3e729f8a1047024edb857ed97168a1830def65e6f807af':
        raise ValueError('changed options help messages')


helper_usage = dict.fromkeys(('agetty','getty','logger','syslogd','klogd'),
    b'agetty [-l LOGIN] [BAUD] TTY\nlogger [-t TAG] [-p PRIORITY] [-u SOCKET] [MESSAGE...]\n'
    b'syslogd -n [-O FILE]\nklogd -n\n')
helper_usage['crontab'] = b'crontab -l|-r|FILE|- (root, UTC)\n'
helper_usage['udhcpc'] = b'udhcpc -q [-n] [-i IFACE] [-s HOOK]\n'
invalid = b'ERROR: invalid command, option, or argument count; run rust-init --help\n'


def init_usage(path,env):
    """Exercise the other usage callers and the argument check before dispatch."""
    import boundary
    for label,args in (('-h',['-h']),('help',['help']),('missing',[]),('unknown',['unknown']),
                       ('long',['--help','extra']),('short',['-h','extra']),('word',['help','extra']),
                       ('version',['--version','extra'])):
        cmd = [path,*args]
        expected = int(label not in ('-h','help'))
        p = subprocess.run(cmd,env=env,input=b'',capture_output=True,timeout=8)
        digest = hashlib.sha256(p.stderr).hexdigest()
        wrong = digest!=usage if label in ('-h','help','missing') else p.stderr!=invalid
        if p.returncode!=expected or p.stdout or wrong or os.listdir():
            raise ValueError((args,'unexpected usage',p))
        codes = []
        for order in boundary.schedules(True):
            good,bad = boundary.paired(cmd,b'',env,2,True,order)
            if good!=[expected,b'',p.stderr] or bad!=[1,b'',b''] or os.listdir():
                raise ValueError((args,order,good,bad))
            codes.append(bad[0])
        valid,rc,out,err,part = boundary.partial(cmd,b'',env,2,p.stderr)
        if not valid or rc!=1 or out or err or part!=p.stderr[:1] or os.listdir():
            raise ValueError((args,'partial usage'))
        print('INITUSAGE',path.parents[2].name,label,expected,digest,*codes,rc)


def helper_failure(name,number):
    prefix = '' if name in info_names else name+': '
    return f'{prefix}write: Linux errno {number}\n'.encode()


# The early boot links sit outside usr/bin. Both init paths use rust-init
# without selecting a helper when the process is not PID 1.
aliases = {'init':'rust-init','bin/mount':'mount','bin/umount':'umount'}
aliases.update({'sbin/'+n:'rust-init' if n=='init' else n for n in
                'agetty depmod getty hwclock init insmod ip klogd ldconfig lsmod mdev modinfo modprobe pivot_root rmmod switch_root syslogd udhcpc'.split()})


def entries(stage):
    root = stage.parents[1]
    links = {str(p.relative_to(root)):p for d in ('bin','sbin') for p in (root/d).iterdir()}
    links['init'] = root/'init'
    if links.keys()!=aliases.keys():
        raise ValueError(('changed boot links',links.keys()^aliases.keys()))
    for path in sorted(stage.iterdir()):
        yield path,path.name,path.name
    for rel,path in sorted(links.items()):
        name = aliases[rel]
        if not path.is_symlink() or path.resolve(strict=True)!=(stage/name).resolve(strict=True):
            raise ValueError(('incorrect boot link',rel))
        yield path,name,rel


def check_aliases(lines,tag):
    normal = {}
    for line in lines:
        if line.startswith(tag+' '):
            _,mode,name,rest = line.split(' ',3)
            normal[mode,name] = rest
    want = sorted(f'ALIAS {mode} {rel} {normal[mode,name]}'
                  for mode in ('full','compact') for rel,name in aliases.items() if (mode,name) in normal)
    if sorted(l for l in lines if l.startswith('ALIAS '))!=want:
        raise ValueError('incomplete or different boot alias results for '+tag)


def exercise(stage):
    import boundary
    if sys.platform!='linux' or stage not in (Path('/full/usr/bin'),Path('/compact/usr/bin')):
        raise ValueError('requires the disposable Linux guest')
    env = dict(PATH=str(stage),LC_ALL='C',TZ='UTC0',HOME='/tmp')
    for path,name,rel in entries(stage):
        cmd = [path,'--help']
        with tempfile.TemporaryDirectory() as work:
            os.chdir(work)
            try:
                p = subprocess.run(cmd,env=env,input=b'',capture_output=True,timeout=8)
                good = [p.returncode,p.stdout,p.stderr]
                if (p.stdout and p.stderr) or os.listdir():
                    raise ValueError((name,'mixed output or workspace change'))
                stream = 1 if p.stdout else 2 if p.stderr else 0
                output = p.stdout or p.stderr
                codes = []
                if stream:
                    exact = name in helper_usage or name in info_names
                    if name in helper_usage and good!=[0,helper_usage[name],b'']:
                        raise ValueError((name,'helper usage',good))
                    for order,number in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                        ok,bad = boundary.paired(cmd,b'',env,stream,True,order)
                        if exact and bad!=[1,b'',helper_failure(name,number)]:
                            raise ValueError((name,order,bad))
                        if (ok!=good or bad[1] or bool(bad[2])!=(stream==1) or
                                not 0<=bad[0]<126 or os.listdir()):
                            raise ValueError((name,order,ok[0],ok==good,bad[0],bad[1][:40],bad[2][:72]))
                        codes.append(bad[0])
                    valid,rc,out,err,part = boundary.partial(cmd,b'',env,stream,output)
                    if exact and (rc!=1 or err!=helper_failure(name,27)):
                        raise ValueError((name,'helper prefix',rc,err))
                    if (not valid or out or bool(err)!=(stream==1) or part!=output[:1] or os.listdir()):
                        raise ValueError((name,'prefix',rc,out,err,part))
                    codes.append(rc)
                else:
                    with open('/dev/full','wb') as full:
                        silent = subprocess.run(cmd,env=env,input=b'',stdout=full,stderr=full,timeout=8)
                    if silent.returncode!=p.returncode or os.listdir():
                        raise ValueError((name,'silent'))
                if rel=='rust-init':
                    init_usage(path,env)
                if rel in info_names:
                    print('INFOWRITE',stage.parts[1],name,*codes)
                print('HELPCASE' if rel==name else 'ALIAS',stage.parts[1],rel,stream,p.returncode,hashlib.sha256(path.read_bytes()).hexdigest(),
                      hashlib.sha256(output).hexdigest(),*codes)
            finally:
                os.chdir('/tmp')


# These calls reject the invocation and write usage to stderr. rust-init
# also uses stderr but succeeds only when the complete help was delivered.
rejections = set("""attr chacl lsinitramfs mkinitramfs unmkinitramfs rustbox-accounts
    rustbox-archive rustbox-compress rustbox-elf rustbox-encode rustbox-env rustbox-fs
    rustbox-hash rustbox-primitives rustbox-text""".split())


def help_status(name):
    from versions import expected
    if name=='test':
        return '0','0',[]
    if name=='jq':
        return '2','3',['3']*5
    if name in rejections:
        return '2','1',['1']*5
    if name=='rust-init':
        return '2','0',['1']*5
    failure = 2 if name in ('awk','gawk','grep','egrep','fgrep','sort') else expected.get(name,1)
    return '1',str(int(name=='false')),[str(failure)]*5


def collect(logs,before):
    from installed_names import arches,profiles
    rows = {}
    for arch in arches:
        if logs[arch].count('WAVE_PASS')!=1 or 'WAVE_FAIL' in logs[arch]:
            raise ValueError('incomplete guest '+arch)
        check_aliases(logs[arch],'HELPCASE')
        extra = [line for line in logs[arch] if line.startswith('INITUSAGE ')]
        wanted = []
        for mode in profiles:
            for arg in ('-h','help','missing','unknown','long','short','word','version'):
                code = int(arg not in ('-h','help'))
                digest = usage if arg in ('-h','help','missing') else hashlib.sha256(invalid).hexdigest()
                wanted.append(f'INITUSAGE {mode} {arg} {code} {digest} 1 1 1 1 1')
        if sorted(extra)!=sorted(wanted):
            raise ValueError(('missing or incorrect rust-init usage results',arch,extra))
        exact = [line for line in logs[arch] if line.startswith('INFOWRITE ')]
        if sorted(exact)!=sorted(f'INFOWRITE {m} {n} 1 1 1 1 1' for m in profiles for n in info_names):
            raise ValueError(('incomplete options help diagnostics',arch))
        for line in logs[arch]:
            if not line.startswith('HELPCASE '):
                continue
            _,mode,name,stream,normal,binary,digest,*codes = line.split()
            key = arch,mode,name
            if key not in before or before[key][1]!=binary:
                raise ValueError(('wrong help executable',arch,line))
            if (stream,normal,codes)!=help_status(name):
                raise ValueError(('wrong help stream or status',arch,line))
            if name in helper_usage and digest!=hashlib.sha256(helper_usage[name]).hexdigest():
                raise ValueError(('incorrect helper help',arch,line))
            if name=='rust-init' and digest!=usage:
                raise ValueError(('incorrect rust-init help',arch,line))
            if (key in rows or len(bytes.fromhex(digest))!=32 or
                    (digest==hashlib.sha256(b'').hexdigest())!=(stream=='0')):
                raise ValueError(line)
            rows[key] = (*key,*before[key],stream,normal,digest,*codes)
    if rows.keys()!=before.keys():
        raise ValueError('missing help results')
    for arch in arches:
        for mode in profiles:
            check_messages({name:rows[arch,mode,name][7] for name in info_names})
    return [rows[key] for key in sorted(rows)]


def report(out,logs,before):
    rows = collect(logs,before)
    with (out/'help.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['arch','profile','name','binary','sha256','stream','status','output sha256',
                         'full','close first','drain first','nonblocking','one byte'])
        for row in rows:
            writer.writerow([*row,*(['']*(13-len(row)))])
    writers = sum(r[5]!='0' for r in rows)
    print('32 additional rust-init calls, 128 paired schedules, 32 one-byte failures')
    print(len(rows),'help calls,',4*writers,'paired schedules,',writers,'one-byte failures')


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--guest':
        exercise(Path(sys.argv[2]))
    elif len(sys.argv)==5:
        import versions
        versions.run(*(Path(s).resolve() for s in sys.argv[1:]),help_cases=True)
    else:
        sys.exit('help_replay.py STAGE PACKAGES GUESTS OUT')
