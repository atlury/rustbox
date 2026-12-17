"""Replay --help from every installed spelling under independent writer schedules."""
import csv, hashlib, os, subprocess, sys, tempfile
from pathlib import Path


# Digest of the original complete usage message including the final LF.
usage = 'df31da90cd0298fb3bfdcd2cc6e67d934040bbb11894c168cb1fbef309470ac9'


def init_usage(path,env):
    """Cover both the aliases and the error caller of the same writer."""
    import boundary
    for args in (['-h'],['help'],[]):
        cmd = [path,*args]
        expected = int(not args)
        p = subprocess.run(cmd,env=env,input=b'',capture_output=True,timeout=8)
        if (p.returncode!=expected or p.stdout or hashlib.sha256(p.stderr).hexdigest()!=usage
                or os.listdir()):
            raise ValueError((args,'unexpected usage'))
        codes = []
        for order in boundary.schedules(True):
            good,bad = boundary.paired(cmd,b'',env,2,True,order)
            if good!=[expected,b'',p.stderr] or bad[1:]!=[b'',b''] or os.listdir():
                raise ValueError((args,order,good,bad))
            codes.append(bad[0])
        valid,rc,out,err,part = boundary.partial(cmd,b'',env,2,p.stderr)
        if not valid or out or err or part!=b'r' or os.listdir():
            raise ValueError((args,'partial usage'))
        print('INITUSAGE',path.parents[2].name,*(args or ['missing']),expected,*codes,rc)


def exercise(stage):
    import boundary
    if sys.platform!='linux' or stage not in (Path('/full/usr/bin'),Path('/compact/usr/bin')):
        raise ValueError('requires the disposable Linux guest')
    env = dict(PATH=str(stage),LC_ALL='C',TZ='UTC0',HOME='/tmp')
    for path in sorted(stage.iterdir()):
        name = path.name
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
                    for order in boundary.schedules(True):
                        ok,bad = boundary.paired(cmd,b'',env,stream,True,order)
                        if (ok!=good or bad[1] or bool(bad[2])!=(stream==1) or
                                not 0<=bad[0]<126 or os.listdir()):
                            raise ValueError((name,order,ok[0],ok==good,bad[0],bad[1][:40],bad[2][:72]))
                        codes.append(bad[0])
                    valid,rc,out,err,part = boundary.partial(cmd,b'',env,stream,output)
                    if (not valid or out or bool(err)!=(stream==1) or part!=output[:1] or os.listdir()):
                        raise ValueError((name,'prefix',rc,out,err,part))
                    codes.append(rc)
                else:
                    with open('/dev/full','wb') as full:
                        silent = subprocess.run(cmd,env=env,input=b'',stdout=full,stderr=full,timeout=8)
                    if silent.returncode!=p.returncode or os.listdir():
                        raise ValueError((name,'silent'))
                if name=='rust-init':
                    init_usage(path,env)
                print('HELPCASE',stage.parts[1],name,stream,p.returncode,hashlib.sha256(output).hexdigest(),*codes)
            finally:
                os.chdir('/tmp')


def collect(logs,before):
    from installed_names import arches,profiles
    rows,common = {},{}
    for arch in arches:
        if logs[arch].count('WAVE_PASS')!=1 or 'WAVE_FAIL' in logs[arch]:
            raise ValueError('incomplete guest '+arch)
        extra = [line for line in logs[arch] if line.startswith('INITUSAGE ')]
        wanted = [f'INITUSAGE {mode} {arg} {int(arg=="missing")} 1 1 1 1 1'
                  for mode in profiles for arg in ('-h','help','missing')]
        if sorted(extra)!=sorted(wanted):
            raise ValueError(('missing or incorrect rust-init usage results',arch,extra))
        for line in logs[arch]:
            if not line.startswith('HELPCASE '):
                continue
            _,mode,name,stream,normal,digest,*codes = line.split()
            key = arch,mode,name
            if name=='rust-init' and (stream,normal,digest,codes)!=('2','0',usage,['1']*5):
                raise ValueError(('incorrect rust-init help',arch,line))
            values = stream,normal,codes
            if (key in rows or stream not in ('0','1','2') or len(bytes.fromhex(digest))!=32 or
                    len(codes)!=(0 if stream=='0' else 5) or any(not 0<=int(x)<126 for x in codes) or
                    common.setdefault(name,values)!=values):
                raise ValueError(line)
            rows[key] = (*key,*before[key],stream,normal,digest,*codes)
    if rows.keys()!=before.keys():
        raise ValueError('missing help results')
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
    print('12 additional rust-init usage calls, 48 paired schedules, 12 one-byte failures')
    print(len(rows),'help calls,',4*writers,'paired schedules,',writers,'one-byte failures')


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--guest':
        exercise(Path(sys.argv[2]))
    elif len(sys.argv)==5:
        import versions
        versions.run(*(Path(s).resolve() for s in sys.argv[1:]),help_cases=True)
    else:
        sys.exit('help_replay.py STAGE PACKAGES GUESTS OUT')
