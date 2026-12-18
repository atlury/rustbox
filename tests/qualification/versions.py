"""Exercise advertised --version and the shared options and rust-init routes."""
from pathlib import Path
import csv, hashlib, json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from help_replay import check_aliases, entries, info_names

# Failure statuses belong to the individual command, including nonzero
# success for false. Unknown advertisements require a new review.
statuses = {
    1: """arch b2sum base32 base64 basenc chgrp chmod chown cksum cp date dd df du echo
          expand false fold getfacl getfattr ginstall groups id install kill link ln
          md5sum mkdir mkfifo mknod mktemp mv nl nproc numfmt pathchk pkg-config pkgconf
          printf pwd rm rmdir seq setfacl setfattr sha1sum sha224sum sha256sum sha384sum
          sha512sum shred sleep split stty sync tac tee touch true truncate uname unexpand
          unlink whoami yes""",
    2: '[ dir ls printenv vdir',
    3: 'expr getopt tty',
    125: 'chroot env nice nohup timeout',
}
advertised = {name:rc for rc,names in statuses.items() for name in names.split()}
if len(advertised)!=79 or sum(len(s.split()) for s in statuses.values())!=len(advertised):
    raise ValueError('incorrect version inventory')


# rust-init checks this option before dispatching any helper. It does
# not list it in usage, so check every installed route independently.
init_names = set('rust-init agetty getty logger syslogd klogd crontab udhcpc'.split())
expected = advertised | dict.fromkeys(init_names | info_names,1)
banners = dict.fromkeys(init_names,b'rust-init 1.0.2\n') | dict.fromkeys(info_names,b'Rustbox 0.1.0\n')


def message(name,output):
    import booleans
    if name in banners:
        return output==banners[name]
    if name in ('pkg-config','pkgconf'):
        return output==b'1.8.1\n'
    if name in ('getfacl','setfacl','getfattr','setfattr'):
        return output==name.encode()+(b' 2.4.0\n' if name.endswith('acl') else b' 2.6.0\n')
    if name=='getopt':
        return output==b'getopt (Rustbox) 0.1.0\n'
    banner = booleans.information('install' if name=='ginstall' else name,'--version')
    head = banner.split(b'Written by ')[0]+b'Written by '
    return output.startswith(head) and output.endswith(b'.\n') and bool(output[len(head):-2].strip())


def diagnostic(name,number):
    if name in init_names:
        return b''
    if name in info_names or name in ('pkg-config','pkgconf'):
        return f'write: Linux errno {number}\n'.encode()
    alias = 'install' if name=='ginstall' else name
    return f'{alias}: write error: {os.strerror(number)}\n'.encode()


def exercise(stage):
    import boundary
    if sys.platform!='linux' or stage not in (Path('/full/usr/bin'),Path('/compact/usr/bin')):
        raise ValueError('requires the disposable Linux guest')
    env = dict(PATH=str(stage),LC_ALL='C',TZ='UTC0',HOME='/tmp')
    names = set()
    for path,name,rel in entries(stage):
        with tempfile.TemporaryDirectory() as work:
            p = subprocess.run([path,'--help'],cwd=work,env=env,input=b'',capture_output=True,timeout=8)
        if (b'--version' in p.stdout+p.stderr)!=(name in advertised):
            raise ValueError(('changed version advertisement',name))
        if (path.resolve().name=='rust-init')!=(name in init_names):
            raise ValueError(('changed rust-init alias',name))
        if name not in expected:
            continue
        names.add(name)
        cmd = [path,'--version']
        with tempfile.TemporaryDirectory() as work:
            os.chdir(work)
            try:
                p = subprocess.run(cmd,env=env,input=b'',capture_output=True,timeout=8)
                rc,output = int(name=='false'),p.stdout
                if p.returncode!=rc or p.stderr or not message(name,output) or os.listdir():
                    raise ValueError((name,'version',p.returncode,output[:100],p.stderr))
                for order,number in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    good,bad = boundary.paired(cmd,b'',env,1,True,order)
                    if (good!=[rc,output,b''] or bad!=[expected[name],b'',diagnostic(name,number)]
                            or os.listdir()):
                        raise ValueError((name,order,good,bad))
                short = boundary.partial(cmd,b'',env,1,output)
                if short!=(True,expected[name],b'',diagnostic(name,27),output[:1]) or os.listdir():
                    raise ValueError((name,short))
                print('VERSION' if rel==name else 'ALIAS',stage.parts[1],rel,rc,expected[name],len(output),
                      hashlib.sha256(path.read_bytes()).hexdigest(),hashlib.sha256(output).hexdigest())
            finally:
                os.chdir('/tmp')
    if names!=expected.keys():
        raise ValueError(('changed version advertisements',names^expected.keys()))


def run(stage,packages,guests,out,*,help_cases=False):
    sys.path.insert(0,'tests/rootfs')
    from nine import boot, fixture
    from installed_names import arches, profiles, inventory

    def prepare(root,arch,binaries,pkgs):
        fixture(pkgs,root.parent/'fixture',arch)
        root.mkdir()
        for folder in ('dev','proc','sys','tmp','root'):
            (root/folder).mkdir()
        for folder in ('lib','lib64','bin','usr','etc'):
            source = guests/arch/folder
            if source.exists():
                shutil.copytree(source,root/folder,symlinks=True)
        for mode in profiles:
            shutil.copytree(stage/arch/mode,root/mode,symlinks=True)
        suite = 'help_replay.py' if help_cases else 'versions.py'
        for script in ('versions.py','help_replay.py','boundary.py','booleans.py'):
            shutil.copy(Path(__file__).with_name(script),root)
        (root/'init').write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec $B sleep 200' EXIT
export PATH=/usr/bin:/bin LC_ALL=C HOME=/root PYTHONDONTWRITEBYTECODE=1
$B mount -t devtmpfs devtmpfs /dev
$B mount -t proc proc /proc
$B mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
cd /tmp
for mode in full compact; do
    python3 -u /@suite@ --guest /"$mode"/usr/bin
done
trap - EXIT
echo WAVE_PASS
exec $B sleep 200
""".replace("@suite@",suite))

    def check(arch):
        log = out/(arch+'.log')
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            boot(Path(tmp),arch,stage/arch/'full/usr/bin',packages/('virt-'+arch),log,prepare,
                 lan=False,cpus=2,timeout=600)
        return log.read_text().splitlines()

    out.mkdir(parents=True)
    before = inventory(stage)
    with ThreadPoolExecutor(2) as pool:
        logs = dict(zip(arches,pool.map(check,arches)))
    if inventory(stage)!=before:
        raise ValueError('changed installation')
    if help_cases:
        import help_replay
        return help_replay.report(out,logs,before)
    rows = collect(logs,before)
    with (out/'versions.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['arch','profile','name','binary','sha256','normal','failed','bytes','output sha256'])
        writer.writerows(rows)
    print(len(rows),'version checks,',4*len(rows),'paired schedules,',len(rows),'one-byte failures')


def collect(logs,before):
    from installed_names import arches,profiles
    common,rows = {},{}
    for arch in arches:
        if logs[arch].count('WAVE_PASS')!=1 or 'WAVE_FAIL' in logs[arch]:
            raise ValueError('incomplete guest '+arch)
        check_aliases(logs[arch],'VERSION')
        for line in logs[arch]:
            if not line.startswith('VERSION '):
                continue
            _,mode,name,rc,failed,size,binary,digest = line.split()
            key = arch,mode,name
            if name in banners:
                banner = banners[name]
                if (int(size),digest)!=(len(banner),hashlib.sha256(banner).hexdigest()):
                    raise ValueError(line)
            if (key in rows or key not in before or name not in expected or before[key][1]!=binary or
                    int(rc)!=int(name=='false') or
                    (before[key][0]=='rust-init')!=(name in init_names) or
                    int(failed)!=expected[name] or int(size)<2 or len(bytes.fromhex(digest))!=32 or
                    common.setdefault(name,(size,digest))!=(size,digest)):
                raise ValueError(line)
            rows[key] = (*key,*before[key],rc,failed,size,digest)
    if rows.keys()!={(a,m,n) for a in arches for m in profiles for n in expected}:
        raise ValueError('incomplete version results')
    return [rows[key] for key in sorted(rows)]


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--guest':
        exercise(Path(sys.argv[2]))
    elif len(sys.argv)==5:
        run(*(Path(x).resolve() for x in sys.argv[1:]))
    else:
        sys.exit('versions.py STAGE PACKAGES GUESTS OUT')
