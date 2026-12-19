"""Run both installed profiles in disposable Linux guests and check the command inventory."""
import csv, os, shutil, subprocess, sys, tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

sys.path[:0] = ['tests/rootfs','tests/release-mir']
from nine import boot, fixture
from launch_path import observations
from installed_names import arches, profiles, inventory, positive, suites
import link_trace
import removal_path

if len(sys.argv)!=10:
    sys.exit('sweep.py STAGE PROOFS COMPACT PACKAGES GUESTS TOOLCHAIN BIND_JSON GNU_BIN OUT')
stage,proofs,compact,packages,guests,tools,dns,gnu,out = (Path(x).resolve() for x in sys.argv[1:])
image_tools = ('mksquashfs','mke2fs',os.environ.get('LLVM_OBJCOPY','llvm-objcopy'))
missing = [tool for tool in image_tools if not shutil.which(tool)]
if missing:
    sys.exit('Missing guest image tools: '+', '.join(missing))
out.mkdir(parents=True)


def prepare(root,arch,binaries,pkgs,*,suite=None):
    fixture(pkgs,root.parent/'fixture',arch)
    root.mkdir()
    for d in ('dev','proc','sys','tmp','root'):
        (root/d).mkdir()
    for d in ('lib','lib64','bin','usr','etc'):
        source = guests/arch/d
        if source.exists():
            shutil.copytree(source,root/d,symlinks=True)
    for mode in profiles:
        shutil.copytree(stage/arch/mode/'usr/bin',root/mode/'usr/bin',symlinks=True)
    shutil.copy('tests/rootfs/dns.py',root)
    shutil.copy(dns,root/'reference.json')
    for script in ('effects.py','boundary.py','booleans.py','lexical.py','standard_cli.py','compression_cli.py','codec_workers.py','sync_cli.py','yes_cli.py','echo_cli.py','decimal_cli.py','hexfloat_cli.py','terminal_cli.py','cat_cli.py','sum_cli.py','tsort_cli.py','slot_cli.py','rev_cli.py','uuidparse_cli.py','uuidgen_cli.py','column_cli.py','paste_cli.py','comm_cli.py','uniq_cli.py','pipeline.py','sort_cli.py','optional_cli.py','records_cli.py','hostid_cli.py','hostname_cli.py','getconf_cli.py','users_cli.py','uptime_cli.py','zone_cli.py','utmpdump_cli.py','logname_cli.py','sleep_cli.py','timeout_cli.py','flock_cli.py','capture_cli.py','radix_cli.py','context_cli.py',
                   'printenv_cli.py','nproc_cli.py'):
        shutil.copy(Path(__file__).with_name(script),root)
    flags = {'branches':'--sed-branch-input','compression':'--compression-operations','workers':'--codec-workers',
             'sync':'--sync-operations','yes':'--yes-operations','echo':'--echo-operations','decimal':'--decimal-operations','hexfloat':'--hexfloat-operations',
             'hexargs':'--hexfloat-arguments','terminal':'--terminal-operations','cat':'--cat-operations','sum':'--sum-operations','tsort':'--tsort-operations','slots':'--map-slots','rev':'--rev-operations','uuidparse':'--uuidparse-operations','uuidgen':'--uuidgen-operations','column':'--column-operations','paste':'--paste-operations','comm':'--comm-operations','pipeline':'--stream-locks','sort':'--sort-operations','defaults':'--bare-defaults','uniq':'--uniq-operations','recordeof':'--record-eof','hostid':'--hostid-operations','hostname':'--hostname-operations','getconf':'--getconf-operations','mcookie':'--mcookie-operations','accounts':'--account-inputs','users':'--users-operations','uptime':'--uptime-operations','zones':'--zone-inputs','utmpdump':'--utmpdump-operations','logname':'--logname-operations','sleep':'--sleep-operations','timeout':'--timeout-operations','flock':'--flock-operations','capture':'--capture-operations','radix':'--radix-operations','codec':'--codec-options',
             'context':'--context-operations','printenv':'--printenv-operations','nproc':'--nproc-operations'}
    run = ('    python3 -u /effects.py /"$mode"/usr/bin '+flags[suite] if suite else
           '    python3 /dns.py /"$mode"/usr/bin /reference.json\n'
           '    python3 -u /effects.py /"$mode"/usr/bin')
    (root/'init').write_text(f"""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec $B sleep 200' EXIT
export PATH=/usr/bin:/bin LC_ALL=C HOME=/root PYTHONDONTWRITEBYTECODE=1
$B mount -t devtmpfs devtmpfs /dev
$B mkdir -p /dev/pts
$B mount -t devpts devpts /dev/pts
$B mount -t proc proc /proc
$B mount -t sysfs sysfs /sys
exec </dev/null >/dev/console 2>&1
echo 'root:x:0:0:root:/:/bin/sh' >/etc/passwd
echo 'root:x:0:' >/etc/group
cd /tmp
/full/usr/bin/ip link set lo up
for mode in full compact; do
    echo BEGIN "$mode"
{run}
    echo END "$mode"
done
trap - EXIT
echo WAVE_PASS
exec $B sleep 200
""")


def invoke(script,*args):
    subprocess.run([sys.executable,'tests/'+script+'.py',*args],check=True)


def supplemental(arch,suite):
    variant = 'interrupt' if suite=='sleep' else 'clock'
    fixture_needed = suite in ('sleep','users','uptime','zones','flock','uuidgen')
    if fixture_needed and not (out/variant/arch).exists():
        import clock_link
        for mode in profiles:
            src = stage/arch/mode/'usr/bin/rustbox-primitives'
            build = proofs/arch/'build' if mode=='full' else compact/arch
            clock_link.build(arch,mode,src,build,out/variant/arch,interrupt=suite=='sleep')
    def setup(*args):
        prepare(*args,suite=suite)
        if fixture_needed:
            for mode in profiles:
                shutil.copy(out/variant/arch/mode/'rustbox-primitives',args[0]/(variant+'-'+mode))
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        boot(Path(tmp),arch,stage/arch/'full/usr/bin',packages/('virt-'+arch),
             out/f'{arch}-{suite}.log',setup,lan=False,cpus=2,timeout=360 if suite=='terminal' else 180)


def direct(arch):
    bins = [stage/arch/m/'usr/bin' for m in profiles]
    invoke('release-mir/installed',arch,proofs/arch,compact/arch,*bins)
    deps = proofs/arch/'build'/(arch+'-unknown-linux-musl')/'release/deps'
    (out/arch).mkdir()
    link_trace.validate(arch,sorted(deps.glob('*.mir')),out/arch)
    removal_path.validate(arch,sorted(deps.glob('*.mir')),out/arch)
    log = out/f'{arch}-effects.log'
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        boot(Path(tmp),arch,bins[0],packages/('virt-'+arch),log,prepare,lan=False,cpus=2,timeout=900)
    lines = log.read_text().splitlines()
    rows = {}
    for mode in profiles:
        begin,end = 'BEGIN '+mode,'END '+mode
        if lines.count(begin)!=1 or lines.count(end)!=1:
            raise ValueError((log,mode,'missing or duplicated section'))
        section = lines[lines.index(begin)+1:lines.index(end)]
        cases = [s.split()[1:] for s in section if s.startswith('EFFECT ')]
        checks = {(n,k) for n,k,status in cases if status=='pass'}
        count, writes = (3846,156) if mode=='full' else (3834,155)
        if {n for n,k in checks if k=='boundary'}!={p.name for p in (stage/arch/mode/'usr/bin').iterdir()}:
            raise ValueError((log,mode,'missing command boundary'))
        stalled = {n for n,k in checks if k.startswith('pair-') and k.endswith(('-stdout','-stderr'))}
        if stalled!={n for n,k in checks if k=='boundary'}:
            raise ValueError((log,mode,'missing blocked writer'))
        owners = {n for n,k in checks if k=='success'} - {'sync'}
        if len(owners)!=22 or any({n for n,k in checks if k==label}!=owners
                                  for label in ('denied-resume','denied-close')):
            raise ValueError((log,mode,'missing denied caller'))
        for n,k in checks:
            if k.startswith('write-pair-') or (k.startswith('pair-') and k.endswith(('-stdout','-stderr'))):
                for schedule in ('close-first','drain-first','nonblock','prefix'):
                    if (n,k.replace('pair-',schedule+'-',1)) not in checks:
                        raise ValueError((log,mode,n,k,schedule))
        if (sum(k.startswith('write-pair-') for _,k in checks)!=writes
                or len(cases)!=count or len(checks)!=count or section[-1]!=f'EFFECTS {count} failed 0'
                or section.count('14 BIND comparisons and 12 independent DNS checks passed')!=1):
            raise ValueError((log,mode,'incomplete effects'))
        entries = [s.split()[1:] for s in section if s.startswith('ENTRY ')]
        claims = []
        for name,n,rc,diag in entries:
            # Wrong arity is rejected before any filesystem request. Valid-arity
            # errors may arise during preparation or at the operation itself.
            call = {'link':f'make {int(n)} false false','unlink':f'remove {int(n)} false'}[name]
            outcomes = (['false false'] if rc=='0' else ['false true','true false'])
            if rc!=diag or rc not in ('0','1'):
                raise ValueError((name,rc,diag))
            target = '[.request,.ok]' if rc=='0' else 'reject'
            alternatives = [f'{call} {args} = {target}' for args in outcomes]
            if rc=='1':
                alternatives.append(f'{call} false true = .request :: reject')
            claims.append('example : ('+' ∨ '.join(alternatives)+') := by decide +kernel')
        observations('linktrace',out,out/f'{arch}-{mode}.log',claims,31)
        rows[mode] = checks
    return rows


def integration(arch):
    for mode in profiles:
        for kind in ('nine','wave'):
            args = [arch,stage/arch/mode/'usr/bin',packages/('virt-'+arch),out/f'{arch}-{mode}-{kind}.log']
            invoke('rootfs/'+kind,*args,*([tools] if kind=='wave' else []))


build = inventory(stage)
with ThreadPoolExecutor(2) as pool:
    results = dict(zip(arches,pool.map(direct,arches)))
    for suite in ('branches','compression','workers','sync','yes','echo','decimal','hexfloat','hexargs','terminal','cat','sum','tsort','slots','rev','uuidparse','uuidgen','column','paste','comm','pipeline','sort','defaults','uniq','recordeof','hostid','hostname','getconf','mcookie','accounts','users','uptime','zones','utmpdump','logname','sleep','timeout','flock','capture','radix','codec','context','printenv','nproc'):
        list(pool.map(supplemental,arches,[suite]*len(arches)))
    list(pool.map(integration,arches))
for suite in ('archive','kernel'):
    invoke('release-mir/'+suite+'_cases',stage,packages,out)
for mode in profiles:
    root = out/mode
    for arch in arches:
        (root/arch).mkdir(parents=True)
        (root/arch/'full').symlink_to(stage/arch/mode)
    invoke('release-mir/interface_cases',root,packages,root,gnu)

if inventory(stage)!=build:
    raise ValueError('installed files changed during sweep')
rows = []
for mode in profiles:
    checks = results[arches[0]][mode]
    if results[arches[1]][mode]!=checks:
        raise ValueError('architecture coverage differs')
    evidence = {}
    for name,label in sorted(checks):
        evidence.setdefault(name,[]).append(label)
    for suite,names in suites.items():
        for name in names.split():
            evidence.setdefault(name,[]).append(suite)
    for arch in arches:
        installed = {n for a,m,n in build if (a,m)==(arch,mode)}
        if installed!=set(evidence):
            raise ValueError((arch,mode,'unaccounted names',installed^set(evidence)))
        for name in sorted(installed):
            if positive.isdisjoint(evidence[name]):
                raise ValueError((name,'only rejections tested'))
            rows.append((arch,mode,name,*build[arch,mode,name],' '.join(evidence[name])))
    print(mode,len(evidence),'installed names exercised per architecture')
with (out/'effects.csv').open('w',newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['arch','profile','name','binary','sha256','checks'])
    writer.writerows(rows)
