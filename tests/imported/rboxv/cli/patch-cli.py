#!/usr/bin/env python3
"""Compare statuses, messages and complete small filesystem results with GNU patch."""
import argparse,gzip,hashlib,json,os,stat,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];B=ROOT/'.lake/build/bin/rboxv';G='/usr/bin/patch'
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
head=b'--- old\n+++ new\n';change=head+b'@@ -1 +1 @@\n-a\n+b\n'
rows=[]
def snapshot(t):
    out={}
    for p in sorted(t.rglob('*')):
        m=p.lstat();row={'mode':stat.S_IMODE(m.st_mode)}
        if p.is_symlink():row['link']=os.readlink(p)
        elif p.is_file():row['hex']=p.read_bytes().hex()
        elif p.is_dir():row['directory']=True
        out[str(p.relative_to(t))]=row
    return out
def run(label,patch,files,args=None,env=None):
    observations=[]
    with tempfile.TemporaryDirectory(prefix='rboxv-patch-cli-') as directory:
        for which in ['current','gnu']:
            t=Path(directory)/which;t.mkdir()
            for name,value in files.items():
                p=t/name;p.parent.mkdir(parents=True,exist_ok=True)
                if isinstance(value,tuple) and value[0]=='link':p.symlink_to(value[1]);continue
                data,mode=value if isinstance(value,tuple) else (value,0o644)
                p.write_bytes(data);p.chmod(mode)
            command=[B,'patch'] if which=='current' else [G]
            p=subprocess.run([*command,*(args if args is not None else ['-f','target'])],input=patch,cwd=t,
                             env={'LC_ALL':'C',**(env or {})},capture_output=True,timeout=20)
            observations.append({'status':p.returncode,'stdout_hex':p.stdout.hex(),'stderr_hex':p.stderr.hex(),'files':snapshot(t)})
    a,g=observations
    rows.append({'case':label,'args':args,'environment':env or {},'patch_hex':patch.hex(),
                 'current':a,'gnu':g,'filesystem_status_match':a['status']==g['status'] and a['files']==g['files'],
                 'exact_match':a==g})
previous=json.loads(gzip.decompress((ROOT/'evidence/patch-core-matrix.json.gz').read_bytes()))
for i,c in enumerate(previous['cases']):
    for reverse,source in [(False,c['left_hex']),(True,c['right_hex'])]:
        run(f'exact-{i}-{reverse}',bytes.fromhex(c['patch_hex']),{'target':bytes.fromhex(source)},
            ['-f','-s','-F0','--no-backup-if-mismatch',*(['-R'] if reverse else []),'target'])
for label,data in [('exact',b'a\n'),('offset',b'x\na\n'),('reject',b'x\n'),('reverse',b'b\n')]:
    for flags in [[],['-s'],['-b'],['--no-backup-if-mismatch'],['-t'],['-N'],['--dry-run'],['-z.bak'],['-Vnumbered'],['-o','result'],['-o','-'],['-r','rejects'],['-r','-']]:
        run(label+'-'+repr(flags),change,{'target':(data,0o640)},['-f',*flags,'target'])
run('batch-reverse',change,{'target':b'b\n'},['-t','target'])
run('forward-skip',change,{'target':b'b\n'},['-N','target'])
for label,patch,files in [
    ('create',b'--- /dev/null\n+++ dir/new\n@@ -0,0 +1 @@\n+b\n',{}),
    ('delete',b'--- dir/old\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n',{'dir/old':b'a\n'}),
    ('headers',change,{'old':b'a\n'}),
    ('new-header',change,{'new':b'a\n'}),
    ('choose-shorter',b'--- longer\n+++ x\n@@ -1 +1 @@\n-a\n+b\n',{'longer':b'a\n','x':b'a\n'}),
    ('missing',change,{}),
    ('quoted',b'--- "a b"\n+++ "a b"\n@@ -1 +1 @@\n-a\n+b\n',{'a b':b'a\n'}),
    ('unicode',b'--- caf\xc3\xa9\n+++ caf\xc3\xa9\n@@ -1 +1 @@\n-a\n+b\n',{'caf\u00e9':b'a\n'}),
    ('symlink',change,{'old':('link','real'),'real':b'a\n'}),
]:
    for flags in [[],['--dry-run'],['-p0'],['-p1'],['--posix'],['-E']]:run(label+'-'+repr(flags),patch,files,['-f',*flags])
multi=change+b'--- second\n+++ second\n@@ -1 +1 @@\n-c\n+d\n'
for flags in [[],['-o','joined'],['-r','rejects'],['--dry-run']]:
    run('multiple-'+repr(flags),multi,{'old':b'a\n','second':b'c\n'},['-f',*flags])
    run('multiple-reject-'+repr(flags),multi,{'old':b'x\n','second':b'y\n'},['-f',*flags])
run('directory',change,{'dir/old':b'a\n'},['-f','-d','dir'])
run('patch-input',b'',{'target':b'a\n','input.patch':change},['-f','-i','input.patch','target'])
run('patch-operand',b'',{'target':b'a\n','input.patch':change},['-f','target','input.patch'])
run('numbered-existing',change,{'target':b'a\n','target.~2~':b'old-backup'},['-fb','target'])
run('backup-environment',change,{'target':b'a\n'},['-fb','target'],{'SIMPLE_BACKUP_SUFFIX':'.saved'})
run('mode-setid',change,{'target':(b'a\n',0o6751)},['-f','target'])
run('mode-sticky',change,{'target':(b'a\n',0o1751)},['-f','target'])
run('index-name',b'Index: actual\n'+change,{'actual':b'a\n'},['-f'])
run('index-posix',b'Index: actual\n'+change,{'actual':b'a\n','old':b'a\n'},['-f','--posix'])
for flags in [[],['--binary']]:
    for source in [b'a\n',b'a\r\n']:
        run('crlf-'+repr(flags)+repr(source),change.replace(b'\n',b'\r\n'),{'target':source},['-f',*flags,'target'])
run('backup-create',b'--- /dev/null\n+++ new\n@@ -0,0 +1 @@\n+b\n',{},['-fb'])
run('output-existing',change,{'target':b'a\n','result':(b'previous',0o664)},['-fb','-o','result','target'])
run('reject-timestamp',b'--- a/old\t2000-01-01 00:00:00 +0000\n+++ b/new\t2001-01-01 00:00:00 +0000\n@@ -1 +1 @@\n-a\n+b\n',{'target':b'x\n'},['-f','-p1','target'])
run('partial',change+b'@@ -2 +2 @@\n-c\n+d\n',{'target':b'a\nx\n'})
run('partial-shift',change+b'@@ -2 +2 @@\n-c\n+d\n',{'target':b'pad\na\nx\n'})
run('reverse-reject',change,{'target':b'x\n'},['-fR','target'])
for flags in [['-Fbad'],['--unknown'],['-p'],['-i'],['--normal'],['--help'],['--version']]:
    run('options-'+repr(flags),b'',{},flags)
report={'binary_sha256':sha(B),'script_sha256':sha(__file__),'oracle':{'path':G,'sha256':sha(G),'version':subprocess.check_output([G,'--version']).decode().splitlines()[0]},
        'prior_matrix_sha256':sha(ROOT/'evidence/patch-core-matrix.json.gz'),'count':len(rows),
        'filesystem_status_matches':sum(c['filesystem_status_match'] for c in rows),'exact_matches':sum(c['exact_match'] for c in rows),'cases':rows}
parser=argparse.ArgumentParser();parser.add_argument('--report',default='logs/patch-cli-matrix.json')
(ROOT/parser.parse_args().report).write_text(json.dumps(report,indent=2)+'\n')
bad=[c for c in rows if not c['filesystem_status_match']]
print(len(rows),'cases;',report['filesystem_status_matches'],'filesystem/status matches;',report['exact_matches'],'exact matches')
for c in bad[:45]:print(c['case'],c['current']['status'],c['gnu']['status'])
