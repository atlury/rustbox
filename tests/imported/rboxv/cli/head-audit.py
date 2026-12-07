#!/usr/bin/env python3
"""Original 0BSD. GNU byte/status comparisons for head requests and raw inputs."""
import hashlib,json,os,shutil,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];out=Path(sys.argv[1]).resolve();assert not out.exists()
bins={'candidate':R/'.lake/build/bin/rboxv','baseline':R/'logs/head-audit-baseline-rboxv',
      'gnu':R/'.tools/gnu-coreutils-9.11/build/src/head'}
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
before={n:sha(p) for n,p in bins.items()};rows=[]
with tempfile.TemporaryDirectory(prefix='head-audit-') as td:
    root=Path(td);raw=os.fsencode(root)+b'/raw\xff';shadow=os.fsencode(root)+b'/raw\xef\xbf\xbd'
    with open(raw,'wb') as f:f.write(b'right\nsecond\nlast')
    with open(shadow,'wb') as f:f.write(b'WRONG\n')
    for name,data in [('one',b'a\nb\nc\n'),('two',b'x\ny\nz'),('-n1',b'operand\n'),('-q',b'quiet-name\n')]:
        (root/name).write_bytes(data)
    for label in ['candidate','baseline']:
        (root/label).mkdir();(root/label/'head').symlink_to(bins[label])
    def check(case,args,data=b'',route='direct',env=None,regular=False,baseline=True):
        args=[os.fsencode(a) for a in args];observed={}
        fixture=root/'stdin';fixture.write_bytes(data)
        for label,binary in bins.items():
            if label=='baseline' and not baseline:continue
            command=[os.fsencode(binary)]
            if label!='gnu':
                if route=='installed':command=[os.fsencode(root/label/'head')]
                else:command+=([b'rboxv'] if route=='nested' else [])+[b'head']
            with fixture.open('rb') as inp:
                p=subprocess.run(command+args,stdin=inp if regular else None,input=None if regular else data,
                                 capture_output=True,cwd=root,env={'LC_ALL':'C','LEAN_NUM_THREADS':'1',**(env or {})},timeout=30)
            observed[label]=dict(status=p.returncode,stdout=p.stdout.hex(),stderr=p.stderr.hex())
        key=lambda label:(observed[label]['status'],observed[label]['stdout'])
        match=key('candidate')==key('gnu')
        repaired=match and 'baseline' in observed and key('baseline')!=key('gnu')
        rows.append(dict(case=case,args=[x.hex() for x in args],input_sha256=hashlib.sha256(data).hexdigest(),input_size=len(data),regular=regular,
                         route=route,environment=env,observed=observed,match=match,repaired=repaired))
        if not match:print('DIFFERENCE',case,args,'regular',regular,{n:(v['status'],v['stdout'][:140]) for n,v in observed.items()},flush=True)
    datasets=[b'',b'\n',b'a\nb',b'a\nb\n',b'a\0b\0last',bytes(range(256))*2,
              b'x'*8191+b'\n'+b'y'*8192+b'\nlast',b'\n'*9000+b'tail']
    counts=['0','1','2','5','+2','-0','-1','-2','-5','18446744073709551616','-18446744073709551616','1K','2b']
    for mode in ['-n','-c']:
        for count in counts:
            for i,data in enumerate(datasets):
                for regular in [False,True]:
                    check('count-data-'+str(i),[mode,count],data,regular=regular,baseline=i<6)
    for count in ['0','1','2','-0','-1','-2','-5']:
        for data in datasets:
            check('nul-lines',['-z','-n',count],data,baseline=len(data)<1024)
    values=['K','+K',' K',' 2','- 2',' -2','2 ','2B','2b','2k','2kb','2kB','2KiB','2KB','2kib','2m','2MB','2MiB','2G','2R','0Q','1Q','2c','2w','2x3','--1','-+1','', '+','-','-K','0x10']
    for mode in ['-n','-c']:
        for value in values:check('count-grammar',[mode,value],b'a\nb\nc\n')
    for flags in ['-2','-2c','-2b','-2k','-2m','-2lc','-2cl','-2bl','-2lb','-2bc','-2cb','-2qv','-2vq','-2z','-2n','-2Q','-2K']:
        check('obsolete-count',[flags],b'a\nb\nc\n')
    for args in [['--lines=2'],['--bytes=-2'],['--li','-1'],['--by=2'],['--q'],['--s'],['--v'],['--bad'],['-X'],['-n'],['-c'],['--lines='],['-zn2'],['-n2','-c1'],['-c-1','-n2'],['-n2','-c-1'],['one','-n1'],['--','-n1'],['-n1','-2'],['-qn1','-','-'],['-qc1','-','-'],['---presume-input-pipe','-n-1']]:
        for env in [None,{'POSIXLY_CORRECT':'1'}]:check('request',args,b'a\nb\nc\n',env=env)
    for route in ['direct','nested','installed']:
        for flags in [[],['-n1'],['-n-1'],['-c-2'],['-v'],['-q'],['-z']]:
            check('raw-file',[*flags,raw],route=route)
            check('raw-header',[*flags,'one',raw,'two'],route=route)
        for args in [['-n1','missing','one'],['-n0',td],['-n1',td,'one'],['-n-18446744073709551615',td],['-v','missing','one','two']]:
            check('input-and-header',args,route=route)
    for mode in ['-n','-c']:
        for count in ['-1','-2','-10000','-0']:
            for regular in [False,True]:check('pipe-policy',[mode,count,'---presume-input-pipe'],datasets[-1],regular=regular,baseline=False)
assert {n:sha(p) for n,p in bins.items()}==before,'binary changed during comparisons'
report=dict(count=len(rows),matches=sum(r['match'] for r in rows),repairs=sum(r['repaired'] for r in rows),rows=rows,
            binaries={n:dict(path=str(p),sha256=before[n]) for n,p in bins.items()},script_sha256=sha(__file__),
            scope='Status and exact output bytes; diagnostics retained but not asserted equal. Large cases omit the slow baseline.')
out.write_text(json.dumps(report,indent=2)+'\n');print('head:',report['count'],'comparisons,',report['matches'],'matches,',report['repairs'],'repairs')
assert report['count']==report['matches']
