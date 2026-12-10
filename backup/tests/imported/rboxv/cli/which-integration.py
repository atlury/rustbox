#!/usr/bin/env python3
"""External-command lookup in isolated fixtures; candidate files are never executed."""
import argparse,hashlib,json,os,subprocess,tempfile,time
from pathlib import Path
from gnu_oracle import gnu_tool
from valgrind_baseline import inspect
p=argparse.ArgumentParser();p.add_argument('--valgrind',action='store_true');opts=p.parse_args()
ROOT=Path(__file__).resolve().parents[1];BINARY=ROOT/'.lake/build/bin/rboxv';GNU=gnu_tool('which')
MODE='valgrind' if opts.valgrind else 'native';LOG=ROOT/'logs'/('which-'+MODE);LOG.mkdir(parents=True,exist_ok=True)
VG=['/usr/bin/valgrind','--leak-check=full','--show-leak-kinds=all','--errors-for-leak-kinds=definite,indirect,possible','--error-exitcode=0','--track-fds=yes']
rows=[];started=time.monotonic();baseline=None
if opts.valgrind:
    path=LOG/'lean-runtime-baseline.log';subprocess.run([*VG,f'--log-file={path}',str(BINARY),'true'],check=True,timeout=60)
    baseline=inspect(path.read_text(),path)
with tempfile.TemporaryDirectory(prefix='rboxv-which-') as temp:
    FIX=Path(temp);(FIX/'a').mkdir();(FIX/'b').mkdir();(FIX/'b/sub').mkdir()
    for path in ['tool','a/tool','b/tool','b/second','a/-literal','a/é']:
        f=FIX/path;f.write_text('#!/bin/sh\nexit 99\n');f.chmod(0o755)
    (FIX/'a/noexec').touch();(FIX/'a/noexec').chmod(0o644)
    (FIX/'a/adir').mkdir();(FIX/'a/link').symlink_to('tool');(FIX/'a/broken').symlink_to('absent')
    (FIX/'linked').symlink_to('b/sub',target_is_directory=True)
    os.mkfifo(FIX/'a/pipe')
    def run(label,args,path='a:b',info=False,output=None,native_only=False,output_failure=False,omit_path=False):
        if opts.valgrind and native_only:return
        log=LOG/(f'{len(rows):03d}-'+label+'.log');cmd=[str(BINARY),'which',*args]
        if opts.valgrind:cmd=[*VG,f'--log-file={log}',*cmd]
        env={'HOME':temp,'LC_ALL':'C'}
        if not omit_path:env['PATH']=path
        actual=subprocess.run(cmd,cwd=FIX,env=env,input=b'ignored',stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,restore_signals=False)
        expected=subprocess.run([GNU.path,*args],cwd=FIX,env=env,input=b'ignored',stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=60,restore_signals=False)
        if output_failure:
            assert actual.returncode==1 and actual.stderr,(label,actual.returncode,actual.stderr)
            assert expected.returncode==0 and not expected.stderr,(label,expected.returncode,expected.stderr)
        else:
            assert actual.returncode==expected.returncode,(label,actual.returncode,expected.returncode,actual.stderr,expected.stderr)
            assert bool(actual.stderr)==bool(expected.stderr),(label,actual.stderr,expected.stderr)
            if output is None:
                if info:assert actual.stdout and expected.stdout,(label,actual.stdout)
                else:assert actual.stdout==expected.stdout,(label,actual.stdout,expected.stdout)
        if opts.valgrind:assert inspect(log.read_text(),log)==baseline,label
        rows.append({'case':label,'passed':True,'exit':actual.returncode,'gnu_exit':expected.returncode,
                     'gnu_difference':'rboxv detects output failure; GNU Which 2.25 does not' if output_failure else None,
                     'runtime_reports':baseline,'valgrind_log':str(log.relative_to(ROOT)) if opts.valgrind else None})
    for i,args in enumerate([['tool'],['-a','tool'],['missing'],['missing','tool','missing'],['tool','second'],
                            ['noexec'],['adir'],['link'],['broken'],['pipe'],['--','-literal'],['é'],[''],['--bad'],[],['-a']]):
        run('lookup-'+str(i),args,native_only=i in [5,6,8,9,11,12,15])
    run('absolute-directories',['-a','tool'],path=str(FIX/'a')+':'+str(FIX/'b'))
    run('repeat-directory',['-a','tool'],path='a:a')
    run('empty-components',['-a','tool'],path=':a:')
    run('empty-path',['tool'],path='')
    run('unset-path',['tool'],omit_path=True,native_only=True)
    run('explicit-path',['./b/second'])
    run('absolute-command',[str(FIX/'b/second')],native_only=True)
    run('dotdot-display',['tool'],path='b/sub/..')
    run('symlink-dotdot-display',['tool'],path='linked/..',native_only=True)
    run('home-component',['tool'],path='~')
    run('home-prefix',['tool'],path='~/a',native_only=True)
    run('options-after-command',['tool','--all'],native_only=True)
    run('cluster',['-aa','tool'],native_only=True)
    run('many-failures',['absent']*260,native_only=True)
    for i,args in enumerate([['--help'],['--version'],['-v'],['-V'],['--help','x']]):
        run('information-'+str(i),args,info=True,native_only=i>1)
    for i,args in enumerate([['tool'],['--help']]):
        with open('/dev/full','wb',buffering=0) as out:run('full-'+str(i),args,output=out,output_failure=True)
    reader,writer=os.pipe();os.close(reader)
    with os.fdopen(writer,'wb',buffering=0) as out:run('broken-pipe',['tool'],output=out,output_failure=True)
    if not opts.valgrind:
        proc=subprocess.Popen([str(BINARY),'which','tool'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=FIX,env={'PATH':'a:b','HOME':temp})
        try:
            assert proc.wait(timeout=5)==0 and proc.stdout.read()==(str(FIX/'a/tool')+'\n').encode() and not proc.stderr.read()
        finally:
            if proc.poll() is None:proc.kill();proc.wait()
            proc.stdin.close();proc.stdout.close();proc.stderr.close()
        rows.append({'case':'live-stdin','passed':True})
r={'profile':'GNU Which external-command first/all lookup','mode':MODE,'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),
   'reference_oracle':GNU.metadata,'passed':len(rows),'failed':0,'cases':rows,'elapsed_seconds':round(time.monotonic()-started,3),
   'limits':['inherited access/metadata and real/effective credential differences','lexical display is not physical symlink canonicalization','alias/function/display options unimplemented','output failure is deliberately detected unlike GNU Which 2.25','native runtime/compiler, raw paths and safe Rust hosting']}
(ROOT/'evidence'/f'which-{MODE}.json').write_text(json.dumps(r,indent=2)+'\n');print(f'which {MODE}: {len(rows)} cases passed')
