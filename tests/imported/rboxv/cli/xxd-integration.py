#!/usr/bin/env python3
"""Selected xxd bytes checked against identified Vim xxd and independent Python models."""
import argparse,hashlib,json,os,random,subprocess,tempfile,time
from pathlib import Path
from valgrind_baseline import inspect
p=argparse.ArgumentParser();p.add_argument('--valgrind',action='store_true');opt=p.parse_args()
ROOT=Path(__file__).resolve().parents[1];BINARY=ROOT/'.lake/build/bin/rboxv';ORACLE=Path('/usr/bin/xxd')
r=subprocess.run([str(ORACLE),'-v'],capture_output=True,text=True);version=(r.stdout+r.stderr).strip();assert version.startswith('xxd ') and 'Juergen Weigert' in version,version
MODE='valgrind' if opt.valgrind else 'native';LOG=ROOT/'logs'/('xxd-'+MODE);LOG.mkdir(parents=True,exist_ok=True)
VG=['/usr/bin/valgrind','--leak-check=full','--show-leak-kinds=all','--errors-for-leak-kinds=definite,indirect,possible','--error-exitcode=0','--track-fds=yes']
rows=[];started=time.monotonic();baseline=None
if opt.valgrind:
    path=LOG/'lean-runtime-baseline.log';subprocess.run([*VG,f'--log-file={path}',str(BINARY),'true'],check=True,timeout=60);baseline=inspect(path.read_text(),path)

def model(data,cols=16,group=2,upper=False,decimal=False,offset=0,plain=False):
    if plain:
        text=data.hex().upper() if upper else data.hex()
        if cols==0:return (text+'\n').encode()
        return ''.join(text[i:i+2*cols]+'\n' for i in range(0,len(text),2*cols)).encode()
    output=[];width=2*cols+(cols-1)//group if group else 2*cols
    for pos in range(0,len(data),cols):
        line=data[pos:pos+cols]
        field=' '.join(line[i:i+group].hex() for i in range(0,len(line),group)) if group else line.hex()
        if upper:field=field.upper()
        address=f'{pos+offset:08d}' if decimal else f'{pos+offset:08x}'
        output.append(f'{address}: {field:<{width}}  '+''.join(chr(b) if 32<=b<=126 else '.' for b in line)+'\n')
    return ''.join(output).encode()

with tempfile.TemporaryDirectory(prefix='rboxv-xxd-') as temp:
    directory=Path(temp);allbytes=bytes(range(256))
    (directory/'input').write_bytes(allbytes);(directory/'-').write_bytes(b'dash');(directory/'space ü').write_bytes(b'\x00\xff\n')
    (directory/'link').symlink_to('input');(directory/'folder').mkdir()
    def run(label,args=(),data=b'',expected=b'',status=0,native_only=False,difference=False,output=None,locale='C',reference=True):
        if opt.valgrind and native_only:return
        log=LOG/(f'{len(rows):03d}-'+label+'.log');cmd=[str(BINARY),'xxd',*args]
        if opt.valgrind:cmd=[*VG,f'--log-file={log}',*cmd]
        env={'LC_ALL':locale,'NO_COLOR':'1'}
        actual=subprocess.run(cmd,cwd=temp,env=env,input=data,stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,restore_signals=False)
        ref=subprocess.run([str(ORACLE),*args],cwd=temp,env=env,input=data,stdout=output or subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,restore_signals=False) if reference else None
        assert actual.returncode==status and bool(actual.stderr)==(status!=0),(label,actual.returncode,actual.stderr[:500])
        if output is None and expected is not None:assert actual.stdout==expected,(label,actual.stdout[:300],expected[:300])
        if ref and not difference:assert (actual.returncode,actual.stdout)==(ref.returncode,ref.stdout),(label,actual.stdout[:200] if actual.stdout else None,ref)
        if opt.valgrind:assert inspect(log.read_text(),log)==baseline,label
        rows.append({'case':label,'passed':True,'exit':actual.returncode,'reference_exit':ref.returncode if ref else None,'explicit_difference':difference,
                     'stdout_sha256':hashlib.sha256(actual.stdout or b'').hexdigest(),'reference_stdout_sha256':hashlib.sha256(ref.stdout or b'').hexdigest() if ref else None,
                     'runtime_reports':baseline,'valgrind_log':str(log.relative_to(ROOT)) if opt.valgrind else None})
    run('empty')
    run('all-byte-values',data=allbytes,expected=model(allbytes))
    run('plain-all-bytes',['-p'],allbytes,model(allbytes,plain=True,cols=30))
    run('reverse-all-bytes',['-r','-p'],allbytes.hex().encode(),allbytes)
    for cols in [1,2,3,7,16,31,256]:
        for group in [0,1,2,3,8,256]:
            for upper in [False,True]:
                args=['-c',str(cols),'-g',str(group)]+(['-u'] if upper else [])
                run(f'grid-{cols}-{group}-{upper}',args,allbytes,model(allbytes,cols,group,upper),native_only=not(cols==3 and group==2 and upper))
    for cols in [0,1,2,3,30,256,2147483647]:
        for size in [0,1,29,30,31,256]:
            data=allbytes[:size]
            run(f'plain-{cols}-{size}',['-p',f'-c{cols}'],data,model(data,plain=True,cols=cols),native_only=not(cols==0 and size in [0,256]))
    run('uppercase-decimal-offset',['-u','-d','-o','171'],allbytes,model(allbytes,upper=True,decimal=True,offset=171))
    run('large-offset',['-o4294967295'],allbytes,model(allbytes,offset=4294967295),native_only=True)
    for args in [['-c3','-p'],['-p','-c3'],['-c5','-cols','3','-plain'],['-ps','-cols','3'],['-postscript','-c3']]:
        run('option-order-'+str(len(rows)),args,b'abcdefg',model(b'abcdefg',plain=True,cols=3),native_only=True)
    for key in ['c','o','l']:
        data=allbytes[:32]
        expected=model(data,cols=10) if key=='c' else model(data,offset=10) if key=='o' else model(data[:10])
        run('leading-zero-decimal-'+key,['-'+key+'010'],data,expected,difference=True,native_only=True)
    run('normal-zero-columns',['-c0'],allbytes,model(allbytes),native_only=True)
    for count in [0,1,15,16,17,255,256,257,65535,65536,65537]:
        data=allbytes*257
        run(f'limit-{count}',['-l',str(count)],data,model(data[:count]),native_only=count not in [0,17])
    for path,data in [('input',allbytes),('link',allbytes),('space ü',b'\x00\xff\n'),('./-',b'dash')]:
        run('file-'+str(len(rows)),[path],expected=model(data),native_only=path not in ['input','link'])
    run('stdin-marker',['-'],b'input',model(b'input'),native_only=True)
    run('end-options',['--','./-'],expected=model(b'dash'),native_only=True)
    run('missing',['missing'],status=2)
    run('directory',['folder'],status=2)
    for args in [['-c257'],['-c-1'],['-c4294967296'],['-c0x10'],['-c'],['-lno'],['-g257'],['-z'],['-r'],['-r','-p','-l2'],['input','out'],['input','-p']]:
        run('rejected-'+str(len(rows)),args,status=1,difference=True,native_only=args!=['-r'],reference=args!=['input','out'])
    for data in [b'61?62',b'616',b'0x41',b'zzabzzcd',b'a\x00b',b'\xff61']:
        clean=bytearray();pending=None
        for b in data:
            if b in b' \t\n\r\v\f':continue
            if chr(b) not in '0123456789abcdefABCDEF':break
            n=int(chr(b),16)
            if pending is None:pending=n
            else:clean.append(16*pending+n);pending=None
        run('strict-invalid-'+str(len(rows)),['-r','-p'],data,bytes(clean),1,difference=True,native_only=data!=b'61?62')
    for data in [b'',b' \t\n\r\v\f',b'6 1\n6\t2\r6\v3\f0A',b'ABCDEF',b'\t00 FF 7f 80\n']:
        run('reverse-whitespace-'+str(len(rows)),['-r','-p'],data,bytes.fromhex(bytes(b for b in data if b not in b' \t\n\r\v\f').decode()),difference=b'\v' in data or b'\f' in data,native_only=data!=b'6 1\n6\t2\r6\v3\f0A')
    rng=random.Random(522)
    for size in [15,16,17,65535,65536,65537,1048576]:
        data=rng.randbytes(size)
        run(f'chunk-normal-{size}',data=data,expected=model(data),native_only=True)
        run(f'chunk-plain-{size}',['-p'],data,model(data,plain=True,cols=30),native_only=True)
        run(f'chunk-reverse-{size}',['-r','-p'],data.hex().encode(),data,native_only=True)
    run('utf8-locale',data=allbytes,expected=model(allbytes),locale='C.UTF-8',native_only=True)
    for args in [['--help'],['-h'],['-version']]:
        run('info-'+str(len(rows)),args,expected=None,difference=True,native_only=args!=['--help'])
    for args,data in [([],b'a'),(['-p'],b'a'),(['-r','-p'],b'61'),(['--help'],b'')]:
        with open('/dev/full','wb',buffering=0) as out:run('full-'+str(len(rows)),args,data,status=3,output=out,difference=args==['--help'],native_only=args==['--help'])
    reader,writer=os.pipe();os.close(reader)
    with os.fdopen(writer,'wb',buffering=0) as out:run('broken-pipe',data=b'abc',status=3,output=out)
    if not opt.valgrind:
        for count in [0,3]:
            child=subprocess.Popen([str(BINARY),'xxd','-l',str(count)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'LC_ALL':'C'})
            try:
                if count:child.stdin.write(b'abc');child.stdin.flush()
                child.wait(timeout=5);assert child.returncode==0 and child.stdout.read()==model(b'abc'[:count]) and not child.stderr.read()
            finally:child.stdin.close();child.stdout.close();child.stderr.close()
            rows.append({'case':f'live-input-limit-{count}','passed':True})
r={'profile':'selected hex display and strict plain reverse','mode':MODE,'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),
   'oracle':{'path':str(ORACLE),'version':version,'sha256':hashlib.sha256(ORACLE.read_bytes()).hexdigest()},'passed':len(rows),'failed':0,'cases':rows,'elapsed_seconds':round(time.monotonic()-started,3),
   'limits':['GNU command gap; Vim xxd direct oracle','strict malformed-input, help and pending-option differences explicit','addressed reverse, named output, seek and remaining union options pending','native runtime baseline and safe Rust hosting remain open']}
(ROOT/'evidence'/f'xxd-{MODE}.json').write_text(json.dumps(r,indent=2)+'\n');print(f'xxd {MODE}: {len(rows)} cases passed')
