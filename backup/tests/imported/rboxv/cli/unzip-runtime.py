#!/usr/bin/env python3
"""ZIP payload bounds, extraction effects, resource use and native observations."""
import hashlib,io,json,os,resource,signal,struct,subprocess,tempfile,zipfile
from pathlib import Path
from valgrind_baseline import inspect
ROOT=Path(__file__).resolve().parents[1];B=ROOT/'.lake/build/bin/rboxv';sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();rows=[];vg=[]
ENV={**os.environ,'TZ':'UTC','LC_ALL':'C','UNZIP':'','UNZIPOPT':''}
def archive(entries,method=0):
 f=io.BytesIO()
 with zipfile.ZipFile(f,'w',compression=method) as z:
  for name,data,mode in entries:
   i=zipfile.ZipInfo(name,(2020,2,3,4,5,6));i.external_attr=mode<<16;i.compress_type=method;z.writestr(i,data)
 return f.getvalue()
with tempfile.TemporaryDirectory(prefix='unzip-runtime-') as td:
 p=Path(td);(p/'out').mkdir()
 def run(name,args,status=0,**kw):
  rss=p/(name+'.rss');r=subprocess.run(['/usr/bin/time','-f','%M','-o',str(rss),str(B),'unzip']+args,cwd=p,capture_output=True,timeout=90,env=ENV,**kw)
  assert r.returncode==status,(name,r.returncode,r.stderr)
  rows.append(dict(name=name,args=args,status=r.returncode,stdout_sha256=hashlib.sha256(r.stdout).hexdigest(),stderr=r.stderr.decode('utf8','replace'),maximum_rss_kib=int(rss.read_text().splitlines()[-1])));return r
 good=archive([('a',b'payload',0o100640)]);(p/'good.zip').write_bytes(good)
 corrupt=bytearray(good);corrupt[corrupt.find(b'payload')]=88;(p/'bad.zip').write_bytes(corrupt)
 (p/'out'/'a').write_bytes(b'original');run('crc-preserves-old',['-qqo','bad.zip','-d','out'],2);assert (p/'out'/'a').read_bytes()==b'original'
 run('crc-stdout-rejected',['-p','bad.zip'],2);assert rows[-1]['stdout_sha256']==hashlib.sha256(b'').hexdigest()
 for name,offset,value,size in [('local-method',8,8,2),('local-crc',14,1,4),('local-name-length',26,65535,2),('local-version',4,99,2)]:
  data=bytearray(good);data[offset:offset+size]=value.to_bytes(size,'little');(p/'bad.zip').write_bytes(data);run(name,['-qqt','bad.zip'],2)
 cd=good.find(b'PK\x01\x02');end=good.find(b'PK\x05\x06')
 for name,offset,value,size in [('encrypted',cd+8,1,2),('unsupported-method',cd+10,12,2),('zip64-missing-extra',cd+24,0xffffffff,4),('offset-overflow',cd+42,0xffffffff,4),('cd-size-overflow',end+12,0xfffffffe,4),('output-cap',cd+24,0x40000001,4)]:
  data=bytearray(good);data[offset:offset+size]=value.to_bytes(size,'little');(p/'bad.zip').write_bytes(data);run(name,['-qqt','bad.zip'],2)
 (p/'bad.zip').write_bytes(archive([('../escape',b'bad',0o100644)]));run('parent-component-rejected',['-qqo','bad.zip','-d','out'],2);assert not (p/'escape').exists()
 (p/'outside').mkdir();(p/'outside'/'guard').write_bytes(b'unchanged');(p/'out'/'pivot').symlink_to('../outside')
 (p/'path.zip').write_bytes(archive([('pivot/guard',b'changed',0o100644)]));run('symlink-parent-rejected',['-qqo','path.zip','-d','out'],2);assert (p/'outside'/'guard').read_bytes()==b'unchanged'
 (p/'out'/'pivot').unlink();(p/'path.zip').write_bytes(archive([('pivot',b'../outside',0o120777),('pivot/guard',b'changed',0o100644)]));run('deferred-link-cannot-escape',['-qqo','path.zip','-d','out'],2);assert (p/'outside'/'guard').read_bytes()==b'unchanged' and (p/'out'/'pivot'/'guard').read_bytes()==b'changed'
 (p/'full.zip').symlink_to('/dev/full');run('nonregular-input',['-qqt','full.zip'],2)
 body=b'x'*(16*1024*1024);(p/'large.zip').write_bytes(archive([('large',body,0o100644)],8));run('test-16m',['-qqt','large.zip']);run('extract-16m',['-qqo','large.zip','-d','out']);assert (p/'out'/'large').read_bytes()==body
 readfd,writefd=os.pipe();os.close(readfd)
 try:r=subprocess.run([str(B),'unzip','-p','large.zip'],cwd=p,stdout=writefd,stderr=subprocess.PIPE,timeout=90,env=ENV)
 finally:os.close(writefd)
 assert r.returncode==2;rows.append(dict(name='stdout-epipe',status=r.returncode,stderr=r.stderr.decode()))
 with open('/dev/full','wb') as f:r=subprocess.run([str(B),'unzip','-p','large.zip'],cwd=p,stdout=f,stderr=subprocess.PIPE,timeout=90,env=ENV)
 assert r.returncode==2;rows.append(dict(name='stdout-enospc',status=r.returncode,stderr=r.stderr.decode()))
 def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(1024,1024));signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
 (p/'out'/'large').unlink();run('partial-output-cleanup',['-qqo','large.zip','-d','out'],2,preexec_fn=limit);assert not (p/'out'/'large').exists()
 (p/'many.zip').write_bytes(archive([(str(i),b'x',0o100644) for i in range(1000)]))
 def fds():resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
 run('extract-1000-fd32',['-qqo','many.zip','-d','out'],preexec_fn=fds);assert all((p/'out'/str(i)).read_bytes()==b'x' for i in range(1000))
 for name,args in [('test',['-qqt','good.zip']),('extract',['-qqo','good.zip','-d','out'])]:
  log=ROOT/f'logs/unzip-{name}-valgrind.log';r=subprocess.run(['valgrind','--leak-check=full','--show-leak-kinds=all','--track-fds=yes','--error-exitcode=97','--log-file='+str(log),str(B),'unzip']+args,cwd=p,capture_output=True,timeout=90,env=ENV)
  assert r.returncode==97 and not r.stderr,(name,r.returncode,r.stderr);vg.append(dict(name=name,log=str(log.relative_to(ROOT)),sha256=sha(log),status=r.returncode,reports=inspect(log.read_text(),log)))
assert all(c.get('maximum_rss_kib',0)<768*1024 for c in rows)
r=dict(binary_sha256=sha(B),script_sha256=sha(__file__),count=len(rows),cases=rows,valgrind=vg,valgrind_is_clean=False);(ROOT/'logs/unzip-runtime.json').write_text(json.dumps(r,indent=2)+'\n');print(len(rows),'runtime checks; two non-clean Valgrind reports')
