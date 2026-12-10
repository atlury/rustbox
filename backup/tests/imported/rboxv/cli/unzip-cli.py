#!/usr/bin/env python3
"""Info-ZIP comparisons: member bytes, listing, metadata and selected CLI behavior."""
import hashlib,io,json,os,stat,struct,subprocess,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];B=ROOT/'.lake/build/bin/rboxv';G=Path('/usr/bin/unzip');ENV={**os.environ,'TZ':'UTC','LC_ALL':'C','UNZIP':'','UNZIPOPT':''};sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();rows=[]
def make(method=8,comment=True,descriptor=False,zip64=False,links=False,upper=False):
 class NonSeek(io.BytesIO):
  def seekable(self):return False
  def seek(self,*a):raise io.UnsupportedOperation()
 f=NonSeek() if descriptor else io.BytesIO()
 with zipfile.ZipFile(f,'w',compression=method) as z:
  if comment:z.comment=b'archive comment'
  entries=[('a.txt',b'hello\r\nworld\r\n'),('dir/',b''),('dir/b.bin',bytes(range(256))),('empty',b''),('LONG filename.txt',b'text\x1a')]
  if links:entries.append(('alias',b'a.txt'))
  for name,data in entries:
   i=zipfile.ZipInfo(name.upper() if upper else name,(2020,2,3,4,5,6));i.compress_type=method;i.external_attr=(0o120777 if name=='alias' else 0o40751 if name.endswith('/') else 0o100640)<<16;i.internal_attr=1 if name.endswith('.txt') else 0;i.comment=b'member comment' if name=='empty' else b''
   if zip64:
    with z.open(i,'w',force_zip64=True) as h:h.write(data)
   else:z.writestr(i,data)
 return f.getvalue()
def files(p,noTimes=False):
 result={}
 for f in sorted(p.rglob('*')):
  st=f.lstat();kind=stat.S_IFMT(st.st_mode);row=dict(kind=kind,mode=stat.S_IMODE(st.st_mode))
  if not noTimes and kind!=stat.S_IFLNK:row['time']=int(st.st_mtime)
  if kind==stat.S_IFREG:row['data']=sha(f)
  if kind==stat.S_IFLNK:row['target']=os.readlink(f)
  result[str(f.relative_to(p))]=row
 return result
def case(name,args,archive=None,observe=False,prepare=None,stdin=b'',env=None,statusOnly=False,noTimes=False):
 obs=[]
 for label,cmd in [('rboxv',[str(B),'unzip']),('infozip',[str(G)])]:
  with tempfile.TemporaryDirectory(prefix='unzip-cli-') as td:
   p=Path(td);(p/'out').mkdir();(p/'test.zip').write_bytes(make() if archive is None else archive)
   if prepare:prepare(p)
   r=subprocess.run(cmd+args,cwd=p,input=stdin,capture_output=True,env={**ENV,**(env or {})},timeout=30)
   row=dict(status=r.returncode,stdout=r.stdout.hex(),stderr=r.stderr.decode('utf8','backslashreplace').replace(td,'<TMP>'))
   if observe:row['files']=files(p/'out',noTimes)
   obs.append(row)
 keys=['status'] if statusOnly else ['status','stdout']+(['files'] if observe else [])
 matched=all(obs[0][k]==obs[1][k] for k in keys);rows.append(dict(name=name,args=args,comparison_fields=keys,matched=matched,rboxv=obs[0],infozip=obs[1]));print('MATCH' if matched else 'DIFFERENCE',name,flush=True)
for method in [0,8]:
 for flags in ['-p','-l','-ql','-qql','-v','-qv','-qqv','-Z1','-t','-qt','-qqt','-c','-qc','-z','-qz']:
  case(f'{method}-{flags}',[flags,'test.zip'],make(method))
 for flags in ['-qqo','-qqoj','-qqoa','-qqoaa','-qqob','-qqoLL','-qqoD','-qqoDD']:
  case(f'{method}-{flags}',[flags,'test.zip','-d','out'],make(method),observe=True,noTimes='D' in flags)
 for selected in [['a.txt'],['*.txt'],['dir/*'],['missing'],['a.txt','missing'],['*','-x','*.txt'],['a.txt','a.txt']]:
  case(f'{method}-selected-{selected}',['-p','test.zip']+selected,make(method))
for kind,archive in [('descriptor',make(descriptor=True)),('zip64',make(zip64=True)),('symlink',make(links=True)),('uppercase',make(upper=True))]:
 for flags in ['-p','-qqt','-Z1','-qqo']:
  case(kind+flags,[flags,'test.zip']+(['-d','out'] if flags=='-qqo' else []),archive,observe=flags=='-qqo')
case('casefold',['-pC','test.zip','A.TXT'])
case('extension',['-p','test','a.txt'])
case('env-options',['test.zip','a.txt'],env={'UNZIP':'-p'})
case('env-fallback',['test.zip','a.txt'],env={'UNZIPOPT':'-p'})
def old(p):
 for name in ['a.txt','empty']:(p/'out'/name).write_bytes(b'old');os.chmod(p/'out'/name,0o600);os.utime(p/'out'/name,(1500000000,1500000000))
def newer(p):old(p);os.utime(p/'out'/'a.txt',(1900000000,1900000000))
for flags in ['-qqn','-qqo','-qqu','-qqf','-qqun','-qquo','-qqfo']:
 for prep in [old,newer]:case(flags+prep.__name__,[flags,'test.zip','-d','out'],observe=True,prepare=prep,stdin=b'A\n')
for reply in [b'y\ny\n',b'n\nn\n',b'A\n',b'N\n',b'r\nrenamed\nn\n']:
 case('prompt-'+str(reply),['-qq','test.zip','-d','out'],observe=True,prepare=old,stdin=reply)
case('empty-archive',['-qqt','test.zip'],b'PK\x05\x06'+b'\0'*18)
for name,data in [('bad-magic',b'bad'),('truncated',make()[:-10]),('bad-crc',make().replace(b'hello',b'HELLO'))]:
 if name=='bad-crc':
  data=bytearray(make(0));off=data.find(b'hello');data[off]=ord('H');data=bytes(data)
 case(name,['-qqt','test.zip'],data)
for i,args in enumerate([[],['-v'],['--help'],['--unknown'],['-d'],['-p','absent.zip']]):case('options-'+str(i),args,statusOnly=True)
r=dict(binary_sha256=sha(B),oracle_sha256=sha(G),script_sha256=sha(__file__),count=len(rows),matched=sum(c['matched'] for c in rows),differences=[c['name'] for c in rows if not c['matched']],cases=rows)
(ROOT/'logs/unzip-cli-matrix.json').write_text(json.dumps(r,indent=2)+'\n');print(r['count'],r['matched'],r['differences'])
