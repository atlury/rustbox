#!/usr/bin/env python3
"""Independent XZ command and filesystem comparisons; retain every disagreement."""
import hashlib,json,os,random,stat,subprocess,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];B=ROOT/'.lake/build/bin/rboxv';G=Path('/usr/bin/xz');rows=[]
ENV={k:v for k,v in os.environ.items() if k not in ('XZ_DEFAULTS','XZ_OPT','POSIXLY_CORRECT')};ENV.update(LC_ALL='C',TZ='UTC')
sha=lambda b:hashlib.sha256(b).hexdigest();STAMP=1600000000
ALIASES={'xz':[],'unxz':['-d'],'xzcat':['-dc'],'lzma':['--format=lzma'],'unlzma':['--format=lzma','-d'],'lzcat':['--format=lzma','-dc']}
def call(cmd,args,p,data=b'',env=None):return subprocess.run(cmd+args,cwd=p,input=data,capture_output=True,timeout=120,env={**ENV,**(env or {})})
def packed(data,args=()):
 r=call([str(G)],['-c',*args],ROOT,data);assert r.returncode==0,r.stderr;return r.stdout
def content(b,rawflags=None):
 if rawflags is not None or b.startswith(b'\xfd7zXZ\0') or len(b)>=13 and b[0]<225:
  args=['-dc',*(rawflags or [])];r=call([str(G)],args,ROOT,b)
  if r.returncode==0:return dict(format='raw' if rawflags is not None else 'xz' if b.startswith(b'\xfd7zXZ\0') else 'lzma',bytes=len(r.stdout),sha256=sha(r.stdout))
 return dict(bytes=len(b),sha256=sha(b))
def snapshot(p):
 result={}
 for f in sorted(p.rglob('*')):
  s=f.lstat();name=str(f.relative_to(p))
  if f.is_symlink():result[name]=dict(link=os.readlink(f));continue
  if f.is_dir():result[name]=dict(directory=True);continue
  if not f.is_file():result[name]=dict(special=stat.S_IFMT(s.st_mode));continue
  result[name]=dict(content=content(f.read_bytes()),mode=stat.S_IMODE(s.st_mode),links=s.st_nlink,mtime='<current>' if abs(time.time()-s.st_mtime)<60 else s.st_mtime_ns)
 return result
DATA=b'XZ command line integration\n'*100;GOOD=packed(DATA);ALONE=packed(DATA,['--format=lzma']);SECOND=packed(b'second')
def raw(p):(p/'a').write_bytes(DATA)
def coded(p):(p/'a.xz').write_bytes(GOOD)
with tempfile.TemporaryDirectory(prefix='xz-cli-') as td:
 root=Path(td)
 def case(name,args,setup=lambda p:None,data=b'',applet='xz',env=None,rawflags=None,info=False):
  observations=[]
  for kind,cmd in [('rboxv',[str(B),applet]),('reference',[str(G),*ALIASES[applet]])]:
   p=root/(name+'-'+kind);p.mkdir();setup(p)
   for f in p.rglob('*'):
    if f.is_file() and not f.is_symlink():os.utime(f,(STAMP,STAMP))
   r=call(cmd,args,p,data,env)
   observations.append(dict(status=r.returncode,stdout=content(r.stdout,rawflags),stderr=r.stderr.decode(errors='replace'),files=snapshot(p)))
  a,b=observations;matched=a['status']==b['status'] if info else all(a[k]==b[k] for k in ('status','stdout','files'))
  rows.append(dict(name=name,args=args,applet=applet,matched=matched,information_status_only=info,rboxv=a,reference=b))
  print('MATCH' if matched else 'DIFF',name,flush=True)
 for name,data in [('empty',b''),('small',b'payload'),('binary',bytes(range(256))*40),('random',random.Random(522).randbytes(20000)),('large',b'xyz'*300000)]:
  case('encode-'+name,['-0c'],data=data)
  case('decode-'+name,['-dc'],data=packed(data))
  case('test-'+name,['-t'],data=packed(data))
 for level in range(10):
  case('xz-level-'+str(level),['-c','-'+str(level)],data=DATA)
  case('lzma-level-'+str(level),['-c','-'+str(level)],data=DATA,applet='lzma')
 for level in (0,6,9):case('extreme-'+str(level),['-c',f'-{level}e'],data=DATA)
 for applet in ALIASES:
  case('alias-'+applet,[],data=DATA if applet in ('xz','lzma') else ALONE if applet in ('unlzma','lzcat') else GOOD,applet=applet)
  case('help-'+applet,['--help'],applet=applet,info=True)
 for check in ('none','crc32','crc64','sha256'):
  case('check-'+check,['-c','--check='+check],data=DATA)
  case('test-check-'+check,['-t'],data=packed(DATA,['--check='+check]))
 for arch,offset in [('x86',17),('powerpc',68),('ia64',272),('arm',68),('armthumb',34),('sparc',68),('arm64',68),('riscv',34)]:
  flags=[f'--{arch}=start={offset}','--delta=dist=4','--lzma2=preset=0']
  case('filter-'+arch,['-c',*flags],data=bytes(range(256))*30)
  case('decode-filter-'+arch,['-dc'],data=packed(DATA,flags))
 for codec in ('lzma1','lzma2'):
  for properties in ('preset=0','dict=4KiB,lc=0,lp=0,pb=0','dict=12KiB,lc=2,lp=2,pb=4'):
   flags=['--format=raw',f'--{codec}={properties}']
   label=codec+'-'+properties.replace(',','-').replace('=','_')
   case('raw-encode-'+label,['-c',*flags],data=DATA,rawflags=flags)
   case('raw-decode-'+label,['-dc',*flags],data=packed(DATA,flags))
  flags=['--format=raw','--x86=start=17','--delta=dist=8',f'--{codec}=preset=0']
  case('raw-chain-'+codec,['-c',*flags],data=DATA,rawflags=flags)
  case('raw-chain-decode-'+codec,['-dc',*flags],data=packed(DATA,flags))
 for prop in ('preset=0','dict=12KiB,lc=2,lp=2,pb=4'):
  case('lzma-prop-'+prop,['-c','--lzma1='+prop],data=DATA,applet='lzma')
 for block in (1,64,1000):case('block-'+str(block),['-0c','--block-size='+str(block)],data=DATA)
 for flags in ([],['-k'],['-f'],['-c'],['-q'],['-v']):case('file-'+('-'.join(flags) or 'plain'),[*flags,'a'],raw)
 for flags in ([],['-k'],['-f'],['-c'],['-t'],['-q'],['-v'],['--single-stream']):case('extract-'+('-'.join(flags) or 'plain'),['-d',*flags,'a.xz'],coded)
 for flags in ([],['-f']):case('existing-'+('-'.join(flags) or 'plain'),['-d',*flags,'a.xz'],lambda p:(raw(p),coded(p)))
 case('lzma-file', ['a'],raw,applet='lzma')
 case('lzma-extract',['a.lzma'],lambda p:(p/'a.lzma').write_bytes(ALONE),applet='unlzma')
 for suffix in ('.xz','.txz','.lzma','.tlz','.lz','.custom','plain'):
  case('suffix-'+suffix,['-d','-S.custom','a'+suffix],lambda p,s=suffix:(p/('a'+s)).write_bytes(GOOD))
 for flags in ([],['-f'],['-q'],['-Q']):case('already-'+('-'.join(flags) or 'plain'),[*flags,'a.xz'],coded)
 for flags in ([],['-k'],['-f'],['-c'],['-t']):
  case('symlink-'+('-'.join(flags) or 'plain'),[*flags,'link'],lambda p:(raw(p),(p/'link').symlink_to('a')))
  case('hardlink-'+('-'.join(flags) or 'plain'),[*flags,'a'],lambda p:(raw(p),os.link(p/'a',p/'other')))
  case('setid-'+('-'.join(flags) or 'plain'),[*flags,'a'],lambda p:(raw(p),(p/'a').chmod(0o6755)))
 case('directory',['dir'],lambda p:(p/'dir').mkdir())
 case('missing',['absent'])
 case('continue-error',['absent','a'],raw)
 case('concat',['-dc'],data=GOOD+bytes(8)+SECOND+bytes(4))
 for flags in (['-dc'],['-dc','--single-stream'],['-t'],['-t','--single-stream']):
  case('trailing-'+'-'.join(flags),flags,data=GOOD+b'garbage')
  case('lzma-trailing-'+'-'.join(flags),flags,data=ALONE+b'garbage',applet='lzma')
 for name,data in [('empty',b''),('plain',DATA),('truncated',GOOD[:-5]),('header',bytes([GOOD[0]^1])+GOOD[1:]),('check',GOOD[:-24]+bytes([GOOD[-24]^1])+GOOD[-23:])]:
  case('bad-'+name,['-dc'],data=data)
  case('bad-force-'+name,['-dcf'],data=data)
 case('ignore-check',['-dc','--ignore-check'],data=GOOD[:-24]+bytes([GOOD[-24]^1])+GOOD[-23:])
 for fmt in ('auto','xz','lzma'):case('force-format-'+fmt,['-dcf','-F'+fmt],data=DATA)
 for args in (['-l'],['--robot','-l'],['--robot','-lv']):
  case('listing-'+'-'.join(args),[*args,'a.xz'],coded)
  case('listing-concat-'+'-'.join(args),[*args,'a.xz'],lambda p:(p/'a.xz').write_bytes(GOOD+bytes(4)+SECOND))
  case('listing-multi-'+'-'.join(args),[*args,'a.xz','b.xz'],lambda p:(coded(p),(p/'b.xz').write_bytes(SECOND)))
 case('listing-stdin',['-l'],data=GOOD)
 for nul in (False,True):
  delim=b'\0' if nul else b'\n';flag='--files0' if nul else '--files'
  case('file-list-'+str(nul),['-k',flag+'=list'],lambda p:(raw(p),(p/'list').write_bytes(b'a'+delim)))
  case('stdin-list-'+str(nul),['-k',flag],raw,data=b'a'+delim)
  case('literal-dash-list-'+str(nul),['-k',flag+'=list'],lambda p:((p/'-').write_bytes(DATA),(p/'list').write_bytes(b'-'+delim)))
  case('unterminated-list-'+str(nul),['-k',flag+'=list'],lambda p:(raw(p),(p/'list').write_bytes(b'a')))
 case('newline-list-nul',['-k','--files=list'],lambda p:(raw(p),(p/'list').write_bytes(b'a\0hidden\n')))
 case('raw-file-needs-suffix',['-Fraw','a'],raw)
 for env in ({'XZ_DEFAULTS':'-0 -k'},{'XZ_OPT':'-0','XZ_DEFAULTS':'-6'},{'XZ_OPT':'--format=raw'}):
  case('env-'+str(len(rows)),['-c']+(['--lzma2'] if 'raw' in env.get('XZ_OPT','') else []),data=DATA,env=env,rawflags=['--format=raw','--lzma2'] if 'raw' in env.get('XZ_OPT','') else None)
 case('ignored-env-file',['-c'],data=DATA,env={'XZ_OPT':'filename'})
 for args in (['--wat'],['-Fwat'],['-S'],['-S/'],['-Fraw','-c'],['--x86','-c'],['--x86=start=1','--arm=start=1','--lzma2'],['--lzma2=lc=4,lp=1'],['--lzma2=dict=1'],['--lzma1','-c'],['-T1','-c'],['-c','--x86','--lzma2','-0']):
  case('option-'+str(len(rows)),args,data=DATA,rawflags=['--format=raw','--lzma2'] if args==['-Fraw','-c'] else None)
report=dict(count=len(rows),matched=sum(r['matched'] for r in rows),differences=[r['name'] for r in rows if not r['matched']],cases=rows,binary_sha256=sha(B.read_bytes()),oracle_sha256=sha(G.read_bytes()),script_sha256=sha(Path(__file__).read_bytes()))
(ROOT/'logs/xz-cli-matrix.json').write_text(json.dumps(report,indent=2)+'\n')
print(report['count'],report['matched'],report['differences'],flush=True)
