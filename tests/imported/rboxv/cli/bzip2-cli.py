#!/usr/bin/env python3
"""Upstream bzip2 command and filesystem comparisons; compression compared semantically."""
import bz2,copy,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];B=ROOT/'.lake/build/bin/rboxv';G=Path('/usr/bin/bzip2');sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();rows=[];cases=[]
def add(name,args,data=b'',files=None,applet='bzip2',env=None,setup=None):cases.append(dict(name=name,args=args,data=data,files=files or {},applet=applet,env=env or {},setup=setup))
payload=b'hello world\n'*100;z=bz2.compress(payload)
def normalized(data):
 if data.startswith(b'BZh'):
  try:return dict(format='bzip2',plain_sha256=hashlib.sha256(bz2.decompress(data)).hexdigest(),plain_bytes=len(bz2.decompress(data)),level=data[3]-48)
  except (OSError,EOFError,ValueError):pass
 return dict(format='bytes',sha256=hashlib.sha256(data).hexdigest(),bytes=len(data))
for level in range(1,10):
 for i,data in enumerate([b'',b'a',payload,bytes(range(256))*17]):add(f'compress-{level}-{i}',[f'-{level}','-c'],data)
for applet,args in [('bzip2',['-dc']),('bunzip2',['-c']),('bzcat',[])]:
 for name,data in [('single',z),('empty',bz2.compress(b'')),('concatenated',z+z),('trailing',z+b'junk')]:add(applet+'-'+name,args,data,applet=applet)
for args in [['-t'],['-dt'],['-td'],['-qt'],['--test'],['--decompress','--stdout'],['-sdc'],['-tc'],['-cdt']]:add('mode-'+','.join(args),args,z)
for args in [['-dcf'],['-df'],['-dtf']]:add('passthrough-'+','.join(args),args,b'not compressed\0raw')
for args in [['-0'],['-x'],['--unknown'],['--decomp'],['--stdout=1']]:add('bad-options-'+','.join(args),args)
for args in [[],['-k'],['-f'],['--best'],['--fast'],['-s'],['-s9'],['-9s'],['-c'],['--repetitive-fast'],['--repetitive-best']]:add('file-compress-'+','.join(args),args+['input'],files={'input':payload})
for args in [[],['-k'],['-c'],['-t'],['-s'],['--small']]:add('file-decompress-'+','.join(args),args+['input.bz2'],files={'input.bz2':z},applet='bunzip2')
for suf in ['.bz2','.bz','.tbz2','.tbz','.other']:
 add('suffix-'+suf,['-d','input'+suf],files={'input'+suf:z})
add('missing-suffix',['-d','input'],files={'input.bz2':z})
add('double-dash',['--','-input'],files={'-input':payload})
add('stdin-dash',['-c','-'],payload)
add('literal-dash',['--','-'],files={'-':payload})
add('option-after-file',['input','-k'],files={'input':payload})
add('posix-after-file',['input','-k'],files={'input':payload},env={'POSIXLY_CORRECT':'1'})
for args in [[],['-q'],['-f'],['-fk']]:add('overwrite-'+','.join(args),args+['input'],files={'input':payload,'input.bz2':b'old'})
for args in [[],['-c'],['-fc']]:add('already-compressed-'+','.join(args),args+['input.bz2'],files={'input.bz2':z})
add('two-stdout-files',['-c','a','b'],files={'a':b'one','b':b'two'})
add('two-input-files',['-k','a','b'],files={'a':b'one','b':b'two'})
add('missing-plus-good',['-c','missing','a'],files={'a':payload})
add('directory',['dir'],files={'dir/a':payload})
for args in [[],['-c'],['-f']]:
 add('symlink-'+','.join(args),args+['link'],files={'target':payload},setup='symlink')
 add('hardlink-'+','.join(args),args+['input'],files={'input':payload},setup='hardlink')
add('same-output-hardlink',['-f','input'],files={'input':payload},setup='same-output')
for kind,data in [('bad-crc',z[:10]+bytes([z[10]^1])+z[11:]),('truncated',z[:-5]),('bad-magic',b'not-bzip2'),('bad-level',b'BZh0'+z[4:])]:
 add(kind+'-stdout',['-dc'],data)
 add(kind+'-file',['-df','input.bz2'],files={'input.bz2':data,'input':b'old'})
for env,args in [({'BZIP2':'-1 -k'},[]),({'BZIP2':'-1','BZIP':'-2'},['-3']),({'BZIP2':'--bad'},[]),({'BZIP2':'-d'},['-z']),({'BZIP':'-c'},[])]:add('environment-'+str(env),args+['input'],files={'input':payload},env=env)
for args in [['--help'],['-h'],['--version'],['--license']]:add('info-'+','.join(args),args)
def run(c,ours):
 with tempfile.TemporaryDirectory(prefix='rboxv-bzip2-cli-') as td:
  root=Path(td)
  for name,data in c['files'].items():
   p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);p.chmod(0o640);os.utime(p,ns=(1600000000123456789,1600000000123456789))
  if c['setup']=='symlink':os.symlink('target',root/'link')
  if c['setup']=='hardlink':os.link(root/'input',root/'other')
  if c['setup']=='same-output':os.link(root/'input',root/'input.bz2')
  args=([str(B),c['applet']] if ours else [str(G)]+(['-d'] if c['applet']=='bunzip2' else ['-dc'] if c['applet']=='bzcat' else []))+c['args']
  env={k:v for k,v in os.environ.items() if k not in ['BZIP','BZIP2','POSIXLY_CORRECT']};env.update(LC_ALL='C',TZ='UTC');env.update(c['env'])
  r=subprocess.run(args,cwd=root,input=c['data'],capture_output=True,env=env,timeout=30)
  state={}
  for p in sorted(root.rglob('*')):
   n=str(p.relative_to(root))
   if p.is_symlink():state[n]=dict(symlink=os.readlink(p))
   elif p.is_file():
    st=p.stat();state[n]=dict(content=normalized(p.read_bytes()),mode=st.st_mode&0o777,mtime_ns=st.st_mtime_ns,links=st.st_nlink)
  return dict(status=r.returncode,stdout=normalized(r.stdout),stderr=r.stderr.decode(errors='backslashreplace').replace(td,'<TMP>'),files=state)
for c in cases:
 a=run(c,True);b=run(c,False);matched=all(a[k]==b[k] for k in ['status','stdout','files'])
 if c['name'] in {'info---help','info--h'}:matched=a['status']==b['status']==0 and bool(a['stdout']['bytes']) and bool(b['stderr'])
 elif c['name'].startswith('info-'):matched=a['status']==b['status']==0 and bool(a['stderr']) and bool(b['stderr'])
 rows.append(dict(name=c['name'],args=c['args'],applet=c['applet'],input_sha256=hashlib.sha256(c['data']).hexdigest(),rboxv=a,reference=b,matched=matched))
precision=[];other=[]
for c in rows:
 if c['matched']:continue
 a,b=copy.deepcopy(c['rboxv']),copy.deepcopy(c['reference'])
 for v in [a,b]:
  v.pop('stderr')
  for f in v['files'].values():
   if 'mtime_ns' in f:f['mtime_ns']//=1000000000
 (precision if a==b else other).append(c['name'])
assert len(precision)==32
assert set(other)=={'passthrough--dcf','passthrough--df','same-output-hardlink','bad-crc-file','truncated-file','bad-level-file'}
r=dict(timestamp_precision_only_differences=precision,other_differences=other,binary_sha256=sha(B),oracle_sha256=sha(G),script_sha256=sha(__file__),count=len(rows),matched=sum(x['matched'] for x in rows),differences=[x['name'] for x in rows if not x['matched']],cases=rows,compression_comparison='Decoded bytes and first stream block size; compressed bytes may differ',diagnostics_compared=False,information_text_compared=False)
(ROOT/'logs/bzip2-cli-matrix.json').write_text(json.dumps(r,indent=2)+'\n');print({k:v for k,v in r.items() if k!='cases'})
for x in rows:
 if not x['matched']:print(x['name'],json.dumps(x))
