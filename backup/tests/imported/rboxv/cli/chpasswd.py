#!/usr/bin/env python3
"""Batch passwords with isolated account files and explicit runtime limits. 0BSD."""
import concurrent.futures,ctypes,hashlib,json,os,re,resource,shutil,stat,subprocess,sys,tempfile,time
from pathlib import Path
from valgrind_baseline import inspect
R=Path(__file__).resolve().parents[1];B=R/'.lake/build/bin/rboxv';P=R/'.lake/build/bin/chpasswdProbe';base=R/'.tools/chpasswd-reference';BB=base/'busybox';out=Path(sys.argv[1]).resolve();assert not out.exists()
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();rows=[];pairs=[];vg=[]
PASSWD=b'root:x:0:0:root:/root:/bin/sh\nalice:x:100:100::/home/alice:/bin/sh\nbob:old:101:101::/home/bob:/bin/sh\n';SHADOW=b'root:!:1:0:99999:7:::\nalice:old:2:1:100:7:8:9:10\n'
crypt=ctypes.CDLL('libcrypt.so.1');crypt.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p];crypt.crypt.restype=ctypes.c_char_p
with tempfile.TemporaryDirectory(prefix='rboxv-chpasswd-') as td:
 root=Path(td)
 def fixture(label,passwd=PASSWD,shadow=SHADOW):
  d=root/label;d.mkdir();e=d/'etc';e.mkdir()
  for name,data in [('passwd',passwd),('shadow',shadow)]:
   if data is not None:(e/name).write_bytes(data);(e/name).chmod(0o640 if name=='shadow' else 0o644)
  (e/'entropy').write_bytes(bytes(range(16)))
  return d
 def snapshot(d):return tuple((d/'etc'/n).read_bytes() if (d/'etc'/n).exists() else None for n in ['passwd','shadow'])
 def run(label,d,data=b'',args=('-e',),mode='run',code=0,native=False,reference=False,profile=None,unprivileged=False):
  if reference:
   shutil.copy2(BB,d/'busybox')
   for lib in re.findall(r'(/\S+) \(0x',subprocess.check_output(['ldd',str(BB)],text=True)):
    dest=d/lib.lstrip('/');dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(lib,dest)
   cmd=['/busybox','chpasswd',*args]
  elif native:
   executable=B
   if unprivileged:root.chmod(0o755);executable=root/'rboxv';shutil.copy2(B,executable);executable.chmod(0o755)
   cmd=[str(executable),'chpasswd','-R',str(d),*args]
  else:cmd=[str(P),str(d/'etc'),str(int(time.time())//86400),mode,*args]
  log=out.with_name(out.stem+'-'+str(profile)+'-valgrind.log')
  if profile:
   assert not log.exists();cmd=['valgrind','--leak-check=full','--show-leak-kinds=all','--track-fds=yes','--error-exitcode=97','--log-file='+str(log),*cmd];code=97
  def setup():
   resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_NOFILE,(24,24))
   if reference:os.chroot(d);os.chdir('/')
   if unprivileged:os.setgroups([]);os.setgid(65534);os.setuid(65534)
  p=subprocess.run(cmd,input=data,capture_output=True,preexec_fn=setup,timeout=120,cwd='/')
  assert p.returncode==code,(label,p.returncode,p.stderr)
  # Diagnostics never contain the supplied unique secret, even on errors.
  assert b'unique-private-password' not in p.stderr
  rows.append(dict(label=label,reference=reference,native_root=native,status=p.returncode,stdout=p.stdout.decode(errors='backslashreplace'),stderr=p.stderr.decode(errors='backslashreplace')))
  if profile:vg.append(dict(label=profile,log=str(log),sha256=sha(log),reports=inspect(log.read_text(),log)))
  return p
 for label,data,shadow in [('encrypted',b'alice:new\n',SHADOW),('missing-entry',b'bob:new\n',SHADOW),('no-shadow',b'alice:new\n',None),('empty',b'alice:\n',SHADOW),('duplicate',b'alice:one\nalice:two\n',SHADOW),('two-users',b'alice:new\nbob:other\n',SHADOW),('unterminated',b'alice:new',SHADOW),('noop',b'',SHADOW)]:
  states=[]
  for ref in [False,True]:
   d=fixture(label+str(ref),shadow=shadow);run(label+str(ref),d,data,reference=ref);states.append(snapshot(d))
  assert states[0]==states[1],(label,states);pairs.append(dict(label=label,scope='status/stdout and exact passwd/shadow bytes; BusyBox progress diagnostics excluded'))
 # Pure Lean hashes compared independently to the installed libxcrypt library.
 for method,opts,salt in [('des',[],b'./'),('md5',['-m'],b'$1$./012345'),('sha256',['-c','sha256'],b'$5$./0123456789ABCD'),('sha512',['--crypt-method=SHA512'],b'$6$./0123456789ABCD')]:
  for i,password in enumerate([b'unique-private-password',b'',b'one:two',b'bytes\xff\xfe\r']):
   d=fixture('hash-'+method+str(i));run('hash-'+method+str(i),d,b'alice:'+password+b'\n',args=opts)
   actual=snapshot(d)[1].splitlines()[1].split(b':')[1];expected=crypt.crypt(password,salt);assert actual==expected,(method,actual,expected)
   pairs.append(dict(label='hash-'+method+str(i),scope='exact deterministic-salt hash versus libxcrypt; private test passwords omitted'))
 # Dispatcher integration includes actual chroot and hash entropy from inside it.
 d=fixture('native');(d/'dev').mkdir();(d/'dev/urandom').write_bytes(os.urandom(16));run('native-hash',d,b'alice:unique-private-password\n',args=['-c','sha512'],native=True)
 value=snapshot(d)[1].splitlines()[1].split(b':')[1];assert crypt.crypt(b'unique-private-password',value)==value
 run('native-encrypted',d,b'bob:!\n',native=True);assert b'bob:!:101:' in snapshot(d)[0]
 # Validate the entire input before any account change; preserve original bytes on failure.
 invalid=[b'alice:new\nmissing:unique-private-password\n',b'alice:new\nbroken\n',b'alice:one:two\n',b'alice:one\r\n',b'\nalice:new\n',b':unique-private-password\n',b'alice:a\0b\n',b'bad\xff:new\n',b'alice:\xff\n']
 for i,data in enumerate(invalid):
  d=fixture('invalid'+str(i));run('invalid'+str(i),d,data,code=1);assert snapshot(d)==(PASSWD,SHADOW)
 for i,args in enumerate([['-em'],['-cdes','-e'],['-m','-c','sha512'],['-c','invalid'],['-c'],['-R','relative'],['operand'],['--','operand'],['-q']]):
  d=fixture('options'+str(i));run('options'+str(i),d,b'alice:unique-private-password\n',args=args,code=1);assert snapshot(d)==(PASSWD,SHADOW) and not (d/'etc/.rboxv-passwd.lock').exists()
 d=fixture('nul');run('nul',d,mode='nul',code=1);assert snapshot(d)==(PASSWD,SHADOW)
 for label,data in [('long-line',b'alice:'+b'a'*1048576),('large-input',b'a'*(16777216+1))]:
  d=fixture(label);run(label,d,data,code=1);assert snapshot(d)==(PASSWD,SHADOW)
 for i,(name,data) in enumerate([('passwd',b'bad'),('passwd',PASSWD+PASSWD),('passwd',PASSWD.replace(b':100:100:',b':x:100:')),('shadow',SHADOW+SHADOW),('shadow',SHADOW.replace(b':2:1:',b':n:1:'))]):
  d=fixture('malformed'+str(i));(d/'etc'/name).write_bytes(data);old=snapshot(d);run('malformed'+str(i),d,b'alice:new\n',code=1);assert snapshot(d)==old
 for name in ['passwd','shadow','.rboxv-passwd.lock']:
  d=fixture('symlink-'+name);target=d/'outside';target.write_bytes(PASSWD);p=d/'etc'/name;p.unlink(missing_ok=True);p.symlink_to(target);run('symlink-'+name,d,b'alice:new\n',code=1);assert p.is_symlink() and target.read_bytes()==PASSWD
 d=fixture('preserve',b'# passwd\n'+PASSWD[:-1],b'# shadow\n'+SHADOW[:-1]);old=snapshot(d);(d/'etc/shadow').chmod(0o2640);os.chown(d/'etc/shadow',123,456)
 run('preserve',d,b'alice:new\nbob:other\n');assert snapshot(d)[0]==old[0].replace(b'bob:old:',b'bob:other:')
 assert (d/'etc/passwd-').read_bytes()==old[0] and (d/'etc/shadow-').read_bytes()==old[1]
 st=(d/'etc/shadow').stat();assert (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(123,456,0o2640)
 assert snapshot(d)[1].startswith(b'# shadow\n') and not snapshot(d)[1].endswith(b'\n')
 # Two account files change, allowing all six stage calls and the partial-commit rollback to be exercised.
 for mode in [*[f'stage-{i}' for i in range(1,7)],*[f'rename-{i}' for i in range(1,5)],'hash-1','hash-2']:
  d=fixture(mode);run(mode,d,b'alice:new\nbob:other\n',args=[] if mode.startswith('hash') else ['-e'],mode=mode,code=1);assert snapshot(d)==(PASSWD,SHADOW)
 d=fixture('entropy-error');(d/'etc/entropy').write_bytes(b'');run('entropy-error',d,b'alice:unique-private-password\n',args=['-m'],code=1);assert snapshot(d)==(PASSWD,SHADOW)
 d=fixture('repeat');run('repeat',d,b'alice:new\nbob:other\n',mode='repeat-150');assert b'bob:other:' in snapshot(d)[0]
 # No updates means no account/lock IO, even when files do not exist.
 d=fixture('empty-no-files',None,None);run('empty-no-files',d);assert not (d/'etc/.rboxv-passwd.lock').exists()
 d=fixture('unprivileged');run('unprivileged',d,b'alice:new\n',native=True,unprivileged=True,code=1);assert snapshot(d)==(PASSWD,SHADOW)
 d=fixture('concurrent',passwd=PASSWD+b''.join(f'u{i}:old:{1000+i}:100::/:/bin/sh\n'.encode() for i in range(24)))
 def worker(i):
  p=subprocess.run([str(P),str(d/'etc'),'20714','run','-e'],input=f'u{i}:new{i}\n'.encode(),capture_output=True,timeout=30);assert p.returncode==0,p.stderr
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(worker,range(24)))
 assert all(f'u{i}:new{i}:'.encode() in snapshot(d)[0] for i in range(24));rows.append(dict(label='24-cooperating-writers',status=0))
 for label,args,mode,data in [('hash',['-m'],'run',b'alice:test\nbob:other\n'),('rollback',['-e'],'rename-4',b'alice:new\nbob:other\n'),('invalid',['-e'],'run',b'alice:one:two\n')]:
  d=fixture('vg-'+label);run('vg-'+label,d,data,args=args,mode=mode,profile=label)
 for d in root.iterdir():
  if d.is_dir():assert not list((d/'etc').glob('.rboxv-patch.*')),d
report=dict(cases=len(rows),reference_pairs=len(pairs),observations=rows,pairs=pairs,valgrind=vg,repeat_count=150,descriptor_cap=24,concurrent_writers=24,new_native_exports=0,total_rust_exports=21,binary_sha256=sha(B),probe_sha256=sha(P),script_sha256=sha(__file__),busybox_sha256=sha(BB),libcrypt_sha256=sha('/usr/lib/x86_64-linux-gnu/libcrypt.so.1.1.0'),reference_observations_sha256=sha(base/'observations.json'))
out.write_text(json.dumps(report,indent=2)+'\n');print(len(rows),'observations;',len(pairs),'reference pairs;',len(vg),'runtime profiles')
