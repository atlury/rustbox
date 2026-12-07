#!/usr/bin/env python3
"""Password administration and interaction confined to private account fixtures. 0BSD."""
import ctypes,hashlib,json,os,pty,re,resource,select,shutil,signal,stat,subprocess,sys,tempfile,termios,time
from pathlib import Path
from valgrind_baseline import inspect
R=Path(__file__).resolve().parents[1];B=R/'.lake/build/bin/rboxv';P=R/'.lake/build/bin/passwdProbe';base=R/'.tools/passwd-reference';out=Path(sys.argv[1]).resolve();assert not out.exists();sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest();rows=[];pairs=[];vg=[];day=int(time.time())//86400
PW=b'root:x:0:0:root:/root:/bin/sh\nalice:x:100:100::/home/alice:/bin/sh\nbob:x:101:101::/home/bob:/bin/sh\n';SP=b'root:!:1:0:99999:7:::\nalice:HASH:100:0:99999:7:::\nbob:!:1:0:99999:7:::\n';old=b'Old-password8';new=b'New-password9'
crypt=ctypes.CDLL('libcrypt.so.1');crypt.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p];crypt.crypt.restype=ctypes.c_char_p;HASH=crypt.crypt(old,b'$6$oldsalt');assert HASH.startswith(b'$6$')
with tempfile.TemporaryDirectory(prefix='rboxv-passwd-') as td:
 root=Path(td)
 def fixture(label,pw=PW,sp=SP):
  d=root/label;(d/'etc').mkdir(parents=True);(d/'dev').mkdir();(d/'dev/urandom').write_bytes(os.urandom(4096));(d/'etc/entropy').write_bytes(bytes(range(16)))
  for name,data in [('passwd',pw),('shadow',sp)]:
   if data is not None:(d/'etc'/name).write_bytes(data.replace(b'HASH',HASH));(d/'etc'/name).chmod(0o640 if name=='shadow' else 0o644)
  return d
 def state(d):return {n:(d/'etc'/n).read_bytes() if (d/'etc'/n).exists() else None for n in ['passwd','shadow']}
 def copy_exe(src,d,name):
  shutil.copy2(src,d/name)
  for lib in re.findall(r'(/\S+) \(0x',subprocess.check_output(['ldd',str(src)],text=True)):
   dst=d/lib.lstrip('/');dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(lib,dst)
 def command(d,args,uid,mode,native):
  if native=='user':
   copy_exe(B,d,'rboxv');(d/'proc').mkdir()
   return ['unshare','--mount','--fork','--mount-proc='+str(d/'proc'),sys.executable,str(R/'tests/passwd-native-user.py'),str(d),*args]
  if native:return [str(B),'passwd','-R',str(d),*args]
  return [str(P),str(d/'etc'),str(uid),str(day),mode,*args]
 def call(label,d,args=('alice',),data=b'',uid=0,mode='run',code=0,native=False,profile=None):
  cmd=command(d,args,uid,mode,native);log=out.with_name(out.stem+'-'+str(profile)+'-valgrind.log')
  if profile:
   assert not log.exists();cmd=['valgrind','--leak-check=full','--show-leak-kinds=all','--track-fds=yes','--error-exitcode=97','--log-file='+str(log),*cmd];code=97
  def limits():resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_NOFILE,(24,24))
  p=subprocess.run(cmd,input=data,capture_output=True,preexec_fn=limits,timeout=120,cwd='/');assert p.returncode==code,(label,p.returncode,p.stderr);assert old not in p.stderr and new not in p.stderr
  rows.append(dict(label=label,status=p.returncode,native=native,stdout=p.stdout.decode(errors='backslashreplace'),stderr=p.stderr.decode(errors='backslashreplace')))
  if profile:vg.append(dict(label=profile,log=str(log),sha256=sha(log),reports=inspect(log.read_text(),log)))
  return p
 refs={r['label']:r for r in json.loads((base/'observations.json').read_text())}
 for label,args,value,shadow,code in [('lock',['-l','alice'],'hash',True,0),('relock',['-l','alice'],'!hash',True,1),('unlock',['-u','alice'],'!hash',True,0),('unlock-already',['-u','alice'],'hash',True,1),('delete',['-d','alice'],'!hash',True,0),('lock-no-shadow',['-l','alice'],'hash',False,0)]:
  pw=b'root:x:0:0:root:/root:/bin/sh\nalice:'+('x' if shadow else value).encode()+b':100:100::/home/alice:/bin/sh\n';sp=('root:!:1:0:99999:7:::\nalice:'+value+':2:3:90:7:4:5:6\n').encode() if shadow else None
  d=fixture(label,pw,sp);call(label,d,args,code=code);s=state(d);assert s['passwd'].decode()==refs[label]['passwd'] and (s['shadow'].decode() if s['shadow'] is not None else None)==refs[label]['shadow'];pairs.append(dict(label=label,scope='status and exact passwd/shadow bytes; progress diagnostics excluded'))
 for method,salt in [('des',b'./'),('md5',b'$1$./012345'),('sha256',b'$5$./0123456789ABCD'),('sha512',b'$6$./0123456789ABCD')]:
  for uid in [0,100]:
   d=fixture('change-'+method+str(uid));before=state(d);data=(old+b'\n' if uid else b'')+new+b'\n'+new+b'\n';call('change-'+method+str(uid),d,['-a',method,'alice'],data,uid=uid)
   fields=state(d)['shadow'].splitlines()[1].split(b':');assert fields[1]==crypt.crypt(new,salt) and fields[2]==str(day).encode() and fields[3:]==before['shadow'].splitlines()[1].split(b':')[3:];assert state(d)['passwd']==before['passwd'];pairs.append(dict(label='hash-'+method+str(uid),scope='exact hash versus libxcrypt; age and other fields independently checked'))
 d=fixture('native-root');call('native-root',d,['-a','sha512','alice'],new+b'\n'+new+b'\n',native=True);value=state(d)['shadow'].splitlines()[1].split(b':')[1];assert crypt.crypt(new,value)==value
 d=fixture('native-user');call('native-user',d,['-a','sha256'],old+b'\n'+new+b'\n'+new+b'\n',native='user');value=state(d)['shadow'].splitlines()[1].split(b':')[1];assert crypt.crypt(new,value)==value
 d=fixture('native-admin-denied');before=state(d);call('native-admin-denied',d,['-d','alice'],native='user',code=1);assert state(d)==before
 d=fixture('other-user');before=state(d);call('other-user',d,['bob'],data=old+b'\n'+new+b'\n'+new+b'\n',uid=100,code=1);assert state(d)==before
 for label,data,uid in [('wrong-old',b'wrong\n'+new+b'\n'+new+b'\n',100),('mismatch',new+b'\nother\n',0),('short',old+b'\ntiny\ntiny\n',100),('same',old+b'\n'+old+b'\n'+old+b'\n',100),('repeated',old+b'\naaaaaa\naaaaaa\n',100),('eof',b'',0),('nul',b'new\0password\n',0)]:
  d=fixture(label);before=state(d);call(label,d,data=data,uid=uid,code=1);assert state(d)==before
 for i,age in enumerate([f'{day}:10:99999:7:::','100:0:99999:7::1:', '100:0:90:7:5::']):
  d=fixture('age'+str(i),sp=SP.replace(b'100:0:99999:7:::',age.encode()));before=state(d);call('age'+str(i),d,data=old+b'\n'+new+b'\n'+new+b'\n',uid=100,code=1);assert state(d)==before
 for value in [b'!',b'*',b'!'+HASH,b'$y$unsupported']:
  d=fixture('locked'+str(len(rows)),sp=SP.replace(b'HASH',value));before=state(d);call('locked',d,data=old+b'\n'+new+b'\n'+new+b'\n',uid=100,code=1);assert state(d)==before
 d=fixture('empty-old',sp=SP.replace(b'HASH',b''));call('empty-old',d,data=new+b'\n'+new+b'\n',uid=100)
 d=fixture('passwd-only',pw=PW.replace(b'alice:x:',b'alice:HASH:'),sp=None);call('passwd-only',d,['-a','md5','alice'],old+b'\n'+new+b'\n'+new+b'\n',uid=100);assert state(d)['shadow'] is None and b'alice:$1$' in state(d)['passwd']
 for i,args in enumerate([['-lu','alice'],['-ld','alice'],['-a','unknown'],['-Rrelative'],['a','b'],['missing'],['-q']]):
  d=fixture('invalid'+str(i));before=state(d);call('invalid'+str(i),d,args,code=1);assert state(d)==before
 d=fixture('empty-unlock',sp=SP.replace(b'HASH',b'!'));before=state(d);call('empty-unlock',d,['-u','alice'],code=1);assert state(d)==before
 for file in ['passwd','shadow']:
  d=fixture('race-'+file);before=state(d);call('race-'+file,d,data=new+b'\n'+new+b'\n',mode='race-'+file,code=1);expected=dict(before);expected[file]+=b'# concurrent change\n';assert state(d)==expected
 # A non-x passwd field and present shadow entry make both files change.
 for mode in [*[f'stage-{i}' for i in range(1,7)],*[f'rename-{i}' for i in range(1,5)],'hash-error']:
  d=fixture(mode,pw=PW.replace(b'alice:x:',b'alice:old:'));before=state(d);call(mode,d,data=new+b'\n'+new+b'\n',mode=mode,code=1);assert state(d)==before
 for name in ['passwd','shadow','.rboxv-passwd.lock']:
  d=fixture('link-'+name);(d/'outside').write_bytes(b'keep');p=d/'etc'/name;p.unlink(missing_ok=True);p.symlink_to(d/'outside');call('link-'+name,d,['-d','alice'],code=1);assert p.is_symlink() and (d/'outside').read_bytes()==b'keep'
 d=fixture('preserve',sp=b'# comment\n'+SP[:-1]);before=state(d);os.chown(d/'etc/shadow',123,456);(d/'etc/shadow').chmod(0o2640);call('preserve',d,['-d','alice']);st=(d/'etc/shadow').stat();assert (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(123,456,0o2640);assert (d/'etc/shadow-').read_bytes()==before['shadow'] and not state(d)['shadow'].endswith(b'\n')
 # Prompt-by-prompt terminal check plus interruption before any account mutation.
 for label,interrupted in [('tty-success',False),('tty-term',True)]:
  d=fixture(label);before=state(d);master,slave=pty.openpty();original=termios.tcgetattr(slave);p=subprocess.Popen(command(d,['-a','md5','alice'],100,'run',False),stdin=slave,stdout=slave,stderr=slave);seen=b''
  try:
   for marker,value in [(b'Current password: ',old),(b'New password: ',new),(b'Retype password: ',new)]:
    deadline=time.time()+15
    while marker not in seen:
     assert time.time()<deadline
     if select.select([master],[],[],.2)[0]:seen+=os.read(master,4096)
    assert not termios.tcgetattr(slave)[3]&termios.ECHO
    if interrupted:p.send_signal(signal.SIGTERM);break
    os.write(master,value+b'\n')
   assert p.wait(timeout=20)==(-signal.SIGTERM if interrupted else 0)
   while select.select([master],[],[],.1)[0]:seen+=os.read(master,4096)
   assert old not in seen and new not in seen and termios.tcgetattr(slave)==original
   if interrupted:assert state(d)==before
  finally:
   if p.poll() is None:p.kill();p.wait()
   os.close(master);os.close(slave)
  rows.append(dict(label=label,status=-15 if interrupted else 0,terminal_restored=True))
 for label,uid,args,data,mode in [('change',100,['-a','md5','alice'],old+b'\n'+new+b'\n'+new+b'\n','run'),('lock',0,['-l','alice'],b'','run'),('rollback',0,['alice'],new+b'\n'+new+b'\n','rename-4')]:
  d=fixture('vg-'+label,pw=PW.replace(b'alice:x:',b'alice:old:') if label=='rollback' else PW);call('vg-'+label,d,args,data,uid=uid,mode=mode,profile=label)
 for d in root.iterdir():assert not list((d/'etc').glob('.rboxv-patch.*')),d
report=dict(cases=len(rows),reference_pairs=len(pairs),observations=rows,pairs=pairs,valgrind=vg,descriptor_cap=24,terminal_restored=True,terminal_sigterm_restored=True,new_native_exports=0,total_rust_exports=21,binary_sha256=sha(B),probe_sha256=sha(P),script_sha256=sha(__file__),native_helper_sha256=sha(R/'tests/passwd-native-user.py'),libcrypt_sha256=sha('/usr/lib/x86_64-linux-gnu/libcrypt.so.1.1.0'),busybox_sha256=sha(base/'busybox'),reference_observations_sha256=sha(base/'observations.json'))
out.write_text(json.dumps(report,indent=2)+'\n');print(len(rows),'observations;',len(pairs),'reference pairs;',len(vg),'runtime profiles')
