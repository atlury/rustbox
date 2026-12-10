"""Original 0BSD. Shared actual install debug observations, preserving stdout order."""
import os,subprocess,tempfile
from pathlib import Path
from cp_data_cases import source,snapshot

def run(profile,binaries,base,ordinary=False,raw=False,injections=()):
 pattern,mode=profile;observed={};diagnostics={};traces={}
 for label,command in binaries.items():
  with tempfile.TemporaryDirectory(prefix='install-debug-',dir=base) as td:
   root=os.fsencode(td);uid=65534 if ordinary else os.geteuid()
   os.chmod(root,0o755);os.chown(root,uid,uid)
   s=b'src'+(b'\xff' if raw else b'');d=b'dst'+(b'\xfe' if raw else b'')
   source(root+b'/'+s,pattern);args=[b'--debug']
   if mode in ['existing','backup','compare-skip','compare-change']:
    source(root+b'/'+d,pattern if mode=='compare-skip' else 'dense')
    if mode=='compare-change':Path(os.fsdecode(root+b'/'+d)).write_bytes(b'OLD')
    os.chmod(root+b'/'+d,0o755 if mode=='compare-skip' else 0o600)
   if mode=='backup':args += [b'--backup=numbered']
   if mode.startswith('compare'):args += [b'-C']
   if mode=='preserve':args += [b'-p']
   if mode in ['strip','strip-fail']:
    Path(td,'strip').write_bytes(b'#!/bin/sh\nprintf "STRIP OUTPUT\\n"\n'+(b'exit 1\n' if mode=='strip-fail' else b':\n'))
    os.chmod(root+b'/strip',0o755);args += [b'-s',b'--strip-program=./strip']
   if mode=='missing-source':s=b'missing'
   if mode=='missing-parent':d=b'missing/'+d
   if mode=='directory':args += [b'-d',d]
   elif mode=='mixed':
    os.mkdir(root+b'/out');source(root+b'/empty','empty');source(root+b'/holes','hole-only')
    args += [s,b'empty',b'missing',b'holes',b'out']
   else:args += [s,d]
   for p in os.listdir(root):os.chown(root+b'/'+p,uid,uid)
   def enter():
    if ordinary:os.setgroups([]);os.setgid(uid);os.setuid(uid)
   with tempfile.TemporaryDirectory(prefix='install-debug-trace-',dir=base) as trace_dir:
    os.chmod(trace_dir,0o777);trace=Path(trace_dir)/'trace'
    prefix=[]
    if injections:
     prefix=['strace','-qq','-f','-yy','-e','trace=ioctl,copy_file_range,lseek,read,write,close','-o',str(trace)]
     for injection in injections:prefix+=['-e','inject='+injection]
    p=subprocess.run(prefix+command+args,cwd=root,capture_output=True,timeout=40,umask=0o022,preexec_fn=enter,
      env={'LC_ALL':'C','LEAN_NUM_THREADS':'1','PATH':'/usr/bin:/bin'})
    if injections:traces[label]=trace.read_text()
   # GNU uses argv[0] for directory-creation prefixes. Normalize only that label.
   stdout=p.stdout.replace(os.fsencode(command[0])+b': creating directory ',b'install: creating directory ')
   observed[label]=dict(status=p.returncode,stdout_hex=stdout.hex(),diagnostic=bool(p.stderr),tree=snapshot(root,False))
   diagnostics[label]=p.stderr.decode(errors='backslashreplace')
 return dict(pattern=pattern,mode=mode,ordinary=ordinary,raw=raw,injections=list(injections),observed=observed,diagnostics=diagnostics,traces=traces,
   match=observed['candidate']==observed['gnu'],baseline_match=observed.get('baseline')==observed['gnu'])
