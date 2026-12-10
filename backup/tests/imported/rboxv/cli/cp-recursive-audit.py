#!/usr/bin/env python3
"""Original 0BSD. Finite recursive stream copying and flag-order comparisons."""
import array,concurrent.futures,fcntl,hashlib,itertools,json,os,resource,socket,stat,subprocess,sys,tempfile,threading,time
from pathlib import Path
R=Path(__file__).resolve().parents[1]
sha=lambda p:hashlib.sha256(Path(p).read_bytes()).hexdigest()
T=1700000000000000000
PAYLOAD=b'owned FIFO payload\x00\xff\n'*37

def snapshot(root):
    entries=[];groups={}
    for parent,dirs,files in os.walk(root):
        for name in sorted(dirs+files):
            p=parent+b'/'+name;s=os.lstat(p);key=os.path.relpath(p,root).hex()
            data=Path(os.fsdecode(p)).read_bytes().hex() if stat.S_ISREG(s.st_mode) else os.readlink(p).replace(root,b"<ROOT>").hex() if stat.S_ISLNK(s.st_mode) else None
            attrs={os.fsencode(n).hex():os.getxattr(p,n,follow_symlinks=False).hex() for n in os.listxattr(p,follow_symlinks=False)} if stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode) else {}
            entries.append(dict(name=key,kind=stat.S_IFMT(s.st_mode),mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid,mtime=s.st_mtime_ns if T<=s.st_mtime_ns<T+100 else 'runtime',data=data,attrs=attrs))
            if not stat.S_ISDIR(s.st_mode):groups.setdefault((s.st_dev,s.st_ino),[]).append(key)
    return dict(entries=sorted(entries,key=lambda e:e['name']),links=sorted(sorted(v) for v in groups.values() if len(v)>1))

def fixture(root,case,raw):
    suffix=b'\xff' if raw else b'';src=root+b'/src'+suffix;dst=root+b'/dst'+suffix
    writers=[];handles=[]
    def fifo(p):os.mkfifo(p,0o640);writers.append(p)
    if case in ['tree','tree-existing','tree-links']:
        os.mkdir(src);fifo(src+b'/fifo');Path(os.fsdecode(src+b'/file')).write_bytes(b'regular\x00payload')
        os.mkdir(src+b'/sub');Path(os.fsdecode(src+b'/sub/file')).write_bytes(b'nested');os.symlink(b'file',src+b'/symbolic')
        if case=='tree-links':os.link(src+b'/file',src+b'/hardlink')
        if case=='tree-existing':os.mkdir(dst);Path(os.fsdecode(dst+b'/fifo')).write_bytes(b'OLD FIFO DESTINATION');Path(os.fsdecode(dst+b'/keep')).write_bytes(b'KEEP')
    elif case=='socket':
        h=socket.socket(socket.AF_UNIX);h.bind(src);handles.append(h)
    elif case=='null':os.symlink(b'/dev/null',src)
    elif case=='regular':Path(os.fsdecode(src)).write_bytes(b'regular source')
    else:
        fifo(src)
        if case=='link-source':os.rename(src,root+b'/fifo');writers[:]=[root+b'/fifo'];os.symlink(b'fifo',src)
        if case=='existing':Path(os.fsdecode(dst)).write_bytes(b'OLD DESTINATION')
        if case=='hard-dest':Path(os.fsdecode(dst)).write_bytes(b'OLD DESTINATION');os.link(dst,root+b'/alias')
        if case=='symlink-dest':Path(os.fsdecode(root+b'/target')).write_bytes(b'OLD TARGET');os.symlink(b'target',dst)
        if case=='dangling':os.symlink(b'missing',dst)
        if case=='cycle':os.symlink(os.path.basename(dst),dst)
        if case=='same':dst=src
    # Preload before assigning timestamps; the writer cannot race the copy's stat.
    queued=[]
    for path in writers:
        fd=os.open(path,os.O_RDWR|os.O_NONBLOCK);assert os.write(fd,PAYLOAD)==len(PAYLOAD);queued.append(fd)
    writers=queued
    for parent,dirs,files in os.walk(root):
        for name in dirs+files:os.utime(parent+b'/'+name,ns=(T+1,T+1),follow_symlinks=False)
    return [src,dst],writers,handles

def feed(fd,stop):
    try:
        while not stop.is_set():
            pending=array.array('i',[0]);fcntl.ioctl(fd,0x541B,pending,True) # Linux FIONREAD
            if pending[0]==0:return # Last writer closes only after the finite queue drains.
            stop.wait(.005)
    finally:os.close(fd)

def run(profile,binaries,ordinary=False,low_fds=False):
    case,flags,raw=profile;observed={};details={}
    for label,cmd in binaries.items():
        with tempfile.TemporaryDirectory(prefix='cp-recursive-') as td:
            root=os.fsencode(td);args,writers,handles=fixture(root,case,raw);stop=threading.Event()
            if ordinary:
                os.chown(root,65534,65534)
                for parent,dirs,files in os.walk(root):
                    for name in dirs+files:os.chown(parent+b'/'+name,65534,65534,follow_symlinks=False)
            def limits():
                if low_fds:resource.setrlimit(resource.RLIMIT_NOFILE,(24,24))
                if ordinary:os.setgroups([]);os.setgid(65534);os.setuid(65534)
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,len(writers))) as pool:
                futures=[pool.submit(feed,p,stop) for p in writers]
                try:p=subprocess.run(cmd+flags+args,input=b'y\n',capture_output=True,timeout=15,umask=0o022,preexec_fn=limits if ordinary or low_fds else None,env={'LC_ALL':'C','LEAN_NUM_THREADS':'1'})
                finally:
                    stop.set()
                    for f in futures:f.result(timeout=2)
                    for h in handles:h.close()
            observed[label]=dict(status=p.returncode,diagnostic=bool(p.stderr),prompts=p.stderr.count(b'? '),tree=snapshot(root));details[label]=p.stderr.decode(errors='backslashreplace')
    return dict(case=case,options=flags,raw=raw,observed=observed,diagnostics=details,match=observed['candidate']==observed['gnu'],baseline_match=observed['baseline']==observed['gnu'])

if __name__=='__main__':
    out=Path(sys.argv[1]).resolve();assert not out.exists()
    B=R/'.lake/build/bin/rboxv';G=R/'.tools/gnu-coreutils-9.11/build/src/cp';OLD=R/'logs/cp-recursive-baseline-rboxv'
    pins={str(p):sha(p) for p in [B,G,OLD,Path(__file__)]}
    binaries={'candidate':[os.fsencode(B),b'cp'],'gnu':[os.fsencode(G)],'baseline':[os.fsencode(OLD),b'cp']}
    cases=['fifo','existing','hard-dest','symlink-dest','dangling','cycle','same','link-source','socket','null','regular','tree','tree-existing','tree-links']
    flags=[['-R','--copy-contents'],['--copy-contents','-a'],['-a','--copy-contents'],['-RL','--copy-contents'],['-RH','--copy-contents'],['-R','--copy-contents','--attributes-only'],['-R','--copy-contents','-f'],['-R','--copy-contents','-n'],['-R','--copy-contents','-u'],['-R','--copy-contents','-b'],['-R','--copy-contents','--preserve=links'],['-R','--copy-contents','--no-preserve=mode'],['-R','--copy-contents','--remove-destination'],['--copy-contents'],['-P','--copy-contents'],['-Rl','--copy-contents'],['-Rs','--copy-contents'],['-R','--copy-contents','--reflink=always'],['-R','--copy-contents','--sparse=always'],['-Rx'],['--one-file-system','-R']]
    profiles=list(itertools.product(cases,flags,[False,True]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(lambda p:run(p,binaries),profiles))
    assert all(sha(p)==h for p,h in pins.items())
    d=dict(count=len(rows),matches=sum(r['match'] for r in rows),repairs=sum(r['match'] and not r['baseline_match'] for r in rows),regressions=sum(not r['match'] and r['baseline_match'] for r in rows),rows=rows,artifacts=pins)
    out.write_text(json.dumps(d,indent=2)+'\n');print({k:v for k,v in d.items() if k not in ['rows','artifacts']});assert d['matches']==d['count']
