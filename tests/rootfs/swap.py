"""Format only private regular-file fixtures. No swap state changes on this host."""
import fcntl
from pathlib import Path
import os
from subprocess import run, PIPE
import sys
from tempfile import TemporaryDirectory
import uuid

root=Path(sys.argv[1]).resolve()
trace=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None
reports=[]
with TemporaryDirectory(dir='.') as work:
    os.chdir(work)
    def make(*args, ok=True):
        result=run([root/'mkswap','-q',*args],stdout=PIPE,stderr=PIPE,timeout=15)
        assert result.returncode==int(not ok) and not result.stdout,(args,result)
    path=Path('area')
    for page in (4096,8192,16384,32768,65536):
        size=page*25+17
        path.write_bytes(bytes(size))
        make('-p',str(page),'-L','rustbox',path)
        data=path.read_bytes()
        version,last=[int.from_bytes(data[i:i+4],"little") for i in (1024,1028)]
        reports.append(f"{len(data)} {data.index(b'SWAPSPACE2')+10} {version} {last}")
        ident=uuid.UUID(bytes=data[1036:1052])
        assert ident.version==4
        other=Path('reference')
        other.write_bytes(bytes(size))
        run(['mkswap','-p',str(page),'-L','rustbox','-U',str(ident),other],
                stdout=PIPE,stderr=PIPE,check=True)
        assert other.read_bytes()==data,page
        for exe in ['blkid',root/'blkid']:
            tags=run([exe,'-p','-o','export',path],stdout=PIPE,check=True).stdout.decode().splitlines()
            assert set(['TYPE=swap','LABEL=rustbox','UUID='+str(ident)]).issubset(tags),tags
        make(path,ok=False)
        assert path.read_bytes()==data
    for offset in (0,1024,65536,1048575):
        data=bytearray(1<<20)
        data[offset]=1
        path.write_bytes(data)
        make(path,ok=False)
        assert path.read_bytes()==data
    for size in (0,40959):
        path.write_bytes(bytes(size))
        make('-p4096',path,ok=False)
        assert path.read_bytes()==bytes(size)
    data=bytes(1<<20)
    path.write_bytes(data)
    os.symlink(path,'sym')
    make('sym',ok=False)
    os.link(path,'hard')
    make(path,ok=False)
    os.unlink('hard')
    with path.open('rb') as locked:
        fcntl.flock(locked,fcntl.LOCK_EX)
        make(path,ok=False)
    make('-L','x'*16,path,ok=False)
    make('-p','6000',path,ok=False)
    assert path.read_bytes()==data
    table=Path('/proc/swaps')
    assert run([root/'swapon','-s'],stdout=PIPE,check=True).stdout==table.read_bytes()
    print('5 whole-image comparisons, 10 blkid reads, 16 unchanged inputs and swap table checked')
if trace:
    trace.write_text("\n".join(reports)+"\n")
