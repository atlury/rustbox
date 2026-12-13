"""Initialize only private zero-filled regular files. Never accept a disk path."""
from pathlib import Path
from subprocess import run, PIPE
from tempfile import TemporaryDirectory
import fcntl,os,struct,sys

sfdisk=Path(sys.argv[1]).resolve()/'sfdisk'
trace=Path(sys.argv[2]).resolve()
header=b'label: dos\nlabel-id: 0x12345678\nunit: sectors\nsector-size: 512\n'
row=b'start=2048, size=2048, type=83, bootable\n'
script=header+row
def invoke(program,source,*args,ok=True):
    p=run([program,*args],input=source,stdout=PIPE,stderr=PIPE,timeout=10)
    assert p.returncode==int(not ok),(p.args,p.stderr,p.returncode)
    return p.stdout

with TemporaryDirectory() as tmp:
    os.chdir(tmp)
    name=Path('disk')
    oracle=Path('ref')
    blank=bytes(8<<20)
    data=script
    for extra in [b'',b'start=4096,size=4096,type=82\n',b'start=8192,size=2048,type=ef\n',b'start=10240,size=6144,type=c\n']:
        data+=extra
        name.write_bytes(blank)
        oracle.write_bytes(blank)
        invoke('sfdisk',data,'-q',oracle)
        invoke(sfdisk,data,'-nq',name)
        assert name.read_bytes()==blank
        invoke(sfdisk,data,'-q',name)
        result=name.read_bytes()
        ref=oracle.read_bytes()
        assert result==ref,(result[440:512].hex(),ref[440:512].hex())
        assert invoke('sfdisk',b'','-d',name)==invoke(sfdisk,b'','-d',name)
        invoke(sfdisk,data,name,ok=False)
        assert name.read_bytes()==result
    for index,kind in enumerate(['82','83','b','ef'],1):
        args=['--part-type',name,str(index)]
        expected=bytearray(name.read_bytes())
        expected[450+16*(index-1)]=int(kind,16)
        invoke('sfdisk',b'','--part-type',oracle,str(index),kind)
        invoke(sfdisk,b'',*args,kind)
        assert name.read_bytes()==oracle.read_bytes()==expected
        assert invoke(sfdisk,b'',*args)==invoke('sfdisk',b'',*args)
    for index,kind in [('0','83'),('5','83'),('1','5'),('2','ee'),('3','0')]:
        invoke(sfdisk,b'','--part-type',name,index,kind,ok=False)
        assert name.read_bytes()==expected
    name.write_bytes(blank)
    for bad in [b'',row,header,script+row,data+row,script.replace(b'dos',b'gpt'),script.replace(b'83',b'5'),
                script.replace(b'83',b'ee'),script.replace(b'size',b'start'),script.replace(b'bootable',b'bad'),
                script.replace(b'512',b'4096'),script.replace(b'2048',b'4294967295'),script+b'#'*8192]:
        invoke(sfdisk,bad,name,ok=False)
        assert name.read_bytes()==blank
    with name.open('rb') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        invoke(sfdisk,script,name,ok=False)
    for link in [os.link,os.symlink]:
        link(name,'alias')
        invoke(sfdisk,script,'alias',ok=False)
        os.unlink('alias')
    assert name.read_bytes()==blank
    name.write_bytes(blank[:-1]+b'!')
    invoke(sfdisk,script,name,ok=False)
    assert name.read_bytes()==blank[:-1]+b'!'
    name.write_bytes(blank[:-1])
    invoke(sfdisk,script,name,ok=False)
    assert name.read_bytes()==blank[:-1]
    name.write_bytes(blank)
    invoke(sfdisk,b'label: dos\n'+row,name)
    assert name.read_bytes()[446:462]==result[446:462]
    with trace.open('w') as out:
        for start in (0,1,3,4,7,8,31,32,4294967295):
            for size in (0,1,3,4,24,25,4294967295):
                name.write_bytes(bytes(32*512))
                data=header+b'start=4,size=4,type=83\n'+f'start={start},size={size},type=82\n'.encode()
                p=run([sfdisk,name],input=data,stdout=PIPE,stderr=PIPE,timeout=5)
                result=name.read_bytes()
                assert p.returncode in [0,1]
                if p.returncode:
                    assert not any(result)
                    print(start,size,'reject',file=out)
                else:
                    assert result[510:512]==b'\x55\xaa' and not any(result[512:])
                    assert struct.unpack_from('<II',result,454)==(4,4)
                    a,n=struct.unpack_from('<II',result,470)
                    print(start,size,a,a+n-1,n,file=out)
    print('4 whole images, dumps and dry runs, 4 type edits and reads, 27 unchanged refusals and generated ID path passed')
