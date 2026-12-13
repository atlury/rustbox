"""Exercise read-only table readers on private sparse files only."""
from pathlib import Path
from subprocess import run, PIPE
from tempfile import TemporaryDirectory
import hashlib
import os
import sys
import struct

root = Path(sys.argv[1]).resolve()
trace = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
n = 0
def invoke(exe, *args, data=b'', ok=True):
    global n
    n += 1
    p = run([exe, *args], input=data, stdout=PIPE, stderr=PIPE, timeout=15)
    assert (p.returncode == 0 if ok else p.returncode > 0), (exe, args, p)
    if not ok:
        assert not p.stdout, p
    return p.stdout

def check(image, content):
    name = Path(image)
    name.touch(mode=0o600)
    os.truncate(name, 64 << 20)
    invoke('sfdisk', '--quiet', image, data=content)
    digest = hashlib.sha256(name.read_bytes()).digest()
    ref = invoke('sfdisk', '-d', image)
    dump = invoke(root / 'sfdisk', '-d', image)
    assert ref == dump, (ref, dump)
    assert invoke('fdisk','-s',image) == invoke(root / 'fdisk','-s',image)
    for cmd in ['fdisk','sfdisk']:
        def rows(path):
            output = invoke(path, '-l', '-o', 'Device,Start,End,Sectors', image)
            return [x.split() for x in output.splitlines() if x.startswith(image.encode())]
        reference = rows(cmd)
        assert reference and reference == rows(root / cmd)
    for args in [['-p'], ['-o','value','-s','PTTYPE'], ['-p','-o','export']]:
        assert invoke('blkid','-c','/dev/null',*args,image) == invoke(root/'blkid',*args,image)
    for cmd in ['sfdisk','fdisk']:
        invoke(root / cmd, image, data=b'label: gpt\n', ok=False)
    assert hashlib.sha256(name.read_bytes()).digest() == digest

with TemporaryDirectory() as tmp:
    os.chdir(tmp)
    check('dos', b'label: dos\nstart=2048,size=8192,type=83\nstart=12288,size=16384,type=82\n')
    check('extended', b'label: dos\nstart=2048,size=8192,type=83,bootable\nstart=12288,size=65536,type=5\nstart=14336,size=16384,type=83\nstart=34816,size=8192,type=82\n')
    check('gpt', b'label: gpt\nstart=2048,size=8192,type=L,name="root fs",attrs="RequiredPartition LegacyBIOSBootable GUID:60,62"\nstart=12288,size=32768,type=S\n')
    for image,offset in [('dos',461), ('extended',12288*512+510), ('extended',32768*512+510), ('gpt',528), ('gpt',1025), ('gpt',-1000), ('gpt',-490)]:
        with open(image,'r+b') as f:
            pos=f.seek(offset, 2 if offset<0 else 0)
            prior=f.read(1)
            f.seek(pos)
            f.write(bytes([prior[0]^255]))
            f.flush()
            invoke(root / 'sfdisk','-d',image,ok=False)
            f.seek(pos)
            f.write(prior)
    print(n, 'commands passed for DOS, logical partitions and GPT, including refusal and preservation checks')
    # 32 sectors. The first entry occupies 4 through 7 inclusive.
    if trace:
        with trace.open('w') as out:
            for start in [0, 1, 3, 4, 7, 8, 31, 32, 0xffffffff]:
                for length in [0, 1, 3, 4, 24, 25, 0xffffffff]:
                    sector = bytearray(512)
                    sector[510:] = b'\x55\xaa'
                    for offset,lba,size in [(446,4,4),(462,start,length)]:
                        sector[offset+4] = 0x83
                        struct.pack_into('<II',sector,offset+8,lba,size)
                    Path('fixture').write_bytes(sector)
                    os.truncate('fixture', 32*512)
                    p = run([root/'fdisk','-l','-o','Start,End,Sectors','fixture'],
                            stdout=PIPE, stderr=PIPE, timeout=5)
                    assert p.returncode in [0,1]
                    if p.returncode:
                        assert not p.stdout
                        value = 'reject'
                    else:
                        lines = p.stdout.decode().splitlines()
                        assert lines[-3:-1] == ['Start End Sectors','4 7 4']
                        value = lines[-1]
                    print(start,length,value,file=out)
