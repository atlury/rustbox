"""Compare *only* private regular images. Never pass a live device to a writer."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os,sys,fcntl
from subprocess import run,PIPE
exe=Path(sys.argv[1]).resolve()/'wipefs'
heads=Path(sys.argv[2]).resolve()
trace=Path(sys.argv[3]).resolve() if len(sys.argv)>3 else None
observed=[]
ref='/usr/sbin/wipefs'
def call(program,*args,ok=True):
    p=run([program,*args],stdout=PIPE,stderr=PIPE,timeout=15)
    assert p.returncode==int(not ok),(p.args,p.returncode,p.stderr)
    return p.stdout

with TemporaryDirectory(dir='.') as work:
    os.chdir(work)
    target=Path("image")
    oracle=Path("other")
    for kind in ['ext2','ext3','ext4','swap']:
        source=(heads/(kind+'.head')).read_bytes().ljust(16<<20,b'\0')
        target.write_bytes(source)
        for args in [[],['-iO','OFFSET,LENGTH,TYPE,USAGE'],['-O','LABEL,UUID'],['-t',kind]]:
            expected=call(ref,*args,target)
            actual=call(exe,*args,target)
            assert expected and actual.split()==expected.split(),(kind,args,expected,actual)
        offset=source.index(b'SWAPSPACE2') if kind=='swap' else 0x438
        n=10 if kind=='swap' else 2
        assert b'would be erased' in call(exe,'-na',target)
        call(exe,'-o','0x123',target,ok=False)
        call(exe,'-ao',str(offset),target,ok=False)
        call(exe,'-at','notthis',target)
        with target.open('rb') as f:
            fcntl.flock(f,fcntl.LOCK_EX)
            call(exe,'-a',target,ok=False)
        os.symlink(target,'link')
        call(exe,'-a','link',ok=False)
        os.unlink('link')
        os.link(target,'hard')
        call(exe,'-a',target,ok=False)
        os.unlink('hard')
        assert target.read_bytes()==source
        expect=source[:offset]+bytes(n)+source[offset+n:]
        for opts in [['-a'],['-o',hex(offset)]]:
            target.write_bytes(source)
            oracle.write_bytes(source)
            call(ref,*opts,oracle)
            call(exe,*opts,target)
            result=target.read_bytes()
            assert result==oracle.read_bytes()==expect,kind
            # Both magic strings consist entirely of nonzero bytes.
            lo=next(i for i,(a,b) in enumerate(zip(source,result)) if a!=b)
            hi=lo
            while hi<len(result) and source[hi]!=result[hi] and result[hi]==0:
                hi+=1
            assert source[hi:]==result[hi:]
            observed.append(f"{kind} {len(result)} {lo} {hi}")
            assert call(exe,target)==b''
    both=bytearray((heads/'ext4.head').read_bytes().ljust(16<<20,b'\0'))
    swap=(heads/'swap.head').read_bytes()
    ambiguous=both.copy()
    ambiguous[1024:1032]=swap[1024:1032]
    ambiguous[4086:4096]=swap[4086:4096]
    target.write_bytes(ambiguous)
    call(exe,'-a',target,ok=False)
    assert target.read_bytes()==ambiguous
    # Repair ext4 metadata_csum after overlaying a swap header.
    crc=0xffffffff
    for c in ambiguous[1024:2044]:
        crc^=c
        for _ in range(8):
            crc=(crc>>1) ^ (0x82f63b78 if crc&1 else 0)
    ambiguous[2044:2048]=crc.to_bytes(4,'little')
    target.write_bytes(ambiguous)
    for program in [ref,exe]:
        assert set(call(program,'-iO','TYPE',target).split())=={b'ext4',b'swap'}
    call(exe,'-a',target,ok=False)
    assert target.read_bytes()==ambiguous
    both[450]=0x83
    both[454:458]=(2048).to_bytes(4,'little')
    both[458:462]=(4096).to_bytes(4,'little')
    both[510:512]=b'\x55\xaa'
    target.write_bytes(both)
    call(exe,'-a',target,ok=False)
    assert target.read_bytes()==both
    if trace:
        trace.write_text(chr(10).join(observed)+chr(10))
    print('17 listing comparisons, 8 full-image erasures and 31 preservation checks passed')
