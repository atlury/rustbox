"""External oracle fixtures for XZ filters, threaded frames and Zstandard dictionaries."""
from pathlib import Path
from check import reference, formats, payload
import subprocess as sp, tempfile, sys

branches = (b"\xe8\x14\x00\x00\x00\xe9\xf6\xff\xff\xff\x90\x90\x35\x00\x00\x94"*20001)+b"tail!"
large = payload * 151
prefix = (bytes(range(256))*9+b"ingress\x00")*11
records = [b"configure sysroot %06d %08x libarchive\n"%(i,i**3) for i in range(1500)]
sample = prefix[-512:] + b"".join(records[:900]) + payload*12
dicts = ("trained","rawdict")

def prepare(dest):
    dest=dest.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(100):
            Path(tmp,str(i)).write_bytes(b"".join(records[i::100]))
        sp.run(["zstd","--train","-q","-f","--dictID=424242","--maxdict=4096",*[str(i) for i in range(100)],
                "-o",dest/"trained"],cwd=tmp,check=True)
    (dest/"rawdict").write_bytes(prefix)
    for d in dicts:
        (dest/(d+".zst")).write_bytes(reference("zstd",sample,"-D",str(dest/d)))

def exercise(run, fixtures, out):
    for f in ("x86","arm64"):
        data=run("xz","-c","--"+f,"--lzma2=dict=1MiB","--check=crc32",data=branches)
        assert data[13:16]==bytes([1,4 if f=="x86" else 10,0])
        (out/f).write_bytes(data)
        assert run("xzcat",data=data)==branches
    print("branch filters passed")
    for d in dicts:
        path=fixtures/d
        opts=["-D",path]
        ref=(fixtures/(d+".zst")).read_bytes()
        assert run("zstd","-dc",*opts,data=ref)==sample
        data=run("zstd","-c",*opts,data=sample)
        assert data[4]&4
        (out/d).write_bytes(data)
        assert run("zstd","-dc",*opts,data=data)==sample
        if d=="trained":
            run("zstd","-t",data=data,fail=True)
        print(d,"passed")
    for lvl in (3,19):
        for flag in ("--check","--no-check"):
            data=run("zstd","-c","-"+str(lvl),flag,data=payload)
            assert bool(data[4]&4)==(flag=="--check")
            (out/(flag+str(lvl))).write_bytes(data)
            assert run("zstdcat",data=data)==payload
            if flag=="--check":
                run("zstd","-t",data=data[:-1]+bytes([data[-1]^1]),fail=True)
    print("frame checksums passed")
    for fmt in formats:
        data=run(fmt,"-T2","-1c",data=large)
        (out/(fmt+".threads")).write_bytes(data)
        assert run(fmt,"-dc",data=data)==large
        print(fmt,"parallel frames passed")
    run("xz","-T9","-c",data=payload,fail=True)
    assert run("zstdcat",data=run("zstd","--threads=0","-c",data=b""))==b""

def verify(fixtures,dirs):
    expected=[(f,"xz",branches,[]) for f in ("arm64","x86")]
    expected += [(d,"zstd",sample,["-D",str(fixtures/d)]) for d in dicts]
    expected += [(f+".threads",f,large,[]) for f in formats]
    expected += [(flag+str(lvl),"zstd",payload,[]) for lvl in (3,19) for flag in ("--check","--no-check")]
    for name,fmt,data,opts in expected:
        outputs=[(d/name).read_bytes() for d in dirs]
        assert len(set(outputs))==1 and all(reference(fmt,b,"-d",*opts)==data for b in outputs),name
    print(len(expected),"additional external decodes passed per installation")

if __name__=="__main__":
    if not __debug__: sys.exit("assertions required")
    if sys.argv[1]=="prepare": prepare(Path(sys.argv[2]))
    else: verify(Path(sys.argv[2]),list(map(Path,sys.argv[3:])))
