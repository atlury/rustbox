"""Generate a portable oracle with GNU findutils, then exercise a Linux installation.

python3 tests/locate.py --oracle /path/to/gnu/locate-dir >oracle.json
python3 tests/locate.py usr/bin oracle.json
"""
from pathlib import Path
import base64, json, os, subprocess as sp, sys, tempfile, secrets

def run(tool, *args):
    p = sp.run([tool,*args],capture_output=True,env=dict(LC_ALL="C"),timeout=10)
    return [p.returncode,base64.b64encode(p.stdout).decode()]

long = "s"*140
names = ["","/One.C","/a b","/sub","/sub/a.c","/sub/a\nb","/sub/"+long,
         "/sub/"+long+"/x","/sub/"+long+"/y","/z","/z-","/z/leaf"]
queries = [["/"],["-0","/"],["-ic",".C"],["-i","*.c"],["-b","sub"],
           ["-A","sub","a.c"],["-r",r".*\.c$"],["-l","2","/"],["no-such-file"],
           ["One","leaf"],["-c","missing"],["-b","a*"],["-b","*"],["-0","-b","?"]]

if sys.argv[1]=="--oracle":
    root = "/tmp/rustbox-"+secrets.token_hex(9)
    bindir = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory() as d:
        paths = sorted((root+n).encode()+b"\0" for n in names)
        data = sp.check_output([bindir/"frcode","-0"],input=b"".join(paths))
        db = Path(d)/"index"
        db.write_bytes(data)
        results = [run(bindir/"locate","-d",db,*q) for q in queries]
        print(json.dumps([root,base64.b64encode(data).decode(),results]))
    sys.exit()

bin = Path(sys.argv[1]).resolve()
root, oracle, results = json.loads(Path(sys.argv[2]).read_text())
base = Path(root)
assert base.parent==Path("/tmp") and base.name.startswith("rustbox-")
base.mkdir()
try:
    for n in names[1:]:
        p=Path(root+n)
        if any(m.startswith(n+"/") for m in names): p.mkdir()
        else: p.touch()
    with tempfile.TemporaryDirectory() as td:
        db=Path(td)/"index"
        db.write_bytes(base64.b64decode(oracle))
        for source in ("GNU","Rustbox"):
            if source=="Rustbox":
                db.unlink()
                sp.check_call([bin/"updatedb","--localpaths",base,"--output",db])
                assert db.read_bytes()==base64.b64decode(oracle)
                assert db.stat().st_mode&0o077==0
            for q,expected in zip(queries,results,strict=True):
                got=run(bin/"locate","-d",db,*q)
                assert got==expected,(source,q,got,expected)
        before=db.read_bytes()
        assert run(bin/"updatedb","-U",root+"/absent","-o",db)[0]==1
        assert db.read_bytes()==before
        (base/"One.C").unlink()
        assert run(bin/"locate","-e","-d",db,"One")==[1,""]
        sp.check_call([bin/"updatedb","-U",base,"-o",db,"--prunepaths",root+"/sub"])
        assert run(bin/"locate","-d",db,"sub")==[1,""]
        assert run(bin/"locate","-d",db,"One")==[1,""]
        for data in [b"not an index",before[:-1],before[:10]+b"\x80",before[:10]+b"\xffa\0",before[:10]+b"\x01foo\0"]:
            db.write_bytes(data)
            rc=run(bin/"locate","-d",db,"/")[0]
            assert rc==1 and sp.run([bin/"locate","-d",db,"/"],capture_output=True).stderr
        print("GNU LOCATE02 byte equality, 28 queries, update preservation, pruning and malformed-index checks passed")
finally:
    for n in reversed(names):
        path=Path(root+n)
        if path.is_dir():path.rmdir()
        else:path.unlink(missing_ok=True)
