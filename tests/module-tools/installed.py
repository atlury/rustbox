"""Linux on either target. Pass staged usr/bin, stdout feeds ModuleOrder.lean."""
import gzip, lzma, os, shutil, subprocess as sp, sys, tempfile
from pathlib import Path

if not __debug__:
    sys.exit("assertions required")
bin = Path(sys.argv[1]).resolve()
calls = 0

def run(*args, data=b"", status=0):
    global calls
    p = sp.run(args, input=data, capture_output=True, timeout=30,
               env=dict(PATH=str(bin), LC_ALL="C", TZ="UTC"))
    calls += 1
    assert p.returncode == status, (args, p.returncode, p.stderr)
    if status == 0:
        assert not p.stderr, (args, p.stderr)
    return p.stdout

def compare(cmd, *args, data=b""):
    ref = sp.run(args, input=data, capture_output=True, env=dict(PATH="/usr/bin:/bin", LC_ALL="C"))
    assert run(cmd, *args[1 + int(cmd in ("egrep", "fgrep")):], data=data, status=ref.returncode) == ref.stdout, args

def fixture(leaf, deps):
    # Data-only ELF objects. No module code or kernel operations.
    fields = f"name={leaf}\\0license=GPL\\0alias=test:{leaf}\\0depends={deps}"
    source = f'const char info[] __attribute__((section(".modinfo")))="{fields}";'
    out = tree/(leaf+".ko")
    sp.run(["cc","-x","c","-c","-o",out,"-"],input=source.encode(),check=True)
    return out

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for cmd, flag in (("egrep","-E"),("fgrep","-F")):
        for pat in ("a|b", "a.b", "^foo$", "a+", "missing"):
            compare(cmd,"grep",flag,"-n",pat,data=b"a.b\na|b\nfoo\nabc\n")
    for args in (("-T",),("-o","ab:c::","--","-ab","x y","-cQ","tail"),
                 ("-o","a","-l","alpha,bravo:","--","--bravo=O'Brien","-a"),
                 ("-s","tcsh","-o","a:","--","-a","a b"),("ab:", "-ab", "x"),
                 ("-o","ab:","--","arg","-b","v","--","-a")):
        compare("getopt","getopt",*args)
    assert run("gawk","BEGIN {print 6*7}")==b"42\n"
    run("ginstall","-m640","/dev/null","empty")
    assert Path("empty").stat().st_mode & 0o777 == 0o640
    assert run("lsmod").startswith(b"Module                  Size  Used by\n")
    tree=Path("lib/modules/6.12.0")
    tree.mkdir(parents=True)
    opts=("-a","-b",tmp,"6.12.0")
    dep=tree/"modules.dep"
    a=fixture("a","b,c")
    b=fixture("b","d")
    c=fixture("c","d")
    d=fixture("d","")
    for file, suffix, encode in ((b,"gz",gzip.compress),(c,"xz",lambda x:lzma.compress(x,preset=1)),
                                 (d,"zst",lambda x:run("zstd","-c",data=x))):
        packed=Path(str(file)+"."+suffix)
        packed.write_bytes(encode(file.read_bytes()))
        assert run("modinfo","-F","name",packed)==file.stem.encode()+b"\n"
        file.unlink()
    run("depmod",*opts)
    assert run("kmod","modinfo","-b",tmp,"-k","6.12.0","-F","name","c")==b"c\n"
    assert run("rustbox-kmod","modinfo","-0","-F","alias",a)==b"test:a\0"
    order=run("modprobe","--show-depends","-d",tmp,"-S","6.12.0","a")
    loaded=[Path(line.split(" ",1)[1]).name.split(".")[0] for line in order.decode().splitlines()]
    assert loaded in (["d","c","b","a"],["d","b","c","a"]),loaded
    tree_args = ("-d", tmp, "-S", "6.12.0")
    assert run("modprobe", "-R", *tree_args, "test:a") == b"a\n"
    assert run("modprobe", "-D", *tree_args, "test:a") == order
    aliases = tree/"modules.alias"
    generated = aliases.read_bytes()
    aliases.write_bytes(generated + b"""alias a b
alias device:[0-9]?* b
alias device:7* c
alias device:* b
alias pair b
alias pair d
alias broken b
alias broken missing
""")
    assert run("modprobe", "-R", *tree_args, "a") == b"a\n"
    assert run("modprobe", "--resolve-alias", *tree_args, "device:71") == b"b\nc\n"
    assert run("modprobe", "-R", *tree_args, "device:x") == b"b\n"
    plan = run("modprobe", "-D", *tree_args, "device:71")
    assert [Path(p.split()[1]).name for p in plan.decode().splitlines()] == ["d.ko.zst","b.ko.gz","c.ko.xz"]
    pair = run("modprobe", "-D", *tree_args, "pair", "key=1").decode().splitlines()
    assert [line.split("/")[-1] for line in pair] == ["d.ko.zst key=1", "b.ko.gz key=1"]
    assert not run("modprobe", "-R", "-r", *tree_args, "test:a", status=1)
    for key in ("broken", "unmatched"):
        assert not run("modprobe", "-D", *tree_args, key, status=1)
    aliases.write_bytes(generated)
    print("load",*loaded)
    for line in dep.read_text().splitlines():
        print(" ".join(x.split(".")[0] for x in line.split()))
    prior={f:f.read_bytes() for f in tree.glob("modules.*")}
    for bad in ("absent","a","b,c"):
        fixture("a",bad)
        if bad=="b,c": a.write_bytes(b"broken")
        run("depmod",*opts,status=1)
        assert all(p.read_bytes()==content for p,content in prior.items())
    assert not list(tree.glob("*.~*"))
    Path("root/dev").mkdir(parents=True)
    Path("root/first").write_bytes(b"early")
    run("mkinitramfs","-c","none","-o","early","root")
    Path("root/first").unlink()
    Path("root/main").write_bytes(b"root")
    os.link("root/main","root/other")
    os.symlink("other","root/sym")
    for fmt in ("gzip","xz","lz4","zstd"):
        run("mkinitramfs","-c",fmt,"-o","img","root")
        both=Path("early").read_bytes()+Path("img").read_bytes()
        assert run("lsinitramfs","-",data=both).splitlines()==[b"dev",b"first",b"dev",b"main",b"other",b"sym"]
        Path(fmt).mkdir()
        run("unmkinitramfs","-",fmt,data=both)
        assert Path(fmt,"first").read_bytes()==b"early"
        assert Path(fmt,"main").samefile(Path(fmt,"other"))
        assert Path(fmt,"sym").read_bytes()==b"root"
        run("lsinitramfs","-",data=both[:-9],status=1)
    run("mkinitramfs","--console","-o","boot","root")
    assert b"dev/console" in run("lsinitramfs","boot").splitlines()
    print(calls,"checks passed",file=sys.stderr)
