"""Release contracts for newc, USTAR, PAX and GNU archive records."""
from pathlib import Path
import re
from abi import graph
from values import bodies, check_lean, declarations

here = Path(__file__).parent


def check(ok, context):
    if not ok:
        raise ValueError(("unexpected archive MIR", context))


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    def artifact(crate):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        return path

    common = tables[artifact("rustbox_primitive_core").stem]
    formats = tables[artifact("rustbox_tar").stem]
    for actual, tags in ((common["archive::Kind"], "File Directory Symlink HardLink Fifo Char Block"),
                         (formats["Format"], "Gnu Pax Ustar")):
        check(actual == [[t,str(i),"unit"] for i,t in enumerate(tags.split())], tags)
    check(common["archive::Entry"] ==
          [["named path link kind mode uid gid mtime size device ino links rdev"]], "archive entry")
    pending, hits = {}, {}
    for item in (here/"Archives.mir.in").read_text().strip().split("\n\n"):
        head, expected = item.split("\n",1)
        crate, name, sig = head.split(" ",2)
        pending[crate,sig] = name, expected
    constants = []
    for crate in ("rustbox_cpio","rustbox_tar"):
        path = artifact(crate)
        text = path.read_text()
        for key, body in re.findall(r"^const (\S*?::promoted\[\d+\]): [^\n]+ = \{\n(.*?)^\}", text, re.S|re.M):
            constants.append(crate+" "+key+" "+graph(body).replace("\n"," "))
        for pos, sig, body in bodies(text):
            if (crate,sig) in pending:
                name, expected = pending.pop((crate,sig))
                check(graph(body) == expected,sig)
                hits[path.name,text.count("\n",0,pos)+1,sig] = "archives", name
    check(len(constants) == 42 and constants == (here/"ArchiveConstants.in").read_text().splitlines(), "constants")
    names = ("segments payload newc trailer octal unsigned signed checksum metadata decimal seconds pax sparse "
             "mapData mapLine readTar value holes regular splitPath record putOctal stamp ustar writeTar "
             "number gnu longName").split()
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "coverage")
    dest = out/(arch+"-archives.lean")
    dest.write_text((here/"Archives.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"archive contracts")
    return hits
