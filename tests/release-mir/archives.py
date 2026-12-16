"""Release contracts for newc, USTAR, PAX and GNU archive records."""
from graph_group import certify
from values import declarations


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
    names = ("segments payload newc trailer octal unsigned signed checksum metadata decimal seconds pax sparse "
             "mapData mapLine readTar value holes regular splitPath record putOctal stamp ustar writeTar "
             "number gnu longName").split()
    return certify(arch, out, files, "archives", "Archives", "ArchiveConstants",
                   ("rustbox_cpio","rustbox_tar"), 42, names)
