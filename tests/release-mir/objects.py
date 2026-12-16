"""Object editing, section accounting, disassembly and byte scanning."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))

    def require(crate, key, fields):
        table, = [v for k,v in tables.items() if k.startswith(crate+"-")]
        if table[key] != fields:
            raise ValueError(("unexpected object declaration", crate, key))

    require("rustbox_strings", "Options", [["named minimum radix filename data"]])
    require("rustbox_strings", "Scan", [["named opts name offset pending printing out"]])
    require("rustbox_core", "edit::Options", [["named remove only prefix alloc_prefix all debug binary"]])
    require("rustbox_objdump", "Arch", [["AArch64","0","unit"],["X86","1","tuple 0"]])
    require("rustbox_objdump", "Report",
            [["Relocations","0","unit"],["Sections","1","unit"],["File","2","unit"]])
    require("elf", "section::SectionHeader",
            [["named sh_name sh_type sh_flags sh_addr sh_offset sh_size sh_link sh_info sh_addralign sh_entsize"]])
    names = ("edit pathFlag pairs transform counts buffer row reportSize memberSize routeSize "
             "options feed offset sections printStrings address raw render disassemble report "
             "sectionFlag relocation dump").split()
    return certify(arch, out, files, "objects", "ObjectTools", "ObjectConstants",
                   ("rustbox_elfedit","rustbox_objdump","rustbox_size","rustbox_strings"), 13, names)
