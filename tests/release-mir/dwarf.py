"""DWARF queries, address arithmetic and readelf output."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    table, = [v for k,v in tables.items() if k.startswith("rustbox_readelf-")]
    for key, fields in (
            ("addr2line::Location","path line symbol start end"),
            ("dwarf_line::DwarfSections","line info abbrev str_tab line_str str_offsets"),
            ("dwarf_line::FormCtx","is_64 version addr_size str_tab line_str"),
            ("dwarf_line::FileEntry","dir name"), ("dwarf_line::LineRow","address file line end_sequence"),
            ("Options","dump header sections programs symbols dynsyms relocs dynamic notes")):
        if table[key] != [["named "+fields]]:
            raise ValueError(("unexpected DWARF declaration", key))
    if table["dwarf_line::Val"] != [["U64","0","tuple 0"],["Str","1","tuple 0"],
                                   ["StrIdx","2","tuple 0"],["Other","3","unit"]]:
        raise ValueError("unexpected DWARF value")
    core, = [v for k,v in tables.items() if k.startswith("rustbox_core-")]
    if (core["symbols::Sort"] != [["Name","0","unit"],["Numeric","1","unit"],["None","2","unit"]]
            or core["symbols::Symbol"] != [["named name version default_version address kind defined ordinal elf32"]]
            or core["symbols::Options"] != [["named sort dynamic defined_only undefined_only external_only"]]):
        raise ValueError("unexpected nm declaration")
    names = ("sections load lookup lines row functions addresses resolve query order uleb sleb initial "
             "form program advance units run inspect emit fmt charge sectionName indices symbol reloc "
             "dyn flags header dump nm listing").split()
    return certify(arch, out, files, "dwarf", "Dwarf", "DwarfConstants",
                   ("rustbox_nm","rustbox_readelf"), 18, names)
