"""GNU ar members, deterministic headers and symbol table updates."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))

    def require(crate, key, fields):
        table, = [v for k,v in tables.items() if k.startswith(crate+"-")]
        if table[key] != fields:
            raise ValueError(("unexpected archive declaration", crate, key))

    require("rustbox_ar", "Operation", [[k,str(i),"unit"] for i,k in
                                      enumerate("Replace Append Extract Move List".split())])
    require("rustbox_ar", "Options", [["named operation index thin full_names before deterministic"]])
    require("rustbox_core", "archive::Member", [["named name size contents"]])
    require("rustbox_core", "archive::Archive", [["named indexed members"]])
    require("rustbox_core", "archive::SymbolIndex", [["named names members"]])
    for name, fields in (
        ("edit::Section","h name bytes"), ("edit::NameFilter","exact prefixes"),
        ("edit::Options","remove only prefix alloc_prefix all debug binary"),
        ("symbols::Symbol","name version default_version address kind defined ordinal elf32"),
        ("symbols::Kind","code lower_local"), ("symbols::Versions","ids names"),
        ("symbols::Options","sort dynamic defined_only undefined_only external_only")):
        require("rustbox_core", name, [["named "+fields]])
    require("elf", "symbol::Symbol", [["named st_name st_shndx st_info st_other st_value st_size"]])
    names = ("options existing incoming indexSizes replace moveBefore lookup extract selectMember "
             "listArchive listMember dispatch ranlib eachArchive updateIndex payload parse member "
             "walk write emit reindex gather edit rewrite stamp filterNames binary symbols header "
             "convert relocation sectionIndex archiveSymbols insert versions symbolPrefix kind "
             "readSymbols charge table machine").split()
    return certify(arch, out, files, "libraries", "ArFiles", "LibraryConstants",
                   ("rustbox_ar","rustbox_core"), 27, names)
