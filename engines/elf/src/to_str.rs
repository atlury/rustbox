use crate::abi;

pub fn e_osabi_to_str(e_osabi: u8) -> Option<&'static str> {
    match e_osabi {
        abi::ELFOSABI_SYSV => Some("ELFOSABI_SYSV"),
        abi::ELFOSABI_HPUX => Some("ELFOSABI_HPUX"),
        abi::ELFOSABI_NETBSD => Some("ELFOSABI_NETBSD"),
        abi::ELFOSABI_LINUX => Some("ELFOSABI_LINUX"),
        abi::ELFOSABI_SOLARIS => Some("ELFOSABI_SOLARIS"),
        abi::ELFOSABI_AIX => Some("ELFOSABI_AIX"),
        abi::ELFOSABI_IRIX => Some("ELFOSABI_IRIX"),
        abi::ELFOSABI_FREEBSD => Some("ELFOSABI_FREEBSD"),
        abi::ELFOSABI_TRU64 => Some("ELFOSABI_TRU64"),
        abi::ELFOSABI_MODESTO => Some("ELFOSABI_MODESTO"),
        abi::ELFOSABI_OPENBSD => Some("ELFOSABI_OPENBSD"),
        abi::ELFOSABI_OPENVMS => Some("ELFOSABI_OPENVMS"),
        abi::ELFOSABI_NSK => Some("ELFOSABI_NSK"),
        abi::ELFOSABI_AROS => Some("ELFOSABI_AROS"),
        abi::ELFOSABI_FENIXOS => Some("ELFOSABI_FENIXOS"),
        abi::ELFOSABI_CLOUDABI => Some("ELFOSABI_CLOUDABI"),
        abi::ELFOSABI_OPENVOS => Some("ELFOSABI_OPENVOS"),
        _ => None,
    }
}

pub fn sh_type_to_str(sh_type: u32) -> Option<&'static str> {
    match sh_type {
        abi::SHT_NULL => Some("SHT_NULL"),
        abi::SHT_PROGBITS => Some("SHT_PROGBITS"),
        abi::SHT_SYMTAB => Some("SHT_SYMTAB"),
        abi::SHT_STRTAB => Some("SHT_STRTAB"),
        abi::SHT_RELA => Some("SHT_RELA"),
        abi::SHT_HASH => Some("SHT_HASH"),
        abi::SHT_DYNAMIC => Some("SHT_DYNAMIC"),
        abi::SHT_NOTE => Some("SHT_NOTE"),
        abi::SHT_NOBITS => Some("SHT_NOBITS"),
        abi::SHT_REL => Some("SHT_REL"),
        abi::SHT_SHLIB => Some("SHT_SHLIB"),
        abi::SHT_DYNSYM => Some("SHT_DYNSYM"),
        abi::SHT_INIT_ARRAY => Some("SHT_INIT_ARRAY"),
        abi::SHT_FINI_ARRAY => Some("SHT_FINI_ARRAY"),
        abi::SHT_PREINIT_ARRAY => Some("SHT_PREINIT_ARRAY"),
        abi::SHT_GROUP => Some("SHT_GROUP"),
        abi::SHT_SYMTAB_SHNDX => Some("SHT_SYMTAB_SHNDX"),
        abi::SHT_GNU_ATTRIBUTES => Some("SHT_GNU_ATTRIBUTES"),
        abi::SHT_GNU_HASH => Some("SHT_GNU_HASH"),
        abi::SHT_GNU_LIBLIST => Some("SHT_GNU_LIBLIST"),
        abi::SHT_GNU_VERDEF => Some("SHT_GNU_VERDEF"),
        abi::SHT_GNU_VERNEED => Some("SHT_GNU_VERNEED"),
        abi::SHT_GNU_VERSYM => Some("SHT_GNU_VERSYM"),
        _ => None,
    }
}

pub fn p_type_to_str(p_type: u32) -> Option<&'static str> {
    match p_type {
        abi::PT_NULL => Some("PT_NULL"),
        abi::PT_LOAD => Some("PT_LOAD"),
        abi::PT_DYNAMIC => Some("PT_DYNAMIC"),
        abi::PT_INTERP => Some("PT_INTERP"),
        abi::PT_NOTE => Some("PT_NOTE"),
        abi::PT_SHLIB => Some("PT_SHLIB"),
        abi::PT_PHDR => Some("PT_PHDR"),
        abi::PT_TLS => Some("PT_TLS"),
        abi::PT_GNU_EH_FRAME => Some("PT_GNU_EH_FRAME"),
        abi::PT_GNU_STACK => Some("PT_GNU_STACK"),
        abi::PT_GNU_RELRO => Some("PT_GNU_RELRO"),
        abi::PT_GNU_PROPERTY => Some("PT_GNU_PROPERTY"),
        _ => None,
    }
}

pub fn st_symtype_to_str(st_symtype: u8) -> Option<&'static str> {
    match st_symtype {
        abi::STT_NOTYPE => Some("STT_NOTYPE"),
        abi::STT_OBJECT => Some("STT_OBJECT"),
        abi::STT_FUNC => Some("STT_FUNC"),
        abi::STT_SECTION => Some("STT_SECTION"),
        abi::STT_FILE => Some("STT_FILE"),
        abi::STT_COMMON => Some("STT_COMMON"),
        abi::STT_TLS => Some("STT_TLS"),
        abi::STT_GNU_IFUNC => Some("STT_GNU_IFUNC"),
        _ => None,
    }
}

pub fn st_bind_to_str(st_bind: u8) -> Option<&'static str> {
    match st_bind {
        abi::STB_LOCAL => Some("STB_LOCAL"),
        abi::STB_GLOBAL => Some("STB_GLOBAL"),
        abi::STB_WEAK => Some("STB_WEAK"),
        abi::STB_GNU_UNIQUE => Some("STB_GNU_UNIQUE"),
        _ => None,
    }
}

pub fn st_vis_to_str(st_vis: u8) -> Option<&'static str> {
    match st_vis {
        abi::STV_DEFAULT => Some("STV_DEFAULT"),
        abi::STV_INTERNAL => Some("STV_INTERNAL"),
        abi::STV_HIDDEN => Some("STV_HIDDEN"),
        abi::STV_PROTECTED => Some("STV_PROTECTED"),
        _ => None,
    }
}

pub fn d_tag_to_str(d_tag: i64) -> Option<&'static str> {
    match d_tag {
        abi::DT_NULL => Some("DT_NULL"),
        abi::DT_NEEDED => Some("DT_NEEDED"),
        abi::DT_PLTRELSZ => Some("DT_PLTRELSZ"),
        abi::DT_PLTGOT => Some("DT_PLTGOT"),
        abi::DT_HASH => Some("DT_HASH"),
        abi::DT_STRTAB => Some("DT_STRTAB"),
        abi::DT_SYMTAB => Some("DT_SYMTAB"),
        abi::DT_RELA => Some("DT_RELA"),
        abi::DT_RELASZ => Some("DT_RELASZ"),
        abi::DT_RELAENT => Some("DT_RELAENT"),
        abi::DT_STRSZ => Some("DT_STRSZ"),
        abi::DT_SYMENT => Some("DT_SYMENT"),
        abi::DT_INIT => Some("DT_INIT"),
        abi::DT_FINI => Some("DT_FINI"),
        abi::DT_SONAME => Some("DT_SONAME"),
        abi::DT_RPATH => Some("DT_RPATH"),
        abi::DT_SYMBOLIC => Some("DT_SYMBOLIC"),
        abi::DT_REL => Some("DT_REL"),
        abi::DT_RELSZ => Some("DT_RELSZ"),
        abi::DT_RELENT => Some("DT_RELENT"),
        abi::DT_PLTREL => Some("DT_PLTREL"),
        abi::DT_DEBUG => Some("DT_DEBUG"),
        abi::DT_TEXTREL => Some("DT_TEXTREL"),
        abi::DT_JMPREL => Some("DT_JMPREL"),
        abi::DT_BIND_NOW => Some("DT_BIND_NOW"),
        abi::DT_INIT_ARRAY => Some("DT_INIT_ARRAY"),
        abi::DT_FINI_ARRAY => Some("DT_FINI_ARRAY"),
        abi::DT_INIT_ARRAYSZ => Some("DT_INIT_ARRAYSZ"),
        abi::DT_FINI_ARRAYSZ => Some("DT_FINI_ARRAYSZ"),
        abi::DT_RUNPATH => Some("DT_RUNPATH"),
        abi::DT_FLAGS => Some("DT_FLAGS"),
        abi::DT_PREINIT_ARRAY => Some("DT_PREINIT_ARRAY"),
        abi::DT_PREINIT_ARRAYSZ => Some("DT_PREINIT_ARRAYSZ"),
        abi::DT_SYMTAB_SHNDX => Some("DT_SYMTAB_SHNDX"),
        abi::DT_GUILE_GC_ROOT => Some("DT_GUILE_GC_ROOT"),
        abi::DT_GUILE_GC_ROOT_SZ => Some("DT_GUILE_GC_ROOT_SZ"),
        abi::DT_GUILE_ENTRY => Some("DT_GUILE_ENTRY"),
        abi::DT_GUILE_VM_VERSION => Some("DT_GUILE_VM_VERSION"),
        abi::DT_GUILE_FRAME_MAPS => Some("DT_GUILE_FRAME_MAPS"),
        abi::DT_LOOS => Some("DT_LOOS"),
        abi::DT_GNU_PRELINKED => Some("DT_GNU_PRELINKED"),
        abi::DT_GNU_CONFLICTSZ => Some("DT_GNU_CONFLICTSZ"),
        abi::DT_GNU_LIBLISTSZ => Some("DT_GNU_LIBLISTSZ"),
        abi::DT_CHECKSUM => Some("DT_CHECKSUM"),
        abi::DT_PLTPADSZ => Some("DT_PLTPADSZ"),
        abi::DT_MOVEENT => Some("DT_MOVEENT"),
        abi::DT_MOVESZ => Some("DT_MOVESZ"),
        abi::DT_FEATURE_1 => Some("DT_FEATURE_1"),
        abi::DT_POSFLAG_1 => Some("DT_POSFLAG_1"),
        abi::DT_SYMINSZ => Some("DT_SYMINSZ"),
        abi::DT_SYMINENT => Some("DT_SYMINENT"),
        abi::DT_GNU_HASH => Some("DT_GNU_HASH"),
        abi::DT_TLSDESC_PLT => Some("DT_TLSDESC_PLT"),
        abi::DT_TLSDESC_GOT => Some("DT_TLSDESC_GOT"),
        abi::DT_GNU_CONFLICT => Some("DT_GNU_CONFLICT"),
        abi::DT_GNU_LIBLIST => Some("DT_GNU_LIBLIST"),
        abi::DT_CONFIG => Some("DT_CONFIG"),
        abi::DT_DEPAUDIT => Some("DT_DEPAUDIT"),
        abi::DT_AUDIT => Some("DT_AUDIT"),
        abi::DT_PLTPAD => Some("DT_PLTPAD"),
        abi::DT_MOVETAB => Some("DT_MOVETAB"),
        abi::DT_SYMINFO => Some("DT_SYMINFO"),
        abi::DT_VERSYM => Some("DT_VERSYM"),
        abi::DT_RELACOUNT => Some("DT_RELACOUNT"),
        abi::DT_RELCOUNT => Some("DT_RELCOUNT"),
        abi::DT_FLAGS_1 => Some("DT_FLAGS_1"),
        abi::DT_VERDEF => Some("DT_VERDEF"),
        abi::DT_VERDEFNUM => Some("DT_VERDEFNUM"),
        abi::DT_VERNEED => Some("DT_VERNEED"),
        abi::DT_VERNEEDNUM => Some("DT_VERNEEDNUM"),
        abi::DT_HIOS => Some("DT_HIOS"),
        abi::DT_LOPROC => Some("DT_LOPROC"),
        abi::DT_HIPROC => Some("DT_HIPROC"),
        _ => None,
    }
}
