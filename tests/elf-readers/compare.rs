// Host-only comparison on ELF64 vmlinux files from the kernel build gate.
#![forbid(unsafe_code)]

use elf::{endian::AnyEndian, ElfBytes};
use object::{Object, ObjectSymbol, SymbolFlags};
use std::{
    env,
    error::Error,
    fs,
    io::{self, BufWriter, Write},
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let reader = args.next().ok_or("expected elf or object")?;
    let data = fs::read(args.next().ok_or("expected vmlinux path")?)?;
    let mut out = BufWriter::new(io::stdout().lock());
    let mut emit = |name: &[u8], addr: u64, size: u64| -> io::Result<()> {
        write!(out, "{addr:016x} {size} ")?;
        out.write_all(name)?;
        out.write_all(b"\n")
    };
    if reader == "elf" {
        let file = ElfBytes::<AnyEndian>::minimal_parse(&data)?;
        let (table, names) = file.symbol_table()?.ok_or("no symbol table")?;
        for symbol in table {
            if symbol.st_bind() == elf::abi::STB_GLOBAL
                && symbol.st_symtype() == elf::abi::STT_FUNC
                && symbol.st_shndx != elf::abi::SHN_UNDEF
            {
                emit(
                    names.get_raw(symbol.st_name as usize)?,
                    symbol.st_value,
                    symbol.st_size,
                )?;
            }
        }
    } else if reader == "object" {
        let file = object::read::elf::ElfFile64::<object::Endianness>::parse(&*data)
            .map_err(|_| "ELF parse failed")?;
        for symbol in file.symbols() {
            if let SymbolFlags::Elf { st_info, .. } = symbol.flags() {
                if st_info
                    == object::elf::SymbolInfo::new(object::elf::STB_GLOBAL, object::elf::STT_FUNC)
                    && !symbol.is_undefined()
                {
                    emit(
                        symbol.name_bytes().map_err(|_| "bad symbol name")?,
                        symbol.address(),
                        symbol.size(),
                    )?;
                }
            }
        }
    } else {
        return Err("expected elf or object".into());
    }
    out.flush()?;
    Ok(())
}
