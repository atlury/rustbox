#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod archive;
pub mod edit;
pub mod reloc;
pub mod symbols;

use alloc::string::{String, ToString};
use elf::{
    ElfBytes,
    abi::{EM_386, EM_AARCH64, EM_X86_64},
    endian::AnyEndian,
    file::Class,
};

pub fn read_elf(data: &[u8]) -> Result<ElfBytes<'_, AnyEndian>, String> {
    let file = ElfBytes::minimal_parse(data).map_err(|error| error.to_string())?;
    match (file.ehdr.class, file.ehdr.e_machine) {
        (Class::ELF32, EM_386 | EM_X86_64) | (Class::ELF64, EM_X86_64 | EM_AARCH64) => Ok(file),
        _ => Err("unsupported ELF machine or class".into()),
    }
}
