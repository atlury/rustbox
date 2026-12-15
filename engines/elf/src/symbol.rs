use crate::abi;
use crate::endian::EndianParse;
use crate::file::Class;
use crate::parse::{ParseAt, ParseError, ParsingTable};

pub type SymbolTable<'data, E> = ParsingTable<'data, E, Symbol>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub st_name: u32,

    pub st_shndx: u16,

    pub st_info: u8,

    pub st_other: u8,

    pub st_value: u64,

    pub st_size: u64,
}

impl Symbol {
    pub fn is_undefined(&self) -> bool {
        self.st_shndx == abi::SHN_UNDEF
    }

    pub fn st_symtype(&self) -> u8 {
        self.st_info & 0xf
    }

    pub fn st_bind(&self) -> u8 {
        self.st_info >> 4
    }

    pub fn st_vis(&self) -> u8 {
        self.st_other & 0x3
    }
}

impl ParseAt for Symbol {
    fn parse_at<E: EndianParse>(
        endian: E,
        class: Class,
        offset: &mut usize,
        data: &[u8],
    ) -> Result<Self, ParseError> {
        let st_name: u32;
        let st_value: u64;
        let st_size: u64;
        let st_shndx: u16;
        let st_info: u8;
        let st_other: u8;

        if class == Class::ELF32 {
            st_name = endian.parse_u32_at(offset, data)?;
            st_value = endian.parse_u32_at(offset, data)? as u64;
            st_size = endian.parse_u32_at(offset, data)? as u64;
            st_info = endian.parse_u8_at(offset, data)?;
            st_other = endian.parse_u8_at(offset, data)?;
            st_shndx = endian.parse_u16_at(offset, data)?;
        } else {
            st_name = endian.parse_u32_at(offset, data)?;
            st_info = endian.parse_u8_at(offset, data)?;
            st_other = endian.parse_u8_at(offset, data)?;
            st_shndx = endian.parse_u16_at(offset, data)?;
            st_value = endian.parse_u64_at(offset, data)?;
            st_size = endian.parse_u64_at(offset, data)?;
        }

        Ok(Symbol {
            st_name,
            st_value,
            st_size,
            st_shndx,
            st_info,
            st_other,
        })
    }

    #[inline]
    fn size_for(class: Class) -> usize {
        match class {
            Class::ELF32 => 16,
            Class::ELF64 => 24,
        }
    }
}

#[cfg(test)]
mod symbol_tests {
    use super::*;

    #[test]
    fn symbol_undefined() {
        let undef_sym = Symbol {
            st_name: 0,
            st_value: 0,
            st_size: 0,
            st_shndx: 0,
            st_info: 0,
            st_other: 0,
        };
        assert!(undef_sym.is_undefined());

        let def_sym = Symbol {
            st_name: 0,
            st_value: 0,
            st_size: 0,
            st_shndx: 42,
            st_info: 0,
            st_other: 0,
        };
        assert!(!def_sym.is_undefined());
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;
    use crate::endian::{BigEndian, LittleEndian};
    use crate::parse::{test_parse_for, test_parse_fuzz_too_short};

    #[test]
    fn parse_sym32_lsb() {
        test_parse_for(
            LittleEndian,
            Class::ELF32,
            Symbol {
                st_name: 0x03020100,
                st_value: 0x07060504,
                st_size: 0x0B0A0908,
                st_shndx: 0x0F0E,
                st_info: 0x0C,
                st_other: 0x0D,
            },
        );
    }

    #[test]
    fn parse_sym32_msb() {
        test_parse_for(
            BigEndian,
            Class::ELF32,
            Symbol {
                st_name: 0x00010203,
                st_value: 0x04050607,
                st_size: 0x08090A0B,
                st_shndx: 0x0E0F,
                st_info: 0x0C,
                st_other: 0x0D,
            },
        );
    }

    #[test]
    fn parse_sym64_lsb() {
        test_parse_for(
            LittleEndian,
            Class::ELF64,
            Symbol {
                st_name: 0x03020100,
                st_value: 0x0F0E0D0C0B0A0908,
                st_size: 0x1716151413121110,
                st_shndx: 0x0706,
                st_info: 0x04,
                st_other: 0x05,
            },
        );
    }

    #[test]
    fn parse_sym64_msb() {
        test_parse_for(
            BigEndian,
            Class::ELF64,
            Symbol {
                st_name: 0x00010203,
                st_value: 0x08090A0B0C0D0E0F,
                st_size: 0x1011121314151617,
                st_shndx: 0x0607,
                st_info: 0x04,
                st_other: 0x05,
            },
        );
    }

    #[test]
    fn parse_sym32_lsb_fuzz_too_short() {
        test_parse_fuzz_too_short::<_, Symbol>(LittleEndian, Class::ELF32);
    }

    #[test]
    fn parse_sym32_msb_fuzz_too_short() {
        test_parse_fuzz_too_short::<_, Symbol>(BigEndian, Class::ELF32);
    }

    #[test]
    fn parse_sym64_lsb_fuzz_too_short() {
        test_parse_fuzz_too_short::<_, Symbol>(LittleEndian, Class::ELF64);
    }

    #[test]
    fn parse_sym64_msb_fuzz_too_short() {
        test_parse_fuzz_too_short::<_, Symbol>(BigEndian, Class::ELF64);
    }
}
