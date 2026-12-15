use crate::abi;
use crate::endian::EndianParse;
use crate::file::Class;
use crate::parse::{ParseAt, ParseError, ReadBytesExt};
use core::mem::size_of;
use core::str::from_utf8;

#[derive(Debug, PartialEq, Eq)]
pub enum Note<'data> {
    GnuAbiTag(NoteGnuAbiTag),
    GnuBuildId(NoteGnuBuildId<'data>),
    Unknown(NoteAny<'data>),
}

impl<'data> Note<'data> {
    pub fn parse_at<E: EndianParse>(
        endian: E,
        _class: Class,
        align: usize,
        offset: &mut usize,
        data: &'data [u8],
    ) -> Result<Self, ParseError> {
        if align == 0 {
            return Err(ParseError::UnexpectedAlignment(align));
        }

        let nhdr = NoteHeader::parse_at(endian, Class::ELF32, offset, data)?;

        let name_start = *offset;
        let name_size: usize = nhdr.n_namesz.try_into()?;
        let name_end = name_start
            .checked_add(name_size)
            .ok_or(ParseError::IntegerOverflow)?;
        let name = data.get_bytes(name_start..name_end)?;
        *offset = name_end;

        if *offset % align > 0 {
            *offset = (*offset)
                .checked_add(align - *offset % align)
                .ok_or(ParseError::IntegerOverflow)?;
        }

        let desc_start = *offset;
        let desc_size: usize = nhdr.n_descsz.try_into()?;
        let desc_end = desc_start
            .checked_add(desc_size)
            .ok_or(ParseError::IntegerOverflow)?;
        let raw_desc = data.get_bytes(desc_start..desc_end)?;
        *offset = desc_end;

        if *offset % align > 0 {
            *offset = (*offset)
                .checked_add(align - *offset % align)
                .ok_or(ParseError::IntegerOverflow)?;
        }

        match name {
            abi::ELF_NOTE_GNU => match nhdr.n_type {
                abi::NT_GNU_ABI_TAG => {
                    let mut offset = 0;
                    Ok(Note::GnuAbiTag(NoteGnuAbiTag::parse_at(
                        endian,
                        _class,
                        &mut offset,
                        raw_desc,
                    )?))
                }
                abi::NT_GNU_BUILD_ID => Ok(Note::GnuBuildId(NoteGnuBuildId(raw_desc))),
                _ => Ok(Note::Unknown(NoteAny {
                    n_type: nhdr.n_type,
                    name,
                    desc: raw_desc,
                })),
            },
            _ => Ok(Note::Unknown(NoteAny {
                n_type: nhdr.n_type,
                name,
                desc: raw_desc,
            })),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteGnuAbiTag {
    pub os: u32,
    pub major: u32,
    pub minor: u32,
    pub subminor: u32,
}

impl ParseAt for NoteGnuAbiTag {
    fn parse_at<E: EndianParse>(
        endian: E,
        _class: Class,
        offset: &mut usize,
        data: &[u8],
    ) -> Result<Self, ParseError> {
        Ok(NoteGnuAbiTag {
            os: endian.parse_u32_at(offset, data)?,
            major: endian.parse_u32_at(offset, data)?,
            minor: endian.parse_u32_at(offset, data)?,
            subminor: endian.parse_u32_at(offset, data)?,
        })
    }

    fn size_for(_class: Class) -> usize {
        size_of::<u32>() * 4
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteGnuBuildId<'data>(pub &'data [u8]);

#[derive(Debug, PartialEq, Eq)]
pub struct NoteAny<'data> {
    pub n_type: u64,
    pub name: &'data [u8],
    pub desc: &'data [u8],
}

impl NoteAny<'_> {
    pub fn name_str(&self) -> Result<&str, ParseError> {
        let name = from_utf8(self.name)?;
        Ok(name.trim_end_matches('\0'))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NoteHeader {
    pub n_namesz: u64,
    pub n_descsz: u64,
    pub n_type: u64,
}

impl ParseAt for NoteHeader {
    fn parse_at<E: EndianParse>(
        endian: E,
        class: Class,
        offset: &mut usize,
        data: &[u8],
    ) -> Result<Self, ParseError> {
        match class {
            Class::ELF32 => Ok(NoteHeader {
                n_namesz: endian.parse_u32_at(offset, data)? as u64,
                n_descsz: endian.parse_u32_at(offset, data)? as u64,
                n_type: endian.parse_u32_at(offset, data)? as u64,
            }),
            Class::ELF64 => Ok(NoteHeader {
                n_namesz: endian.parse_u64_at(offset, data)?,
                n_descsz: endian.parse_u64_at(offset, data)?,
                n_type: endian.parse_u64_at(offset, data)?,
            }),
        }
    }

    #[inline]
    fn size_for(class: Class) -> usize {
        match class {
            Class::ELF32 => 12,
            Class::ELF64 => 24,
        }
    }
}

#[test]
fn wide_header() {
    use crate::endian::AnyEndian::{Big, Little};
    // Note::parse_at always uses 32-bit fields. Exercise the private wide layout directly.
    assert_eq!(NoteHeader::size_for(Class::ELF64), 24);
    let mut data = [0; 32];
    for endian in [Little, Big] {
        for start in 0..8 {
            let words = [0x0102030405060708_u64, u64::MAX, 1 << 63];
            for (chunk, word) in data[start..].chunks_exact_mut(8).zip(words) {
                chunk.copy_from_slice(&match endian {
                    Little => word.to_le_bytes(),
                    Big => word.to_be_bytes(),
                });
            }
            for n in 0..24 {
                let mut pos = start;
                let field = start + n / 8 * 8;
                let err = NoteHeader::parse_at(endian, Class::ELF64, &mut pos, &data[..start + n]);
                assert!(
                    matches!(err, Err(ParseError::SliceReadError(r)) if r == (field, field + 8))
                );
                assert_eq!(pos, field);
            }
            let mut pos = start;
            let h =
                NoteHeader::parse_at(endian, Class::ELF64, &mut pos, &data[..start + 24]).unwrap();
            assert_eq!([h.n_namesz, h.n_descsz, h.n_type], words);
            assert_eq!(pos, start + 24);
        }
    }
}
