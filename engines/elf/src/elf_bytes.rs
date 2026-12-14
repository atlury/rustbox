use crate::abi;
use crate::compression::CompressionHeader;
use crate::dynamic::{Dyn, DynamicTable};
use crate::endian::EndianParse;
use crate::file::{parse_ident, Class, FileHeader};
use crate::note::NoteIterator;
use crate::parse::{ParseAt, ParseError, ReadBytesExt};
use crate::relocation::{RelIterator, RelaIterator};
use crate::section::{SectionHeader, SectionHeaderTable};
use crate::segment::{ProgramHeader, SegmentTable};
use crate::string_table::StringTable;
use crate::symbol::{Symbol, SymbolTable};

//  _____ _     _____ ____        _
// | ____| |   |  ___| __ ) _   _| |_ ___  ___
// |  _| | |   | |_  |  _ \| | | | __/ _ \/ __|
// | |___| |___|  _| | |_) | |_| | ||  __/\__ \
// |_____|_____|_|   |____/ \__, |\__\___||___/
//                          |___/
//

/// This type encapsulates the bytes-oriented interface for parsing ELF objects from `&[u8]`.
///
/// This parser is no_std and zero-alloc, returning lazy-parsing interfaces wrapped around
/// subslices of the provided ELF bytes `&[u8]`. The various ELF structures are
/// parsed on-demand into a native Rust representation.
///
/// Example usage:
/// ```
/// use elf::abi::PT_LOAD;
/// use elf::endian::AnyEndian;
/// use elf::ElfBytes;
/// use elf::segment::ProgramHeader;
///
/// let path = std::path::PathBuf::from("sample-objects/symver.x86_64.so");
/// let file_data = std::fs::read(path).unwrap();
///
/// let slice = file_data.as_slice();
/// let file = ElfBytes::<AnyEndian>::minimal_parse(slice).unwrap();
///
/// // Get all the common ELF sections (if any). We have a lot of ELF work to do!
/// let common_sections = file.find_common_data().unwrap();
/// // ... do some stuff with the symtab, dynsyms etc
///
/// // It can also yield iterators on which we can do normal iterator things, like filtering
/// // for all the segments of a specific type. Parsing is done on each iter.next() call, so
/// // if you end iteration early, it won't parse the rest of the table.
/// let first_load_phdr: Option<ProgramHeader> = file.segments().unwrap()
///     .iter()
///     .find(|phdr|{phdr.p_type == PT_LOAD});
/// println!("First load segment is at: {}", first_load_phdr.unwrap().p_vaddr);
///
/// // Or if you do things like this to get a vec of only the PT_LOAD segments.
/// let all_load_phdrs: Vec<ProgramHeader> = file.segments().unwrap()
///     .iter()
///     .filter(|phdr|{phdr.p_type == PT_LOAD})
///     .collect();
/// println!("There are {} PT_LOAD segments", all_load_phdrs.len());
/// ```
#[derive(Debug)]
pub struct ElfBytes<'data, E: EndianParse> {
    pub ehdr: FileHeader<E>,
    data: &'data [u8],
    shdrs: Option<SectionHeaderTable<'data, E>>,
    phdrs: Option<SegmentTable<'data, E>>,
}

/// Find the location (if any) of the section headers in the given data buffer and take a
/// subslice of their data and wrap it in a lazy-parsing SectionHeaderTable.
/// If shnum > SHN_LORESERVE (0xff00), then this will additionally parse out shdr[0] to calculate
/// the full table size, but all other parsing of SectionHeaders is deferred.
fn find_shdrs<'data, E: EndianParse>(
    ehdr: &FileHeader<E>,
    data: &'data [u8],
) -> Result<Option<SectionHeaderTable<'data, E>>, ParseError> {
    // It's Ok to have no section headers
    if ehdr.e_shoff == 0 {
        return Ok(None);
    }

    // If the number of sections is greater than or equal to SHN_LORESERVE (0xff00),
    // e_shnum is zero and the actual number of section header table entries
    // is contained in the sh_size field of the section header at index 0.
    let shoff: usize = ehdr.e_shoff.try_into()?;
    let mut shnum = ehdr.e_shnum as usize;
    if shnum == 0 {
        let mut offset = shoff;
        let shdr0 = SectionHeader::parse_at(ehdr.endianness, ehdr.class, &mut offset, data)?;
        shnum = shdr0.sh_size.try_into()?;
    }

    // Validate shentsize before trying to read the table so that we can error early for corrupted files
    let entsize = SectionHeader::validate_entsize(ehdr.class, ehdr.e_shentsize as usize)?;

    let size = entsize
        .checked_mul(shnum)
        .ok_or(ParseError::IntegerOverflow)?;
    let end = shoff.checked_add(size).ok_or(ParseError::IntegerOverflow)?;
    let buf = data.get_bytes(shoff..end)?;
    Ok(Some(SectionHeaderTable::new(
        ehdr.endianness,
        ehdr.class,
        buf,
    )))
}

/// Find the location (if any) of the program headers in the given data buffer and take a
/// subslice of their data and wrap it in a lazy-parsing SegmentTable.
fn find_phdrs<'data, E: EndianParse>(
    ehdr: &FileHeader<E>,
    data: &'data [u8],
) -> Result<Option<SegmentTable<'data, E>>, ParseError> {
    // It's Ok to have no program headers
    if ehdr.e_phoff == 0 {
        return Ok(None);
    }

    // If the number of segments is greater than or equal to PN_XNUM (0xffff),
    // e_phnum is set to PN_XNUM, and the actual number of program header table
    // entries is contained in the sh_info field of the section header at index 0.
    let mut phnum = ehdr.e_phnum as usize;
    if phnum == abi::PN_XNUM as usize {
        let shoff: usize = ehdr.e_shoff.try_into()?;
        let mut offset = shoff;
        let shdr0 = SectionHeader::parse_at(ehdr.endianness, ehdr.class, &mut offset, data)?;
        phnum = shdr0.sh_info.try_into()?;
    }

    // Validate phentsize before trying to read the table so that we can error early for corrupted files
    let entsize = ProgramHeader::validate_entsize(ehdr.class, ehdr.e_phentsize as usize)?;

    let phoff: usize = ehdr.e_phoff.try_into()?;
    let size = entsize
        .checked_mul(phnum)
        .ok_or(ParseError::IntegerOverflow)?;
    let end = phoff.checked_add(size).ok_or(ParseError::IntegerOverflow)?;
    let buf = data.get_bytes(phoff..end)?;
    Ok(Some(SegmentTable::new(ehdr.endianness, ehdr.class, buf)))
}

/// This struct collects the common sections found in ELF objects
#[derive(Debug, Default)]
pub struct CommonElfData<'data, E: EndianParse> {
    /// .symtab section
    pub symtab: Option<SymbolTable<'data, E>>,
    /// strtab for .symtab
    pub symtab_strs: Option<StringTable<'data>>,

    /// .dynsym section
    pub dynsyms: Option<SymbolTable<'data, E>>,
    /// strtab for .dynsym
    pub dynsyms_strs: Option<StringTable<'data>>,

    /// .dynamic section or PT_DYNAMIC segment (both point to the same table)
    pub dynamic: Option<DynamicTable<'data, E>>,
}

impl<'data, E: EndianParse> ElfBytes<'data, E> {
    /// Do the minimal parsing work to get an [ElfBytes] handle from a byte slice containing an ELF object.
    ///
    /// This parses the ELF [FileHeader], and locates (but does not parse) the
    /// Section Header Table and Segment Table.
    ///
    // N.B. I thought about calling this "sparse_parse", but it felt too silly for a serious lib like this
    pub fn minimal_parse(data: &'data [u8]) -> Result<Self, ParseError> {
        let ident_buf = data.get_bytes(0..abi::EI_NIDENT)?;
        let ident = parse_ident(ident_buf)?;

        let tail_start = abi::EI_NIDENT;
        let tail_end = match ident.1 {
            Class::ELF32 => tail_start + crate::file::ELF32_EHDR_TAILSIZE,
            Class::ELF64 => tail_start + crate::file::ELF64_EHDR_TAILSIZE,
        };
        let tail_buf = data.get_bytes(tail_start..tail_end)?;

        let ehdr = FileHeader::parse_tail(ident, tail_buf)?;

        let shdrs = find_shdrs(&ehdr, data)?;
        let phdrs = find_phdrs(&ehdr, data)?;
        Ok(ElfBytes {
            ehdr,
            data,
            shdrs,
            phdrs,
        })
    }

    /// Get this Elf object's zero-alloc lazy-parsing [SegmentTable] (if any).
    ///
    /// This table parses [ProgramHeader]s on demand and does not make any internal heap allocations
    /// when parsing.
    pub fn segments(&self) -> Option<SegmentTable<'data, E>> {
        self.phdrs
    }

    /// Get this Elf object's zero-alloc lazy-parsing [SectionHeaderTable] (if any).
    ///
    /// This table parses [SectionHeader]s on demand and does not make any internal heap allocations
    /// when parsing.
    pub fn section_headers(&self) -> Option<SectionHeaderTable<'data, E>> {
        self.shdrs
    }

    /// Get this ELF object's [SectionHeaderTable] alongside its corresponding [StringTable].
    ///
    /// This is useful if you want to know the string name of sections.
    ///
    /// Example usage:
    /// ```
    /// use std::collections::HashMap;
    /// use elf::endian::AnyEndian;
    /// use elf::ElfBytes;
    /// use elf::note::Note;
    /// use elf::note::NoteGnuBuildId;
    /// use elf::section::SectionHeader;
    ///
    /// let path = std::path::PathBuf::from("sample-objects/symver.x86_64.so");
    /// let file_data = std::fs::read(path).unwrap();
    ///
    /// let slice = file_data.as_slice();
    /// let file = ElfBytes::<AnyEndian>::minimal_parse(slice).unwrap();
    ///
    /// // Get the section header table alongside its string table
    /// let (shdrs_opt, strtab_opt) = file
    ///     .section_headers_with_strtab()
    ///     .expect("shdrs offsets should be valid");
    /// let (shdrs, strtab) = (
    ///     shdrs_opt.expect("Should have shdrs"),
    ///     strtab_opt.expect("Should have strtab")
    /// );
    ///
    /// // Parse the shdrs and collect them into a map keyed on their zero-copied name
    /// let with_names: HashMap<&str, SectionHeader> = shdrs
    ///     .iter()
    ///     .map(|shdr| {
    ///         (
    ///             strtab.get(shdr.sh_name as usize).expect("Failed to get section name"),
    ///             shdr,
    ///         )
    ///     })
    ///     .collect();
    ///
    /// // Get the zero-copy parsed type for the the build id note
    /// let build_id_note_shdr: &SectionHeader = with_names
    ///     .get(".note.gnu.build-id")
    ///     .expect("Should have build id note section");
    /// let notes: Vec<_> = file
    ///     .section_data_as_notes(build_id_note_shdr)
    ///     .expect("Should be able to get note section data")
    ///     .collect();
    /// println!("{:?}", notes[0]);
    /// ```
    pub fn section_headers_with_strtab(
        &self,
    ) -> Result<
        (
            Option<SectionHeaderTable<'data, E>>,
            Option<StringTable<'data>>,
        ),
        ParseError,
    > {
        // It's Ok to have no section headers
        let shdrs = match self.section_headers() {
            Some(shdrs) => shdrs,
            None => {
                return Ok((None, None));
            }
        };

        // It's Ok to not have a string table
        if self.ehdr.e_shstrndx == abi::SHN_UNDEF {
            return Ok((Some(shdrs), None));
        }

        // If the section name string table section index is greater than or
        // equal to SHN_LORESERVE (0xff00), e_shstrndx has the value SHN_XINDEX
        // (0xffff) and the actual index of the section name string table section
        // is contained in the sh_link field of the section header at index 0.
        let mut shstrndx = self.ehdr.e_shstrndx as usize;
        if self.ehdr.e_shstrndx == abi::SHN_XINDEX {
            let shdr_0 = shdrs.get(0)?;
            shstrndx = shdr_0.sh_link as usize;
        }

        let strtab = shdrs.get(shstrndx)?;
        let (strtab_start, strtab_end) = strtab.get_data_range()?;
        let strtab_buf = self.data.get_bytes(strtab_start..strtab_end)?;
        Ok((Some(shdrs), Some(StringTable::new(strtab_buf))))
    }

    /// Parse section headers until one is found with the given name
    ///
    /// Example to get the ELF file's ABI-tag note
    /// ```
    /// use elf::ElfBytes;
    /// use elf::endian::AnyEndian;
    /// use elf::section::SectionHeader;
    /// use elf::note::Note;
    /// use elf::note::NoteGnuAbiTag;
    ///
    /// let path = std::path::PathBuf::from("sample-objects/basic.x86_64");
    /// let file_data = std::fs::read(path).unwrap();
    /// let slice = file_data.as_slice();
    /// let file = ElfBytes::<AnyEndian>::minimal_parse(slice).unwrap();
    ///
    /// let shdr: SectionHeader = file
    ///     .section_header_by_name(".note.ABI-tag")
    ///     .expect("section table should be parseable")
    ///     .expect("file should have a .note.ABI-tag section");
    ///
    /// let notes: Vec<_> = file
    ///     .section_data_as_notes(&shdr)
    ///     .expect("Should be able to get note section data")
    ///     .collect();
    /// assert_eq!(
    ///     notes[0],
    ///     Note::GnuAbiTag(NoteGnuAbiTag {
    ///         os: 0,
    ///         major: 2,
    ///         minor: 6,
    ///         subminor: 32
    ///     }));
    /// ```
    pub fn section_header_by_name(&self, name: &str) -> Result<Option<SectionHeader>, ParseError> {
        let (shdrs, strtab) = match self.section_headers_with_strtab()? {
            (Some(shdrs), Some(strtab)) => (shdrs, strtab),
            _ => {
                // If we don't have shdrs, or don't have a strtab, we can't find a section by its name
                return Ok(None);
            }
        };

        Ok(shdrs.iter().find(|shdr| {
            let sh_name = match strtab.get(shdr.sh_name as usize) {
                Ok(name) => name,
                _ => {
                    return false;
                }
            };
            name == sh_name
        }))
    }

    /// Efficiently locate the set of common sections found in ELF files by doing a single iteration
    /// over the SectionHeaders table.
    ///
    /// This is useful for those who know they're going to be accessing multiple common sections, like
    /// symbol tables, string tables. Many of these can also be accessed by the more targeted
    /// helpers like [ElfBytes::symbol_table] or [ElfBytes::dynamic], though those each do their own
    /// internal searches through the shdrs to find the section.
    pub fn find_common_data(&self) -> Result<CommonElfData<'data, E>, ParseError> {
        let mut result: CommonElfData<'data, E> = CommonElfData::default();

        // Iterate once over the shdrs to collect up any known sections
        if let Some(shdrs) = self.shdrs {
            for shdr in shdrs.iter() {
                match shdr.sh_type {
                    abi::SHT_SYMTAB => {
                        let strtab_shdr = shdrs.get(shdr.sh_link as usize)?;
                        let (symtab, strtab) =
                            self.section_data_as_symbol_table(&shdr, &strtab_shdr)?;

                        result.symtab = Some(symtab);
                        result.symtab_strs = Some(strtab);
                    }
                    abi::SHT_DYNSYM => {
                        let strtab_shdr = shdrs.get(shdr.sh_link as usize)?;
                        let (symtab, strtab) =
                            self.section_data_as_symbol_table(&shdr, &strtab_shdr)?;

                        result.dynsyms = Some(symtab);
                        result.dynsyms_strs = Some(strtab);
                    }
                    abi::SHT_DYNAMIC => {
                        result.dynamic = Some(self.section_data_as_dynamic(&shdr)?);
                    }
                    _ => {
                        continue;
                    }
                }
            }
        }

        // If we didn't find SHT_DYNAMIC from the section headers, try the program headers
        if result.dynamic.is_none() {
            if let Some(phdrs) = self.phdrs {
                if let Some(dyn_phdr) = phdrs.iter().find(|phdr| phdr.p_type == abi::PT_DYNAMIC) {
                    let (start, end) = dyn_phdr.get_file_data_range()?;
                    let buf = self.data.get_bytes(start..end)?;
                    result.dynamic = Some(DynamicTable::new(
                        self.ehdr.endianness,
                        self.ehdr.class,
                        buf,
                    ));
                }
            }
        }

        Ok(result)
    }

    /// Get the section data for a given [SectionHeader], alongside an optional compression context.
    ///
    /// This library does not do any decompression for the user, but merely returns the raw compressed
    /// section data if the section is compressed alongside its ELF compression structure describing the
    /// compression algorithm used.
    ///
    /// Users who wish to work with compressed sections must pick their compression library of choice
    /// and do the decompression themselves. The only two options supported by the ELF spec for section
    /// compression are: [abi::ELFCOMPRESS_ZLIB] and [abi::ELFCOMPRESS_ZSTD].
    pub fn section_data(
        &self,
        shdr: &SectionHeader,
    ) -> Result<(&'data [u8], Option<CompressionHeader>), ParseError> {
        if shdr.sh_type == abi::SHT_NOBITS {
            return Ok((&[], None));
        }

        let (start, end) = shdr.get_data_range()?;
        let buf = self.data.get_bytes(start..end)?;

        if shdr.sh_flags & abi::SHF_COMPRESSED as u64 == 0 {
            Ok((buf, None))
        } else {
            let mut offset = 0;
            let chdr = CompressionHeader::parse_at(
                self.ehdr.endianness,
                self.ehdr.class,
                &mut offset,
                buf,
            )?;
            let compressed_buf = buf.get(offset..).ok_or(ParseError::SliceReadError((
                offset,
                shdr.sh_size.try_into()?,
            )))?;
            Ok((compressed_buf, Some(chdr)))
        }
    }

    /// Get the section data for a given [SectionHeader], and interpret it as a [StringTable]
    ///
    /// Returns a ParseError if the section is not of type [abi::SHT_STRTAB]
    pub fn section_data_as_strtab(
        &self,
        shdr: &SectionHeader,
    ) -> Result<StringTable<'data>, ParseError> {
        if shdr.sh_type != abi::SHT_STRTAB {
            return Err(ParseError::UnexpectedSectionType((
                shdr.sh_type,
                abi::SHT_STRTAB,
            )));
        }

        let (buf, _) = self.section_data(shdr)?;
        Ok(StringTable::new(buf))
    }

    /// Get the section data for a given [SectionHeader], and interpret it as an
    /// iterator over no-addend relocations [Rel](crate::relocation::Rel)
    ///
    /// Returns a ParseError if the section is not of type [abi::SHT_REL]
    pub fn section_data_as_rels(
        &self,
        shdr: &SectionHeader,
    ) -> Result<RelIterator<'data, E>, ParseError> {
        if shdr.sh_type != abi::SHT_REL {
            return Err(ParseError::UnexpectedSectionType((
                shdr.sh_type,
                abi::SHT_REL,
            )));
        }

        let (buf, _) = self.section_data(shdr)?;
        Ok(RelIterator::new(self.ehdr.endianness, self.ehdr.class, buf))
    }

    /// Get the section data for a given [SectionHeader], and interpret it as an
    /// iterator over relocations with addends [Rela](crate::relocation::Rela)
    ///
    /// Returns a ParseError if the section is not of type [abi::SHT_RELA]
    pub fn section_data_as_relas(
        &self,
        shdr: &SectionHeader,
    ) -> Result<RelaIterator<'data, E>, ParseError> {
        if shdr.sh_type != abi::SHT_RELA {
            return Err(ParseError::UnexpectedSectionType((
                shdr.sh_type,
                abi::SHT_RELA,
            )));
        }

        let (buf, _) = self.section_data(shdr)?;
        Ok(RelaIterator::new(
            self.ehdr.endianness,
            self.ehdr.class,
            buf,
        ))
    }

    /// Get the section data for a given [SectionHeader], and interpret it as an
    /// iterator over [Note](crate::note::Note)s
    ///
    /// Returns a ParseError if the section is not of type [abi::SHT_NOTE]
    pub fn section_data_as_notes(
        &self,
        shdr: &SectionHeader,
    ) -> Result<NoteIterator<'data, E>, ParseError> {
        if shdr.sh_type != abi::SHT_NOTE {
            return Err(ParseError::UnexpectedSectionType((
                shdr.sh_type,
                abi::SHT_NOTE,
            )));
        }

        let (buf, _) = self.section_data(shdr)?;
        Ok(NoteIterator::new(
            self.ehdr.endianness,
            self.ehdr.class,
            shdr.sh_addralign as usize,
            buf,
        ))
    }

    /// Internal helper to get the section data for an SHT_DYNAMIC section as a .dynamic section table.
    /// See [ElfBytes::dynamic] or [ElfBytes::find_common_data] for the public interface
    fn section_data_as_dynamic(
        &self,
        shdr: &SectionHeader,
    ) -> Result<DynamicTable<'data, E>, ParseError> {
        if shdr.sh_type != abi::SHT_DYNAMIC {
            return Err(ParseError::UnexpectedSectionType((
                shdr.sh_type,
                abi::SHT_DYNAMIC,
            )));
        }

        // Validate entsize before trying to read the table so that we can error early for corrupted files
        Dyn::validate_entsize(self.ehdr.class, shdr.sh_entsize.try_into()?)?;
        let (buf, _) = self.section_data(shdr)?;
        Ok(DynamicTable::new(
            self.ehdr.endianness,
            self.ehdr.class,
            buf,
        ))
    }

    /// Get the segment's file data for a given segment/[ProgramHeader].
    ///
    /// This is the segment's data as found in the file.
    pub fn segment_data(&self, phdr: &ProgramHeader) -> Result<&'data [u8], ParseError> {
        let (start, end) = phdr.get_file_data_range()?;
        self.data.get_bytes(start..end)
    }

    /// Get the segment's file data for a given [ProgramHeader], and interpret it as an
    /// iterator over [Note](crate::note::Note)s
    ///
    /// Returns a ParseError if the section is not of type [abi::PT_NOTE]
    pub fn segment_data_as_notes(
        &self,
        phdr: &ProgramHeader,
    ) -> Result<NoteIterator<'data, E>, ParseError> {
        if phdr.p_type != abi::PT_NOTE {
            return Err(ParseError::UnexpectedSegmentType((
                phdr.p_type,
                abi::PT_NOTE,
            )));
        }

        let buf = self.segment_data(phdr)?;
        Ok(NoteIterator::new(
            self.ehdr.endianness,
            self.ehdr.class,
            phdr.p_align as usize,
            buf,
        ))
    }

    /// Get the .dynamic section or [abi::PT_DYNAMIC] segment contents.
    pub fn dynamic(&self) -> Result<Option<DynamicTable<'data, E>>, ParseError> {
        // If we have section headers, look for the SHT_DYNAMIC section
        if let Some(shdrs) = self.section_headers() {
            if let Some(shdr) = shdrs.iter().find(|shdr| shdr.sh_type == abi::SHT_DYNAMIC) {
                return Ok(Some(self.section_data_as_dynamic(&shdr)?));
            }
        // Otherwise, look up the PT_DYNAMIC segment (if any)
        } else if let Some(phdrs) = self.segments() {
            if let Some(phdr) = phdrs.iter().find(|phdr| phdr.p_type == abi::PT_DYNAMIC) {
                let (start, end) = phdr.get_file_data_range()?;
                let buf = self.data.get_bytes(start..end)?;
                return Ok(Some(DynamicTable::new(
                    self.ehdr.endianness,
                    self.ehdr.class,
                    buf,
                )));
            }
        }

        Ok(None)
    }

    /// Helper method to get the section data for a given pair of [SectionHeader] for the symbol
    /// table and its linked strtab, and interpret them as [SymbolTable] and [StringTable].
    fn section_data_as_symbol_table(
        &self,
        shdr: &SectionHeader,
        strtab_shdr: &SectionHeader,
    ) -> Result<(SymbolTable<'data, E>, StringTable<'data>), ParseError> {
        // Validate entsize before trying to read the table so that we can error early for corrupted files
        Symbol::validate_entsize(self.ehdr.class, shdr.sh_entsize.try_into()?)?;

        // Load the section bytes for the symtab
        // (we want immutable references to both the symtab and its strtab concurrently)
        let (symtab_start, symtab_end) = shdr.get_data_range()?;
        let symtab_buf = self.data.get_bytes(symtab_start..symtab_end)?;

        // Load the section bytes for the strtab
        // (we want immutable references to both the symtab and its strtab concurrently)
        let (strtab_start, strtab_end) = strtab_shdr.get_data_range()?;
        let strtab_buf = self.data.get_bytes(strtab_start..strtab_end)?;

        let symtab = SymbolTable::new(self.ehdr.endianness, self.ehdr.class, symtab_buf);
        let strtab = StringTable::new(strtab_buf);
        Ok((symtab, strtab))
    }

    /// Get the ELF file's `.symtab` and associated strtab (if any)
    pub fn symbol_table(
        &self,
    ) -> Result<Option<(SymbolTable<'data, E>, StringTable<'data>)>, ParseError> {
        let shdrs = match self.section_headers() {
            Some(shdrs) => shdrs,
            None => {
                return Ok(None);
            }
        };

        // Get the symtab header for the symtab. The GABI states there can be zero or one per ELF file.
        let symtab_shdr = match shdrs.iter().find(|shdr| shdr.sh_type == abi::SHT_SYMTAB) {
            Some(shdr) => shdr,
            None => {
                return Ok(None);
            }
        };

        let strtab_shdr = shdrs.get(symtab_shdr.sh_link as usize)?;
        Ok(Some(self.section_data_as_symbol_table(
            &symtab_shdr,
            &strtab_shdr,
        )?))
    }

    /// Get the ELF file's `.dynsym` and associated strtab (if any)
    pub fn dynamic_symbol_table(
        &self,
    ) -> Result<Option<(SymbolTable<'data, E>, StringTable<'data>)>, ParseError> {
        let shdrs = match self.section_headers() {
            Some(shdrs) => shdrs,
            None => {
                return Ok(None);
            }
        };

        // Get the symtab header for the symtab. The GABI states there can be zero or one per ELF file.
        let symtab_shdr = match shdrs.iter().find(|shdr| shdr.sh_type == abi::SHT_DYNSYM) {
            Some(shdr) => shdr,
            None => {
                return Ok(None);
            }
        };

        let strtab_shdr = shdrs.get(symtab_shdr.sh_link as usize)?;
        Ok(Some(self.section_data_as_symbol_table(
            &symtab_shdr,
            &strtab_shdr,
        )?))
    }

}
