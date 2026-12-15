// Wire layouts and packed fields from the Elf32_*/Elf64_* declarations and
// ELF*_R_INFO / ELF*_ST_* macros in glibc <elf.h>. Encode known values first,
// so the oracle never asks the parser for offsets, sizes or byte order.
#![forbid(unsafe_code)]
mod elf_headers;

use elf::{
    ParseError::*,
    compression::CompressionHeader,
    dynamic::Dyn,
    endian::AnyEndian::{self, Big, Little},
    file::Class::{self, ELF32, ELF64},
    gnu_symver::{VerDef, VerDefAux, VerNeed, VerNeedAux},
    note::{Note, NoteGnuAbiTag},
    parse::{ParseAt, ParsingTable},
    relocation::{Rel, Rela},
    section::SectionHeader,
    segment::ProgramHeader,
    symbol::Symbol,
};

fn emit(data: &mut Vec<u8>, e: AnyEndian, n: usize, value: u64) {
    match e {
        Little => data.extend(&value.to_le_bytes()[..n]),
        Big => data.extend(&value.to_be_bytes()[8 - n..]),
    }
}

// Widths in bytes. Negative widths mark signed fields.
const VERSION: i8 = 0;
const RESERVED: i8 = 9;

fn check<T: ParseAt, const N: usize>(
    e: AnyEndian,
    c: Class,
    layout: [i8; N],
    project: impl Fn(T) -> [u64; N],
) -> usize {
    let widths = layout.map(|n| match n {
        VERSION => 2,
        RESERVED => 4,
        _ => n.unsigned_abs() as usize,
    });
    let size = widths.iter().sum::<usize>();
    assert_eq!(T::size_for(c), size);
    assert_eq!(T::validate_entsize(c, size).unwrap(), size);
    for n in [0, size - 1, size + 1, usize::MAX] {
        assert!(
            matches!(T::validate_entsize(c, n), Err(BadEntsize((a,b))) if (a,b) == (n as u64,size as u64))
        );
    }
    let mut buf = Vec::new();
    let expected = [0, 1, 2, 3, 4].map(|row| {
        std::array::from_fn(|i| {
            let n = widths[i];
            let bits = 64 - 8 * n;
            let value = match (layout[i], row) {
                (VERSION, _) => 1,
                (RESERVED, _) | (_, 1) => 0,
                (_, 2) => u64::MAX,
                (_, 3) => 1 << (8 * n - 1),
                (_, 4) => (1 << (8 * n - 1)) - 1,
                _ => 0xb2c341e5697a8d1fu64.rotate_left(5 * i as u32),
            };
            emit(&mut buf, e, n, value);
            if layout[i] < 0 {
                ((value << bits) as i64 >> bits) as u64
            } else {
                value << bits >> bits
            }
        })
    });
    let table = ParsingTable::<_, T>::new(e, c, &buf);
    assert_eq!(table.len(), expected.len());
    assert!(!table.is_empty());
    assert!(matches!(table.get(usize::MAX), Err(IntegerOverflow)));
    assert!(matches!(table.get(6), Err(BadOffset(6))));
    assert!(table.get(expected.len()).is_err());
    for (i, row) in expected.iter().enumerate() {
        assert_eq!(&project(table.get(i).unwrap()), row);
    }
    assert!(table.iter().map(&project).eq(expected));
    assert!(table.into_iter().map(&project).eq(expected));
    let mut overflow = usize::MAX;
    assert!(matches!(
        T::parse_at(e, c, &mut overflow, &buf),
        Err(IntegerOverflow)
    ));
    assert_eq!(overflow, usize::MAX);

    for pad in 0..8 {
        let mut stream = vec![0x55; pad];
        stream.extend(&buf);
        let mut pos = pad;
        for (i, row) in expected.iter().enumerate() {
            assert_eq!(&project(T::parse_at(e, c, &mut pos, &stream).unwrap()), row);
            assert_eq!(pos, pad + (i + 1) * size);
        }
        // At the first incomplete field, report its exact byte range and
        // leave the cursor at that field. Never expose a partial table row.
        let mut start = pad;
        for width in widths {
            let end = start + width;
            for cut in start..end {
                let mut pos = pad;
                assert!(
                    matches!(T::parse_at(e, c, &mut pos, &stream[..cut]), Err(SliceReadError(r)) if r == (start, end))
                );
                assert_eq!(pos, start);
                let partial = ParsingTable::<_, T>::new(e, c, &stream[pad..cut]);
                assert!(
                    partial.is_empty()
                        && partial.get(0).is_err()
                        && partial.iter().next().is_none()
                );
            }
            start = end;
        }
        if layout[0] == VERSION {
            for invalid in [0, 2, 65535] {
                let mut bad = vec![0x55; pad];
                emit(&mut bad, e, 2, invalid);
                bad.extend(&buf[2..size]);
                let mut pos = pad;
                assert!(
                    matches!(T::parse_at(e, c, &mut pos, &bad), Err(UnsupportedVersion((v,1))) if v == invalid)
                );
                assert_eq!(pos, pad + 2);
            }
        }
    }
    size * 8
}

// Keep the ABI layouts and field projections side by side.
#[rustfmt::skip]
fn records(e: AnyEndian, c: Class) -> usize {
    let w = if c == ELF32 { 4 } else { 8 };
    let info = |sym: u32, typ: u32| {
        let bits = if c == ELF32 { 8 } else { 32 };
        assert!(u64::from(typ) < 1u64 << bits);
        (u64::from(sym) << bits) | u64::from(typ)
    };
    let mut cuts = 0;
    macro_rules! record {
        ($layout:expr, |$v:ident: $t:ty| $($field:expr),+) => {
            cuts += check(e, c, $layout, |$v: $t| [$($field as u64),+]);
        };
    }
    record!([4,4,w,w,w,w,4,4,w,w], |s: SectionHeader| s.sh_name, s.sh_type, s.sh_flags, s.sh_addr,
            s.sh_offset, s.sh_size, s.sh_link, s.sh_info, s.sh_addralign, s.sh_entsize);
    if c == ELF32 {
        record!([4;8], |p: ProgramHeader| p.p_type, p.p_offset, p.p_vaddr, p.p_paddr, p.p_filesz,
                p.p_memsz, p.p_flags, p.p_align);
        record!([4;3], |h: CompressionHeader| h.ch_type, h.ch_size, h.ch_addralign);
    } else {
        record!([4,4,8,8,8,8,8,8], |p: ProgramHeader| p.p_type, p.p_flags, p.p_offset, p.p_vaddr,
                p.p_paddr, p.p_filesz, p.p_memsz, p.p_align);
        record!([4,RESERVED,8,8], |h: CompressionHeader| h.ch_type, 0, h.ch_size, h.ch_addralign);
    }
    let sym = if c == ELF32 { [4,4,4,1,1,2] } else { [4,1,1,2,8,8] };
    cuts += check(e, c, sym, |s: Symbol| {
        assert_eq!(s.is_undefined(), s.st_shndx == 0);
        assert_eq!((s.st_bind(), s.st_symtype(), s.st_vis()),
                   (s.st_info / 16, s.st_info % 16, s.st_other % 4));
        let [name,info,other,index] = [s.st_name as u64, s.st_info as u64, s.st_other as u64, s.st_shndx as u64];
        if c == ELF32 { [name, s.st_value, s.st_size, info, other, index] }
        else { [name, info, other, index, s.st_value, s.st_size] }
    });
    cuts += check(e, c, [-w,w], |d: Dyn| {
        assert_eq!(d.d_val(), d.d_ptr());
        [d.d_tag as u64, d.d_val()]
    });
    record!([w,w], |r: Rel| r.r_offset, info(r.r_sym, r.r_type));
    record!([w,w,-w], |r: Rela| r.r_offset, info(r.r_sym, r.r_type), r.r_addend);
    record!([VERSION,2,2,2,4,4,4], |v: VerDef| 1, v.vd_flags, v.vd_ndx, v.vd_cnt, v.vd_hash, v.vd_aux, v.vd_next);
    record!([4;2], |v: VerDefAux| v.vda_name, v.vda_next);
    record!([VERSION,2,4,4,4], |v: VerNeed| 1, v.vn_cnt, v.vn_file, v.vn_aux, v.vn_next);
    record!([4,2,2,4,4], |v: VerNeedAux| v.vna_hash, v.vna_flags, v.vna_other, v.vna_name, v.vna_next);
    record!([4;4], |v: NoteGnuAbiTag| v.os, v.major, v.minor, v.subminor);
    cuts
}

// The private NoteHeader is reachable through Note. Both ELF classes use
// three 32-bit words for Nhdr. Include an unaligned name and a padded offset.
fn note(e: AnyEndian, c: Class) {
    let mut data = vec![0x55; 4];
    for n in [3, 4, 0xa1b2c3d4] {
        emit(&mut data, e, 4, n);
    }
    data.extend(b"AB\0\0abcd");
    for cut in 4..data.len() {
        let mut pos = 4;
        assert!(matches!(
            Note::parse_at(e, c, 4, &mut pos, &data[..cut]),
            Err(SliceReadError(_))
        ));
    }
    let mut pos = 4;
    let Note::Unknown(n) = Note::parse_at(e, c, 4, &mut pos, &data).unwrap() else {
        panic!()
    };
    assert_eq!(pos, data.len());
    assert_eq!(n.n_type, 0xa1b2c3d4);
    assert_eq!(n.name_str().unwrap(), "AB");
    assert_eq!(n.desc, b"abcd");
    assert!(matches!(
        Note::parse_at(e, c, 0, &mut 0, &data),
        Err(UnexpectedAlignment(0))
    ));
    let mut gnu = Vec::new();
    for n in [4, 16, 3] {
        emit(&mut gnu, e, 4, n);
    }
    gnu.extend(b"GNU\0");
    for n in [0, 6, 12, 121] {
        emit(&mut gnu, e, 4, n);
    }
    let Note::GnuBuildId(id) = Note::parse_at(e, c, 4, &mut 0, &gnu).unwrap() else {
        panic!()
    };
    assert_eq!(id.0, &gnu[16..]);
    gnu[8..12].fill(0);
    gnu[if e == Little { 8 } else { 11 }] = 1;
    let Note::GnuAbiTag(tag) = Note::parse_at(e, c, 4, &mut 0, &gnu).unwrap() else {
        panic!()
    };
    assert_eq!(
        (tag.os, tag.major, tag.minor, tag.subminor),
        (0, 6, 12, 121)
    );
}

fn main() {
    elf_headers::check();
    use elf::to_str::*;
    for (label, known, other) in [
        ("ELFOSABI_LINUX", e_osabi_to_str(3), e_osabi_to_str(255)),
        ("SHT_NOBITS", sh_type_to_str(8), sh_type_to_str(13)),
        ("PT_TLS", p_type_to_str(7), p_type_to_str(8)),
        ("STT_FUNC", st_symtype_to_str(2), st_symtype_to_str(15)),
        ("STB_WEAK", st_bind_to_str(2), st_bind_to_str(3)),
        ("STV_PROTECTED", st_vis_to_str(3), st_vis_to_str(4)),
        ("DT_NEEDED", d_tag_to_str(1), d_tag_to_str(-1)),
    ] {
        assert_eq!((known, other), (Some(label), None));
    }
    assert_eq!(BadOffset(42).to_string(), "Bad offset: 0x2A");
    assert_eq!(
        UnexpectedSegmentType((3, 2)).to_string(),
        "Could not interpret segment of type 3 as type 2"
    );
    assert!(std::error::Error::source(&IntegerOverflow).is_none());
    println!("ELF_QUERY_PASS headers, sections, segments, notes, labels and errors");
    let mut cuts = 0;
    for e in [Little, Big] {
        for c in [ELF32, ELF64] {
            cuts += records(e, c);
            note(e, c);
        }
    }
    println!(
        "ELF_PASS 12 public ParseAt types x 2 classes x 2 byte orders x 8 offsets x 5 records, {cuts} truncations plus 80 note truncations"
    );
}
