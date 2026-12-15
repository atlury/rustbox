// Numbers and offsets from the ELF32 and ELF64 wire layouts, independent
// of the parser's size_for methods. Exercise both ordinary and extended counts.
use super::{AnyEndian, Big, ELF32, ELF64, Little, emit};
use elf::{
    ElfBytes,
    ParseError::*,
    file::{FileHeader, parse_ident},
};

fn put(bytes: &mut [u8], e: AnyEndian, start: usize, width: usize, n: u64) {
    let mut encoded = Vec::new();
    emit(&mut encoded, e, width, n);
    bytes[start..start + width].copy_from_slice(&encoded);
}

pub(super) fn check() {
    for (order, enc) in [(Little, 1), (Big, 2)] {
        for (class, tag, w, size, sh, ph) in [(ELF32, 1, 4, 52, 40, 32), (ELF64, 2, 8, 64, 64, 56)]
        {
            let ident = [127, 69, 76, 70, tag, enc, 1, 3, 17, 0, 0, 0, 0, 0, 0, 0];
            let parsed = parse_ident::<AnyEndian>(&ident).unwrap();
            assert_eq!(parsed, (order, class, 3, 17));
            for n in 0..9 {
                assert!(matches!(
                    parse_ident::<AnyEndian>(&ident[..n]),
                    Err(SliceReadError((0, 9)))
                ));
            }
            for n in 9..16 {
                assert_eq!(parse_ident::<AnyEndian>(&ident[..n]).unwrap(), parsed);
            }
            for i in 0..7 {
                let mut broken = ident;
                broken[i] = 255;
                let err = parse_ident::<AnyEndian>(&broken).unwrap_err();
                match (i, err) {
                    (0..=3, BadMagic(found)) => assert_eq!(found, broken[..4]),
                    (4, UnsupportedElfClass(255))
                    | (5, UnsupportedElfEndianness(255))
                    | (6, UnsupportedVersion((255, 1))) => (),
                    _ => panic!("wrong identification error at {i}"),
                }
            }
            let widths = [2, 2, 4, w, w, w, 4, 2, 2, 2, 2, 2, 2];
            let mut file = ident.to_vec();
            let pos = [
                2, 62, 1, 0x10203040, 256, 80, 0xabcd1234, size, ph, 3, sh, 2, 1,
            ]
            .into_iter()
            .zip(widths)
            .map(|(n, width)| {
                let start = file.len();
                emit(&mut file, order, width, n);
                start
            })
            .collect::<Vec<_>>();
            assert_eq!(file.len(), size as usize);
            for cut in 0..16 {
                assert!(matches!(
                    ElfBytes::<AnyEndian>::minimal_parse(&file[..cut]),
                    Err(SliceReadError((0, 16)))
                ));
            }
            for (&start, width) in pos.iter().zip(widths) {
                for cut in start..start + width {
                    assert!(matches!(FileHeader::parse_tail(parsed,&file[16..cut]),
                        Err(SliceReadError(pair)) if pair == (start-16,start+width-16)));
                    assert!(matches!(ElfBytes::<AnyEndian>::minimal_parse(&file[..cut]),
                        Err(SliceReadError(pair)) if pair == (16,size as usize)));
                }
            }
            file.resize((256 + 3 * ph) as usize, 0);
            let parse = |data: &[u8]| {
                ElfBytes::<AnyEndian>::minimal_parse(data).map(|f| {
                    (
                        f.ehdr,
                        f.section_headers().map(|s| s.len()),
                        f.segments().map(|p| p.len()),
                    )
                })
            };
            put(&mut file, order, 80 + sh as usize, 4, 0x11445566);
            put(&mut file, order, 256 + 2 * ph as usize, 4, 0x99663322);
            let (h, s, p) = parse(&file).unwrap();
            assert_eq!((s, p), (Some(2), Some(3)));
            assert_eq!((h.endianness, h.class, h.osabi, h.abiversion), parsed);
            assert_eq!(
                (h.e_type, h.e_machine, h.version, h.e_entry, h.e_flags),
                (2, 62, 1, 0x10203040, 0xabcd1234)
            );
            assert_eq!(
                (h.e_phoff, h.e_shoff, h.e_ehsize, h.e_shstrndx),
                (256, 80, size as u16, 1)
            );
            queries(file.clone(), order, w, sh as usize, pos[5]);
            let mut absent = file.clone();
            for i in [4, 5] {
                put(&mut absent, order, pos[i], w, 0);
            }
            let (_, s, p) = parse(&absent).unwrap();
            assert_eq!((s, p), (None, None));
            for (i, n) in [(8, ph), (10, sh)] {
                let mut bad = file.clone();
                put(&mut bad, order, pos[i], 2, n + 1);
                assert!(matches!(parse(&bad),Err(BadEntsize(pair)) if pair == (n+1,n)));
            }
            put(&mut file, order, pos[11], 2, 0);
            put(&mut file, order, pos[9], 2, 65535);
            let size_at = 80 + 8 + 3 * w;
            put(&mut file, order, size_at, w, 2);
            put(&mut file, order, size_at + w + 4, 4, 3);
            // The first section must be parsed before validating either
            // entry size if the corresponding count is extended.
            let mut broken = file.clone();
            put(&mut broken, order, pos[10], 2, 1);
            assert!(matches!(
                parse(&broken[..81]),
                Err(SliceReadError((80, 84)))
            ));
            put(&mut broken, order, pos[5], w, 0);
            put(&mut broken, order, pos[8], 2, 1);
            assert!(matches!(parse(&broken), Err(BadEntsize((1,n))) if n == ph));
            let parsed = ElfBytes::<AnyEndian>::minimal_parse(&file).unwrap();
            assert_eq!(
                parsed.section_headers().unwrap().get(1).unwrap().sh_name,
                0x11445566
            );
            assert_eq!(
                parsed.segments().unwrap().get(2).unwrap().p_type,
                0x99663322
            );
            let (_, s, p) = parse(&file).unwrap();
            assert_eq!((s, p), (Some(2), Some(3)));
            for (start, end) in [(80, 80 + 2 * sh as usize), (256, file.len())] {
                assert!(
                    matches!(parse(&file[..end-1]),Err(SliceReadError(pair)) if pair == (start,end))
                );
            }
            if w == 8 {
                put(&mut file, order, pos[4], 8, u64::MAX);
                assert!(matches!(parse(&file), Err(IntegerOverflow)));
                put(&mut file, order, pos[4], 8, 256);
                put(&mut file, order, size_at, 8, u64::MAX);
                assert!(matches!(parse(&file), Err(IntegerOverflow)));
            }
        }
    }
}

// Both tables exist here. Segment fallback is only for files without sections.
fn queries(mut file: Vec<u8>, order: AnyEndian, w: usize, sh: usize, shoff: usize) {
    fn parse(data: &[u8]) -> ElfBytes<'_, AnyEndian> {
        ElfBytes::minimal_parse(data).unwrap()
    }
    let set = |f: &mut [u8], i, n, v| put(f, order, i, n, v);
    let row = 80 + sh;
    let dynamic = 2 * w;
    file.resize(640, 0);
    set(&mut file, 256, 4, 2);
    set(&mut file, 256 + w, w, 512);
    set(&mut file, 256 + 4 * w, w, dynamic as u64);
    set(&mut file, 512, w, 1);
    set(&mut file, 512 + w, w, 42);
    let f = parse(&file);
    let seg = f.segments().unwrap().get(0).unwrap();
    assert_eq!(f.segment_data(&seg).unwrap(), &file[512..512 + dynamic]);
    assert!(f.dynamic().unwrap().is_none());
    let mut stripped = file.clone();
    set(&mut stripped, shoff, w, 0);
    let f = parse(&stripped);
    assert_eq!(f.dynamic().unwrap().unwrap().get(0).unwrap().d_val(), 42);
    assert!(f.symbol_table().unwrap().is_none());
    set(&mut file, row, 4, 1);
    set(&mut file, row + 4, 4, 3);
    set(&mut file, row + 8 + 2 * w, w, 480);
    set(&mut file, row + 8 + 3 * w, w, 6);
    file[480..486].copy_from_slice(b"\0test\0");
    let f = parse(&file);
    let mut s = f.section_header_by_name("test").unwrap().unwrap();
    assert!(f.section_header_by_name("other").unwrap().is_none());
    assert_eq!(
        f.section_data_as_strtab(&s).unwrap().get(1).unwrap(),
        "test"
    );
    assert!(matches!(
        f.section_data_as_rels(&s),
        Err(UnexpectedSectionType((3, 9)))
    ));
    assert!(matches!(
        f.section_data_as_relas(&s),
        Err(UnexpectedSectionType((3, 4)))
    ));
    s.sh_offset = 544;
    s.sh_type = 9;
    s.sh_size = 2 * w as u64;
    assert_eq!(f.section_data_as_rels(&s).unwrap().next().unwrap().r_sym, 0);
    s.sh_type = 4;
    s.sh_size += w as u64;
    assert_eq!(
        f.section_data_as_relas(&s)
            .unwrap()
            .next()
            .unwrap()
            .r_addend,
        0
    );
    s.sh_type = 8;
    s.sh_offset = u64::MAX;
    assert_eq!(f.section_data(&s).unwrap(), (&[][..], None));
    for (ty, width) in [(6, dynamic), (2, 8 + 2 * w), (11, 8 + 2 * w)] {
        set(&mut file, row + 4, 4, ty);
        set(&mut file, row + 8 + 2 * w, w, 544);
        set(&mut file, row + 8 + 3 * w, w, width as u64);
        set(&mut file, row + sh - w, w, width as u64);
        let f = parse(&file);
        match ty {
            6 => assert_eq!(f.dynamic().unwrap().unwrap().get(0).unwrap().d_val(), 0),
            2 => assert_eq!(f.symbol_table().unwrap().unwrap().0.len(), 1),
            _ => assert_eq!(f.dynamic_symbol_table().unwrap().unwrap().0.len(), 1),
        }
    }
    set(&mut file, 544, 4, 1);
    set(&mut file, 544 + w, w, 256);
    set(&mut file, 544 + 2 * w, w, 8);
    file[544 + 3 * w..547 + 3 * w].copy_from_slice(b"abc");
    s.sh_offset = 544;
    s.sh_flags = 2048;
    s.sh_type = 1;
    s.sh_size = (3 * w + 3) as u64;
    let f = parse(&file);
    let (payload, h) = f.section_data(&s).unwrap();
    assert_eq!(payload, b"abc");
    assert_eq!(h.unwrap().ch_size, 256);
    s.sh_size -= 4;
    assert!(matches!(f.section_data(&s), Err(SliceReadError(_))));
}
