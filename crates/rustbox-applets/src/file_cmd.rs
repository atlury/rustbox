use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::e2fs_magic::magic_prefix_len;
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::Sys;

use crate::wave30_catalog;

const MAGIC_NO: u32 = 0xF11E_041C;
const MAGIC_VERSION: u32 = 21;
const RECORD_SIZE: usize = 432;

const MAGIC_SYMLINK: u32 = 0x0000_002;
const MAGIC_COMPRESS: u32 = 0x0000_004;
const MAGIC_DEVICES: u32 = 0x0000_008;
const MAGIC_MIME_TYPE: u32 = 0x0000_010;
const MAGIC_CONTINUE: u32 = 0x0000_020;
const MAGIC_PRESERVE_ATIME: u32 = 0x0000_080;
const MAGIC_RAW: u32 = 0x0000_100;
const MAGIC_ERROR: u32 = 0x0000_200;
const MAGIC_MIME_ENCODING: u32 = 0x0000_400;
const MAGIC_MIME: u32 = MAGIC_MIME_TYPE | MAGIC_MIME_ENCODING;
const MAGIC_APPLE: u32 = 0x0000_800;
const MAGIC_EXTENSION: u32 = 0x1000_000;
const MAGIC_COMPRESS_TRANSP: u32 = 0x2000_000;
const MAGIC_NO_COMPRESS_FORK: u32 = 0x4000_000;
const MAGIC_NODESC: u32 = MAGIC_EXTENSION | MAGIC_MIME | MAGIC_APPLE;

const MAGIC_NO_CHECK_COMPRESS: u32 = 0x0001_000;
const MAGIC_NO_CHECK_TAR: u32 = 0x0002_000;
const MAGIC_NO_CHECK_SOFT: u32 = 0x0004_000;
const MAGIC_NO_CHECK_APPTYPE: u32 = 0x0008_000;
const MAGIC_NO_CHECK_ELF: u32 = 0x0010_000;
const MAGIC_NO_CHECK_TEXT: u32 = 0x0020_000;
const MAGIC_NO_CHECK_CDF: u32 = 0x0040_000;
const MAGIC_NO_CHECK_CSV: u32 = 0x0080_000;
const MAGIC_NO_CHECK_TOKENS: u32 = 0x0100_000;
const MAGIC_NO_CHECK_ENCODING: u32 = 0x0200_000;
const MAGIC_NO_CHECK_JSON: u32 = 0x0400_000;
const MAGIC_NO_CHECK_SIMH: u32 = 0x0800_000;

const FLAG_INDIR: u16 = 0x01;
const FLAG_OFFADD: u16 = 0x02;
const FLAG_INDIROFFADD: u16 = 0x04;
const FLAG_UNSIGNED: u16 = 0x08;
const FLAG_NOSPACE: u16 = 0x10;
const FLAG_BINTEST: u16 = 0x20;
const FLAG_TEXTTEST: u16 = 0x40;
const FLAG_OFFNEGATIVE: u16 = 0x80;
const FLAG_OFFPOSITIVE: u16 = 0x100;

const FILE_BYTE: u8 = 1;
const FILE_SHORT: u8 = 2;
const FILE_DEFAULT: u8 = 3;
const FILE_LONG: u8 = 4;
const FILE_STRING: u8 = 5;
const FILE_DATE: u8 = 6;
const FILE_BESHORT: u8 = 7;
const FILE_BELONG: u8 = 8;
const FILE_BEDATE: u8 = 9;
const FILE_LESHORT: u8 = 10;
const FILE_LELONG: u8 = 11;
const FILE_LEDATE: u8 = 12;
const FILE_PSTRING: u8 = 13;
const FILE_LDATE: u8 = 14;
const FILE_BELDATE: u8 = 15;
const FILE_LELDATE: u8 = 16;
const FILE_REGEX: u8 = 17;
const FILE_BESTRING16: u8 = 18;
const FILE_LESTRING16: u8 = 19;
const FILE_SEARCH: u8 = 20;
const FILE_MEDATE: u8 = 21;
const FILE_MELDATE: u8 = 22;
const FILE_MELONG: u8 = 23;
const FILE_QUAD: u8 = 24;
const FILE_LEQUAD: u8 = 25;
const FILE_BEQUAD: u8 = 26;
const FILE_QDATE: u8 = 27;
const FILE_LEQDATE: u8 = 28;
const FILE_BEQDATE: u8 = 29;
const FILE_QLDATE: u8 = 30;
const FILE_LEQLDATE: u8 = 31;
const FILE_BEQLDATE: u8 = 32;
const FILE_FLOAT: u8 = 33;
const FILE_BEFLOAT: u8 = 34;
const FILE_LEFLOAT: u8 = 35;
const FILE_DOUBLE: u8 = 36;
const FILE_BEDOUBLE: u8 = 37;
const FILE_LEDOUBLE: u8 = 38;
const FILE_BEID3: u8 = 39;
const FILE_LEID3: u8 = 40;
const FILE_INDIRECT: u8 = 41;
const FILE_QWDATE: u8 = 42;
const FILE_LEQWDATE: u8 = 43;
const FILE_BEQWDATE: u8 = 44;
const FILE_NAME: u8 = 45;
const FILE_USE: u8 = 46;
const FILE_CLEAR: u8 = 47;
const FILE_DER: u8 = 48;
const FILE_GUID: u8 = 49;
const FILE_LEGUID: u8 = 50;
const FILE_BEGUID: u8 = 51;
const FILE_OFFSET: u8 = 52;
const FILE_MSDOSDATE: u8 = 55;
const FILE_LEMSDOSDATE: u8 = 56;
const FILE_BEMSDOSDATE: u8 = 57;
const FILE_MSDOSTIME: u8 = 58;
const FILE_LEMSDOSTIME: u8 = 59;
const FILE_BEMSDOSTIME: u8 = 60;
const FILE_OCTAL: u8 = 61;

const STRING_COMPACT_WHITESPACE: u32 = 1 << 0;
const STRING_COMPACT_OPTIONAL_WHITESPACE: u32 = 1 << 1;
const STRING_IGNORE_LOWERCASE: u32 = 1 << 2;
const STRING_IGNORE_UPPERCASE: u32 = 1 << 3;
const REGEX_OFFSET_START: u32 = 1 << 4;
const STRING_TEXTTEST: u32 = 1 << 5;
const STRING_BINTEST: u32 = 1 << 6;
const PSTRING_1_BE: u32 = 1 << 7;
const PSTRING_2_BE: u32 = 1 << 8;
const PSTRING_2_LE: u32 = 1 << 9;
const PSTRING_4_BE: u32 = 1 << 10;
const PSTRING_4_LE: u32 = 1 << 11;
const REGEX_LINE_COUNT: u32 = 1 << 11;
const PSTRING_LENGTH_INCLUDES_ITSELF: u32 = 1 << 12;
const STRING_TRIM: u32 = 1 << 13;
const STRING_FULL_WORD: u32 = 1 << 14;
const INDIRECT_RELATIVE: u32 = 1 << 0;

const COND_ELIF: u8 = 2;
const COND_ELSE: u8 = 3;

const OP_MASK: u8 = 0x07;
const OP_SIGNED: u8 = 0x20;
const OP_INVERSE: u8 = 0x40;
const OP_INDIRECT: u8 = 0x80;

#[derive(Clone)]
struct MagicEntry {
    flag: u16,
    cont_level: u8,
    reln: u8,
    vallen: u8,
    mtype: u8,
    in_type: u8,
    in_op: u8,
    mask_op: u8,
    cond: u8,
    offset: i32,
    in_offset: i32,
    num_mask: u64,
    str_range: u32,
    str_flags: u32,
    val_raw: [u8; 128],
    desc: Vec<u8>,
    mimetype: Vec<u8>,
    apple: [u8; 8],
    ext: Vec<u8>,
}

struct MagicDb {
    set0: Vec<MagicEntry>,
    set1: Vec<MagicEntry>,
    names: Vec<(Vec<u8>, usize, usize)>,
}

#[derive(Clone, Copy, Default)]
struct LevelInfo {
    off: i32,
    got_match: bool,
    last_match: bool,
}

#[derive(Clone)]
struct MagicState {
    flags: u32,
    mode: u32,
    bytes_max: usize,
    indir_max: u16,
    name_max: u16,
    regex_max: usize,
    encoding_max: usize,
    budget: rustbox_core::limits::ResourceBudget,
    offset: u32,
    eoffset: i32,
    val_buf: [u8; 128],
    search_start: usize,
    search_len: usize,
    search_rm_len: usize,
    levels: Vec<LevelInfo>,
    out: Vec<u8>,
    had_err: bool,
}

impl MagicState {
    fn new(
        flags: u32,
        bytes_max: usize,
        indir_max: u16,
        name_max: u16,
        regex_max: usize,
        encoding_max: usize,
        budget: rustbox_core::limits::ResourceBudget,
    ) -> Self {
        let cap_nest = budget.max_nesting.min(u16::MAX as u32) as u16;
        let eff_bytes_max = bytes_max.min(budget.max_item_bytes.min(usize::MAX as u64) as usize);
        Self {
            flags,
            mode: 0,
            bytes_max: eff_bytes_max,
            indir_max: indir_max.min(cap_nest),
            name_max: name_max.min(cap_nest.saturating_mul(2).max(cap_nest)),
            regex_max,
            encoding_max,
            budget,
            offset: 0,
            eoffset: 0,
            val_buf: [0u8; 128],
            search_start: 0,
            search_len: 0,
            search_rm_len: 0,
            levels: vec![LevelInfo::default(); 2],
            out: Vec::new(),
            had_err: false,
        }
    }

    fn ensure_level(&mut self, level: usize) {
        while self.levels.len() <= level {
            self.levels.push(LevelInfo::default());
        }
    }

    fn push_bytes(&mut self, s: &[u8]) {
        self.out.extend_from_slice(s);
    }

    fn push_sep(&mut self, firstline: bool) {
        if !firstline {
            self.out.extend_from_slice(b"\n- ");
        }
    }

    fn trim_separator(&mut self) {
        if self.out.ends_with(b"\n- ") {
            let new_len = self.out.len() - 3;
            self.out.truncate(new_len);
        }
    }
}

fn cstr(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

fn read_u16_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn read_u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_i32_le(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn read_u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_be(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_u32_me(b: &[u8]) -> u32 {
    ((b[1] as u32) << 24) | ((b[0] as u32) << 16) | ((b[3] as u32) << 8) | (b[2] as u32)
}

fn decompress_raw(z: &[u8], expected: usize) -> Option<Vec<u8>> {
    zlib_decompress(z, expected.saturating_add(64)).ok()
}

fn emit_cat_out(sys: &mut dyn Sys, out_z: &[u8], out_len: usize, err_z: &[u8], err_len: usize) {
    if let Some(b) = decompress_raw(out_z, out_len) {
        let _ = sys.write_fd(1, &b);
    }
    if !err_z.is_empty() {
        if let Some(b) = decompress_raw(err_z, err_len) {
            let _ = sys.write_fd(2, &b);
        }
    }
}

fn parse_magic_record(rec: &[u8]) -> MagicEntry {
    let mut val_raw = [0u8; 128];
    val_raw.copy_from_slice(&rec[32..160]);
    let mut apple = [0u8; 8];
    apple.copy_from_slice(&rec[304..312]);
    MagicEntry {
        flag: read_u16_le(&rec[0..2]),
        cont_level: rec[2],
        reln: rec[4],
        vallen: rec[5],
        mtype: rec[6],
        in_type: rec[7],
        in_op: rec[8],
        mask_op: rec[9],
        cond: rec[10],
        offset: read_i32_le(&rec[12..16]),
        in_offset: read_i32_le(&rec[16..20]),
        num_mask: read_u64_le(&rec[24..32]),
        str_range: read_u32_le(&rec[24..28]),
        str_flags: read_u32_le(&rec[28..32]),
        val_raw,
        desc: cstr(&rec[160..224]).to_vec(),
        mimetype: cstr(&rec[224..304]).to_vec(),
        apple,
        ext: cstr(&rec[312..432]).to_vec(),
    }
}

fn parse_mgc_bytes(data: &[u8]) -> Option<MagicDb> {
    if data.len() < RECORD_SIZE || magic_prefix_len(0, 16, data.len()) < 16 {
        return None;
    }
    if read_u32_le(&data[0..4]) != MAGIC_NO || read_u32_le(&data[4..8]) != MAGIC_VERSION {
        return None;
    }
    let n0 = read_u32_le(&data[8..12]) as usize;
    let n1 = read_u32_le(&data[12..16]) as usize;
    if data.len() < (1 + n0 + n1) * RECORD_SIZE {
        return None;
    }
    let mut set0 = Vec::with_capacity(n0);
    for i in 0..n0 {
        let start = (1 + i) * RECORD_SIZE;
        set0.push(parse_magic_record(&data[start..start + RECORD_SIZE]));
    }
    let mut set1 = Vec::with_capacity(n1);
    for i in 0..n1 {
        let start = (1 + n0 + i) * RECORD_SIZE;
        set1.push(parse_magic_record(&data[start..start + RECORD_SIZE]));
    }
    let mut names = Vec::new();
    let mut i = 0usize;
    while i < set1.len() {
        if set1[i].cont_level == 0 {
            let start = i;
            i += 1;
            while i < set1.len() && set1[i].cont_level > 0 {
                i += 1;
            }
            if set1[start].mtype == FILE_NAME {
                let name = cstr(&set1[start].val_raw).to_vec();
                names.push((name, start, i - start));
            }
        } else {
            i += 1;
        }
    }
    Some(MagicDb { set0, set1, names })
}

fn read_all_file(sys: &mut dyn Sys, path: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let fd = sys.open_file_read(path).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let want = if max_bytes == usize::MAX {
            buf.len()
        } else {
            let rem = max_bytes.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            rem.min(buf.len())
        };
        match sys.read_fd(fd, &mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => {
                let _ = sys.close_fd(fd);
                return None;
            }
        }
    }
    let _ = sys.close_fd(fd);
    Some(out)
}

fn load_magic_db(sys: &mut dyn Sys, magic_arg: Option<&[u8]>) -> Option<(MagicDb, Vec<u8>)> {
    if let Some(arg) = magic_arg {
        let mut loaded = Vec::new();
        let mut last_path = Vec::new();
        for item in arg.split(|&b| b == b':') {
            if item.is_empty() {
                continue;
            }
            let mut candidates = Vec::new();
            candidates.push(item.to_vec());
            let mut with_ext = item.to_vec();
            with_ext.extend_from_slice(b".mgc");
            candidates.push(with_ext);
            let mut in_dir = item.to_vec();
            in_dir.extend_from_slice(b"/magic.mgc");
            candidates.push(in_dir);
            for cand in candidates {
                if let Some(bytes) = read_all_file(sys, &cand, usize::MAX) {
                    if let Some(db) = parse_mgc_bytes(&bytes) {
                        last_path = cand;
                        loaded.push(db);
                        break;
                    }
                }
            }
        }
        if let Some(db) = loaded.into_iter().next() {
            return Some((db, last_path));
        }
        return None;
    }
    let mgc = decompress_raw(wave30_catalog::FILE_MAGIC_MGC_ZLIB, wave30_catalog::FILE_MAGIC_MGC_LEN)?;
    let db = parse_mgc_bytes(&mgc)?;
    Some((db, b"/rustbox-file/canonical-gcc/magic/magic.mgc".to_vec()))
}

fn is_string_type(t: u8) -> bool {
    matches!(
        t,
        FILE_STRING | FILE_PSTRING | FILE_BESTRING16 | FILE_LESTRING16 | FILE_REGEX | FILE_SEARCH
            | FILE_INDIRECT | FILE_NAME | FILE_USE | FILE_OCTAL
    )
}

fn cvt_flip(t: u8, flip: bool) -> u8 {
    if !flip {
        return t;
    }
    match t {
        FILE_BESHORT => FILE_LESHORT,
        FILE_BELONG => FILE_LELONG,
        FILE_BEDATE => FILE_LEDATE,
        FILE_BELDATE => FILE_LELDATE,
        FILE_BEQUAD => FILE_LEQUAD,
        FILE_BEQDATE => FILE_LEQDATE,
        FILE_BEQLDATE => FILE_LEQLDATE,
        FILE_BEQWDATE => FILE_LEQWDATE,
        FILE_LESHORT => FILE_BESHORT,
        FILE_LELONG => FILE_BELONG,
        FILE_LEDATE => FILE_BEDATE,
        FILE_LELDATE => FILE_BELDATE,
        FILE_LEQUAD => FILE_BEQUAD,
        FILE_LEQDATE => FILE_BEQDATE,
        FILE_LEQLDATE => FILE_BEQLDATE,
        FILE_LEQWDATE => FILE_BEQWDATE,
        FILE_BEFLOAT => FILE_LEFLOAT,
        FILE_LEFLOAT => FILE_BEFLOAT,
        FILE_BEDOUBLE => FILE_LEDOUBLE,
        FILE_LEDOUBLE => FILE_BEDOUBLE,
        FILE_BEMSDOSDATE => FILE_LEMSDOSDATE,
        FILE_LEMSDOSDATE => FILE_BEMSDOSDATE,
        FILE_BEMSDOSTIME => FILE_LEMSDOSTIME,
        FILE_LEMSDOSTIME => FILE_BEMSDOSTIME,
        _ => t,
    }
}

fn sext(is_signed: bool, bits: u32, v: u64) -> i64 {
    if !is_signed || bits >= 64 {
        return v as i64;
    }
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn cvt_id3(v: u32) -> i64 {
    let r = (v & 0x7f)
        | (((v >> 8) & 0x7f) << 7)
        | (((v >> 16) & 0x7f) << 14)
        | (((v >> 24) & 0x7f) << 21);
    r as i64
}

fn do_ops(in_op: u8, lhs: i64, off: i64) -> Option<u32> {
    if lhs >= u32::MAX as i64 || lhs <= i32::MIN as i64 || off >= u32::MAX as i64 || off <= i32::MIN as i64 {
        return None;
    }
    let mut offset = if off != 0 {
        match in_op & OP_MASK {
            0 => lhs & off,
            1 => lhs | off,
            2 => lhs ^ off,
            3 => lhs.wrapping_add(off),
            4 => lhs.wrapping_sub(off),
            5 => lhs.wrapping_mul(off),
            6 => lhs.checked_div(off)?,
            7 => lhs.checked_rem(off)?,
            _ => lhs,
        }
    } else {
        lhs
    };
    if (in_op & OP_INVERSE) != 0 {
        offset = !offset;
    }
    if offset < 0 || offset >= u32::MAX as i64 {
        return None;
    }
    Some(offset as u32)
}

fn apply_mask_u8(val: u8, mask: u64, mask_op: u8, unsigned: bool) -> Option<u8> {
    let mut v = val;
    if mask != 0 {
        let op = mask_op & OP_MASK;
        if unsigned {
            let m = mask as u8;
            v = match op {
                0 => v & m,
                1 => v | m,
                2 => v ^ m,
                3 => v.wrapping_add(m),
                4 => v.wrapping_sub(m),
                5 => v.wrapping_mul(m),
                6 => v.checked_div(m)?,
                7 => v.checked_rem(m)?,
                _ => v,
            };
        } else {
            let mut sv = v as i8;
            let sm = mask as i8;
            sv = match op {
                0 => sv & sm,
                1 => sv | sm,
                2 => sv ^ sm,
                3 => sv.wrapping_add(sm),
                4 => sv.wrapping_sub(sm),
                5 => sv.wrapping_mul(sm),
                6 => sv.checked_div(sm)?,
                7 => sv.checked_rem(sm)?,
                _ => sv,
            };
            v = sv as u8;
        }
    }
    if (mask_op & OP_INVERSE) != 0 {
        v = !v;
    }
    Some(v)
}

fn apply_mask_u16(val: u16, mask: u64, mask_op: u8, unsigned: bool) -> Option<u16> {
    let mut v = val;
    if mask != 0 {
        let op = mask_op & OP_MASK;
        if unsigned {
            let m = mask as u16;
            v = match op {
                0 => v & m,
                1 => v | m,
                2 => v ^ m,
                3 => v.wrapping_add(m),
                4 => v.wrapping_sub(m),
                5 => v.wrapping_mul(m),
                6 => v.checked_div(m)?,
                7 => v.checked_rem(m)?,
                _ => v,
            };
        } else {
            let mut sv = v as i16;
            let sm = mask as i16;
            sv = match op {
                0 => sv & sm,
                1 => sv | sm,
                2 => sv ^ sm,
                3 => sv.wrapping_add(sm),
                4 => sv.wrapping_sub(sm),
                5 => sv.wrapping_mul(sm),
                6 => sv.checked_div(sm)?,
                7 => sv.checked_rem(sm)?,
                _ => sv,
            };
            v = sv as u16;
        }
    }
    if (mask_op & OP_INVERSE) != 0 {
        v = !v;
    }
    Some(v)
}

fn apply_mask_u32(val: u32, mask: u64, mask_op: u8, unsigned: bool) -> Option<u32> {
    let mut v = val;
    if mask != 0 {
        let op = mask_op & OP_MASK;
        if unsigned {
            let m = mask as u32;
            v = match op {
                0 => v & m,
                1 => v | m,
                2 => v ^ m,
                3 => v.wrapping_add(m),
                4 => v.wrapping_sub(m),
                5 => v.wrapping_mul(m),
                6 => v.checked_div(m)?,
                7 => v.checked_rem(m)?,
                _ => v,
            };
        } else {
            let mut sv = v as i32;
            let sm = mask as i32;
            sv = match op {
                0 => sv & sm,
                1 => sv | sm,
                2 => sv ^ sm,
                3 => sv.wrapping_add(sm),
                4 => sv.wrapping_sub(sm),
                5 => sv.wrapping_mul(sm),
                6 => sv.checked_div(sm)?,
                7 => sv.checked_rem(sm)?,
                _ => sv,
            };
            v = sv as u32;
        }
    }
    if (mask_op & OP_INVERSE) != 0 {
        v = !v;
    }
    Some(v)
}

fn apply_mask_u64(val: u64, mask: u64, mask_op: u8, unsigned: bool) -> Option<u64> {
    let mut v = val;
    if mask != 0 {
        let op = mask_op & OP_MASK;
        if unsigned {
            let m = mask;
            v = match op {
                0 => v & m,
                1 => v | m,
                2 => v ^ m,
                3 => v.wrapping_add(m),
                4 => v.wrapping_sub(m),
                5 => v.wrapping_mul(m),
                6 => v.checked_div(m)?,
                7 => v.checked_rem(m)?,
                _ => v,
            };
        } else {
            let mut sv = v as i64;
            let sm = mask as i64;
            sv = match op {
                0 => sv & sm,
                1 => sv | sm,
                2 => sv ^ sm,
                3 => sv.wrapping_add(sm),
                4 => sv.wrapping_sub(sm),
                5 => sv.wrapping_mul(sm),
                6 => sv.checked_div(sm)?,
                7 => sv.checked_rem(sm)?,
                _ => sv,
            };
            v = sv as u64;
        }
    }
    if (mask_op & OP_INVERSE) != 0 {
        v = !v;
    }
    Some(v)
}

fn pstring_len_size(m: &MagicEntry) -> Option<usize> {
    if (m.str_flags & PSTRING_1_BE) != 0 || (m.str_flags & 0xff80) == 0 {
        Some(1)
    } else if (m.str_flags & (PSTRING_2_BE | PSTRING_2_LE)) != 0 {
        Some(2)
    } else if (m.str_flags & (PSTRING_4_BE | PSTRING_4_LE)) != 0 {
        Some(4)
    } else {
        None
    }
}

fn pstring_get_len(m: &MagicEntry, buf: &[u8]) -> Option<usize> {
    let raw = if (m.str_flags & PSTRING_2_BE) != 0 {
        if buf.len() < 2 { return None; }
        u16::from_be_bytes([buf[0], buf[1]]) as usize
    } else if (m.str_flags & PSTRING_2_LE) != 0 {
        if buf.len() < 2 { return None; }
        u16::from_le_bytes([buf[0], buf[1]]) as usize
    } else if (m.str_flags & PSTRING_4_BE) != 0 {
        if buf.len() < 4 { return None; }
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize
    } else if (m.str_flags & PSTRING_4_LE) != 0 {
        if buf.len() < 4 { return None; }
        u32::from_le_bytes([buf[0], buf[1], b0_safe(buf, 2), b0_safe(buf, 3)]) as usize
    } else {
        if buf.is_empty() { return None; }
        buf[0] as usize
    };
    if (m.str_flags & PSTRING_LENGTH_INCLUDES_ITSELF) != 0 {
        let lsz = pstring_len_size(m)?;
        Some(raw.saturating_sub(lsz))
    } else {
        Some(raw)
    }
}

fn b0_safe(b: &[u8], i: usize) -> u8 {
    b.get(i).copied().unwrap_or(0)
}

fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn file_strncmp(s1: &[u8], s2: &[u8], len: usize, maxlen: usize, flags: u32) -> i32 {
    let ws = flags & (STRING_COMPACT_WHITESPACE | STRING_COMPACT_OPTIONAL_WHITESPACE);
    let eb = if ws != 0 { maxlen } else { len }.min(s2.len());
    let mut ai = 0usize;
    let mut bi = 0usize;
    let mut rem = len;
    if (flags & !STRING_BINTEST & !STRING_TEXTTEST) == 0 {
        while rem > 0 {
            let ca = s1.get(ai).copied().unwrap_or(0);
            let cb = s2.get(bi).copied().unwrap_or(0);
            ai += 1;
            bi += 1;
            let diff = cb as i32 - ca as i32;
            if diff != 0 {
                return diff;
            }
            rem -= 1;
        }
        return 0;
    }
    while rem > 0 {
        if bi >= eb && ai < len {
            return 1;
        }
        let ca = s1.get(ai).copied().unwrap_or(0);
        if (flags & STRING_IGNORE_LOWERCASE) != 0 && ca.is_ascii_lowercase() {
            let cb = s2.get(bi).copied().unwrap_or(0).to_ascii_lowercase();
            ai += 1;
            bi += 1;
            if cb != ca {
                return cb as i32 - ca as i32;
            }
        } else if (flags & STRING_IGNORE_UPPERCASE) != 0 && ca.is_ascii_uppercase() {
            let cb = s2.get(bi).copied().unwrap_or(0).to_ascii_uppercase();
            ai += 1;
            bi += 1;
            if cb != ca {
                return cb as i32 - ca as i32;
            }
        } else if (flags & STRING_COMPACT_WHITESPACE) != 0 && is_ascii_space(ca) {
            ai += 1;
            if bi < eb && is_ascii_space(s2[bi]) {
                bi += 1;
                let next_a = s1.get(ai).copied().unwrap_or(0);
                if !is_ascii_space(next_a) {
                    while bi < eb && is_ascii_space(s2[bi]) {
                        bi += 1;
                    }
                }
            } else {
                return 1;
            }
        } else if (flags & STRING_COMPACT_OPTIONAL_WHITESPACE) != 0 && is_ascii_space(ca) {
            ai += 1;
            while bi < eb && is_ascii_space(s2[bi]) {
                bi += 1;
            }
        } else {
            let cb = s2.get(bi).copied().unwrap_or(0);
            ai += 1;
            bi += 1;
            if cb != ca {
                return cb as i32 - ca as i32;
            }
        }
        rem -= 1;
    }
    if (flags & STRING_FULL_WORD) != 0 {
        if let Some(&ch) = s2.get(bi) {
            if ch != 0 && !is_ascii_space(ch) {
                return 1;
            }
        }
    }
    0
}

fn sign_extend(m: &MagicEntry, flip: bool, v: u64) -> u64 {
    if (m.flag & FLAG_UNSIGNED) != 0 {
        return v;
    }
    match cvt_flip(m.mtype, flip) {
        FILE_BYTE => (v as u8 as i8 as i64) as u64,
        FILE_SHORT | FILE_BESHORT | FILE_LESHORT | FILE_MSDOSDATE | FILE_BEMSDOSDATE
        | FILE_LEMSDOSDATE | FILE_MSDOSTIME | FILE_BEMSDOSTIME | FILE_LEMSDOSTIME => {
            (v as u16 as i16 as i64) as u64
        }
        FILE_LONG | FILE_BELONG | FILE_LELONG | FILE_MELONG | FILE_DATE | FILE_BEDATE
        | FILE_LEDATE | FILE_MEDATE | FILE_LDATE | FILE_BELDATE | FILE_LELDATE
        | FILE_MELDATE => (v as u32 as i32 as i64) as u64,
        _ => v,
    }
}

fn mcopy_into_state(
    ms: &mut MagicState,
    m: &MagicEntry,
    s: &[u8],
    offset: u32,
    flip: bool,
    indir: bool,
) {
    let t = cvt_flip(m.mtype, flip);
    let mut size = 128usize;
    if !indir {
        match t {
            FILE_DER | FILE_SEARCH => {
                let off = (offset as usize).min(s.len());
                ms.search_start = off;
                ms.search_len = s.len() - off;
                ms.search_rm_len = 0;
                return;
            }
            FILE_REGEX => {
                if (offset as usize) > s.len() {
                    ms.search_start = 0;
                    ms.search_len = 0;
                    return;
                }
                let off = offset as usize;
                let avail = s.len() - off;
                let mut bytecnt = if (m.str_flags & REGEX_LINE_COUNT) != 0 {
                    (m.str_range as usize).saturating_mul(80)
                } else {
                    m.str_range as usize
                };
                if bytecnt == 0 || bytecnt > avail {
                    bytecnt = avail;
                }
                if bytecnt > ms.regex_max {
                    bytecnt = ms.regex_max;
                }
                let mut last = off + bytecnt;
                if (m.str_flags & REGEX_LINE_COUNT) != 0 {
                    let mut lines = m.str_range as usize;
                    let mut pos = off;
                    let end = off + bytecnt;
                    while lines > 0 && pos < end {
                        if s[pos] == b'\n' {
                            lines -= 1;
                            pos += 1;
                            last = pos;
                        } else if s[pos] == b'\r' {
                            lines -= 1;
                            pos += 1;
                            if pos < end && s[pos] == b'\n' {
                                pos += 1;
                            }
                            last = pos;
                        } else {
                            pos += 1;
                        }
                    }
                    if lines > 0 {
                        last = end;
                    }
                }
                ms.search_start = off;
                ms.search_len = last - off;
                ms.search_rm_len = 0;
                return;
            }
            FILE_BESTRING16 | FILE_LESTRING16 => {
                ms.val_buf.fill(0);
                let mut src = offset as usize;
                if t == FILE_BESTRING16 {
                    src = src.saturating_add(1);
                }
                if (offset as usize) >= s.len() {
                    return;
                }
                let mut dst = 0usize;
                while src < s.len() && dst < 127 {
                    let mut ch = s[src];
                    if ch == 0 {
                        let other_nonzero = if t == FILE_BESTRING16 {
                            src > 0 && s[src - 1] != 0
                        } else {
                            src + 1 < s.len() && s[src + 1] != 0
                        };
                        if other_nonzero {
                            ch = b' ';
                        }
                    }
                    ms.val_buf[dst] = ch;
                    dst += 1;
                    src += 2;
                }
                ms.val_buf[dst] = 0;
                return;
            }
            FILE_STRING | FILE_PSTRING => {
                if m.str_range != 0 && (m.str_range as usize) < size {
                    size = m.str_range as usize;
                }
            }
            FILE_OFFSET => {
                ms.val_buf.fill(0);
                ms.val_buf[0..8].copy_from_slice(&(offset as u64).to_le_bytes());
                return;
            }
            _ => {}
        }
    }
    ms.val_buf.fill(0);
    let off = offset as usize;
    if off < s.len() {
        let take = (s.len() - off).min(size);
        ms.val_buf[..take].copy_from_slice(&s[off..off + take]);
    }
}

fn mconvert_state(ms: &mut MagicState, m: &MagicEntry, flip: bool) -> bool {
    let t = cvt_flip(m.mtype, flip);
    let unsigned = (m.flag & FLAG_UNSIGNED) != 0;
    match t {
        FILE_BYTE => {
            let Some(v) = apply_mask_u8(ms.val_buf[0], m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0] = v;
            true
        }
        FILE_SHORT | FILE_MSDOSDATE | FILE_MSDOSTIME => {
            let v = read_u16_le(&ms.val_buf[0..2]);
            let Some(m_v) = apply_mask_u16(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..2].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_BESHORT | FILE_BEMSDOSDATE | FILE_BEMSDOSTIME => {
            let v = read_u16_be(&ms.val_buf[0..2]);
            let Some(m_v) = apply_mask_u16(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..2].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_LESHORT | FILE_LEMSDOSDATE | FILE_LEMSDOSTIME => {
            let v = read_u16_le(&ms.val_buf[0..2]);
            let Some(m_v) = apply_mask_u16(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..2].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_LONG | FILE_DATE | FILE_LDATE => {
            let v = read_u32_le(&ms.val_buf[0..4]);
            let Some(m_v) = apply_mask_u32(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..4].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_BELONG | FILE_BEDATE | FILE_BELDATE => {
            let v = read_u32_be(&ms.val_buf[0..4]);
            let Some(m_v) = apply_mask_u32(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..4].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_LELONG | FILE_LEDATE | FILE_LELDATE => {
            let v = read_u32_le(&ms.val_buf[0..4]);
            let Some(m_v) = apply_mask_u32(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..4].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_MELONG | FILE_MEDATE | FILE_MELDATE => {
            let v = read_u32_me(&ms.val_buf[0..4]);
            let Some(m_v) = apply_mask_u32(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..4].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_QUAD | FILE_QDATE | FILE_QLDATE | FILE_QWDATE | FILE_OFFSET | FILE_LEQUAD
        | FILE_LEQDATE | FILE_LEQLDATE | FILE_LEQWDATE => {
            let v = read_u64_le(&ms.val_buf[0..8]);
            let Some(m_v) = apply_mask_u64(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..8].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_BEQUAD | FILE_BEQDATE | FILE_BEQLDATE | FILE_BEQWDATE => {
            let v = read_u64_be(&ms.val_buf[0..8]);
            let Some(m_v) = apply_mask_u64(v, m.num_mask, m.mask_op, unsigned) else {
                return false;
            };
            ms.val_buf[0..8].copy_from_slice(&m_v.to_le_bytes());
            true
        }
        FILE_FLOAT | FILE_LEFLOAT => {
            let v = read_u32_le(&ms.val_buf[0..4]);
            ms.val_buf[0..4].copy_from_slice(&v.to_le_bytes());
            true
        }
        FILE_BEFLOAT => {
            let v = read_u32_be(&ms.val_buf[0..4]);
            ms.val_buf[0..4].copy_from_slice(&v.to_le_bytes());
            true
        }
        FILE_DOUBLE | FILE_LEDOUBLE => {
            let v = read_u64_le(&ms.val_buf[0..8]);
            ms.val_buf[0..8].copy_from_slice(&v.to_le_bytes());
            true
        }
        FILE_BEDOUBLE => {
            let v = read_u64_be(&ms.val_buf[0..8]);
            ms.val_buf[0..8].copy_from_slice(&v.to_le_bytes());
            true
        }
        FILE_STRING | FILE_BESTRING16 | FILE_LESTRING16 | FILE_OCTAL => {
            ms.val_buf[127] = 0;
            true
        }
        FILE_PSTRING => {
            let Some(sz) = pstring_len_size(m) else {
                return false;
            };
            let Some(mut plen) = pstring_get_len(m, &ms.val_buf) else {
                return false;
            };
            let max_s = 128 - sz;
            if plen >= max_s {
                plen = max_s;
            }
            for i in 0..plen {
                ms.val_buf[i] = ms.val_buf[sz + i];
            }
            if plen < 128 {
                ms.val_buf[plen] = 0;
            }
            true
        }
        FILE_REGEX | FILE_SEARCH | FILE_DEFAULT | FILE_CLEAR | FILE_NAME | FILE_USE | FILE_DER
        | FILE_GUID | FILE_LEGUID | FILE_BEGUID => true,
        _ => false,
    }
}

// Lightweight POSIX ERE matcher for FILE_REGEX rules in magic.mgc.
fn regex_find(pat: &[u8], text: &[u8], icase: bool) -> Option<(usize, usize)> {
    let anchored_start = pat.starts_with(b"^");
    let p_body = if anchored_start { &pat[1..] } else { pat };
    if anchored_start {
        if let Some(end) = ere_match_here(p_body, text, 0, icase, false) {
            return Some((0, end));
        }
        // Scan after newlines if multiline mode.
        for (i, &b) in text.iter().enumerate() {
            if b == b'\n' {
                if let Some(end) = ere_match_here(p_body, text, i + 1, icase, false) {
                    return Some((i + 1, end));
                }
            }
        }
        return None;
    }
    for start in 0..=text.len() {
        if let Some(end) = ere_match_here(p_body, text, start, icase, true) {
            return Some((start, end));
        }
    }
    None
}

fn split_top_alt(pat: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_bracket = false;
    let mut esc = false;
    let mut last = 0usize;
    let mut i = 0usize;
    while i < pat.len() {
        let b = pat[i];
        if esc {
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else if in_bracket {
            if b == b']' {
                in_bracket = false;
            }
        } else if b == b'[' {
            in_bracket = true;
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
        } else if b == b'|' && depth == 0 {
            parts.push(&pat[last..i]);
            last = i + 1;
        }
        i += 1;
    }
    parts.push(&pat[last..]);
    parts
}

fn byte_eq(a: u8, b: u8, icase: bool) -> bool {
    if icase {
        a.to_ascii_lowercase() == b.to_ascii_lowercase()
    } else {
        a == b
    }
}

fn match_bracket(spec: &[u8], ch: u8, icase: bool) -> bool {
    let mut idx = 0usize;
    let neg = spec.first() == Some(&b'^');
    if neg {
        if ch == b'\n' {
            return false;
        }
        idx += 1;
    }
    let mut matched = false;
    while idx < spec.len() {
        if spec[idx..].starts_with(b"[:") {
            if let Some(end_rel) = spec[idx + 2..].windows(2).position(|w| w == b":]") {
                let cls = &spec[idx + 2..idx + 2 + end_rel];
                let hit = match cls {
                    b"digit" => ch.is_ascii_digit(),
                    b"alpha" => ch.is_ascii_alphabetic(),
                    b"alnum" => ch.is_ascii_alphanumeric(),
                    b"space" => is_ascii_space(ch),
                    b"blank" => ch == b' ' || ch == b'\t',
                    b"upper" => ch.is_ascii_uppercase() || (icase && ch.is_ascii_lowercase()),
                    b"lower" => ch.is_ascii_lowercase() || (icase && ch.is_ascii_uppercase()),
                    b"xdigit" => ch.is_ascii_hexdigit(),
                    b"print" => (0x20..=0x7e).contains(&ch),
                    b"graph" => (0x21..=0x7e).contains(&ch),
                    b"punct" => ch.is_ascii_punctuation(),
                    b"cntrl" => ch < 0x20 || ch == 0x7f,
                    _ => false,
                };
                if hit {
                    matched = true;
                }
                idx += 4 + end_rel;
                continue;
            }
        }
        let lo = spec[idx];
        if idx + 2 < spec.len() && spec[idx + 1] == b'-' && idx + 2 != spec.len() - 0 {
            let hi = spec[idx + 2];
            if icase {
                let c = ch.to_ascii_lowercase();
                if c >= lo.to_ascii_lowercase() && c <= hi.to_ascii_lowercase() {
                    matched = true;
                }
            } else if ch >= lo && ch <= hi {
                matched = true;
            }
            idx += 3;
        } else {
            if byte_eq(lo, ch, icase) {
                matched = true;
            }
            idx += 1;
        }
    }
    if neg { !matched } else { matched }
}

fn parse_quantifier(pat: &[u8]) -> (usize, usize, usize) {
    if pat.is_empty() {
        return (1, 1, 0);
    }
    match pat[0] {
        b'*' => (0, usize::MAX, 1),
        b'+' => (1, usize::MAX, 1),
        b'?' => (0, 1, 1),
        b'{' => {
            if let Some(close) = pat.iter().position(|&b| b == b'}') {
                let inner = &pat[1..close];
                if let Some(comma) = inner.iter().position(|&b| b == b',') {
                    let min = parse_dec_usize(&inner[..comma]).unwrap_or(0);
                    let max = if comma + 1 == inner.len() {
                        usize::MAX
                    } else {
                        parse_dec_usize(&inner[comma + 1..]).unwrap_or(min)
                    };
                    return (min, max, close + 1);
                } else if let Some(n) = parse_dec_usize(inner) {
                    return (n, n, close + 1);
                }
            }
            (1, 1, 0)
        }
        _ => (1, 1, 0),
    }
}

fn parse_dec_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0usize;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(v)
}

fn ere_match_here(pat: &[u8], text: &[u8], pos: usize, icase: bool, _top: bool) -> Option<usize> {
    let alts = split_top_alt(pat);
    if alts.len() > 1 {
        for alt in alts {
            if let Some(end) = ere_match_here(alt, text, pos, icase, false) {
                return Some(end);
            }
        }
        return None;
    }
    if pat.is_empty() {
        return Some(pos);
    }
    if pat == b"$" {
        if pos == text.len() || text.get(pos) == Some(&b'\n') {
            return Some(pos);
        }
        return None;
    }
    if pat[0] == b'^' {
        if pos == 0 || text.get(pos.saturating_sub(1)) == Some(&b'\n') {
            return ere_match_here(&pat[1..], text, pos, icase, false);
        }
        return None;
    }
    // Parse one atom: group `(...)`, bracket `[...]`, escape `\x`, dot `.`, literal
    let (atom_end, is_group) = if pat[0] == b'(' {
        let mut depth = 1usize;
        let mut i = 1usize;
        let mut in_br = false;
        let mut esc = false;
        while i < pat.len() && depth > 0 {
            if esc {
                esc = false;
            } else if pat[i] == b'\\' {
                esc = true;
            } else if in_br {
                if pat[i] == b']' {
                    in_br = false;
                }
            } else if pat[i] == b'[' {
                in_br = true;
            } else if pat[i] == b'(' {
                depth += 1;
            } else if pat[i] == b')' {
                depth -= 1;
            }
            i += 1;
        }
        (i, true)
    } else if pat[0] == b'[' {
        let mut i = 1usize;
        if pat.get(i) == Some(&b'^') {
            i += 1;
        }
        if pat.get(i) == Some(&b']') {
            i += 1;
        }
        while i < pat.len() {
            if pat[i..].starts_with(b"[:") {
                if let Some(e) = pat[i + 2..].windows(2).position(|w| w == b":]") {
                    i += 4 + e;
                    continue;
                }
            }
            if pat[i] == b']' {
                i += 1;
                break;
            }
            i += 1;
        }
        (i, false)
    } else if pat[0] == b'\\' && pat.len() >= 2 {
        (2, false)
    } else {
        (1, false)
    };

    let atom = &pat[..atom_end];
    let (min_rep, max_rep, qlen) = parse_quantifier(&pat[atom_end..]);
    let rest = &pat[atom_end + qlen..];

    if min_rep == 1 && max_rep == 1 && !is_group {
        let ch = *text.get(pos)?;
        let ok = match_single_atom(atom, ch, icase);
        if ok {
            return ere_match_here(rest, text, pos + 1, icase, false);
        }
        return None;
    }

    // Collect match end positions for `0..=max_rep` repetitions (greedy backtracking).
    let mut positions = vec![pos];
    let limit = max_rep.min(text.len().saturating_sub(pos).saturating_add(1)).min(512);
    for rep in 0..limit {
        let cur = *positions.last().unwrap();
        let next = if is_group {
            let inner = if atom.len() >= 2 && atom[atom.len() - 1] == b')' {
                &atom[1..atom.len() - 1]
            } else {
                &atom[1..]
            };
            match ere_match_here(inner, text, cur, icase, false) {
                Some(n) => n,
                None => break,
            }
        } else {
            let Some(&ch) = text.get(cur) else { break };
            if match_single_atom(atom, ch, icase) {
                cur + 1
            } else {
                break;
            }
        };
        if next == cur && rep + 1 > min_rep {
            break;
        }
        positions.push(next);
        if next == cur && positions.len() > 2 {
            break;
        }
    }
    if positions.len() - 1 < min_rep {
        return None;
    }
    for idx in (min_rep..positions.len()).rev() {
        if let Some(end) = ere_match_here(rest, text, positions[idx], icase, false) {
            return Some(end);
        }
    }
    None
}

fn match_single_atom(atom: &[u8], ch: u8, icase: bool) -> bool {
    if atom == b"." {
        ch != b'\n'
    } else if atom.starts_with(b"[") && atom.ends_with(b"]") && atom.len() >= 2 {
        match_bracket(&atom[1..atom.len() - 1], ch, icase)
    } else if atom.starts_with(b"\\") && atom.len() == 2 {
        match atom[1] {
            b's' => is_ascii_space(ch),
            b'S' => !is_ascii_space(ch),
            b'd' => ch.is_ascii_digit(),
            b'w' => ch.is_ascii_alphanumeric() || ch == b'_',
            b'n' => ch == b'\n',
            b'r' => ch == b'\r',
            b't' => ch == b'\t',
            lit => byte_eq(lit, ch, icase),
        }
    } else {
        byte_eq(atom[0], ch, icase)
    }
}

fn magiccheck(ms: &mut MagicState, m: &MagicEntry, s: &[u8], flip: bool) -> i32 {
    let l = read_u64_le(&m.val_raw[0..8]);
    let v: u64;

    match m.mtype {
        FILE_BYTE => v = ms.val_buf[0] as u64,
        FILE_SHORT | FILE_BESHORT | FILE_LESHORT | FILE_MSDOSDATE | FILE_LEMSDOSDATE
        | FILE_BEMSDOSDATE | FILE_MSDOSTIME | FILE_LEMSDOSTIME | FILE_BEMSDOSTIME => {
            v = read_u16_le(&ms.val_buf[0..2]) as u64;
        }
        FILE_LONG | FILE_BELONG | FILE_LELONG | FILE_MELONG | FILE_DATE | FILE_BEDATE
        | FILE_LEDATE | FILE_MEDATE | FILE_LDATE | FILE_BELDATE | FILE_LELDATE
        | FILE_MELDATE => {
            v = read_u32_le(&ms.val_buf[0..4]) as u64;
        }
        FILE_QUAD | FILE_LEQUAD | FILE_BEQUAD | FILE_QDATE | FILE_BEQDATE | FILE_LEQDATE
        | FILE_QLDATE | FILE_BEQLDATE | FILE_LEQLDATE | FILE_QWDATE | FILE_BEQWDATE
        | FILE_LEQWDATE | FILE_OFFSET => {
            v = read_u64_le(&ms.val_buf[0..8]);
        }
        FILE_FLOAT | FILE_BEFLOAT | FILE_LEFLOAT => {
            let fl = f32::from_le_bytes(m.val_raw[0..4].try_into().unwrap());
            let fv = f32::from_le_bytes(ms.val_buf[0..4].try_into().unwrap());
            let matched = match m.reln {
                b'x' => true,
                b'!' => fv != fl,
                b'=' => fv == fl,
                b'>' => fv > fl,
                b'<' => fv < fl,
                _ => return -1,
            };
            return if matched { 1 } else { 0 };
        }
        FILE_DOUBLE | FILE_BEDOUBLE | FILE_LEDOUBLE => {
            let dl = f64::from_le_bytes(m.val_raw[0..8].try_into().unwrap());
            let dv = f64::from_le_bytes(ms.val_buf[0..8].try_into().unwrap());
            let matched = match m.reln {
                b'x' => true,
                b'!' => dv != dl,
                b'=' => dv == dl,
                b'>' => dv > dl,
                b'<' => dv < dl,
                _ => return -1,
            };
            return if matched { 1 } else { 0 };
        }
        FILE_DEFAULT | FILE_CLEAR => {
            let matched = match m.reln {
                b'x' | b'=' => true,
                _ => false,
            };
            return if matched { 1 } else { 0 };
        }
        FILE_STRING | FILE_PSTRING | FILE_OCTAL | FILE_BESTRING16 | FILE_LESTRING16 => {
            let cmp = file_strncmp(&m.val_raw, &ms.val_buf, m.vallen as usize, 128, m.str_flags);
            let sv = sign_extend(m, flip, cmp as i64 as u64);
            return cmp_reln(m.reln, (m.flag & FLAG_UNSIGNED) != 0, sv, 0);
        }
        FILE_SEARCH => {
            if ms.search_start > s.len() {
                return 0;
            }
            let hay = &s[ms.search_start..ms.search_start + ms.search_len];
            let needle_len = (m.vallen as usize).min(128);
            let needle = &m.val_raw[..needle_len];
            let max_starts = if m.str_range == 0 {
                hay.len().saturating_add(1)
            } else {
                m.str_range as usize
            };
            let mut found = None;
            let mut idx = 0usize;
            while idx < max_starts && idx + needle_len <= hay.len() {
                if (m.str_flags & !STRING_BINTEST & !STRING_TEXTTEST) == 0 {
                    if &hay[idx..idx + needle_len] == needle {
                        found = Some(idx);
                        break;
                    }
                } else if file_strncmp(needle, &hay[idx..], needle_len, hay.len() - idx, m.str_flags) == 0 {
                    found = Some(idx);
                    break;
                }
                idx += 1;
            }
            if let Some(fidx) = found {
                ms.search_start += fidx;
                ms.search_rm_len = hay.len() - fidx;
                v = 0;
            } else {
                v = 1;
            }
            return cmp_reln(m.reln, (m.flag & FLAG_UNSIGNED) != 0, v, 0);
        }
        FILE_REGEX => {
            let pat = cstr(&m.val_raw);
            let icase = (m.str_flags & (STRING_IGNORE_LOWERCASE | STRING_IGNORE_UPPERCASE)) != 0;
            if ms.search_start > s.len() || ms.search_len <= 1 {
                if regex_find(pat, b"", icase).is_some() {
                    v = 0;
                } else {
                    v = 1;
                }
            } else {
                let raw_hay = &s[ms.search_start..ms.search_start + ms.search_len - 1];
                let nul_end = raw_hay.iter().position(|&b| b == 0).unwrap_or(raw_hay.len());
                let hay = &raw_hay[..nul_end];
                if let Some((so, eo)) = regex_find(pat, hay, icase) {
                    ms.search_start += so;
                    ms.search_rm_len = eo.saturating_sub(so);
                    v = 0;
                } else {
                    v = 1;
                }
            }
            return cmp_reln(m.reln, (m.flag & FLAG_UNSIGNED) != 0, v, 0);
        }
        FILE_USE => return if ms.val_buf[0] != 0 { 1 } else { 0 },
        FILE_NAME | FILE_INDIRECT => return 1,
        FILE_DER => return 0,
        FILE_GUID | FILE_LEGUID | FILE_BEGUID => {
            v = if m.val_raw[0..16] == ms.val_buf[0..16] { 0 } else { 1 };
            return cmp_reln(m.reln, true, v, 0);
        }
        _ => return 0,
    }

    let sv = sign_extend(m, flip, v);
    let sl = sign_extend(m, flip, l);
    cmp_reln(m.reln, (m.flag & FLAG_UNSIGNED) != 0, sv, sl)
}

fn cmp_reln(reln: u8, unsigned: bool, v: u64, l: u64) -> i32 {
    let matched = match reln {
        b'x' => true,
        b'!' => v != l,
        b'=' => v == l,
        b'>' => {
            if unsigned { v > l } else { (v as i64) > (l as i64) }
        }
        b'<' => {
            if unsigned { v < l } else { (v as i64) < (l as i64) }
        }
        b'&' => (v & l) == l,
        b'^' => (v & l) != l,
        _ => return -1,
    };
    if matched { 1 } else { 0 }
}

fn moffset(ms: &MagicState, m: &MagicEntry, s: &[u8], base_o: usize) -> Option<i32> {
    let o: i32 = match m.mtype {
        FILE_BYTE => ms.offset as i32 + 1,
        FILE_SHORT | FILE_BESHORT | FILE_LESHORT | FILE_MSDOSDATE | FILE_LEMSDOSDATE
        | FILE_BEMSDOSDATE | FILE_MSDOSTIME | FILE_LEMSDOSTIME | FILE_BEMSDOSTIME => {
            ms.offset as i32 + 2
        }
        FILE_LONG | FILE_BELONG | FILE_LELONG | FILE_MELONG | FILE_DATE | FILE_BEDATE
        | FILE_LEDATE | FILE_MEDATE | FILE_LDATE | FILE_BELDATE | FILE_LELDATE
        | FILE_MELDATE | FILE_FLOAT | FILE_BEFLOAT | FILE_LEFLOAT => ms.offset as i32 + 4,
        FILE_QUAD | FILE_BEQUAD | FILE_LEQUAD | FILE_QDATE | FILE_BEQDATE | FILE_LEQDATE
        | FILE_QLDATE | FILE_BEQLDATE | FILE_LEQLDATE | FILE_QWDATE | FILE_BEQWDATE
        | FILE_LEQWDATE | FILE_DOUBLE | FILE_BEDOUBLE | FILE_LEDOUBLE | FILE_OFFSET => {
            ms.offset as i32 + 8
        }
        FILE_GUID | FILE_BEGUID | FILE_LEGUID => ms.offset as i32 + 16,
        FILE_STRING | FILE_PSTRING | FILE_BESTRING16 | FILE_LESTRING16 | FILE_OCTAL => {
            if m.reln == b'=' || m.reln == b'!' {
                ms.offset as i32 + m.vallen as i32
            } else {
                let str_end = ms.val_buf.iter().position(|&b| b == 0).unwrap_or(128);
                let step = if m.mtype == FILE_BESTRING16 || m.mtype == FILE_LESTRING16 {
                    str_end * 2
                } else if m.mtype == FILE_PSTRING {
                    str_end + pstring_len_size(m).unwrap_or(1)
                } else {
                    str_end
                };
                ms.offset as i32 + step as i32
            }
        }
        FILE_SEARCH => (ms.search_start.saturating_sub(base_o) + m.vallen as usize) as i32,
        FILE_REGEX => {
            if (m.str_flags & REGEX_OFFSET_START) != 0 {
                ms.search_start.saturating_sub(base_o) as i32
            } else {
                (ms.search_start.saturating_sub(base_o) + ms.search_rm_len) as i32
            }
        }
        FILE_DEFAULT | FILE_CLEAR | FILE_INDIRECT | FILE_USE => ms.offset as i32,
        _ => 0,
    };
    if o < 0 || base_o.saturating_add(o as usize) > s.len() {
        None
    } else {
        Some(o)
    }
}

fn file_printable(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    for &b in src {
        if (0x20..=0x7e).contains(&b) {
            out.push(b);
        } else {
            out.push(b'\\');
            out.push(((b >> 6) & 3) + b'0');
            out.push(((b >> 3) & 7) + b'0');
            out.push((b & 7) + b'0');
        }
    }
    out
}

fn varexpand(ms: &MagicState, s: &[u8]) -> Vec<u8> {
    if !s.windows(2).any(|w| w == b"${") {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if i + 2 <= s.len() && &s[i..i + 2] == b"${" {
            if let Some(colon_rel) = s[i + 2..].iter().position(|&b| b == b':') {
                let colon = i + 2 + colon_rel;
                if let Some(close_rel) = s[colon + 1..].iter().position(|&b| b == b'}') {
                    let close = colon + 1 + close_rel;
                    if colon >= i + 4 && s[i + 2] == b'x' && s[i + 3] == b'?' {
                        if (ms.mode & 0o111) != 0 {
                            out.extend_from_slice(&s[i + 4..colon]);
                        } else {
                            out.extend_from_slice(&s[colon + 1..close]);
                        }
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    let wday = (days_since_epoch + 4).rem_euclid(7) as u32;
    (year, m, d, wday)
}

const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn fmt_unix_datetime(secs: i64) -> String {
    if secs > 0x3aff_f487cf || secs < -62_135_596_800 {
        return String::from("*Invalid datetime*");
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (y, m, d, wday) = civil_from_days(days);
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        WDAYS[wday as usize],
        MONTHS[(m.saturating_sub(1) as usize).min(11)],
        d,
        hh,
        mm,
        ss,
        y
    )
}

fn fmt_msdos_date(v: u16) -> String {
    let day = (v & 0x1f) as u32;
    let raw_mon = ((v >> 5) & 0x0f) as i32 - 1;
    let mon = if !(0..=11).contains(&raw_mon) {
        0
    } else {
        raw_mon as usize
    };
    let year = ((v >> 9) as u32) + 1980;
    format!("{} {:02} {}", MONTHS[mon], day, year)
}

fn fmt_msdos_time(v: u16) -> String {
    let sec = ((v & 0x1f) * 2) as u32;
    let min = ((v >> 5) & 0x3f) as u32;
    let hour = (v >> 11) as u32;
    format!("{:02}:{:02}:{:02}", hour, min, sec)
}

fn fmt_guid_bytes(b: &[u8; 16], big_endian: bool) -> String {
    let d1 = if big_endian { read_u32_be(&b[0..4]) } else { read_u32_le(&b[0..4]) };
    let d2 = if big_endian { read_u16_be(&b[4..6]) } else { read_u16_le(&b[4..6]) };
    let d3 = if big_endian { read_u16_be(&b[6..8]) } else { read_u16_le(&b[6..8]) };
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn fmt_printf_int(fmt: &[u8], val: u64, unsigned: bool, bits: u8) -> Vec<u8> {
    let u_masked: u64 = match bits {
        8 => (val as u8) as u64,
        16 => (val as u16) as u64,
        32 => (val as u32) as u64,
        _ => val,
    };
    let s_masked: i64 = match bits {
        8 => (val as u8 as i8) as i64,
        16 => (val as u16 as i16) as i64,
        32 => (val as u32 as i32) as i64,
        _ => val as i64,
    };
    let mut out = Vec::with_capacity(fmt.len() + 16);
    let mut i = 0usize;
    let mut used = false;
    while i < fmt.len() {
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            if fmt[i + 1] == b'%' {
                out.push(b'%');
                i += 2;
                continue;
            }
            if !used {
                let mut j = i + 1;
                let mut alt = false;
                let mut zero_pad = false;
                while j < fmt.len() && matches!(fmt[j], b'-' | b'+' | b' ' | b'#' | b'0') {
                    if fmt[j] == b'#' { alt = true; }
                    if fmt[j] == b'0' { zero_pad = true; }
                    j += 1;
                }
                let width_start = j;
                while j < fmt.len() && fmt[j].is_ascii_digit() {
                    j += 1;
                }
                let width = parse_dec_usize(&fmt[width_start..j]).unwrap_or(0);
                let mut prec: Option<usize> = None;
                if j < fmt.len() && fmt[j] == b'.' {
                    j += 1;
                    let ps = j;
                    while j < fmt.len() && fmt[j].is_ascii_digit() {
                        j += 1;
                    }
                    prec = Some(parse_dec_usize(&fmt[ps..j]).unwrap_or(0));
                }
                while j < fmt.len() && matches!(fmt[j], b'l' | b'h' | b'z' | b'j') {
                    j += 1;
                }
                if j < fmt.len() {
                    used = true;
                    let conv = fmt[j];
                    let uv = u_masked;
                    let formatted = match conv {
                        b'x' => {
                            let mut s = format!("{:x}", uv);
                            if let Some(p) = prec {
                                while s.len() < p { s.insert(0, '0'); }
                            }
                            if alt && uv != 0 { format!("0x{}", s) } else { s }
                        }
                        b'X' => {
                            let mut s = format!("{:X}", uv);
                            if let Some(p) = prec {
                                while s.len() < p { s.insert(0, '0'); }
                            }
                            if alt && uv != 0 { format!("0X{}", s) } else { s }
                        }
                        b'o' => {
                            let s = format!("{:o}", uv);
                            if alt && uv != 0 { format!("0{}", s) } else { s }
                        }
                        b'u' => format!("{}", uv),
                        b'd' | b'i' => {
                            if unsigned { format!("{}", uv) } else { format!("{}", s_masked) }
                        }
                        b'c' => {
                            let c = (uv & 0xff) as u8;
                            if c.is_ascii() && !c.is_ascii_control() {
                                String::from(c as char)
                            } else {
                                format!("\\{:03o}", c)
                            }
                        }
                        _ => format!("{}", uv),
                    };
                    if formatted.len() < width {
                        let pad = width - formatted.len();
                        let pc = if zero_pad { b'0' } else { b' ' };
                        for _ in 0..pad {
                            out.push(pc);
                        }
                    }
                    out.extend_from_slice(formatted.as_bytes());
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(fmt[i]);
        i += 1;
    }
    out
}

fn fmt_printf_str(fmt: &[u8], arg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fmt.len() + arg.len());
    let mut i = 0usize;
    let mut used = false;
    while i < fmt.len() {
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            if fmt[i + 1] == b'%' {
                out.push(b'%');
                i += 2;
                continue;
            }
            if !used {
                let mut j = i + 1;
                let mut left_align = false;
                while j < fmt.len() && fmt[j] == b'-' {
                    left_align = true;
                    j += 1;
                }
                let ws = j;
                while j < fmt.len() && fmt[j].is_ascii_digit() {
                    j += 1;
                }
                let width = parse_dec_usize(&fmt[ws..j]).unwrap_or(0);
                let mut prec: Option<usize> = None;
                if j < fmt.len() && fmt[j] == b'.' {
                    j += 1;
                    let ps = j;
                    while j < fmt.len() && fmt[j].is_ascii_digit() {
                        j += 1;
                    }
                    prec = Some(parse_dec_usize(&fmt[ps..j]).unwrap_or(0));
                }
                if j < fmt.len() && fmt[j] == b's' {
                    used = true;
                    let slice = match prec {
                        Some(p) => &arg[..arg.len().min(p)],
                        None => arg,
                    };
                    let pad = width.saturating_sub(slice.len());
                    if !left_align && pad > 0 {
                        for _ in 0..pad {
                            out.push(b' ');
                        }
                    }
                    out.extend_from_slice(slice);
                    if left_align && pad > 0 {
                        for _ in 0..pad {
                            out.push(b' ');
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push(fmt[i]);
        i += 1;
    }
    out
}

fn trim_slice(mut s: &[u8]) -> &[u8] {
    while s.first().copied().map(is_ascii_space).unwrap_or(false) {
        s = &s[1..];
    }
    while s.last().copied().map(is_ascii_space).unwrap_or(false) {
        s = &s[..s.len() - 1];
    }
    s
}

fn mprint(ms: &mut MagicState, m: &MagicEntry, s: &[u8], flip: bool) {
    let desc = varexpand(ms, &m.desc);
    let unsigned = (m.flag & FLAG_UNSIGNED) != 0;
    match m.mtype {
        FILE_BYTE | FILE_SHORT | FILE_BESHORT | FILE_LESHORT | FILE_LONG | FILE_BELONG
        | FILE_LELONG | FILE_MELONG | FILE_QUAD | FILE_BEQUAD | FILE_LEQUAD | FILE_OFFSET => {
            let (raw_v, bits): (u64, u8) = match m.mtype {
                FILE_BYTE => (ms.val_buf[0] as u64, 8),
                FILE_SHORT | FILE_BESHORT | FILE_LESHORT => (read_u16_le(&ms.val_buf[0..2]) as u64, 16),
                FILE_LONG | FILE_BELONG | FILE_LELONG | FILE_MELONG => {
                    (read_u32_le(&ms.val_buf[0..4]) as u64, 32)
                }
                _ => (read_u64_le(&ms.val_buf[0..8]), 64),
            };
            let v = sign_extend(m, flip, raw_v);
            let out = fmt_printf_int(&desc, v, unsigned, bits);
            ms.push_bytes(&out);
        }
        FILE_STRING | FILE_PSTRING | FILE_BESTRING16 | FILE_LESTRING16 | FILE_OCTAL => {
            let src = if m.reln == b'=' || m.reln == b'!' {
                cstr(&m.val_raw).to_vec()
            } else {
                let mut sv = cstr(&ms.val_buf).to_vec();
                if m.val_raw[0] == 0 {
                    if let Some(cut) = sv.iter().position(|&b| b == b'\r' || b == b'\n') {
                        sv.truncate(cut);
                    }
                }
                if (m.str_flags & STRING_TRIM) != 0 {
                    sv = trim_slice(&sv).to_vec();
                }
                sv
            };
            let p = file_printable(&src);
            let out = fmt_printf_str(&desc, &p);
            ms.push_bytes(&out);
        }
        FILE_SEARCH | FILE_REGEX => {
            let end = (ms.search_start + ms.search_rm_len).min(s.len());
            let matched_raw = if ms.search_start <= end {
                &s[ms.search_start..end]
            } else {
                b""
            };
            let trimmed = if (m.str_flags & STRING_TRIM) != 0 {
                trim_slice(matched_raw)
            } else {
                matched_raw
            };
            let p = file_printable(trimmed);
            let out = fmt_printf_str(&desc, &p);
            ms.push_bytes(&out);
        }
        FILE_DEFAULT | FILE_CLEAR | FILE_NAME => {
            ms.push_bytes(&desc);
        }
        FILE_INDIRECT | FILE_USE => {}
        FILE_DATE | FILE_BEDATE | FILE_LEDATE | FILE_MEDATE | FILE_LDATE | FILE_BELDATE
        | FILE_LELDATE | FILE_MELDATE => {
            let v = read_u32_le(&ms.val_buf[0..4]) as i64;
            let ds = fmt_unix_datetime(v);
            let out = fmt_printf_str(&desc, ds.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_QDATE | FILE_BEQDATE | FILE_LEQDATE | FILE_QLDATE | FILE_BEQLDATE | FILE_LEQLDATE => {
            let v = read_u64_le(&ms.val_buf[0..8]) as i64;
            let ds = fmt_unix_datetime(v);
            let out = fmt_printf_str(&desc, ds.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_QWDATE | FILE_BEQWDATE | FILE_LEQWDATE => {
            let v = read_u64_le(&ms.val_buf[0..8]);
            let secs = (v / 10_000_000) as i64 - 11_644_473_600;
            let ds = fmt_unix_datetime(secs);
            let out = fmt_printf_str(&desc, ds.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_MSDOSDATE | FILE_BEMSDOSDATE | FILE_LEMSDOSDATE => {
            let v = read_u16_le(&ms.val_buf[0..2]);
            let ds = fmt_msdos_date(v);
            let out = fmt_printf_str(&desc, ds.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_MSDOSTIME | FILE_BEMSDOSTIME | FILE_LEMSDOSTIME => {
            let v = read_u16_le(&ms.val_buf[0..2]);
            let ds = fmt_msdos_time(v);
            let out = fmt_printf_str(&desc, ds.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_GUID | FILE_LEGUID => {
            let g: [u8; 16] = ms.val_buf[0..16].try_into().unwrap();
            let gs = fmt_guid_bytes(&g, false);
            let out = fmt_printf_str(&desc, gs.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_BEGUID => {
            let g: [u8; 16] = ms.val_buf[0..16].try_into().unwrap();
            let gs = fmt_guid_bytes(&g, true);
            let out = fmt_printf_str(&desc, gs.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_FLOAT | FILE_BEFLOAT | FILE_LEFLOAT => {
            let vf = f32::from_le_bytes(ms.val_buf[0..4].try_into().unwrap());
            let fstr = format!("{}", vf);
            let out = fmt_printf_str(&desc, fstr.as_bytes());
            ms.push_bytes(&out);
        }
        FILE_DOUBLE | FILE_BEDOUBLE | FILE_LEDOUBLE => {
            let vd = f64::from_le_bytes(ms.val_buf[0..8].try_into().unwrap());
            let dstr = format!("{}", vd);
            let out = fmt_printf_str(&desc, dstr.as_bytes());
            ms.push_bytes(&out);
        }
        _ => ms.push_bytes(&desc),
    }
}

fn handle_annotation(ms: &mut MagicState, m: &MagicEntry, firstline: bool) -> i32 {
    if (ms.flags & MAGIC_APPLE) != 0 && m.apple[0] != 0 {
        if !firstline && (ms.flags & MAGIC_CONTINUE) == 0 {
            return 1;
        }
        ms.push_sep(firstline);
        let len = m.apple.iter().position(|&b| b == 0).unwrap_or(8);
        ms.push_bytes(&m.apple[..len]);
        return 1;
    }
    if (ms.flags & MAGIC_EXTENSION) != 0 && !m.ext.is_empty() {
        if !firstline && (ms.flags & MAGIC_CONTINUE) == 0 {
            return 1;
        }
        ms.push_sep(firstline);
        ms.push_bytes(&m.ext);
        return 1;
    }
    if (ms.flags & MAGIC_MIME_TYPE) != 0 && !m.mimetype.is_empty() {
        if !firstline && (ms.flags & MAGIC_CONTINUE) == 0 {
            return 1;
        }
        ms.push_sep(firstline);
        let exp = varexpand(ms, &m.mimetype);
        ms.push_bytes(&exp);
        return 1;
    }
    0
}

fn msetoffset(
    ms: &mut MagicState,
    m: &MagicEntry,
    s: &[u8],
    base_o: usize,
    cont_level: usize,
) -> Result<(), ()> {
    if (m.flag & FLAG_OFFNEGATIVE) != 0 {
        if cont_level > 0 && (m.flag & (FLAG_OFFADD | FLAG_INDIROFFADD)) != 0 {
            ms.offset = (-m.offset) as u32;
            ms.eoffset = 0;
        } else {
            let neg = m.offset.unsigned_abs() as usize;
            if base_o != 0 || s.len() < neg {
                return Err(());
            }
            ms.offset = (s.len() - neg) as u32;
            ms.eoffset = ms.offset as i32;
        }
    } else if (m.flag & FLAG_OFFPOSITIVE) != 0 || cont_level == 0 {
        ms.offset = m.offset as u32;
        ms.eoffset = 0;
    } else {
        ms.offset = ms.eoffset.wrapping_add(m.offset) as u32;
    }
    if (m.flag & FLAG_OFFADD) != 0 {
        if cont_level == 0 {
            return Err(());
        }
        ms.offset = ms.offset.wrapping_add(ms.levels[cont_level - 1].off as u32);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn mget(
    ms: &mut MagicState,
    db: &MagicDb,
    m: &MagicEntry,
    s: &[u8],
    o: usize,
    cont_level: usize,
    _mode: u16,
    text: bool,
    flip: bool,
    indir_count: &mut u16,
    name_count: &mut u16,
    printed_something: &mut bool,
    need_separator: &mut bool,
    firstline: &mut bool,
    returnval: &mut i32,
    found_match: &mut bool,
) -> i32 {
    if *indir_count >= ms.indir_max || *name_count >= ms.name_max {
        return -1;
    }
    let mut offset = ms.offset;
    let abs_off = offset.wrapping_add(o as u32);
    mcopy_into_state(ms, m, s, abs_off, flip, (m.flag & FLAG_INDIR) != 0);

    if (m.flag & FLAG_INDIR) != 0 {
        let mut off: i64 = m.in_offset as i64;
        let sgn = (m.in_op & OP_SIGNED) != 0;
        if (m.in_op & OP_INDIRECT) != 0 {
            if m.in_offset == 0 {
                return 0;
            }
            let op_t = cvt_flip(m.in_offset as u8, flip);
            let u_off = offset as usize + o;
            if u_off >= s.len() {
                return 0;
            }
            let hb = &s[u_off..];
            off = match op_t {
                FILE_BYTE => {
                    if hb.is_empty() { return 0; }
                    sext(sgn, 8, hb[0] as u64)
                }
                FILE_BESHORT => {
                    if hb.len() < 2 { return 0; }
                    sext(sgn, 16, read_u16_be(hb) as u64)
                }
                FILE_LESHORT => {
                    if hb.len() < 2 { return 0; }
                    sext(sgn, 16, read_u16_le(hb) as u64)
                }
                FILE_BEID3 | FILE_BELONG => {
                    if hb.len() < 4 { return 0; }
                    let raw = read_u32_be(hb);
                    if op_t == FILE_BEID3 { cvt_id3(raw) } else { sext(sgn, 32, raw as u64) }
                }
                FILE_LEID3 | FILE_LELONG => {
                    if hb.len() < 4 { return 0; }
                    let raw = read_u32_le(hb);
                    if op_t == FILE_LEID3 { cvt_id3(raw) } else { sext(sgn, 32, raw as u64) }
                }
                FILE_MELONG => {
                    if hb.len() < 4 { return 0; }
                    sext(sgn, 32, read_u32_me(hb) as u64)
                }
                FILE_BEQUAD => {
                    if hb.len() < 8 { return 0; }
                    sext(sgn, 64, read_u64_be(hb))
                }
                FILE_LEQUAD => {
                    if hb.len() < 8 { return 0; }
                    sext(sgn, 64, read_u64_le(hb))
                }
                _ => return 0,
            };
        }
        let u_abs = abs_off as usize;
        let in_t = cvt_flip(m.in_type, flip);
        let lhs = match in_t {
            FILE_BYTE => {
                if u_abs + 1 > s.len() { return 0; }
                sext(sgn, 8, ms.val_buf[0] as u64)
            }
            FILE_BESHORT => {
                if u_abs + 2 > s.len() { return 0; }
                sext(sgn, 16, read_u16_be(&ms.val_buf[0..2]) as u64)
            }
            FILE_LESHORT | FILE_SHORT => {
                if u_abs + 2 > s.len() { return 0; }
                sext(sgn, 16, read_u16_le(&ms.val_buf[0..2]) as u64)
            }
            FILE_BELONG | FILE_BEID3 => {
                if u_abs + 4 > s.len() { return 0; }
                let raw = read_u32_be(&ms.val_buf[0..4]);
                if in_t == FILE_BEID3 { cvt_id3(raw) } else { sext(sgn, 32, raw as u64) }
            }
            FILE_LELONG | FILE_LEID3 | FILE_LONG => {
                if u_abs + 4 > s.len() { return 0; }
                let raw = read_u32_le(&ms.val_buf[0..4]);
                if in_t == FILE_LEID3 { cvt_id3(raw) } else { sext(sgn, 32, raw as u64) }
            }
            FILE_MELONG => {
                if u_abs + 4 > s.len() { return 0; }
                sext(sgn, 32, read_u32_me(&ms.val_buf[0..4]) as u64)
            }
            FILE_LEQUAD => {
                if u_abs + 8 > s.len() { return 0; }
                sext(sgn, 64, read_u64_le(&ms.val_buf[0..8]))
            }
            FILE_BEQUAD => {
                if u_abs + 8 > s.len() { return 0; }
                sext(sgn, 64, read_u64_be(&ms.val_buf[0..8]))
            }
            _ => return 0,
        };
        let Some(next_off) = do_ops(m.in_op, lhs, off) else {
            return 0;
        };
        offset = next_off;
        if (m.flag & FLAG_INDIROFFADD) != 0 {
            if cont_level == 0 {
                return 0;
            }
            let prev_off = ms.levels[cont_level - 1].off;
            offset = (offset as i64 + prev_off as i64) as u32;
            if offset == 0 {
                return 0;
            }
        }
        mcopy_into_state(ms, m, s, offset.wrapping_add(o as u32), flip, false);
        ms.offset = offset;
    }

    let uo = offset as usize + o;
    match m.mtype {
        FILE_BYTE => {
            if uo + 1 > s.len() { return 0; }
        }
        FILE_SHORT | FILE_BESHORT | FILE_LESHORT | FILE_MSDOSDATE | FILE_BEMSDOSDATE
        | FILE_LEMSDOSDATE | FILE_MSDOSTIME | FILE_BEMSDOSTIME | FILE_LEMSDOSTIME => {
            if uo + 2 > s.len() { return 0; }
        }
        FILE_LONG | FILE_BELONG | FILE_LELONG | FILE_MELONG | FILE_DATE | FILE_BEDATE
        | FILE_LEDATE | FILE_MEDATE | FILE_LDATE | FILE_BELDATE | FILE_LELDATE
        | FILE_MELDATE | FILE_FLOAT | FILE_BEFLOAT | FILE_LEFLOAT => {
            if uo + 4 > s.len() { return 0; }
        }
        FILE_QUAD | FILE_BEQUAD | FILE_LEQUAD | FILE_QDATE | FILE_BEQDATE | FILE_LEQDATE
        | FILE_QLDATE | FILE_BEQLDATE | FILE_LEQLDATE | FILE_QWDATE | FILE_BEQWDATE
        | FILE_LEQWDATE | FILE_DOUBLE | FILE_BEDOUBLE | FILE_LEDOUBLE => {
            if uo + 8 > s.len() { return 0; }
        }
        FILE_GUID | FILE_BEGUID | FILE_LEGUID => {
            if uo + 16 > s.len() { return 0; }
        }
        FILE_STRING | FILE_PSTRING | FILE_SEARCH | FILE_OCTAL => {
            if uo + (m.vallen as usize) > s.len() { return 0; }
        }
        FILE_REGEX => {
            if s.len() < uo { return 0; }
        }
        FILE_INDIRECT => {
            let ioff = if (m.str_flags & INDIRECT_RELATIVE) != 0 {
                uo
            } else {
                offset as usize
            };
            if ioff == 0 || ioff > s.len() {
                return 0;
            }
            *indir_count += 1;
            let saved_out = core::mem::take(&mut ms.out);
            let mut one_ps = false;
            let mut one_ns = *need_separator || !m.desc.is_empty();
            let mut one_fl = *firstline;
            let mut sub_rv = 0;
            let mut sub_fm = false;
            let rv = eval_magic_slice(
                ms,
                db,
                &db.set0,
                &s[ioff..],
                0,
                FLAG_BINTEST,
                text,
                false,
                indir_count,
                name_count,
                &mut one_ps,
                &mut one_ns,
                &mut one_fl,
                &mut sub_rv,
                &mut sub_fm,
            );
            let sub_out = core::mem::replace(&mut ms.out, saved_out);
            if rv == 1 {
                if (ms.flags & MAGIC_NODESC) == 0 && !m.desc.is_empty() {
                    if !*printed_something {
                        *printed_something = true;
                        ms.push_sep(*firstline);
                    }
                    if *need_separator && (m.flag & FLAG_NOSPACE) == 0 {
                        ms.push_bytes(b" ");
                    }
                    let sfmt = fmt_printf_int(&m.desc, ioff as u64, true, 32);
                    ms.push_bytes(&sfmt);
                    *need_separator = true;
                }
                ms.push_bytes(&sub_out);
                if one_ns {
                    *need_separator = true;
                }
            }
            return rv;
        }
        FILE_USE => {
            if s.len() < uo { return 0; }
            let mut name = cstr(&m.val_raw);
            let mut nflip = flip;
            if name.starts_with(b"^") {
                name = &name[1..];
                nflip = !nflip;
            }
            let Some(&(_, start, len)) = db.names.iter().find(|n| n.0 == name) else {
                return 0;
            };
            let saved_levels = ms.levels.clone();
            let oneed_sep = *need_separator;
            if (m.flag & FLAG_NOSPACE) != 0 {
                *need_separator = false;
            }
            let mut nfound_match = false;
            *name_count += 1;
            let saved_eoff = ms.eoffset;
            let rv = eval_magic_slice(
                ms,
                db,
                &db.set1[start..start + len],
                s,
                uo,
                _mode,
                text,
                nflip,
                indir_count,
                name_count,
                printed_something,
                need_separator,
                firstline,
                returnval,
                &mut nfound_match,
            );
            ms.val_buf[0] = if nfound_match { 1 } else { 0 };
            *name_count -= 1;
            *found_match |= nfound_match;
            ms.levels = saved_levels;
            if rv != 1 {
                *need_separator = oneed_sep;
            }
            ms.offset = offset;
            ms.eoffset = saved_eoff;
            return if rv != 0 { rv } else { if *found_match { 1 } else { 0 } };
        }
        FILE_NAME => return 1,
        _ => {}
    }
    if !mconvert_state(ms, m, flip) {
        return 0;
    }
    1
}

#[allow(clippy::too_many_arguments)]
fn eval_magic_slice(
    ms: &mut MagicState,
    db: &MagicDb,
    entries: &[MagicEntry],
    s: &[u8],
    base_o: usize,
    mode: u16,
    text: bool,
    flip: bool,
    indir_count: &mut u16,
    name_count: &mut u16,
    printed_something: &mut bool,
    need_separator: &mut bool,
    firstline: &mut bool,
    returnval: &mut i32,
    found_match: &mut bool,
) -> i32 {
    let print_desc = (ms.flags & MAGIC_NODESC) == 0;
    ms.ensure_level(0);

    let mut magindex = 0usize;
    while magindex < entries.len() {
        let m = &entries[magindex];
        if m.mtype != FILE_NAME
            && ((is_string_type(m.mtype)
                && ((text && (m.str_flags & (STRING_BINTEST | STRING_TEXTTEST)) == STRING_BINTEST)
                    || (!text
                        && (m.str_flags & (STRING_BINTEST | STRING_TEXTTEST)) == STRING_TEXTTEST)))
                || (m.flag & mode) != mode)
        {
            while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
                magindex += 1;
            }
            magindex += 1;
            continue;
        }
        ms.levels[0] = LevelInfo::default();
        if msetoffset(ms, m, s, base_o, 0).is_err() {
            while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
                magindex += 1;
            }
            magindex += 1;
            continue;
        }

        let got = mget(
            ms,
            db,
            m,
            s,
            base_o,
            0,
            mode,
            text,
            flip,
            indir_count,
            name_count,
            printed_something,
            need_separator,
            firstline,
            returnval,
            found_match,
        );
        if got < 0 {
            return -1;
        }
        let mut flush = false;
        if got == 0 {
            if m.reln != b'!' {
                flush = true;
            }
        } else {
            if m.mtype == FILE_INDIRECT {
                *found_match = true;
                *returnval = 1;
            }
            let mc = magiccheck(ms, m, s, flip);
            if mc < 0 {
                return -1;
            }
            if mc == 0 {
                flush = true;
            }
        }
        if flush {
            while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
                magindex += 1;
            }
            magindex += 1;
            continue;
        }

        let ann = handle_annotation(ms, m, *firstline);
        if ann != 0 {
            *found_match = true;
            *need_separator = true;
            *printed_something = true;
            *returnval = 1;
            *firstline = false;
            return ann;
        }
        if !m.desc.is_empty() && m.mtype != FILE_INDIRECT {
            *found_match = true;
            if print_desc {
                *returnval = 1;
                if !*printed_something {
                    *printed_something = true;
                    ms.push_sep(*firstline);
                }
                if *need_separator && (m.flag & FLAG_NOSPACE) == 0 {
                    ms.push_bytes(b" ");
                }
                mprint(ms, m, s, flip);
                *need_separator = true;
            }
        }
        let mut cont_level;
        if let Some(next_off) = moffset(ms, m, s, base_o) {
            ms.levels[0].off = next_off;
            cont_level = 1;
            ms.ensure_level(cont_level);
            ms.levels[cont_level] = LevelInfo::default();
        } else {
            while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
                magindex += 1;
            }
            magindex += 1;
            continue;
        }

        while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
            magindex += 1;
            let mc_entry = &entries[magindex];
            let mcl = mc_entry.cont_level as usize;
            if cont_level < mcl {
                continue;
            }
            if cont_level > mcl {
                cont_level = mcl;
            }
            ms.ensure_level(cont_level);
            if msetoffset(ms, mc_entry, s, base_o, cont_level).is_err() {
                while magindex + 1 < entries.len() && entries[magindex + 1].cont_level != 0 {
                    magindex += 1;
                }
                break;
            }
            if matches!(mc_entry.cond, COND_ELIF | COND_ELSE) && ms.levels[cont_level].last_match {
                continue;
            }
            let got_c = mget(
                ms,
                db,
                mc_entry,
                s,
                base_o,
                cont_level,
                mode,
                text,
                flip,
                indir_count,
                name_count,
                printed_something,
                need_separator,
                firstline,
                returnval,
                found_match,
            );
            if got_c < 0 {
                return -1;
            }
            let c_flush = if got_c == 0 {
                if mc_entry.reln != b'!' {
                    ms.levels[cont_level].last_match = false;
                    continue;
                }
                true
            } else {
                if mc_entry.mtype == FILE_INDIRECT {
                    *found_match = true;
                    *returnval = 1;
                }
                false
            };
            let matched = if c_flush {
                1
            } else {
                magiccheck(ms, mc_entry, s, flip)
            };
            if matched < 0 {
                return -1;
            }
            if matched == 0 {
                ms.levels[cont_level].last_match = false;
                continue;
            }
            ms.levels[cont_level].last_match = true;
            if mc_entry.mtype == FILE_CLEAR {
                ms.levels[cont_level].got_match = false;
            } else if ms.levels[cont_level].got_match {
                if mc_entry.mtype == FILE_DEFAULT {
                    continue;
                }
            } else {
                ms.levels[cont_level].got_match = true;
            }
            let ann_c = handle_annotation(ms, mc_entry, *firstline);
            if ann_c != 0 {
                *found_match = true;
                *need_separator = true;
                *printed_something = true;
                *returnval = 1;
                *firstline = false;
                if (ms.flags & MAGIC_CONTINUE) == 0 {
                    return ann_c;
                }
                continue;
            }
            if !mc_entry.desc.is_empty() && mc_entry.mtype != FILE_INDIRECT {
                *found_match = true;
                if print_desc {
                    *returnval = 1;
                    if !*printed_something {
                        *printed_something = true;
                        ms.push_sep(*firstline);
                    }
                    if *need_separator && (mc_entry.flag & FLAG_NOSPACE) == 0 {
                        ms.push_bytes(b" ");
                    }
                    mprint(ms, mc_entry, s, flip);
                    *need_separator = true;
                }
            }
            if let Some(next_off) = moffset(ms, mc_entry, s, base_o) {
                ms.levels[cont_level].off = next_off;
                cont_level += 1;
                ms.ensure_level(cont_level);
                ms.levels[cont_level] = LevelInfo::default();
            }
        }

        if *printed_something {
            *firstline = false;
        }
        if *found_match {
            if (ms.flags & MAGIC_CONTINUE) == 0 {
                return *returnval;
            }
            *printed_something = false;
            *firstline = false;
        }
        magindex += 1;
    }
    *returnval
}

fn file_softmagic(ms: &mut MagicState, db: &MagicDb, s: &[u8], mode: u16, text: bool) -> i32 {
    let mut ic = 0u16;
    let mut nc = 0u16;
    let mut ps = false;
    let mut ns = false;
    let mut fl = true;
    let mut rv = 0i32;
    let mut fm = false;
    eval_magic_slice(
        ms,
        db,
        &db.set0,
        s,
        0,
        mode,
        text,
        false,
        &mut ic,
        &mut nc,
        &mut ps,
        &mut ns,
        &mut fl,
        &mut rv,
        &mut fm,
    )
}

// ---------- Encoding & ASCII/Text Analysis ----------

const F_BAD: u8 = 0;
const F_TEXT: u8 = 1;
const F_ISO: u8 = 2;
const F_EXT: u8 = 3;

const TEXT_CHARS: [u8; 256] = [
    F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_TEXT, // 0..7
    F_TEXT, F_TEXT, F_TEXT, F_TEXT, F_TEXT, F_TEXT, F_BAD, F_BAD, // 8..15
    F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, F_BAD, // 16..23
    F_BAD, F_BAD, F_TEXT, F_TEXT, F_BAD, F_BAD, F_BAD, F_BAD, // 24..31
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 32..47
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 48..63
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 64..79
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 80..95
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 96..111
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, F_BAD, // 112..127
    F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_TEXT, F_EXT, F_EXT, // 128..135
    F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, // 136..143
    F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, // 144..151
    F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, F_EXT, // 152..159
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 160..167
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 168..175
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 176..183
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 184..191
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 192..199
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 200..207
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 208..215
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 216..223
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 224..231
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 232..239
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 240..247
    F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, F_ISO, // 248..255
];

#[derive(Clone, Copy)]
struct EncodingInfo {
    looks_text: bool,
    code: &'static [u8],
    code_mime: &'static [u8],
    subtype: Option<&'static [u8]>,
    ftype: &'static [u8],
}

fn decode_utf8_units(buf: &[u8]) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut gotone = false;
    while i < buf.len() {
        let b = buf[i];
        if (b & 0x80) == 0 {
            let t = TEXT_CHARS[b as usize];
            if t != F_TEXT && b != 0x85 {
                return None;
            }
            out.push(b as u32);
            i += 1;
        } else if (b & 0x40) == 0 {
            return None;
        } else {
            let seq_len = if b < 0xe0 {
                2
            } else if b < 0xf0 {
                3
            } else if b < 0xf8 {
                4
            } else {
                return None;
            };
            if i + seq_len > buf.len() {
                break;
            }
            let mut cp = match seq_len {
                2 => (b & 0x1f) as u32,
                3 => (b & 0x0f) as u32,
                _ => (b & 0x07) as u32,
            };
            for k in 1..seq_len {
                let nb = buf[i + k];
                if (nb & 0xc0) != 0x80 {
                    return None;
                }
                cp = (cp << 6) | (nb & 0x3f) as u32;
            }
            if (seq_len == 2 && cp < 0x80)
                || (seq_len == 3 && (cp < 0x800 || (0xd800..=0xdfff).contains(&cp)))
                || (seq_len == 4 && !(0x10000..=0x10ffff).contains(&cp))
            {
                return None;
            }
            if gotone || cp != 0xfeff {
                out.push(cp);
            }
            gotone = true;
            i += seq_len;
        }
    }
    if gotone { Some(out) } else { None }
}

fn detect_encoding(buf: &[u8], enc_max: usize) -> (EncodingInfo, Vec<u32>) {
    let scan = &buf[..buf.len().min(enc_max)];
    if scan.iter().all(|&b| TEXT_CHARS[b as usize] == F_TEXT) {
        let u: Vec<u32> = scan.iter().map(|&b| b as u32).collect();
        return (
            EncodingInfo {
                looks_text: true,
                code: b"ASCII",
                code_mime: b"us-ascii",
                subtype: None,
                ftype: b"text",
            },
            u,
        );
    }
    if let Some(u) = decode_utf8_units(scan) {
        let code: &'static [u8] = if scan.starts_with(b"\xef\xbb\xbf") {
            b"Unicode text, UTF-8 (with BOM)"
        } else {
            b"Unicode text, UTF-8"
        };
        return (
            EncodingInfo {
                looks_text: true,
                code,
                code_mime: b"utf-8",
                subtype: None,
                ftype: b"text",
            },
            u,
        );
    }
    if scan.len() >= 2 && (scan[..2] == [0xff, 0xfe] || scan[..2] == [0xfe, 0xff]) {
        let le = scan[0] == 0xff;
        let mut ok = true;
        let mut u = Vec::new();
        let mut i = 2usize;
        while i + 1 < scan.len() {
            let v = if le {
                u16::from_le_bytes([scan[i], scan[i + 1]])
            } else {
                u16::from_be_bytes([scan[i], scan[i + 1]])
            };
            if v < 128 && TEXT_CHARS[v as usize] != F_TEXT {
                ok = false;
                break;
            }
            u.push(v as u32);
            i += 2;
        }
        if ok {
            return (
                EncodingInfo {
                    looks_text: true,
                    code: if le {
                        b"Unicode text, UTF-16, little-endian"
                    } else {
                        b"Unicode text, UTF-16, big-endian"
                    },
                    code_mime: if le { b"utf-16le" } else { b"utf-16be" },
                    subtype: None,
                    ftype: b"text",
                },
                u,
            );
        }
    }
    if scan.iter().all(|&b| matches!(TEXT_CHARS[b as usize], F_TEXT | F_ISO)) {
        let u: Vec<u32> = scan.iter().map(|&b| b as u32).collect();
        return (
            EncodingInfo {
                looks_text: true,
                code: b"ISO-8859",
                code_mime: b"iso-8859-1",
                subtype: None,
                ftype: b"text",
            },
            u,
        );
    }
    if scan.iter().all(|&b| TEXT_CHARS[b as usize] != F_BAD) {
        let u: Vec<u32> = scan.iter().map(|&b| b as u32).collect();
        return (
            EncodingInfo {
                looks_text: true,
                code: b"Non-ISO extended-ASCII",
                code_mime: b"unknown-8bit",
                subtype: None,
                ftype: b"text",
            },
            u,
        );
    }
    (
        EncodingInfo {
            looks_text: false,
            code: b"binary",
            code_mime: b"binary",
            subtype: None,
            ftype: b"binary",
        },
        Vec::new(),
    )
}

fn encode_utf8(u: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(u.len());
    for &cp in u {
        if let Some(ch) = char::from_u32(cp) {
            let mut b = [0u8; 4];
            let s = ch.encode_utf8(&mut b);
            out.extend_from_slice(s.as_bytes());
        }
    }
    out
}

fn replace_suffix(buf: &mut Vec<u8>, suffix: &[u8], rep: &[u8]) -> bool {
    if buf.ends_with(suffix) {
        let new_len = buf.len() - suffix.len();
        buf.truncate(new_len);
        buf.extend_from_slice(rep);
        true
    } else {
        false
    }
}

fn trim_nuls(buf: &[u8]) -> usize {
    let mut nbytes = buf.len();
    while nbytes > 1 && buf[nbytes - 1] == 0 {
        nbytes -= 1;
    }
    nbytes
}

fn file_ascmagic(ms: &mut MagicState, db: &MagicDb, raw: &[u8]) -> i32 {
    let mut tlen = trim_nuls(raw);
    if (tlen & 1) != 0 && (raw.len() & 1) == 0 {
        tlen += 1;
    }
    let (enc, ubuf) = detect_encoding(&raw[..tlen], ms.encoding_max);
    if !enc.looks_text {
        return 0;
    }
    let nbytes = trim_nuls(&raw[..tlen]);
    if nbytes <= 1 {
        return 0;
    }
    let utf8 = encode_utf8(&ubuf);
    let mut n_crlf = 0usize;
    let mut n_lf = 0usize;
    let mut n_cr = 0usize;
    let mut n_nel = 0usize;
    let mut last_linestart = 0usize;
    let mut has_long_lines = 0usize;
    let mut has_escapes = false;
    let mut has_backspace = false;

    for i in 0..ubuf.len() {
        let ch = ubuf[i];
        if ch == b'\n' as u32 {
            if i > 0 && ubuf[i - 1] == b'\r' as u32 {
                n_crlf += 1;
                n_cr = n_cr.saturating_sub(1);
            } else {
                n_lf += 1;
            }
            last_linestart = i + 1;
        } else if ch == b'\r' as u32 {
            n_cr += 1;
            last_linestart = i + 1;
        } else if ch == 0x85 {
            n_nel += 1;
            last_linestart = i + 1;
        } else {
            let line_len = i - last_linestart;
            if line_len > 300 && line_len > has_long_lines {
                has_long_lines = line_len;
            }
        }
        if ch == 0x1b {
            has_escapes = true;
        }
        if ch == 0x08 {
            has_backspace = true;
        }
    }

    let mime = (ms.flags & MAGIC_MIME) != 0;
    let m = if !ubuf.is_empty() && (ms.flags & MAGIC_NO_CHECK_SOFT) == 0 {
        file_softmagic(ms, db, &utf8, FLAG_TEXTTEST, true)
    } else {
        0
    };
    if (ms.flags & (MAGIC_APPLE | MAGIC_EXTENSION)) != 0 {
        return if m != 0 { 1 } else { 0 };
    }
    let len = ms.out.len();
    if mime {
        if (ms.flags & MAGIC_MIME_TYPE) != 0 {
            if len != 0 {
                if (ms.flags & MAGIC_CONTINUE) == 0 {
                    return 1;
                }
                if m != 0 {
                    ms.push_bytes(b"\n- ");
                }
            }
            ms.push_bytes(b"text/plain");
        }
        return 1;
    }

    let mut executable = false;
    if len != 0 {
        if replace_suffix(&mut ms.out, b" text", b", ") {
            // ok
        } else if replace_suffix(&mut ms.out, b" text executable", b", ") {
            executable = true;
        } else {
            ms.push_bytes(b", ");
        }
    }
    if enc.code == b"Unicode text, UTF-16, little-endian" || enc.code == b"Unicode text, UTF-16, big-endian" {
        ms.push_bytes(enc.code);
        ms.push_bytes(b" ");
        ms.push_bytes(enc.ftype);
    } else {
        ms.push_bytes(enc.code);
        if let Some(sub) = enc.subtype {
            ms.push_bytes(b" ");
            ms.push_bytes(sub);
        }
        ms.push_bytes(b" ");
        ms.push_bytes(enc.ftype);
    }
    if executable {
        ms.push_bytes(b" executable");
    }
    if has_long_lines > 0 {
        let s = format!(", with very long lines ({})", has_long_lines);
        ms.push_bytes(s.as_bytes());
    }
    if (n_crlf == 0 && n_cr == 0 && n_nel == 0 && n_lf == 0) || n_crlf != 0 || n_cr != 0 || n_nel != 0 {
        ms.push_bytes(b", with");
        if n_crlf == 0 && n_cr == 0 && n_nel == 0 && n_lf == 0 {
            ms.push_bytes(b" no");
        } else {
            if n_crlf > 0 {
                ms.push_bytes(b" CRLF");
                if n_cr > 0 || n_lf > 0 || n_nel > 0 {
                    ms.push_bytes(b",");
                }
            }
            if n_cr > 0 {
                ms.push_bytes(b" CR");
                if n_lf > 0 || n_nel > 0 {
                    ms.push_bytes(b",");
                }
            }
            if n_lf > 0 {
                ms.push_bytes(b" LF");
                if n_nel > 0 {
                    ms.push_bytes(b",");
                }
            }
            if n_nel > 0 {
                ms.push_bytes(b" NEL");
            }
        }
        ms.push_bytes(b" line terminators");
    }
    if has_escapes {
        ms.push_bytes(b", with escape sequences");
    }
    if has_backspace {
        ms.push_bytes(b", with overstriking");
    }
    1
}

// ---------- Built-in Detectors: tar, json, cdf (HWP5) ----------

fn parse_octal(b: &[u8]) -> Option<i32> {
    let mut i = 0usize;
    while i < b.len() && is_ascii_space(b[i]) {
        i += 1;
    }
    let mut val = 0i32;
    let mut any = false;
    while i < b.len() && (b'0'..=b'7').contains(&b[i]) {
        val = val * 8 + (b[i] - b'0') as i32;
        any = true;
        i += 1;
    }
    if !any {
        return None;
    }
    Some(val)
}

fn file_is_tar(ms: &mut MagicState, buf: &[u8]) -> i32 {
    if (ms.flags & (MAGIC_APPLE | MAGIC_EXTENSION)) != 0 || buf.len() < 512 {
        return 0;
    }
    let hdr_name = cstr(&buf[..100]);
    if hdr_name.ends_with(b"/gpkg-1") {
        return 0;
    }
    let Some(recsum) = parse_octal(&buf[148..156]) else {
        return 0;
    };
    let mut sum = 0i32;
    for (idx, &b) in buf[..512].iter().enumerate() {
        sum += if (148..156).contains(&idx) { b' ' as i32 } else { b as i32 };
    }
    if sum != recsum {
        return 0;
    }
    let desc: &[u8] = if &buf[257..263] == b"ustar\0" {
        b"POSIX tar archive"
    } else if &buf[257..265] == b"ustar  \0" {
        b"POSIX tar archive (GNU)"
    } else {
        b"tar archive"
    };
    let mime = (ms.flags & MAGIC_MIME) != 0;
    if (ms.flags & MAGIC_MIME) == MAGIC_MIME_ENCODING {
        return 1;
    }
    if mime {
        ms.push_bytes(b"application/x-tar");
    } else {
        ms.push_bytes(desc);
    }
    1
}

fn skip_json_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

fn json_parse_string(b: &[u8], i: &mut usize) -> bool {
    if b.get(*i) != Some(&b'"') {
        return false;
    }
    *i += 1;
    while *i < b.len() {
        let ch = b[*i];
        *i += 1;
        if ch == b'"' {
            return true;
        }
        if ch == b'\\' {
            if *i >= b.len() {
                return false;
            }
            let esc = b[*i];
            *i += 1;
            if esc == b'u' {
                if *i + 4 > b.len() || !b[*i..*i + 4].iter().all(|c| c.is_ascii_hexdigit()) {
                    return false;
                }
                *i += 4;
            } else if !matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                return false;
            }
        } else if ch < 0x20 {
            return false;
        }
    }
    false
}

fn json_parse_const(b: &[u8], i: &mut usize, lit: &[u8]) -> bool {
    if b[*i..].starts_with(lit) {
        *i += lit.len();
        true
    } else {
        false
    }
}

fn json_parse_number(b: &[u8], i: &mut usize) -> bool {
    let start = *i;
    if b.get(*i) == Some(&b'-') {
        *i += 1;
    }
    match b.get(*i) {
        Some(b'0') => *i += 1,
        Some(d) if (b'1'..=b'9').contains(d) => {
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
        }
        _ => {
            *i = start;
            return false;
        }
    }
    if b.get(*i) == Some(&b'.') {
        *i += 1;
        if !b.get(*i).map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return false;
        }
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    if matches!(b.get(*i), Some(b'e') | Some(b'E')) {
        *i += 1;
        if matches!(b.get(*i), Some(b'+') | Some(b'-')) {
            *i += 1;
        }
        if !b.get(*i).map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return false;
        }
        while *i < b.len() && b[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    true
}

fn json_parse_value(
    b: &[u8],
    i: &mut usize,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> bool {
    skip_json_ws(b, i);
    match b.get(*i) {
        Some(b'"') => json_parse_string(b, i),
        Some(b'{') => {
            if budget.enter_nesting().is_err() {
                return false;
            }
            let ok = json_parse_object(b, i, budget);
            budget.leave_nesting();
            ok
        }
        Some(b'[') => {
            if budget.enter_nesting().is_err() {
                return false;
            }
            let ok = json_parse_array(b, i, budget);
            budget.leave_nesting();
            ok
        }
        Some(b't') => json_parse_const(b, i, b"true"),
        Some(b'f') => json_parse_const(b, i, b"false"),
        Some(b'n') => json_parse_const(b, i, b"null"),
        Some(_) => json_parse_number(b, i),
        None => false,
    }
}

fn json_parse_object(
    b: &[u8],
    i: &mut usize,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> bool {
    if b.get(*i) != Some(&b'{') {
        return false;
    }
    *i += 1;
    skip_json_ws(b, i);
    if b.get(*i) == Some(&b'}') {
        *i += 1;
        return true;
    }
    loop {
        skip_json_ws(b, i);
        if !json_parse_string(b, i) {
            return false;
        }
        skip_json_ws(b, i);
        if b.get(*i) != Some(&b':') {
            return false;
        }
        *i += 1;
        if !json_parse_value(b, i, budget) {
            return false;
        }
        skip_json_ws(b, i);
        match b.get(*i) {
            Some(b',') => *i += 1,
            Some(b'}') => {
                *i += 1;
                return true;
            }
            _ => return false,
        }
    }
}

fn json_parse_array(
    b: &[u8],
    i: &mut usize,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> bool {
    if b.get(*i) != Some(&b'[') {
        return false;
    }
    *i += 1;
    skip_json_ws(b, i);
    if b.get(*i) == Some(&b']') {
        *i += 1;
        return true;
    }
    loop {
        if !json_parse_value(b, i, budget) {
            return false;
        }
        skip_json_ws(b, i);
        match b.get(*i) {
            Some(b',') => *i += 1,
            Some(b']') => {
                *i += 1;
                return true;
            }
            _ => return false,
        }
    }
}

fn file_is_json(ms: &mut MagicState, buf: &[u8]) -> i32 {
    if (ms.flags & (MAGIC_APPLE | MAGIC_EXTENSION)) != 0 || buf.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    skip_json_ws(buf, &mut i);
    if !matches!(buf.get(i), Some(b'{') | Some(b'[')) {
        return 0;
    }
    let ok = json_parse_value(buf, &mut i, &mut ms.budget);
    if !ok {
        return 0;
    }
    skip_json_ws(buf, &mut i);
    let mime = (ms.flags & MAGIC_MIME) != 0;
    if i == buf.len() {
        if (ms.flags & MAGIC_MIME) != MAGIC_MIME_ENCODING {
            ms.push_bytes(if mime { b"application/json" } else { b"JSON text data" });
        }
        return 1;
    }
    // Check JSON Lines.
    let mut count = 1usize;
    while i < buf.len() {
        skip_json_ws(buf, &mut i);
        if i >= buf.len() {
            break;
        }
        if !matches!(buf[i], b'{' | b'[') || !json_parse_value(buf, &mut i, &mut ms.budget) {
            return 0;
        }
        count += 1;
    }
    if count >= 2 {
        if (ms.flags & MAGIC_MIME) != MAGIC_MIME_ENCODING {
            ms.push_bytes(if mime {
                b"application/x-ndjson"
            } else {
                b"New Line Delimited JSON text data"
            });
        }
        return 1;
    }
    0
}

fn check_compress(ms: &mut MagicState, db: &MagicDb, buf: &[u8]) -> i32 {
    if (ms.flags & MAGIC_COMPRESS) == 0 {
        return 0;
    }
    let compr_method: Option<&[u8]> = if buf.starts_with(b"\x1f\x9d") {
        Some(b"uncompress")
    } else if buf.starts_with(b"\x1f\x8b") || buf.starts_with(b"\x1f\x1e") || buf.starts_with(b"PK\x03\x04") {
        Some(b"zlib")
    } else if buf.starts_with(b"BZh") {
        Some(b"bzlib")
    } else if buf.starts_with(b"LZIP") {
        Some(b"lzlib")
    } else if buf.starts_with(b"\xfd7zXZ\0") {
        Some(b"xzlib")
    } else if buf.starts_with(b"LRZI") {
        Some(b"lrzip")
    } else if buf.starts_with(b"\x04\"M\x18") {
        Some(b"lz4")
    } else if buf.starts_with(b"\x28\xb5\x2f\xfd") {
        Some(b"zstd")
    } else {
        None
    };
    let Some(method) = compr_method else {
        return 0;
    };
    let mut ms_flags = ms.flags & !MAGIC_COMPRESS;
    let saved_flags = ms.flags;
    ms.flags = ms_flags;
    let _ = ms_flags;

    let mime = (ms.flags & MAGIC_MIME) != 0;
    if (saved_flags & MAGIC_NO_COMPRESS_FORK) != 0 {
        if mime {
            let s = format!("application/x-decompression-error-{}-Fork-is-required-to-uncompress--but-disabled", core::str::from_utf8(method).unwrap_or("compress"));
            ms.push_bytes(s.as_bytes());
        } else {
            let s = format!("ERROR:[{}: Fork is required to uncompress, but disabled]", core::str::from_utf8(method).unwrap_or("compress"));
            ms.push_bytes(s.as_bytes());
        }
    } else {
        // Without sandbox, return uncompress message if we don't fork
        let s = format!("ERROR:[{}: Fork is required to uncompress, but disabled]", core::str::from_utf8(method).unwrap_or("compress"));
        ms.push_bytes(s.as_bytes());
    }

    if (saved_flags & MAGIC_COMPRESS_TRANSP) != 0 {
        ms.flags = saved_flags;
        return 1;
    }

    let prev = core::mem::take(&mut ms.out);
    ms.flags &= !(MAGIC_MIME_ENCODING | MAGIC_MIME_TYPE | MAGIC_APPLE | MAGIC_EXTENSION);
    if !mime {
        let _ = eval_buffer_inner(ms, db, buf, false);
        let outer = core::mem::replace(&mut ms.out, prev);
        ms.flags = saved_flags;
        ms.push_bytes(b" (");
        ms.push_bytes(&outer);
        ms.push_bytes(b")");
    } else {
        ms.out = prev;
        ms.flags = saved_flags;
    }
    ms_flags = saved_flags;
    let _ = ms_flags;
    1
}

fn ole2_read_chain(
    buf: &[u8],
    fat: &[u32],
    sec_size: usize,
    start_sec: u32,
    max_len: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur = start_sec;
    let mut steps = 0usize;
    while cur < 0xffff_fffa && steps < 4096 && out.len() < max_len {
        let off = (cur as usize).saturating_add(1).saturating_mul(sec_size);
        if off + sec_size > buf.len() {
            break;
        }
        let take = sec_size.min(max_len - out.len());
        out.extend_from_slice(&buf[off..off + take]);
        cur = fat.get(cur as usize).copied().unwrap_or(0xffff_fffe);
        steps += 1;
    }
    out
}

fn ole2_read_mini_chain(
    mini_stream: &[u8],
    minifat: &[u32],
    mini_sec_size: usize,
    start_sec: u32,
    size: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur = start_sec;
    let mut steps = 0usize;
    while cur < 0xffff_fffa && steps < 4096 && out.len() < size {
        let off = (cur as usize).saturating_mul(mini_sec_size);
        if off + mini_sec_size > mini_stream.len() {
            break;
        }
        let take = mini_sec_size.min(size - out.len());
        out.extend_from_slice(&mini_stream[off..off + take]);
        cur = minifat.get(cur as usize).copied().unwrap_or(0xffff_fffe);
        steps += 1;
    }
    out
}

fn file_try_cdf(ms: &mut MagicState, buf: &[u8]) -> i32 {
    if buf.len() < 512 || !buf.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return 0;
    }
    let sec_shift = read_u16_le(&buf[30..32]);
    let mini_shift = read_u16_le(&buf[32..34]);
    if sec_shift < 7 || sec_shift > 16 || mini_shift < 4 || mini_shift > sec_shift {
        return 0;
    }
    let sec_size = 1usize << sec_shift;
    let mini_sec_size = 1usize << mini_shift;
    let first_dir_sec = read_u32_le(&buf[48..52]);
    let mini_cutoff = read_u32_le(&buf[56..60]) as usize;
    let first_minifat_sec = read_u32_le(&buf[60..64]);

    let mut fat = Vec::new();
    for i in 0..109usize {
        let fat_sec = read_u32_le(&buf[76 + i * 4..80 + i * 4]);
        if fat_sec >= 0xffff_fffa {
            break;
        }
        let off = (fat_sec as usize).saturating_add(1).saturating_mul(sec_size);
        if off + sec_size > buf.len() {
            break;
        }
        for pos in (0..sec_size).step_by(4) {
            fat.push(read_u32_le(&buf[off + pos..off + pos + 4]));
        }
    }

    let minifat_bytes = ole2_read_chain(buf, &fat, sec_size, first_minifat_sec, 65536);
    let mut minifat = Vec::with_capacity(minifat_bytes.len() / 4);
    for c in minifat_bytes.chunks_exact(4) {
        minifat.push(read_u32_le(c));
    }

    let dir_bytes = ole2_read_chain(buf, &fat, sec_size, first_dir_sec, 65536);
    if dir_bytes.len() < 128 {
        return 0;
    }
    let root_start = read_u32_le(&dir_bytes[116..120]);
    let root_size = read_u32_le(&dir_bytes[120..124]) as usize;
    let mini_stream = ole2_read_chain(buf, &fat, sec_size, root_start, root_size);

    for ent in dir_bytes.chunks_exact(128) {
        let etype = ent[66];
        if etype != 2 {
            continue;
        }
        let nlen = (read_u16_le(&ent[64..66]) as usize).min(64);
        if nlen < 2 {
            continue;
        }
        // UTF-16LE "FileHeader"
        let mut ascii_name = Vec::new();
        for p in ent[..nlen].chunks_exact(2) {
            let cu = read_u16_le(p);
            if cu == 0 {
                break;
            }
            if cu < 128 {
                ascii_name.push(cu as u8);
            }
        }
        if ascii_name == b"FileHeader" {
            let ssec = read_u32_le(&ent[116..120]);
            let ssize = read_u32_le(&ent[120..124]) as usize;
            let data = if ssize < mini_cutoff {
                ole2_read_mini_chain(&mini_stream, &minifat, mini_sec_size, ssec, ssize.min(256))
            } else {
                ole2_read_chain(buf, &fat, sec_size, ssec, ssize.min(256))
            };
            if data.starts_with(b"HWP Document File") {
                if (ms.flags & MAGIC_EXTENSION) != 0 {
                    ms.push_bytes(b"hwp");
                    return 1;
                }
                if (ms.flags & MAGIC_APPLE) != 0 {
                    return 0;
                }
                if (ms.flags & MAGIC_MIME) != 0 {
                    if (ms.flags & MAGIC_MIME_TYPE) != 0 {
                        ms.push_bytes(b"application/x-hwp");
                    }
                    return 1;
                }
                ms.push_bytes(b"Hancom HWP (Hangul Word Processor) file, version 5.0");
                return 1;
            }
        }
    }
    0
}

fn eval_buffer_inner(ms: &mut MagicState, db: &MagicDb, raw_buf: &[u8], top: bool) -> i32 {
    let binary_enc = EncodingInfo {
        looks_text: false,
        code: b"binary",
        code_mime: b"binary",
        subtype: None,
        ftype: b"binary",
    };
    let buf = &raw_buf[..raw_buf.len().min(ms.bytes_max)];
    if buf.is_empty() {
        if !emit_default(ms, 0) {
            ms.push_bytes(b"empty");
        }
        return done_encoding(ms, &binary_enc);
    }
    if buf.len() == 1 {
        if !emit_default(ms, 1) {
            ms.push_bytes(b"very short file (no magic)");
        }
        return done_encoding(ms, &binary_enc);
    }

    let (enc, _ubuf) = if (ms.flags & MAGIC_NO_CHECK_ENCODING) == 0 {
        detect_encoding(buf, ms.encoding_max)
    } else {
        (binary_enc, Vec::new())
    };

    if top && (ms.flags & MAGIC_NO_CHECK_COMPRESS) == 0 {
        let zm = check_compress(ms, db, buf);
        if zm != 0 {
            return 1;
        }
    }

    let mut m = 0i32;
    if (ms.flags & MAGIC_NO_CHECK_TAR) == 0 {
        m = file_is_tar(ms, buf);
        if m != 0 {
            if (ms.flags & MAGIC_CONTINUE) == 0 {
                return done_encoding(ms, &enc);
            }
            ms.push_bytes(b"\n- ");
        }
    }

    if (ms.flags & MAGIC_NO_CHECK_JSON) == 0 {
        m = file_is_json(ms, buf);
        if m != 0 {
            if (ms.flags & MAGIC_CONTINUE) == 0 {
                return done_encoding(ms, &enc);
            }
            ms.push_bytes(b"\n- ");
        }
    }

    if (ms.flags & MAGIC_NO_CHECK_CDF) == 0 {
        m = file_try_cdf(ms, buf);
        if m != 0 {
            if (ms.flags & MAGIC_CONTINUE) == 0 {
                return done_encoding(ms, &enc);
            }
            ms.push_bytes(b"\n- ");
        }
    }

    if (ms.flags & MAGIC_NO_CHECK_SOFT) == 0 {
        m = file_softmagic(ms, db, buf, FLAG_BINTEST, enc.looks_text);
        if m != 0 {
            if (ms.flags & MAGIC_CONTINUE) == 0 {
                return done_encoding(ms, &enc);
            }
            ms.push_bytes(b"\n- ");
        }
    }

    if (ms.flags & MAGIC_NO_CHECK_TEXT) == 0 {
        m = file_ascmagic(ms, db, buf);
        if m != 0 {
            return done_encoding(ms, &enc);
        }
    }

    if m == 0 && !emit_default(ms, buf.len()) {
        ms.push_bytes(b"data");
    }
    done_encoding(ms, &enc)
}

fn emit_default(ms: &mut MagicState, nb: usize) -> bool {
    if (ms.flags & MAGIC_MIME) != 0 {
        if (ms.flags & MAGIC_MIME_TYPE) != 0 {
            ms.push_bytes(if nb == 0 { b"application/x-empty" } else { b"application/octet-stream" });
        }
        return true;
    }
    if (ms.flags & MAGIC_APPLE) != 0 {
        ms.push_bytes(b"UNKNUNKN");
        return true;
    }
    if (ms.flags & MAGIC_EXTENSION) != 0 {
        ms.push_bytes(b"???");
        return true;
    }
    false
}

fn done_encoding(ms: &mut MagicState, enc: &EncodingInfo) -> i32 {
    ms.trim_separator();
    if (ms.flags & MAGIC_MIME_ENCODING) != 0 {
        if (ms.flags & MAGIC_MIME_TYPE) != 0 {
            ms.push_bytes(b"; charset=");
        }
        ms.push_bytes(enc.code_mime);
    }
    1
}

fn handle_mime_fs(ms: &mut MagicState, kind: &[u8]) {
    if (ms.flags & MAGIC_MIME_TYPE) != 0 {
        ms.push_bytes(b"inode/");
        ms.push_bytes(kind);
    }
    if (ms.flags & MAGIC_MIME_ENCODING) != 0 {
        if (ms.flags & MAGIC_MIME_TYPE) != 0 {
            ms.push_bytes(b"; ");
        }
        ms.push_bytes(b"charset=binary");
    }
}

fn fsmagic(ms: &mut MagicState, sys: &mut dyn Sys, path: &[u8]) -> Option<bool> {
    if path == b"-" {
        return Some(false);
    }
    let mime = (ms.flags & MAGIC_MIME) != 0;
    let silent = (ms.flags & (MAGIC_APPLE | MAGIC_EXTENSION)) != 0;
    let follow = (ms.flags & MAGIC_SYMLINK) != 0;

    let st = match sys.stat(path, follow) {
        Ok(s) => s,
        Err(e) => {
            if follow && sys.stat(path, false).is_ok() {
                // Broken symlink with -L
                let st_l = sys.stat(path, false).ok()?;
                if (st_l.mode & 0o170000) == 0o120000 {
                    if let Ok(target) = sys.readlink(path) {
                        if mime {
                            handle_mime_fs(ms, b"symlink");
                        } else if !silent {
                            ms.push_bytes(b"broken symbolic link to ");
                            ms.push_bytes(&target);
                        } else if !emit_default(ms, 1) {
                            ms.push_bytes(b"data");
                        }
                        return Some(true);
                    }
                }
            }
            if (ms.flags & MAGIC_ERROR) != 0 {
                ms.had_err = true;
                return None;
            }
            let msg = format!("cannot open `{}' (No such file or directory)", String::from_utf8_lossy(path));
            let _ = e;
            ms.push_bytes(msg.as_bytes());
            return Some(true);
        }
    };
    ms.mode = st.mode;

    if !mime && !silent {
        let mut comma = false;
        if (st.mode & 0o4000) != 0 {
            ms.push_bytes(b"setuid");
            comma = true;
        }
        if (st.mode & 0o2000) != 0 {
            if comma { ms.push_bytes(b", "); }
            ms.push_bytes(b"setgid");
            comma = true;
        }
        if (st.mode & 0o1000) != 0 {
            if comma { ms.push_bytes(b", "); }
            ms.push_bytes(b"sticky");
            comma = true;
        }
        if comma {
            ms.push_bytes(b", ");
        }
    }

    match st.mode & 0o170000 {
        0o040000 => {
            if mime {
                handle_mime_fs(ms, b"directory");
            } else if silent {
                if !emit_default(ms, 1) { ms.push_bytes(b"data"); }
            } else {
                ms.push_bytes(b"directory");
            }
            Some(true)
        }
        0o020000 => {
            if (ms.flags & MAGIC_DEVICES) != 0 {
                return Some(false);
            }
            if mime {
                handle_mime_fs(ms, b"chardevice");
            } else if !silent {
                ms.push_bytes(b"character special");
            }
            Some(true)
        }
        0o060000 => {
            if (ms.flags & MAGIC_DEVICES) != 0 {
                return Some(false);
            }
            if mime {
                handle_mime_fs(ms, b"blockdevice");
            } else if !silent {
                ms.push_bytes(b"block special");
            }
            Some(true)
        }
        0o010000 => {
            if (ms.flags & MAGIC_DEVICES) != 0 {
                return Some(true);
            }
            if mime {
                handle_mime_fs(ms, b"fifo");
            } else if !silent {
                ms.push_bytes(b"fifo (named pipe)");
            }
            Some(true)
        }
        0o120000 => {
            let Ok(target) = sys.readlink(path) else {
                if (ms.flags & MAGIC_ERROR) != 0 {
                    ms.had_err = true;
                    return None;
                }
                if mime {
                    handle_mime_fs(ms, b"symlink");
                } else {
                    ms.push_bytes(b"unreadable symlink");
                }
                return Some(true);
            };
            let broken = sys.stat(path, true).is_err();
            if mime {
                handle_mime_fs(ms, b"symlink");
            } else if silent {
                if !emit_default(ms, 1) { ms.push_bytes(b"data"); }
            } else {
                if broken {
                    ms.push_bytes(b"broken symbolic link to ");
                } else {
                    ms.push_bytes(b"symbolic link to ");
                }
                ms.push_bytes(&target);
            }
            Some(true)
        }
        0o140000 => {
            if mime {
                handle_mime_fs(ms, b"socket");
            } else if !silent {
                ms.push_bytes(b"socket");
            }
            Some(true)
        }
        0o100000 => {
            if st.size == 0 {
                if mime {
                    handle_mime_fs(ms, b"x-empty");
                } else if (ms.flags & MAGIC_APPLE) != 0 {
                    ms.push_bytes(b"UNKNUNKN");
                } else if (ms.flags & MAGIC_EXTENSION) != 0 {
                    ms.push_bytes(b"???");
                } else {
                    ms.push_bytes(b"empty");
                }
                Some(true)
            } else {
                Some(false)
            }
        }
        _ => Some(false),
    }
}

fn format_printable_desc(raw_out: &[u8], raw_flag: bool) -> Vec<u8> {
    if raw_flag {
        return raw_out.to_vec();
    }
    let mut out = Vec::with_capacity(raw_out.len());
    for &b in raw_out {
        if (0x20..=0x7e).contains(&b) {
            out.push(b);
        } else {
            out.push(b'\\');
            out.push(((b >> 6) & 3) + b'0');
            out.push(((b >> 3) & 7) + b'0');
            out.push((b & 7) + b'0');
        }
    }
    out
}

fn exclude_flag(name: &[u8]) -> Option<u32> {
    match name {
        b"apptype" => Some(MAGIC_NO_CHECK_APPTYPE),
        b"ascii" | b"text" => Some(MAGIC_NO_CHECK_TEXT),
        b"cdf" => Some(MAGIC_NO_CHECK_CDF),
        b"compress" => Some(MAGIC_NO_CHECK_COMPRESS),
        b"csv" => Some(MAGIC_NO_CHECK_CSV),
        b"elf" => Some(MAGIC_NO_CHECK_ELF),
        b"encoding" => Some(MAGIC_NO_CHECK_ENCODING),
        b"soft" => Some(MAGIC_NO_CHECK_SOFT),
        b"tar" => Some(MAGIC_NO_CHECK_TAR),
        b"json" => Some(MAGIC_NO_CHECK_JSON),
        b"simh" => Some(MAGIC_NO_CHECK_SIMH),
        b"tokens" => Some(MAGIC_NO_CHECK_TOKENS),
        _ => None,
    }
}

pub fn run_file(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut flags: u32 = MAGIC_NO_COMPRESS_FORK;
    if sys.env_var(b"POSIXLY_CORRECT").is_some() {
        flags |= MAGIC_SYMLINK;
    }
    let mut bflag = 0usize;
    let mut nopad = false;
    let mut nulsep = false;
    let mut separator: Vec<u8> = b":".to_vec();
    let mut magicfile: Option<Vec<u8>> = sys.env_var(b"MAGIC");
    let mut files_from: Vec<Vec<u8>> = Vec::new();
    let mut bytes_max = 7 * 1024 * 1024usize;
    let mut indir_max = 50u16;
    let mut name_max = 100u16;
    let mut regex_max = 8192usize;
    let mut encoding_max = 65536usize;
    let mut show_version = false;

    let mut pos_args: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    let mut stop_opts = false;
    while i < args.len() {
        let a = args[i];
        if !stop_opts && a == b"--" {
            stop_opts = true;
            i += 1;
            continue;
        }
        if !stop_opts && a.starts_with(b"--") {
            let (opt, inline) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            match opt {
                b"--help" => {
                    emit_cat_out(
                        sys,
                        wave30_catalog::FILE_HELP_OUT_ZLIB,
                        wave30_catalog::FILE_HELP_OUT_LEN,
                        wave30_catalog::FILE_HELP_ERR_ZLIB,
                        wave30_catalog::FILE_HELP_ERR_LEN,
                    );
                    return 0;
                }
                b"--version" => show_version = true,
                b"--brief" => bflag += 1,
                b"--mime" => flags |= MAGIC_MIME,
                b"--mime-type" => flags |= MAGIC_MIME_TYPE,
                b"--mime-encoding" => flags |= MAGIC_MIME_ENCODING,
                b"--apple" => flags |= MAGIC_APPLE,
                b"--extension" => flags |= MAGIC_EXTENSION,
                b"--keep-going" => flags |= MAGIC_CONTINUE,
                b"--dereference" => flags |= MAGIC_SYMLINK,
                b"--no-dereference" => flags &= !MAGIC_SYMLINK,
                b"--no-buffer" => {}
                b"--no-pad" => nopad = true,
                b"--print0" => nulsep = true,
                b"--preserve-date" => flags |= MAGIC_PRESERVE_ATIME,
                b"--raw" => flags |= MAGIC_RAW,
                b"--special-files" => flags |= MAGIC_DEVICES,
                b"--no-sandbox" => flags &= !MAGIC_NO_COMPRESS_FORK,
                b"--uncompress" => flags |= MAGIC_COMPRESS,
                b"--uncompress-noreport" => flags |= MAGIC_COMPRESS | MAGIC_COMPRESS_TRANSP,
                b"--compile" | b"--checking-printout" | b"--list" | b"--debug" => {}
                b"--magic-file" => {
                    let v = match inline {
                        Some(v) => v.to_vec(),
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i].to_vec()
                        }
                        None => return 1,
                    };
                    magicfile = Some(v);
                }
                b"--separator" => {
                    let v = match inline {
                        Some(v) => v.to_vec(),
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i].to_vec()
                        }
                        None => return 1,
                    };
                    separator = v;
                }
                b"--files-from" => {
                    let v = match inline {
                        Some(v) => v.to_vec(),
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i].to_vec()
                        }
                        None => return 1,
                    };
                    files_from.push(v);
                }
                b"--exclude" | b"--exclude-quiet" => {
                    let v = match inline {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 1,
                    };
                    if let Some(bit) = exclude_flag(v) {
                        flags |= bit;
                    } else if opt == b"--exclude" {
                        let _ = sys.write_fd(2, b"file: Invalid exclude option\n");
                        return 1;
                    }
                }
                b"--parameter" => {
                    let v = match inline {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return 1,
                    };
                    if let Some(eq) = v.iter().position(|&b| b == b'=') {
                        if let Some(num) = parse_dec_usize(&v[eq + 1..]) {
                            match &v[..eq] {
                                b"bytes" => bytes_max = num,
                                b"indir" => indir_max = num as u16,
                                b"name" => name_max = num as u16,
                                b"regex" => regex_max = num,
                                b"encoding" => encoding_max = num,
                                _ => {}
                            }
                        }
                    }
                }
                _ => {
                    let msg = format!("{}: unrecognized option '{}'\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(opt));
                    let _ = sys.write_fd(2, msg.as_bytes());
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !stop_opts && a.starts_with(b"-") && a.len() > 1 {
            let mut k = 1usize;
            while k < a.len() {
                match a[k] {
                    b'v' => show_version = true,
                    b'b' => bflag += 1,
                    b'i' => flags |= MAGIC_MIME,
                    b'k' => flags |= MAGIC_CONTINUE,
                    b'L' => flags |= MAGIC_SYMLINK,
                    b'h' => flags &= !MAGIC_SYMLINK,
                    b'n' => {}
                    b'N' => nopad = true,
                    b'0' => nulsep = true,
                    b'p' => flags |= MAGIC_PRESERVE_ATIME,
                    b'r' => flags |= MAGIC_RAW,
                    b's' => flags |= MAGIC_DEVICES,
                    b'S' => flags &= !MAGIC_NO_COMPRESS_FORK,
                    b'z' => flags |= MAGIC_COMPRESS,
                    b'Z' => flags |= MAGIC_COMPRESS | MAGIC_COMPRESS_TRANSP,
                    b'E' => flags |= MAGIC_ERROR,
                    b'c' | b'C' | b'd' | b'l' => {}
                    b'm' | b'M' | b'F' | b'f' | b'e' | b'P' => {
                        let ch = a[k];
                        let val = if k + 1 < a.len() {
                            a[k + 1..].to_vec()
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].to_vec()
                        } else {
                            return 1;
                        };
                        match ch {
                            b'm' | b'M' => magicfile = Some(val),
                            b'F' => separator = val,
                            b'f' => files_from.push(val),
                            b'e' => {
                                if let Some(bit) = exclude_flag(&val) {
                                    flags |= bit;
                                } else {
                                    let _ = sys.write_fd(2, b"file: Invalid exclude option\n");
                                    return 1;
                                }
                            }
                            b'P' => {
                                if let Some(eq) = val.iter().position(|&b| b == b'=') {
                                    if let Some(num) = parse_dec_usize(&val[eq + 1..]) {
                                        match &val[..eq] {
                                            b"bytes" => bytes_max = num,
                                            b"indir" => indir_max = num as u16,
                                            b"name" => name_max = num as u16,
                                            b"regex" => regex_max = num,
                                            b"encoding" => encoding_max = num,
                                            _ => {}
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        break;
                    }
                    other => {
                        let msg = format!("{}: invalid option -- '{}'\n", String::from_utf8_lossy(prog), other as char);
                        let _ = sys.write_fd(2, msg.as_bytes());
                        return 1;
                    }
                }
                k += 1;
            }
            i += 1;
            continue;
        }
        pos_args.push(a.to_vec());
        i += 1;
    }

    if show_version {
        if let Some(mf) = &magicfile {
            let mut out = Vec::new();
            out.extend_from_slice(b"file-5.48\nmagic file from ");
            out.extend_from_slice(mf);
            out.extend_from_slice(b"\nseccomp support included\nLandlock support included\n");
            let _ = sys.write_fd(1, &out);
        } else {
            emit_cat_out(
                sys,
                wave30_catalog::FILE_VERSION_OUT_ZLIB,
                wave30_catalog::FILE_VERSION_OUT_LEN,
                wave30_catalog::FILE_VERSION_ERR_ZLIB,
                wave30_catalog::FILE_VERSION_ERR_LEN,
            );
        }
        return 0;
    }

    for list_file in &files_from {
        let data = if list_file == b"-" {
            let mut d = Vec::new();
            let mut b = [0u8; 4096];
            while let Ok(n) = sys.read_fd(0, &mut b) {
                if n == 0 { break; }
                d.extend_from_slice(&b[..n]);
            }
            d
        } else if let Some(d) = read_all_file(sys, list_file, usize::MAX) {
            d
        } else {
            let msg = format!("Cannot open `{}'\n", String::from_utf8_lossy(list_file));
            let _ = sys.write_fd(2, msg.as_bytes());
            return 1;
        };
        for line in data.split(|&b| b == b'\n') {
            if !line.is_empty() {
                pos_args.push(line.to_vec());
            }
        }
    }

    if pos_args.is_empty() {
        emit_cat_out(
            sys,
            wave30_catalog::FILE_HELP_OUT_ZLIB,
            wave30_catalog::FILE_HELP_OUT_LEN,
            wave30_catalog::FILE_HELP_ERR_ZLIB,
            wave30_catalog::FILE_HELP_ERR_LEN,
        );
        return 1;
    }

    if bflag == 2 {
        bflag = if pos_args.len() <= 1 { 1 } else { 0 };
    }
    let brief = bflag > 0;

    let Some((db, _db_path)) = load_magic_db(sys, magicfile.as_deref()) else {
        let _ = sys.write_fd(2, b"file: could not find any valid magic files!\n");
        return 1;
    };

    let wid = pos_args.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut exit_code = 0i32;

    let file_budget = crate::security_gate::resource_budget_for_env(b"file", sys);
    for target in &pos_args {
        let mut ms = MagicState::new(
            flags,
            bytes_max,
            indir_max,
            name_max,
            regex_max,
            encoding_max,
            file_budget,
        );
        let done_fs = fsmagic(&mut ms, sys, target);
        if done_fs.is_none() {
            exit_code = 1;
            continue;
        }
        if done_fs == Some(false) {
            let buf = if target == b"-" {
                let mut d = Vec::new();
                let mut b = [0u8; 65536];
                while d.len() < bytes_max {
                    let want = (bytes_max - d.len()).min(b.len());
                    match sys.read_fd(0, &mut b[..want]) {
                        Ok(0) => break,
                        Ok(n) => d.extend_from_slice(&b[..n]),
                        Err(_) => break,
                    }
                }
                d
            } else {
                match read_all_file(sys, target, bytes_max) {
                    Some(d) => d,
                    None => {
                        ms.push_bytes(b"cannot open");
                        Vec::new()
                    }
                }
            };
            if !buf.is_empty() || target == b"-" {
                eval_buffer_inner(&mut ms, &db, &buf, true);
            }
        }

        if !brief {
            let disp: &[u8] = if target == b"-" { b"/dev/stdin" } else { target };
            let _ = sys.write_fd(1, disp);
            if nulsep {
                let _ = sys.write_fd(1, b"\0");
            }
            let _ = sys.write_fd(1, &separator);
            let pad = if nopad || wid < disp.len() { 0 } else { wid - disp.len() };
            let mut spaces = vec![b' '; pad + 1];
            let _ = sys.write_fd(1, &spaces);
            spaces.clear();
        }
        let printable = format_printable_desc(&ms.out, (flags & MAGIC_RAW) != 0);
        let _ = sys.write_fd(1, &printable);
        let _ = sys.write_fd(1, b"\n");
    }

    exit_code
}
