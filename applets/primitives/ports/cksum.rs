// SPDX-License-Identifier: GPL-3.0-or-later

use crate::records::Records;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{ArgMatchError, format_argmatch_error};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::digest::{
    append_escaped_filename, append_hex_lower, blake2b, decode_escaped_filename, decode_hex,
    encode_base64_std, needs_filename_escape, sha1, sha3, sm3,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::primitives::Sys;
use rustbox_sys::stream::Reader;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const TAG_VAL: i32 = 256;
const UNTAGGED_VAL: i32 = 257;
const BASE64_VAL: i32 = 258;
const RAW_VAL: i32 = 259;
const IGNORE_MISSING_VAL: i32 = 260;
const QUIET_VAL: i32 = 261;
const STATUS_VAL: i32 = 262;
const STRICT_VAL: i32 = 263;
const DEBUG_VAL: i32 = 264;

const CKSUM_SPECS: [OptSpec<'static>; 17] = [
    OptSpec::req("algorithm", b'a'),
    OptSpec::long_flag("base64", BASE64_VAL),
    OptSpec::flag("binary", b'b'),
    OptSpec::flag("check", b'c'),
    OptSpec::req("length", b'l'),
    OptSpec::long_flag("raw", RAW_VAL),
    OptSpec::flag("sysv", b's'),
    OptSpec::long_flag("tag", TAG_VAL),
    OptSpec::flag("text", b't'),
    OptSpec::long_flag("untagged", UNTAGGED_VAL),
    OptSpec::flag("zero", b'z'),
    OptSpec::long_flag("ignore-missing", IGNORE_MISSING_VAL),
    OptSpec::long_flag("quiet", QUIET_VAL),
    OptSpec::long_flag("status", STATUS_VAL),
    OptSpec::long_flag("strict", STRICT_VAL),
    OptSpec::flag("warn", b'w'),
    OptSpec::long_flag("debug", DEBUG_VAL),
];

const B2SUM_SPECS: [OptSpec<'static>; 12] = [
    OptSpec::req("algorithm", b'a'),
    OptSpec::flag("binary", b'b'),
    OptSpec::flag("check", b'c'),
    OptSpec::req("length", b'l'),
    OptSpec::long_flag("tag", TAG_VAL),
    OptSpec::flag("text", b't'),
    OptSpec::flag("zero", b'z'),
    OptSpec::long_flag("ignore-missing", IGNORE_MISSING_VAL),
    OptSpec::long_flag("quiet", QUIET_VAL),
    OptSpec::long_flag("status", STATUS_VAL),
    OptSpec::long_flag("strict", STRICT_VAL),
    OptSpec::flag("warn", b'w'),
];

const FIXED_DIGEST_SPECS: [OptSpec<'static>; 10] = [
    OptSpec::flag("binary", b'b'),
    OptSpec::flag("check", b'c'),
    OptSpec::long_flag("tag", TAG_VAL),
    OptSpec::flag("text", b't'),
    OptSpec::flag("zero", b'z'),
    OptSpec::long_flag("ignore-missing", IGNORE_MISSING_VAL),
    OptSpec::long_flag("quiet", QUIET_VAL),
    OptSpec::long_flag("status", STATUS_VAL),
    OptSpec::long_flag("strict", STRICT_VAL),
    OptSpec::flag("warn", b'w'),
];

#[derive(Clone, Copy)]
pub(crate) struct FixedDigestSpec {
    pub alg: DigestAlg,
    pub version_name: &'static str,
    pub display_alg: &'static str,
    pub sha2_info_doc: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Bsd,
    Sysv,
    Crc,
    Crc32b,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha2,
    Sha3,
    Blake2b,
    Sm3,
}

const ALG_ENTRIES: [(&[u8], DigestAlg); 14] = [
    (b"bsd", DigestAlg::Bsd),
    (b"sysv", DigestAlg::Sysv),
    (b"crc", DigestAlg::Crc),
    (b"crc32b", DigestAlg::Crc32b),
    (b"md5", DigestAlg::Md5),
    (b"sha1", DigestAlg::Sha1),
    (b"sha224", DigestAlg::Sha224),
    (b"sha256", DigestAlg::Sha256),
    (b"sha384", DigestAlg::Sha384),
    (b"sha512", DigestAlg::Sha512),
    (b"sha2", DigestAlg::Sha2),
    (b"sha3", DigestAlg::Sha3),
    (b"blake2b", DigestAlg::Blake2b),
    (b"sm3", DigestAlg::Sm3),
];

fn help_text_cksum(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print or verify checksums.\n",
            "By default use the 32 bit CRC algorithm.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --algorithm=TYPE\n",
            "         select the digest type to use.  See DIGEST below\n",
            "      --base64\n",
            "         emit base64-encoded digests, not hexadecimal\n",
            "  -c, --check\n",
            "         read checksums from the FILEs and check them\n",
            "  -l, --length=BITS\n",
            "         digest length in bits; must not exceed the max size\n",
            "         and must be a multiple of 8 for blake2b;\n",
            "         must be 224, 256, 384, or 512 for sha2 or sha3\n",
            "      --raw\n",
            "         emit a raw binary digest, not hexadecimal\n",
            "      --tag\n",
            "         create a BSD-style checksum (the default)\n",
            "      --untagged\n",
            "         create a reversed style checksum, without digest type\n",
            "  -z, --zero\n",
            "         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
            "The following five options are useful only when verifying checksums:\n",
            "      --ignore-missing\n",
            "         don't fail or report status for missing files\n",
            "      --quiet\n",
            "         don't print OK for each successfully verified file\n",
            "      --status\n",
            "         don't output anything, status code shows success\n",
            "      --strict\n",
            "         exit non-zero for improperly formatted checksum lines\n",
            "  -w, --warn\n",
            "         warn about improperly formatted checksum lines\n",
            "      --debug\n",
            "         indicate which implementation used\n",
        )
        .as_bytes(),
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nDIGEST determines the digest algorithm and default output format:\n",
            "  sysv      (equivalent to sum -s)\n",
            "  bsd       (equivalent to sum -r)\n",
            "  crc       (equivalent to cksum)\n",
            "  crc32b    (only available through cksum)\n",
            "  md5       (equivalent to md5sum)\n",
            "  sha1      (equivalent to sha1sum)\n",
            "  sha2      (equivalent to sha{224,256,384,512}sum)\n",
            "  sha3      (only available through cksum)\n",
            "  blake2b   (equivalent to b2sum)\n",
            "  sm3       (only available through cksum)\n\n",
            "When checking, the input should be a former output of this program,\n",
            "or equivalent standalone program.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "cksum");
    out
}

fn help_text_fixed_digest(program_name: &[u8], spec: FixedDigestSpec) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [OPTION]... [FILE]...\nPrint or check ",
        spec.display_alg.as_bytes()
    );
    out.extend_from_slice(
        concat!(
            " checksums.\n",
            "Legacy interface to the cksum(1) utility.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --binary\n",
            "         read in binary mode\n",
            "  -c, --check\n",
            "         read checksums from the FILEs and check them\n",
            "      --tag\n",
            "         create a BSD-style checksum\n",
            "  -t, --text\n",
            "         read in text mode (default)\n",
            "  -z, --zero\n",
            "         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
            "The following five options are useful only when verifying checksums:\n",
            "      --ignore-missing\n",
            "         don't fail or report status for missing files\n",
            "      --quiet\n",
            "         don't print OK for each successfully verified file\n",
            "      --status\n",
            "         don't output anything, status code shows success\n",
            "      --strict\n",
            "         exit non-zero for improperly formatted checksum lines\n",
            "  -w, --warn\n",
            "         warn about improperly formatted checksum lines\n",
        )
        .as_bytes(),
    );
    push_bytes!(out, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "When checking, the input should be a former output of this program,\n",
            "or equivalent standalone program.\n",
        )
        .as_bytes(),
    );
    if spec.sha2_info_doc {
        out.extend_from_slice(
            b"\nReport bugs to: <bug-coreutils@gnu.org>.\n\
              GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n\
              General help using GNU software: <https://www.gnu.org/gethelp/>\n\
              Full documentation <https://www.gnu.org/software/coreutils/",
        );
        out.extend_from_slice(spec.version_name.as_bytes());
        out.extend_from_slice(b">\nor available locally via: info '(coreutils) sha2 utilities'\n");
    } else {
        append_ancillary_info(&mut out, spec.version_name);
    }
    out
}

fn tag_name(alg: DigestAlg) -> &'static [u8] {
    match alg {
        DigestAlg::Bsd => b"BSD",
        DigestAlg::Sysv => b"SYSV",
        DigestAlg::Crc => b"CRC",
        DigestAlg::Crc32b => b"CRC32B",
        DigestAlg::Md5 => b"MD5",
        DigestAlg::Sha1 => b"SHA1",
        DigestAlg::Sha224 => b"SHA224",
        DigestAlg::Sha256 => b"SHA256",
        DigestAlg::Sha384 => b"SHA384",
        DigestAlg::Sha512 => b"SHA512",
        DigestAlg::Sha2 => b"SHA2",
        DigestAlg::Sha3 => b"SHA3",
        DigestAlg::Blake2b => b"BLAKE2b",
        DigestAlg::Sm3 => b"SM3",
    }
}

fn algorithm_bits(alg: DigestAlg) -> usize {
    match alg {
        DigestAlg::Bsd | DigestAlg::Sysv => 16,
        DigestAlg::Crc | DigestAlg::Crc32b => 32,
        DigestAlg::Md5 => 128,
        DigestAlg::Sha1 => 160,
        DigestAlg::Sha224 => 224,
        DigestAlg::Sha256 | DigestAlg::Sm3 => 256,
        DigestAlg::Sha384 => 384,
        DigestAlg::Sha512 | DigestAlg::Blake2b => 512,
        DigestAlg::Sha2 | DigestAlg::Sha3 => 0,
    }
}

fn algorithm_from_tag(s: &[u8]) -> Option<DigestAlg> {
    const MAX_TAG_LEN: usize = 7;
    let mut i = 0usize;
    while i <= MAX_TAG_LEN && i < s.len() && !matches!(s[i], b' ' | b'\t' | b'-' | b'(') {
        i += 1;
    }
    if i > MAX_TAG_LEN {
        return None;
    }
    match &s[..i] {
        b"BSD" => Some(DigestAlg::Bsd),
        b"SYSV" => Some(DigestAlg::Sysv),
        b"CRC" => Some(DigestAlg::Crc),
        b"CRC32B" => Some(DigestAlg::Crc32b),
        b"MD5" => Some(DigestAlg::Md5),
        b"SHA1" => Some(DigestAlg::Sha1),
        b"SHA224" => Some(DigestAlg::Sha224),
        b"SHA256" => Some(DigestAlg::Sha256),
        b"SHA384" => Some(DigestAlg::Sha384),
        b"SHA512" => Some(DigestAlg::Sha512),
        b"SHA2" => Some(DigestAlg::Sha2),
        b"SHA3" => Some(DigestAlg::Sha3),
        b"BLAKE2b" => Some(DigestAlg::Blake2b),
        b"SM3" => Some(DigestAlg::Sm3),
        _ => None,
    }
}

#[inline]
fn base64_length(bin_bytes: usize) -> usize {
    bin_bytes.div_ceil(3) * 4
}

#[inline]
fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
}

fn parse_length_num(raw: &[u8]) -> Option<usize> {
    let trimmed = match raw.iter().position(|&b| !b.is_ascii_whitespace()) {
        Some(idx) => &raw[idx..],
        None => return None,
    };
    let digits = trimmed.strip_prefix(b"+").unwrap_or(trimmed);
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let max_idx = isize::MAX as usize;
    let mut v = 0usize;
    for &b in digits {
        match v
            .checked_mul(10)
            .and_then(|x| x.checked_add(usize::from(b - b'0')))
        {
            Some(next) if next <= max_idx => v = next,
            _ => return Some(max_idx),
        }
    }
    Some(v)
}

fn valid_digest_digits(dig: &[u8], len_bits: usize, allow_base64: bool) -> bool {
    if len_bits == 0 || len_bits % 8 != 0 {
        return false;
    }
    let bin_bytes = len_bits >> 3;
    let hex_bytes = bin_bytes << 1;
    if allow_base64 && dig.len() == base64_length(bin_bytes) {
        let eq_needed = len_bits % 3;
        let data_len = dig.len().saturating_sub(eq_needed);
        return dig[..data_len].iter().all(|&b| is_base64_char(b))
            && dig[data_len..].iter().all(|&b| b == b'=');
    }
    dig.len() == hex_bytes && dig.iter().all(|&b| b.is_ascii_hexdigit())
}

fn bsd_split_3(
    s: &[u8],
    len_bits: usize,
    escaped_filename: bool,
    allow_base64: bool,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if s.is_empty() {
        return None;
    }
    let rp = s.iter().rposition(|&b| b == b')')?;
    let raw_name = &s[..rp];
    let filename = if escaped_filename {
        decode_escaped_filename(raw_name)?
    } else {
        raw_name.to_vec()
    };
    if filename.contains(&0) {
        return None;
    }
    let mut i = rp + 1;
    while i < s.len() && matches!(s[i], b' ' | b'\t') {
        i += 1;
    }
    if s.get(i) != Some(&b'=') {
        return None;
    }
    i += 1;
    while i < s.len() && matches!(s[i], b' ' | b'\t') {
        i += 1;
    }
    let dig = &s[i..];
    if !valid_digest_digits(dig, len_bits, allow_base64) {
        return None;
    }
    Some((dig.to_vec(), filename))
}

struct CheckLineState {
    is_cksum: bool,
    alg: DigestAlg,
    alg_explicit: bool,
    fixed_len_bits: usize,
    bsd_reversed: Option<bool>,
}

struct ParsedLine {
    alg: DigestAlg,
    bits: usize,
    digest_raw: Vec<u8>,
    filename: Vec<u8>,
}

fn split_3_check_line(line: &[u8], st: &mut CheckLineState) -> Option<ParsedLine> {
    let mut i = 0usize;
    while i < line.len() && matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    let mut escaped_filename = false;
    if line.get(i) == Some(&b'\\') {
        i += 1;
        escaped_filename = true;
    }

    if st.is_cksum && (!st.alg_explicit || st.alg == DigestAlg::Sha2) {
        let algo_tag = algorithm_from_tag(&line[i..]);
        if !st.alg_explicit {
            match algo_tag {
                Some(t)
                    if !matches!(
                        t,
                        DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b
                    ) =>
                {
                    st.alg = t;
                }
                _ => return None,
            }
        } else if st.alg == DigestAlg::Sha2 {
            if let Some(t) = algo_tag {
                if matches!(
                    t,
                    DigestAlg::Sha2
                        | DigestAlg::Sha224
                        | DigestAlg::Sha256
                        | DigestAlg::Sha384
                        | DigestAlg::Sha512
                ) {
                    st.alg = t;
                }
            }
        }
    }

    let parse_offset = i;
    let tname = tag_name(st.alg);
    if line[i..].starts_with(tname) {
        i += tname.len();
        let mut tagged_bits = if st.is_cksum {
            algorithm_bits(st.alg)
        } else if st.alg == DigestAlg::Blake2b {
            512
        } else {
            algorithm_bits(st.alg)
        };
        if (st.is_cksum || st.alg == DigestAlg::Blake2b) && line.get(i) == Some(&b'-') {
            i += 1;
            let num_start = i;
            if !line.get(i).is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while i < line.len() && line[i].is_ascii_digit() {
                i += 1;
            }
            let len_val = parse_length_num(&line[num_start..i])?;
            if st.is_cksum && matches!(st.alg, DigestAlg::Sha2 | DigestAlg::Sha3) {
                if !matches!(len_val, 224 | 256 | 384 | 512) {
                    return None;
                }
            } else if !(0 < len_val && len_val <= 512 && len_val % 8 == 0) {
                return None;
            }
            tagged_bits = len_val;
        }
        if line.get(i) == Some(&b' ') {
            i += 1;
        }
        if line.get(i) == Some(&b'(') {
            i += 1;
            let (digest_raw, filename) =
                bsd_split_3(&line[i..], tagged_bits, escaped_filename, st.is_cksum)?;
            return Some(ParsedLine {
                alg: st.alg,
                bits: tagged_bits,
                digest_raw,
                filename,
            });
        }
        i = parse_offset;
    }

    if st.is_cksum && !st.alg_explicit {
        return None;
    }

    let min_digest_line_len = if st.is_cksum || st.alg == DigestAlg::Blake2b {
        3usize
    } else {
        (algorithm_bits(st.alg) >> 2) + 2
    };
    let has_bs = usize::from(line.get(i) == Some(&b'\\'));
    if line.len().saturating_sub(i) < min_digest_line_len + has_bs {
        return None;
    }

    let mut line_bits = st.fixed_len_bits;
    if st.is_cksum || st.alg == DigestAlg::Blake2b {
        if matches!(
            st.alg,
            DigestAlg::Blake2b | DigestAlg::Sha2 | DigestAlg::Sha3
        ) {
            let mut hp = i;
            let mut hex_cnt = 0usize;
            while hp < line.len() && line[hp].is_ascii_hexdigit() {
                hp += 1;
                hex_cnt += 1;
            }
            let mut b64_cnt = hex_cnt;
            let mut trailing_eq = 0usize;
            if st.is_cksum {
                while hp < line.len() && is_base64_char(line[hp]) {
                    hp += 1;
                    b64_cnt += 1;
                }
                while hp < line.len() && line[hp] == b'=' {
                    hp += 1;
                    trailing_eq += 1;
                }
            }
            if matches!(st.alg, DigestAlg::Sha2 | DigestAlg::Sha3)
                && !matches!(hex_cnt >> 1, 28 | 32 | 48 | 64)
            {
                let tot = b64_cnt + trailing_eq;
                if tot == base64_length(28) {
                    hex_cnt = 28 * 2;
                } else if tot == base64_length(32) {
                    hex_cnt = 32 * 2;
                } else if tot == base64_length(48) {
                    hex_cnt = 48 * 2;
                } else if tot == base64_length(64) {
                    hex_cnt = 64 * 2;
                } else {
                    return None;
                }
            } else if st.alg == DigestAlg::Blake2b && hex_cnt < b64_cnt {
                for j in (8..=512usize).step_by(8) {
                    if base64_length(j / 8) == b64_cnt + trailing_eq && j % 3 == trailing_eq {
                        hex_cnt = j / 4;
                        break;
                    }
                }
            }
            if hex_cnt < 2 || hex_cnt % 2 != 0 || 128 < hex_cnt {
                return None;
            }
            line_bits = hex_cnt * 4;
        } else {
            line_bits = algorithm_bits(st.alg);
        }
    }

    let dig_start = i;
    while i < line.len() && !matches!(line[i], b' ' | b'\t') {
        i += 1;
    }
    if i == line.len() {
        return None;
    }
    let dig_tok = &line[dig_start..i];
    i += 1;
    if !valid_digest_digits(dig_tok, line_bits, st.is_cksum) {
        return None;
    }

    let after_sp = &line[i..];
    let raw_name = if after_sp.len() == 1
        || (!after_sp.is_empty() && after_sp[0] != b' ' && after_sp[0] != b'*')
    {
        if st.bsd_reversed == Some(false) {
            return None;
        }
        st.bsd_reversed = Some(true);
        after_sp
    } else if st.bsd_reversed != Some(true) {
        if after_sp.is_empty() {
            return None;
        }
        st.bsd_reversed = Some(false);
        &after_sp[1..]
    } else {
        after_sp
    };

    let filename = if escaped_filename {
        decode_escaped_filename(raw_name)?
    } else {
        raw_name.to_vec()
    };
    if filename.contains(&0) {
        return None;
    }

    Some(ParsedLine {
        alg: st.alg,
        bits: line_bits,
        digest_raw: dig_tok.to_vec(),
        filename,
    })
}

fn read_chunks(
    reader: &Reader,
    mut feed: impl FnMut(&[u8]) -> Result<(), i32>,
) -> Result<u64, i32> {
    let mut buf = [0; 8192];
    let mut length = 0u64;
    loop {
        let n = reader.read(&mut buf).map_err(|_| 5)?;
        if n == 0 {
            return Ok(length);
        }
        feed(&buf[..n])?;
        length += n as u64;
    }
}

fn compute_digest(alg: DigestAlg, bits: usize, reader: Reader) -> Result<(Vec<u8>, u64), i32> {
    macro_rules! sha2 {
        ($kind:ident) => {{
            let mut ctx = sha2_const::$kind::new();
            let n = read_chunks(&reader, |bytes| {
                ctx.update_mut(bytes);
                Ok(())
            })?;
            (ctx.finalize().to_vec(), n)
        }};
    }
    let mut read = |buf: &mut [u8]| reader.read(buf).map_err(|_| 5);
    Ok(match (alg, bits) {
        (DigestAlg::Sha224, _) | (DigestAlg::Sha2, 224) => sha2!(Sha224),
        (DigestAlg::Sha256, _) | (DigestAlg::Sha2, 256) => sha2!(Sha256),
        (DigestAlg::Sha384, _) | (DigestAlg::Sha2, 384) => sha2!(Sha384),
        (DigestAlg::Sha512, _) | (DigestAlg::Sha2, 512) => sha2!(Sha512),
        (DigestAlg::Md5, _) => {
            let mut ctx = md5::Context::new();
            let n = read_chunks(&reader, |bytes| {
                ctx.consume(bytes);
                Ok(())
            })?;
            (ctx.finalize().0.to_vec(), n)
        }
        (DigestAlg::Crc | DigestAlg::Crc32b, _) => {
            const POSIX: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_CKSUM);
            const IEEE: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC);
            let mut ctx = if alg == DigestAlg::Crc {
                POSIX.digest()
            } else {
                IEEE.digest()
            };
            let n = read_chunks(&reader, |bytes| {
                ctx.update(bytes);
                Ok(())
            })?;
            if alg == DigestAlg::Crc {
                let mut remaining = n;
                while remaining != 0 {
                    ctx.update(&[remaining as u8]);
                    remaining >>= 8;
                }
            }
            (ctx.finalize().to_be_bytes().to_vec(), n)
        }
        (DigestAlg::Bsd | DigestAlg::Sysv, _) => {
            let (sum, n) = crate::sum::checksum(&reader, alg == DigestAlg::Sysv).map_err(|_| 5)?;
            (sum.to_be_bytes().to_vec(), n)
        }
        (DigestAlg::Sha1, _) => sha1(&mut read)?,
        (DigestAlg::Sha3, _) => sha3(&mut read, bits)?,
        (DigestAlg::Sm3, _) => sm3(&mut read)?,
        (DigestAlg::Blake2b, _) => blake2b(&mut read, bits / 8)?,
        (DigestAlg::Sha2, _) => return Err(22),
    })
}

pub(crate) fn run_checksum_applet(
    is_cksum: bool,
    program_name: &[u8],
    args: &[&[u8]],
    help_override: Option<Vec<u8>>,
    fixed: Option<FixedDigestSpec>,
    sys: &mut Sys,
) -> i32 {
    let locale = current_locale(sys);
    let specs: &[OptSpec<'static>] = if fixed.is_some() {
        &FIXED_DIGEST_SPECS
    } else if is_cksum {
        &CKSUM_SPECS
    } else {
        &B2SUM_SPECS
    };
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        specs,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut alg = if let Some(fx) = fixed {
        fx.alg
    } else if is_cksum {
        DigestAlg::Crc
    } else {
        DigestAlg::Blake2b
    };
    let mut alg_explicit = fixed.is_some();
    let mut digest_length: usize = 0;
    let mut raw_len: Option<Vec<u8>> = None;
    let mut prefix_tag: Option<bool> = if fixed.is_some() || !is_cksum {
        None
    } else {
        None
    };
    let mut do_base64 = false;
    let mut do_raw = false;
    let mut do_check = false;
    let mut binary_opt: Option<bool> = None;
    let mut delim = b'\n';
    let mut ignore_missing = false;
    let mut quiet = false;
    let mut status_only = false;
    let mut strict = false;
    let mut warn = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_override.unwrap_or_else(|| {
                    if let Some(fx) = fixed {
                        help_text_fixed_digest(program_name, fx)
                    } else {
                        help_text_cksum(program_name)
                    }
                });
                return crate::common::emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Version => {
                let text = if let Some(fx) = fixed {
                    format_version_authors(
                        fx.version_name,
                        &[
                            Author {
                                ascii: "Padraig Brady",
                                utf8: "Pádraig Brady",
                            },
                            Author {
                                ascii: "Q. Frank Xia",
                                utf8: "Q. Frank Xia",
                            },
                        ],
                        locale,
                    )
                } else if is_cksum {
                    format_version_authors(
                        "cksum",
                        &[
                            Author {
                                ascii: "Padraig Brady",
                                utf8: "Pádraig Brady",
                            },
                            Author {
                                ascii: "Q. Frank Xia",
                                utf8: "Q. Frank Xia",
                            },
                        ],
                        locale,
                    )
                } else {
                    format_version_authors(
                        "b2sum",
                        &[
                            Author {
                                ascii: "Padraig Brady",
                                utf8: "Pádraig Brady",
                            },
                            Author {
                                ascii: "Samuel Neves",
                                utf8: "Samuel Neves",
                            },
                        ],
                        locale,
                    )
                };
                return crate::common::emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let entries: &[(&[u8], DigestAlg)] = if is_cksum {
                        &ALG_ENTRIES
                    } else {
                        &[(b"blake2b", DigestAlg::Blake2b)]
                    };
                    match entries.iter().find(|&&(k, _)| k == raw).map(|&(_, v)| v) {
                        Some(a) => {
                            alg = a;
                            alg_explicit = true;
                        }
                        None => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--algorithm",
                                    raw,
                                    entries,
                                    ArgMatchError::Invalid,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                x if x == b's' as i32 => {
                    alg = DigestAlg::Sysv;
                    alg_explicit = true;
                }
                BASE64_VAL => do_base64 = true,
                RAW_VAL => do_raw = true,
                TAG_VAL => prefix_tag = Some(true),
                UNTAGGED_VAL => prefix_tag = Some(false),
                x if x == b'b' as i32 => binary_opt = Some(true),
                x if x == b't' as i32 => binary_opt = Some(false),
                x if x == b'z' as i32 => delim = 0,
                x if x == b'c' as i32 => do_check = true,
                x if x == b'l' as i32 => {
                    let raw = arg.unwrap_or_default();
                    raw_len = Some(raw.to_vec());
                    match parse_length_num(raw) {
                        Some(v) => digest_length = v,
                        None => {
                            let mut msg = Vec::from(&b"invalid length: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                IGNORE_MISSING_VAL => ignore_missing = true,
                QUIET_VAL => {
                    status_only = false;
                    warn = false;
                    quiet = true;
                }
                STATUS_VAL => {
                    status_only = true;
                    warn = false;
                    quiet = false;
                }
                STRICT_VAL => strict = true,
                x if x == b'w' as i32 => {
                    status_only = false;
                    warn = true;
                    quiet = false;
                }
                DEBUG_VAL => {}
                _ => {}
            },
        }
    }

    if is_cksum
        && digest_length > 0
        && !matches!(alg, DigestAlg::Blake2b | DigestAlg::Sha2 | DigestAlg::Sha3)
    {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"--length is only supported with --algorithm blake2b, sha2, or sha3",
            ),
        );
        return 1;
    }

    if is_cksum && matches!(alg, DigestAlg::Sha2 | DigestAlg::Sha3) {
        let rl = raw_len.as_deref().unwrap_or(b"");
        if digest_length == 0 && rl.is_empty() && !do_check {
            let mut msg = Vec::from(&b"--algorithm="[..]);
            msg.extend_from_slice(if alg == DigestAlg::Sha2 {
                b"sha2"
            } else {
                b"sha3"
            });
            msg.extend_from_slice(b" requires specifying --length 224, 256, 384, or 512");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 1;
        }
        if (!do_check || !rl.is_empty()) && !matches!(digest_length, 224 | 256 | 384 | 512) {
            let mut m1 = Vec::from(&b"invalid length: "[..]);
            m1.extend_from_slice(&quote_locale(rl, locale));
            emit_stderr(sys, &format_error(program_name, None, &m1));
            let mut m2 = Vec::from(&b"digest length for "[..]);
            push_bytes!(
                m2,
                &quote_locale(tag_name(alg), locale),
                b" must be 224, 256, 384, or 512"
            );
            emit_stderr(sys, &format_error(program_name, None, &m2));
            return 1;
        }
    } else if is_cksum || alg == DigestAlg::Blake2b {
        if digest_length > 512 {
            let rl = raw_len.as_deref().unwrap_or(b"");
            let mut m1 = Vec::from(&b"invalid length: "[..]);
            m1.extend_from_slice(&quote_locale(rl, locale));
            emit_stderr(sys, &format_error(program_name, None, &m1));
            let mut m2 = Vec::from(&b"maximum digest length for "[..]);
            push_bytes!(m2, &quote_locale(tag_name(alg), locale), b" is 512 bits");
            emit_stderr(sys, &format_error(program_name, None, &m2));
            return 1;
        }
        if digest_length % 8 != 0 {
            let rl = raw_len.as_deref().unwrap_or(b"");
            let mut m1 = Vec::from(&b"invalid length: "[..]);
            m1.extend_from_slice(&quote_locale(rl, locale));
            emit_stderr(sys, &format_error(program_name, None, &m1));
            emit_stderr(
                sys,
                &format_error(program_name, None, b"length is not a multiple of 8"),
            );
            return 1;
        }
    }

    if is_cksum
        && do_check
        && alg_explicit
        && matches!(
            alg,
            DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b
        )
    {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"--check is not supported with --algorithm={bsd,sysv,crc,crc32b}",
            ),
        );
        return 1;
    }

    if do_base64 && do_raw {
        let mut out = format_error(
            program_name,
            None,
            b"--base64 and --raw are mutually exclusive",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if delim != b'\n' && do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --zero option is not supported when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if prefix_tag == Some(true) && do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --tag option is meaningless when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if binary_opt.is_some() && do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --binary and --text options are meaningless when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if ignore_missing && !do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --ignore-missing option is meaningful only when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if status_only && !do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --status option is meaningful only when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if warn && !do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --warn option is meaningful only when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if quiet && !do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --quiet option is meaningful only when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }
    if strict && !do_check {
        let mut out = format_error(
            program_name,
            None,
            b"the --strict option is meaningful only when verifying checksums",
        );
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }

    let raw_prefix_tag = prefix_tag.unwrap_or(is_cksum);
    if raw_prefix_tag && binary_opt == Some(false) {
        let msg = if is_cksum {
            b"--text mode is only supported with --untagged".as_slice()
        } else {
            b"--tag does not support --text mode".as_slice()
        };
        let mut out = format_error(program_name, None, msg);
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }

    let eff_bits = if digest_length > 0 {
        digest_length
    } else if !is_cksum && alg == DigestAlg::Blake2b {
        512
    } else if alg == DigestAlg::Blake2b {
        512
    } else {
        algorithm_bits(alg)
    };

    let use_tag = prefix_tag.unwrap_or(
        is_cksum
            && !matches!(
                alg,
                DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b
            ),
    );
    let binary_mode = if use_tag {
        true
    } else {
        binary_opt.unwrap_or(false)
    };

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    if !do_check && do_raw && files.len() > 1 {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the --raw option is not supported with multiple files",
            ),
        );
        return 1;
    }

    let report = |sys: &mut Sys, files: &[&[u8]]| {
        if do_check {
            let mut ok = true;
            for &f in files {
                let is_stdin_checkfile = f == b"-";
                let label = if is_stdin_checkfile {
                    b"standard input".as_slice()
                } else {
                    f
                };
                let mut stream = match sys.reader(f).map(Records::new) {
                    Ok(s) => s,
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                Some(errno),
                                &quote_shell_escape_colon(f, locale),
                            ),
                        );
                        ok = false;
                        continue;
                    }
                };
                let mut st = CheckLineState {
                    is_cksum,
                    alg,
                    alg_explicit,
                    fixed_len_bits: eff_bits,
                    bsd_reversed: None,
                };
                let mut n_misformatted: u64 = 0;
                let mut n_mismatched: u64 = 0;
                let mut n_open_or_read: u64 = 0;
                let mut properly_formatted = false;
                let mut matched_checksums = false;
                let mut line_no: u64 = 0;
                let mut raw_line = Vec::new();
                let mut read_failed = false;

                loop {
                    match stream.next(b'\n', &mut raw_line).map_err(|_| 5) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    Some(errno),
                                    &quote_shell_escape_colon(f, locale),
                                ),
                            );
                            read_failed = true;
                            break;
                        }
                    }
                    line_no += 1;
                    if raw_line.first() == Some(&b'#') {
                        continue;
                    }
                    let line = raw_line.strip_suffix(b"\r").unwrap_or(&raw_line);
                    if line.is_empty() {
                        continue;
                    }

                    let parsed_opt = split_3_check_line(line, &mut st);
                    let parsed_line = match parsed_opt {
                        Some(p) if !(is_stdin_checkfile && p.filename == b"-") => p,
                        _ => {
                            n_misformatted += 1;
                            if warn {
                                let mut msg = quote_shell_escape_colon(label, locale);
                                push_bytes!(
                                    msg,
                                    format!(": {line_no}: improperly formatted ").as_bytes(),
                                    tag_name(st.alg),
                                    b" checksum line"
                                );
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                            }
                            continue;
                        }
                    };

                    properly_formatted = true;
                    match sys
                        .checksum_member(&parsed_line.filename)
                        .and_then(|reader| compute_digest(parsed_line.alg, parsed_line.bits, reader))
                    {
                        Ok((got, _)) => {
                            let is_b64 = is_cksum
                                && parsed_line.digest_raw.len() == base64_length(parsed_line.bits >> 3);
                            let matched = if is_b64 {
                                encode_base64_std(&got) == parsed_line.digest_raw
                            } else if let Some(h) = decode_hex(&parsed_line.digest_raw) {
                                h == got
                            } else {
                                false
                            };
                            if matched {
                                matched_checksums = true;
                            } else {
                                n_mismatched += 1;
                            }
                            if !status_only && (!matched || !quiet) {
                                let mut msg = quote_shell_escape_colon(&parsed_line.filename, locale);
                                msg.extend_from_slice(if matched { b": OK\n" } else { b": FAILED\n" });
                                if let Err(code) = write_stdout_checked(sys, program_name, &msg, 1) {
                                    drop(stream);
                                    return code;
                                }
                            }
                        }
                        Err(errno) => {
                            if ignore_missing && errno == 2 {
                                continue;
                            }
                            n_open_or_read += 1;
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    Some(errno),
                                    &quote_shell_escape_colon(&parsed_line.filename, locale),
                                ),
                            );
                            if !status_only {
                                let mut msg = quote_shell_escape_colon(&parsed_line.filename, locale);
                                msg.extend_from_slice(b": FAILED open or read\n");
                                if let Err(code) = write_stdout_checked(sys, program_name, &msg, 1) {
                                    drop(stream);
                                    return code;
                                }
                            }
                        }
                    }
                }
                drop(stream);
                if read_failed {
                    ok = false;
                    continue;
                }

                if !properly_formatted {
                    let mut msg = quote_shell_escape_colon(label, locale);
                    msg.extend_from_slice(b": no properly formatted checksum lines found");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                } else if !status_only {
                    if n_misformatted != 0 {
                        let msg = if n_misformatted == 1 {
                            b"WARNING: 1 line is improperly formatted".to_vec()
                        } else {
                            format!("WARNING: {n_misformatted} lines are improperly formatted")
                                .into_bytes()
                        };
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                    if n_open_or_read != 0 {
                        let msg = if n_open_or_read == 1 {
                            b"WARNING: 1 listed file could not be read".to_vec()
                        } else {
                            format!("WARNING: {n_open_or_read} listed files could not be read")
                                .into_bytes()
                        };
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                    if n_mismatched != 0 {
                        let msg = if n_mismatched == 1 {
                            b"WARNING: 1 computed checksum did NOT match".to_vec()
                        } else {
                            format!("WARNING: {n_mismatched} computed checksums did NOT match")
                                .into_bytes()
                        };
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                    if ignore_missing && !matched_checksums {
                        let mut msg = quote_shell_escape_colon(label, locale);
                        msg.extend_from_slice(b": no file was verified");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                }

                let file_ok = properly_formatted
                    && matched_checksums
                    && n_mismatched == 0
                    && n_open_or_read == 0
                    && (!strict || n_misformatted == 0);
                if !file_ok {
                    ok = false;
                }
            }
            return i32::from(!ok);
        }

        let mut out = Vec::new();
        let mut ok = true;
        for &f in files {
            let (digest_bytes, bytes) = match sys
                .reader(f)
                .and_then(|reader| compute_digest(alg, eff_bits, reader))
            {
                Ok(d) => d,
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(
                            program_name,
                            Some(errno),
                            &quote_shell_escape_colon(f, locale),
                        ),
                    );
                    ok = false;
                    continue;
                }
            };
            let is_stdin = f == b"-";
            if do_raw {
                out.extend_from_slice(&digest_bytes);
                continue;
            }
            if matches!(
                alg,
                DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b
            ) && !use_tag
            {
                let sum = digest_bytes
                    .iter()
                    .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
                match alg {
                    DigestAlg::Bsd => {
                        let blocks = bytes.div_ceil(1024);
                        out.extend_from_slice(format!("{sum:05} {blocks:5}").as_bytes());
                    }
                    DigestAlg::Sysv => {
                        let blocks = bytes.div_ceil(512);
                        out.extend_from_slice(format!("{sum} {blocks}").as_bytes());
                    }
                    DigestAlg::Crc | DigestAlg::Crc32b => {
                        out.extend_from_slice(format!("{sum} {bytes}").as_bytes());
                    }
                    _ => unreachable!(),
                }
                if !is_stdin {
                    push_bytes!(out, b' ', f);
                }
                out.push(delim);
                continue;
            }

            let escape = delim == b'\n' && needs_filename_escape(f);
            if escape {
                out.push(b'\\');
            }
            if use_tag {
                if alg == DigestAlg::Sha2 {
                    out.extend_from_slice(format!("SHA{eff_bits}").as_bytes());
                } else {
                    out.extend_from_slice(tag_name(alg));
                    if (alg == DigestAlg::Blake2b && eff_bits < 512) || alg == DigestAlg::Sha3 {
                        out.extend_from_slice(format!("-{eff_bits}").as_bytes());
                    }
                }
                out.extend_from_slice(b" (");
                if escape {
                    append_escaped_filename(&mut out, f);
                } else {
                    out.extend_from_slice(f);
                }
                out.extend_from_slice(b") = ");
                if do_base64 {
                    out.extend_from_slice(&encode_base64_std(&digest_bytes));
                } else {
                    append_hex_lower(&mut out, &digest_bytes);
                }
            } else {
                if do_base64 {
                    out.extend_from_slice(&encode_base64_std(&digest_bytes));
                } else {
                    append_hex_lower(&mut out, &digest_bytes);
                }
                out.push(b' ');
                out.push(if binary_mode { b'*' } else { b' ' });
                if escape {
                    append_escaped_filename(&mut out, f);
                } else {
                    out.extend_from_slice(f);
                }
            }
            out.push(delim);
        }

        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
        i32::from(!ok)
    };
    sys.checksum_reports(&files, do_check, report).unwrap_or_else(|e| {
        emit_stderr(sys, e.as_bytes());
        1
    })
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_checksum_applet(true, program_name, args, None, None, sys)
}

pub(crate) fn run_fixed_digest(
    alg: DigestAlg,
    version_name: &'static str,
    display_alg: &'static str,
    sha2_info_doc: bool,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut Sys,
) -> i32 {
    run_checksum_applet(
        false,
        program_name,
        args,
        None,
        Some(FixedDigestSpec {
            alg,
            version_name,
            display_alg,
            sha2_info_doc,
        }),
        sys,
    )
}

pub fn run_md5sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Md5,
        "md5sum",
        "MD5",
        false,
        program_name,
        args,
        sys,
    )
}

pub fn run_sha1sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Sha1,
        "sha1sum",
        "SHA1",
        false,
        program_name,
        args,
        sys,
    )
}

pub fn run_sha224sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Sha224,
        "sha224sum",
        "SHA224",
        true,
        program_name,
        args,
        sys,
    )
}

pub fn run_sha256sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Sha256,
        "sha256sum",
        "SHA256",
        true,
        program_name,
        args,
        sys,
    )
}

pub fn run_sha384sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Sha384,
        "sha384sum",
        "SHA384",
        true,
        program_name,
        args,
        sys,
    )
}

pub fn run_sha512sum(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    run_fixed_digest(
        DigestAlg::Sha512,
        "sha512sum",
        "SHA512",
        true,
        program_name,
        args,
        sys,
    )
}
