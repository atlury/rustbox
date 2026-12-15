// SPDX-License-Identifier: GPL-3.0-or-later

use crate::records::Records;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{ArgMatchError, format_argmatch_error};
use rustbox_core::crc::{Crc32Cksum, Crc32Ieee};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_version_authors,
};
use rustbox_core::digest::{
    Sha224, Sha256, Sha384, Sha512, append_escaped_filename, append_hex_lower, blake2b,
    decode_escaped_filename, decode_hex, encode_base64_std, md5, needs_filename_escape, sha1, sha3,
    sm3,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::primitives::Sys;
use rustbox_sys::stream::Reader;

use crate::common::{
    current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help, gnu_help,
    write_stdout_checked,
};

const TAG_VAL: i32 = 256;
const UNTAGGED_VAL: i32 = 257;
const BASE64_VAL: i32 = 258;
const RAW_VAL: i32 = 259;
const IGNORE_MISSING_VAL: i32 = 260;
const QUIET_VAL: i32 = 261;
const STATUS_VAL: i32 = 262;
const STRICT_VAL: i32 = 263;
const DEBUG_VAL: i32 = 264;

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

const B2SUM_SPECS: [OptSpec<'static>; 12] = [
    OptSpec::req("algorithm", b'a'),
    OptSpec::req("length", b'l'),
    FIXED_DIGEST_SPECS[0],
    FIXED_DIGEST_SPECS[1],
    FIXED_DIGEST_SPECS[2],
    FIXED_DIGEST_SPECS[3],
    FIXED_DIGEST_SPECS[4],
    FIXED_DIGEST_SPECS[5],
    FIXED_DIGEST_SPECS[6],
    FIXED_DIGEST_SPECS[7],
    FIXED_DIGEST_SPECS[8],
    FIXED_DIGEST_SPECS[9],
];

const CKSUM_SPECS: [OptSpec<'static>; 17] = [
    B2SUM_SPECS[0],
    OptSpec::long_flag("base64", BASE64_VAL),
    B2SUM_SPECS[2],
    B2SUM_SPECS[3],
    B2SUM_SPECS[1],
    OptSpec::long_flag("raw", RAW_VAL),
    OptSpec::flag("sysv", b's'),
    B2SUM_SPECS[4],
    B2SUM_SPECS[5],
    OptSpec::long_flag("untagged", UNTAGGED_VAL),
    B2SUM_SPECS[6],
    B2SUM_SPECS[7],
    B2SUM_SPECS[8],
    B2SUM_SPECS[9],
    B2SUM_SPECS[10],
    B2SUM_SPECS[11],
    OptSpec::long_flag("debug", DEBUG_VAL),
];

#[derive(Clone, Copy)]
struct FixedDigestSpec {
    alg: DigestAlg,
    version_name: &'static str,
    display_alg: &'static str,
    sha2_info_doc: bool,
}

#[repr(usize)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Bsd = 0,
    Sysv = 1,
    Crc = 2,
    Crc32b = 3,
    Md5 = 4,
    Sha1 = 5,
    Sha224 = 6,
    Sha256 = 7,
    Sha384 = 8,
    Sha512 = 9,
    Sha2 = 10,
    Sha3 = 11,
    Blake2b = 12,
    Sm3 = 13,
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

const TAG_NAMES: [&[u8]; 14] = [
    b"BSD", b"SYSV", b"CRC", b"CRC32B", b"MD5", b"SHA1", b"SHA224", b"SHA256", b"SHA384",
    b"SHA512", b"SHA2", b"SHA3", b"BLAKE2b", b"SM3",
];

const ALG_BITS: [usize; 14] = [16, 16, 32, 32, 128, 160, 224, 256, 384, 512, 0, 0, 512, 256];

#[inline]
fn tag_name(alg: DigestAlg) -> &'static [u8] {
    TAG_NAMES[alg as usize]
}

#[inline]
fn algorithm_bits(alg: DigestAlg) -> usize {
    ALG_BITS[alg as usize]
}

#[inline]
fn is_legacy_sum(alg: DigestAlg) -> bool {
    matches!(alg, DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b)
}

fn algorithm_from_tag(s: &[u8]) -> Option<DigestAlg> {
    let i = s.iter().take(8).position(|&b| matches!(b, b' ' | b'\t' | b'-' | b'(')).unwrap_or(s.len().min(8));
    if i > 7 {
        return None;
    }
    TAG_NAMES.iter().position(|&t| t == &s[..i]).map(|idx| ALG_ENTRIES[idx].1)
}

const VERIFY_HELP_BLOCK: &str = concat!(
    "The following five options are useful only when verifying checksums:\n",
    "      --ignore-missing\n         don't fail or report status for missing files\n",
    "      --quiet\n         don't print OK for each successfully verified file\n",
    "      --status\n         don't output anything, status code shows success\n",
    "      --strict\n         exit non-zero for improperly formatted checksum lines\n",
    "  -w, --warn\n         warn about improperly formatted checksum lines\n",
);

fn help_text_cksum(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        concat!(
            " [OPTION]... [FILE]...\nPrint or verify checksums.\n",
            "By default use the 32 bit CRC algorithm.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --algorithm=TYPE\n         select the digest type to use.  See DIGEST below\n",
            "      --base64\n         emit base64-encoded digests, not hexadecimal\n",
            "  -c, --check\n         read checksums from the FILEs and check them\n",
            "  -l, --length=BITS\n         digest length in bits; must not exceed the max size\n",
            "         and must be a multiple of 8 for blake2b;\n",
            "         must be 224, 256, 384, or 512 for sha2 or sha3\n",
            "      --raw\n         emit a raw binary digest, not hexadecimal\n",
            "      --tag\n         create a BSD-style checksum (the default)\n",
            "      --untagged\n         create a reversed style checksum, without digest type\n",
            "  -z, --zero\n         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
            "The following five options are useful only when verifying checksums:\n",
            "      --ignore-missing\n         don't fail or report status for missing files\n",
            "      --quiet\n         don't print OK for each successfully verified file\n",
            "      --status\n         don't output anything, status code shows success\n",
            "      --strict\n         exit non-zero for improperly formatted checksum lines\n",
            "  -w, --warn\n         warn about improperly formatted checksum lines\n",
            "      --debug\n         indicate which implementation used\n",
        )
        .as_bytes(),
        concat!(
            "\nDIGEST determines the digest algorithm and default output format:\n",
            "  sysv      (equivalent to sum -s)\n  bsd       (equivalent to sum -r)\n",
            "  crc       (equivalent to cksum)\n  crc32b    (only available through cksum)\n",
            "  md5       (equivalent to md5sum)\n  sha1      (equivalent to sha1sum)\n",
            "  sha2      (equivalent to sha{224,256,384,512}sum)\n  sha3      (only available through cksum)\n",
            "  blake2b   (equivalent to b2sum)\n  sm3       (only available through cksum)\n\n",
            "When checking, the input should be a former output of this program,\n",
            "or equivalent standalone program.\n",
        )
        .as_bytes(),
        "cksum",
    )
}

fn help_text_b2sum(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        concat!(
            " [OPTION]... [FILE]...\nPrint or check BLAKE2b (512-bit) checksums.\n",
            "Legacy interface to the cksum(1) utility.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --binary\n         read in binary mode\n",
            "  -c, --check\n         read checksums from the FILEs and check them\n",
            "  -l, --length=BITS\n         digest length in bits; must not exceed the max size\n",
            "         and must be a multiple of 8 for blake2b;\n",
            "         must be 224, 256, 384, or 512 for sha2 or sha3\n",
            "      --tag\n         create a BSD-style checksum\n",
            "  -t, --text\n         read in text mode (default)\n",
            "  -z, --zero\n         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
            "The following five options are useful only when verifying checksums:\n",
            "      --ignore-missing\n         don't fail or report status for missing files\n",
            "      --quiet\n         don't print OK for each successfully verified file\n",
            "      --status\n         don't output anything, status code shows success\n",
            "      --strict\n         exit non-zero for improperly formatted checksum lines\n",
            "  -w, --warn\n         warn about improperly formatted checksum lines\n",
        )
        .as_bytes(),
        concat!(
            "\nThe sums are computed as described in RFC 7693.\n",
            "When checking, the input should be a former output of this program.\n",
            "The default mode is to print a line with: checksum, a space,\n",
            "a character indicating input mode ('*' for binary, ' ' for text\n",
            "or where binary is insignificant), and name for each FILE.\n\n",
            "There is no difference between binary mode and text mode on GNU systems.\n",
        )
        .as_bytes(),
        "b2sum",
    )
}

fn help_text_fixed_digest(program_name: &[u8], spec: FixedDigestSpec) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [OPTION]... [FILE]...\nPrint or check ",
        spec.display_alg.as_bytes(),
        concat!(
            " checksums.\nLegacy interface to the cksum(1) utility.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --binary\n         read in binary mode\n",
            "  -c, --check\n         read checksums from the FILEs and check them\n",
            "      --tag\n         create a BSD-style checksum\n",
            "  -t, --text\n         read in text mode (default)\n",
            "  -z, --zero\n         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
        )
        .as_bytes(),
        VERIFY_HELP_BLOCK.as_bytes(),
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION,
        b"When checking, the input should be a former output of this program,\nor equivalent standalone program.\n",
    );
    if spec.sha2_info_doc {
        push_bytes!(
            out,
            b"\nReport bugs to: <bug-coreutils@gnu.org>.\n\
              GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n\
              General help using GNU software: <https://www.gnu.org/gethelp/>\n\
              Full documentation <https://www.gnu.org/software/coreutils/",
            spec.version_name.as_bytes(),
            b">\nor available locally via: info '(coreutils) sha2 utilities'\n",
        );
    } else {
        append_ancillary_info(&mut out, spec.version_name);
    }
    out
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
    let trimmed = &raw[raw.iter().position(|&b| !b.is_ascii_whitespace())?..];
    let digits = trimmed.strip_prefix(b"+").unwrap_or(trimmed);
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let max_idx = isize::MAX as usize;
    let mut v = 0usize;
    for &b in digits {
        match v.checked_mul(10).and_then(|x| x.checked_add(usize::from(b - b'0'))) {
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
    if allow_base64 && dig.len() == base64_length(bin_bytes) {
        let data_len = dig.len().saturating_sub(len_bits % 3);
        return dig[..data_len].iter().all(|&b| is_base64_char(b)) && dig[data_len..].iter().all(|&b| b == b'=');
    }
    dig.len() == (bin_bytes << 1) && dig.iter().all(|&b| b.is_ascii_hexdigit())
}

fn bsd_split_3(s: &[u8], len_bits: usize, escaped_filename: bool, allow_base64: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    let rp = s.iter().rposition(|&b| b == b')')?;
    let filename = if escaped_filename { decode_escaped_filename(&s[..rp])? } else { s[..rp].to_vec() };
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
    valid_digest_digits(&s[i..], len_bits, allow_base64).then(|| (s[i..].to_vec(), filename))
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
    let escaped_filename = line.get(i) == Some(&b'\\');
    i += usize::from(escaped_filename);

    if st.is_cksum && (!st.alg_explicit || st.alg == DigestAlg::Sha2) {
        let algo_tag = algorithm_from_tag(&line[i..]);
        if !st.alg_explicit {
            match algo_tag {
                Some(t) if !is_legacy_sum(t) => st.alg = t,
                _ => return None,
            }
        } else if let Some(t) = algo_tag
            && matches!(t, DigestAlg::Sha2 | DigestAlg::Sha224 | DigestAlg::Sha256 | DigestAlg::Sha384 | DigestAlg::Sha512)
        {
            st.alg = t;
        }
    }

    let parse_offset = i;
    let tname = tag_name(st.alg);
    if line[i..].starts_with(tname) {
        i += tname.len();
        let mut tagged_bits = algorithm_bits(st.alg);
        if (st.is_cksum || st.alg == DigestAlg::Blake2b) && line.get(i) == Some(&b'-') {
            i += 1;
            let num_start = i;
            while i < line.len() && line[i].is_ascii_digit() {
                i += 1;
            }
            if i == num_start {
                return None;
            }
            let len_val = parse_length_num(&line[num_start..i])?;
            let ok_len = if st.is_cksum && matches!(st.alg, DigestAlg::Sha2 | DigestAlg::Sha3) {
                matches!(len_val, 224 | 256 | 384 | 512)
            } else {
                0 < len_val && len_val <= 512 && len_val % 8 == 0
            };
            if !ok_len {
                return None;
            }
            tagged_bits = len_val;
        }
        if line.get(i) == Some(&b' ') {
            i += 1;
        }
        if line.get(i) == Some(&b'(') {
            let (digest_raw, filename) = bsd_split_3(&line[i + 1..], tagged_bits, escaped_filename, st.is_cksum)?;
            return Some(ParsedLine { alg: st.alg, bits: tagged_bits, digest_raw, filename });
        }
        i = parse_offset;
    }

    if st.is_cksum && !st.alg_explicit {
        return None;
    }

    let min_len = if st.is_cksum || st.alg == DigestAlg::Blake2b { 3 } else { (algorithm_bits(st.alg) >> 2) + 2 };
    if line.len().saturating_sub(i) < min_len + usize::from(line.get(i) == Some(&b'\\')) {
        return None;
    }

    let mut line_bits = st.fixed_len_bits;
    if st.is_cksum || st.alg == DigestAlg::Blake2b {
        if matches!(st.alg, DigestAlg::Blake2b | DigestAlg::Sha2 | DigestAlg::Sha3) {
            let mut hp = i;
            while hp < line.len() && line[hp].is_ascii_hexdigit() {
                hp += 1;
            }
            let mut hex_cnt = hp - i;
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
            if matches!(st.alg, DigestAlg::Sha2 | DigestAlg::Sha3) && !matches!(hex_cnt >> 1, 28 | 32 | 48 | 64) {
                let tot = b64_cnt + trailing_eq;
                hex_cnt = [28usize, 32, 48, 64].into_iter().find(|&b| tot == base64_length(b)).map(|b| b * 2)?;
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
    if !valid_digest_digits(dig_tok, line_bits, st.is_cksum) {
        return None;
    }

    let after_sp = &line[i + 1..];
    let raw_name = if after_sp.len() == 1 || (!after_sp.is_empty() && after_sp[0] != b' ' && after_sp[0] != b'*') {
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

    let filename = if escaped_filename { decode_escaped_filename(raw_name)? } else { raw_name.to_vec() };
    (!filename.contains(&0)).then(|| ParsedLine {
        alg: st.alg,
        bits: line_bits,
        digest_raw: dig_tok.to_vec(),
        filename,
    })
}

fn read_chunks(reader: &Reader, mut feed: impl FnMut(&[u8]) -> Result<(), i32>) -> Result<u64, i32> {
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
            let mut ctx = $kind::new();
            let n = read_chunks(&reader, |bytes| { ctx.update_mut(bytes); Ok(()) })?;
            (ctx.finalize().to_vec(), n)
        }};
    }
    let mut read = |buf: &mut [u8]| reader.read(buf).map_err(|_| 5);
    Ok(match (alg, bits) {
        (DigestAlg::Sha224, _) | (DigestAlg::Sha2, 224) => sha2!(Sha224),
        (DigestAlg::Sha256, _) | (DigestAlg::Sha2, 256) => sha2!(Sha256),
        (DigestAlg::Sha384, _) | (DigestAlg::Sha2, 384) => sha2!(Sha384),
        (DigestAlg::Sha512, _) | (DigestAlg::Sha2, 512) => sha2!(Sha512),
        (DigestAlg::Md5, _) => md5(&mut read)?,
        (DigestAlg::Crc, _) => {
            let mut ctx = Crc32Cksum::new();
            let n = read_chunks(&reader, |bytes| { ctx.update(bytes); Ok(()) })?;
            (ctx.finalize_posix(n).to_be_bytes().to_vec(), n)
        }
        (DigestAlg::Crc32b, _) => {
            let mut ctx = Crc32Ieee::new();
            let n = read_chunks(&reader, |bytes| { ctx.update(bytes); Ok(()) })?;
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

fn run_checksum_applet(
    is_cksum: bool,
    program_name: &[u8],
    args: &[&[u8]],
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
    let parsed = parse_cli_or_ret!(program_name, args, specs, GetoptMode::Permute, locale, 1, sys);

    let mut alg = fixed.map_or(if is_cksum { DigestAlg::Crc } else { DigestAlg::Blake2b }, |fx| fx.alg);
    let mut alg_explicit = fixed.is_some();
    let mut digest_length: usize = 0;
    let mut raw_len: Option<Vec<u8>> = None;
    let mut prefix_tag: Option<bool> = None;
    let (mut do_base64, mut do_raw, mut do_check) = (false, false, false);
    let mut binary_opt: Option<bool> = None;
    let mut delim = b'\n';
    let (mut ignore_missing, mut quiet, mut status_only, mut strict, mut warn) = (false, false, false, false, false);

    const BRADY: Author = Author { ascii: "Padraig Brady", utf8: "Pádraig Brady" };
    const XIA: Author = Author { ascii: "Q. Frank Xia", utf8: "Q. Frank Xia" };
    const NEVES: Author = Author { ascii: "Samuel Neves", utf8: "Samuel Neves" };

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = match fixed {
                    Some(fx) => help_text_fixed_digest(program_name, fx),
                    None if is_cksum => help_text_cksum(program_name),
                    None => help_text_b2sum(program_name),
                };
                return emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Version => {
                let text = match fixed {
                    Some(fx) => format_version_authors(fx.version_name, &[BRADY, XIA], locale),
                    None if is_cksum => format_version_authors("cksum", &[BRADY, XIA], locale),
                    None => format_version_authors("b2sum", &[BRADY, NEVES], locale),
                };
                return emit_stdout_exit(sys, program_name, &text, 1);
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let entries: &[(&[u8], DigestAlg)] = if is_cksum { &ALG_ENTRIES } else { &[(b"blake2b", DigestAlg::Blake2b)] };
                    match entries.iter().find(|&&(k, _)| k == raw).map(|&(_, v)| v) {
                        Some(a) => {
                            alg = a;
                            alg_explicit = true;
                        }
                        None => {
                            emit_stderr(sys, &format_argmatch_error(program_name, b"--algorithm", raw, entries, ArgMatchError::Invalid, locale));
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
                    let Some(v) = parse_length_num(raw) else {
                        let mut msg = Vec::from(&b"invalid length: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        return emit_err(sys, program_name, None, &msg);
                    };
                    digest_length = v;
                }
                IGNORE_MISSING_VAL => ignore_missing = true,
                QUIET_VAL => (status_only, warn, quiet) = (false, false, true),
                STATUS_VAL => (status_only, warn, quiet) = (true, false, false),
                STRICT_VAL => strict = true,
                x if x == b'w' as i32 => (status_only, warn, quiet) = (false, true, false),
                _ => {}
            },
        }
    }

    if is_cksum && digest_length > 0 && !matches!(alg, DigestAlg::Blake2b | DigestAlg::Sha2 | DigestAlg::Sha3) {
        return emit_err(sys, program_name, None, b"--length is only supported with --algorithm blake2b, sha2, or sha3");
    }

    let emit_invalid_len = |sys: &mut Sys, rl: &[u8], second: &[u8]| -> i32 {
        let mut m1 = Vec::from(&b"invalid length: "[..]);
        m1.extend_from_slice(&quote_locale(rl, locale));
        emit_stderr(sys, &format_error(program_name, None, &m1));
        emit_err(sys, program_name, None, second)
    };

    if is_cksum && matches!(alg, DigestAlg::Sha2 | DigestAlg::Sha3) {
        let rl = raw_len.as_deref().unwrap_or(b"");
        if digest_length == 0 && rl.is_empty() && !do_check {
            let name = if alg == DigestAlg::Sha2 { "sha2" } else { "sha3" };
            let msg = format!("--algorithm={name} requires specifying --length 224, 256, 384, or 512");
            return emit_err(sys, program_name, None, msg.as_bytes());
        }
        if (!do_check || !rl.is_empty()) && !matches!(digest_length, 224 | 256 | 384 | 512) {
            let mut m2 = Vec::from(&b"digest length for "[..]);
            push_bytes!(m2, &quote_locale(tag_name(alg), locale), b" must be 224, 256, 384, or 512");
            return emit_invalid_len(sys, rl, &m2);
        }
    } else if is_cksum || alg == DigestAlg::Blake2b {
        let rl = raw_len.as_deref().unwrap_or(b"");
        if digest_length > 512 {
            let mut m2 = Vec::from(&b"maximum digest length for "[..]);
            push_bytes!(m2, &quote_locale(tag_name(alg), locale), b" is 512 bits");
            return emit_invalid_len(sys, rl, &m2);
        }
        if digest_length % 8 != 0 {
            return emit_invalid_len(sys, rl, b"length is not a multiple of 8");
        }
    }

    if is_cksum && do_check && alg_explicit && is_legacy_sum(alg) {
        return emit_err(sys, program_name, None, b"--check is not supported with --algorithm={bsd,sysv,crc,crc32b}");
    }

    for &(cond, msg) in &[
        (do_base64 && do_raw, b"--base64 and --raw are mutually exclusive".as_slice()),
        (delim != b'\n' && do_check, b"the --zero option is not supported when verifying checksums"),
        (prefix_tag == Some(true) && do_check, b"the --tag option is meaningless when verifying checksums"),
        (binary_opt.is_some() && do_check, b"the --binary and --text options are meaningless when verifying checksums"),
        (ignore_missing && !do_check, b"the --ignore-missing option is meaningful only when verifying checksums"),
        (status_only && !do_check, b"the --status option is meaningful only when verifying checksums"),
        (warn && !do_check, b"the --warn option is meaningful only when verifying checksums"),
        (quiet && !do_check, b"the --quiet option is meaningful only when verifying checksums"),
        (strict && !do_check, b"the --strict option is meaningful only when verifying checksums"),
    ] {
        if cond {
            return err_try_help(sys, program_name, msg);
        }
    }

    if prefix_tag.unwrap_or(is_cksum) && binary_opt == Some(false) {
        let msg: &[u8] = if is_cksum {
            b"--text mode is only supported with --untagged"
        } else {
            b"--tag does not support --text mode"
        };
        return err_try_help(sys, program_name, msg);
    }

    let eff_bits = if digest_length > 0 { digest_length } else { algorithm_bits(alg) };
    let use_tag = prefix_tag.unwrap_or(is_cksum && !is_legacy_sum(alg));
    let binary_mode = use_tag || binary_opt.unwrap_or(false);

    let files: Vec<&[u8]> = if parsed.operands.is_empty() { alloc::vec![b"-".as_slice()] } else { parsed.operands };
    if !do_check && do_raw && files.len() > 1 {
        return emit_err(sys, program_name, None, b"the --raw option is not supported with multiple files");
    }

    let report = |sys: &mut Sys, files: &[&[u8]]| {
        if do_check {
            let mut ok = true;
            for &f in files {
                let is_stdin_checkfile = f == b"-";
                let label = if is_stdin_checkfile { b"standard input".as_slice() } else { f };
                let mut stream = match sys.reader(f).map(Records::new) {
                    Ok(s) => s,
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)));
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
                let (mut n_misformatted, mut n_mismatched, mut n_open_or_read) = (0u64, 0u64, 0u64);
                let (mut properly_formatted, mut matched_checksums, mut read_failed) = (false, false, false);
                let mut line_no: u64 = 0;
                let mut raw_line = Vec::new();

                loop {
                    match stream.next(b'\n', &mut raw_line).map_err(|_| 5) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(errno) => {
                            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)));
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
                    let Some(parsed_line) = split_3_check_line(line, &mut st)
                        .filter(|p| !(is_stdin_checkfile && p.filename == b"-"))
                    else {
                        n_misformatted += 1;
                        if warn {
                            let mut msg = quote_shell_escape_colon(label, locale);
                            push_bytes!(msg, format!(": {line_no}: improperly formatted ").as_bytes(), tag_name(st.alg), b" checksum line");
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                        }
                        continue;
                    };

                    properly_formatted = true;
                    match sys.checksum_member(&parsed_line.filename).and_then(|r| compute_digest(parsed_line.alg, parsed_line.bits, r)) {
                        Ok((got, _)) => {
                            let is_b64 = is_cksum && parsed_line.digest_raw.len() == base64_length(parsed_line.bits >> 3);
                            let matched = if is_b64 {
                                encode_base64_std(&got) == parsed_line.digest_raw
                            } else {
                                decode_hex(&parsed_line.digest_raw).is_some_and(|h| h == got)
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
                            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_colon(&parsed_line.filename, locale)));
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
                    for (cnt, one, many) in [
                        (n_misformatted, "WARNING: 1 line is improperly formatted", "lines are improperly formatted"),
                        (n_open_or_read, "WARNING: 1 listed file could not be read", "listed files could not be read"),
                        (n_mismatched, "WARNING: 1 computed checksum did NOT match", "computed checksums did NOT match"),
                    ] {
                        if cnt != 0 {
                            let msg = if cnt == 1 { one.as_bytes().to_vec() } else { format!("WARNING: {cnt} {many}").into_bytes() };
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                        }
                    }
                    if ignore_missing && !matched_checksums {
                        let mut msg = quote_shell_escape_colon(label, locale);
                        msg.extend_from_slice(b": no file was verified");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                    }
                }

                if !(properly_formatted && matched_checksums && n_mismatched == 0 && n_open_or_read == 0 && (!strict || n_misformatted == 0)) {
                    ok = false;
                }
            }
            return i32::from(!ok);
        }

        let mut out = Vec::new();
        let mut ok = true;
        for &f in files {
            let (digest_bytes, bytes) = match sys.reader(f).and_then(|r| compute_digest(alg, eff_bits, r)) {
                Ok(d) => d,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape_colon(f, locale)));
                    ok = false;
                    continue;
                }
            };
            if do_raw {
                out.extend_from_slice(&digest_bytes);
                continue;
            }
            if is_legacy_sum(alg) && !use_tag {
                let sum = digest_bytes.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
                match alg {
                    DigestAlg::Bsd => out.extend_from_slice(format!("{sum:05} {:5}", bytes.div_ceil(1024)).as_bytes()),
                    DigestAlg::Sysv => out.extend_from_slice(format!("{sum} {}", bytes.div_ceil(512)).as_bytes()),
                    _ => out.extend_from_slice(format!("{sum} {bytes}").as_bytes()),
                }
                if f != b"-" {
                    push_bytes!(out, b' ', f);
                }
                out.push(delim);
                continue;
            }

            let escape = delim == b'\n' && needs_filename_escape(f);
            if escape {
                out.push(b'\\');
            }
            let emit_name = |out: &mut Vec<u8>| {
                if escape { append_escaped_filename(out, f); } else { out.extend_from_slice(f); }
            };
            let emit_dig = |out: &mut Vec<u8>| {
                if do_base64 { out.extend_from_slice(&encode_base64_std(&digest_bytes)); } else { append_hex_lower(out, &digest_bytes); }
            };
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
                emit_name(&mut out);
                out.extend_from_slice(b") = ");
                emit_dig(&mut out);
            } else {
                emit_dig(&mut out);
                out.push(b' ');
                out.push(if binary_mode { b'*' } else { b' ' });
                emit_name(&mut out);
            }
            out.push(delim);
        }

        if !out.is_empty() && let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
        i32::from(!ok)
    };
    sys.checksum_reports(&files, do_check, report).unwrap_or_else(|e| {
        emit_stderr(sys, e.as_bytes());
        1
    })
}

pub fn run_applet(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let fixed = match program_name {
        b"cksum" => return run_checksum_applet(true, program_name, args, None, sys),
        b"b2sum" => return run_checksum_applet(false, program_name, args, None, sys),
        b"md5sum" => FixedDigestSpec { alg: DigestAlg::Md5, version_name: "md5sum", display_alg: "MD5", sha2_info_doc: false },
        b"sha1sum" => FixedDigestSpec { alg: DigestAlg::Sha1, version_name: "sha1sum", display_alg: "SHA1", sha2_info_doc: false },
        b"sha224sum" => FixedDigestSpec { alg: DigestAlg::Sha224, version_name: "sha224sum", display_alg: "SHA224", sha2_info_doc: true },
        b"sha256sum" => FixedDigestSpec { alg: DigestAlg::Sha256, version_name: "sha256sum", display_alg: "SHA256", sha2_info_doc: true },
        b"sha384sum" => FixedDigestSpec { alg: DigestAlg::Sha384, version_name: "sha384sum", display_alg: "SHA384", sha2_info_doc: true },
        _ => FixedDigestSpec { alg: DigestAlg::Sha512, version_name: "sha512sum", display_alg: "SHA512", sha2_info_doc: true },
    };
    run_checksum_applet(false, program_name, args, Some(fixed), sys)
}
