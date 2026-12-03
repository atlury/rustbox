// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, format_error, format_version_authors,
};
use rustbox_core::digest::{
    append_escaped_filename, append_hex_lower, blake2b, crc32_posix, crc32b_ieee,
    encode_base64_std, md5, needs_filename_escape, parse_checksum_line, sha1, sha3, sha224,
    sha256, sha384, sha512, sm3,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::size::{SizeError, parse_unsigned_with_suffix};
use rustbox_core::sum::{bsd_sum, sysv_sum};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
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

const CKSUM_SPECS: [OptSpec<'static>; 17] = [
    OptSpec { long: "algorithm", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "base64", short: None, arg_kind: OptArgKind::None, val: BASE64_VAL },
    OptSpec { long: "binary", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "raw", short: None, arg_kind: OptArgKind::None, val: RAW_VAL },
    OptSpec { long: "sysv", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "tag", short: None, arg_kind: OptArgKind::None, val: TAG_VAL },
    OptSpec { long: "text", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "untagged", short: None, arg_kind: OptArgKind::None, val: UNTAGGED_VAL },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "ignore-missing", short: None, arg_kind: OptArgKind::None, val: IGNORE_MISSING_VAL },
    OptSpec { long: "quiet", short: None, arg_kind: OptArgKind::None, val: QUIET_VAL },
    OptSpec { long: "status", short: None, arg_kind: OptArgKind::None, val: STATUS_VAL },
    OptSpec { long: "strict", short: None, arg_kind: OptArgKind::None, val: STRICT_VAL },
    OptSpec { long: "warn", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
];

const B2SUM_SPECS: [OptSpec<'static>; 12] = [
    OptSpec { long: "algorithm", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "binary", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "tag", short: None, arg_kind: OptArgKind::None, val: TAG_VAL },
    OptSpec { long: "text", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "ignore-missing", short: None, arg_kind: OptArgKind::None, val: IGNORE_MISSING_VAL },
    OptSpec { long: "quiet", short: None, arg_kind: OptArgKind::None, val: QUIET_VAL },
    OptSpec { long: "status", short: None, arg_kind: OptArgKind::None, val: STATUS_VAL },
    OptSpec { long: "strict", short: None, arg_kind: OptArgKind::None, val: STRICT_VAL },
    OptSpec { long: "warn", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
];

const FIXED_DIGEST_SPECS: [OptSpec<'static>; 10] = [
    OptSpec { long: "binary", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "tag", short: None, arg_kind: OptArgKind::None, val: TAG_VAL },
    OptSpec { long: "text", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "ignore-missing", short: None, arg_kind: OptArgKind::None, val: IGNORE_MISSING_VAL },
    OptSpec { long: "quiet", short: None, arg_kind: OptArgKind::None, val: QUIET_VAL },
    OptSpec { long: "status", short: None, arg_kind: OptArgKind::None, val: STATUS_VAL },
    OptSpec { long: "strict", short: None, arg_kind: OptArgKind::None, val: STRICT_VAL },
    OptSpec { long: "warn", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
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
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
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
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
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
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]...\nPrint or check ");
    out.extend_from_slice(spec.display_alg.as_bytes());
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
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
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

fn parse_tag_alg(name: &[u8], bits: Option<usize>) -> Option<(DigestAlg, usize)> {
    match name {
        b"BSD" => Some((DigestAlg::Bsd, 16)),
        b"SYSV" => Some((DigestAlg::Sysv, 16)),
        b"CRC" => Some((DigestAlg::Crc, 32)),
        b"CRC32B" => Some((DigestAlg::Crc32b, 32)),
        b"MD5" => Some((DigestAlg::Md5, 128)),
        b"SHA1" => Some((DigestAlg::Sha1, 160)),
        b"SHA224" => Some((DigestAlg::Sha224, 224)),
        b"SHA256" => Some((DigestAlg::Sha256, 256)),
        b"SHA384" => Some((DigestAlg::Sha384, 384)),
        b"SHA512" => Some((DigestAlg::Sha512, 512)),
        b"SHA2" => Some((DigestAlg::Sha2, bits?)),
        b"SHA3" => Some((DigestAlg::Sha3, bits?)),
        b"BLAKE2b" => Some((DigestAlg::Blake2b, bits.unwrap_or(512))),
        b"SM3" => Some((DigestAlg::Sm3, 256)),
        _ => None,
    }
}

fn compute_digest(alg: DigestAlg, len_bits: usize, data: &[u8]) -> Vec<u8> {
    match alg {
        DigestAlg::Bsd => bsd_sum(data).0.to_be_bytes().to_vec(),
        DigestAlg::Sysv => sysv_sum(data).0.to_be_bytes().to_vec(),
        DigestAlg::Crc => crc32_posix(data).to_be_bytes().to_vec(),
        DigestAlg::Crc32b => crc32b_ieee(data).to_be_bytes().to_vec(),
        DigestAlg::Md5 => md5(data).to_vec(),
        DigestAlg::Sha1 => sha1(data).to_vec(),
        DigestAlg::Sha224 => sha224(data).to_vec(),
        DigestAlg::Sha256 => sha256(data).to_vec(),
        DigestAlg::Sha384 => sha384(data).to_vec(),
        DigestAlg::Sha512 => sha512(data).to_vec(),
        DigestAlg::Sha2 => match len_bits {
            224 => sha224(data).to_vec(),
            256 => sha256(data).to_vec(),
            384 => sha384(data).to_vec(),
            _ => sha512(data).to_vec(),
        },
        DigestAlg::Sha3 => sha3(data, len_bits),
        DigestAlg::Blake2b => blake2b(data, len_bits / 8),
        DigestAlg::Sm3 => sm3(data).to_vec(),
    }
}

pub(crate) fn run_checksum_applet(
    is_cksum: bool,
    program_name: &[u8],
    args: &[&[u8]],
    help_override: Option<Vec<u8>>,
    fixed: Option<FixedDigestSpec>,
    sys: &mut dyn Sys,
) -> i32 {
    let locale = current_locale(sys);
    let specs: &[OptSpec<'static>] = if fixed.is_some() {
        &FIXED_DIGEST_SPECS
    } else if is_cksum {
        &CKSUM_SPECS
    } else {
        &B2SUM_SPECS
    };
    let parsed = match parse_getopt_long(
        program_name,
        args,
        specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut alg = if let Some(fx) = fixed {
        fx.alg
    } else if is_cksum {
        DigestAlg::Crc
    } else {
        DigestAlg::Blake2b
    };
    let mut alg_explicit = false;
    let mut len_bits: Option<usize> = None;
    let mut raw_len: Option<Vec<u8>> = None;
    let mut prefix_tag: Option<bool> = None;
    let mut do_base64 = false;
    let mut do_raw = false;
    let mut do_check = false;
    let mut binary_mode = false;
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
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = if let Some(fx) = fixed {
                    format_version_authors(
                        fx.version_name,
                        &[
                            Author { ascii: "Padraig Brady", utf8: "Pádraig Brady" },
                            Author { ascii: "Q. Frank Xia", utf8: "Q. Frank Xia" },
                        ],
                        locale,
                    )
                } else if is_cksum {
                    format_version_authors(
                        "cksum",
                        &[
                            Author { ascii: "Padraig Brady", utf8: "Pádraig Brady" },
                            Author { ascii: "Q. Frank Xia", utf8: "Q. Frank Xia" },
                        ],
                        locale,
                    )
                } else {
                    format_version_authors(
                        "b2sum",
                        &[
                            Author { ascii: "Padraig Brady", utf8: "Pádraig Brady" },
                            Author { ascii: "Samuel Neves", utf8: "Samuel Neves" },
                        ],
                        locale,
                    )
                };
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let entries: &[(&[u8], DigestAlg)] = if is_cksum {
                        &ALG_ENTRIES
                    } else {
                        &[(b"blake2b", DigestAlg::Blake2b)]
                    };
                    match argmatch(raw, entries) {
                        Ok(a) => {
                            alg = a;
                            alg_explicit = true;
                        }
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(program_name, b"--algorithm", raw, entries, err, locale),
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
                x if x == b'b' as i32 => binary_mode = true,
                x if x == b't' as i32 => binary_mode = false,
                x if x == b'z' as i32 => delim = 0,
                x if x == b'c' as i32 => do_check = true,
                x if x == b'l' as i32 => {
                    let raw = arg.unwrap_or_default();
                    raw_len = Some(raw.to_vec());
                    match parse_unsigned_with_suffix(raw, b"bBkKMGTPEZYRQ", false) {
                        Ok(v) if v <= (usize::MAX as u128) => len_bits = Some(v as usize),
                        Ok(_) | Err(SizeError::Overflow) | Err(SizeError::Invalid) => {
                            let mut msg = Vec::from(&b"invalid length: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                IGNORE_MISSING_VAL => ignore_missing = true,
                QUIET_VAL => quiet = true,
                STATUS_VAL => status_only = true,
                STRICT_VAL => strict = true,
                x if x == b'w' as i32 => warn = true,
                DEBUG_VAL => {}
                _ => {}
            },
        }
    }

    if do_base64 && do_raw {
        let mut out = format_error(program_name, None, b"--base64 and --raw are mutually exclusive");
        append_try_help(&mut out, program_name);
        emit_stderr(sys, &out);
        return 1;
    }

    if let Some(bits) = len_bits {
        match alg {
            DigestAlg::Sha2 | DigestAlg::Sha3 => {
                if !matches!(bits, 224 | 256 | 384 | 512) {
                    if let Some(rl) = &raw_len {
                        let mut m1 = Vec::from(&b"invalid length: "[..]);
                        m1.extend_from_slice(&quote_locale(rl, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m1));
                    }
                    let mut m2 = Vec::from(&b"digest length for "[..]);
                    m2.extend_from_slice(&quote_locale(tag_name(alg), locale));
                    m2.extend_from_slice(b" must be 224, 256, 384, or 512");
                    emit_stderr(sys, &format_error(program_name, None, &m2));
                    return 1;
                }
            }
            DigestAlg::Blake2b => {
                if bits == 0 || bits > 512 || bits % 8 != 0 {
                    if let Some(rl) = &raw_len {
                        let mut m1 = Vec::from(&b"invalid length: "[..]);
                        m1.extend_from_slice(&quote_locale(rl, locale));
                        emit_stderr(sys, &format_error(program_name, None, &m1));
                    }
                    if bits > 512 {
                        let mut m2 = Vec::from(&b"maximum digest length for "[..]);
                        m2.extend_from_slice(&quote_locale(b"BLAKE2b", locale));
                        m2.extend_from_slice(b" is 512 bits");
                        emit_stderr(sys, &format_error(program_name, None, &m2));
                    } else {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"invalid length: must be a multiple of 8"),
                        );
                    }
                    return 1;
                }
            }
            _ => {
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
        }
    } else if matches!(alg, DigestAlg::Sha2 | DigestAlg::Sha3) {
        let mut msg = Vec::from(&b"--algorithm="[..]);
        msg.extend_from_slice(if alg == DigestAlg::Sha2 { b"sha2" } else { b"sha3" });
        msg.extend_from_slice(b" requires specifying --length 224, 256, 384, or 512");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    }

    let _ = (alg_explicit, ignore_missing, quiet, status_only, strict, warn);
    let eff_bits = len_bits.unwrap_or_else(|| match alg {
        DigestAlg::Bsd | DigestAlg::Sysv => 16,
        DigestAlg::Crc | DigestAlg::Crc32b => 32,
        DigestAlg::Md5 => 128,
        DigestAlg::Sha1 => 160,
        DigestAlg::Sha224 => 224,
        DigestAlg::Sha256 | DigestAlg::Sm3 => 256,
        DigestAlg::Sha384 => 384,
        DigestAlg::Sha512 | DigestAlg::Blake2b => 512,
        DigestAlg::Sha2 | DigestAlg::Sha3 => unreachable!(),
    });

    let use_tag = prefix_tag.unwrap_or(
        is_cksum
            && !matches!(
                alg,
                DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b
            ),
    );

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    if do_check {
        let mut ok = true;
        for &f in &files {
            let label = if f == b"-" { b"standard input".as_slice() } else { f };
            let data = match read_input_or_stdin(f, sys) {
                Ok(d) => d,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(f, locale)));
                    ok = false;
                    continue;
                }
            };
            let mut valid_lines = 0usize;
            for line in data.split(|&b| b == b'\n') {
                if let Some(parsed_line) = parse_checksum_line(line, None) {
                    let (check_alg, check_bits) = if let Some(aname) = &parsed_line.alg {
                        if let Some(ab) = parse_tag_alg(aname, parsed_line.len_bits) {
                            ab
                        } else {
                            continue;
                        }
                    } else {
                        (alg, parsed_line.digest.len() * 8)
                    };
                    if check_alg == DigestAlg::Blake2b && (check_bits == 0 || check_bits > 512 || check_bits % 8 != 0) {
                        continue;
                    }
                    valid_lines += 1;
                    match read_input_or_stdin(&parsed_line.filename, sys) {
                        Ok(target) => {
                            let got = compute_digest(check_alg, check_bits, &target);
                            if got != parsed_line.digest {
                                ok = false;
                                if !status_only {
                                    let mut msg = parsed_line.filename.clone();
                                    msg.extend_from_slice(b": FAILED\n");
                                    let _ = write_stdout_checked(sys, program_name, &msg, 1);
                                }
                            } else if !quiet && !status_only {
                                let mut msg = parsed_line.filename.clone();
                                msg.extend_from_slice(b": OK\n");
                                let _ = write_stdout_checked(sys, program_name, &msg, 1);
                            }
                        }
                        Err(errno) => {
                            if !ignore_missing {
                                ok = false;
                                if !status_only {
                                    emit_stderr(
                                        sys,
                                        &format_error(
                                            program_name,
                                            Some(errno),
                                            &quote_shell_escape(&parsed_line.filename, locale),
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if valid_lines == 0 {
                let mut msg = quote_shell_escape(label, locale);
                msg.extend_from_slice(b": no properly formatted checksum lines found");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
            }
        }
        return i32::from(!ok);
    }

    if do_raw && files.len() > 1 {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"the --raw option is not supported with multiple files"),
        );
        return 1;
    }

    let mut out = Vec::new();
    let mut ok = true;
    for &f in &files {
        let data = match read_input_or_stdin(f, sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(f, locale)),
                );
                ok = false;
                continue;
            }
        };
        let is_stdin = f == b"-";
        if do_raw {
            out.extend_from_slice(&compute_digest(alg, eff_bits, &data));
            continue;
        }
        if matches!(alg, DigestAlg::Bsd | DigestAlg::Sysv | DigestAlg::Crc | DigestAlg::Crc32b)
            && !use_tag
            && !do_base64
        {
            match alg {
                DigestAlg::Bsd => {
                    let (sum, bytes) = bsd_sum(&data);
                    let blocks = bytes.div_ceil(1024);
                    out.extend_from_slice(format!("{sum:05} {blocks:5}").as_bytes());
                }
                DigestAlg::Sysv => {
                    let (sum, bytes) = sysv_sum(&data);
                    let blocks = bytes.div_ceil(512);
                    out.extend_from_slice(format!("{sum} {blocks}").as_bytes());
                }
                DigestAlg::Crc => {
                    let c = crc32_posix(&data);
                    out.extend_from_slice(format!("{c} {}", data.len()).as_bytes());
                }
                DigestAlg::Crc32b => {
                    let c = crc32b_ieee(&data);
                    out.extend_from_slice(format!("{c} {}", data.len()).as_bytes());
                }
                _ => unreachable!(),
            }
            if !is_stdin {
                out.push(b' ');
                out.extend_from_slice(f);
            }
            out.push(delim);
            continue;
        }

        let digest_bytes = compute_digest(alg, eff_bits, &data);
        let escape = delim == b'\n' && needs_filename_escape(f);
        if escape && !use_tag {
            out.push(b'\\');
        }
        if use_tag {
            if escape {
                out.push(b'\\');
            }
            out.extend_from_slice(tag_name(alg));
            if (alg == DigestAlg::Blake2b && eff_bits < 512)
                || matches!(alg, DigestAlg::Sha2 | DigestAlg::Sha3)
            {
                out.extend_from_slice(format!("-{eff_bits}").as_bytes());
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
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_checksum_applet(true, program_name, args, None, None, sys)
}

pub(crate) fn run_fixed_digest(
    alg: DigestAlg,
    version_name: &'static str,
    display_alg: &'static str,
    sha2_info_doc: bool,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> i32 {
    run_checksum_applet(
        false,
        program_name,
        args,
        None,
        Some(FixedDigestSpec { alg, version_name, display_alg, sha2_info_doc }),
        sys,
    )
}

/// Legacy C ABI helper for hybrid links where `md5sum..sha512sum` set `cksum_algorithm`
/// before calling `single_binary_main_cksum`.
pub fn run_cksum_c_abi(alg_id: u32, program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    match alg_id {
        4 => run_fixed_digest(DigestAlg::Md5, "md5sum", "MD5", false, program_name, args, sys),
        5 => run_fixed_digest(DigestAlg::Sha1, "sha1sum", "SHA1", false, program_name, args, sys),
        6 => run_fixed_digest(DigestAlg::Sha224, "sha224sum", "SHA224", true, program_name, args, sys),
        7 => run_fixed_digest(DigestAlg::Sha256, "sha256sum", "SHA256", true, program_name, args, sys),
        8 => run_fixed_digest(DigestAlg::Sha384, "sha384sum", "SHA384", true, program_name, args, sys),
        9 => run_fixed_digest(DigestAlg::Sha512, "sha512sum", "SHA512", true, program_name, args, sys),
        _ => run(program_name, args, sys),
    }
}

pub fn run_md5sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Md5, "md5sum", "MD5", false, program_name, args, sys)
}

pub fn run_sha1sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Sha1, "sha1sum", "SHA1", false, program_name, args, sys)
}

pub fn run_sha224sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Sha224, "sha224sum", "SHA224", true, program_name, args, sys)
}

pub fn run_sha256sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Sha256, "sha256sum", "SHA256", true, program_name, args, sys)
}

pub fn run_sha384sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Sha384, "sha384sum", "SHA384", true, program_name, args, sys)
}

pub fn run_sha512sum(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_fixed_digest(DigestAlg::Sha512, "sha512sum", "SHA512", true, program_name, args, sys)
}
