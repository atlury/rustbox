// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::expr_eval::{shred_periodic_bytes, shred_round_up};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::randint::RandintState;
use rustbox_core::size::{SizeError, parse_unsigned_with_radix_and_suffix};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const RANDOM_SOURCE_VAL: i32 = 256;
const DEFAULT_PASSES: usize = 3;
const SECTOR_SIZE: usize = 512;
const PERIODIC_OUTPUT_SIZE: usize = 60 * 1024;
const NONPERIODIC_OUTPUT_SIZE: usize = 64 * 1024;
const NAMESET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum RemoveMethod {
    None,
    Unlink,
    Wipe,
    WipeSync,
}

const REMOVE_ENTRIES: [(&[u8], RemoveMethod); 3] = [
    (b"unlink", RemoveMethod::Unlink),
    (b"wipe", RemoveMethod::Wipe),
    (b"wipesync", RemoveMethod::WipeSync),
];

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec { long: "exact", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "iterations", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "size", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "random-source", short: None, arg_kind: OptArgKind::Required, val: RANDOM_SOURCE_VAL },
    OptSpec { long: "remove", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: b'u' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "zero", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
];

const PATTERNS: &[i32] = &[
    -2,
    2, 0x000, 0xFFF,
    2, 0x555, 0xAAA,
    -1,
    6, 0x249, 0x492, 0x6DB, 0x924, 0xB6D, 0xDB6,
    12, 0x111, 0x222, 0x333, 0x444, 0x666, 0x777, 0x888, 0x999, 0xBBB, 0xCCC, 0xDDD, 0xEEE,
    -1,
    8, 0x1000, 0x1249, 0x1492, 0x16DB, 0x1924, 0x1B6D, 0x1DB6, 0x1FFF,
    14, 0x1111, 0x1222, 0x1333, 0x1444, 0x1555, 0x1666, 0x1777, 0x1888, 0x1999, 0x1AAA, 0x1BBB,
    0x1CCC, 0x1DDD, 0x1EEE,
    -1,
    0,
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE...\n",
            "Overwrite the specified FILE(s) repeatedly, in order to make it harder\n",
            "for even very expensive hardware probing to recover the data.\n\n",
            "If FILE is -, shred standard output.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -f, --force\n",
            "         change permissions to allow writing if necessary\n",
            "  -n, --iterations=N\n",
            "         overwrite N times instead of the default (3)\n",
            "      --random-source=FILE\n",
            "         get random bytes from FILE\n",
            "  -s, --size=N\n",
            "         shred this many bytes (suffixes like K, M, G accepted)\n",
            "  -u\n",
            "         deallocate and remove file after overwriting\n",
            "      --remove[=HOW]\n",
            "         like -u but give control on HOW to delete;  See below\n",
            "  -v, --verbose\n",
            "         show details of data and metadata operations performed\n",
            "  -x, --exact\n",
            "         do not round file sizes up to the next full block;\n",
            "         this is the default for non-regular files\n",
            "  -z, --zero\n",
            "         add a final overwrite with zeros to hide shredding\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nFILE will be skipped with a diagnostic message if it is a FIFO, socket, or\n",
            "terminal, since its data does not reside on disk.\n\n",
            "Delete FILE(s) if --remove (-u) is specified.  The default is not to remove\n",
            "the files because it is common to operate on device files like /dev/hda,\n",
            "and those files usually should not be removed.\n",
            "The optional HOW parameter indicates how to remove a directory entry:\n",
            "'unlink' => use a standard unlink call.\n",
            "'wipe' => also first obfuscate bytes in the name.\n",
            "'wipesync' => also sync each obfuscated byte to the device.\n",
            "The default mode is 'wipesync', but note it can be expensive.\n\n",
            "CAUTION: shred assumes the file system and hardware overwrite data in place.\n",
            "Although this is common, many platforms operate otherwise.  Also, backups\n",
            "and mirrors may contain unremovable copies that will let a shredded file\n",
            "be recovered later.  See the GNU coreutils manual for details.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "shred");
    out
}

struct ShredRng {
    state: RandintState,
    file_fd: Option<i32>,
}

impl ShredRng {
    fn open(path: Option<&[u8]>, sys: &mut dyn Sys) -> Result<Self, i32> {
        let file_fd = match path {
            Some(p) => Some(sys.open_file_read(p)?),
            None => None,
        };
        Ok(Self {
            state: RandintState::default(),
            file_fd,
        })
    }

    fn read_bytes(&mut self, buf: &mut [u8], sys: &mut dyn Sys) -> Result<(), i32> {
        read_rng_bytes(self.file_fd, buf, sys)
    }

    fn choose(&mut self, choices: usize, sys: &mut dyn Sys) -> Result<usize, i32> {
        if choices <= 1 {
            return Ok(0);
        }
        let file_fd = self.file_fd;
        let v = self
            .state
            .choose(choices as u64, |b| read_rng_bytes(file_fd, b, sys))?;
        Ok(v as usize)
    }

    fn close(&mut self, sys: &mut dyn Sys) {
        if let Some(fd) = self.file_fd.take() {
            let _ = sys.close_fd(fd);
        }
    }
}

fn read_rng_bytes(file_fd: Option<i32>, buf: &mut [u8], sys: &mut dyn Sys) -> Result<(), i32> {
    if let Some(fd) = file_fd {
        let mut off = 0usize;
        while off < buf.len() {
            let n = sys.read_fd(fd, &mut buf[off..])?;
            if n == 0 {
                return Err(0); // EOF on random source
            }
            off += n;
        }
        Ok(())
    } else {
        sys.getrandom(buf)
    }
}

fn fillpattern(pat: i32, buf: &mut [u8]) {
    let len = buf.len();
    if len == 0 {
        return;
    }
    let (b0, b1, b2) = shred_periodic_bytes(pat as u32);
    let mut i = 0usize;
    while i < len {
        buf[i] = match i % 3 {
            0 => b0,
            1 => b1,
            _ => b2,
        };
        i += 1;
    }
    if (pat & 0x1000) != 0 {
        let mut s = 0usize;
        while s < len {
            buf[s] ^= 0x80;
            s += SECTOR_SIZE;
        }
    }
}

fn periodic_pattern(pat: i32) -> bool {
    if pat <= 0 {
        return false;
    }
    let (b0, b1, b2) = shred_periodic_bytes(pat as u32);
    b0 != b1 || b0 != b2
}

fn genpattern(num: usize, rng: &mut ShredRng, sys: &mut dyn Sys) -> Result<Vec<i32>, i32> {
    if num == 0 {
        return Ok(Vec::new());
    }
    let mut dest = vec![0i32; num];
    let mut p_idx = 0usize;
    let mut d_idx = 0usize;
    let mut n = num;
    let mut randpasses = 0usize;

    loop {
        let mut k = PATTERNS[p_idx];
        p_idx += 1;
        if k == 0 {
            p_idx = 0;
        } else if k < 0 {
            let rk = (-k) as usize;
            if rk >= n {
                randpasses += n;
                break;
            }
            randpasses += rk;
            n -= rk;
        } else if (k as usize) <= n {
            let ku = k as usize;
            dest[d_idx..d_idx + ku].copy_from_slice(&PATTERNS[p_idx..p_idx + ku]);
            p_idx += ku;
            d_idx += ku;
            n -= ku;
        } else if n < 2 || 3 * n < (k as usize) {
            randpasses += n;
            break;
        } else {
            while n > 0 {
                let ku = k as usize;
                if n == ku || rng.choose(ku, sys)? < n {
                    dest[d_idx] = PATTERNS[p_idx];
                    d_idx += 1;
                    n -= 1;
                }
                p_idx += 1;
                k -= 1;
            }
            break;
        }
    }

    let mut top = num - randpasses;
    let rp_minus = randpasses.wrapping_sub(1);
    let mut accum = rp_minus;
    for idx in 0..num {
        if accum <= rp_minus {
            accum = accum.wrapping_add(num - 1);
            dest[top] = dest[idx];
            top += 1;
            dest[idx] = -1;
        } else {
            let swap = idx + rng.choose(top - idx, sys)?;
            dest.swap(idx, swap);
        }
        accum = accum.wrapping_sub(rp_minus);
    }
    Ok(dest)
}

fn ignorable_sync_errno(errno: i32) -> bool {
    matches!(errno, 22 | 9 | 21)
}

fn dosync(fd: i32, qname: &[u8], program_name: &[u8], sys: &mut dyn Sys) -> bool {
    match sys.fsync_fd(fd, true) {
        Ok(()) => return true,
        Err(err) if !ignorable_sync_errno(err) => {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": fdatasync failed");
            emit_stderr(sys, &format_error(program_name, Some(err), &msg));
            return false;
        }
        Err(_) => {}
    }
    if let Err(err) = sys.fsync_fd(fd, false) {
        if !ignorable_sync_errno(err) {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": fsync failed");
            emit_stderr(sys, &format_error(program_name, Some(err), &msg));
            return false;
        }
        sys.sync_all();
    }
    true
}

fn dopass(
    fd: i32,
    qname: &[u8],
    size_opt: &mut Option<u64>,
    pat: i32,
    rng: &mut ShredRng,
    program_name: &[u8],
    k: usize,
    n_verbose: usize,
    sys: &mut dyn Sys,
) -> i8 {
    let output_size = if periodic_pattern(pat) {
        PERIODIC_OUTPUT_SIZE
    } else {
        NONPERIODIC_OUTPUT_SIZE
    };
    let mut pbuf = vec![0u8; output_size];
    if sys.lseek_set(fd, 0) != Ok(0) {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(b": cannot rewind");
        emit_stderr(sys, &format_error(program_name, Some(22), &msg));
        return -1;
    }
    let pass_name: Vec<u8> = if pat >= 0 {
        let lim = size_opt.map(|s| s.min(output_size as u64) as usize).unwrap_or(output_size);
        let fill_len = lim.max(3).min(pbuf.len());
        fillpattern(pat, &mut pbuf[..fill_len]);
        fillpattern(pat, &mut pbuf);
        format!("{:02x}{:02x}{:02x}", pbuf[0], pbuf[1], pbuf[2]).into_bytes()
    } else {
        b"random".to_vec()
    };

    if n_verbose > 0 {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(
            format!(": pass {k}/{n_verbose} ({})...", core::str::from_utf8(&pass_name).unwrap_or("")).as_bytes(),
        );
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    let mut offset = 0u64;
    loop {
        let lim = match *size_opt {
            Some(sz) => {
                if sz <= offset {
                    break;
                }
                (sz - offset).min(output_size as u64) as usize
            }
            None => output_size,
        };
        if pat < 0 {
            if let Err(errno) = rng.read_bytes(&mut pbuf[..lim], sys) {
                let mut msg = qname.to_vec();
                msg.extend_from_slice(b": random source failed");
                emit_stderr(sys, &format_error(program_name, if errno == 0 { None } else { Some(errno) }, &msg));
                return -1;
            }
        }
        if let Err(errno) = sys.write_fd(fd, &pbuf[..lim]) {
            if size_opt.is_none() && errno == 28 {
                *size_opt = Some(offset);
                break;
            }
            let mut msg = qname.to_vec();
            msg.extend_from_slice(format!(": error writing at offset {offset}").as_bytes());
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return -1;
        }
        offset += lim as u64;
    }

    if !dosync(fd, qname, program_name, sys) {
        return -1;
    }
    0
}

fn incname(buf: &mut [u8]) -> bool {
    for idx in (0..buf.len()).rev() {
        if let Some(pos) = NAMESET.iter().position(|&c| c == buf[idx]) {
            if pos + 1 < NAMESET.len() {
                buf[idx] = NAMESET[pos + 1];
                return true;
            }
            buf[idx] = NAMESET[0];
        }
    }
    false
}

fn wipename(
    oldname: &[u8],
    qoldname: &[u8],
    remove_mode: RemoveMethod,
    verbose: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let mut cur = oldname.to_vec();
    let dir = dirname_bytes(oldname);
    let qdir = quote_shell_escape(&dir, locale);
    let dir_fd = if remove_mode == RemoveMethod::WipeSync {
        sys.open_dir_readonly(&dir).ok()
    } else {
        None
    };

    if verbose {
        let mut msg = qoldname.to_vec();
        msg.extend_from_slice(b": removing");
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    let mut ok = true;
    let mut first = true;
    if remove_mode != RemoveMethod::Unlink {
        let mut base = base_name(&cur).to_vec();
        while base.ends_with(b"/") && base.len() > 1 {
            base.pop();
        }
        let mut len = base.len();
        while len > 0 {
            let mut new_base = vec![NAMESET[0]; len];
            loop {
                let mut candidate = if dir == b"." && !cur.contains(&b'/') {
                    Vec::new()
                } else {
                    let mut p = dir.to_vec();
                    if !p.ends_with(b"/") {
                        p.push(b'/');
                    }
                    p
                };
                candidate.extend_from_slice(&new_base);
                match sys.rename_noreplace(&cur, &candidate, true) {
                    Ok(()) => {
                        if let Some(dfd) = dir_fd {
                            if !dosync(dfd, &qdir, program_name, sys) {
                                ok = false;
                            }
                        }
                        if verbose {
                            let mut msg = if first { qoldname.to_vec() } else { cur.clone() };
                            msg.extend_from_slice(b": renamed to ");
                            msg.extend_from_slice(&candidate);
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            first = false;
                        }
                        cur = candidate;
                        break;
                    }
                    Err(17) => {
                        if !incname(&mut new_base) {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            len -= 1;
        }
    }

    if let Err(errno) = sys.unlink(&cur) {
        let mut msg = qoldname.to_vec();
        msg.extend_from_slice(b": failed to remove");
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        ok = false;
    } else if verbose {
        let mut msg = qoldname.to_vec();
        msg.extend_from_slice(b": removed");
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    if let Some(dfd) = dir_fd {
        if !dosync(dfd, &qdir, program_name, sys) {
            ok = false;
        }
        let _ = sys.close_fd(dfd);
    }
    ok
}

fn do_wipefd(
    fd: i32,
    qname: &[u8],
    rng: &mut ShredRng,
    n_iterations: usize,
    opt_size: Option<u64>,
    exact: bool,
    zero_fill: bool,
    remove_mode: RemoveMethod,
    verbose: bool,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": fstat failed");
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return false;
        }
    };
    let ftype = st.mode & 0o170000;
    if (ftype == 0o020000 && sys.is_tty(fd)) || ftype == 0o010000 || ftype == 0o140000 {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(b": invalid file type");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }
    let is_reg = ftype == 0o100000;
    if is_reg && st.size < 0 {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(b": file has negative size");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }

    let blksize = (st.blksize.max(512)) as u64;
    let mut size: Option<u64>;
    let mut size_unknown = false;
    let mut i_size: Option<u64> = None;

    if let Some(sz) = opt_size {
        size = Some(sz);
        if is_reg && (st.size as u64) < blksize.min(sz) && st.size > 0 {
            i_size = Some(st.size as u64);
        }
    } else if is_reg {
        let raw_sz = st.size as u64;
        if !exact {
            if raw_sz > 0 && raw_sz < blksize {
                i_size = Some(raw_sz);
            }
            size = Some(shred_round_up(raw_sz, blksize));
        } else {
            size = Some(raw_sz);
        }
    } else {
        match sys.lseek_end(fd).ok().filter(|&s| s > 0) {
            Some(s) => size = Some(s as u64),
            None => {
                size = None;
                size_unknown = true;
            }
        }
    }

    let passarray = match genpattern(n_iterations, rng, sys) {
        Ok(p) => p,
        Err(errno) => {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": random source failed");
            emit_stderr(sys, &format_error(program_name, if errno == 0 { None } else { Some(errno) }, &msg));
            return false;
        }
    };

    let n_verbose_total = if verbose {
        n_iterations + usize::from(zero_fill)
    } else {
        0
    };
    let mut ok = true;

    loop {
        let (mut pass_size, pn) = if let Some(isz) = i_size.take() {
            (Some(isz), 0)
        } else if let Some(sz) = size.take() {
            if sz == 0 {
                break;
            }
            (Some(sz), n_verbose_total)
        } else if size_unknown {
            size_unknown = false;
            (None, n_verbose_total)
        } else {
            break;
        };

        let total = n_iterations + usize::from(zero_fill);
        for i in 0..total {
            let pat = if i < n_iterations { passarray[i] } else { 0 };
            let rc = dopass(fd, qname, &mut pass_size, pat, rng, program_name, i + 1, pn, sys);
            if rc != 0 {
                ok = false;
                if rc < 0 {
                    return false;
                }
            }
        }
    }

    if remove_mode != RemoveMethod::None && is_reg {
        if let Err(errno) = sys.ftruncate_fd(fd, 0) {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": error truncating");
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return false;
        }
    }
    ok
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS[..8],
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

    let mut force = false;
    let mut n_iterations = DEFAULT_PASSES;
    let mut random_source: Option<Vec<u8>> = None;
    let mut size: Option<u64> = None;
    let mut remove_mode = RemoveMethod::None;
    let mut verbose = false;
    let mut exact = false;
    let mut zero_fill = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("shred", &["Colin Plumb"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'f' as i32 => force = true,
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(v) = core::str::from_utf8(raw).ok().and_then(|s| s.parse::<usize>().ok()) else {
                        let mut msg = quote_locale(raw, locale);
                        msg.extend_from_slice(b": invalid number of passes");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    n_iterations = v;
                }
                RANDOM_SOURCE_VAL => {
                    let raw = arg.unwrap_or_default();
                    if let Some(prev) = &random_source {
                        if prev.as_slice() != raw {
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"multiple random sources specified"),
                            );
                            return 1;
                        }
                    }
                    random_source = Some(raw.to_vec());
                }
                x if x == b'u' as i32 => {
                    if let Some(raw) = arg {
                        match argmatch(raw, &REMOVE_ENTRIES) {
                            Ok(m) => remove_mode = m,
                            Err(err) => {
                                emit_stderr(
                                    sys,
                                    &format_argmatch_error(
                                        program_name,
                                        b"--remove",
                                        raw,
                                        &REMOVE_ENTRIES,
                                        err,
                                        locale,
                                    ),
                                );
                                return 1;
                            }
                        }
                    } else {
                        remove_mode = RemoveMethod::WipeSync;
                    }
                }
                x if x == b's' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_radix_and_suffix(raw, 0, b"cbBkKMGTPEZYRQ", true, false) {
                        Ok(v) if v <= (i64::MAX as u128) => size = Some(v as u64),
                        Ok(_) | Err(SizeError::Overflow) | Err(SizeError::Invalid) => {
                            let mut msg = Vec::from(&b"invalid file size: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'v' as i32 => verbose = true,
                x if x == b'x' as i32 => exact = true,
                x if x == b'z' as i32 => zero_fill = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        let mut msg = format_error(program_name, None, b"missing file operand");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let mut rng = match ShredRng::open(random_source.as_deref(), sys) {
        Ok(r) => r,
        Err(errno) => {
            let label = random_source.as_deref().unwrap_or(b"getrandom");
            emit_stderr(sys, &format_error(program_name, Some(errno), &quote_shell_escape(label, locale)));
            return 1;
        }
    };

    let mut ok = true;
    for &file in &parsed.operands {
        let qname = quote_shell_escape(file, locale);
        if file == b"-" {
            if sys.stdout_is_append() {
                let mut msg = qname.clone();
                msg.extend_from_slice(b": cannot shred append-only file descriptor");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                ok = false;
                continue;
            }
            if !do_wipefd(
                1,
                &qname,
                &mut rng,
                n_iterations,
                size,
                exact,
                zero_fill,
                remove_mode,
                verbose,
                program_name,
                sys,
            ) {
                ok = false;
            }
        } else {
            let fd = match sys.open_shred_write(file, force) {
                Ok(fd) => fd,
                Err(errno) => {
                    if errno == 6 {
                        if let Ok(st) = sys.stat(file, true) {
                            if (st.mode & 0o170000) == 0o010000 {
                                let mut msg = qname.clone();
                                msg.extend_from_slice(b": invalid file type");
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                                ok = false;
                                continue;
                            }
                        }
                    }
                    let mut msg = qname.clone();
                    msg.extend_from_slice(b": failed to open for writing");
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    ok = false;
                    continue;
                }
            };
            let mut step_ok = do_wipefd(
                fd,
                &qname,
                &mut rng,
                n_iterations,
                size,
                exact,
                zero_fill,
                remove_mode,
                verbose,
                program_name,
                sys,
            );
            if let Err(errno) = sys.close_fd(fd) {
                let mut msg = qname.clone();
                msg.extend_from_slice(b": failed to close");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                step_ok = false;
            }
            if step_ok && remove_mode != RemoveMethod::None {
                step_ok = wipename(file, &qname, remove_mode, verbose, program_name, locale, sys);
            }
            ok = step_ok && ok;
        }
    }

    rng.close(sys);
    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::{do_wipefd, dosync, RemoveMethod, ShredRng};
    use alloc::vec;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{FileStat, Sys};

    #[test]
    fn shred_unknown_length_device_writes_and_does_not_retry_fdatasync_eio() {
        // F43: transient EIO from fdatasync must fail on single call without second fdatasync
        let mut sys_sync = MockSys::default();
        sys_sync.fdatasync_results = vec![Err(5), Ok(())];
        assert!(!dosync(3, b"dev", b"shred", &mut sys_sync));
        assert_eq!(sys_sync.fdatasync_calls, 1);

        // F42: unknown-length non-regular target (size == 0 / seek_end == 0) must still run passes
        let mut sys_dev = MockSys::default();
        sys_dev.stats.insert(
            b"dev".to_vec(),
            FileStat { mode: 0o060600, blksize: 512, size: 0, ..FileStat::default() },
        );
        sys_dev.write_max_bytes = Some(131_072);
        let fd = sys_dev.open_shred_write(b"dev", false).unwrap();
        let mut rng = ShredRng::open(None, &mut sys_dev).unwrap();
        assert!(do_wipefd(
            fd,
            b"dev",
            &mut rng,
            1,
            None,
            false,
            true,
            RemoveMethod::None,
            false,
            b"shred",
            &mut sys_dev,
        ));
        rng.close(&mut sys_dev);
        let _ = sys_dev.close_fd(fd);
        assert!(sys_dev.files.get(b"dev".as_slice()).unwrap().len() > 0);
    }
}
