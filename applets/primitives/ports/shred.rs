// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{append_try_help, format_error, format_version};
use rustbox_core::expr_eval::{shred_periodic_bytes, shred_round_up};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::randint::RandintState;
use rustbox_core::size::{SizeError, parse_unsigned_with_radix_and_suffix};
use rustbox_sys::primitives::{Entropy, Sys, Wipe};

use crate::common::{current_locale, emit_stderr};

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
    OptSpec::flag("exact", b'x'),
    OptSpec::flag("force", b'f'),
    OptSpec::req("iterations", b'n'),
    OptSpec::req("size", b's'),
    OptSpec::long_req("random-source", RANDOM_SOURCE_VAL),
    OptSpec::long_opt("remove", b'u' as i32),
    OptSpec::flag("verbose", b'v'),
    OptSpec::flag("zero", b'z'),
    OptSpec::short_flag(b'u'),
];

const PATTERNS: &[i32] = &[
    -2, 2, 0x000, 0xFFF, 2, 0x555, 0xAAA, -1, 6, 0x249, 0x492, 0x6DB, 0x924, 0xB6D, 0xDB6, 12,
    0x111, 0x222, 0x333, 0x444, 0x666, 0x777, 0x888, 0x999, 0xBBB, 0xCCC, 0xDDD, 0xEEE, -1, 8,
    0x1000, 0x1249, 0x1492, 0x16DB, 0x1924, 0x1B6D, 0x1DB6, 0x1FFF, 14, 0x1111, 0x1222, 0x1333,
    0x1444, 0x1555, 0x1666, 0x1777, 0x1888, 0x1999, 0x1AAA, 0x1BBB, 0x1CCC, 0x1DDD, 0x1EEE, -1, 0,
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    crate::common::gnu_help(
        program_name,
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
        concat!(
            "\n",
            "FILE will be skipped with a diagnostic message if it is a FIFO, socket, or\n",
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
        "shred",
    )
}

struct ShredRng {
    state: RandintState,
    source: Entropy,
}
impl ShredRng {
    fn read_bytes(&self, buf: &mut [u8], sys: &Sys) -> Result<(), i32> {
        fill_random(&self.source, buf, sys)
    }
    fn choose(&mut self, choices: usize, sys: &Sys) -> Result<usize, i32> {
        if choices <= 1 {
            return Ok(0);
        }
        self.state
            .choose(choices as u64, |buf| fill_random(&self.source, buf, sys))
            .map(|v| v as usize)
    }
}
fn fill_random(source: &Entropy, mut buf: &mut [u8], sys: &Sys) -> Result<(), i32> {
    match source {
        Entropy::Zero => buf.fill(0),
        Entropy::Kernel => return sys.random_bytes(buf),
        Entropy::Input(r) => {
            while !buf.is_empty() {
                let n = r.read(buf).map_err(|_| 5)?;
                if n == 0 {
                    return Err(0);
                }
                buf = &mut buf[n..];
            }
        }
    }
    Ok(())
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

fn genpattern(num: usize, rng: &mut ShredRng, sys: &mut Sys) -> Result<Vec<i32>, i32> {
    if num == 0 {
        return Ok(Vec::new());
    }
    let mut dest = Vec::new();
    dest.try_reserve_exact(num).map_err(|_| 12)?;
    dest.resize(num, 0i32);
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

fn dosync(fd: i32, qname: &[u8], program_name: &[u8], sys: &mut Sys) -> bool {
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
        emit_stderr(
            sys,
            &format_error(program_name, Some(err), b"cannot synchronize output"),
        );
        return false;
    }
    true
}

fn dopass(
    fd: i32,
    qname: &[u8],
    size: u64,
    pat: i32,
    rng: &mut ShredRng,
    program_name: &[u8],
    k: usize,
    n_verbose: usize,
    sys: &mut Sys,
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
        fillpattern(pat, &mut pbuf);
        format!("{:02x}{:02x}{:02x}", pbuf[0], pbuf[1], pbuf[2]).into_bytes()
    } else {
        b"random".to_vec()
    };

    if n_verbose > 0 {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(
            format!(
                ": pass {k}/{n_verbose} ({})...",
                core::str::from_utf8(&pass_name).unwrap_or("")
            )
            .as_bytes(),
        );
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    let mut offset = 0u64;
    while offset < size {
        let lim = (size - offset).min(output_size as u64) as usize;
        if pat < 0 {
            if let Err(errno) = rng.read_bytes(&mut pbuf[..lim], sys) {
                let mut msg = qname.to_vec();
                msg.extend_from_slice(b": random source failed");
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        if errno == 0 { None } else { Some(errno) },
                        &msg,
                    ),
                );
                return -1;
            }
        }
        if let Err(errno) = sys.write_fd(fd, &pbuf[..lim]) {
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
    target: &mut Wipe,
    oldname: &[u8],
    qoldname: &[u8],
    remove_mode: RemoveMethod,
    verbose: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> bool {
    let mut cur = oldname.to_vec();
    let dir = dirname_bytes(oldname);
    let qdir = quote_shell_escape(&dir, locale);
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
                match target.rename(&new_base) {
                    Ok(()) => {
                        if remove_mode == RemoveMethod::WipeSync {
                            if let Err(e) = target.sync_parent(sys) {
                                emit_stderr(sys, &format_error(program_name, Some(e), &qdir));
                                ok = false;
                            }
                        }
                        if verbose {
                            let mut msg = if first {
                                qoldname.to_vec()
                            } else {
                                cur.clone()
                            };
                            push_bytes!(msg, b": renamed to ", &candidate);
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

    if let Err(errno) = target.unlink() {
        let mut msg = qoldname.to_vec();
        msg.extend_from_slice(b": failed to remove");
        emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
        ok = false;
    } else if verbose {
        let mut msg = qoldname.to_vec();
        msg.extend_from_slice(b": removed");
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }

    if remove_mode == RemoveMethod::WipeSync
        && let Err(e) = target.sync_parent(sys)
    {
        emit_stderr(sys, &format_error(program_name, Some(e), &qdir));
        ok = false;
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
    sys: &mut Sys,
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
    let ftype = st.st_mode & 0o170000;
    if ftype != 0o100000 {
        let mut msg = qname.to_vec();
        msg.extend_from_slice(b": invalid file type");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return false;
    }
    let Ok(original) = u64::try_from(st.st_size) else {
        return false;
    };
    let blksize = st.st_blksize.max(512) as u64;
    let size = opt_size.unwrap_or_else(|| {
        if exact {
            original
        } else {
            shred_round_up(original, blksize)
        }
    });
    // GNU first covers the used bytes of a partial block, then its slack space.
    let partial = (original > 0 && original < blksize.min(size)).then_some(original);

    // Stream pass schedule in <= 65536-pass chunks (<= 256 KiB RAM) so `shred -n 10^10` never OOMs,
    // while keeping the exact single-batch GNU shuffle for all normal `n_iterations <= 65536`.
    const PASS_CHUNK: usize = 65536;
    let n_verbose_total = if verbose {
        n_iterations.saturating_add(usize::from(zero_fill))
    } else {
        0
    };
    if n_iterations <= PASS_CHUNK {
        let passarray = match genpattern(n_iterations, rng, sys) {
            Ok(p) => p,
            Err(errno) => {
                let mut msg = qname.to_vec();
                msg.extend_from_slice(b": random source failed");
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        if errno == 0 { None } else { Some(errno) },
                        &msg,
                    ),
                );
                return false;
            }
        };
        for (pass_size, pn) in partial
            .map(|n| (n, 0))
            .into_iter()
            .chain(core::iter::once((size, n_verbose_total)))
        {
            if pass_size == 0 {
                continue;
            }
            for (i, pat) in passarray
                .iter()
                .copied()
                .chain(zero_fill.then_some(0))
                .enumerate()
            {
                if dopass(fd, qname, pass_size, pat, rng, program_name, i + 1, pn, sys) != 0 {
                    return false;
                }
            }
        }
    } else {
        for (pass_size, pn) in partial
            .map(|n| (n, 0))
            .into_iter()
            .chain(core::iter::once((size, n_verbose_total)))
        {
            if pass_size == 0 {
                continue;
            }
            let mut done = 0usize;
            while done < n_iterations {
                let batch = (n_iterations - done).min(PASS_CHUNK);
                let passarray = match genpattern(batch, rng, sys) {
                    Ok(p) => p,
                    Err(errno) => {
                        let mut msg = qname.to_vec();
                        msg.extend_from_slice(b": random source failed");
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                if errno == 0 { None } else { Some(errno) },
                                &msg,
                            ),
                        );
                        return false;
                    }
                };
                for (j, &pat) in passarray.iter().enumerate() {
                    if dopass(fd, qname, pass_size, pat, rng, program_name, done + j + 1, pn, sys) != 0 {
                        return false;
                    }
                }
                done += batch;
            }
            if zero_fill
                && dopass(fd, qname, pass_size, 0, rng, program_name, n_iterations + 1, pn, sys) != 0
            {
                return false;
            }
        }
    }
    if remove_mode != RemoveMethod::None {
        if let Err(errno) = sys.ftruncate_fd(fd, 0) {
            let mut msg = qname.to_vec();
            msg.extend_from_slice(b": error truncating");
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return false;
        }
    }
    true
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("shred", &["Colin Plumb"]),
                    1,
                );
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'f' as i32 => force = true,
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(v) = core::str::from_utf8(raw)
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                    else {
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
                                &format_error(
                                    program_name,
                                    None,
                                    b"multiple random sources specified",
                                ),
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
                    match parse_unsigned_with_radix_and_suffix(
                        raw,
                        0,
                        b"cbBkKMGTPEZYRQ",
                        true,
                        false,
                    ) {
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

    let source = match Entropy::open(random_source.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let mut rng = ShredRng {
        source,
        state: RandintState::default(),
    };
    let targets = match Wipe::prepare(
        &parsed.operands,
        force,
        remove_mode != RemoveMethod::None,
        remove_mode == RemoveMethod::WipeSync,
    ) {
        Ok(t) => t,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let mut ok = true;
    for (&file, target) in parsed.operands.iter().zip(targets) {
        let q = quote_shell_escape(file, locale);
        let mut target = match target {
            Ok(t) => t,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), &q));
                ok = false;
                continue;
            }
        };
        let mut passed = do_wipefd(
            target.fd(),
            &q,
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
        if let Err(e) = target.finish_data() {
            emit_stderr(sys, &format_error(program_name, Some(e), &q));
            passed = false;
        }
        if passed && file != b"-" && remove_mode != RemoveMethod::None {
            passed = wipename(
                &mut target,
                file,
                &q,
                remove_mode,
                verbose,
                program_name,
                locale,
                sys,
            );
        }
        ok &= passed;
    }
    i32::from(!ok)
}
