// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_version};
use rustbox_core::expr_eval::{shred_periodic_bytes, shred_round_up};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::path::{base_name, dirname_bytes};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::randint::RandintState;
use rustbox_core::size::parse_unsigned_with_radix_and_suffix;
use rustbox_sys::primitives::{Entropy, Sys, Wipe};

use crate::common::{
    current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help, gnu_help, match_opt,
};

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
    gnu_help(
        program_name,
        concat!(
            " [OPTION]... FILE...\n",
            "Overwrite the specified FILE(s) repeatedly, in order to make it harder\n",
            "for even very expensive hardware probing to recover the data.\n\n",
            "If FILE is -, shred standard output.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -f, --force\n         change permissions to allow writing if necessary\n",
            "  -n, --iterations=N\n         overwrite N times instead of the default (3)\n",
            "      --random-source=FILE\n         get random bytes from FILE\n",
            "  -s, --size=N\n         shred this many bytes (suffixes like K, M, G accepted)\n",
            "  -u\n         deallocate and remove file after overwriting\n",
            "      --remove[=HOW]\n         like -u but give control on HOW to delete;  See below\n",
            "  -v, --verbose\n         show details of data and metadata operations performed\n",
            "  -x, --exact\n         do not round file sizes up to the next full block;\n",
            "         this is the default for non-regular files\n",
            "  -z, --zero\n         add a final overwrite with zeros to hide shredding\n",
        )
        .as_bytes(),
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
        "shred",
    )
}

fn emit_qmsg(sys: &mut Sys, prog: &[u8], errno: Option<i32>, qname: &[u8], suffix: &[u8]) {
    let mut msg = qname.to_vec();
    msg.extend_from_slice(suffix);
    emit_stderr(sys, &format_error(prog, errno, &msg));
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
        self.state.choose(choices as u64, |buf| fill_random(&self.source, buf, sys)).map(|v| v as usize)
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
    if buf.is_empty() {
        return;
    }
    let (b0, b1, b2) = shred_periodic_bytes(pat as u32);
    let trip = [b0, b1, b2];
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = trip[i % 3];
    }
    if (pat & 0x1000) != 0 {
        for s in (0..buf.len()).step_by(SECTOR_SIZE) {
            buf[s] ^= 0x80;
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
    let (mut p_idx, mut d_idx, mut n, mut randpasses) = (0usize, 0usize, num, 0usize);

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

fn dosync(fd: i32, qname: &[u8], program_name: &[u8], sys: &mut Sys) -> bool {
    let ign = |e: i32| matches!(e, 22 | 9 | 21);
    match sys.fsync_fd(fd, true) {
        Ok(()) => return true,
        Err(err) if !ign(err) => {
            emit_qmsg(sys, program_name, Some(err), qname, b": fdatasync failed");
            return false;
        }
        Err(_) => {}
    }
    if let Err(err) = sys.fsync_fd(fd, false) {
        if !ign(err) {
            emit_qmsg(sys, program_name, Some(err), qname, b": fsync failed");
        } else {
            emit_stderr(sys, &format_error(program_name, Some(err), b"cannot synchronize output"));
        }
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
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
    let output_size = if periodic_pattern(pat) { PERIODIC_OUTPUT_SIZE } else { NONPERIODIC_OUTPUT_SIZE };
    let mut pbuf = vec![0u8; output_size];
    if sys.lseek_set(fd, 0) != Ok(0) {
        emit_qmsg(sys, program_name, Some(22), qname, b": cannot rewind");
        return -1;
    }
    let pass_name = if pat >= 0 {
        fillpattern(pat, &mut pbuf);
        format!("{:02x}{:02x}{:02x}", pbuf[0], pbuf[1], pbuf[2])
    } else {
        alloc::string::String::from("random")
    };
    if n_verbose > 0 {
        emit_qmsg(sys, program_name, None, qname, format!(": pass {k}/{n_verbose} ({pass_name})...").as_bytes());
    }

    let mut offset = 0u64;
    while offset < size {
        let lim = (size - offset).min(output_size as u64) as usize;
        if pat < 0 && let Err(errno) = rng.read_bytes(&mut pbuf[..lim], sys) {
            emit_qmsg(sys, program_name, (errno != 0).then_some(errno), qname, b": random source failed");
            return -1;
        }
        if let Err(errno) = sys.write_fd(fd, &pbuf[..lim]) {
            emit_qmsg(sys, program_name, Some(errno), qname, format!(": error writing at offset {offset}").as_bytes());
            return -1;
        }
        offset += lim as u64;
    }
    if dosync(fd, qname, program_name, sys) { 0 } else { -1 }
}

fn incname(buf: &mut [u8]) -> bool {
    for slot in buf.iter_mut().rev() {
        if let Some(pos) = NAMESET.iter().position(|&c| c == *slot) {
            if pos + 1 < NAMESET.len() {
                *slot = NAMESET[pos + 1];
                return true;
            }
            *slot = NAMESET[0];
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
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
    let qdir = quote_shell_escape(dir, locale);
    if verbose {
        emit_qmsg(sys, program_name, None, qoldname, b": removing");
    }
    let (mut ok, mut first) = (true, true);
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
                        if remove_mode == RemoveMethod::WipeSync && let Err(e) = target.sync_parent(sys) {
                            emit_stderr(sys, &format_error(program_name, Some(e), &qdir));
                            ok = false;
                        }
                        if verbose {
                            emit_qmsg(sys, program_name, None, if first { qoldname } else { &cur }, &[b": renamed to ", candidate.as_slice()].concat());
                            first = false;
                        }
                        cur = candidate;
                        break;
                    }
                    Err(17) if incname(&mut new_base) => {}
                    _ => break,
                }
            }
            len -= 1;
        }
    }

    if let Err(errno) = target.unlink() {
        emit_qmsg(sys, program_name, Some(errno), qoldname, b": failed to remove");
        ok = false;
    } else if verbose {
        emit_qmsg(sys, program_name, None, qoldname, b": removed");
    }
    if remove_mode == RemoveMethod::WipeSync && let Err(e) = target.sync_parent(sys) {
        emit_stderr(sys, &format_error(program_name, Some(e), &qdir));
        ok = false;
    }
    ok
}

#[allow(clippy::too_many_arguments)]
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
            emit_qmsg(sys, program_name, Some(errno), qname, b": fstat failed");
            return false;
        }
    };
    if (st.st_mode & 0o170000) != 0o100000 {
        emit_qmsg(sys, program_name, None, qname, b": invalid file type");
        return false;
    }
    let Ok(original) = u64::try_from(st.st_size) else { return false };
    let blksize = st.st_blksize.max(512) as u64;
    let size = opt_size.unwrap_or_else(|| if exact { original } else { shred_round_up(original, blksize) });
    let partial = (original > 0 && original < blksize.min(size)).then_some(original);

    const PASS_CHUNK: usize = 65536;
    let n_verbose_total = if verbose { n_iterations.saturating_add(usize::from(zero_fill)) } else { 0 };
    let pregen = if n_iterations <= PASS_CHUNK {
        match genpattern(n_iterations, rng, sys) {
            Ok(p) => Some(p),
            Err(errno) => {
                emit_qmsg(sys, program_name, (errno != 0).then_some(errno), qname, b": random source failed");
                return false;
            }
        }
    } else {
        None
    };

    for (pass_size, pn) in partial.map(|n| (n, 0)).into_iter().chain(core::iter::once((size, n_verbose_total))) {
        if pass_size == 0 {
            continue;
        }
        if let Some(ref passarray) = pregen {
            for (j, &pat) in passarray.iter().enumerate() {
                if dopass(fd, qname, pass_size, pat, rng, program_name, j + 1, pn, sys) != 0 {
                    return false;
                }
            }
        } else {
            let mut done = 0usize;
            while done < n_iterations {
                let batch = (n_iterations - done).min(PASS_CHUNK);
                let passarray = match genpattern(batch, rng, sys) {
                    Ok(p) => p,
                    Err(errno) => {
                        emit_qmsg(sys, program_name, (errno != 0).then_some(errno), qname, b": random source failed");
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
        }
        if zero_fill && dopass(fd, qname, pass_size, 0, rng, program_name, n_iterations + 1, pn, sys) != 0 {
            return false;
        }
    }
    if remove_mode != RemoveMethod::None && let Err(errno) = sys.ftruncate_fd(fd, 0) {
        emit_qmsg(sys, program_name, Some(errno), qname, b": error truncating");
        return false;
    }
    true
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(program_name, args, &SPECS, GetoptMode::Permute, locale, 1, sys);

    let (mut force, mut verbose, mut exact, mut zero_fill) = (false, false, false, false);
    let mut n_iterations = DEFAULT_PASSES;
    let mut random_source: Option<Vec<u8>> = None;
    let mut size: Option<u64> = None;
    let mut remove_mode = RemoveMethod::None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => return emit_stdout_exit(sys, program_name, &help_text(program_name), 1),
            OptEvent::Version => return emit_stdout_exit(sys, program_name, &format_version("shred", &["Colin Plumb"]), 1),
            OptEvent::Option { val, arg } => match val {
                x if x == b'f' as i32 => force = true,
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(v) = core::str::from_utf8(raw).ok().and_then(|s| s.parse::<usize>().ok()) else {
                        let mut msg = quote_locale(raw, locale);
                        msg.extend_from_slice(b": invalid number of passes");
                        return emit_err(sys, program_name, None, &msg);
                    };
                    n_iterations = v;
                }
                RANDOM_SOURCE_VAL => {
                    let raw = arg.unwrap_or_default();
                    if random_source.as_ref().is_some_and(|prev| prev.as_slice() != raw) {
                        return emit_err(sys, program_name, None, b"multiple random sources specified");
                    }
                    random_source = Some(raw.to_vec());
                }
                x if x == b'u' as i32 => {
                    remove_mode = match arg {
                        None => RemoveMethod::WipeSync,
                        Some(raw) => match match_opt(raw, b"--remove", &REMOVE_ENTRIES, program_name, locale, sys) {
                            Ok(m) => m,
                            Err(rc) => return rc,
                        },
                    };
                }
                x if x == b's' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_unsigned_with_radix_and_suffix(raw, 0, b"cbBkKMGTPEZYRQ", true, false) {
                        Ok(v) if v <= (i64::MAX as u128) => size = Some(v as u64),
                        _ => {
                            let mut msg = Vec::from(&b"invalid file size: "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            return emit_err(sys, program_name, None, &msg);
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
        return err_try_help(sys, program_name, b"missing file operand");
    }
    let source = match Entropy::open(random_source.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };
    let mut rng = ShredRng { source, state: RandintState::default() };
    let targets = match Wipe::prepare(&parsed.operands, force, remove_mode != RemoveMethod::None, remove_mode == RemoveMethod::WipeSync) {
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
        let mut passed = do_wipefd(target.fd(), &q, &mut rng, n_iterations, size, exact, zero_fill, remove_mode, verbose, program_name, sys);
        if let Err(e) = target.finish_data() {
            emit_stderr(sys, &format_error(program_name, Some(e), &q));
            passed = false;
        }
        if passed && file != b"-" && remove_mode != RemoveMethod::None {
            passed = wipename(&mut target, file, &q, remove_mode, verbose, program_name, locale, sys);
        }
        ok &= passed;
    }
    i32::from(!ok)
}
