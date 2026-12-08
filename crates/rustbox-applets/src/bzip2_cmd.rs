// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `bzip2`, `bunzip2`, and `bzcat` applets.

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::bzip2::{bzip2_compress, bzip2_decompress_with_budget};
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin, read_input_or_stdin, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum BzMode {
    Compress,
    Decompress,
    Test,
}

const BZIP2_HELP: &[u8] = b"Usage: bzip2 [flags and input files in any order]\n\
\n\
  -h --help           print this message\n\
  -d --decompress     force decompression\n\
  -z --compress       force compression\n\
  -k --keep           keep (don't delete) input files\n\
  -f --force          overwrite existing output files\n\
  -t --test           test compressed file integrity\n\
  -c --stdout         output to standard out\n\
  -q --quiet          suppress noncritical error messages\n\
  -v --verbose        be verbose (a 2nd -v gives more)\n\
  -s --small          use less memory\n\
  -1 .. -9            set block size to 100k .. 900k\n\
     --fast           alias for -1\n\
     --best           alias for -9\n\
  -L --license        display software version & license\n\
  -V --version        display software version & license\n";

const BZIP2_VERSION: &[u8] = b"bzip2 (rustbox) 1.0.8\n\
Copyright (C) 2026 Rustbox contributors\n\
License GPLv3+: GNU GPL version 3 or later.\n";

fn write_output_file(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    force: bool,
) -> Result<(), i32> {
    if force {
        let _ = sys.unlink(path);
    } else if sys.lstat_kind(path).is_ok() {
        return Err(17); // EEXIST
    }
    let fd = sys.open_create_mode(path, 0o644, true, !force)?;
    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                return Err(5); // EIO
            }
            Ok(n) => off += n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    sys.close_fd(fd)
}

fn decompress_output_name(src: &[u8]) -> (Vec<u8>, bool) {
    if let Some(stem) = src.strip_suffix(b".bz2") {
        return (stem.to_vec(), false);
    }
    if let Some(stem) = src.strip_suffix(b".bz") {
        return (stem.to_vec(), false);
    }
    if let Some(stem) = src.strip_suffix(b".tbz2") {
        let mut out = stem.to_vec();
        out.extend_from_slice(b".tar");
        return (out, false);
    }
    if let Some(stem) = src.strip_suffix(b".tbz") {
        let mut out = stem.to_vec();
        out.extend_from_slice(b".tar");
        return (out, false);
    }
    if let Some(stem) = src.strip_suffix(b".tz2") {
        let mut out = stem.to_vec();
        out.extend_from_slice(b".tar");
        return (out, false);
    }
    let mut out = src.to_vec();
    out.extend_from_slice(b".out");
    (out, true)
}

fn run_impl(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    default_mode: BzMode,
    default_stdout: bool,
) -> i32 {
    let mut mode = default_mode;
    let mut to_stdout = default_stdout;
    let mut keep = false;
    let mut force = false;
    let mut quiet = false;
    let mut verbose = 0u8;
    let mut level: u8 = 9;
    let mut files: Vec<&[u8]> = Vec::new();
    let mut end_opts = false;

    for &arg in args {
        if end_opts || arg == b"-" || !arg.starts_with(b"-") || arg.len() == 1 {
            files.push(arg);
            continue;
        }
        if arg == b"--" {
            end_opts = true;
            continue;
        }
        if arg.starts_with(b"--") {
            match arg {
                b"--help" => return write_stdout_checked(sys, program_name, BZIP2_HELP, 1).err().unwrap_or(0),
                b"--version" | b"--license" => {
                    return write_stdout_checked(sys, program_name, BZIP2_VERSION, 1)
                        .err()
                        .unwrap_or(0);
                }
                b"--decompress" => mode = BzMode::Decompress,
                b"--compress" => mode = BzMode::Compress,
                b"--test" => mode = BzMode::Test,
                b"--stdout" => to_stdout = true,
                b"--keep" => keep = true,
                b"--force" => force = true,
                b"--quiet" => quiet = true,
                b"--verbose" => verbose = verbose.saturating_add(1),
                b"--small" | b"--exponential" => {}
                b"--fast" => level = 1,
                b"--best" => level = 9,
                b"--repetitive-fast" | b"--repetitive-best" => {}
                _ => {
                    let msg = format!(
                        "{}: Unrecognized option '{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        String::from_utf8_lossy(arg)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
            continue;
        }
        for &ch in &arg[1..] {
            match ch {
                b'h' => return write_stdout_checked(sys, program_name, BZIP2_HELP, 1).err().unwrap_or(0),
                b'L' | b'V' => {
                    return write_stdout_checked(sys, program_name, BZIP2_VERSION, 1)
                        .err()
                        .unwrap_or(0);
                }
                b'd' => mode = BzMode::Decompress,
                b'z' => mode = BzMode::Compress,
                b't' => mode = BzMode::Test,
                b'c' => to_stdout = true,
                b'k' => keep = true,
                b'f' => force = true,
                b'q' => quiet = true,
                b'v' => verbose = verbose.saturating_add(1),
                b's' => {}
                b'1'..=b'9' => level = ch - b'0',
                _ => {
                    let msg = format!(
                        "{}: Unrecognized option '-{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        ch as char
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        }
    }

    if files.is_empty() {
        files.push(b"-");
    }

    let mut rc = 0i32;
    for path in files {
        let is_stdin = path == b"-";
        let raw = match read_input_or_stdin(path, sys) {
            Ok(data) => data,
            Err(errno) => {
                if !quiet {
                    emit_stderr(sys, &format_error(program_name, Some(errno), path));
                }
                rc = 1;
                continue;
            }
        };

        let (result_bytes, out_name) = match mode {
            BzMode::Compress => {
                let comp = bzip2_compress(&raw, level);
                let mut out_path = path.to_vec();
                out_path.extend_from_slice(b".bz2");
                (comp, Some(out_path))
            }
            BzMode::Decompress => {
                let mut budget = crate::security_gate::resource_budget_for_env(b"bzip2", sys);
                let dec = match bzip2_decompress_with_budget(&raw, &mut budget) {
                    Ok(v) => v,
                    Err(err_detail) => {
                        if !quiet {
                            let label = if is_stdin { b"(stdin)".as_slice() } else { path };
                            let msg = format!(
                                "{}: {}: {}\n",
                                String::from_utf8_lossy(short_program_name(program_name)),
                                String::from_utf8_lossy(label),
                                err_detail
                            );
                            emit_stderr(sys, msg.as_bytes());
                        }
                        rc = 2;
                        continue;
                    }
                };
                if is_stdin || to_stdout {
                    (dec, None)
                } else {
                    let (out_path, unknown_ext) = decompress_output_name(path);
                    if unknown_ext && !quiet {
                        let msg = format!(
                            "{}: Can't guess original name for {} -- using {}\n",
                            String::from_utf8_lossy(short_program_name(program_name)),
                            String::from_utf8_lossy(path),
                            String::from_utf8_lossy(&out_path)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    (dec, Some(out_path))
                }
            }
            BzMode::Test => {
                let mut budget = crate::security_gate::resource_budget_for_env(b"bzip2", sys);
                if let Err(err_detail) = bzip2_decompress_with_budget(&raw, &mut budget) {
                    if !quiet {
                        let label = if is_stdin { b"(stdin)".as_slice() } else { path };
                        let msg = format!(
                            "{}: {}: {}\n",
                            String::from_utf8_lossy(short_program_name(program_name)),
                            String::from_utf8_lossy(label),
                            err_detail
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    rc = 2;
                } else if verbose > 0 && !quiet {
                    let label = if is_stdin { b"(stdin)".as_slice() } else { path };
                    let msg = format!("  {}: ok\n", String::from_utf8_lossy(label));
                    emit_stderr(sys, msg.as_bytes());
                }
                continue;
            }
        };

        if is_stdin || to_stdout {
            if let Err(err_rc) = write_stdout_checked(sys, program_name, &result_bytes, 1) {
                return err_rc;
            }
            continue;
        }

        let Some(dst) = out_name else {
            continue;
        };
        let src_stat = sys.stat(path, false).ok();
        if let Err(errno) = write_output_file(sys, &dst, &result_bytes, force) {
            if !quiet {
                emit_stderr(sys, &format_error(program_name, Some(errno), &dst));
            }
            rc = 1;
            continue;
        }
        if let Some(st) = src_stat {
            let is_sym = (st.mode & 0o170000) == 0o120000;
            if !is_sym {
                let _ = sys.chmod_path(&dst, st.mode & 0o777);
            }
            let _ = sys.utimensat_path(
                None,
                Some(&dst),
                Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
                true,
            );
        }
        if verbose > 0 && !quiet {
            let msg = format!(
                "  {} -> {}\n",
                String::from_utf8_lossy(path),
                String::from_utf8_lossy(&dst)
            );
            emit_stderr(sys, msg.as_bytes());
        }
        if !keep {
            let _ = sys.unlink(path);
        }
    }

    // Consume trailing stdin when invoked solely via `-h`/`-V`? Already exited early above.
    let _ = read_all_stdin;
    rc
}

use alloc::string::String;

pub fn run_bzip2(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let base = short_program_name(program_name);
    if base == b"bunzip2" {
        run_impl(program_name, args, sys, BzMode::Decompress, false)
    } else if base == b"bzcat" {
        run_impl(program_name, args, sys, BzMode::Decompress, true)
    } else {
        run_impl(program_name, args, sys, BzMode::Compress, false)
    }
}

pub fn run_bunzip2(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_impl(program_name, args, sys, BzMode::Decompress, false)
}

pub fn run_bzcat(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_impl(program_name, args, sys, BzMode::Decompress, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn bzip2_bunzip2_bzcat_roundtrip_and_files() {
        let mut sys = MockSys::default();
        sys.stdin = b"hello bzip2 world\n".repeat(40);
        assert_eq!(run_bzip2(b"bzip2", &[b"-c", b"-1"], &mut sys), 0);
        let compressed = sys.stdout.clone();
        assert!(compressed.starts_with(b"BZh1"));

        let mut dec = MockSys::default();
        dec.stdin = compressed.clone();
        assert_eq!(run_bzcat(b"bzcat", &[], &mut dec), 0);
        assert_eq!(dec.stdout, sys.stdin);

        let mut fs = MockSys::default();
        fs.files.insert(b"/tmp/sample.txt".to_vec(), b"rustbox tar-bz2".to_vec());
        assert_eq!(run_bzip2(b"bzip2", &[b"/tmp/sample.txt"], &mut fs), 0);
        assert!(!fs.files.contains_key(b"/tmp/sample.txt".as_slice()));
        assert!(fs.files.contains_key(b"/tmp/sample.txt.bz2".as_slice()));
        assert_eq!(run_bunzip2(b"bunzip2", &[b"-t", b"/tmp/sample.txt.bz2"], &mut fs), 0);
        assert_eq!(run_bunzip2(b"bunzip2", &[b"/tmp/sample.txt.bz2"], &mut fs), 0);
        assert_eq!(fs.files.get(b"/tmp/sample.txt".as_slice()).unwrap(), b"rustbox tar-bz2");
    }
}
