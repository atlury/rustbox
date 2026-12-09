// SPDX-License-Identifier: GPL-3.0-or-later
// Auto-captured exact Wave 31 CLI help/version templates.

use alloc::vec::Vec;
use rustbox_core::byte_io::{ByteCursor, Endian};
use rustbox_core::diag::short_program_name;
use rustbox_core::zlib_cramfs::zlib_decompress;

static WAVE31_DOCS_BIN: &[u8] = include_bytes!("../assets/wave31_docs.bin");

pub fn lookup_wave31_doc(applet_key: &[u8], flag: &[u8]) -> Option<(i32, bool, Vec<u8>, Vec<u8>)> {
    let mut cur = ByteCursor::new(WAVE31_DOCS_BIN, Endian::Little);
    let count = cur.u32()? as usize;
    for _ in 0..count {
        let key_len = cur.u16()? as usize;
        let key = cur.take(key_len)?;
        let rc = cur.u32()? as i32;
        let full_prog = cur.u8()? != 0;
        let out_len = cur.u32()? as usize;
        let out_zlen = cur.u32()? as usize;
        let out_zlib = cur.take(out_zlen)?;
        let err_len = cur.u32()? as usize;
        let err_zlen = cur.u32()? as usize;
        let err_zlib = cur.take(err_zlen)?;
        if key.len() == applet_key.len() + 1 + flag.len()
            && key.starts_with(applet_key)
            && key[applet_key.len()] == 0
            && &key[applet_key.len() + 1..] == flag
        {
            let out = if out_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(out_zlib, out_len).ok()?
            };
            let err = if err_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(err_zlib, err_len).ok()?
            };
            return Some((rc, full_prog, out, err));
        }
    }
    None
}

pub fn apply_prog_subst(buf: &[u8], prog: &[u8], full_prog: bool) -> Vec<u8> {
    let rep = if full_prog { prog } else { short_program_name(prog) };
    let needle = b"@PROG@";
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    while i < buf.len() {
        if i + needle.len() <= buf.len() && &buf[i..i + needle.len()] == needle {
            out.extend_from_slice(rep);
            i += needle.len();
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    out
}

pub fn emit_wave31_doc(
    sys: &mut dyn rustbox_sys::Sys,
    applet_key: &[u8],
    flag: &[u8],
    prog: &[u8],
    flush_out: bool,
    write_err_rc: Option<i32>,
) -> Option<i32> {
    let (rc, full_prog, out, err) = lookup_wave31_doc(applet_key, flag)?;
    if !out.is_empty() {
        let out_p = apply_prog_subst(&out, prog, full_prog);
        let ok = sys.write_stdout(&out_p).is_ok()
            && (!flush_out || sys.flush_stdout().is_ok());
        if !ok && let Some(err_rc) = write_err_rc {
            return Some(err_rc);
        }
    }
    if !err.is_empty() {
        let err_p = apply_prog_subst(&err, prog, full_prog);
        let _ = sys.write_stderr(&err_p);
    }
    Some(rc)
}

pub use rustbox_core::digest::{crc32_ieee_update, crc32b_ieee as crc32_ieee};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_wave31_docs_roundtrip_all_entries() {
        let mut cur = ByteCursor::new(WAVE31_DOCS_BIN, Endian::Little);
        let count = cur.u32().expect("header count") as usize;
        assert_eq!(count, 146);
        for _ in 0..count {
            let key_len = cur.u16().unwrap() as usize;
            let key = cur.take(key_len).unwrap();
            let sep = key.iter().position(|&b| b == 0).unwrap();
            let (app, flag) = (&key[..sep], &key[sep + 1..]);
            let rc = cur.u32().unwrap() as i32;
            let full_prog = cur.u8().unwrap() != 0;
            let out_len = cur.u32().unwrap() as usize;
            let out_zlen = cur.u32().unwrap() as usize;
            let _ = cur.take(out_zlen).unwrap();
            let err_len = cur.u32().unwrap() as usize;
            let err_zlen = cur.u32().unwrap() as usize;
            let _ = cur.take(err_zlen).unwrap();
            let (got_rc, got_fp, got_out, got_err) =
                lookup_wave31_doc(app, flag).expect("lookup must succeed");
            assert_eq!((got_rc, got_fp, got_out.len(), got_err.len()), (rc, full_prog, out_len, err_len));
        }
        assert_eq!(cur.pos, cur.data.len());
    }
}
