// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::{terminfo_magic, terminfo_pad_bytes};
use rustbox_core::diag::append_strerror;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::wave27_catalog::{
    BOOL_CAPS, NCURSESW6_CONFIG_HELP, NCURSESW6_CONFIG_VERSION, NUM_CAPS, STR_CAPS,
};

const NCURSES_VER_BANNER: &[u8] = b"ncurses 6.6.20251230\n";

struct TermInfo {
    names: Vec<u8>,
    bools: Vec<u8>,
    nums: Vec<Option<i32>>,
    strs: Vec<Option<Vec<u8>>>,
    ext_strs: Vec<(Vec<u8>, Vec<u8>)>,
}

fn read_le_u16(data: &[u8], off: usize) -> Option<u16> {
    if off + 2 > data.len() {
        return None;
    }
    Some(u16::from_le_bytes([data[off], data[off + 1]]))
}

fn read_le_i16(data: &[u8], off: usize) -> Option<i16> {
    if off + 2 > data.len() {
        return None;
    }
    Some(i16::from_le_bytes([data[off], data[off + 1]]))
}

fn read_le_i32(data: &[u8], off: usize) -> Option<i32> {
    if off + 4 > data.len() {
        return None;
    }
    Some(i32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn nul_slice(tbl: &[u8], off: usize) -> Option<&[u8]> {
    if off >= tbl.len() {
        return None;
    }
    let rel_end = tbl[off..].iter().position(|&b| b == 0)?;
    Some(&tbl[off..off + rel_end])
}

fn parse_terminfo_binary(data: &[u8]) -> Option<TermInfo> {
    if data.len() < 12 {
        return None;
    }
    let magic = read_le_u16(data, 0)?;
    if magic != 0x011A && magic != 0x021E {
        return None;
    }
    let num_width = if magic == 0x021E { 4usize } else { 2usize };
    let nsz = read_le_u16(data, 2)? as usize;
    let bcnt = read_le_u16(data, 4)? as usize;
    let ncnt = read_le_u16(data, 6)? as usize;
    let scnt = read_le_u16(data, 8)? as usize;
    let stsz = read_le_u16(data, 10)? as usize;

    let names_start = 12usize;
    let bools_start = names_start.checked_add(nsz)?;
    let pad_start = bools_start.checked_add(bcnt)?;
    if pad_start > data.len() {
        return None;
    }
    let names = data[names_start..bools_start]
        .strip_suffix(b"\0")
        .unwrap_or(&data[names_start..bools_start])
        .to_vec();
    let bools = data[bools_start..pad_start].to_vec();

    let mut off = pad_start + terminfo_pad_bytes(nsz as u32, bcnt as u32) as usize;
    let mut nums = Vec::with_capacity(ncnt);
    for _ in 0..ncnt {
        let val = if num_width == 4 {
            let v = read_le_i32(data, off)?;
            if v < 0 { None } else { Some(v) }
        } else {
            let v = read_le_i16(data, off)?;
            if v < 0 { None } else { Some(v as i32) }
        };
        nums.push(val);
        off += num_width;
    }
    let strs_off = off;
    let tbl_off = strs_off.checked_add(scnt * 2)?;
    let tbl_end = tbl_off.checked_add(stsz)?;
    if tbl_end > data.len() {
        return None;
    }
    let tbl = &data[tbl_off..tbl_end];
    let mut strs = Vec::with_capacity(scnt);
    for idx in 0..scnt {
        let so = read_le_i16(data, strs_off + idx * 2)?;
        if so < 0 {
            strs.push(None);
        } else {
            let sl = nul_slice(tbl, so as usize)?;
            strs.push(Some(sl.to_vec()));
        }
    }

    let mut ext_strs = Vec::new();
    let ext_off = if (tbl_end & 1) == 1 { tbl_end + 1 } else { tbl_end };
    if ext_off + 10 <= data.len() {
        if let (Some(eb), Some(en), Some(es), Some(_e_scnt), Some(e_stsz)) = (
            read_le_u16(data, ext_off).map(|x| x as usize),
            read_le_u16(data, ext_off + 2).map(|x| x as usize),
            read_le_u16(data, ext_off + 4).map(|x| x as usize),
            read_le_u16(data, ext_off + 6).map(|x| x as usize),
            read_le_u16(data, ext_off + 8).map(|x| x as usize),
        ) {
            let b_start = ext_off + 10;
            let n_start = {
                let raw = b_start + eb;
                if (raw & 1) == 1 { raw + 1 } else { raw }
            };
            let s_val_start = n_start + en * num_width;
            let name_offs_start = s_val_start + es * 2;
            let e_tbl_start = name_offs_start + (eb + en + es) * 2;
            let e_tbl_end = e_tbl_start + e_stsz;
            if e_tbl_end <= data.len() {
                let e_tbl = &data[e_tbl_start..e_tbl_end];
                let mut after_vals = 0usize;
                for idx in 0..es {
                    let vo = read_le_i16(data, s_val_start + idx * 2).unwrap_or(-1);
                    if vo >= 0 {
                        if let Some(rel) = e_tbl[vo as usize..].iter().position(|&b| b == 0) {
                            after_vals = after_vals.max(vo as usize + rel + 1);
                        }
                    }
                }
                let name_tbl = if after_vals <= e_tbl.len() {
                    &e_tbl[after_vals..]
                } else {
                    &[][..]
                };
                for idx in 0..es {
                    let vo = read_le_i16(data, s_val_start + idx * 2).unwrap_or(-1);
                    let no = read_le_i16(data, name_offs_start + (eb + en + idx) * 2).unwrap_or(-1);
                    if vo >= 0 && no >= 0 {
                        if let (Some(nm), Some(val)) = (
                            nul_slice(name_tbl, no as usize),
                            nul_slice(e_tbl, vo as usize),
                        ) {
                            ext_strs.push((nm.to_vec(), val.to_vec()));
                        }
                    }
                }
            }
        }
    }

    Some(TermInfo {
        names,
        bools,
        nums,
        strs,
        ext_strs,
    })
}

impl TermInfo {
    fn primary_name(&self) -> &[u8] {
        let first = self.names.split(|&b| b == b'|').next().unwrap_or(&self.names);
        first
    }

    fn description(&self) -> &[u8] {
        let parts: Vec<&[u8]> = self.names.split(|&b| b == b'|').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 1]
        } else {
            b"(No description)"
        }
    }

    fn get_num(&self, idx: usize) -> Option<i32> {
        self.nums.get(idx).copied().flatten()
    }

    fn get_str(&self, idx: usize) -> Option<&[u8]> {
        self.strs.get(idx).and_then(|o| o.as_deref())
    }

    fn get_ext_str(&self, name: &[u8]) -> Option<&[u8]> {
        self.ext_strs
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.as_slice())
    }
}

fn terminfo_search_dirs(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    if let Some(ti) = sys.env_var(b"TERMINFO") {
        if !ti.is_empty() {
            candidates.push(ti);
        }
    }
    if let Some(home) = sys.env_var(b"HOME") {
        if !home.is_empty() {
            let mut p = home;
            p.extend_from_slice(b"/.terminfo");
            candidates.push(p);
        }
    }
    if let Some(dirs) = sys.env_var(b"TERMINFO_DIRS") {
        for part in dirs.split(|&b| b == b':') {
            if part.is_empty() {
                candidates.push(b"/usr/share/terminfo".to_vec());
            } else {
                candidates.push(part.to_vec());
            }
        }
    }
    for def_dir in [
        b"/etc/terminfo".as_slice(),
        b"/lib/terminfo".as_slice(),
        b"/usr/share/terminfo".as_slice(),
    ] {
        candidates.push(def_dir.to_vec());
    }

    let mut seen = BTreeSet::new();
    let mut unique = Vec::new();
    for dir in candidates {
        if let Ok(st) = sys.stat(&dir, true) {
            if seen.insert((st.dev, st.ino)) {
                unique.push(dir);
            }
        }
    }
    unique
}

fn lookup_terminfo_in_dir(sys: &dyn Sys, dir: &[u8], term: &[u8]) -> Option<(Vec<u8>, TermInfo)> {
    if term.is_empty() {
        return None;
    }
    let first = term[0];
    let p1 = {
        let mut v = dir.to_vec();
        if !v.ends_with(b"/") {
            v.push(b'/');
        }
        v.push(first);
        v.push(b'/');
        v.extend_from_slice(term);
        v
    };
    if let Ok(bytes) = sys.read_file(&p1) {
        if let Some(ti) = parse_terminfo_binary(&bytes) {
            return Some((p1, ti));
        }
    }
    let p2 = {
        let mut v = dir.to_vec();
        if !v.ends_with(b"/") {
            v.push(b'/');
        }
        v.extend_from_slice(format!("{first:02x}/").as_bytes());
        v.extend_from_slice(term);
        v
    };
    if let Ok(bytes) = sys.read_file(&p2) {
        if let Some(ti) = parse_terminfo_binary(&bytes) {
            return Some((p2, ti));
        }
    }
    None
}

fn load_terminfo(sys: &dyn Sys, term_opt: Option<&[u8]>) -> Option<(Vec<u8>, TermInfo)> {
    let term_owned = match term_opt {
        Some(t) => t.to_vec(),
        None => sys.env_var(b"TERM")?,
    };
    for dir in terminfo_search_dirs(sys) {
        if let Some(found) = lookup_terminfo_in_dir(sys, &dir, &term_owned) {
            return Some(found);
        }
    }
    None
}

fn unescape_terminfo_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            match s[i + 1] {
                b'E' | b'e' => {
                    out.push(0x1b);
                    i += 2;
                }
                b'n' | b'l' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 2;
                }
                b's' => {
                    out.push(b' ');
                    i += 2;
                }
                b'\\' | b'^' | b',' | b':' => {
                    out.push(s[i + 1]);
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut val = 0u8;
                    let mut cnt = 0;
                    while i + 1 + cnt < s.len()
                        && cnt < 3
                        && (b'0'..=b'7').contains(&s[i + 1 + cnt])
                    {
                        val = val.wrapping_mul(8).wrapping_add(s[i + 1 + cnt] - b'0');
                        cnt += 1;
                    }
                    out.push(val);
                    i += 1 + cnt;
                }
                c => {
                    out.push(c);
                    i += 2;
                }
            }
        } else if s[i] == b'^' && i + 1 < s.len() {
            let c = s[i + 1];
            if c == b'?' {
                out.push(0x7f);
            } else {
                out.push(c & 0x1f);
            }
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn escape_terminfo_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in s {
        match b {
            0x1b => out.extend_from_slice(b"\\E"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b',' => out.extend_from_slice(b"\\,"),
            b':' => out.extend_from_slice(b"\\:"),
            b'^' => out.extend_from_slice(b"\\^"),
            0 => out.extend_from_slice(b"\\0"),
            0x01..=0x1f => {
                out.push(b'^');
                out.push(b + 0x40);
            }
            0x7f => out.extend_from_slice(b"^?"),
            0x80..=0xff => {
                out.extend_from_slice(format!("\\{:03o}", b).as_bytes());
            }
            _ => out.push(b),
        }
    }
    out
}

fn parse_terminfo_source(src: &[u8]) -> Option<TermInfo> {
    // Strip comment lines starting with '#'
    let mut clean = Vec::new();
    for line in src.split(|&b| b == b'\n') {
        let trimmed = line
            .iter()
            .position(|&b| b != b' ' && b != b'\t')
            .map(|p| &line[p..])
            .unwrap_or(b"");
        if trimmed.starts_with(b"#") {
            continue;
        }
        clean.extend_from_slice(line);
        clean.push(b'\n');
    }

    // Split on unescaped ','
    let mut fields: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i < clean.len() {
        if clean[i] == b'\\' && i + 1 < clean.len() {
            cur.push(clean[i]);
            cur.push(clean[i + 1]);
            i += 2;
        } else if clean[i] == b',' {
            fields.push(cur);
            cur = Vec::new();
            i += 1;
        } else {
            cur.push(clean[i]);
            i += 1;
        }
    }
    if !cur.is_empty() {
        fields.push(cur);
    }

    let names = fields.first()?.iter().copied().filter(|&b| b != b'\n' && b != b'\r').collect::<Vec<u8>>();
    let mut bools: Vec<u8> = Vec::new();
    let mut nums: Vec<Option<i32>> = Vec::new();
    let mut strs: Vec<Option<Vec<u8>>> = Vec::new();
    let mut ext_strs = Vec::new();

    for raw_f in fields.iter().skip(1) {
        let s = match raw_f.iter().position(|&b| !b.is_ascii_whitespace()) {
            Some(p) => {
                let end = raw_f.iter().rposition(|&b| !b.is_ascii_whitespace()).map(|e| e + 1).unwrap_or(p);
                &raw_f[p..end]
            }
            None => continue,
        };
        if s.is_empty() {
            continue;
        }
        if let Some(eq) = s.iter().position(|&b| b == b'=') {
            let name = &s[..eq];
            let val = unescape_terminfo_str(&s[eq + 1..]);
            if let Some(idx) = STR_CAPS.iter().position(|&(ti, _)| ti.as_bytes() == name) {
                if strs.len() <= idx {
                    strs.resize(idx + 1, None);
                }
                strs[idx] = Some(val);
            } else {
                ext_strs.push((name.to_vec(), val));
            }
        } else if let Some(hash) = s.iter().position(|&b| b == b'#') {
            let name = &s[..hash];
            let num_s = core::str::from_utf8(&s[hash + 1..]).ok()?;
            let val: i32 = if let Some(h) = num_s.strip_prefix("0x") {
                i32::from_str_radix(h, 16).ok()?
            } else if num_s.starts_with('0') && num_s.len() > 1 {
                i32::from_str_radix(&num_s[1..], 8).ok()?
            } else {
                num_s.parse().ok()?
            };
            if let Some(idx) = NUM_CAPS.iter().position(|&(ti, _)| ti.as_bytes() == name) {
                if nums.len() <= idx {
                    nums.resize(idx + 1, None);
                }
                nums[idx] = Some(val);
            }
        } else if let Some(idx) = BOOL_CAPS.iter().position(|&(ti, _)| ti.as_bytes() == s) {
            if bools.len() <= idx {
                bools.resize(idx + 1, 0);
            }
            bools[idx] = 1;
        }
    }

    Some(TermInfo {
        names,
        bools,
        nums,
        strs,
        ext_strs,
    })
}

fn encode_terminfo_binary(ti: &TermInfo) -> Vec<u8> {
    let max_num = ti.nums.iter().flatten().copied().max().unwrap_or(0).max(0) as u32;
    let magic = terminfo_magic(max_num);
    let wide = magic == 0x021E;

    let mut str_tbl = Vec::new();
    let mut str_offs: Vec<u16> = Vec::with_capacity(ti.strs.len());
    for opt in &ti.strs {
        match opt {
            Some(bytes) => {
                str_offs.push(str_tbl.len() as u16);
                str_tbl.extend_from_slice(bytes);
                str_tbl.push(0);
            }
            None => str_offs.push(0xFFFF),
        }
    }

    let nsz = (ti.names.len() + 1) as u16;
    let bcnt = ti.bools.len() as u16;
    let ncnt = ti.nums.len() as u16;
    let scnt = ti.strs.len() as u16;
    let stsz = str_tbl.len() as u16;

    let mut out = Vec::new();
    out.extend_from_slice(&magic.to_le_bytes());
    out.extend_from_slice(&nsz.to_le_bytes());
    out.extend_from_slice(&bcnt.to_le_bytes());
    out.extend_from_slice(&ncnt.to_le_bytes());
    out.extend_from_slice(&scnt.to_le_bytes());
    out.extend_from_slice(&stsz.to_le_bytes());
    out.extend_from_slice(&ti.names);
    out.push(0);
    out.extend_from_slice(&ti.bools);
    if terminfo_pad_bytes(nsz as u32, bcnt as u32) == 1 {
        out.push(0);
    }
    for n in &ti.nums {
        if wide {
            let v = n.unwrap_or(-1);
            out.extend_from_slice(&v.to_le_bytes());
        } else {
            let v = n.map(|x| x as i16).unwrap_or(-1);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    for off in str_offs {
        out.extend_from_slice(&off.to_le_bytes());
    }
    out.extend_from_slice(&str_tbl);
    out
}

fn format_terminfo_text(ti: &TermInfo, termcap: bool) -> Vec<u8> {
    let mut bool_items: Vec<Vec<u8>> = Vec::new();
    for (idx, &v) in ti.bools.iter().enumerate() {
        if v != 0 {
            if let Some(&(ti_nm, tc_nm)) = BOOL_CAPS.get(idx) {
                let nm = if termcap { tc_nm } else { ti_nm };
                if nm != "NONE" && nm != "--" {
                    bool_items.push(nm.as_bytes().to_vec());
                }
            }
        }
    }
    bool_items.sort();

    let mut num_items: Vec<Vec<u8>> = Vec::new();
    for (idx, opt) in ti.nums.iter().enumerate() {
        if let Some(v) = opt {
            if let Some(&(ti_nm, tc_nm)) = NUM_CAPS.get(idx) {
                let nm = if termcap { tc_nm } else { ti_nm };
                if nm != "NONE" && nm != "--" {
                    let mut item = nm.as_bytes().to_vec();
                    item.extend_from_slice(format!("#{v}").as_bytes());
                    num_items.push(item);
                }
            }
        }
    }
    num_items.sort();

    let mut str_items: Vec<Vec<u8>> = Vec::new();
    for (idx, opt) in ti.strs.iter().enumerate() {
        if let Some(val) = opt {
            if let Some(&(ti_nm, tc_nm)) = STR_CAPS.get(idx) {
                let nm = if termcap { tc_nm } else { ti_nm };
                if nm != "NONE" && nm != "--" {
                    let mut item = nm.as_bytes().to_vec();
                    item.push(b'=');
                    item.extend_from_slice(&escape_terminfo_str(val));
                    str_items.push(item);
                }
            }
        }
    }
    str_items.sort();

    let mut out = Vec::new();
    out.extend_from_slice(&ti.names);
    if termcap {
        let mut groups = Vec::new();
        for group in [bool_items, num_items, str_items] {
            if !group.is_empty() {
                let mut line = Vec::new();
                for item in group {
                    line.push(b':');
                    line.extend_from_slice(&item);
                }
                groups.push(line);
            }
        }
        out.extend_from_slice(b":\\\n");
        for (gi, g) in groups.iter().enumerate() {
            out.push(b'\t');
            out.extend_from_slice(g);
            if gi + 1 < groups.len() {
                out.extend_from_slice(b":\\\n");
            } else {
                out.extend_from_slice(b":\n");
            }
        }
    } else {
        out.extend_from_slice(b",\n");
        for group in [bool_items, num_items, str_items] {
            if !group.is_empty() {
                out.push(b'\t');
                for (ii, item) in group.iter().enumerate() {
                    if ii > 0 {
                        out.extend_from_slice(b", ");
                    }
                    out.extend_from_slice(item);
                }
                out.extend_from_slice(b",\n");
            }
        }
    }
    out
}

fn check_ver_flag(args: &[&[u8]]) -> bool {
    args.iter().skip(1).any(|&a| a == b"-V")
}

pub fn run_clear(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"clear");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    let mut term_opt: Option<&[u8]> = None;
    let mut no_e3 = false;
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == b"-x" {
            no_e3 = true;
        } else if args[i] == b"-T" && i + 1 < args.len() {
            i += 1;
            term_opt = Some(args[i]);
        }
        i += 1;
    }
    let Some((_, ti)) = load_terminfo(sys, term_opt) else {
        return 1;
    };
    let mut out = Vec::new();
    if let Some(cl) = ti.get_str(5) {
        out.extend_from_slice(cl);
    }
    if !no_e3 {
        if let Some(e3) = ti.get_ext_str(b"E3") {
            out.extend_from_slice(e3);
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_tput(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tput");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    let mut term_opt: Option<&[u8]> = None;
    let mut no_e3 = false;
    let mut caps: Vec<&[u8]> = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-x" {
            no_e3 = true;
        } else if a == b"-T" && i + 1 < args.len() {
            i += 1;
            term_opt = Some(args[i]);
        } else if !a.starts_with(b"-") {
            caps.push(a);
        }
        i += 1;
    }
    let Some((_, ti)) = load_terminfo(sys, term_opt) else {
        return 1;
    };
    let mut out = Vec::new();
    let mut exit_code = 0;
    for cap in caps {
        if cap == b"longname" {
            out.extend_from_slice(ti.description());
            out.push(b'\n');
            continue;
        }
        if let Some(idx) = NUM_CAPS.iter().position(|&(tn, tc)| tn.as_bytes() == cap || tc.as_bytes() == cap) {
            if let Some(v) = ti.get_num(idx) {
                out.extend_from_slice(format!("{v}\n").as_bytes());
            } else {
                out.extend_from_slice(b"-1\n");
            }
            continue;
        }
        if let Some(idx) = STR_CAPS.iter().position(|&(tn, tc)| tn.as_bytes() == cap || tc.as_bytes() == cap) {
            if let Some(s) = ti.get_str(idx) {
                out.extend_from_slice(s);
                if cap == b"clear" && !no_e3 {
                    if let Some(e3) = ti.get_ext_str(b"E3") {
                        out.extend_from_slice(e3);
                    }
                }
            }
            continue;
        }
        if let Some(idx) = BOOL_CAPS.iter().position(|&(tn, tc)| tn.as_bytes() == cap || tc.as_bytes() == cap) {
            let b = ti.bools.get(idx).copied().unwrap_or(0) != 0;
            if !b {
                exit_code = 1;
            }
            continue;
        }
        return 4;
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, exit_code, 1)
}

pub fn run_tabs(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tabs");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    let mut step = 8usize;
    let mut term_opt: Option<&[u8]> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-T" && i + 1 < args.len() {
            i += 1;
            term_opt = Some(args[i]);
        } else if a.starts_with(b"-") && a.len() > 1 && a[1].is_ascii_digit() {
            if let Some(n) = core::str::from_utf8(&a[1..]).ok().and_then(|s| s.parse::<usize>().ok()) {
                step = n.max(1);
            }
        }
        i += 1;
    }
    let ti = load_terminfo(sys, term_opt).map(|(_, t)| t);
    let cols = ti.as_ref().and_then(|t| t.get_num(0)).unwrap_or(80).max(1) as usize;
    let tbc = ti.as_ref().and_then(|t| t.get_str(4)).unwrap_or(b"\x1b[3g");
    let hts = ti.as_ref().and_then(|t| t.get_str(132)).unwrap_or(b"\x1bH");
    let mut out = Vec::new();
    out.extend_from_slice(tbc);
    out.push(b'\r');
    for c in 0..cols {
        if c % step == 0 {
            out.extend_from_slice(hts);
        }
        if c + 1 < cols {
            out.push(b' ');
        }
    }
    out.push(b'\r');
    if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
        return c;
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_tset_family(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let raw_prog = args.first().copied().unwrap_or(b"tset");
    let prog = raw_prog.rsplit(|&b| b == b'/').next().unwrap_or(raw_prog);
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, raw_prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, raw_prog, 0, 1);
    }
    if sys.tcgetattr_fd(2).is_err() && sys.tcgetattr_fd(0).is_err() && sys.tcgetattr_fd(1).is_err() {
        match sys.open_file_rdwr(b"/dev/tty") {
            Ok(fd) => {
                let res = sys.tcgetattr_fd(fd);
                let _ = sys.close_fd(fd);
                if let Err(err) = res {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": terminal attributes: ");
                    append_strerror(&mut msg, err);
                    msg.extend_from_slice(b"\n\n");
                    emit_stderr(sys, &msg);
                    return 10;
                }
            }
            Err(err) => {
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": terminal attributes: ");
                append_strerror(&mut msg, err);
                msg.extend_from_slice(b"\n\n");
                emit_stderr(sys, &msg);
                return 10;
            }
        }
    }
    finish_stdout(sys, raw_prog, 0, 1)
}

pub fn run_tic_family(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let raw_prog = args.first().copied().unwrap_or(b"tic");
    let prog = raw_prog.rsplit(|&b| b == b'/').next().unwrap_or(raw_prog);
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, raw_prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, raw_prog, 0, 1);
    }
    let mut out_dir: Option<&[u8]> = None;
    let mut src_path: Option<&[u8]> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-x" || a == b"-c" || a == b"-C" || a == b"-I" {
            // flags accepted
        } else if a == b"-o" && i + 1 < args.len() {
            i += 1;
            out_dir = Some(args[i]);
        } else if !a.starts_with(b"-") {
            src_path = Some(a);
        }
        i += 1;
    }
    let Some(sp) = src_path else {
        return 1;
    };
    let Ok(raw) = sys.read_file(sp) else {
        return 1;
    };
    let Some(ti) = parse_terminfo_source(&raw) else {
        return 1;
    };
    match prog {
        b"captoinfo" => {
            let formatted = format_terminfo_text(&ti, false);
            if let Err(c) = write_stdout_checked(sys, raw_prog, &formatted, 1) {
                return c;
            }
        }
        b"infotocap" => {
            let formatted = format_terminfo_text(&ti, true);
            if let Err(c) = write_stdout_checked(sys, raw_prog, &formatted, 1) {
                return c;
            }
        }
        _ => {
            let dir = out_dir.unwrap_or(b"/usr/share/terminfo");
            let primary = ti.primary_name();
            if primary.is_empty() {
                return 1;
            }
            let _ = sys.mkdir(dir, 0o755);
            let mut sub = dir.to_vec();
            if !sub.ends_with(b"/") {
                sub.push(b'/');
            }
            sub.push(primary[0]);
            let _ = sys.mkdir(&sub, 0o755);
            let mut file_path = sub;
            file_path.push(b'/');
            file_path.extend_from_slice(primary);
            let bin = encode_terminfo_binary(&ti);
            let Ok(fd) = sys.open_create_mode(&file_path, 0o644, true, false) else {
                return 1;
            };
            let wr = sys.write_fd(fd, &bin);
            let _ = sys.close_fd(fd);
            if wr.is_err() {
                return 1;
            }
        }
    }
    finish_stdout(sys, raw_prog, 0, 1)
}

pub fn run_infocmp(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"infocmp");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    let mut dir_a: Option<&[u8]> = None;
    let mut term_name: Option<&[u8]> = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-A" && i + 1 < args.len() {
            i += 1;
            dir_a = Some(args[i]);
        } else if a == b"-x" || a == b"-1" {
            // accepted
        } else if !a.starts_with(b"-") {
            term_name = Some(a);
        }
        i += 1;
    }
    let term_owned = match term_name {
        Some(t) => t.to_vec(),
        None => match sys.env_var(b"TERM") {
            Some(t) => t,
            None => return 1,
        },
    };
    let (hdr_path, ti) = if let Some(d) = dir_a {
        let Some((_, ti)) = lookup_terminfo_in_dir(sys, d, &term_owned) else {
            return 1;
        };
        let mut hp = d.to_vec();
        hp.extend_from_slice(b"/./");
        hp.push(term_owned[0]);
        hp.push(b'/');
        hp.extend_from_slice(&term_owned);
        (hp, ti)
    } else {
        let Some((p, ti)) = load_terminfo(sys, Some(&term_owned)) else {
            return 1;
        };
        (p, ti)
    };
    let mut out = b"#\tReconstructed via infocmp from file: ".to_vec();
    out.extend_from_slice(&hdr_path);
    out.push(b'\n');
    out.extend_from_slice(&format_terminfo_text(&ti, false));
    if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
        return c;
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_toe(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"toe");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }
    let mut all_dirs = false;
    for &a in args.iter().skip(1) {
        if a == b"-a" {
            all_dirs = true;
        }
    }
    let dirs = terminfo_search_dirs(sys);
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(subdirs) = sys.read_dir(&dir) else {
            continue;
        };
        for (sd, _) in subdirs {
            if sd == b"." || sd == b".." {
                continue;
            }
            let mut sdir = dir.clone();
            if !sdir.ends_with(b"/") {
                sdir.push(b'/');
            }
            sdir.extend_from_slice(&sd);
            let Ok(files) = sys.read_dir(&sdir) else {
                continue;
            };
            for (fnm, _) in files {
                if fnm == b"." || fnm == b".." {
                    continue;
                }
                let mut fpath = sdir.clone();
                fpath.push(b'/');
                fpath.extend_from_slice(&fnm);
                let Ok(bytes) = sys.read_file(&fpath) else {
                    continue;
                };
                let Some(ti) = parse_terminfo_binary(&bytes) else {
                    continue;
                };
                if ti.primary_name() == fnm.as_slice() {
                    out.extend_from_slice(&fnm);
                    if fnm.len() < 10 {
                        out.resize(out.len() + (10 - fnm.len()), b' ');
                    }
                    out.push(b'\t');
                    out.extend_from_slice(ti.description());
                    out.push(b'\n');
                }
            }
        }
        if !all_dirs && !out.is_empty() {
            break;
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_ncursesw6_config(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"ncursesw6-config");
    let mut out = Vec::new();
    if args.len() <= 1 {
        out.extend_from_slice(NCURSESW6_CONFIG_HELP);
    } else {
        for &a in args.iter().skip(1) {
            match a {
                b"--version" => out.extend_from_slice(NCURSESW6_CONFIG_VERSION),
                b"--help" => out.extend_from_slice(NCURSESW6_CONFIG_HELP),
                b"--cflags" => out.extend_from_slice(b"-D_DEFAULT_SOURCE -D_XOPEN_SOURCE=600\n"),
                b"--libs" => out.extend_from_slice(b"-lncursesw -ltinfow\n"),
                b"--terminfo" => out.extend_from_slice(b"/usr/share/terminfo\n"),
                b"--terminfo-dirs" => out.extend_from_slice(b"/usr/share/terminfo\n"),
                b"--prefix" | b"--exec-prefix" => out.extend_from_slice(b"/usr\n"),
                _ => out.extend_from_slice(NCURSESW6_CONFIG_HELP),
            }
        }
    }
    if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
        return c;
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_clear_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_clear(sys, &argv)
}

pub fn run_tput_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tput(sys, &argv)
}

pub fn run_tabs_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tabs(sys, &argv)
}

pub fn run_tset_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tset_family(sys, &argv)
}

pub fn run_tic_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tic_family(sys, &argv)
}

pub fn run_infocmp_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_infocmp(sys, &argv)
}

pub fn run_toe_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_toe(sys, &argv)
}

pub fn run_config_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_ncursesw6_config(sys, &argv)
}
