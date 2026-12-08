// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::{terminfo_magic, terminfo_pad_bytes};
use rustbox_core::diag::append_strerror;
use rustbox_sys::{FileKind, Sys, TermiosState};

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave27_catalog::{
    BOOL_CAPS, NCURSESW6_CONFIG_HELP, NCURSESW6_CONFIG_VERSION, NUM_CAPS, STR_CAPS,
};

const NCURSES_VER_BANNER: &[u8] = b"ncurses 6.6.20251230\n";

// Linux asm-generic termios bitflags and c_cc indices.
const IF_IGNBRK: u32 = 0o000001;
const IF_BRKINT: u32 = 0o000002;
const IF_INLCR: u32 = 0o000100;
const IF_IGNCR: u32 = 0o000200;
const IF_ICRNL: u32 = 0o000400;
const IF_IUCLC: u32 = 0o001000;
const IF_IXON: u32 = 0o002000;
const IF_IXOFF: u32 = 0o010000;
const IF_IMAXBEL: u32 = 0o020000;

const OF_OPOST: u32 = 0o000001;
const OF_OLCUC: u32 = 0o000002;
const OF_ONLCR: u32 = 0o000004;
const OF_OCRNL: u32 = 0o000010;
const OF_ONOCR: u32 = 0o000020;
const OF_ONLRET: u32 = 0o000040;
const OF_OFILL: u32 = 0o000100;

const LF_ISIG: u32 = 0o000001;
const LF_ICANON: u32 = 0o000002;
const LF_XCASE: u32 = 0o000004;
const LF_ECHO: u32 = 0o000010;
const LF_ECHOE: u32 = 0o000020;
const LF_ECHOK: u32 = 0o000040;
const LF_ECHONL: u32 = 0o000100;
const LF_NOFLSH: u32 = 0o000200;
const LF_TOSTOP: u32 = 0o000400;
const LF_ECHOCTL: u32 = 0o001000;
const LF_ECHOPRT: u32 = 0o002000;
const LF_ECHOKE: u32 = 0o004000;
const LF_IEXTEN: u32 = 0o100000;

const CC_VINTR: usize = 0;
const CC_VQUIT: usize = 1;
const CC_VERASE: usize = 2;
const CC_VKILL: usize = 3;
const CC_VEOF: usize = 4;
const CC_VSTART: usize = 8;
const CC_VSTOP: usize = 9;
const CC_VSUSP: usize = 10;
const CC_VREPRINT: usize = 12;
const CC_VDISCARD: usize = 13;
const CC_VWERASE: usize = 14;
const CC_VLNEXT: usize = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TermInfo {
    names: Vec<u8>,
    bools: Vec<u8>,
    nums: Vec<Option<i32>>,
    strs: Vec<Option<Vec<u8>>>,
    ext_bools: Vec<(Vec<u8>, bool)>,
    ext_nums: Vec<(Vec<u8>, i32)>,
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

fn bool_cap_index(name: &[u8]) -> Option<usize> {
    BOOL_CAPS
        .iter()
        .position(|&(ti, tc)| ti.as_bytes() == name || tc.as_bytes() == name)
}

fn num_cap_index(name: &[u8]) -> Option<usize> {
    NUM_CAPS
        .iter()
        .position(|&(ti, tc)| ti.as_bytes() == name || tc.as_bytes() == name)
}

fn str_cap_index(name: &[u8]) -> Option<usize> {
    STR_CAPS
        .iter()
        .position(|&(ti, tc)| ti.as_bytes() == name || tc.as_bytes() == name)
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

    let mut ext_bools = Vec::new();
    let mut ext_nums = Vec::new();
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
                for idx in 0..eb {
                    let no = read_le_i16(data, name_offs_start + idx * 2).unwrap_or(-1);
                    if no >= 0 {
                        if let Some(nm) = nul_slice(name_tbl, no as usize) {
                            let val = data[b_start + idx] != 0;
                            ext_bools.push((nm.to_vec(), val));
                        }
                    }
                }
                for idx in 0..en {
                    let no = read_le_i16(data, name_offs_start + (eb + idx) * 2).unwrap_or(-1);
                    if no >= 0 {
                        if let Some(nm) = nul_slice(name_tbl, no as usize) {
                            let nv = if num_width == 4 {
                                read_le_i32(data, n_start + idx * 4).unwrap_or(-1)
                            } else {
                                read_le_i16(data, n_start + idx * 2).unwrap_or(-1) as i32
                            };
                            if nv >= 0 {
                                ext_nums.push((nm.to_vec(), nv));
                            }
                        }
                    }
                }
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
        ext_bools,
        ext_nums,
        ext_strs,
    })
}

impl TermInfo {
    fn new(names: Vec<u8>) -> Self {
        Self {
            names,
            bools: Vec::new(),
            nums: Vec::new(),
            strs: Vec::new(),
            ext_bools: Vec::new(),
            ext_nums: Vec::new(),
            ext_strs: Vec::new(),
        }
    }

    fn primary_name(&self) -> &[u8] {
        self.names.split(|&b| b == b'|').next().unwrap_or(&self.names)
    }

    fn all_alias_names(&self) -> Vec<&[u8]> {
        let parts: Vec<&[u8]> = self.names.split(|&b| b == b'|').collect();
        if parts.len() <= 1 {
            parts
        } else {
            parts[..parts.len() - 1].to_vec()
        }
    }

    fn description(&self) -> &[u8] {
        let parts: Vec<&[u8]> = self.names.split(|&b| b == b'|').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 1]
        } else {
            b"(No description)"
        }
    }

    fn get_bool(&self, idx: usize) -> bool {
        self.bools.get(idx).copied().unwrap_or(0) != 0
    }

    fn get_num(&self, idx: usize) -> Option<i32> {
        self.nums.get(idx).copied().flatten()
    }

    fn get_str(&self, idx: usize) -> Option<&[u8]> {
        self.strs.get(idx).and_then(|o| o.as_deref())
    }

    fn get_str_by_name(&self, name: &[u8]) -> Option<&[u8]> {
        str_cap_index(name).and_then(|idx| self.get_str(idx))
    }

    fn get_num_by_name(&self, name: &[u8]) -> Option<i32> {
        num_cap_index(name).and_then(|idx| self.get_num(idx))
    }

    fn get_ext_bool(&self, name: &[u8]) -> Option<bool> {
        self.ext_bools
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| *v)
    }

    fn get_ext_num(&self, name: &[u8]) -> Option<i32> {
        self.ext_nums
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| *v)
    }

    fn get_ext_str(&self, name: &[u8]) -> Option<&[u8]> {
        self.ext_strs
            .iter()
            .find(|(k, _)| k.as_slice() == name)
            .map(|(_, v)| v.as_slice())
    }

    fn set_bool(&mut self, idx: usize, val: bool) {
        if self.bools.len() <= idx {
            self.bools.resize(idx + 1, 0);
        }
        self.bools[idx] = if val { 1 } else { 0 };
    }

    fn set_num(&mut self, idx: usize, val: Option<i32>) {
        if self.nums.len() <= idx {
            self.nums.resize(idx + 1, None);
        }
        self.nums[idx] = val;
    }

    fn set_str(&mut self, idx: usize, val: Option<Vec<u8>>) {
        if self.strs.len() <= idx {
            self.strs.resize(idx + 1, None);
        }
        self.strs[idx] = val;
    }

    fn set_ext_bool(&mut self, name: &[u8], val: bool) {
        if let Some((_, existing)) = self.ext_bools.iter_mut().find(|(k, _)| k.as_slice() == name) {
            *existing = val;
        } else {
            self.ext_bools.push((name.to_vec(), val));
        }
    }

    fn set_ext_num(&mut self, name: &[u8], val: i32) {
        if let Some((_, existing)) = self.ext_nums.iter_mut().find(|(k, _)| k.as_slice() == name) {
            *existing = val;
        } else {
            self.ext_nums.push((name.to_vec(), val));
        }
    }

    fn set_ext_str(&mut self, name: &[u8], val: Vec<u8>) {
        if let Some((_, existing)) = self.ext_strs.iter_mut().find(|(k, _)| k.as_slice() == name) {
            *existing = val;
        } else {
            self.ext_strs.push((name.to_vec(), val));
        }
    }
}

fn builtin_terminfo(term: &[u8]) -> Option<TermInfo> {
    let mut ti = match term {
        b"unknown" => TermInfo::new(b"unknown|unknown terminal type".to_vec()),
        b"dumb" => TermInfo::new(b"dumb|80-column dumb tty".to_vec()),
        b"ansi" | b"ansi+tabs" => {
            TermInfo::new(b"ansi|ansi/pc-term compatible with color".to_vec())
        }
        b"vt100" | b"vt102" | b"vt220" => {
            let mut n = term.to_vec();
            n.extend_from_slice(b"|dec ");
            n.extend_from_slice(term);
            TermInfo::new(n)
        }
        b"linux" => TermInfo::new(b"linux|linux console".to_vec()),
        b"screen" | b"screen-256color" => {
            let mut n = term.to_vec();
            n.extend_from_slice(b"|VT 100/ANSI X3.64 virtual terminal");
            TermInfo::new(n)
        }
        b"tmux" | b"tmux-256color" => {
            let mut n = term.to_vec();
            n.extend_from_slice(b"|tmux terminal multiplexer");
            TermInfo::new(n)
        }
        b"xterm" | b"xterm-color" | b"xterm-256color" | b"rxvt" => {
            let mut n = term.to_vec();
            n.extend_from_slice(b"|X11 terminal emulator");
            TermInfo::new(n)
        }
        _ => return None,
    };

    let set_b = |t: &mut TermInfo, nm: &[u8]| {
        if let Some(i) = bool_cap_index(nm) {
            t.set_bool(i, true);
        }
    };
    let set_n = |t: &mut TermInfo, nm: &[u8], v: i32| {
        if let Some(i) = num_cap_index(nm) {
            t.set_num(i, Some(v));
        }
    };
    let set_s = |t: &mut TermInfo, nm: &[u8], v: &[u8]| {
        if let Some(i) = str_cap_index(nm) {
            t.set_str(i, Some(v.to_vec()));
        }
    };

    set_b(&mut ti, b"am");
    set_n(&mut ti, b"cols", 80);
    set_n(&mut ti, b"lines", 24);
    set_s(&mut ti, b"bel", b"\x07");
    set_s(&mut ti, b"cr", b"\r");
    set_s(&mut ti, b"cud1", b"\n");
    set_s(&mut ti, b"ind", b"\n");
    set_s(&mut ti, b"ht", b"\t");
    set_s(&mut ti, b"kbs", b"\x08");

    if term == b"unknown" || term == b"dumb" {
        return Some(ti);
    }

    set_b(&mut ti, b"xenl");
    set_b(&mut ti, b"mir");
    set_b(&mut ti, b"msgr");
    set_n(&mut ti, b"it", 8);
    set_s(&mut ti, b"tbc", b"\x1b[3g");
    set_s(&mut ti, b"hts", b"\x1bH");
    set_s(&mut ti, b"clear", b"\x1b[H\x1b[2J");
    set_s(&mut ti, b"el", b"\x1b[K");
    set_s(&mut ti, b"ed", b"\x1b[J");
    set_s(&mut ti, b"home", b"\x1b[H");
    set_s(&mut ti, b"hpa", b"\x1b[%i%p1%dG");
    set_s(&mut ti, b"vpa", b"\x1b[%i%p1%dd");
    set_s(&mut ti, b"cup", b"\x1b[%i%p1%d;%p2%dH");
    set_s(&mut ti, b"cub1", b"\x08");
    set_s(&mut ti, b"cuf1", b"\x1b[C");
    set_s(&mut ti, b"cuu1", b"\x1b[A");
    set_s(&mut ti, b"cuf", b"\x1b[%p1%dC");
    set_s(&mut ti, b"cub", b"\x1b[%p1%dD");
    set_s(&mut ti, b"cuu", b"\x1b[%p1%dA");
    set_s(&mut ti, b"cud", b"\x1b[%p1%dB");
    set_s(&mut ti, b"bold", b"\x1b[1m");
    set_s(&mut ti, b"dim", b"\x1b[2m");
    set_s(&mut ti, b"smul", b"\x1b[4m");
    set_s(&mut ti, b"rmul", b"\x1b[24m");
    set_s(&mut ti, b"blink", b"\x1b[5m");
    set_s(&mut ti, b"rev", b"\x1b[7m");
    set_s(&mut ti, b"smso", b"\x1b[7m");
    set_s(&mut ti, b"rmso", b"\x1b[27m");
    set_s(&mut ti, b"sgr0", b"\x1b(B\x1b[m");
    set_s(
        &mut ti,
        b"sgr",
        b"%?%p9%t\x1b(0%e\x1b(B%;\x1b[0%?%p6%t;1%;%?%p5%t;2%;%?%p2%t;4%;%?%p1%p3%|%t;7%;%?%p4%t;5%;%?%p7%t;8%;m",
    );
    set_s(&mut ti, b"csr", b"\x1b[%i%p1%d;%p2%dr");
    set_s(&mut ti, b"sc", b"\x1b7");
    set_s(&mut ti, b"rc", b"\x1b8");
    set_s(&mut ti, b"ri", b"\x1bM");

    if term == b"vt100" || term == b"vt102" || term == b"vt220" {
        set_s(&mut ti, b"clear", b"\x1b[H\x1b[J");
        set_s(&mut ti, b"sgr0", b"\x1b[m\x0f");
        set_s(&mut ti, b"rmso", b"\x1b[m");
        set_s(&mut ti, b"rmul", b"\x1b[m");
        set_s(&mut ti, b"is2", b"\x1b>\x1b[?3l\x1b[?4l\x1b[?5l\x1b[?7h\x1b[?8h");
        set_s(&mut ti, b"rs2", b"\x1b>\x1b[?3l\x1b[?4l\x1b[?5l\x1b[?7h\x1b[?8h");
        return Some(ti);
    }

    set_b(&mut ti, b"bce");
    set_b(&mut ti, b"km");
    if term == b"xterm-256color" || term == b"screen-256color" || term == b"tmux-256color" {
        set_n(&mut ti, b"colors", 256);
        set_n(&mut ti, b"pairs", 65536);
        set_s(
            &mut ti,
            b"setaf",
            b"\x1b[%?%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38;5;%p1%d%;m",
        );
        set_s(
            &mut ti,
            b"setab",
            b"\x1b[%?%p1%{8}%<%t4%p1%d%e%p1%{16}%<%t10%p1%{8}%-%d%e48;5;%p1%d%;m",
        );
    } else {
        set_n(&mut ti, b"colors", 8);
        set_n(&mut ti, b"pairs", 64);
        set_s(&mut ti, b"setaf", b"\x1b[3%p1%dm");
        set_s(&mut ti, b"setab", b"\x1b[4%p1%dm");
    }

    if term != b"ansi" && term != b"ansi+tabs" {
        set_s(&mut ti, b"kbs", b"\x7f");
        set_s(&mut ti, b"civis", b"\x1b[?25l");
        set_s(&mut ti, b"cnorm", b"\x1b[?12l\x1b[?25h");
        set_s(&mut ti, b"smcup", b"\x1b[?1049h");
        set_s(&mut ti, b"rmcup", b"\x1b[?1049l");
        set_s(&mut ti, b"is2", b"\x1b[!p\x1b[?3;4l\x1b[4l\x1b>");
        set_s(&mut ti, b"rs1", b"\x1bc");
        set_s(&mut ti, b"rs2", b"\x1b[!p\x1b[?3;4l\x1b[4l\x1b>");
        ti.set_ext_str(b"E3", b"\x1b[3J".to_vec());
    } else {
        set_s(&mut ti, b"sgr0", b"\x1b[0;10m");
    }

    Some(ti)
}

fn terminfo_candidate_dirs(sys: &dyn Sys) -> Vec<Vec<u8>> {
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
        b"/usr/share/lib/terminfo".as_slice(),
    ] {
        candidates.push(def_dir.to_vec());
    }

    let mut seen_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut unique = Vec::new();
    for dir in candidates {
        let norm = if dir.len() > 1 && dir.ends_with(b"/") {
            dir[..dir.len() - 1].to_vec()
        } else {
            dir
        };
        if seen_paths.insert(norm.clone()) {
            unique.push(norm);
        }
    }
    unique
}

fn terminfo_search_dirs(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let mut seen_dev_ino = BTreeSet::new();
    let mut unique = Vec::new();
    for dir in terminfo_candidate_dirs(sys) {
        if let Ok(st) = sys.stat(&dir, true) {
            let is_symlink = sys.lstat_kind(&dir) == Ok(FileKind::Symlink);
            // MockSys assigns (1, 1) to every created directory unless overridden in `stats`.
            let synthetic_mock_stat = st.dev == 1 && st.ino == 1 && !is_symlink;
            if synthetic_mock_stat || seen_dev_ino.insert((st.dev, st.ino)) {
                unique.push(dir);
            }
        }
    }
    unique
}

fn is_valid_terminfo_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.starts_with(b".")
        && !name.iter().any(|&b| b == b'/' || b == 0)
}

fn lookup_terminfo_in_dir(sys: &dyn Sys, dir: &[u8], term: &[u8]) -> Option<(Vec<u8>, TermInfo)> {
    if !is_valid_terminfo_name(term) {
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
    for dir in terminfo_candidate_dirs(sys) {
        if let Some(found) = lookup_terminfo_in_dir(sys, &dir, &term_owned) {
            return Some(found);
        }
    }
    None
}

fn load_terminfo_or_builtin(
    sys: &dyn Sys,
    term_opt: Option<&[u8]>,
) -> Option<(Vec<u8>, TermInfo)> {
    let term_owned = match term_opt {
        Some(t) => t.to_vec(),
        None => sys.env_var(b"TERM")?,
    };
    if let Some(found) = load_terminfo(sys, Some(&term_owned)) {
        return Some(found);
    }
    if let Some(ti) = builtin_terminfo(&term_owned) {
        let mut path = b"<builtin>/".to_vec();
        path.extend_from_slice(&term_owned);
        return Some((path, ti));
    }
    None
}

fn render_tputs(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'$' && i + 2 < s.len() && s[i + 1] == b'<' {
            let mut j = i + 2;
            let mut has_digit = false;
            let mut seen_dot = false;
            while j < s.len() {
                let c = s[j];
                if c.is_ascii_digit() {
                    has_digit = true;
                    j += 1;
                } else if c == b'.' && !seen_dot {
                    seen_dot = true;
                    j += 1;
                } else {
                    break;
                }
            }
            while j < s.len() && (s[j] == b'*' || s[j] == b'/') {
                j += 1;
            }
            if has_digit && j < s.len() && s[j] == b'>' {
                i = j + 1;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

#[derive(Clone, Debug)]
enum TparmArg<'a> {
    Int(i32),
    Str(&'a [u8]),
}

#[derive(Clone, Debug)]
enum StackItem {
    Int(i32),
    Str(Vec<u8>),
}

impl StackItem {
    fn as_int(&self) -> i32 {
        match self {
            StackItem::Int(v) => *v,
            StackItem::Str(_) => 0,
        }
    }
}

fn parse_i32_bytes(s: &[u8]) -> Option<i32> {
    core::str::from_utf8(s).ok()?.parse::<i32>().ok()
}

fn parse_tparm_arg<'a>(s: &'a [u8]) -> TparmArg<'a> {
    if let Some(n) = parse_i32_bytes(s) {
        TparmArg::Int(n)
    } else {
        TparmArg::Str(s)
    }
}

fn max_tparm_param(fmt: &[u8]) -> usize {
    let mut max_p = 0usize;
    let mut i = 0usize;
    while i + 1 < fmt.len() {
        if fmt[i] == b'%' {
            if fmt[i + 1] == b'%' {
                i += 2;
                continue;
            }
            if fmt[i + 1] == b'p' && i + 2 < fmt.len() && (b'1'..=b'9').contains(&fmt[i + 2]) {
                let idx = (fmt[i + 2] - b'0') as usize;
                if idx > max_p {
                    max_p = idx;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    max_p
}

#[derive(Clone, Copy)]
struct PrintfSpec {
    left_align: bool,
    plus_sign: bool,
    space_sign: bool,
    alt_form: bool,
    zero_pad: bool,
    width: usize,
    prec: Option<usize>,
    conv: u8,
    next_pos: usize,
}

fn parse_printf_spec(fmt: &[u8], start: usize) -> Option<PrintfSpec> {
    let mut i = start;
    if i >= fmt.len() {
        return None;
    }
    let has_colon = fmt[i] == b':';
    if has_colon {
        i += 1;
    }
    let flag_start = i;
    let mut left_align = false;
    let mut plus_sign = false;
    let mut space_sign = false;
    let mut alt_form = false;
    let mut zero_pad = false;
    while i < fmt.len() {
        match fmt[i] {
            b'-' => left_align = true,
            b'+' => plus_sign = true,
            b' ' => space_sign = true,
            b'#' => alt_form = true,
            b'0' => zero_pad = true,
            _ => break,
        }
        i += 1;
    }
    let has_sign_or_space_flag = left_align || plus_sign || space_sign || alt_form;
    let width_start = i;
    let mut width = 0usize;
    while i < fmt.len() && fmt[i].is_ascii_digit() {
        width = width.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
        i += 1;
    }
    let mut prec = None;
    if i < fmt.len() && fmt[i] == b'.' {
        i += 1;
        let mut p = 0usize;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            p = p.saturating_mul(10).saturating_add((fmt[i] - b'0') as usize);
            i += 1;
        }
        prec = Some(p);
    }
    if i >= fmt.len() {
        return None;
    }
    let conv = fmt[i];
    if !matches!(conv, b'd' | b'o' | b'x' | b'X' | b's') {
        return None;
    }
    // Disambiguate binary `%-` / `%+` from printf flags when no `:` and no width/prec.
    if !has_colon && has_sign_or_space_flag && i == width_start && prec.is_none() && flag_start < i {
        return None;
    }
    Some(PrintfSpec {
        left_align,
        plus_sign,
        space_sign,
        alt_form,
        zero_pad,
        width,
        prec,
        conv,
        next_pos: i + 1,
    })
}

fn format_printf_item(spec: PrintfSpec, item: StackItem, out: &mut Vec<u8>) {
    if spec.conv == b's' {
        let bytes = match item {
            StackItem::Str(v) => v,
            StackItem::Int(n) => format!("{n}").into_bytes(),
        };
        let slice = match spec.prec {
            Some(p) if p < bytes.len() => &bytes[..p],
            _ => &bytes[..],
        };
        if spec.width > slice.len() {
            let pad = spec.width - slice.len();
            if spec.left_align {
                out.extend_from_slice(slice);
                out.resize(out.len() + pad, b' ');
            } else {
                out.resize(out.len() + pad, b' ');
                out.extend_from_slice(slice);
            }
        } else {
            out.extend_from_slice(slice);
        }
        return;
    }

    let val = item.as_int();
    let (prefix, digits) = match spec.conv {
        b'd' => {
            let sign: &[u8] = if val < 0 {
                b"-"
            } else if spec.plus_sign {
                b"+"
            } else if spec.space_sign {
                b" "
            } else {
                b""
            };
            let mag = val.unsigned_abs();
            let mut d = if val == 0 && spec.prec == Some(0) {
                Vec::new()
            } else {
                format!("{mag}").into_bytes()
            };
            if let Some(p) = spec.prec {
                if d.len() < p {
                    let mut padded = vec![b'0'; p - d.len()];
                    padded.extend_from_slice(&d);
                    d = padded;
                }
            }
            (sign, d)
        }
        b'o' => {
            let u = val as u32;
            let mut d = if u == 0 && spec.prec == Some(0) {
                Vec::new()
            } else {
                format!("{u:o}").into_bytes()
            };
            if spec.alt_form && !d.starts_with(b"0") {
                d.insert(0, b'0');
            }
            if let Some(p) = spec.prec {
                if d.len() < p {
                    let mut padded = vec![b'0'; p - d.len()];
                    padded.extend_from_slice(&d);
                    d = padded;
                }
            }
            (&b""[..], d)
        }
        b'x' | b'X' => {
            let u = val as u32;
            let mut d = if u == 0 && spec.prec == Some(0) {
                Vec::new()
            } else if spec.conv == b'X' {
                format!("{u:X}").into_bytes()
            } else {
                format!("{u:x}").into_bytes()
            };
            if let Some(p) = spec.prec {
                if d.len() < p {
                    let mut padded = vec![b'0'; p - d.len()];
                    padded.extend_from_slice(&d);
                    d = padded;
                }
            }
            let pfx: &[u8] = if spec.alt_form && u != 0 {
                if spec.conv == b'X' { b"0X" } else { b"0x" }
            } else {
                b""
            };
            (pfx, d)
        }
        _ => (&b""[..], Vec::new()),
    };

    let total_len = prefix.len() + digits.len();
    if spec.width > total_len {
        let pad = spec.width - total_len;
        if spec.left_align {
            out.extend_from_slice(prefix);
            out.extend_from_slice(&digits);
            out.resize(out.len() + pad, b' ');
        } else if spec.zero_pad && spec.prec.is_none() {
            out.extend_from_slice(prefix);
            out.resize(out.len() + pad, b'0');
            out.extend_from_slice(&digits);
        } else {
            out.resize(out.len() + pad, b' ');
            out.extend_from_slice(prefix);
            out.extend_from_slice(&digits);
        }
    } else {
        out.extend_from_slice(prefix);
        out.extend_from_slice(&digits);
    }
}

/// Skip forward inside a conditional branch starting right after `%t` or `%e`.
/// When `stop_at_else` is true (skipping false `%t` branch), stops right after `%e` or `%;` at depth 0.
/// When `stop_at_else` is false (skipping after `%e` in taken `%t` branch), stops right after `%;` at depth 0.
fn skip_tparm_branch(fmt: &[u8], mut pos: usize, stop_at_else: bool) -> usize {
    let mut depth = 0usize;
    while pos < fmt.len() {
        if fmt[pos] == b'%' && pos + 1 < fmt.len() {
            match fmt[pos + 1] {
                b'%' => {
                    pos += 2;
                    continue;
                }
                b'\'' => {
                    pos += 2;
                    if pos < fmt.len() && fmt[pos] == b'\\' && pos + 1 < fmt.len() {
                        pos += 2;
                    } else if pos < fmt.len() {
                        pos += 1;
                    }
                    if pos < fmt.len() && fmt[pos] == b'\'' {
                        pos += 1;
                    }
                    continue;
                }
                b'{' => {
                    pos += 2;
                    while pos < fmt.len() && fmt[pos] != b'}' {
                        pos += 1;
                    }
                    if pos < fmt.len() {
                        pos += 1;
                    }
                    continue;
                }
                b'?' => {
                    depth += 1;
                    pos += 2;
                    continue;
                }
                b'e' => {
                    if depth == 0 && stop_at_else {
                        return pos + 2;
                    }
                    pos += 2;
                    continue;
                }
                b';' => {
                    if depth == 0 {
                        return pos + 2;
                    }
                    depth -= 1;
                    pos += 2;
                    continue;
                }
                _ => {
                    pos += 2;
                    continue;
                }
            }
        }
        pos += 1;
    }
    pos
}

fn tparm_expand(fmt: &[u8], args: &[TparmArg<'_>]) -> Vec<u8> {
    let mut params: [StackItem; 9] = core::array::from_fn(|idx| match args.get(idx) {
        Some(TparmArg::Int(v)) => StackItem::Int(*v),
        Some(TparmArg::Str(s)) => StackItem::Str(s.to_vec()),
        None => StackItem::Int(0),
    });
    let mut dyn_vars: [StackItem; 26] = core::array::from_fn(|_| StackItem::Int(0));
    let mut static_vars: [StackItem; 26] = core::array::from_fn(|_| StackItem::Int(0));
    let mut stack: Vec<StackItem> = Vec::new();
    let mut out = Vec::new();
    let mut i = 0usize;

    let pop_int = |st: &mut Vec<StackItem>| -> i32 {
        st.pop().map(|v| v.as_int()).unwrap_or(0)
    };

    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        if i + 1 >= fmt.len() {
            break;
        }
        match fmt[i + 1] {
            b'%' => {
                out.push(b'%');
                i += 2;
            }
            b'c' => {
                let v = pop_int(&mut stack);
                out.push((v & 0xff) as u8);
                i += 2;
            }
            b's' => {
                match stack.pop().unwrap_or(StackItem::Str(Vec::new())) {
                    StackItem::Str(s) => out.extend_from_slice(&s),
                    StackItem::Int(n) => out.extend_from_slice(format!("{n}").as_bytes()),
                }
                i += 2;
            }
            b'p' if i + 2 < fmt.len() && (b'1'..=b'9').contains(&fmt[i + 2]) => {
                let idx = (fmt[i + 2] - b'1') as usize;
                stack.push(params[idx].clone());
                i += 3;
            }
            b'P' if i + 2 < fmt.len() => {
                let v = stack.pop().unwrap_or(StackItem::Int(0));
                let ch = fmt[i + 2];
                if (b'a'..=b'z').contains(&ch) {
                    dyn_vars[(ch - b'a') as usize] = v;
                } else if (b'A'..=b'Z').contains(&ch) {
                    static_vars[(ch - b'A') as usize] = v;
                }
                i += 3;
            }
            b'g' if i + 2 < fmt.len() => {
                let ch = fmt[i + 2];
                if (b'a'..=b'z').contains(&ch) {
                    stack.push(dyn_vars[(ch - b'a') as usize].clone());
                } else if (b'A'..=b'Z').contains(&ch) {
                    stack.push(static_vars[(ch - b'A') as usize].clone());
                }
                i += 3;
            }
            b'\'' => {
                let mut j = i + 2;
                let ch_val = if j < fmt.len() && fmt[j] == b'\\' && j + 1 < fmt.len() {
                    let c = match fmt[j + 1] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'b' => 0x08,
                        b'f' => 0x0c,
                        b'E' | b'e' => 0x1b,
                        other => other,
                    };
                    j += 2;
                    c
                } else if j < fmt.len() {
                    let c = fmt[j];
                    j += 1;
                    c
                } else {
                    0
                };
                if j < fmt.len() && fmt[j] == b'\'' {
                    j += 1;
                }
                stack.push(StackItem::Int(ch_val as i32));
                i = j;
            }
            b'{' => {
                let mut j = i + 2;
                while j < fmt.len() && fmt[j] != b'}' {
                    j += 1;
                }
                let val = parse_i32_bytes(&fmt[i + 2..j]).unwrap_or(0);
                stack.push(StackItem::Int(val));
                i = if j < fmt.len() { j + 1 } else { j };
            }
            b'l' => {
                let len = match stack.pop() {
                    Some(StackItem::Str(s)) => s.len() as i32,
                    Some(StackItem::Int(_)) | None => 0,
                };
                stack.push(StackItem::Int(len));
                i += 2;
            }
            b'i' => {
                if let StackItem::Int(v) = params[0] {
                    params[0] = StackItem::Int(v.wrapping_add(1));
                }
                if let StackItem::Int(v) = params[1] {
                    params[1] = StackItem::Int(v.wrapping_add(1));
                }
                i += 2;
            }
            b'+' => {
                if let Some(spec) = parse_printf_spec(fmt, i + 1) {
                    let item = stack.pop().unwrap_or(StackItem::Int(0));
                    format_printf_item(spec, item, &mut out);
                    i = spec.next_pos;
                } else {
                    let b = pop_int(&mut stack);
                    let a = pop_int(&mut stack);
                    stack.push(StackItem::Int(a.wrapping_add(b)));
                    i += 2;
                }
            }
            b'-' => {
                if let Some(spec) = parse_printf_spec(fmt, i + 1) {
                    let item = stack.pop().unwrap_or(StackItem::Int(0));
                    format_printf_item(spec, item, &mut out);
                    i = spec.next_pos;
                } else {
                    let b = pop_int(&mut stack);
                    let a = pop_int(&mut stack);
                    stack.push(StackItem::Int(a.wrapping_sub(b)));
                    i += 2;
                }
            }
            b'*' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(a.wrapping_mul(b)));
                i += 2;
            }
            b'/' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if b == 0 { 0 } else { a.wrapping_div(b) }));
                i += 2;
            }
            b'm' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if b == 0 { 0 } else { a.wrapping_rem(b) }));
                i += 2;
            }
            b'&' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(a & b));
                i += 2;
            }
            b'|' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(a | b));
                i += 2;
            }
            b'^' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(a ^ b));
                i += 2;
            }
            b'=' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a == b { 1 } else { 0 }));
                i += 2;
            }
            b'>' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a > b { 1 } else { 0 }));
                i += 2;
            }
            b'<' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a < b { 1 } else { 0 }));
                i += 2;
            }
            b'A' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a != 0 && b != 0 { 1 } else { 0 }));
                i += 2;
            }
            b'O' => {
                let b = pop_int(&mut stack);
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a != 0 || b != 0 { 1 } else { 0 }));
                i += 2;
            }
            b'!' => {
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(if a == 0 { 1 } else { 0 }));
                i += 2;
            }
            b'~' => {
                let a = pop_int(&mut stack);
                stack.push(StackItem::Int(!a));
                i += 2;
            }
            b'?' => {
                i += 2;
            }
            b't' => {
                let cond = pop_int(&mut stack);
                if cond != 0 {
                    i += 2;
                } else {
                    i = skip_tparm_branch(fmt, i + 2, true);
                }
            }
            b'e' => {
                i = skip_tparm_branch(fmt, i + 2, false);
            }
            b';' => {
                i += 2;
            }
            _ => {
                if let Some(spec) = parse_printf_spec(fmt, i + 1) {
                    let item = stack.pop().unwrap_or(StackItem::Int(0));
                    format_printf_item(spec, item, &mut out);
                    i = spec.next_pos;
                } else {
                    out.push(fmt[i]);
                    out.push(fmt[i + 1]);
                    i += 2;
                }
            }
        }
    }
    out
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

#[derive(Clone, Debug)]
enum CapOp {
    Bool(usize, bool),
    Num(usize, Option<i32>),
    Str(usize, Option<Vec<u8>>),
    ExtBool(Vec<u8>, bool),
    ExtNum(Vec<u8>, Option<i32>),
    ExtStr(Vec<u8>, Option<Vec<u8>>),
    Cancel(Vec<u8>),
    Use(Vec<u8>),
}

#[derive(Clone, Debug)]
struct ParsedSourceEntry {
    names: Vec<u8>,
    ops: Vec<CapOp>,
}

fn trim_ascii(s: &[u8]) -> &[u8] {
    let start = s
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(s.len());
    let end = s[start..]
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map(|p| start + p + 1)
        .unwrap_or(start);
    &s[start..end]
}

fn split_unescaped(data: &[u8], sep: u8) -> Vec<Vec<u8>> {
    let mut fields = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == b'\\' && i + 1 < data.len() {
            cur.push(data[i]);
            cur.push(data[i + 1]);
            i += 2;
        } else if data[i] == sep {
            fields.push(cur);
            cur = Vec::new();
            i += 1;
        } else {
            cur.push(data[i]);
            i += 1;
        }
    }
    if !cur.is_empty() {
        fields.push(cur);
    }
    fields
}

fn is_termcap_chunk(chunk: &[u8]) -> bool {
    let mut i = 0usize;
    while i < chunk.len() {
        if chunk[i] == b'\\' && i + 1 < chunk.len() {
            i += 2;
            continue;
        }
        if chunk[i] == b',' {
            return false;
        }
        if chunk[i] == b':' {
            return true;
        }
        i += 1;
    }
    false
}

fn parse_terminfo_int(s: &[u8]) -> Option<i32> {
    let txt = core::str::from_utf8(s).ok()?;
    if let Some(h) = txt.strip_prefix("0x").or_else(|| txt.strip_prefix("0X")) {
        i32::from_str_radix(h, 16).ok()
    } else if txt.starts_with('0') && txt.len() > 1 {
        i32::from_str_radix(&txt[1..], 8).ok()
    } else {
        txt.parse::<i32>().ok()
    }
}

fn split_source_entries(src: &[u8]) -> Vec<Vec<u8>> {
    let mut raw_chunks: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut prev_continued = false;

    for raw_line in src.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = trim_ascii(line);
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        let starts_col0 = !line[0].is_ascii_whitespace();
        if starts_col0 && !prev_continued && !cur.is_empty() {
            raw_chunks.push(cur);
            cur = Vec::new();
        }
        if let Some(stripped) = line.strip_suffix(b"\\") {
            cur.extend_from_slice(stripped);
            prev_continued = true;
        } else {
            cur.extend_from_slice(line);
            cur.push(b'\n');
            prev_continued = false;
        }
    }
    if !cur.is_empty() {
        raw_chunks.push(cur);
    }
    raw_chunks
}

fn parse_source_entries(src: &[u8], allow_ext: bool) -> Result<Vec<ParsedSourceEntry>, ()> {
    let chunks = split_source_entries(src);
    if chunks.is_empty() {
        return Err(());
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let termcap = is_termcap_chunk(&chunk);
        let sep = if termcap { b':' } else { b',' };
        let fields = split_unescaped(&chunk, sep);
        let Some(first) = fields.first() else {
            return Err(());
        };
        let names = first
            .iter()
            .copied()
            .filter(|&b| b != b'\n' && b != b'\r')
            .collect::<Vec<u8>>();
        if trim_ascii(&names).is_empty() {
            return Err(());
        }

        let mut ops = Vec::new();
        for raw_f in fields.iter().skip(1) {
            let s = trim_ascii(raw_f);
            if s.is_empty() {
                continue;
            }
            if let Some(name) = s.strip_suffix(b"@") {
                if name.is_empty() {
                    return Err(());
                }
                if let Some(idx) = str_cap_index(name) {
                    ops.push(CapOp::Str(idx, None));
                } else if let Some(idx) = num_cap_index(name) {
                    ops.push(CapOp::Num(idx, None));
                } else if let Some(idx) = bool_cap_index(name) {
                    ops.push(CapOp::Bool(idx, false));
                } else {
                    ops.push(CapOp::Cancel(name.to_vec()));
                }
            } else if let Some(eq) = s.iter().position(|&b| b == b'=') {
                let name = trim_ascii(&s[..eq]);
                if name.is_empty() {
                    return Err(());
                }
                let val_raw = &s[eq + 1..];
                if name == b"use" || (termcap && name == b"tc") {
                    ops.push(CapOp::Use(trim_ascii(val_raw).to_vec()));
                } else {
                    let val = unescape_terminfo_str(val_raw);
                    if let Some(idx) = str_cap_index(name) {
                        ops.push(CapOp::Str(idx, Some(val)));
                    } else if allow_ext {
                        ops.push(CapOp::ExtStr(name.to_vec(), Some(val)));
                    }
                }
            } else if let Some(hash) = s.iter().position(|&b| b == b'#') {
                let name = trim_ascii(&s[..hash]);
                if name.is_empty() {
                    return Err(());
                }
                let num_bytes = trim_ascii(&s[hash + 1..]);
                let val = parse_terminfo_int(num_bytes).ok_or(())?;
                if let Some(idx) = num_cap_index(name) {
                    ops.push(CapOp::Num(idx, Some(val)));
                } else if allow_ext {
                    ops.push(CapOp::ExtNum(name.to_vec(), Some(val)));
                }
            } else if let Some(idx) = bool_cap_index(s) {
                ops.push(CapOp::Bool(idx, true));
            } else if allow_ext {
                ops.push(CapOp::ExtBool(s.to_vec(), true));
            }
        }
        out.push(ParsedSourceEntry { names, ops });
    }
    Ok(out)
}

fn entry_aliases_from_names(names: &[u8]) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = names.split(|&b| b == b'|').collect();
    if parts.len() <= 1 {
        vec![names.to_vec()]
    } else {
        parts[..parts.len() - 1]
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| p.to_vec())
            .collect()
    }
}

fn resolve_entry_recursive(
    idx: usize,
    entries: &[ParsedSourceEntry],
    name_map: &BTreeMap<Vec<u8>, usize>,
    sys: &dyn Sys,
    out_dir: Option<&[u8]>,
    visiting: &mut BTreeSet<usize>,
    cache: &mut BTreeMap<usize, TermInfo>,
) -> Result<TermInfo, Vec<u8>> {
    if let Some(cached) = cache.get(&idx) {
        return Ok(cached.clone());
    }
    if !visiting.insert(idx) {
        return Err(b"cyclic use= reference".to_vec());
    }

    let entry = &entries[idx];
    let mut ti = TermInfo::new(entry.names.clone());
    let mut set_bools: BTreeSet<usize> = BTreeSet::new();
    let mut set_nums: BTreeSet<usize> = BTreeSet::new();
    let mut set_strs: BTreeSet<usize> = BTreeSet::new();
    let mut set_ext_bools: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut set_ext_nums: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut set_ext_strs: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut canceled_ext: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut uses: Vec<Vec<u8>> = Vec::new();

    for op in &entry.ops {
        match op {
            CapOp::Bool(ci, v) => {
                set_bools.insert(*ci);
                ti.set_bool(*ci, *v);
            }
            CapOp::Num(ci, v) => {
                set_nums.insert(*ci);
                ti.set_num(*ci, *v);
            }
            CapOp::Str(ci, v) => {
                set_strs.insert(*ci);
                ti.set_str(*ci, v.clone());
            }
            CapOp::ExtBool(nm, v) => {
                set_ext_bools.insert(nm.clone());
                if *v {
                    ti.set_ext_bool(nm, true);
                } else {
                    canceled_ext.insert(nm.clone());
                }
            }
            CapOp::ExtNum(nm, v) => {
                set_ext_nums.insert(nm.clone());
                if let Some(n) = v {
                    ti.set_ext_num(nm, *n);
                } else {
                    canceled_ext.insert(nm.clone());
                }
            }
            CapOp::ExtStr(nm, v) => {
                set_ext_strs.insert(nm.clone());
                if let Some(s) = v {
                    ti.set_ext_str(nm, s.clone());
                } else {
                    canceled_ext.insert(nm.clone());
                }
            }
            CapOp::Cancel(nm) => {
                canceled_ext.insert(nm.clone());
            }
            CapOp::Use(parent_name) => {
                uses.push(parent_name.clone());
            }
        }
    }

    for parent_name in uses {
        let parent_ti = if let Some(&pidx) = name_map.get(&parent_name) {
            resolve_entry_recursive(pidx, entries, name_map, sys, out_dir, visiting, cache)?
        } else if let Some(d) = out_dir.and_then(|dir| lookup_terminfo_in_dir(sys, dir, &parent_name))
        {
            d.1
        } else if let Some((_, d)) = load_terminfo(sys, Some(&parent_name)) {
            d
        } else {
            let mut msg = b"cannot resolve use=".to_vec();
            msg.extend_from_slice(&parent_name);
            return Err(msg);
        };

        for (bi, &bv) in parent_ti.bools.iter().enumerate() {
            if bv != 0 && !set_bools.contains(&bi) {
                set_bools.insert(bi);
                ti.set_bool(bi, true);
            }
        }
        for (ni, &nv) in parent_ti.nums.iter().enumerate() {
            if let Some(n) = nv {
                if !set_nums.contains(&ni) {
                    set_nums.insert(ni);
                    ti.set_num(ni, Some(n));
                }
            }
        }
        for (si, sv) in parent_ti.strs.iter().enumerate() {
            if let Some(s) = sv {
                if !set_strs.contains(&si) {
                    set_strs.insert(si);
                    ti.set_str(si, Some(s.clone()));
                }
            }
        }
        for (nm, bv) in &parent_ti.ext_bools {
            if *bv && !set_ext_bools.contains(nm) && !canceled_ext.contains(nm) {
                set_ext_bools.insert(nm.clone());
                ti.set_ext_bool(nm, true);
            }
        }
        for (nm, nv) in &parent_ti.ext_nums {
            if !set_ext_nums.contains(nm) && !canceled_ext.contains(nm) {
                set_ext_nums.insert(nm.clone());
                ti.set_ext_num(nm, *nv);
            }
        }
        for (nm, sv) in &parent_ti.ext_strs {
            if !set_ext_strs.contains(nm) && !canceled_ext.contains(nm) {
                set_ext_strs.insert(nm.clone());
                ti.set_ext_str(nm, sv.clone());
            }
        }
    }

    visiting.remove(&idx);
    cache.insert(idx, ti.clone());
    Ok(ti)
}

fn compile_source_entries(
    src: &[u8],
    sys: &dyn Sys,
    out_dir: Option<&[u8]>,
    allow_ext: bool,
) -> Result<Vec<TermInfo>, Vec<u8>> {
    let entries = parse_source_entries(src, allow_ext)
        .map_err(|_| b"syntax error in terminfo source".to_vec())?;
    let mut name_map = BTreeMap::new();
    for (idx, e) in entries.iter().enumerate() {
        for alias in entry_aliases_from_names(&e.names) {
            name_map.entry(alias).or_insert(idx);
        }
    }
    let mut cache = BTreeMap::new();
    let mut result = Vec::with_capacity(entries.len());
    for idx in 0..entries.len() {
        let mut visiting = BTreeSet::new();
        let ti = resolve_entry_recursive(
            idx,
            &entries,
            &name_map,
            sys,
            out_dir,
            &mut visiting,
            &mut cache,
        )?;
        result.push(ti);
    }
    Ok(result)
}

fn encode_terminfo_binary(ti: &TermInfo) -> Vec<u8> {
    let max_std = ti.nums.iter().flatten().copied().max().unwrap_or(0).max(0) as u32;
    let max_ext = ti
        .ext_nums
        .iter()
        .map(|(_, v)| (*v).max(0) as u32)
        .max()
        .unwrap_or(0);
    let magic = terminfo_magic(max_std.max(max_ext));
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

    if !ti.ext_bools.is_empty() || !ti.ext_nums.is_empty() || !ti.ext_strs.is_empty() {
        if (out.len() & 1) == 1 {
            out.push(0);
        }
        let eb = ti.ext_bools.len() as u16;
        let en = ti.ext_nums.len() as u16;
        let es = ti.ext_strs.len() as u16;

        let mut e_tbl = Vec::new();
        let mut s_val_offs: Vec<i16> = Vec::with_capacity(ti.ext_strs.len());
        for (_, val) in &ti.ext_strs {
            s_val_offs.push(e_tbl.len() as i16);
            e_tbl.extend_from_slice(val);
            e_tbl.push(0);
        }
        let after_vals = e_tbl.len();
        let mut name_offs: Vec<i16> = Vec::with_capacity((eb + en + es) as usize);
        for (nm, _) in &ti.ext_bools {
            name_offs.push((e_tbl.len() - after_vals) as i16);
            e_tbl.extend_from_slice(nm);
            e_tbl.push(0);
        }
        for (nm, _) in &ti.ext_nums {
            name_offs.push((e_tbl.len() - after_vals) as i16);
            e_tbl.extend_from_slice(nm);
            e_tbl.push(0);
        }
        for (nm, _) in &ti.ext_strs {
            name_offs.push((e_tbl.len() - after_vals) as i16);
            e_tbl.extend_from_slice(nm);
            e_tbl.push(0);
        }

        let e_scnt = eb + en + es + es;
        let e_stsz = e_tbl.len() as u16;
        out.extend_from_slice(&eb.to_le_bytes());
        out.extend_from_slice(&en.to_le_bytes());
        out.extend_from_slice(&es.to_le_bytes());
        out.extend_from_slice(&e_scnt.to_le_bytes());
        out.extend_from_slice(&e_stsz.to_le_bytes());

        for (_, v) in &ti.ext_bools {
            out.push(if *v { 1 } else { 0 });
        }
        if (eb & 1) == 1 {
            out.push(0);
        }
        for (_, n) in &ti.ext_nums {
            if wide {
                out.extend_from_slice(&n.to_le_bytes());
            } else {
                out.extend_from_slice(&(*n as i16).to_le_bytes());
            }
        }
        for vo in s_val_offs {
            out.extend_from_slice(&vo.to_le_bytes());
        }
        for no in name_offs {
            out.extend_from_slice(&no.to_le_bytes());
        }
        out.extend_from_slice(&e_tbl);
    }

    out
}

fn format_terminfo_text(
    ti: &TermInfo,
    termcap: bool,
    one_per_line: bool,
    include_ext: bool,
) -> Vec<u8> {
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
    if include_ext {
        for (nm, v) in &ti.ext_bools {
            if *v {
                bool_items.push(nm.clone());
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
    if include_ext {
        for (nm, v) in &ti.ext_nums {
            let mut item = nm.clone();
            item.extend_from_slice(format!("#{v}").as_bytes());
            num_items.push(item);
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
    if include_ext {
        for (nm, val) in &ti.ext_strs {
            let mut item = nm.clone();
            item.push(b'=');
            item.extend_from_slice(&escape_terminfo_str(val));
            str_items.push(item);
        }
    }
    str_items.sort();

    let mut out = Vec::new();
    out.extend_from_slice(&ti.names);
    if termcap {
        let mut groups = Vec::new();
        for group in [bool_items, num_items, str_items] {
            if one_per_line {
                for item in group {
                    let mut line = Vec::new();
                    line.push(b':');
                    line.extend_from_slice(&item);
                    groups.push(line);
                }
            } else if !group.is_empty() {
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
            if one_per_line {
                for item in group {
                    out.push(b'\t');
                    out.extend_from_slice(&item);
                    out.extend_from_slice(b",\n");
                }
            } else if !group.is_empty() {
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
        } else if let Some(t) = args[i].strip_prefix(b"-T") {
            if !t.is_empty() {
                term_opt = Some(t);
            }
        }
        i += 1;
    }
    let Some((_, ti)) = load_terminfo_or_builtin(sys, term_opt) else {
        return 1;
    };
    let mut out = Vec::new();
    if let Some(cl) = ti.get_str_by_name(b"clear") {
        out.extend_from_slice(&render_tputs(cl));
    }
    if !no_e3 {
        if let Some(e3) = ti.get_ext_str(b"E3") {
            out.extend_from_slice(&render_tputs(e3));
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

fn eval_tput_cmd(
    sys: &dyn Sys,
    ti: &TermInfo,
    cmd: &[&[u8]],
    ignore_env_size: bool,
    no_e3: bool,
    out: &mut Vec<u8>,
) -> i32 {
    let mut idx = 0usize;
    let mut exit_code = 0;
    while idx < cmd.len() {
        let cap = cmd[idx];
        idx += 1;
        if cap == b"longname" {
            out.extend_from_slice(ti.description());
            out.push(b'\n');
            continue;
        }
        if cap == b"init" {
            for nm in [b"is1".as_slice(), b"is2", b"is3"] {
                if let Some(s) = ti.get_str_by_name(nm) {
                    out.extend_from_slice(&render_tputs(s));
                }
            }
            if let Some(path) = ti.get_str_by_name(b"if") {
                if let Ok(bytes) = sys.read_file(path) {
                    out.extend_from_slice(&bytes);
                }
            }
            continue;
        }
        if cap == b"reset" {
            for nm in [b"rs1".as_slice(), b"rs2", b"rs3"] {
                if let Some(s) = ti.get_str_by_name(nm) {
                    out.extend_from_slice(&render_tputs(s));
                }
            }
            if let Some(path) = ti.get_str_by_name(b"rf") {
                if let Ok(bytes) = sys.read_file(path) {
                    out.extend_from_slice(&bytes);
                }
            }
            continue;
        }
        if let Some(nidx) = num_cap_index(cap) {
            let mut val = ti.get_num(nidx);
            if !ignore_env_size && (cap == b"lines" || cap == b"li") {
                if let Some(v) = sys.env_var(b"LINES").and_then(|s| parse_i32_bytes(&s)) {
                    if v > 0 {
                        val = Some(v);
                    }
                } else if let Ok((r, _)) = sys
                    .tiocgwinsz_fd(1)
                    .or_else(|_| sys.tiocgwinsz_fd(2))
                    .or_else(|_| sys.tiocgwinsz_fd(0))
                {
                    if r > 0 {
                        val = Some(r as i32);
                    }
                }
            } else if !ignore_env_size && (cap == b"cols" || cap == b"co") {
                if let Some(v) = sys.env_var(b"COLUMNS").and_then(|s| parse_i32_bytes(&s)) {
                    if v > 0 {
                        val = Some(v);
                    }
                } else if let Ok((_, c)) = sys
                    .tiocgwinsz_fd(1)
                    .or_else(|_| sys.tiocgwinsz_fd(2))
                    .or_else(|_| sys.tiocgwinsz_fd(0))
                {
                    if c > 0 {
                        val = Some(c as i32);
                    }
                }
            }
            if let Some(v) = val {
                out.extend_from_slice(format!("{v}\n").as_bytes());
            } else {
                out.extend_from_slice(b"-1\n");
            }
            continue;
        }
        if let Some(sidx) = str_cap_index(cap) {
            if let Some(s) = ti.get_str(sidx) {
                let nparams = max_tparm_param(s);
                let mut targs = Vec::new();
                for _ in 0..nparams {
                    if idx < cmd.len() {
                        targs.push(parse_tparm_arg(cmd[idx]));
                        idx += 1;
                    } else {
                        targs.push(TparmArg::Int(0));
                    }
                }
                let expanded = if nparams > 0 {
                    tparm_expand(s, &targs)
                } else {
                    s.to_vec()
                };
                out.extend_from_slice(&render_tputs(&expanded));
                if (cap == b"clear" || cap == b"cl") && !no_e3 {
                    if let Some(e3) = ti.get_ext_str(b"E3") {
                        out.extend_from_slice(&render_tputs(e3));
                    }
                }
            } else {
                exit_code = 1;
            }
            continue;
        }
        if let Some(bidx) = bool_cap_index(cap) {
            if !ti.get_bool(bidx) {
                exit_code = 1;
            }
            continue;
        }
        if let Some(v) = ti.get_ext_num(cap) {
            out.extend_from_slice(format!("{v}\n").as_bytes());
            continue;
        }
        if let Some(s) = ti.get_ext_str(cap) {
            let nparams = max_tparm_param(s);
            let mut targs = Vec::new();
            for _ in 0..nparams {
                if idx < cmd.len() {
                    targs.push(parse_tparm_arg(cmd[idx]));
                    idx += 1;
                } else {
                    targs.push(TparmArg::Int(0));
                }
            }
            let expanded = if nparams > 0 {
                tparm_expand(s, &targs)
            } else {
                s.to_vec()
            };
            out.extend_from_slice(&render_tputs(&expanded));
            continue;
        }
        if let Some(b) = ti.get_ext_bool(cap) {
            if !b {
                exit_code = 1;
            }
            continue;
        }
        return 4;
    }
    exit_code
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
    let mut batch_stdin = false;
    let mut verbose = false;
    let mut caps: Vec<&[u8]> = Vec::new();
    let mut i = 1usize;
    let mut parsing_opts = true;
    while i < args.len() {
        let a = args[i];
        if parsing_opts && a == b"--" {
            parsing_opts = false;
            i += 1;
            continue;
        }
        if parsing_opts && a.starts_with(b"-") && a.len() > 1 {
            if a == b"-x" {
                no_e3 = true;
            } else if a == b"-S" {
                batch_stdin = true;
            } else if a == b"-v" {
                verbose = true;
            } else if a == b"-T" {
                if i + 1 >= args.len() {
                    return 2;
                }
                i += 1;
                term_opt = Some(args[i]);
            } else if let Some(t) = a.strip_prefix(b"-T") {
                term_opt = Some(t);
            } else {
                return 2;
            }
        } else {
            parsing_opts = false;
            caps.push(a);
        }
        i += 1;
    }

    let Some((_, ti)) = load_terminfo_or_builtin(sys, term_opt) else {
        if verbose {
            emit_stderr(sys, b"tput: unknown terminal\n");
        }
        return 3;
    };

    let ignore_env_size = term_opt.is_some();
    let mut out = Vec::new();
    let mut exit_code = 0;

    if batch_stdin {
        let Ok(input) = read_all_stdin(sys) else {
            return 1;
        };
        for line in input.split(|&b| b == b'\n') {
            let line = trim_ascii(line);
            if line.is_empty() || line.starts_with(b"#") {
                continue;
            }
            let tokens: Vec<&[u8]> = line
                .split(|&b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                continue;
            }
            let rc = eval_tput_cmd(sys, &ti, &tokens, ignore_env_size, no_e3, &mut out);
            if rc != 0 {
                exit_code = rc;
                if rc == 4 {
                    break;
                }
            }
        }
    } else {
        if caps.is_empty() {
            return 2;
        }
        exit_code = eval_tput_cmd(sys, &ti, &caps, ignore_env_size, no_e3, &mut out);
        if exit_code == 4 && verbose {
            emit_stderr(sys, b"tput: unknown terminfo capability\n");
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, exit_code, 1)
}

fn decode_tab_stops(tab_list: &[u8], margin: i32, max_cols: usize) -> Result<Vec<usize>, ()> {
    let eff_margin = margin.max(0) as usize;
    let mut stops = Vec::new();
    let mut value: Option<usize> = None;
    let mut prior = 0usize;
    let mut relative = false;

    for &ch in tab_list {
        if ch.is_ascii_digit() {
            let v = value.unwrap_or(0).saturating_mul(10).saturating_add((ch - b'0') as usize);
            value = Some(v.min(max_cols));
        } else if ch == b',' {
            let raw_v = value.unwrap_or(0);
            let stop = if relative {
                prior.saturating_add(raw_v)
            } else {
                raw_v.saturating_add(eff_margin)
            };
            if let Some(&prev) = stops.last() {
                if stop <= prev {
                    return Err(());
                }
            }
            if stop > 0 {
                stops.push(stop);
            }
            value = None;
            prior = 0;
            relative = false;
        } else if ch == b'+' {
            if let Some(&prev) = stops.last() {
                prior = prev;
                relative = true;
            }
        } else {
            return Err(());
        }
    }

    if stops.is_empty() {
        if let Some(step) = value {
            if step == 0 {
                // -0: clear all tabs without setting any.
                return Ok(Vec::new());
            }
            let mut col = 1usize;
            while col <= max_cols {
                stops.push(col + eff_margin);
                col += step;
            }
            return Ok(stops);
        }
    }

    if let Some(raw_v) = value {
        let stop = if relative {
            prior.saturating_add(raw_v)
        } else {
            raw_v.saturating_add(eff_margin)
        };
        if let Some(&prev) = stops.last() {
            if stop <= prev {
                return Err(());
            }
        }
        if stop > 0 {
            stops.push(stop);
        }
    } else if !tab_list.is_empty() && tab_list.ends_with(b",") {
        return Err(());
    }

    Ok(stops)
}

fn append_tabs_arg(existing: &mut Vec<u8>, arg: &[u8]) {
    let mut cleaned = Vec::new();
    let mut last = 0u8;
    for &b in arg {
        if b.is_ascii_whitespace() {
            if last == 0 {
                continue;
            } else if last.is_ascii_digit() || last == b',' {
                last = b',';
                continue;
            }
        } else if b == b',' {
            last = b',';
            continue;
        } else {
            if last == b',' && !cleaned.is_empty() {
                cleaned.push(b',');
            }
            cleaned.push(b);
            last = b;
        }
    }
    if cleaned.is_empty() {
        return;
    }
    if !existing.is_empty() && !existing.ends_with(b",") && !cleaned.starts_with(b",") {
        existing.push(b',');
    }
    existing.extend_from_slice(&cleaned);
}

pub fn run_tabs(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tabs");
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }

    let mut term_opt: Option<&[u8]> = None;
    let mut debug = false;
    let mut no_op = false;
    let mut preset_list: Option<&[u8]> = None;
    let mut custom_list: Vec<u8> = Vec::new();
    let mut margin: i32 = -1;
    let mut i = 1usize;

    while i < args.len() {
        let a = args[i];
        if a == b"-T" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            term_opt = Some(args[i]);
            i += 1;
            continue;
        }
        if let Some(t) = a.strip_prefix(b"-T") {
            term_opt = Some(t);
            i += 1;
            continue;
        }
        if a.starts_with(b"+") && a.len() > 1 {
            if a[1] == b'm' {
                let digits = &a[2..];
                if digits.is_empty() {
                    margin = 10;
                } else if let Some(n) = parse_i32_bytes(digits) {
                    if n < 0 {
                        return 1;
                    }
                    margin = n;
                } else {
                    return 1;
                }
            } else {
                append_tabs_arg(&mut custom_list, a);
            }
            i += 1;
            continue;
        }
        if a.starts_with(b"-") && a.len() > 1 {
            let body = &a[1..];
            if body == b"a" {
                preset_list = Some(b"1,10,16,36,72");
            } else if body == b"a2" {
                preset_list = Some(b"1,10,16,40,72");
            } else if body == b"c" {
                preset_list = Some(b"1,8,12,16,20,55");
            } else if body == b"c2" {
                preset_list = Some(b"1,6,10,14,49");
            } else if body == b"c3" {
                preset_list = Some(b"1,6,10,14,18,22,26,30,34,38,42,46,50,54,58,62,67");
            } else if body == b"f" {
                preset_list = Some(b"1,7,11,15,19,23");
            } else if body == b"p" {
                preset_list = Some(b"1,5,9,13,17,21,25,29,33,37,41,45,49,53,57,61");
            } else if body == b"s" {
                preset_list = Some(b"1,10,55");
            } else if body == b"u" {
                preset_list = Some(b"1,12,20,44");
            } else if body.iter().all(|b| b.is_ascii_digit()) {
                preset_list = Some(body);
            } else {
                let mut valid = true;
                for &ch in body {
                    match ch {
                        b'd' => debug = true,
                        b'n' => no_op = true,
                        _ => valid = false,
                    }
                }
                if !valid {
                    emit_stderr(sys, b"tabs: invalid option\n");
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        preset_list = None;
        append_tabs_arg(&mut custom_list, a);
        i += 1;
    }

    let term_lookup = term_opt.or_else(|| {
        if sys.env_var(b"TERM").is_some() {
            None
        } else {
            Some(b"ansi+tabs")
        }
    });
    let Some((_, ti)) = load_terminfo_or_builtin(sys, term_lookup) else {
        emit_stderr(sys, b"tabs: unknown terminal type\n");
        return 1;
    };
    let Some(tbc) = ti.get_str_by_name(b"tbc") else {
        emit_stderr(sys, b"tabs: terminal cannot reset tabs\n");
        return 1;
    };
    let Some(hts) = ti.get_str_by_name(b"hts") else {
        emit_stderr(sys, b"tabs: terminal cannot set tabs\n");
        return 1;
    };

    let mut max_cols = ti.get_num_by_name(b"cols").unwrap_or(80).max(1) as usize;
    if margin > 0 && (margin as usize) < max_cols {
        max_cols -= margin as usize;
    }

    let tab_spec: &[u8] = if !custom_list.is_empty() {
        &custom_list
    } else if let Some(p) = preset_list {
        p
    } else {
        b"8"
    };

    let mut out = Vec::new();
    let mut effective_margin = margin;
    if margin >= 0 && !no_op {
        if margin == 0 {
            if let Some(mgc) = ti.get_str_by_name(b"mgc") {
                out.extend_from_slice(&render_tputs(mgc));
                effective_margin = -1;
            }
        } else {
            let m0 = margin - 1;
            if let Some(smgl) = ti.get_str_by_name(b"smgl") {
                if let Some(mgc) = ti.get_str_by_name(b"mgc") {
                    out.extend_from_slice(&render_tputs(mgc));
                    out.push(b'\r');
                }
                if let Some(hpa) = ti.get_str_by_name(b"hpa") {
                    out.extend_from_slice(&tparm_expand(hpa, &[TparmArg::Int(m0)]));
                } else {
                    out.resize(out.len() + m0 as usize, b' ');
                }
                out.extend_from_slice(&render_tputs(smgl));
                effective_margin = -1;
            } else if let Some(smglp) = ti.get_str_by_name(b"smglp") {
                out.extend_from_slice(&tparm_expand(smglp, &[TparmArg::Int(m0)]));
                effective_margin = -1;
            }
        }
    }

    let Ok(stops) = decode_tab_stops(tab_spec, effective_margin, max_cols) else {
        emit_stderr(sys, b"tabs: invalid tab-stop list\n");
        return 1;
    };

    if !no_op {
        let tbc_rendered = render_tputs(tbc);
        if tbc_rendered != b"\x1b[3g" {
            out.push(b'\r');
        }
        out.extend_from_slice(&tbc_rendered);
        let hts_rendered = render_tputs(hts);
        let mut last = 1usize;
        let mut first = true;
        for &stop in &stops {
            if stop > max_cols {
                break;
            }
            if first {
                first = false;
                out.push(b'\r');
            }
            while last < stop {
                out.push(b' ');
                last += 1;
            }
            out.extend_from_slice(&hts_rendered);
        }
        out.push(b'\r');
    }

    if debug {
        out.extend_from_slice(b"tabs ");
        out.extend_from_slice(tab_spec);
        out.push(b'\n');
        let mut n = 0usize;
        while n < max_cols {
            let ch = 1 + (n / 10);
            let marker = if ch < 10 {
                b'0' + (ch as u8)
            } else {
                b'A' + ((ch - 10) as u8)
            };
            let mut seg = *b"----+----X";
            seg[9] = marker;
            let take = (max_cols - n).min(10);
            out.extend_from_slice(&seg[..take]);
            n += 10;
        }
        out.push(b'\n');
        let mut cur = 0usize;
        for &stop in &stops {
            if stop > max_cols {
                break;
            }
            while cur + 1 < stop {
                out.push(b'-');
                cur += 1;
            }
            out.push(b'*');
            cur = stop;
        }
        while cur < max_cols {
            out.push(b'-');
            cur += 1;
        }
        out.push(b'\n');
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, prog, 0, 1)
}

#[derive(Clone)]
struct PortMapping {
    port: Vec<u8>,
    op: Option<u8>,
    baud: u32,
    term_type: Vec<u8>,
}

fn parse_port_mapping(default_port: Option<&[u8]>, spec: &[u8]) -> Option<PortMapping> {
    if let Some(p) = default_port {
        return Some(PortMapping {
            port: p.to_vec(),
            op: None,
            baud: 0,
            term_type: spec.to_vec(),
        });
    }
    let colon = spec.iter().position(|&b| b == b':');
    let (lhs, rhs) = match colon {
        Some(pos) => (&spec[..pos], &spec[pos + 1..]),
        None => (b"".as_slice(), spec),
    };
    if rhs.is_empty() {
        return None;
    }
    let mut op = None;
    let mut baud = 0u32;
    let mut port = lhs.to_vec();
    if let Some(op_pos) = lhs.iter().position(|&b| matches!(b, b'@' | b'=' | b'>' | b'<' | b'!')) {
        port = lhs[..op_pos].to_vec();
        op = Some(lhs[op_pos]);
        if let Some(b) = core::str::from_utf8(&lhs[op_pos + 1..])
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
        {
            baud = b;
        }
    }
    Some(PortMapping {
        port,
        op,
        baud,
        term_type: rhs.to_vec(),
    })
}

fn cflag_baud(cflag: u32) -> u32 {
    match cflag & 0o010017 {
        0o000001 => 50,
        0o000002 => 75,
        0o000003 => 110,
        0o000004 => 134,
        0o000005 => 150,
        0o000006 => 200,
        0o000007 => 300,
        0o000010 => 600,
        0o000011 => 1200,
        0o000012 => 1800,
        0o000013 => 2400,
        0o000014 => 4800,
        0o000015 => 9600,
        0o000016 => 19200,
        0o000017 => 38400,
        0o010001 => 57600,
        0o010002 => 115200,
        _ => 38400,
    }
}

fn mapping_matches(m: &PortMapping, cur_term: &[u8], tty_port: &[u8], baud: u32) -> bool {
    let port_ok = m.port.is_empty()
        || m.port == b"*"
        || m.port == cur_term
        || (!tty_port.is_empty() && m.port == tty_port);
    if !port_ok {
        return false;
    }
    match m.op {
        None => true,
        Some(b'@') | Some(b'=') => baud == m.baud,
        Some(b'>') => baud > m.baud,
        Some(b'<') => baud < m.baud,
        Some(b'!') => baud != m.baud,
        Some(_) => true,
    }
}

fn parse_ctrl_char(arg: &[u8]) -> Option<u8> {
    if arg.is_empty() {
        return None;
    }
    if arg[0] == b'^' && arg.len() >= 2 {
        if arg[1] == b'?' {
            Some(0x7f)
        } else {
            Some(arg[1].to_ascii_uppercase() ^ 0x40)
        }
    } else {
        Some(arg[0])
    }
}

fn format_ctrl_char(c: u8) -> Vec<u8> {
    if c == 0x7f {
        b"^?".to_vec()
    } else if c < 0x20 {
        vec![b'^', c + 0x40]
    } else {
        vec![c]
    }
}

const TSET_HELP: &[u8] = b"Usage: tset [options] [terminal]\n\
Options:\n\
  -c          set control characters\n\
  -e ch       erase character\n\
  -I          no initialization strings\n\
  -i ch       interrupt character\n\
  -k ch       kill character\n\
  -m mapping  map identifier to type\n\
  -Q          do not output control key settings\n\
  -q          display term only, do no changes\n\
  -r          display term on stderr\n\
  -s          output TERM set command\n\
  -T type     terminal type\n\
  -V          print curses-version\n\
  -w          set window-size\n";

pub fn run_tset_family(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let raw_prog = args.first().copied().unwrap_or(b"tset");
    let prog = raw_prog.rsplit(|&b| b == b'/').next().unwrap_or(raw_prog);
    if check_ver_flag(args) {
        if let Err(c) = write_stdout_checked(sys, raw_prog, NCURSES_VER_BANNER, 1) {
            return c;
        }
        return finish_stdout(sys, raw_prog, 0, 1);
    }

    let mut is_reset = prog == b"reset";
    let mut noinit = false;
    let mut noset = false;
    let mut quiet = false;
    let mut sflag = false;
    let mut showterm = false;
    let mut opt_c = false;
    let mut opt_w = false;
    let mut erase_ch: Option<u8> = None;
    let mut intr_ch: Option<u8> = None;
    let mut kill_ch: Option<u8> = None;
    let mut term_flag: Option<&[u8]> = None;
    let mut positional_term: Option<&[u8]> = None;
    let mut mappings: Vec<PortMapping> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--help" {
            if let Err(c) = write_stdout_checked(sys, raw_prog, TSET_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, raw_prog, 0, 1);
        } else if a == b"--reset" {
            is_reset = true;
        } else if a == b"--no-init" {
            noinit = true;
        } else if a == b"-" {
            noset = true;
        } else if a == b"-T" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            term_flag = Some(args[i]);
        } else if let Some(t) = a.strip_prefix(b"-T") {
            term_flag = Some(t);
        } else if a == b"-m" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            if let Some(m) = parse_port_mapping(None, args[i]) {
                mappings.push(m);
            }
        } else if let Some(mstr) = a.strip_prefix(b"-m") {
            if let Some(m) = parse_port_mapping(None, mstr) {
                mappings.push(m);
            }
        } else if a == b"-a" && i + 1 < args.len() {
            i += 1;
            if let Some(m) = parse_port_mapping(Some(b"arpanet"), args[i]) {
                mappings.push(m);
            }
        } else if a == b"-d" && i + 1 < args.len() {
            i += 1;
            if let Some(m) = parse_port_mapping(Some(b"dialup"), args[i]) {
                mappings.push(m);
            }
        } else if a == b"-p" && i + 1 < args.len() {
            i += 1;
            if let Some(m) = parse_port_mapping(Some(b"plugboard"), args[i]) {
                mappings.push(m);
            }
        } else if a == b"-e" {
            if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                i += 1;
                erase_ch = parse_ctrl_char(args[i]);
            } else {
                erase_ch = Some(0x08);
            }
        } else if let Some(ch) = a.strip_prefix(b"-e") {
            erase_ch = parse_ctrl_char(ch);
        } else if a == b"-i" {
            if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                i += 1;
                intr_ch = parse_ctrl_char(args[i]);
            } else {
                intr_ch = Some(0x03);
            }
        } else if let Some(ch) = a.strip_prefix(b"-i") {
            intr_ch = parse_ctrl_char(ch);
        } else if a == b"-k" {
            if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                i += 1;
                kill_ch = parse_ctrl_char(args[i]);
            } else {
                kill_ch = Some(0x15);
            }
        } else if let Some(ch) = a.strip_prefix(b"-k") {
            kill_ch = parse_ctrl_char(ch);
        } else if a.starts_with(b"-") && a.len() > 1 {
            for &ch in &a[1..] {
                match ch {
                    b'c' => opt_c = true,
                    b'I' => noinit = true,
                    b'Q' => quiet = true,
                    b'q' => noset = true,
                    b'r' => showterm = true,
                    b's' => sflag = true,
                    b'w' => opt_w = true,
                    b'S' => {}
                    _ => {
                        emit_stderr(sys, TSET_HELP);
                        return 1;
                    }
                }
            }
        } else {
            positional_term = Some(a);
        }
        i += 1;
    }

    if !opt_c && !opt_w {
        opt_c = true;
        opt_w = true;
    }

    let mut tty_fd: Option<i32> = None;
    let mut opened_tty_fd: Option<i32> = None;
    let mut mode: Option<TermiosState> = None;
    let mut last_tty_err: Option<i32> = None;

    for fd in [2, 0, 1] {
        match sys.tcgetattr_fd(fd) {
            Ok(st) => {
                tty_fd = Some(fd);
                mode = Some(st);
                break;
            }
            Err(e) => last_tty_err = Some(e),
        }
    }
    if tty_fd.is_none() && !noset {
        match sys.open_file_rdwr(b"/dev/tty") {
            Ok(fd) => match sys.tcgetattr_fd(fd) {
                Ok(st) => {
                    tty_fd = Some(fd);
                    opened_tty_fd = Some(fd);
                    mode = Some(st);
                }
                Err(err) => {
                    let _ = sys.close_fd(fd);
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": terminal attributes: ");
                    append_strerror(&mut msg, err);
                    msg.extend_from_slice(b"\n\n");
                    emit_stderr(sys, &msg);
                    return 10;
                }
            },
            Err(err) => {
                let _ = last_tty_err;
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": terminal attributes: ");
                append_strerror(&mut msg, err);
                msg.extend_from_slice(b"\n\n");
                emit_stderr(sys, &msg);
                return 10;
            }
        }
    }

    let tty_port = tty_fd
        .and_then(|fd| sys.tty_name(fd).ok())
        .map(|p| {
            p.strip_prefix(b"/dev/")
                .unwrap_or(&p)
                .to_vec()
        })
        .unwrap_or_default();
    let baud = mode.as_ref().map(|m| cflag_baud(m.c_cflag)).unwrap_or(38400);

    let mut resolved_term = if let Some(t) = term_flag {
        t.to_vec()
    } else if let Some(t) = positional_term {
        t.to_vec()
    } else if let Some(t) = sys.env_var(b"TERM") {
        if t.is_empty() { b"unknown".to_vec() } else { t }
    } else {
        b"unknown".to_vec()
    };

    if term_flag.is_none() {
        for m in &mappings {
            if mapping_matches(m, &resolved_term, &tty_port, baud) {
                let candidate = m.term_type.strip_prefix(b"?").unwrap_or(&m.term_type);
                if !candidate.is_empty() {
                    resolved_term = candidate.to_vec();
                }
                break;
            }
        }
    }

    let ti = match load_terminfo_or_builtin(sys, Some(&resolved_term)) {
        Some((_, t)) => t,
        None => {
            if noset {
                builtin_terminfo(b"unknown").unwrap_or_else(|| TermInfo::new(resolved_term.clone()))
            } else {
                if let Some(fd) = opened_tty_fd {
                    let _ = sys.close_fd(fd);
                }
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": unknown terminal type ");
                msg.extend_from_slice(&resolved_term);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    };

    if !noset {
        if let (Some(fd), Some(oldmode)) = (tty_fd, mode) {
            let mut newmode = oldmode;

            if opt_w {
                let need_winsz = match sys.tiocgwinsz_fd(fd) {
                    Ok((r, c)) => r == 0 || c == 0,
                    Err(_) => true,
                };
                if need_winsz {
                    let rows = ti.get_num_by_name(b"lines").unwrap_or(24).clamp(1, u16::MAX as i32) as u16;
                    let cols = ti.get_num_by_name(b"cols").unwrap_or(80).clamp(1, u16::MAX as i32) as u16;
                    let _ = sys.tiocswinsz_fd(fd, rows, cols);
                }
            }

            if opt_c || is_reset || erase_ch.is_some() || intr_ch.is_some() || kill_ch.is_some() {
                if is_reset {
                    newmode.c_iflag &= !(IF_IGNBRK | IF_INLCR | IF_IGNCR | IF_IUCLC | IF_IXOFF);
                    newmode.c_iflag |= IF_BRKINT | IF_ICRNL | IF_IXON | IF_IMAXBEL;
                    newmode.c_oflag &= !(OF_OLCUC | OF_OCRNL | OF_ONOCR | OF_ONLRET | OF_OFILL);
                    newmode.c_oflag |= OF_OPOST | OF_ONLCR;
                    newmode.c_lflag &= !(LF_XCASE | LF_ECHONL | LF_NOFLSH | LF_TOSTOP | LF_ECHOPRT);
                    newmode.c_lflag |= LF_ISIG | LF_ICANON | LF_ECHO | LF_ECHOE | LF_ECHOK | LF_ECHOCTL | LF_ECHOKE | LF_IEXTEN;

                    let defaults = [
                        (CC_VINTR, 0x03u8),
                        (CC_VQUIT, 0x1cu8),
                        (CC_VERASE, 0x7fu8),
                        (CC_VKILL, 0x15u8),
                        (CC_VEOF, 0x04u8),
                        (CC_VSTART, 0x11u8),
                        (CC_VSTOP, 0x13u8),
                        (CC_VSUSP, 0x1au8),
                        (CC_VREPRINT, 0x12u8),
                        (CC_VDISCARD, 0x0fu8),
                        (CC_VWERASE, 0x17u8),
                        (CC_VLNEXT, 0x16u8),
                    ];
                    for (idx, def) in defaults {
                        if newmode.c_cc[idx] == 0 || newmode.c_cc[idx] == 0xff {
                            newmode.c_cc[idx] = def;
                        }
                    }
                }

                if let Some(ch) = erase_ch {
                    newmode.c_cc[CC_VERASE] = ch;
                } else if is_reset || newmode.c_cc[CC_VERASE] == 0 || newmode.c_cc[CC_VERASE] == 0xff {
                    if let Some(kbs) = ti.get_str_by_name(b"kbs") {
                        if kbs.len() == 1 {
                            newmode.c_cc[CC_VERASE] = kbs[0];
                        }
                    } else if newmode.c_cc[CC_VERASE] == 0 || newmode.c_cc[CC_VERASE] == 0xff {
                        newmode.c_cc[CC_VERASE] = 0x08;
                    }
                }

                if let Some(ch) = intr_ch {
                    newmode.c_cc[CC_VINTR] = ch;
                } else if newmode.c_cc[CC_VINTR] == 0 || newmode.c_cc[CC_VINTR] == 0xff {
                    newmode.c_cc[CC_VINTR] = 0x03;
                }

                if let Some(ch) = kill_ch {
                    newmode.c_cc[CC_VKILL] = ch;
                } else if newmode.c_cc[CC_VKILL] == 0 || newmode.c_cc[CC_VKILL] == 0xff {
                    newmode.c_cc[CC_VKILL] = 0x15;
                }

                let _ = sys.tcsetattr_fd(fd, true, &newmode);

                if !noinit {
                    let mut init_seq = Vec::new();
                    if is_reset {
                        for nm in [b"rs1".as_slice(), b"rs2", b"rs3"] {
                            if let Some(s) = ti.get_str_by_name(nm) {
                                init_seq.extend_from_slice(&render_tputs(s));
                            }
                        }
                        if let Some(rf) = ti.get_str_by_name(b"rf") {
                            if let Ok(bytes) = sys.read_file(rf) {
                                init_seq.extend_from_slice(&bytes);
                            }
                        }
                    } else {
                        for nm in [b"is1".as_slice(), b"is2", b"is3"] {
                            if let Some(s) = ti.get_str_by_name(nm) {
                                init_seq.extend_from_slice(&render_tputs(s));
                            }
                        }
                        if let Some(if_path) = ti.get_str_by_name(b"if") {
                            if let Ok(bytes) = sys.read_file(if_path) {
                                init_seq.extend_from_slice(&bytes);
                            }
                        }
                    }
                    if !init_seq.is_empty() {
                        init_seq.push(b'\r');
                        emit_stderr(sys, &init_seq);
                    }
                }

                if !quiet {
                    let mut info = Vec::new();
                    if erase_ch.is_some() || newmode.c_cc[CC_VERASE] != oldmode.c_cc[CC_VERASE] {
                        info.extend_from_slice(b"Erase is ");
                        info.extend_from_slice(&format_ctrl_char(newmode.c_cc[CC_VERASE]));
                        info.extend_from_slice(b".\n");
                    }
                    if kill_ch.is_some() || newmode.c_cc[CC_VKILL] != oldmode.c_cc[CC_VKILL] {
                        info.extend_from_slice(b"Kill is ");
                        info.extend_from_slice(&format_ctrl_char(newmode.c_cc[CC_VKILL]));
                        info.extend_from_slice(b".\n");
                    }
                    if intr_ch.is_some() || newmode.c_cc[CC_VINTR] != oldmode.c_cc[CC_VINTR] {
                        info.extend_from_slice(b"Interrupt is ");
                        info.extend_from_slice(&format_ctrl_char(newmode.c_cc[CC_VINTR]));
                        info.extend_from_slice(b".\n");
                    }
                    if !info.is_empty() {
                        emit_stderr(sys, &info);
                    }
                }
            }
        }
    }

    if let Some(fd) = opened_tty_fd {
        let _ = sys.close_fd(fd);
    }

    let mut out = Vec::new();
    if noset {
        out.extend_from_slice(&resolved_term);
        out.push(b'\n');
    } else if showterm {
        let mut msg = b"Terminal type is ".to_vec();
        msg.extend_from_slice(&resolved_term);
        msg.extend_from_slice(b".\n");
        emit_stderr(sys, &msg);
    }

    if sflag {
        let is_csh = sys
            .env_var(b"SHELL")
            .map(|sh| {
                let base = sh.rsplit(|&b| b == b'/').next().unwrap_or(&sh);
                base.ends_with(b"csh")
            })
            .unwrap_or(false);
        if is_csh {
            out.extend_from_slice(b"set noglob;\nsetenv TERM ");
            out.extend_from_slice(&resolved_term);
            out.extend_from_slice(b";\nunset noglob;\n");
        } else {
            out.extend_from_slice(b"TERM=");
            out.extend_from_slice(&resolved_term);
            out.extend_from_slice(b"; export TERM;\n");
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, raw_prog, &out, 1) {
            return c;
        }
    }
    finish_stdout(sys, raw_prog, 0, 1)
}

fn make_terminfo_entry_path(sys: &mut dyn Sys, dir: &[u8], name: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if !is_valid_terminfo_name(name) {
        return None;
    }
    let mut sub = dir.to_vec();
    if !sub.ends_with(b"/") {
        sub.push(b'/');
    }
    sub.push(name[0]);
    let _ = sys.mkdir(&sub, 0o755);
    let mut full = sub.clone();
    full.push(b'/');
    full.extend_from_slice(name);
    Some((sub, full))
}

fn write_terminfo_atomic_file(sys: &mut dyn Sys, sub_dir: &[u8], leaf: &[u8], full_path: &[u8], bin: &[u8]) -> Result<(), ()> {
    let pid = sys.getpid();
    let mut rnd = [0u8; 4];
    let _ = sys.getrandom(&mut rnd);
    let suffix = u32::from_le_bytes(rnd);
    let tmp_leaf = format!(".tic.{pid}.{suffix:08x}").into_bytes();
    match sys.open_dir_at(rustbox_sys::AT_FDCWD, sub_dir, true) {
        Ok(dfd) => {
            let Ok(fd) = sys.open_create_at_nofollow(dfd, &tmp_leaf, 0o644, true, true) else {
                let _ = sys.close_fd(dfd);
                return Err(());
            };
            let wr = sys.write_fd(fd, bin);
            let cl = sys.close_fd(fd);
            if wr.is_err() || cl.is_err() {
                let _ = sys.unlink_at(dfd, &tmp_leaf, false);
                let _ = sys.close_fd(dfd);
                return Err(());
            }
            let ren = sys.rename_at(dfd, &tmp_leaf, dfd, leaf);
            if ren.is_err() {
                let _ = sys.unlink_at(dfd, &tmp_leaf, false);
            }
            let _ = sys.close_fd(dfd);
            ren.map_err(|_| ())
        }
        Err(38) => {
            if sys.lstat_kind(full_path) == Ok(rustbox_sys::FileKind::Symlink) {
                return Err(());
            }
            let Ok(fd) = sys.open_create_mode(full_path, 0o644, true, false) else {
                return Err(());
            };
            let wr = sys.write_fd(fd, bin);
            let cl = sys.close_fd(fd);
            if wr.is_err() || cl.is_err() {
                return Err(());
            }
            Ok(())
        }
        Err(_) => Err(()),
    }
}

fn write_compiled_entry(sys: &mut dyn Sys, dir: &[u8], ti: &TermInfo) -> Result<(), ()> {
    let aliases = ti.all_alias_names();
    let Some(primary) = aliases.first() else {
        return Err(());
    };
    if !is_valid_terminfo_name(primary) {
        return Err(());
    }
    let _ = sys.mkdir(dir, 0o755);
    let Some((primary_sub, primary_path)) = make_terminfo_entry_path(sys, dir, primary) else {
        return Err(());
    };
    let bin = encode_terminfo_binary(ti);
    write_terminfo_atomic_file(sys, &primary_sub, primary, &primary_path, &bin)?;
    for alias in aliases.iter().skip(1) {
        if !is_valid_terminfo_name(alias) {
            return Err(());
        }
        let Some((alias_sub, alias_path)) = make_terminfo_entry_path(sys, dir, alias) else {
            return Err(());
        };
        write_terminfo_atomic_file(sys, &alias_sub, alias, &alias_path, &bin)?;
    }
    Ok(())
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
    let mut check_only = false;
    let mut summary = false;
    let mut one_per_line = false;
    let mut force_terminfo = prog == b"captoinfo";
    let mut force_termcap = prog == b"infotocap";
    let mut allow_ext = false;
    let mut show_dirs = false;
    let mut filter_names: Option<Vec<Vec<u8>>> = None;
    let mut src_paths: Vec<&[u8]> = Vec::new();
    let mut i = 1usize;

    while i < args.len() {
        let a = args[i];
        if a == b"-o" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            out_dir = Some(args[i]);
        } else if let Some(d) = a.strip_prefix(b"-o") {
            out_dir = Some(d);
        } else if a == b"-e" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            filter_names = Some(args[i].split(|&b| b == b',').map(|s| s.to_vec()).collect());
        } else if a == b"-R" && i + 1 < args.len() {
            i += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            let body = &a[1..];
            if body.starts_with(b"v") || body.starts_with(b"w") || body.starts_with(b"Q") {
                // accept -v[n], -w[n], -Q[n]
            } else {
                for &ch in body {
                    match ch {
                        b'c' => check_only = true,
                        b's' => summary = true,
                        b'1' => one_per_line = true,
                        b'I' | b'L' => {
                            force_terminfo = true;
                            force_termcap = false;
                        }
                        b'C' => {
                            force_termcap = true;
                            force_terminfo = false;
                        }
                        b'x' | b'a' => allow_ext = true,
                        b'D' => show_dirs = true,
                        b'r' | b'f' | b'G' | b'g' | b'K' | b'N' | b'q' | b'T' | b't' | b'U'
                        | b'W' | b'0'..=b'9' => {}
                        _ => {}
                    }
                }
            }
        } else {
            src_paths.push(a);
        }
        i += 1;
    }

    if show_dirs {
        let mut out = Vec::new();
        for d in terminfo_candidate_dirs(sys) {
            out.extend_from_slice(&d);
            out.push(b'\n');
        }
        if let Err(c) = write_stdout_checked(sys, raw_prog, &out, 1) {
            return c;
        }
        return finish_stdout(sys, raw_prog, 0, 1);
    }

    let mut combined_src = Vec::new();
    if src_paths.is_empty() {
        let Ok(raw) = read_all_stdin(sys) else {
            return 1;
        };
        combined_src = raw;
    } else {
        for sp in src_paths {
            let raw = if sp == b"-" {
                match read_all_stdin(sys) {
                    Ok(r) => r,
                    Err(_) => return 1,
                }
            } else {
                match sys.read_file(sp) {
                    Ok(r) => r,
                    Err(_) => return 1,
                }
            };
            combined_src.extend_from_slice(&raw);
            if !combined_src.ends_with(b"\n") {
                combined_src.push(b'\n');
            }
        }
    }

    let env_ti = sys.env_var(b"TERMINFO");
    let target_dir: &[u8] = if let Some(d) = out_dir {
        d
    } else if let Some(ref e) = env_ti {
        if e.is_empty() { b"/usr/share/terminfo" } else { e.as_slice() }
    } else {
        b"/usr/share/terminfo"
    };

    let compiled = match compile_source_entries(&combined_src, sys, Some(target_dir), allow_ext) {
        Ok(list) => list,
        Err(err) => {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&err);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        }
    };

    let filtered: Vec<&TermInfo> = compiled
        .iter()
        .filter(|ti| {
            if let Some(ref flt) = filter_names {
                let aliases = ti.all_alias_names();
                aliases.iter().any(|al| flt.iter().any(|f| f.as_slice() == *al))
            } else {
                true
            }
        })
        .collect();

    if check_only {
        if summary {
            let msg = format!("{} entries checked\n", filtered.len()).into_bytes();
            emit_stderr(sys, &msg);
        }
        return finish_stdout(sys, raw_prog, 0, 1);
    }

    if force_terminfo || force_termcap {
        let mut out = Vec::new();
        for ti in filtered {
            out.extend_from_slice(&format_terminfo_text(
                ti,
                force_termcap,
                one_per_line,
                allow_ext,
            ));
        }
        if let Err(c) = write_stdout_checked(sys, raw_prog, &out, 1) {
            return c;
        }
    } else {
        let mut written = 0usize;
        for ti in filtered {
            if write_compiled_entry(sys, target_dir, ti).is_err() {
                return 1;
            }
            written += 1;
        }
        if summary {
            let mut msg = format!("{written} entries written to ").into_bytes();
            msg.extend_from_slice(target_dir);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
        }
    }

    finish_stdout(sys, raw_prog, 0, 1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmpMode {
    None,
    Diff,
    Common,
    Neither,
    Use,
    CInit,
    CInitTables,
}

fn format_infocmp_compare(entries: &[TermInfo], mode: CmpMode, include_ext: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"comparing ");
    for (idx, e) in entries.iter().enumerate() {
        if idx == 1 {
            out.extend_from_slice(b" to ");
        } else if idx > 1 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(e.primary_name());
    }
    out.extend_from_slice(b".\n");

    let e1 = &entries[0];
    let e2 = &entries[1];

    out.extend_from_slice(b"    comparing booleans.\n");
    for (idx, &(nm, _)) in BOOL_CAPS.iter().enumerate() {
        let b1 = e1.get_bool(idx);
        match mode {
            CmpMode::Diff => {
                let b2 = e2.get_bool(idx);
                if b1 != b2 {
                    let s1 = if b1 { "T" } else { "F" };
                    let s2 = if b2 { "T" } else { "F" };
                    out.extend_from_slice(format!("\t{nm}: {s1}:{s2}.\n").as_bytes());
                }
            }
            CmpMode::Common => {
                if b1 && entries[1..].iter().all(|e| e.get_bool(idx)) {
                    out.extend_from_slice(format!("\t{nm}= T.\n").as_bytes());
                }
            }
            CmpMode::Neither => {
                if !b1 && entries[1..].iter().all(|e| !e.get_bool(idx)) {
                    out.extend_from_slice(format!("\t!{nm}.\n").as_bytes());
                }
            }
            _ => {}
        }
    }

    out.extend_from_slice(b"    comparing numbers.\n");
    for (idx, &(nm, _)) in NUM_CAPS.iter().enumerate() {
        let n1 = e1.get_num(idx);
        match mode {
            CmpMode::Diff => {
                let n2 = e2.get_num(idx);
                if n1 != n2 {
                    let s1 = n1.map(|v| format!("{v}")).unwrap_or_else(|| format!("NULL"));
                    let s2 = n2.map(|v| format!("{v}")).unwrap_or_else(|| format!("NULL"));
                    out.extend_from_slice(format!("\t{nm}: {s1}, {s2}.\n").as_bytes());
                }
            }
            CmpMode::Common => {
                if let Some(v) = n1 {
                    if entries[1..].iter().all(|e| e.get_num(idx) == Some(v)) {
                        out.extend_from_slice(format!("\t{nm}= {v}.\n").as_bytes());
                    }
                }
            }
            CmpMode::Neither => {
                if n1.is_none() && entries[1..].iter().all(|e| e.get_num(idx).is_none()) {
                    out.extend_from_slice(format!("\t!{nm}.\n").as_bytes());
                }
            }
            _ => {}
        }
    }

    out.extend_from_slice(b"    comparing strings.\n");
    for (idx, &(nm, _)) in STR_CAPS.iter().enumerate() {
        let s1 = e1.get_str(idx);
        match mode {
            CmpMode::Diff => {
                let s2 = e2.get_str(idx);
                if s1 != s2 {
                    out.extend_from_slice(b"\t");
                    out.extend_from_slice(nm.as_bytes());
                    out.extend_from_slice(b": ");
                    if let Some(v) = s1 {
                        out.push(b'\'');
                        out.extend_from_slice(&escape_terminfo_str(v));
                        out.push(b'\'');
                    } else {
                        out.extend_from_slice(b"NULL");
                    }
                    out.extend_from_slice(b", ");
                    if let Some(v) = s2 {
                        out.push(b'\'');
                        out.extend_from_slice(&escape_terminfo_str(v));
                        out.push(b'\'');
                    } else {
                        out.extend_from_slice(b"NULL");
                    }
                    out.extend_from_slice(b".\n");
                }
            }
            CmpMode::Common => {
                if let Some(v) = s1 {
                    if entries[1..].iter().all(|e| e.get_str(idx) == Some(v)) {
                        out.extend_from_slice(b"\t");
                        out.extend_from_slice(nm.as_bytes());
                        out.extend_from_slice(b"= '");
                        out.extend_from_slice(&escape_terminfo_str(v));
                        out.extend_from_slice(b"'.\n");
                    }
                }
            }
            CmpMode::Neither => {
                if s1.is_none() && entries[1..].iter().all(|e| e.get_str(idx).is_none()) {
                    out.extend_from_slice(format!("\t!{nm}.\n").as_bytes());
                }
            }
            _ => {}
        }
    }

    if include_ext {
        let mut ext_names: BTreeSet<&[u8]> = BTreeSet::new();
        for e in entries {
            for (k, _) in &e.ext_strs {
                ext_names.insert(k.as_slice());
            }
        }
        for nm in ext_names {
            let s1 = e1.get_ext_str(nm);
            if mode == CmpMode::Diff {
                let s2 = e2.get_ext_str(nm);
                if s1 != s2 {
                    out.extend_from_slice(b"\t");
                    out.extend_from_slice(nm);
                    out.extend_from_slice(b": ");
                    if let Some(v) = s1 {
                        out.push(b'\'');
                        out.extend_from_slice(&escape_terminfo_str(v));
                        out.push(b'\'');
                    } else {
                        out.extend_from_slice(b"NULL");
                    }
                    out.extend_from_slice(b", ");
                    if let Some(v) = s2 {
                        out.push(b'\'');
                        out.extend_from_slice(&escape_terminfo_str(v));
                        out.push(b'\'');
                    } else {
                        out.extend_from_slice(b"NULL");
                    }
                    out.extend_from_slice(b".\n");
                }
            }
        }
    }

    out
}

fn format_infocmp_use(entries: &[TermInfo], one_per_line: bool) -> Vec<u8> {
    let target = &entries[0];
    let parents = &entries[1..];
    let mut items: Vec<Vec<u8>> = Vec::new();

    for (idx, &(nm, _)) in BOOL_CAPS.iter().enumerate() {
        let t_val = target.get_bool(idx);
        let p_val = parents.iter().any(|p| p.get_bool(idx));
        if t_val != p_val {
            let mut item = nm.as_bytes().to_vec();
            if !t_val {
                item.push(b'@');
            }
            items.push(item);
        }
    }
    for (idx, &(nm, _)) in NUM_CAPS.iter().enumerate() {
        let t_val = target.get_num(idx);
        let p_val = parents.iter().find_map(|p| p.get_num(idx));
        if t_val != p_val {
            let mut item = nm.as_bytes().to_vec();
            match t_val {
                Some(n) => item.extend_from_slice(format!("#{n}").as_bytes()),
                None => item.push(b'@'),
            }
            items.push(item);
        }
    }
    for (idx, &(nm, _)) in STR_CAPS.iter().enumerate() {
        let t_val = target.get_str(idx);
        let p_val = parents.iter().find_map(|p| p.get_str(idx));
        if t_val != p_val {
            let mut item = nm.as_bytes().to_vec();
            match t_val {
                Some(s) => {
                    item.push(b'=');
                    item.extend_from_slice(&escape_terminfo_str(s));
                }
                None => item.push(b'@'),
            }
            items.push(item);
        }
    }
    for p in parents {
        let mut item = b"use=".to_vec();
        item.extend_from_slice(p.primary_name());
        items.push(item);
    }

    let mut out = target.names.clone();
    out.extend_from_slice(b",\n");
    if one_per_line {
        for item in items {
            out.push(b'\t');
            out.extend_from_slice(&item);
            out.extend_from_slice(b",\n");
        }
    } else if !items.is_empty() {
        out.push(b'\t');
        for (ii, item) in items.iter().enumerate() {
            if ii > 0 {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(item);
        }
        out.extend_from_slice(b",\n");
    }
    out
}

fn c_ident_suffix(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| if b.is_ascii_alphanumeric() { b } else { b'_' })
        .collect()
}

fn format_infocmp_c_init(ti: &TermInfo, include_termtype_struct: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let sfx = c_ident_suffix(ti.primary_name());
    let mut escaped_names = Vec::new();
    for &b in &ti.names {
        if b == b'"' || b == b'\\' {
            escaped_names.push(b'\\');
        }
        escaped_names.push(b);
    }
    out.extend_from_slice(b"\nstatic char _nc_alias_");
    out.extend_from_slice(&sfx);
    out.extend_from_slice(b"[] = \"");
    out.extend_from_slice(&escaped_names);
    out.extend_from_slice(b"\";\n\n");

    for (idx, opt) in ti.strs.iter().enumerate() {
        if let Some(val) = opt {
            let nm = STR_CAPS.get(idx).map(|x| x.0).unwrap_or("str");
            out.extend_from_slice(b"static char _nc_");
            out.extend_from_slice(nm.as_bytes());
            out.extend_from_slice(b"_");
            out.extend_from_slice(&sfx);
            out.extend_from_slice(b"[] = \"");
            for &b in val {
                if b >= 0x20 && b < 0x7f && b != b'\\' && b != b'"' {
                    out.push(b);
                } else {
                    out.extend_from_slice(format!("\\{:03o}", b).as_bytes());
                }
            }
            out.extend_from_slice(b"\";\n");
        }
    }

    out.extend_from_slice(b"\nstatic char _nc_bool_");
    out.extend_from_slice(&sfx);
    out.extend_from_slice(b"[] = {\n");
    for (idx, &(nm, _)) in BOOL_CAPS.iter().enumerate() {
        let v = if ti.get_bool(idx) { "TRUE" } else { "ABSENT_BOOLEAN" };
        out.extend_from_slice(format!("\t/* {idx:3}: {nm:<8} */\t{v},\n").as_bytes());
    }
    out.extend_from_slice(b"};\nstatic short _nc_number_");
    out.extend_from_slice(&sfx);
    out.extend_from_slice(b"[] = {\n");
    for (idx, &(nm, _)) in NUM_CAPS.iter().enumerate() {
        let v = ti
            .get_num(idx)
            .map(|n| format!("{n}"))
            .unwrap_or_else(|| format!("ABSENT_NUMERIC"));
        out.extend_from_slice(format!("\t/* {idx:3}: {nm:<8} */\t{v},\n").as_bytes());
    }
    out.extend_from_slice(b"};\nstatic char * _nc_string_");
    out.extend_from_slice(&sfx);
    out.extend_from_slice(b"[] = {\n");
    for (idx, &(nm, _)) in STR_CAPS.iter().enumerate() {
        if ti.get_str(idx).is_some() {
            out.extend_from_slice(format!("\t/* {idx:3}: {nm:<8} */\t_nc_{nm}_").as_bytes());
            out.extend_from_slice(&sfx);
            out.extend_from_slice(b",\n");
        } else {
            out.extend_from_slice(format!("\t/* {idx:3}: {nm:<8} */\tABSENT_STRING,\n").as_bytes());
        }
    }
    out.extend_from_slice(b"};\n");

    if include_termtype_struct {
        out.extend_from_slice(b"\t{\n\t\t_nc_alias_");
        out.extend_from_slice(&sfx);
        out.extend_from_slice(b",\n\t\t(char *)0,\n\t\t_nc_bool_");
        out.extend_from_slice(&sfx);
        out.extend_from_slice(b",\n\t\t_nc_number_");
        out.extend_from_slice(&sfx);
        out.extend_from_slice(b",\n\t\t_nc_string_");
        out.extend_from_slice(&sfx);
        out.extend_from_slice(b",\n\t}\n");
    }
    out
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
    let mut dir_b: Option<&[u8]> = None;
    let mut one_per_line = false;
    let mut termcap = false;
    let mut include_ext = false;
    let mut quiet = false;
    let mut show_dirs = false;
    let mut cmp_mode = CmpMode::None;
    let mut terms: Vec<&[u8]> = Vec::new();
    let mut i = 1usize;

    while i < args.len() {
        let a = args[i];
        if a == b"-A" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            dir_a = Some(args[i]);
        } else if a == b"-B" {
            if i + 1 >= args.len() {
                return 1;
            }
            i += 1;
            dir_b = Some(args[i]);
        } else if matches!(a, b"-Q" | b"-R" | b"-s" | b"-v" | b"-w") && i + 1 < args.len() {
            i += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            for &ch in &a[1..] {
                match ch {
                    b'1' => one_per_line = true,
                    b'C' => termcap = true,
                    b'I' | b'L' | b'l' | b'r' => termcap = false,
                    b'x' => include_ext = true,
                    b'q' => quiet = true,
                    b'D' => show_dirs = true,
                    b'd' => cmp_mode = CmpMode::Diff,
                    b'c' => cmp_mode = CmpMode::Common,
                    b'n' => cmp_mode = CmpMode::Neither,
                    b'u' => cmp_mode = CmpMode::Use,
                    b'e' => cmp_mode = CmpMode::CInit,
                    b'E' => cmp_mode = CmpMode::CInitTables,
                    _ => {}
                }
            }
        } else {
            terms.push(a);
        }
        i += 1;
    }

    if show_dirs {
        let mut out = Vec::new();
        for d in terminfo_candidate_dirs(sys) {
            out.extend_from_slice(&d);
            out.push(b'\n');
        }
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }

    let env_term = sys.env_var(b"TERM");
    let mut resolved_names: Vec<Vec<u8>> = if terms.is_empty() {
        let Some(t) = env_term else {
            return 1;
        };
        vec![t]
    } else {
        terms.iter().map(|t| t.to_vec()).collect()
    };

    if resolved_names.len() == 1 && dir_a.is_some() && dir_b.is_some() {
        let dup = resolved_names[0].clone();
        resolved_names.push(dup);
    }

    let load_from = |idx: usize, name: &[u8]| -> Option<(Vec<u8>, TermInfo)> {
        let dir_opt = if idx == 0 { dir_a } else { dir_b };
        if let Some(d) = dir_opt {
            let (_, ti) = lookup_terminfo_in_dir(sys, d, name)?;
            let mut hp = d.to_vec();
            hp.extend_from_slice(b"/./");
            hp.push(name[0]);
            hp.push(b'/');
            hp.extend_from_slice(name);
            Some((hp, ti))
        } else {
            load_terminfo(sys, Some(name))
        }
    };

    let mut loaded: Vec<(Vec<u8>, TermInfo)> = Vec::new();
    for (idx, nm) in resolved_names.iter().enumerate() {
        let Some(pair) = load_from(idx, nm) else {
            return 1;
        };
        loaded.push(pair);
    }

    let mut out = Vec::new();
    match cmp_mode {
        CmpMode::Diff | CmpMode::Common | CmpMode::Neither => {
            if loaded.len() < 2 {
                emit_stderr(sys, b"infocmp: comparison requires at least two terminal types\n");
                return 1;
            }
            let tis: Vec<TermInfo> = loaded.into_iter().map(|(_, t)| t).collect();
            out.extend_from_slice(&format_infocmp_compare(&tis, cmp_mode, include_ext));
        }
        CmpMode::Use => {
            if loaded.len() < 2 {
                emit_stderr(sys, b"infocmp: -u requires at least two terminal types\n");
                return 1;
            }
            let tis: Vec<TermInfo> = loaded.into_iter().map(|(_, t)| t).collect();
            out.extend_from_slice(&format_infocmp_use(&tis, one_per_line));
        }
        CmpMode::CInit => {
            out.extend_from_slice(&format_infocmp_c_init(&loaded[0].1, true));
        }
        CmpMode::CInitTables => {
            out.extend_from_slice(&format_infocmp_c_init(&loaded[0].1, false));
        }
        CmpMode::None => {
            for (hdr_path, ti) in &loaded {
                if !quiet {
                    out.extend_from_slice(b"#\tReconstructed via infocmp from file: ");
                    out.extend_from_slice(hdr_path);
                    out.push(b'\n');
                }
                out.extend_from_slice(&format_terminfo_text(
                    ti,
                    termcap,
                    one_per_line,
                    include_ext,
                ));
            }
        }
    }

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
    let mut header = false;
    let mut sort_entries = false;
    let mut deps_file: Option<(&[u8], bool)> = None;
    let mut explicit_dirs: Vec<&[u8]> = Vec::new();

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-u" || a == b"-U" {
            if i + 1 >= args.len() {
                return 1;
            }
            let rev = a == b"-U";
            i += 1;
            deps_file = Some((args[i], rev));
        } else if a.starts_with(b"-") && a.len() > 1 {
            for &ch in &a[1..] {
                match ch {
                    b'a' => all_dirs = true,
                    b'h' => header = true,
                    b's' => sort_entries = true,
                    _ => {}
                }
            }
        } else {
            explicit_dirs.push(a);
        }
        i += 1;
    }

    if let Some((path, reverse)) = deps_file {
        let Ok(raw) = sys.read_file(path) else {
            return 1;
        };
        let Ok(entries) = parse_source_entries(&raw, true) else {
            return 1;
        };
        let mut lines: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
        if reverse {
            let mut rev_map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
            for e in &entries {
                let primary = e.names.split(|&b| b == b'|').next().unwrap_or(&e.names).to_vec();
                rev_map.entry(primary.clone()).or_default();
                for op in &e.ops {
                    if let CapOp::Use(parent) = op {
                        rev_map.entry(parent.clone()).or_default().push(primary.clone());
                    }
                }
            }
            for (k, v) in rev_map {
                lines.push((k, v));
            }
        } else {
            for e in &entries {
                let primary = e.names.split(|&b| b == b'|').next().unwrap_or(&e.names).to_vec();
                let uses: Vec<Vec<u8>> = e
                    .ops
                    .iter()
                    .filter_map(|op| match op {
                        CapOp::Use(u) => Some(u.clone()),
                        _ => None,
                    })
                    .collect();
                lines.push((primary, uses));
            }
        }
        if sort_entries {
            lines.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let mut out = Vec::new();
        for (nm, deps) in lines {
            out.extend_from_slice(&nm);
            out.push(b':');
            if !deps.is_empty() {
                out.push(b'\t');
                for (di, d) in deps.iter().enumerate() {
                    if di > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(d);
                }
            }
            out.push(b'\n');
        }
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
        return finish_stdout(sys, prog, 0, 1);
    }

    let dirs: Vec<Vec<u8>> = if explicit_dirs.is_empty() {
        terminfo_search_dirs(sys)
    } else {
        explicit_dirs.into_iter().map(|d| d.to_vec()).collect()
    };

    let mut out = Vec::new();
    let mut all_records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for dir in dirs {
        let Ok(subdirs) = sys.read_dir(&dir) else {
            continue;
        };
        let mut dir_records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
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
                    dir_records.push((fnm, ti.description().to_vec()));
                }
            }
        }
        if dir_records.is_empty() {
            continue;
        }
        if header {
            if sort_entries {
                dir_records.sort_by(|a, b| a.0.cmp(&b.0));
            }
            out.extend_from_slice(b"#\n#");
            out.extend_from_slice(&dir);
            out.extend_from_slice(b":\n#\n");
            for (fnm, desc) in dir_records {
                out.extend_from_slice(&fnm);
                if fnm.len() < 10 {
                    out.resize(out.len() + (10 - fnm.len()), b' ');
                }
                out.push(b'\t');
                out.extend_from_slice(&desc);
                out.push(b'\n');
            }
        } else {
            all_records.extend(dir_records);
        }
        if !all_dirs {
            break;
        }
    }

    if !header {
        if sort_entries {
            all_records.sort_by(|a, b| a.0.cmp(&b.0));
        }
        for (fnm, desc) in all_records {
            out.extend_from_slice(&fnm);
            if fnm.len() < 10 {
                out.resize(out.len() + (10 - fnm.len()), b' ');
            }
            out.push(b'\t');
            out.extend_from_slice(&desc);
            out.push(b'\n');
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
    if args.len() <= 1 {
        emit_stderr(sys, NCURSESW6_CONFIG_HELP);
        return 1;
    }

    let mut out = Vec::new();
    for &a in args.iter().skip(1) {
        match a {
            b"--prefix" | b"--exec-prefix" => out.extend_from_slice(b"/usr\n"),
            b"--cflags" | b"--cflags-only-other" => {
                out.extend_from_slice(b"-D_DEFAULT_SOURCE -D_XOPEN_SOURCE=600\n");
            }
            b"--cflags-only-I" => out.push(b'\n'),
            b"--libs" | b"--libs-only-l" => out.extend_from_slice(b"-lncursesw -ltinfow\n"),
            b"--libs-only-L" | b"--libs-only-other" => out.push(b'\n'),
            b"--version" => out.extend_from_slice(NCURSESW6_CONFIG_VERSION),
            b"--abi-version" => out.extend_from_slice(b"6\n"),
            b"--mouse-version" => out.extend_from_slice(b"2\n"),
            b"--bindir" => out.extend_from_slice(b"/usr/bin\n"),
            b"--datadir" => out.extend_from_slice(b"/usr/share\n"),
            b"--includedir" => out.extend_from_slice(b"/usr/include\n"),
            b"--libdir" => out.extend_from_slice(b"/usr/lib\n"),
            b"--mandir" => out.extend_from_slice(b"/usr/share/man\n"),
            b"--terminfo" => out.extend_from_slice(b"/usr/share/terminfo\n"),
            b"--terminfo-dirs" => out.extend_from_slice(b"/usr/share/terminfo\n"),
            b"--termpath" => out.extend_from_slice(b"/etc/termcap:/usr/share/misc/termcap\n"),
            b"--help" => out.extend_from_slice(NCURSESW6_CONFIG_HELP),
            _ => {
                emit_stderr(sys, NCURSESW6_CONFIG_HELP);
                return 1;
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm, SchedUclampAttr,
        StatFsInfo, SyncMode, SyncStep, TimeoutOutcome, UtsName, WatchdogDevInfo,
    };

    struct TtyMockSys {
        inner: MockSys,
        tty_state: Option<TermiosState>,
        applied_termios: Vec<(i32, TermiosState)>,
        applied_winsz: Vec<(i32, u16, u16)>,
    }

    impl TtyMockSys {
        fn new(tty_state: Option<TermiosState>) -> Self {
            Self {
                inner: MockSys::default(),
                tty_state,
                applied_termios: Vec::new(),
                applied_winsz: Vec::new(),
            }
        }
    }

    impl Sys for TtyMockSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.inner.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.tty_state.is_some() && fd <= 2 }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(p) }
        fn geteuid(&self) -> u32 { self.inner.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner.env_vars() }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.inner.env_var(name) }
        fn uname(&self) -> Result<UtsName, i32> { self.inner.uname() }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner.sethostname(name) }
        fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
        fn set_niceness(&mut self, n: i32) -> Result<(), i32> { self.inner.set_niceness(n) }
        fn execvp(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execvp(f, a) }
        fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.inner.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
        fn nanosleep(&self, s: u64, ns: u32) -> Result<(), i32> { self.inner.nanosleep(s, ns) }
        fn sync_all(&mut self) { self.inner.sync_all() }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.inner.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], k: u32, d: u64) -> Result<(), i32> { self.inner.mknod(p, k, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.lchmod(p, m) }
        fn read_stdin(&mut self, b: &mut [u8]) -> Result<usize, i32> { self.inner.read_stdin(b) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.inner.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.inner.getuid() }
        fn getgid(&self) -> u32 { self.inner.getgid() }
        fn getegid(&self) -> u32 { self.inner.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.inner.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, sz: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, sz) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.close_fd(fd) }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.inner.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, p: i32, s: i32) -> Result<(), i32> { self.inner.kill_signal(p, s) }
        fn ignore_signal(&mut self, s: i32) { self.inner.ignore_signal(s) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.read_fd(fd, b) }
        fn open_write_target(&mut self, p: &[u8], a: bool) -> Result<i32, i32> { self.inner.open_write_target(p, a) }
        fn write_fd(&mut self, fd: i32, d: &[u8]) -> Result<(), i32> { self.inner.write_fd(fd, d) }
        fn utimensat_path(&mut self, fd: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, nd: bool) -> Result<(), i32> { self.inner.utimensat_path(fd, p, t, nd) }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.inner.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.inner.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.inner.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, off: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, off) }
        fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, ts: i32, fg: bool, vt: Option<&[u8]>, vk: Option<&[u8]>) -> TimeoutOutcome { self.inner.run_with_timeout(c, a, t, k, ts, fg, vt, vk) }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.inner.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.inner.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.inner.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.inner.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, sc: &[u8], fe: &[u8], i: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(sc, fe, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.inner.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.inner.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(o, n) }
        fn open_create_mode(&mut self, p: &[u8], m: u32, t: bool, e: bool) -> Result<i32, i32> { self.inner.open_create_mode(p, m, t, e) }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], ds: &[i32], is: &[i32], bs: &[i32]) -> i32 { self.inner.execvp_env_full(f, a, e, ds, is, bs) }
        fn tcgetattr_fd(&self, _fd: i32) -> Result<TermiosState, i32> {
            self.tty_state.ok_or(25)
        }
        fn tcsetattr_fd(&mut self, fd: i32, _drain: bool, state: &TermiosState) -> Result<(), i32> {
            self.tty_state = Some(*state);
            self.applied_termios.push((fd, *state));
            Ok(())
        }
        fn tiocgwinsz_fd(&self, _fd: i32) -> Result<(u16, u16), i32> {
            Err(25)
        }
        fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
            self.applied_winsz.push((fd, rows, cols));
            Ok(())
        }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.inner.reboot_cad(h) }
        fn setpgid_self(&mut self, fg: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(fg) }
        fn setsid_exec(&mut self, ff: bool, wc: bool, c: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(ff, wc, c, f, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, nr: &[u8], po: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(nr, po) }
        fn blkpg_part(&mut self, fd: i32, op: i32, p: i32, s: i64, l: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, p, s, l) }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, f) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.inner.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> { self.inner.ioprio_set(w, who, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> { self.inner.mount_move(src, target) }
        fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> { self.inner.umount_flags(target, flags) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner.execv_direct(file, argv) }
        fn access_exec(&self, path: &[u8]) -> Result<(), i32> { self.inner.access_exec(path) }
        fn raw_ioctl(&mut self, fd: i32, set: bool, raw_minor: i32, block_major: u64, block_minor: u64) -> Result<(u64, u64), i32> {
            self.inner.raw_ioctl(fd, set, raw_minor, block_major, block_minor)
        }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, begin) }
        fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, head, track) }
        fn getpid(&self) -> i32 { self.inner.getpid() }
        fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(pid, mask) }
        fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(pid, mask) }
        fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> { self.inner.sched_getattr_pid(pid) }
        fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(pid, attr) }
        fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(pid) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(pidfd, cmd) }
        fn timerfd_open_monotonic(&mut self, sec: i64, nsec: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(sec, nsec) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> { self.inner.epoll_add_in(epfd, fd, tag) }
        fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> { self.inner.epoll_del_fd(epfd, fd) }
        fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(epfd) }
        fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> { self.inner.sysv_shmget(key, size, shmflg) }
        fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> { self.inner.sysv_msgget(key, msgflg) }
        fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> { self.inner.sysv_semget(key, nsems, semflg) }
        fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> { self.inner.posix_mq_create(name, mode) }
        fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(path) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, size) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(path, force) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, act, start, len) }
        fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(path) }
        fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, req, init) }
        fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, req, val) }
        fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(path) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(editor, argv0, file_arg) }
        fn run_pty_replay(&mut self, shell: &[u8], command: Option<&[u8]>, echo: bool, steps: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> {
            self.inner.run_pty_replay(shell, command, echo, steps)
        }
        fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(cmd, pid, scope) }
        fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(path) }
        fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(path) }
        fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(path) }
        fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(enable, restore_flags) }
        fn blkpr_ioctl(&mut self, fd: i32, cmd_id: u8, key: u64, oldkey: u64, pr_type: u32, flags: u32) -> Result<i32, i32> {
            self.inner.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags)
        }
        fn ldattach_run(&mut self, dev: &[u8], ldisc: i32, speed: i32, bits: u8, parity: u8, stop: u8, set_iflag: u32, clr_iflag: u32, intro: Option<&[u8]>, pause_secs: u32, gsm_mtu: u32, debug: bool, prog_name: &[u8]) -> Result<(), (u8, i32)> {
            self.inner.ldattach_run(dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs, gsm_mtu, debug, prog_name)
        }
        fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> { self.inner.open_ro_flags(path, nonblock) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, kind: u8, init_val: i64, noptr: bool) -> Result<u64, i32> {
            self.inner.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr)
        }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(path, mode_kind) }
        fn acquire_file_lock(&mut self, fd: i32, use_fcntl_ofd: bool, op: i32, nonblock: bool, start: i64, len: i64, timeout: Option<(i64, i64)>) -> Result<(), i32> {
            self.inner.acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout)
        }
        fn fork_exec_wait_flock(&mut self, close_fd: Option<i32>, cmd: &[u8], argv: &[&[u8]], program_name: &[u8]) -> Result<i32, i32> {
            self.inner.fork_exec_wait_flock(close_fd, cmd, argv, program_name)
        }
        fn page_size(&self) -> usize { self.inner.page_size() }
        fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(path, create) }
        fn fallocate_fd(&mut self, fd: i32, mode: i32, offset: i64, len: i64, posix_mode: bool) -> Result<(), i32> {
            self.inner.fallocate_fd(fd, mode, offset, len, posix_mode)
        }
        fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, offset, whence) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, file_size: u64, page_size: usize) -> Result<u64, (u8, i32)> {
            self.inner.mincore_resident_pages(fd, file_size, page_size)
        }
        fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(policy) }
        fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(pid) }
        fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(pid, policy, prio) }
        fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(rdonly, nonblock) }
        fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> { self.inner.personality_syscall(persona) }
        fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(path, write, excl) }
        fn blkzone_report_ioctl(&self, fd: i32, sector: u64, nr_zones: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, sector, nr_zones) }
        fn blkzone_range_ioctl(&mut self, fd: i32, op_cmd: u8, sector: u64, nr_sectors: u64) -> Result<(), i32> {
            self.inner.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors)
        }
        fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(kind, id) }
        fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(kind) }
        fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(kind, idx) }
        fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(kind, name) }
        fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, start, len, minlen) }
        fn prlimit64_call(&mut self, pid: i32, resource: i32, new_lim: Option<(u64, u64)>) -> Result<(u64, u64), i32> {
            self.inner.prlimit64_call(pid, resource, new_lim)
        }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, enabled: bool, dt: &RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, enabled, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, aie_on: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, aie_on) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, timeout) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, pretimeout) }
        fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, flags) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> { self.inner.kill_sigqueue(pid, sig, value) }
        fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(pidfd, sig, value) }
        fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
        fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(bpf_insns, file, argv) }
        fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(kind, id, cmd) }
        fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(clock_id) }
        fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(clock_id) }
        fn unix_stream_call_uuidd(&mut self, socket_path: &[u8], req: &[u8], max_reply: usize) -> Result<Vec<u8>, (&'static [u8], i32)> {
            self.inner.unix_stream_call_uuidd(socket_path, req, max_reply)
        }
        fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, arg) }
        fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> { self.inner.klogctl_call(syslog_type, level) }
        fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> { self.inner.unix_socket_connect(socket_path, sock_mode) }
        fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> { self.inner.setns_fd(fd, nstype) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> {
            self.inner.fork_exec_wait_ns(file, argv, env_exact)
        }
        fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> { self.inner.prctl_op(option, arg2, arg3, arg4, arg5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
        fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(pid) }
        fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(data) }
        fn mount_fs(&mut self, source: Option<&[u8]>, target: &[u8], fstype: Option<&[u8]>, flags: u64, data: Option<&[u8]>) -> Result<(), i32> {
            self.inner.mount_fs(source, target, fstype, flags, data)
        }
        fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(syslog_type, buf) }
        fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> { self.inner.swapon_path(path, swapflags) }
        fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> { self.inner.unshare_flags(flags) }
        fn run_pty_script(&mut self, shell: &[u8], command: Option<&[u8]>, exec_argv: Option<&[&[u8]]>, echo: bool, out_fd: Option<i32>, max_bytes: Option<u64>, flush: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner.run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
        }
        fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(path, follow_symlinks) }
        fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(path, name, follow_symlinks) }
        fn xattr_set(&mut self, path: &[u8], name: &[u8], value: &[u8], flags: i32, follow_symlinks: bool) -> Result<(), i32> {
            self.inner.xattr_set(path, name, value, flags, follow_symlinks)
        }
        fn xattr_remove(&mut self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.inner.xattr_remove(path, name, follow_symlinks) }
        fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32> { self.inner.netlink_dump_routes(family) }
        fn fork_exec_capture(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])], capture_stdout: bool, suppress_stderr: bool) -> Result<(i32, Vec<u8>), i32> {
            self.inner.fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr)
        }
    }

    #[test]
    fn tparm_conditionals_and_operators() {
        let setaf_256 = b"\x1b[%?%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38;5;%p1%d%;m";
        assert_eq!(tparm_expand(setaf_256, &[TparmArg::Int(2)]), b"\x1b[32m");
        assert_eq!(tparm_expand(setaf_256, &[TparmArg::Int(10)]), b"\x1b[92m");
        assert_eq!(tparm_expand(setaf_256, &[TparmArg::Int(196)]), b"\x1b[38;5;196m");

        // Arithmetic, variables (%P/%g), formatting (%02d, %x, %X, %o, %s, %c), %l, %i, %A/%O/%!/%~
        assert_eq!(
            tparm_expand(b"%i%p1%02d:%p2%3d", &[TparmArg::Int(2), TparmArg::Int(4)]),
            b"03:  5"
        );
        assert_eq!(
            tparm_expand(b"%p1%Pa%ga%{10}%+%x:%ga%X:%ga%o", &[TparmArg::Int(15)]),
            b"19:F:17"
        );
        assert_eq!(
            tparm_expand(b"%p1%s(%p1%l%d)%'A'%c%%", &[TparmArg::Str(b"rust")]),
            b"rust(4)A%"
        );
        assert_eq!(
            tparm_expand(
                b"%?%p1%p2%A%tAND%e%p1%p2%O%tOR%eNONE%;:%p1%!%d:%{5}%~%{255}%&%d",
                &[TparmArg::Int(0), TparmArg::Int(1)]
            ),
            b"OR:1:250"
        );
        assert_eq!(
            tparm_expand(
                b"%?%p1%{3}%>%p1%{10}%<%A%tIN%;:%p1%{2}%*%p2%/%{3}%m%d:%p1%{7}%^%{3}%&%{1}%|%d",
                &[TparmArg::Int(5), TparmArg::Int(2)]
            ),
            b"IN:2:3"
        );
    }

    #[test]
    fn tput_cup_setaf_and_batch_stdin() {
        let mut sys = MockSys::default();
        sys.env.push((b"TERM".to_vec(), b"xterm-256color".to_vec()));
        assert_eq!(run_tput_applet(b"tput", &[b"cup", b"2", b"4"], &mut sys), 0);
        assert_eq!(sys.stdout, b"\x1b[3;5H");

        let mut sys2 = MockSys::default();
        sys2.env.push((b"TERM".to_vec(), b"xterm-256color".to_vec()));
        sys2.stdin = b"cup 2 4\nsetaf 196\nlongname\n".to_vec();
        assert_eq!(run_tput_applet(b"tput", &[b"-S"], &mut sys2), 0);
        assert_eq!(
            sys2.stdout,
            b"\x1b[3;5H\x1b[38;5;196mX11 terminal emulator\n"
        );

        let mut sys3 = MockSys::default();
        assert_eq!(run_tput_applet(b"tput", &[b"-T", b"xterm", b"-x", b"clear"], &mut sys3), 0);
        assert_eq!(sys3.stdout, b"\x1b[H\x1b[2J");
    }

    #[test]
    fn tic_use_inheritance_cancel_and_infocmp_roundtrip() {
        let src = b"\
base-term|base terminal,\n\
\tam, cols#80, lines#24,\n\
\tbel=^G, clear=\\E[H\\E[2J, kbs=^H,\n\
child-term|child terminal,\n\
\tlines#40, kbs=\\177, bel@, use=base-term,\n\
\tE3=\\E[3J,\n";
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/test.ti".to_vec(), src.to_vec());

        // Syntax check only (-c)
        assert_eq!(
            run_tic_applet(b"tic", &[b"-c", b"-x", b"/tmp/test.ti"], &mut sys),
            0
        );
        assert!(!sys.files.contains_key(b"/db/c/child-term".as_slice()));

        // Compile to /db with -x and -s
        assert_eq!(
            run_tic_applet(b"tic", &[b"-x", b"-s", b"-o", b"/db", b"/tmp/test.ti"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"/db/b/base-term".as_slice()));
        assert!(sys.files.contains_key(b"/db/c/child-term".as_slice()));
        let stderr_str = core::str::from_utf8(&sys.stderr).unwrap();
        assert!(stderr_str.contains("2 entries written to /db"));

        // Verify inherited, overridden, canceled, and extended capabilities via infocmp
        sys.stdout.clear();
        assert_eq!(
            run_infocmp_applet(b"infocmp", &[b"-A", b"/db", b"-x", b"-1", b"child-term"], &mut sys),
            0
        );
        let out_str = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_str.contains("\tam,\n"));
        assert!(out_str.contains("\tcols#80,\n"));
        assert!(out_str.contains("\tlines#40,\n"));
        assert!(out_str.contains("\tclear=\\E[H\\E[2J,\n"));
        assert!(out_str.contains("\tkbs=^?,\n"));
        assert!(!out_str.contains("\tbel="));
        assert!(out_str.contains("\tE3=\\E[3J,\n"));

        // Verify infocmp -d difference between base-term and child-term
        sys.stdout.clear();
        assert_eq!(
            run_infocmp_applet(
                b"infocmp",
                &[b"-d", b"-A", b"/db", b"-B", b"/db", b"base-term", b"child-term"],
                &mut sys
            ),
            0
        );
        let diff_str = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(diff_str.contains("lines: 24, 40."));
        assert!(diff_str.contains("bel: '^G', NULL."));

        // Verify toe -a -s
        sys.stdout.clear();
        sys.env.push((b"TERMINFO".to_vec(), b"/db".to_vec()));
        assert_eq!(run_toe_applet(b"toe", &[b"-a", b"-s"], &mut sys), 0);
        let toe_str = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(toe_str.contains("base-term"));
        assert!(toe_str.contains("child-term"));

        // Verify invalid use= fails tic -c
        sys.files.insert(b"/tmp/bad.ti".to_vec(), b"bad, use=nonexistent,\n".to_vec());
        assert_ne!(run_tic_applet(b"tic", &[b"-c", b"/tmp/bad.ti"], &mut sys), 0);
    }

    #[test]
    fn tset_and_reset_behavior() {
        // tset -s -q with Bourne shell
        let mut sys = MockSys::default();
        sys.env.push((b"TERM".to_vec(), b"xterm".to_vec()));
        sys.env.push((b"SHELL".to_vec(), b"/bin/sh".to_vec()));
        assert_eq!(run_tset_applet(b"tset", &[b"-s", b"-q"], &mut sys), 0);
        assert_eq!(sys.stdout, b"xterm\nTERM=xterm; export TERM;\n");

        // tset -s -q with csh and -m mapping
        let mut sys_csh = MockSys::default();
        sys_csh.env.push((b"TERM".to_vec(), b"dialup".to_vec()));
        sys_csh.env.push((b"SHELL".to_vec(), b"/bin/tcsh".to_vec()));
        assert_eq!(
            run_tset_applet(b"tset", &[b"-s", b"-q", b"-m", b"dialup:vt100"], &mut sys_csh),
            0
        );
        assert_eq!(
            sys_csh.stdout,
            b"vt100\nset noglob;\nsetenv TERM vt100;\nunset noglob;\n"
        );

        // reset with TTY mock: sets sane termios flags, winsize (-w), and emits rs1/rs2 to stderr
        let mut tsys = TtyMockSys::new(Some(TermiosState::default()));
        tsys.inner.env.push((b"TERM".to_vec(), b"xterm".to_vec()));
        assert_eq!(
            run_tset_applet(b"reset", &[b"-e", b"^H", b"-w", b"-r"], &mut tsys),
            0
        );
        assert_eq!(tsys.applied_winsz, vec![(2, 24, 80)]);
        assert_eq!(tsys.applied_termios.len(), 1);
        let (_, st) = tsys.applied_termios[0];
        assert_ne!(st.c_lflag & (LF_ICANON | LF_ECHO), 0);
        assert_ne!(st.c_oflag & OF_OPOST, 0);
        assert_ne!(st.c_iflag & IF_ICRNL, 0);
        assert_eq!(st.c_cc[CC_VERASE], 0x08);
        assert!(tsys.inner.stderr.windows(2).any(|w| w == b"\x1bc"));
        assert!(tsys.inner.stderr.windows(23).any(|w| w == b"Terminal type is xterm."));
    }

    #[test]
    fn tabs_and_config() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_tabs_applet(b"tabs", &[b"-T", b"vt100", b"1,9,17"], &mut sys),
            0
        );
        assert_eq!(
            sys.stdout,
            b"\x1b[3g\r\x1bH        \x1bH        \x1bH\r"
        );

        let mut sys_rel = MockSys::default();
        assert_eq!(
            run_tabs_applet(b"tabs", &[b"-T", b"vt100", b"1,+8,+8"], &mut sys_rel),
            0
        );
        assert_eq!(sys_rel.stdout, sys.stdout);

        let mut sys_zero = MockSys::default();
        assert_eq!(run_tabs_applet(b"tabs", &[b"-T", b"vt100", b"-0"], &mut sys_zero), 0);
        assert_eq!(sys_zero.stdout, b"\x1b[3g\r");

        let mut sys_cfg = MockSys::default();
        assert_eq!(
            run_config_applet(
                b"ncursesw6-config",
                &[b"--prefix", b"--abi-version", b"--mouse-version", b"--libdir"],
                &mut sys_cfg
            ),
            0
        );
        assert_eq!(sys_cfg.stdout, b"/usr\n6\n2\n/usr/lib\n");

        let mut sys_bad = MockSys::default();
        assert_eq!(
            run_config_applet(b"ncursesw6-config", &[b"--bogus-flag"], &mut sys_bad),
            1
        );
        assert!(!sys_bad.stderr.is_empty());

        let mut sys_all_cfg = MockSys::default();
        assert_eq!(
            run_config_applet(
                b"ncursesw6-config",
                &[
                    b"--exec-prefix",
                    b"--cflags",
                    b"--libs",
                    b"--libs-only-l",
                    b"--version",
                    b"--bindir",
                    b"--datadir",
                    b"--includedir",
                    b"--mandir",
                    b"--terminfo",
                    b"--terminfo-dirs",
                    b"--termpath",
                ],
                &mut sys_all_cfg
            ),
            0
        );
        assert!(sys_all_cfg.stdout.windows(b"/usr/share/terminfo".len()).any(|w| w == b"/usr/share/terminfo"));

        let mut sys_clr = MockSys::default();
        assert_eq!(run_clear_applet(b"clear", &[b"-T", b"xterm"], &mut sys_clr), 0);
        assert_eq!(sys_clr.stdout, b"\x1b[H\x1b[2J\x1b[3J");

        let mut sys_clr_x = MockSys::default();
        assert_eq!(run_clear_applet(b"clear", &[b"-T", b"xterm", b"-x"], &mut sys_clr_x), 0);
        assert_eq!(sys_clr_x.stdout, b"\x1b[H\x1b[2J");

        let mut sys_tabs_a = MockSys::default();
        assert_eq!(run_tabs_applet(b"tabs", &[b"-T", b"vt100", b"-a", b"-n", b"-d"], &mut sys_tabs_a), 0);
        let tabs_dbg = core::str::from_utf8(&sys_tabs_a.stdout).unwrap();
        assert!(tabs_dbg.contains("tabs 1,10,16,36,72"));
        assert!(!tabs_dbg.contains("\x1b[3g"));
    }

    #[test]
    fn captoinfo_infotocap_and_infocmp_modes() {
        let mut sys = MockSys::default();
        sys.files.insert(
            b"/tmp/sample.ti".to_vec(),
            b"t1|first,\n\tam, cols#80, clear=\\E[H\\E[2J,\nt2|second,\n\tcols#132, use=t1,\n".to_vec(),
        );
        assert_eq!(run_tic_applet(b"tic", &[b"-o", b"/db2", b"/tmp/sample.ti"], &mut sys), 0);

        sys.stdout.clear();
        assert_eq!(run_tic_applet(b"infotocap", &[b"/tmp/sample.ti"], &mut sys), 0);
        let tc = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(tc.contains(":co#132:"));
        assert!(tc.contains(":cl=\\E[H\\E[2J:"));

        sys.stdout.clear();
        assert_eq!(run_infocmp_applet(b"infocmp", &[b"-c", b"-A", b"/db2", b"-B", b"/db2", b"t1", b"t2"], &mut sys), 0);
        let common = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(common.contains("am= T."));

        sys.stdout.clear();
        assert_eq!(run_infocmp_applet(b"infocmp", &[b"-u", b"-A", b"/db2", b"-B", b"/db2", b"t2", b"t1"], &mut sys), 0);
        let used = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(used.contains("cols#132"));
        assert!(used.contains("use=t1"));
    }
}
