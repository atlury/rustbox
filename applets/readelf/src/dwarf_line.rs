// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal zero-copy DWARF v2–v5 root compilation-unit and `.debug_line` bytecode evaluator.

use alloc::{string::String, vec::Vec};

type Result<T> = core::result::Result<T, String>;

fn bad(msg: &'static str) -> String {
    let mut s = String::from("addr2line: ");
    s.push_str(msg);
    s
}

#[derive(Clone, Copy)]
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    #[inline]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or_else(|| bad("truncated DWARF section"))?;
        self.0 = tail;
        Ok(head)
    }

    #[inline]
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    fn u24(&mut self) -> Result<u32> {
        let b = self.take(3)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], 0]))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    #[inline]
    fn offset(&mut self, is_64: bool) -> Result<u64> {
        if is_64 {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }

    #[inline]
    fn addr(&mut self, addr_size: u8) -> Result<u64> {
        match addr_size {
            8 => self.u64(),
            4 => self.u32().map(u64::from),
            2 => self.u16().map(u64::from),
            1 => self.u8().map(u64::from),
            _ => Err(bad("unsupported DWARF address size")),
        }
    }

    #[inline]
    fn cstr(&mut self) -> Result<&'a [u8]> {
        let nul = self
            .0
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad("unterminated DWARF string"))?;
        let s = &self.0[..nul];
        self.0 = &self.0[nul + 1..];
        Ok(s)
    }

    fn uleb(&mut self) -> Result<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            let low = u64::from(b & 0x7f);
            if shift >= 64 || (shift == 63 && low > 1) {
                return Err(bad("DWARF ULEB128 overflow"));
            }
            val |= low << shift;
            if b & 0x80 == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    }

    fn sleb(&mut self) -> Result<i64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift < 64 {
                val |= u64::from(b & 0x7f) << shift;
            } else if (b & 0x7f) != 0 && (b & 0x7f) != 0x7f {
                return Err(bad("DWARF SLEB128 overflow"));
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    val |= !0u64 << shift;
                }
                return Ok(val as i64);
            }
            if shift > 70 {
                return Err(bad("DWARF SLEB128 overflow"));
            }
        }
    }

    fn initial_length(&mut self) -> Result<(bool, &'a [u8])> {
        let first = self.u32()?;
        let (is_64, len) = if first == 0xffff_ffff {
            let l = usize::try_from(self.u64()?).map_err(|_| bad("DWARF64 length overflow"))?;
            (true, l)
        } else if first >= 0xffff_fff0 {
            return Err(bad("unsupported DWARF initial length"));
        } else {
            (false, first as usize)
        };
        Ok((is_64, self.take(len)?))
    }
}

fn cstr_at(table: &[u8], off: u64) -> Result<&[u8]> {
    let idx = usize::try_from(off).map_err(|_| bad("DWARF string offset out of bounds"))?;
    let tail = table
        .get(idx..)
        .ok_or_else(|| bad("DWARF string offset out of bounds"))?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| bad("unterminated DWARF string"))?;
    Ok(&tail[..nul])
}

pub struct DwarfSections<'a> {
    pub line: &'a [u8],
    pub info: &'a [u8],
    pub abbrev: &'a [u8],
    pub str_tab: &'a [u8],
    pub line_str: &'a [u8],
    pub str_offsets: &'a [u8],
}

#[derive(Clone, Copy)]
enum Val<'a> {
    U64(u64),
    Str(&'a [u8]),
    StrIdx(u64),
    Other,
}

struct FormCtx<'a> {
    is_64: bool,
    version: u16,
    addr_size: u8,
    str_tab: &'a [u8],
    line_str: &'a [u8],
}

fn read_form<'a>(
    cur: &mut Cur<'a>,
    mut form: u64,
    implicit_val: i64,
    ctx: &FormCtx<'a>,
) -> Result<Val<'a>> {
    if form == 0x16 {
        // DW_FORM_indirect
        form = cur.uleb()?;
    }
    match form {
        0x01 => Ok(Val::U64(cur.addr(ctx.addr_size)?)), // DW_FORM_addr
        0x03 => {
            let n = cur.u16()? as usize;
            cur.take(n)?;
            Ok(Val::Other)
        }
        0x04 => {
            let n = cur.u32()? as usize;
            cur.take(n)?;
            Ok(Val::Other)
        }
        0x05 => Ok(Val::U64(u64::from(cur.u16()?))), // DW_FORM_data2
        0x06 => Ok(Val::U64(u64::from(cur.u32()?))), // DW_FORM_data4
        0x07 => Ok(Val::U64(cur.u64()?)),            // DW_FORM_data8
        0x08 => Ok(Val::Str(cur.cstr()?)),           // DW_FORM_string
        0x09 | 0x18 => {
            // DW_FORM_block | DW_FORM_exprloc
            let n = usize::try_from(cur.uleb()?).map_err(|_| bad("DWARF block overflow"))?;
            cur.take(n)?;
            Ok(Val::Other)
        }
        0x0a => {
            let n = cur.u8()? as usize;
            cur.take(n)?;
            Ok(Val::Other)
        }
        0x0b | 0x0c | 0x11 => Ok(Val::U64(u64::from(cur.u8()?))), // data1, flag, ref1
        0x0d => Ok(Val::U64(cur.sleb()? as u64)),                 // sdata
        0x0e => Ok(Val::Str(cstr_at(ctx.str_tab, cur.offset(ctx.is_64)?)?)), // DW_FORM_strp
        0x0f | 0x15 | 0x22 | 0x23 => Ok(Val::U64(cur.uleb()?)),   // udata, ref_udata, loclistx, rnglistx
        0x10 => {
            // DW_FORM_ref_addr
            if ctx.version == 2 {
                cur.addr(ctx.addr_size)?;
            } else {
                cur.offset(ctx.is_64)?;
            }
            Ok(Val::Other)
        }
        0x12 => {
            cur.u16()?;
            Ok(Val::Other)
        }
        0x13 => {
            cur.u32()?;
            Ok(Val::Other)
        }
        0x14 | 0x20 => {
            cur.u64()?;
            Ok(Val::Other)
        }
        0x17 => Ok(Val::U64(cur.offset(ctx.is_64)?)), // DW_FORM_sec_offset
        0x19 => Ok(Val::U64(1)),                      // DW_FORM_flag_present
        0x1a => Ok(Val::StrIdx(cur.uleb()?)),         // DW_FORM_strx
        0x1b => {
            cur.uleb()?;
            Ok(Val::Other)
        } // DW_FORM_addrx
        0x1c => {
            cur.offset(ctx.is_64)?;
            Ok(Val::Other)
        } // DW_FORM_ref_sup4/offset
        0x1d => Ok(Val::Str(cstr_at(ctx.str_tab, cur.offset(ctx.is_64)?)?)),
        0x1e => {
            cur.take(16)?;
            Ok(Val::Other)
        } // DW_FORM_data16
        0x1f => Ok(Val::Str(cstr_at(ctx.line_str, cur.offset(ctx.is_64)?)?)), // DW_FORM_line_strp
        0x21 => Ok(Val::U64(implicit_val as u64)),    // DW_FORM_implicit_const
        0x24 => {
            cur.u64()?;
            Ok(Val::Other)
        } // DW_FORM_ref_sup8
        0x25 => Ok(Val::StrIdx(u64::from(cur.u8()?))),  // DW_FORM_strx1
        0x26 => Ok(Val::StrIdx(u64::from(cur.u16()?))), // DW_FORM_strx2
        0x27 => Ok(Val::StrIdx(u64::from(cur.u24()?))), // DW_FORM_strx3
        0x28 => Ok(Val::StrIdx(u64::from(cur.u32()?))), // DW_FORM_strx4
        0x29 => {
            cur.u8()?;
            Ok(Val::Other)
        }
        0x2a => {
            cur.u16()?;
            Ok(Val::Other)
        }
        0x2b => {
            cur.u24()?;
            Ok(Val::Other)
        }
        0x2c => {
            cur.u32()?;
            Ok(Val::Other)
        }
        _ => Err(bad("unsupported DWARF attribute form")),
    }
}

fn resolve_str<'a>(
    v: Val<'a>,
    is_64: bool,
    str_offsets_base: Option<u64>,
    sec: &DwarfSections<'a>,
) -> Result<&'a [u8]> {
    match v {
        Val::Str(s) => Ok(s),
        Val::StrIdx(idx) => {
            let base = str_offsets_base.ok_or_else(|| bad("missing string offsets base"))?;
            let stride = if is_64 { 8u64 } else { 4u64 };
            let entry_off = idx
                .checked_mul(stride)
                .and_then(|d| base.checked_add(d))
                .and_then(|o| usize::try_from(o).ok())
                .ok_or_else(|| bad("DWARF str_offsets index overflow"))?;
            let tail = sec
                .str_offsets
                .get(entry_off..)
                .ok_or_else(|| bad("DWARF str_offsets out of bounds"))?;
            let mut c = Cur(tail);
            let str_off = c.offset(is_64)?;
            cstr_at(sec.str_tab, str_off)
        }
        _ => Err(bad("unsupported DWARF path")),
    }
}

#[derive(Clone, Copy)]
pub struct FileEntry<'a> {
    pub dir: &'a [u8],
    pub name: &'a [u8],
}

pub struct LineRow {
    pub address: u64,
    pub file: u64,
    pub line: u64,
    pub end_sequence: bool,
}

fn run_line_program<'a, F>(
    sec: &DwarfSections<'a>,
    stmt_off: u64,
    cu_addr_size: u8,
    cu_is_64: bool,
    str_offsets_base: Option<u64>,
    comp_dir: &'a [u8],
    comp_name: &'a [u8],
    on_row: &mut F,
) -> Result<()>
where
    F: FnMut(&'a [u8], &[FileEntry<'a>], &LineRow),
{
    let start = usize::try_from(stmt_off).map_err(|_| bad("DWARF line offset out of bounds"))?;
    let mut top = Cur(sec
        .line
        .get(start..)
        .ok_or_else(|| bad("DWARF line offset out of bounds"))?);
    let (is_64, unit_bytes) = top.initial_length()?;
    let mut p = Cur(unit_bytes);
    let version = p.u16()?;
    if !(2..=5).contains(&version) {
        return Err(bad("unsupported DWARF line version"));
    }
    let addr_size = if version >= 5 {
        let a = p.u8()?;
        let seg = p.u8()?;
        if seg != 0 {
            return Err(bad("unsupported DWARF segment selector"));
        }
        a
    } else {
        cu_addr_size
    };
    let hdr_len = usize::try_from(p.offset(is_64)?).map_err(|_| bad("DWARF line header overflow"))?;
    let mut hdr = Cur(p.take(hdr_len)?);
    let min_inst_len = hdr.u8()?;
    let max_ops_per_inst = if version >= 4 { hdr.u8()? } else { 1 };
    let _default_is_stmt = hdr.u8()?;
    let line_base = hdr.u8()? as i8;
    let line_range = hdr.u8()?;
    let opcode_base = hdr.u8()?;
    if min_inst_len == 0 || max_ops_per_inst == 0 || line_range == 0 || opcode_base == 0 {
        return Err(bad("invalid DWARF line header parameters"));
    }
    let std_op_lens = hdr.take((opcode_base - 1) as usize)?;

    let mut dirs: Vec<&'a [u8]> = Vec::new();
    let mut files: Vec<FileEntry<'a>> = Vec::new();
    let fctx = FormCtx {
        is_64,
        version,
        addr_size,
        str_tab: sec.str_tab,
        line_str: sec.line_str,
    };

    if version < 5 {
        dirs.push(comp_dir);
        while !hdr.is_empty() {
            let d = hdr.cstr()?;
            if d.is_empty() {
                break;
            }
            dirs.push(d);
        }
        files.push(FileEntry {
            dir: comp_dir,
            name: comp_name,
        });
        while !hdr.is_empty() {
            let name = hdr.cstr()?;
            if name.is_empty() {
                break;
            }
            let dir_idx = hdr.uleb()? as usize;
            let _mtime = hdr.uleb()?;
            let _size = hdr.uleb()?;
            let dir = dirs.get(dir_idx).copied().unwrap_or(b"");
            files.push(FileEntry { dir, name });
        }
    } else {
        let dir_fmt_cnt = hdr.u8()? as usize;
        let mut dir_fmt = Vec::with_capacity(dir_fmt_cnt);
        for _ in 0..dir_fmt_cnt {
            dir_fmt.push((hdr.uleb()?, hdr.uleb()?));
        }
        let dirs_cnt = usize::try_from(hdr.uleb()?).map_err(|_| bad("DWARF directory table overflow"))?;
        for _ in 0..dirs_cnt {
            let mut path: &'a [u8] = b"";
            for &(ct, fm) in &dir_fmt {
                let v = read_form(&mut hdr, fm, 0, &fctx)?;
                if ct == 1 {
                    // DW_LNCT_path
                    path = resolve_str(v, cu_is_64, str_offsets_base, sec)?;
                }
            }
            dirs.push(path);
        }
        let file_fmt_cnt = hdr.u8()? as usize;
        let mut file_fmt = Vec::with_capacity(file_fmt_cnt);
        for _ in 0..file_fmt_cnt {
            file_fmt.push((hdr.uleb()?, hdr.uleb()?));
        }
        let files_cnt = usize::try_from(hdr.uleb()?).map_err(|_| bad("DWARF file table overflow"))?;
        for _ in 0..files_cnt {
            let mut name: &'a [u8] = b"";
            let mut dir_idx = 0usize;
            for &(ct, fm) in &file_fmt {
                let v = read_form(&mut hdr, fm, 0, &fctx)?;
                match ct {
                    1 => name = resolve_str(v, cu_is_64, str_offsets_base, sec)?,
                    2 => {
                        if let Val::U64(idx) = v {
                            dir_idx = idx as usize;
                        }
                    }
                    _ => {}
                }
            }
            let dir = dirs.get(dir_idx).copied().unwrap_or(b"");
            files.push(FileEntry { dir, name });
        }
    }

    let mut address = 0u64;
    let mut op_index = 0u8;
    let mut file = 1u64;
    let mut line = 1u64;

    let advance_pc = |addr: &mut u64, op_idx: &mut u8, op_adv: u64| {
        if max_ops_per_inst == 1 {
            *addr = addr.wrapping_add(op_adv.wrapping_mul(u64::from(min_inst_len)));
        } else {
            let total = u64::from(*op_idx).wrapping_add(op_adv);
            let max_ops = u64::from(max_ops_per_inst);
            *addr = addr.wrapping_add((total / max_ops).wrapping_mul(u64::from(min_inst_len)));
            *op_idx = (total % max_ops) as u8;
        }
    };

    while !p.is_empty() {
        let op = p.u8()?;
        if op >= opcode_base {
            let adj = op - opcode_base;
            advance_pc(&mut address, &mut op_index, u64::from(adj / line_range));
            line = (line as i64 + i64::from(line_base) + i64::from(adj % line_range)).max(0) as u64;
            on_row(
                comp_dir,
                &files,
                &LineRow {
                    address,
                    file,
                    line,
                    end_sequence: false,
                },
            );
        } else if op == 0 {
            let ext_len = usize::try_from(p.uleb()?).map_err(|_| bad("DWARF extended op overflow"))?;
            let mut ext = Cur(p.take(ext_len)?);
            if ext.is_empty() {
                continue;
            }
            match ext.u8()? {
                1 => {
                    // DW_LNE_end_sequence
                    on_row(
                        comp_dir,
                        &files,
                        &LineRow {
                            address,
                            file,
                            line,
                            end_sequence: true,
                        },
                    );
                    address = 0;
                    op_index = 0;
                    file = 1;
                    line = 1;
                }
                2 => {
                    // DW_LNE_set_address
                    address = ext.addr(addr_size)?;
                    op_index = 0;
                }
                3 if version < 5 => {
                    // DW_LNE_define_file
                    let name = ext.cstr()?;
                    let dir_idx = ext.uleb()? as usize;
                    let _ = ext.uleb()?;
                    let _ = ext.uleb()?;
                    let dir = dirs.get(dir_idx).copied().unwrap_or(b"");
                    files.push(FileEntry { dir, name });
                }
                _ => {}
            }
        } else {
            match op {
                1 => {
                    // DW_LNS_copy
                    on_row(
                        comp_dir,
                        &files,
                        &LineRow {
                            address,
                            file,
                            line,
                            end_sequence: false,
                        },
                    );
                }
                2 => {
                    let adv = p.uleb()?;
                    advance_pc(&mut address, &mut op_index, adv);
                }
                3 => line = (line as i64 + p.sleb()?).max(0) as u64,
                4 => file = p.uleb()?,
                5 | 12 => {
                    p.uleb()?;
                }
                6 | 7 | 10 | 11 => {}
                8 => advance_pc(
                    &mut address,
                    &mut op_index,
                    u64::from((255 - opcode_base) / line_range),
                ),
                9 => {
                    address = address.wrapping_add(u64::from(p.u16()?));
                    op_index = 0;
                }
                k => {
                    let argc = std_op_lens.get((k - 1) as usize).copied().unwrap_or(0);
                    for _ in 0..argc {
                        p.uleb()?;
                    }
                }
            }
        }
    }
    on_row(
        comp_dir,
        &files,
        &LineRow {
            address: 0,
            file: 1,
            line: 1,
            end_sequence: true,
        },
    );
    Ok(())
}

pub fn walk_units<'a, F>(sec: &DwarfSections<'a>, mut on_row: F) -> Result<()>
where
    F: FnMut(&'a [u8], &[FileEntry<'a>], &LineRow),
{
    let mut info = Cur(sec.info);
    while !info.is_empty() {
        let (is_64, unit_body) = info.initial_length()?;
        let mut u = Cur(unit_body);
        let version = u.u16()?;
        if !(2..=5).contains(&version) {
            return Err(bad("unsupported DWARF info version"));
        }
        let (addr_size, abbrev_off) = if version >= 5 {
            let ut = u.u8()?;
            let asz = u.u8()?;
            let aoff = u.offset(is_64)?;
            match ut {
                0x01 | 0x03 => {} // DW_UT_compile | DW_UT_partial
                0x04 | 0x05 => {
                    u.u64()?;
                } // skeleton / split_compile dwo_id
                0x02 | 0x06 => continue, // type units carry no line table
                _ => return Err(bad("unsupported DWARF unit type")),
            }
            (asz, aoff)
        } else {
            let aoff = u.offset(is_64)?;
            let asz = u.u8()?;
            (asz, aoff)
        };

        if u.is_empty() {
            continue;
        }
        let want_code = u.uleb()?;
        if want_code == 0 {
            continue;
        }

        let a_idx = usize::try_from(abbrev_off).map_err(|_| bad("DWARF abbrev offset out of bounds"))?;
        let mut ab = Cur(sec
            .abbrev
            .get(a_idx..)
            .ok_or_else(|| bad("DWARF abbrev offset out of bounds"))?);

        let mut found = false;
        while !ab.is_empty() {
            let code = ab.uleb()?;
            if code == 0 {
                break;
            }
            let _tag = ab.uleb()?;
            let _children = ab.u8()?;
            if code == want_code {
                found = true;
                break;
            }
            loop {
                let name = ab.uleb()?;
                let form = ab.uleb()?;
                if name == 0 && form == 0 {
                    break;
                }
                if form == 0x21 {
                    ab.sleb()?;
                }
            }
        }
        if !found {
            return Err(bad("missing DWARF abbreviation entry"));
        }

        let fctx = FormCtx {
            is_64,
            version,
            addr_size,
            str_tab: sec.str_tab,
            line_str: sec.line_str,
        };
        let mut stmt_list: Option<u64> = None;
        let mut str_offsets_base: Option<u64> = None;
        let mut comp_dir_val: Option<Val<'a>> = None;
        let mut comp_name_val: Option<Val<'a>> = None;

        loop {
            let attr = ab.uleb()?;
            let form = ab.uleb()?;
            if attr == 0 && form == 0 {
                break;
            }
            let imp = if form == 0x21 { ab.sleb()? } else { 0 };
            let val = read_form(&mut u, form, imp, &fctx)?;
            match attr {
                0x03 => comp_name_val = Some(val), // DW_AT_name
                0x10 => {
                    if let Val::U64(off) = val {
                        stmt_list = Some(off);
                    }
                } // DW_AT_stmt_list
                0x1b => comp_dir_val = Some(val), // DW_AT_comp_dir
                0x72 => {
                    if let Val::U64(off) = val {
                        str_offsets_base = Some(off);
                    }
                } // DW_AT_str_offsets_base
                _ => {}
            }
        }

        let Some(stmt_off) = stmt_list else {
            continue;
        };
        let comp_dir = match comp_dir_val {
            Some(v) => resolve_str(v, is_64, str_offsets_base, sec)?,
            None => b"",
        };
        let comp_name = match comp_name_val {
            Some(v) => resolve_str(v, is_64, str_offsets_base, sec)?,
            None => b"",
        };

        run_line_program(
            sec,
            stmt_off,
            addr_size,
            is_64,
            str_offsets_base,
            comp_dir,
            comp_name,
            &mut on_row,
        )?;
    }
    Ok(())
}
