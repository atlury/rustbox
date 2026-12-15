//! Zero-alloc ARM UAL / GNU formatter writing directly to `core::fmt::Write`.
use core::fmt::Write;
use crate::enums::{ExtendType, ShiftType};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{MemIndexMode, Operand, PredQual, SliceIndicator, SveMemMode};
use crate::register::{sve_register, Register};
use crate::sysreg::SystemReg;

const HEX: &[u8; 16] = b"0123456789abcdef";

pub trait Formatter {
    fn format(&self, insn: &Instruction, out: &mut dyn Write);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GnuFormatter;

impl GnuFormatter {
    #[inline]
    pub const fn new() -> Self { GnuFormatter }

    #[inline]
    pub fn format_into<W: Write + ?Sized>(&self, insn: &Instruction, out: &mut W) {
        format_insn(insn, out);
    }
}

impl Formatter for GnuFormatter {
    #[inline]
    fn format(&self, insn: &Instruction, out: &mut dyn Write) {
        format_insn(insn, out);
    }
}

#[inline]
fn is_bcond(insn: &Instruction) -> bool {
    matches!(insn.mnemonic(), Mnemonic::B | Mnemonic::Bc) && matches!(insn.op(0), Operand::Cond(_))
}

#[inline]
fn put(out: &mut (impl Write + ?Sized), s: &str) { let _ = out.write_str(s); }

fn format_insn<W: Write + ?Sized>(insn: &Instruction, out: &mut W) {
    let name = insn.mnemonic().name();
    put(out, name);
    let mut have = name.len();
    let bcond = is_bcond(insn);
    if bcond {
        if let Operand::Cond(c) = insn.op(0) {
            let cn = c.name();
            put(out, ".");
            put(out, cn);
            have += 1 + cn.len();
        }
    }
    let n = insn.op_count();
    let start = usize::from(bcond);
    if n > start {
        const SPACES: &str = "        ";
        let pad = if 8 > have { 8 - have } else { 1 };
        put(out, &SPACES[..pad]);
    }
    for i in start..n {
        if i > start { put(out, ", "); }
        format_operand(insn.op(i), out);
    }
}

fn format_operand<W: Write + ?Sized>(op: Operand, out: &mut W) {
    match op {
        Operand::None => {}
        Operand::Reg { reg, arr, lane, shift, extend, pred } => {
            put(out, reg.name());
            if let Some(a) = arr { put(out, a.suffix(lane.is_none())); }
            if let Some(l) = lane { put(out, "["); emit_dec(l as u64, out); put(out, "]"); }
            if let Some(p) = pred {
                match p {
                    PredQual::None => {}
                    PredQual::Zeroing => put(out, "/z"),
                    PredQual::Merging => put(out, "/m"),
                }
            }
            if let Some(e) = extend {
                put(out, ", ");
                put(out, e.name());
                if let Some((_, a)) = shift {
                    if a != 0 { put(out, " #"); emit_hex(a as u64, out); }
                }
            } else if let Some((st, amt)) = shift {
                emit_shift(st, amt, out);
            }
        }
        Operand::ImmUnsigned(v) | Operand::ImmLogical(v) => { put(out, "#"); emit_hex(v, out); }
        Operand::ImmSigned(v) => { put(out, "#"); emit_signed(v, out); }
        Operand::ImmShiftedMove { imm, lsl } => {
            put(out, "#");
            emit_hex(imm as u64, out);
            if lsl != 0 { emit_shift(ShiftType::Lsl, lsl, out); }
        }
        Operand::ImmShiftedMsl { imm, msl } => {
            put(out, "#");
            emit_hex(imm as u64, out);
            emit_shift(ShiftType::Msl, msl, out);
        }
        Operand::FpImm(f) => { put(out, "#"); emit_float(f, out); }
        Operand::ShiftAmount(a) => { put(out, "#"); emit_dec(a as u64, out); }
        Operand::Label(addr) => emit_hex(addr, out),
        Operand::Cond(c) => put(out, c.name()),
        Operand::SysReg(sr) => emit_sysreg(sr, out),
        Operand::SysOp(tok) => put(out, tok.name()),
        Operand::MemImm { base, imm, mode } => {
            put(out, "[");
            put(out, base.name());
            match mode {
                MemIndexMode::Offset => {
                    if imm != 0 { put(out, ", #"); emit_signed(imm, out); }
                    put(out, "]");
                }
                MemIndexMode::PreIndex => { put(out, ", #"); emit_signed(imm, out); put(out, "]!"); }
                MemIndexMode::PreNoOffset => put(out, "]!"),
                MemIndexMode::PostImm => { put(out, "], #"); emit_signed(imm, out); }
                MemIndexMode::PostReg => put(out, "]"),
            }
        }
        Operand::MemExt { base, index, extend, shift } => {
            let show_amt = (shift >> 7) == 1;
            let amt = shift & 0x7f;
            put(out, "[");
            put(out, base.name());
            put(out, ", ");
            put(out, index.name());
            let is_lsl = matches!(extend, ExtendType::Uxtx);
            if !(is_lsl && !show_amt) {
                put(out, ", ");
                put(out, if is_lsl { "lsl" } else { extend.name() });
                if show_amt { put(out, " #"); emit_hex(amt as u64, out); }
            }
            put(out, "]");
        }
        Operand::MultiReg { regs, count, arr, lane } => {
            put(out, "{");
            for (i, &r) in regs.iter().take((count as usize).min(4)).enumerate() {
                if i != 0 { put(out, ", "); }
                put(out, r.name());
                if let Some(a) = arr { put(out, a.suffix(lane.is_none())); }
            }
            put(out, "}");
            if let Some(l) = lane { put(out, "["); emit_dec(l as u64, out); put(out, "]"); }
        }
        Operand::IndexedElement { reg, arr, index, imm } => {
            put(out, reg.name());
            if let Some(a) = arr { put(out, a.suffix(true)); }
            put(out, "[");
            put(out, index.name());
            if imm != 0 { put(out, ", #"); emit_signed(imm, out); }
            put(out, "]");
        }
        Operand::SmeTile { tile, slice } => {
            put(out, "za");
            if (tile & 0x8000) == 0 { emit_dec((tile & 0x0f) as u64, out); }
            put(out, slice_str(slice));
            put(out, match (tile >> 4) & 0x07 { 1 => ".h", 2 => ".s", 3 => ".d", 4 => ".q", 5 => ".b", _ => "" });
        }
        Operand::ImplSpec(bytes) => {
            put(out, "{");
            for (i, &b) in bytes.iter().enumerate() {
                if i != 0 { put(out, ", "); }
                let tmp = [b'0', b'x', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]];
                if let Ok(s) = core::str::from_utf8(&tmp) { put(out, s); }
            }
            put(out, "}");
        }
        Operand::SvePattern(pat) => match sve_pattern_name(pat) {
            Some(name) => put(out, name),
            None => { put(out, "#"); emit_hex(pat as u64, out); }
        },
        Operand::SveMul(imm) => { put(out, "mul #"); emit_hex(imm as u64, out); }
        Operand::ImmSignedDec(v) => emit_sve_signed_dec(v, out),
        Operand::SveMem { base, offset, arr, extend, imm, amount, mode } => {
            put(out, "[");
            put(out, base.name());
            if matches!(mode, SveMemMode::VecImm | SveMemMode::VecScalar | SveMemMode::VecVec) {
                if let Some(a) = arr { put(out, a.suffix(true)); }
            }
            match mode {
                SveMemMode::ScalarImmMulVl => if imm != 0 {
                    put(out, ", ");
                    emit_sve_signed_dec(imm as i64, out);
                    put(out, ", mul vl");
                },
                SveMemMode::ScalarImmDec => if imm != 0 {
                    put(out, ", ");
                    emit_sve_signed_dec(imm as i64, out);
                },
                SveMemMode::ScalarImm | SveMemMode::VecImm => if imm != 0 {
                    put(out, ", #");
                    emit_signed(imm as i64, out);
                },
                SveMemMode::VecScalar => { put(out, ", "); put(out, offset.name()); }
                SveMemMode::ScalarVec => {
                    put(out, ", ");
                    put(out, offset.name());
                    if let Some(a) = arr { put(out, a.suffix(true)); }
                    let is_lsl = matches!(extend, ExtendType::Uxtx);
                    let show_amt = amount != 0xFF;
                    if !is_lsl || show_amt {
                        put(out, ", ");
                        put(out, if is_lsl { "lsl" } else { extend.name() });
                        if show_amt { put(out, " #"); emit_hex(amount as u64, out); }
                    }
                }
                SveMemMode::VecVec => {
                    put(out, ", ");
                    put(out, offset.name());
                    if let Some(a) = arr { put(out, a.suffix(true)); }
                    if amount != 0 {
                        put(out, ", ");
                        put(out, if matches!(extend, ExtendType::Uxtx) { "lsl" } else { extend.name() });
                        put(out, " #");
                        emit_hex(amount as u64, out);
                    }
                }
            }
            put(out, "]");
        }
        Operand::SmeTileSlice { reg, slice, arr, sel, imm, has_imm } => {
            if matches!(reg, Register::None) {
                put(out, "za");
            } else {
                put(out, reg.name());
                put(out, slice_str(slice));
                if let Some(a) = arr { put(out, a.suffix(true)); }
            }
            put(out, "[");
            put(out, sel.name());
            if has_imm { put(out, ", #"); emit_signed(imm as i64, out); }
            put(out, "]");
        }
        Operand::RegBang(reg) => { put(out, reg.name()); put(out, "!"); }
        Operand::RegPair { first, second } => { put(out, first.name()); put(out, ", "); put(out, second.name()); }
        Operand::SmeZaSlice { arr, sel, off, span, vg, tile, slice } => {
            put(out, "za");
            let is_tile = !matches!(slice, SliceIndicator::None);
            if is_tile {
                emit_dec(tile as u64, out);
                put(out, slice_str(slice));
            }
            if let Some(a) = arr { put(out, a.suffix(true)); }
            put(out, "[");
            put(out, sel.name());
            put(out, ", ");
            emit_dec(off as u64, out);
            if span > 1 { put(out, ":"); emit_dec((off + span - 1) as u64, out); }
            if !is_tile && (vg == 2 || vg == 4) { put(out, ", vgx"); emit_dec(vg as u64, out); }
            put(out, "]");
        }
        Operand::SveVecGroup { first, count, arr, range, stride, lane } => {
            let count = count.clamp(1, 4);
            let stride = stride.max(1);
            let suf = arr.map(|a| a.suffix(true)).unwrap_or("");
            let first_n = first.number();
            put(out, "{ ");
            if range && count > 1 {
                put(out, sve_register(first_n).name());
                put(out, suf);
                put(out, " - ");
                put(out, sve_register(first_n.wrapping_add((count - 1) * stride) & 0x1f).name());
                put(out, suf);
            } else {
                for i in 0..count {
                    if i != 0 { put(out, ", "); }
                    put(out, sve_register(first_n.wrapping_add(i * stride) & 0x1f).name());
                    put(out, suf);
                }
            }
            put(out, " }");
            if let Some(idx) = lane { put(out, "["); emit_dec(idx as u64, out); put(out, "]"); }
        }
        Operand::PredCounter { reg, zeroing, arr, index } => {
            put(out, "pn");
            emit_dec(reg.number() as u64, out);
            if let Some(a) = arr { put(out, a.suffix(true)); }
            if let Some(idx) = index { put(out, "["); emit_dec(idx as u64, out); put(out, "]"); }
            if zeroing { put(out, "/z"); }
        }
        Operand::VlMul(n) => { put(out, "vlx"); emit_dec(n as u64, out); }
        Operand::SmeZaMask { mask, zt0 } => emit_sme_za_mask(mask, zt0, out),
        Operand::SmeZt0Index { index, mul_vl } => {
            put(out, "zt0");
            if mul_vl && index == 0 { return; }
            put(out, "[");
            emit_dec(index as u64, out);
            if mul_vl { put(out, ", mul vl"); }
            put(out, "]");
        }
    }
}

#[inline]
fn slice_str(s: SliceIndicator) -> &'static str {
    match s { SliceIndicator::Horizontal => "h", SliceIndicator::Vertical => "v", SliceIndicator::None => "" }
}

fn emit_shift<W: Write + ?Sized>(st: ShiftType, amt: u8, out: &mut W) {
    let name = st.name();
    if !name.is_empty() {
        put(out, ", ");
        put(out, name);
        put(out, " #");
        emit_hex(amt as u64, out);
    }
}

fn emit_sme_za_mask<W: Write + ?Sized>(mask: u8, zt0: bool, out: &mut W) {
    if zt0 { put(out, "{ zt0 }"); return; }
    if mask == 0 { put(out, "{}"); return; }
    if mask == 0xFF { put(out, "{ za }"); return; }
    put(out, "{ ");
    let try_size = |patbase: u8, n: u8| -> Option<([u8; 8], usize)> {
        let mut tiles = [0u8; 8];
        let (mut count, mut covered) = (0usize, 0u8);
        for i in 0..n {
            let pat = patbase.wrapping_shl(i as u32);
            if mask & pat == pat { tiles[count] = i; count += 1; covered |= pat; }
        }
        if covered == mask && count > 0 { Some((tiles, count)) } else { None }
    };
    let (suffix, (tiles, count)) = if let Some(t) = try_size(0x55, 2) {
        (".h", t)
    } else if let Some(t) = try_size(0x11, 4) {
        (".s", t)
    } else {
        let (mut t, mut count) = ([0u8; 8], 0usize);
        for i in 0..8u8 { if mask & (1 << i) != 0 { t[count] = i; count += 1; } }
        (".d", (t, count))
    };
    for (k, &tile) in tiles.iter().take(count).enumerate() {
        if k != 0 { put(out, ", "); }
        put(out, "za");
        emit_dec(tile as u64, out);
        put(out, suffix);
    }
    put(out, " }");
}

fn emit_sysreg<W: Write + ?Sized>(sr: SystemReg, out: &mut W) {
    if let Some(name) = sr.name() {
        put(out, name);
    } else {
        let mut buf = [0u8; 16];
        buf[0] = b's'; buf[1] = b'0' + (sr.op0() & 7); buf[2] = b'_';
        buf[3] = b'0' + (sr.op1() & 7); buf[4] = b'_'; buf[5] = b'c';
        let mut n = 6;
        let crn = sr.crn() & 15;
        if crn >= 10 { buf[n] = b'1'; buf[n + 1] = b'0' + (crn - 10); n += 2; }
        else { buf[n] = b'0' + crn; n += 1; }
        buf[n] = b'_'; buf[n + 1] = b'c'; n += 2;
        let crm = sr.crm() & 15;
        if crm >= 10 { buf[n] = b'1'; buf[n + 1] = b'0' + (crm - 10); n += 2; }
        else { buf[n] = b'0' + crm; n += 1; }
        buf[n] = b'_'; buf[n + 1] = b'0' + (sr.op2() & 7); n += 2;
        if let Ok(s) = core::str::from_utf8(&buf[..n]) { put(out, s); }
    }
}

fn emit_hex<W: Write + ?Sized>(mut v: u64, out: &mut W) {
    if v == 0 { put(out, "0x0"); return; }
    let mut tmp = [0u8; 18];
    let mut i = tmp.len();
    while v > 0 { i -= 1; tmp[i] = HEX[(v & 0xf) as usize]; v >>= 4; }
    i -= 1; tmp[i] = b'x'; i -= 1; tmp[i] = b'0';
    if let Ok(s) = core::str::from_utf8(&tmp[i..]) { put(out, s); }
}

#[inline]
fn emit_signed<W: Write + ?Sized>(v: i64, out: &mut W) {
    if v < 0 { put(out, "-"); emit_hex(v.unsigned_abs(), out); }
    else { emit_hex(v as u64, out); }
}

#[inline]
fn emit_sve_signed_dec<W: Write + ?Sized>(v: i64, out: &mut W) {
    put(out, "#");
    if v < 0 { put(out, "-"); emit_dec(v.unsigned_abs(), out); }
    else { emit_hex(v as u64, out); }
}

fn emit_dec<W: Write + ?Sized>(mut v: u64, out: &mut W) {
    if v == 0 { put(out, "0"); return; }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while v > 0 { i -= 1; tmp[i] = b'0' + (v % 10) as u8; v /= 10; }
    if let Ok(s) = core::str::from_utf8(&tmp[i..]) { put(out, s); }
}

fn emit_float<W: Write + ?Sized>(f: f32, out: &mut W) {
    if f.is_nan() { put(out, "nan"); return; }
    if f.is_infinite() { put(out, if f < 0.0 { "-inf" } else { "inf" }); return; }
    let neg = f.is_sign_negative();
    let x = if neg { -(f as f64) } else { f as f64 };
    let (ip, fp) = if x >= 18_000_000_000_000_000_000.0 {
        (u64::MAX, 0)
    } else {
        let mut ip = x as u64;
        let mut fp = ((x - ip as f64) * 10_000_000.0 + 0.5) as u64;
        if fp >= 10_000_000 { fp -= 10_000_000; ip = ip.wrapping_add(1); }
        (ip, fp)
    };
    if neg { put(out, "-"); }
    emit_dec(ip, out);
    put(out, ".");
    let mut tmp = [b'0'; 7];
    let (mut v, mut idx) = (fp, 7usize);
    while v > 0 && idx > 0 { idx -= 1; tmp[idx] = b'0' + (v % 10) as u8; v /= 10; }
    let mut end = 7usize;
    while end > 1 && tmp[end - 1] == b'0' { end -= 1; }
    if let Ok(s) = core::str::from_utf8(&tmp[..end]) { put(out, s); }
}

fn sve_pattern_name(pat: u8) -> Option<&'static str> {
    static PATS: [&str; 14] = [
        "pow2", "vl1", "vl2", "vl3", "vl4", "vl5", "vl6",
        "vl7", "vl8", "vl16", "vl32", "vl64", "vl128", "vl256",
    ];
    match pat {
        0..=13 => Some(PATS[pat as usize]),
        29 => Some("mul4"),
        30 => Some("mul3"),
        31 => Some("all"),
        _ => None,
    }
}
