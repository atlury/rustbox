use crate::decode::bits::{bit, bits, sign_extend};
use crate::decode::ldst::prefetch_op_sve;
use crate::enums::{ExtendType, VectorArrangement as VA};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, PredQual, SveMemMode};
use crate::register::{gp_register, RegWidth, Register};
const Z: [Register; 32] = crate::register::BANK_Z;
const P: [Register; 16] = crate::register::BANK_P;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Imm,
    Ss,
    G32,
    G64,
    Vi,
    Vs,
}
fn code_for(m: Mnemonic, form: Form) -> Mnemonic {
    use Form::*;
    use Mnemonic::*;
    let ok = match m {
        Ld1b | Ld1h | Ld1w | Ld1d | Ld1sb | Ld1sh | Ld1sw
        | St1b | St1h | St1w | St1d | Prfb | Prfh | Prfw | Prfd => matches!(form, Imm | Ss | G32 | G64 | Vi),
        Ldff1b | Ldff1h | Ldff1w | Ldff1d | Ldff1sb | Ldff1sh | Ldff1sw => matches!(form, Ss | G32 | G64 | Vi),
        Ldnf1b | Ldnf1h | Ldnf1w | Ldnf1d | Ldnf1sb | Ldnf1sh | Ldnf1sw
        | Ld1rb | Ld1rh | Ld1rw | Ld1rd | Ld1rsb | Ld1rsh | Ld1rsw => matches!(form, Imm),
        Ldnt1b | Ldnt1h | Ldnt1w | Ldnt1d | Ldnt1sb | Ldnt1sh | Ldnt1sw
        | Stnt1b | Stnt1h | Stnt1w | Stnt1d => matches!(form, Imm | Ss | Vs),
        Ld1rqb | Ld1rqh | Ld1rqw | Ld1rqd | Ld1rob | Ld1roh | Ld1row | Ld1rod
        | Ld2b | Ld2h | Ld2w | Ld2d | Ld3b | Ld3h | Ld3w | Ld3d | Ld4b | Ld4h | Ld4w | Ld4d
        | St2b | St2h | St2w | St2d | St3b | St3h | St3w | St3d | St4b | St4h | St4w | St4d => matches!(form, Imm | Ss),
        _ => false,
    };
    if ok { m } else { Invalid }
}
#[inline] fn esz(size: u32) -> VA {
    match size & 3 {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        _ => VA::Sd,
    }
}
#[inline] fn pg_z(n: u32) -> Operand {
    Operand::Reg {
        reg: P[(n & 0xf) as usize],
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: Some(PredQual::Zeroing),
    }
}
#[inline] fn pg_plain(n: u32) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn zlist(zt: u32, nreg: u8, a: VA) -> Operand {
    let mut regs = [Register::None; 4];
    let n = nreg.min(4);
    let mut i = 0u32;
    while i < n as u32 {
        regs[i as usize] = Z[((zt + i) & 0x1f) as usize];
        i += 1;
    }
    Operand::MultiReg { regs, count: n, arr: Some(a), lane: None, }
}
#[inline] fn zbare(n: u32) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn pbare(n: u32) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn m_mulvl(rn: u32, imm: i32) -> Operand {
    Operand::SveMem {
        base: gp_register(true, RegWidth::X64, rn as u8),
        offset: Register::None,
        arr: None,
        extend: ExtendType::Uxtx,
        imm,
        amount: 0,
        mode: SveMemMode::ScalarImmMulVl,
    }
}
#[inline] fn m_imm_hex(rn: u32, imm: i32) -> Operand {
    Operand::SveMem {
        base: gp_register(true, RegWidth::X64, rn as u8),
        offset: Register::None,
        arr: None,
        extend: ExtendType::Uxtx,
        imm,
        amount: 0,
        mode: SveMemMode::ScalarImm,
    }
}
#[inline] fn m_imm_dec(rn: u32, imm: i32) -> Operand {
    Operand::SveMem {
        base: gp_register(true, RegWidth::X64, rn as u8),
        offset: Register::None,
        arr: None,
        extend: ExtendType::Uxtx,
        imm,
        amount: 0,
        mode: SveMemMode::ScalarImmDec,
    }
}
#[inline] fn m_ss(rn: u32, rm: u32, amt: u8) -> Operand {
    let shift = if amt != 0 { 0x80 | amt } else { 0 };
    Operand::MemExt {
        base: gp_register(true, RegWidth::X64, rn as u8),
        index: gp_register(false, RegWidth::X64, rm as u8),
        extend: ExtendType::Uxtx,
        shift,
    }
}
#[inline] fn m_xz(rn: u32, zm: u32, a: VA, ext: ExtendType, amount: u8) -> Operand {
    Operand::SveMem {
        base: gp_register(true, RegWidth::X64, rn as u8),
        offset: Z[(zm & 0x1f) as usize],
        arr: Some(a),
        extend: ext,
        imm: 0,
        amount,
        mode: SveMemMode::ScalarVec,
    }
}
#[inline] fn m_vi(zn: u32, a: VA, imm: i32) -> Operand {
    Operand::SveMem {
        base: Z[(zn & 0x1f) as usize],
        offset: Register::None,
        arr: Some(a),
        extend: ExtendType::Uxtx,
        imm,
        amount: 0,
        mode: SveMemMode::VecImm,
    }
}
#[inline] fn m_vs(zn: u32, a: VA, rm: u32) -> Operand {
    Operand::SveMem {
        base: Z[(zn & 0x1f) as usize],
        offset: gp_register(false, RegWidth::X64, rm as u8),
        arr: Some(a),
        extend: ExtendType::Uxtx,
        imm: 0,
        amount: 0,
        mode: SveMemMode::VecScalar,
    }
}
#[inline] fn gmod(xs: u32, packed: bool, scaled: bool, amt: u32) -> (ExtendType, u8) {
    let ext = if packed {
        ExtendType::Uxtx
    } else if xs == 1 {
        ExtendType::Sxtw
    } else {
        ExtendType::Uxtw
    };
    let amount = if scaled && amt != 0 { amt as u8 } else { 0xFF };
    (ext, amount)
}
fn load_dtype(dt: u32) -> (Mnemonic, VA) {
    match dt & 0xf {
        0 => (Mnemonic::Ld1b, VA::Sb),
        1 => (Mnemonic::Ld1b, VA::Sh),
        2 => (Mnemonic::Ld1b, VA::Ss),
        3 => (Mnemonic::Ld1b, VA::Sd),
        4 => (Mnemonic::Ld1sw, VA::Sd),
        5 => (Mnemonic::Ld1h, VA::Sh),
        6 => (Mnemonic::Ld1h, VA::Ss),
        7 => (Mnemonic::Ld1h, VA::Sd),
        8 => (Mnemonic::Ld1sh, VA::Sd),
        9 => (Mnemonic::Ld1sh, VA::Ss),
        10 => (Mnemonic::Ld1w, VA::Ss),
        11 => (Mnemonic::Ld1w, VA::Sd),
        12 => (Mnemonic::Ld1sb, VA::Sd),
        13 => (Mnemonic::Ld1sb, VA::Ss),
        14 => (Mnemonic::Ld1sb, VA::Sh),
        _ => (Mnemonic::Ld1d, VA::Sd),
    }
}
fn store_dtype(dt: u32) -> Option<(Mnemonic, VA)> {
    Some(match dt & 0xf {
        0 => (Mnemonic::St1b, VA::Sb),
        1 => (Mnemonic::St1b, VA::Sh),
        2 => (Mnemonic::St1b, VA::Ss),
        3 => (Mnemonic::St1b, VA::Sd),
        5 => (Mnemonic::St1h, VA::Sh),
        6 => (Mnemonic::St1h, VA::Ss),
        7 => (Mnemonic::St1h, VA::Sd),
        10 => (Mnemonic::St1w, VA::Ss),
        11 => (Mnemonic::St1w, VA::Sd),
        15 => (Mnemonic::St1d, VA::Sd),
        _ => return None,
    })
}
fn lsl_of_mnem(m: Mnemonic) -> u8 {
    match m {
        Mnemonic::Ld1b | Mnemonic::Ld1sb | Mnemonic::St1b => 0,
        Mnemonic::Ld1h | Mnemonic::Ld1sh | Mnemonic::St1h => 1,
        Mnemonic::Ld1w | Mnemonic::Ld1sw | Mnemonic::St1w => 2,
        Mnemonic::Ld1d | Mnemonic::St1d => 3,
        _ => 0,
    }
}
fn gather_mnem(msz: u32, signed: bool, ff: bool) -> Mnemonic {
    match (msz & 3, signed, ff) {
        (0, false, false) => Mnemonic::Ld1b,
        (1, false, false) => Mnemonic::Ld1h,
        (2, false, false) => Mnemonic::Ld1w,
        (3, false, false) => Mnemonic::Ld1d,
        (0, false, true) => Mnemonic::Ldff1b,
        (1, false, true) => Mnemonic::Ldff1h,
        (2, false, true) => Mnemonic::Ldff1w,
        (3, false, true) => Mnemonic::Ldff1d,
        (0, true, false) => Mnemonic::Ld1sb,
        (1, true, false) => Mnemonic::Ld1sh,
        (2, true, false) => Mnemonic::Ld1sw,
        (3, true, false) => Mnemonic::Ld1d,
        (0, true, true) => Mnemonic::Ldff1sb,
        (1, true, true) => Mnemonic::Ldff1sh,
        (2, true, true) => Mnemonic::Ldff1sw,
        _ => Mnemonic::Ldff1d,
    }
}
#[inline] fn gather32_load_reserved(msz: u32, signed: bool) -> bool {
    msz == 3 || (msz == 2 && signed)
}
#[inline] fn gather64_load_reserved(msz: u32, signed: bool) -> bool {
    msz == 3 && signed
}
fn st1_mnem(msz: u32) -> Mnemonic {
    match msz & 3 {
        0 => Mnemonic::St1b,
        1 => Mnemonic::St1h,
        2 => Mnemonic::St1w,
        _ => Mnemonic::St1d,
    }
}
fn ldnt1_mnem(msz: u32, signed: bool) -> Mnemonic {
    match (msz & 3, signed) {
        (0, false) => Mnemonic::Ldnt1b,
        (1, false) => Mnemonic::Ldnt1h,
        (2, false) => Mnemonic::Ldnt1w,
        (3, false) => Mnemonic::Ldnt1d,
        (0, true) => Mnemonic::Ldnt1sb,
        (1, true) => Mnemonic::Ldnt1sh,
        _ => Mnemonic::Ldnt1sw,
    }
}
fn stnt1_mnem(msz: u32) -> Mnemonic {
    match msz & 3 {
        0 => Mnemonic::Stnt1b,
        1 => Mnemonic::Stnt1h,
        2 => Mnemonic::Stnt1w,
        _ => Mnemonic::Stnt1d,
    }
}
fn prf_mnem(sz: u32) -> Mnemonic {
    match sz & 3 {
        0 => Mnemonic::Prfb,
        1 => Mnemonic::Prfh,
        2 => Mnemonic::Prfw,
        _ => Mnemonic::Prfd,
    }
}
fn struct_mnem(nreg: u8, msz: u32, store: bool) -> Mnemonic {
    let m = msz & 3;
    match (nreg, store, m) {
        (2, false, 0) => Mnemonic::Ld2b,
        (2, false, 1) => Mnemonic::Ld2h,
        (2, false, 2) => Mnemonic::Ld2w,
        (2, false, 3) => Mnemonic::Ld2d,
        (3, false, 0) => Mnemonic::Ld3b,
        (3, false, 1) => Mnemonic::Ld3h,
        (3, false, 2) => Mnemonic::Ld3w,
        (3, false, 3) => Mnemonic::Ld3d,
        (4, false, 0) => Mnemonic::Ld4b,
        (4, false, 1) => Mnemonic::Ld4h,
        (4, false, 2) => Mnemonic::Ld4w,
        (4, false, 3) => Mnemonic::Ld4d,
        (2, true, 0) => Mnemonic::St2b,
        (2, true, 1) => Mnemonic::St2h,
        (2, true, 2) => Mnemonic::St2w,
        (2, true, 3) => Mnemonic::St2d,
        (3, true, 0) => Mnemonic::St3b,
        (3, true, 1) => Mnemonic::St3h,
        (3, true, 2) => Mnemonic::St3w,
        (3, true, 3) => Mnemonic::St3d,
        (4, true, 0) => Mnemonic::St4b,
        (4, true, 1) => Mnemonic::St4h,
        (4, true, 2) => Mnemonic::St4w,
        _ => Mnemonic::St4d,
    }
}
fn ld1r_entry(key: u32) -> Option<(Mnemonic, VA)> {
    Some(match key {
        4 => (Mnemonic::Ld1rb, VA::Sb),
        5 => (Mnemonic::Ld1rb, VA::Sh),
        6 => (Mnemonic::Ld1rb, VA::Ss),
        7 => (Mnemonic::Ld1rb, VA::Sd),
        12 => (Mnemonic::Ld1rsw, VA::Sd),
        13 => (Mnemonic::Ld1rh, VA::Sh),
        14 => (Mnemonic::Ld1rh, VA::Ss),
        15 => (Mnemonic::Ld1rh, VA::Sd),
        20 => (Mnemonic::Ld1rsh, VA::Sd),
        21 => (Mnemonic::Ld1rsh, VA::Ss),
        22 => (Mnemonic::Ld1rw, VA::Ss),
        23 => (Mnemonic::Ld1rw, VA::Sd),
        28 => (Mnemonic::Ld1rsb, VA::Sd),
        29 => (Mnemonic::Ld1rsb, VA::Ss),
        30 => (Mnemonic::Ld1rsb, VA::Sh),
        31 => (Mnemonic::Ld1rd, VA::Sd),
        _ => return None,
    })
}
fn ld1r_scale(m: Mnemonic) -> i32 {
    match m {
        Mnemonic::Ld1rb | Mnemonic::Ld1rsb => 1,
        Mnemonic::Ld1rh | Mnemonic::Ld1rsh => 2,
        Mnemonic::Ld1rw | Mnemonic::Ld1rsw => 4,
        _ => 8,
    }
}
#[inline] fn ld(out: &mut Instruction, m: Mnemonic, form: Form, a: VA, zt: u32, pg: u32, addr: Operand) {
    out.set(code_for(m, form));
    out.set_alias(m);
    out.push_operand(zlist(zt, 1, a));
    out.push_operand(pg_z(pg));
    out.push_operand(addr);
}
#[inline] fn st(out: &mut Instruction, m: Mnemonic, form: Form, a: VA, zt: u32, pg: u32, addr: Operand) {
    out.set(code_for(m, form));
    out.set_alias(m);
    out.push_operand(zlist(zt, 1, a));
    out.push_operand(pg_plain(pg));
    out.push_operand(addr);
}
#[allow(clippy::too_many_arguments)]
#[inline] fn structured(
    out: &mut Instruction,
    m: Mnemonic,
    form: Form,
    a: VA,
    zt: u32,
    nreg: u8,
    pg: u32,
    addr: Operand,
    store: bool,
) {
    out.set(code_for(m, form));
    out.set_alias(m);
    out.push_operand(zlist(zt, nreg, a));
    out.push_operand(if store { pg_plain(pg) } else { pg_z(pg) });
    out.push_operand(addr);
}
#[inline] fn prf(out: &mut Instruction, m: Mnemonic, form: Form, zt: u32, pg: u32, addr: Operand) {
    if zt & 0b1_0000 != 0 { return; }
    out.set(code_for(m, form));
    out.set_alias(m);
    out.push_operand(prefetch_op_sve(zt));
    out.push_operand(pg_plain(pg));
    out.push_operand(addr);
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
        if true {
        decode_qword(word, out);
        if !out.is_invalid() { return; }
    }
    match bits(word, 24, 8) {
        0xa4 | 0xa5 | 0xe4 | 0xe5 => decode_contig(word, out),
        0x84 | 0x85 | 0xc4 | 0xc5 => decode_gather(word, out),
        _ => {}
    }
}
#[inline] fn decode_qword(word: u32, out: &mut Instruction) {
    let top = bits(word, 24, 8);
    let pg = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let zt = bits(word, 0, 5);
    decode_qword_single(word, top, pg, rn, zt, out);
    if !out.is_invalid() { return; }
    match top {
        0xc4 if bits(word, 21, 3) == 0b000 && bits(word, 13, 3) == 0b101 => {
            let rm = bits(word, 16, 5);
            out.set(Mnemonic::Ld1q);
            out.push_operand(zlist(zt, 1, VA::Sq));
            out.push_operand(pg_z(pg));
            out.push_operand(q_gather_addr(rn, rm));
        }
        0xe4 if bits(word, 21, 3) == 0b001 && bits(word, 13, 3) == 0b001 => {
            let rm = bits(word, 16, 5);
            out.set(Mnemonic::St1q);
            out.push_operand(zlist(zt, 1, VA::Sq));
            out.push_operand(pg_plain(pg));
            out.push_operand(q_gather_addr(rn, rm));
        }
        0xa4 | 0xa5 if bit(word, 22) == 0 => {
            let nreg = match bits(word, 23, 2) {
                0b01 => 2,
                0b10 => 3,
                0b11 => 4,
                _ => return,
            };
            decode_qword_struct(word, nreg, false, pg, rn, zt, out);
        }
        0xe4 => {
            let nreg = match bits(word, 22, 3) {
                0b001 => 2,
                0b010 => 3,
                0b011 => 4,
                _ => return,
            };
            decode_qword_struct(word, nreg, true, pg, rn, zt, out);
        }
        _ => {}
    }
}
#[inline] fn decode_qword_single(word: u32, top: u32, pg: u32, rn: u32, zt: u32, out: &mut Instruction) {
    if bit(word, 21) != 0 { return; }
    let sz = bits(word, 22, 2); // <23:22>
    let op = bits(word, 13, 3); // <15:13>
    let rm = bits(word, 16, 5); // <20:16> (scalar+scalar offset register)
    let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32; // <19:16> imm4
    match top {
        0xa5 => {
            let (code_ss, code_imm, lsl) = match sz {
                0b00 => (Mnemonic::Ld1w, Mnemonic::Ld1w, 2u8),
                0b10 => (Mnemonic::Ld1d, Mnemonic::Ld1d, 3u8),
                _ => return,
            };
            if op == 0b100 {
                if rm == 0b11111 { return; }
                out.set(code_ss);
                out.push_operand(zlist(zt, 1, VA::Sq));
                out.push_operand(pg_z(pg));
                out.push_operand(m_ss(rn, rm, lsl));
            } else if op == 0b001 && bit(word, 20) == 1 {
                out.set(code_imm);
                out.push_operand(zlist(zt, 1, VA::Sq));
                out.push_operand(pg_z(pg));
                out.push_operand(m_mulvl(rn, i4));
            }
        }
        0xe5 => {
            let (code_ss, code_imm, lsl) = match sz {
                0b00 => (Mnemonic::St1w, Mnemonic::St1w, 2u8),
                0b11 => (Mnemonic::St1d, Mnemonic::St1d, 3u8),
                _ => return,
            };
            if op == 0b010 {
                if rm == 0b11111 { return; }
                out.set(code_ss);
                out.push_operand(zlist(zt, 1, VA::Sq));
                out.push_operand(pg_plain(pg));
                out.push_operand(m_ss(rn, rm, lsl));
            } else if op == 0b111 && bit(word, 20) == 0 {
                out.set(code_imm);
                out.push_operand(zlist(zt, 1, VA::Sq));
                out.push_operand(pg_plain(pg));
                out.push_operand(m_mulvl(rn, i4));
            }
        }
        _ => {}
    }
}
#[inline] fn decode_qword_struct(
    word: u32,
    nreg: u8,
    store: bool,
    pg: u32,
    rn: u32,
    zt: u32,
    out: &mut Instruction,
) {
    let ss_sel = if store { 0b000 } else { 0b100 };
    let imm_sel = if store { 0b000 } else { 0b111 };
    if bit(word, 21) == 1 && bits(word, 13, 3) == ss_sel {
        let rm = bits(word, 16, 5);
        if rm == 0b11111 { return; }
        let code = qword_struct_code(nreg, store, true);
        out.set(code);
        out.push_operand(zlist(zt, nreg, VA::Sq));
        out.push_operand(if store { pg_plain(pg) } else { pg_z(pg) });
        out.push_operand(m_ss(rn, rm, 4));
    } else if bit(word, 21) == 0
        && bit(word, 20) == (if store { 0 } else { 1 })
        && bits(word, 13, 3) == imm_sel
    {
        let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
        let code = qword_struct_code(nreg, store, false);
        out.set(code);
        out.push_operand(zlist(zt, nreg, VA::Sq));
        out.push_operand(if store { pg_plain(pg) } else { pg_z(pg) });
        out.push_operand(m_mulvl(rn, i4 * nreg as i32));
    }
}
fn qword_struct_code(nreg: u8, store: bool, _ss: bool) -> Mnemonic {
    match (nreg, store) {
        (2, false) => Mnemonic::Ld2q,
        (3, false) => Mnemonic::Ld3q,
        (_, false) => Mnemonic::Ld4q,
        (2, true) => Mnemonic::St2q,
        (3, true) => Mnemonic::St3q,
        (_, true) => Mnemonic::St4q,
    }
}
#[inline] fn q_gather_addr(zn: u32, rm: u32) -> Operand {
    if rm == 0b11111 {
        m_vi(zn, VA::Sd, 0)
    } else {
        m_vs(zn, VA::Sd, rm)
    }
}
#[inline] fn decode_contig(word: u32, out: &mut Instruction) {
    let top = bits(word, 24, 8);
    let msz = bits(word, 23, 2);
    let b22 = bits(word, 22, 1);
    let b21 = bits(word, 21, 1);
    let op = bits(word, 13, 3);
    let dtype = bits(word, 21, 4);
    let pg = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let zt = bits(word, 0, 5);
    let rm = bits(word, 16, 5);
    let store = top == 0xe4 || top == 0xe5;
    let e = esz(msz);
    if !store {
        match op {
            0 | 1 => {
                if b22 == 1 { return; }
                let m = match (b21, msz & 3) {
                    (0, 0) => Mnemonic::Ld1rqb,
                    (0, 1) => Mnemonic::Ld1rqh,
                    (0, 2) => Mnemonic::Ld1rqw,
                    (0, 3) => Mnemonic::Ld1rqd,
                    (_, 0) => Mnemonic::Ld1rob,
                    (_, 1) => Mnemonic::Ld1roh,
                    (_, 2) => Mnemonic::Ld1row,
                    _ => Mnemonic::Ld1rod,
                };
                if op == 0 {
                    if rm == 0b11111 { return; }
                    ld(out, m, Form::Ss, e, zt, pg, m_ss(rn, rm, msz as u8));
                } else {
                    if bits(word, 20, 1) == 1 { return; }
                    let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                    if b21 == 0 {
                        ld(out, m, Form::Imm, e, zt, pg, m_imm_dec(rn, i4 * 16));
                    } else {
                        ld(out, m, Form::Imm, e, zt, pg, m_imm_hex(rn, i4));
                    }
                }
            }
            2 | 3 => {
                if op == 2 && rm == 0b11111 { return; }
                let (m, a) = load_dtype(dtype);
                let mn = if op == 3 { ff_of(m) } else { m };
                ld(
                    out,
                    mn,
                    Form::Ss,
                    a,
                    zt,
                    pg,
                    m_ss(rn, rm, lsl_of_mnem(m) as u32 as u8),
                );
            }
            5 => {
                let (m, a) = load_dtype(dtype);
                let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                let mn = if bits(word, 20, 1) == 1 { nf_of(m) } else { m };
                ld(out, mn, Form::Imm, a, zt, pg, m_mulvl(rn, i4));
            }
            6 | 7 => {
                if op == 6 && rm == 0b11111 { return; }
                if op == 7 && bits(word, 20, 1) == 1 { return; }
                let nr = (b22 * 2 + b21) as u8; // 0 -> LDNT1, else nreg-1
                let e2 = esz(msz);
                if nr == 0 {
                    let m = ldnt1_mnem(msz, false);
                    if op == 6 {
                        ld(out, m, Form::Ss, e2, zt, pg, m_ss(rn, rm, msz as u8));
                    } else {
                        let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                        ld(out, m, Form::Imm, e2, zt, pg, m_mulvl(rn, i4));
                    }
                } else {
                    let nreg = nr + 1;
                    let m = struct_mnem(nreg, msz, false);
                    if op == 6 {
                        structured(
                            out,
                            m,
                            Form::Ss,
                            e2,
                            zt,
                            nreg,
                            pg,
                            m_ss(rn, rm, msz as u8),
                            false,
                        );
                    } else {
                        let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                        structured(
                            out,
                            m,
                            Form::Imm,
                            e2,
                            zt,
                            nreg,
                            pg,
                            m_mulvl(rn, i4 * nreg as i32),
                            false,
                        );
                    }
                }
            }
            _ => {}
        }
        return;
    }
    if top == 0xe5 && msz == 3 && b22 == 0 && (op == 0 || op == 2) {
        decode_ldr_str(word, out, true);
        return;
    }
    match op {
        2 => {
            if rm == 0b11111 { return; }
            if let Some((m, a)) = store_dtype(dtype) {
                st(
                    out,
                    m,
                    Form::Ss,
                    a,
                    zt,
                    pg,
                    m_ss(rn, rm, lsl_of_mnem(m) as u32 as u8),
                );
            }
        }
        3 => {
            if rm == 0b11111 { return; }
            let nr = (b22 * 2 + b21) as u8;
            let e2 = esz(msz);
            if nr == 0 {
                let m = stnt1_mnem(msz);
                st(out, m, Form::Ss, e2, zt, pg, m_ss(rn, rm, msz as u8));
            } else {
                let nreg = nr + 1;
                let m = struct_mnem(nreg, msz, true);
                structured(
                    out,
                    m,
                    Form::Ss,
                    e2,
                    zt,
                    nreg,
                    pg,
                    m_ss(rn, rm, msz as u8),
                    true,
                );
            }
        }
        7 => {
            let e2 = esz(msz);
            if bits(word, 20, 1) == 0 {
                if let Some((m, a)) = store_dtype(dtype) {
                    let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                    st(out, m, Form::Imm, a, zt, pg, m_mulvl(rn, i4));
                }
            } else {
                let nr = (b22 * 2 + b21) as u8;
                let i4 = sign_extend(bits(word, 16, 4) as u64, 4) as i32;
                if nr == 0 {
                    let m = stnt1_mnem(msz);
                    st(out, m, Form::Imm, e2, zt, pg, m_mulvl(rn, i4));
                } else {
                    let nreg = nr + 1;
                    let m = struct_mnem(nreg, msz, true);
                    structured(
                        out,
                        m,
                        Form::Imm,
                        e2,
                        zt,
                        nreg,
                        pg,
                        m_mulvl(rn, i4 * nreg as i32),
                        true,
                    );
                }
            }
        }
        _ => decode_scatter(word, out),
    }
}
fn ff_of(m: Mnemonic) -> Mnemonic {
    match m {
        Mnemonic::Ld1b => Mnemonic::Ldff1b,
        Mnemonic::Ld1h => Mnemonic::Ldff1h,
        Mnemonic::Ld1w => Mnemonic::Ldff1w,
        Mnemonic::Ld1d => Mnemonic::Ldff1d,
        Mnemonic::Ld1sb => Mnemonic::Ldff1sb,
        Mnemonic::Ld1sh => Mnemonic::Ldff1sh,
        Mnemonic::Ld1sw => Mnemonic::Ldff1sw,
        other => other,
    }
}
fn nf_of(m: Mnemonic) -> Mnemonic {
    match m {
        Mnemonic::Ld1b => Mnemonic::Ldnf1b,
        Mnemonic::Ld1h => Mnemonic::Ldnf1h,
        Mnemonic::Ld1w => Mnemonic::Ldnf1w,
        Mnemonic::Ld1d => Mnemonic::Ldnf1d,
        Mnemonic::Ld1sb => Mnemonic::Ldnf1sb,
        Mnemonic::Ld1sh => Mnemonic::Ldnf1sh,
        Mnemonic::Ld1sw => Mnemonic::Ldnf1sw,
        other => other,
    }
}
#[inline] fn decode_scatter(word: u32, out: &mut Instruction) {
    let msz = bits(word, 23, 2);
    let b22 = bits(word, 22, 1);
    let b21 = bits(word, 21, 1);
    let op = bits(word, 13, 3);
    let pg = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let zt = bits(word, 0, 5);
    let rm = bits(word, 16, 5);
    let zm = bits(word, 16, 5);
    match op {
        1 => {
            if b21 == 1 || (msz == 3 && b22 == 1) { return; }
            let oe = if b22 == 1 { VA::Ss } else { VA::Sd };
            st(out, stnt1_mnem(msz), Form::Vs, oe, zt, pg, m_vs(rn, oe, rm));
        }
        4 | 6 => {
            if (msz == 0 && b21 == 1) || (msz == 3 && b22 == 1) { return; }
            let oe = if b22 == 1 { VA::Ss } else { VA::Sd };
            let xs = if op == 6 { 1 } else { 0 };
            let (ext, amt) = gmod(xs, false, b21 == 1, msz);
            let f = if oe == VA::Ss { Form::G32 } else { Form::G64 };
            st(
                out,
                st1_mnem(msz),
                f,
                oe,
                zt,
                pg,
                m_xz(rn, zm, oe, ext, amt),
            );
        }
        5 => {
            if b22 == 0 {
                if msz == 0 && b21 == 1 { return; }
                let (ext, amt) = gmod(0, true, b21 == 1, msz);
                st(
                    out,
                    st1_mnem(msz),
                    Form::G64,
                    VA::Sd,
                    zt,
                    pg,
                    m_xz(rn, zm, VA::Sd, ext, amt),
                );
            } else {
                if msz == 3 && b21 == 1 { return; }
                let oe = if b21 == 1 { VA::Ss } else { VA::Sd };
                let imm = (bits(word, 16, 5) as i32) * (1i32 << msz);
                let f = if oe == VA::Ss { Form::G32 } else { Form::G64 };
                st(out, st1_mnem(msz), f, oe, zt, pg, m_vi(rn, oe, imm));
            }
        }
        _ => {}
    }
}
#[inline] fn decode_gather(word: u32, out: &mut Instruction) {
    let top = bits(word, 24, 8);
    let msz = bits(word, 23, 2);
    let b22 = bits(word, 22, 1);
    let b21 = bits(word, 21, 1);
    let op = bits(word, 13, 3);
    let pg = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let zt = bits(word, 0, 5);
    let rm = bits(word, 16, 5);
    let zm = bits(word, 16, 5);
    let is64 = top == 0xc4 || top == 0xc5;
    let dst = if is64 { VA::Sd } else { VA::Ss };
    if top == 0x85 && msz == 3 {
        if (op == 0 || op == 2) && b22 == 0 {
            decode_ldr_str(word, out, false);
            return;
        }
        if b22 == 1 && op < 4 {
            let i6 = sign_extend(bits(word, 16, 6) as u64, 6) as i32;
            prf(out, prf_mnem(op), Form::Imm, zt, pg, m_mulvl(rn, i6));
            return;
        }
    }
    if !is64 {
        decode_gather_32(word, top, msz, b22, b21, op, pg, rn, zt, rm, zm, dst, out);
    } else {
        decode_gather_64(word, msz, b22, b21, op, pg, rn, zt, rm, zm, dst, out);
    }
}
#[allow(clippy::too_many_arguments)]
#[inline] fn decode_gather_32(
    word: u32,
    _top: u32,
    msz: u32,
    b22: u32,
    b21: u32,
    op: u32,
    pg: u32,
    rn: u32,
    zt: u32,
    rm: u32,
    zm: u32,
    dst: VA,
    out: &mut Instruction,
) {
    if b22 == 1 && op >= 4 {
        decode_ld1r(word, out);
        return;
    }
    if msz == 0 && b21 == 1 && op < 4 {
        let (ext, amt) = gmod(b22, false, op > 0, op);
        prf(
            out,
            prf_mnem(op),
            Form::G32,
            zt,
            pg,
            m_xz(rn, zm, dst, ext, amt),
        );
        return;
    }
    if b21 == 1 && op >= 4 {
        let ff = op == 5 || op == 7;
        let signed = op == 4 || op == 5;
        if gather32_load_reserved(msz, signed) { return; }
        let m = gather_mnem(msz, signed, ff);
        let imm = (bits(word, 16, 5) as i32) * (1i32 << msz);
        ld(out, m, Form::Vi, dst, zt, pg, m_vi(rn, dst, imm));
        return;
    }
    if op <= 3 {
        let ff = op == 1 || op == 3;
        let signed = op == 0 || op == 1;
        if gather32_load_reserved(msz, signed) { return; }
        let m = gather_mnem(msz, signed, ff);
        let (ext, amt) = gmod(b22, false, b21 == 1, msz);
        ld(out, m, Form::G32, dst, zt, pg, m_xz(rn, zm, dst, ext, amt));
        return;
    }
    match op {
        6 if rm != 0b11111 => prf(
            out,
            prf_mnem(msz),
            Form::Ss,
            zt,
            pg,
            m_ss(rn, rm, msz as u8),
        ),
        7 => {
            let imm = (bits(word, 16, 5) as i32) * (1i32 << msz);
            prf(out, prf_mnem(msz), Form::Vi, zt, pg, m_vi(rn, dst, imm));
        }
        4 | 5 => {
            if gather32_load_reserved(msz, op == 4) { return; }
            let m = ldnt1_mnem(msz, op == 4);
            ld(out, m, Form::Vs, dst, zt, pg, m_vs(rn, dst, rm));
        }
        _ => {}
    }
}
#[allow(clippy::too_many_arguments)]
#[inline] fn decode_gather_64(
    word: u32,
    msz: u32,
    b22: u32,
    b21: u32,
    op: u32,
    pg: u32,
    rn: u32,
    zt: u32,
    rm: u32,
    zm: u32,
    dst: VA,
    out: &mut Instruction,
) {
    if msz == 0 && op < 4 && b21 == 1 {
        let (ext, amt) = gmod(b22, false, true, op);
        prf(
            out,
            prf_mnem(op),
            Form::G64,
            zt,
            pg,
            m_xz(rn, zm, dst, ext, amt),
        );
        return;
    }
    if msz == 0 && op >= 4 && b22 == 1 && b21 == 1 {
        let sz = op - 4;
        let (ext, amt) = gmod(0, true, sz > 0, sz);
        prf(
            out,
            prf_mnem(sz),
            Form::G64,
            zt,
            pg,
            m_xz(rn, zm, dst, ext, amt),
        );
        return;
    }
    if msz == 0 && op == 7 && b22 == 0 && b21 == 0 {
        let imm = bits(word, 16, 5) as i32;
        prf(out, Mnemonic::Prfb, Form::Vi, zt, pg, m_vi(rn, dst, imm));
        return;
    }
    if op <= 3 {
        let ff = op == 1 || op == 3;
        let signed = op == 0 || op == 1;
        if gather64_load_reserved(msz, signed) { return; }
        let m = gather_mnem(msz, signed, ff);
        let (ext, amt) = gmod(b22, false, b21 == 1, msz);
        ld(out, m, Form::G64, dst, zt, pg, m_xz(rn, zm, dst, ext, amt));
        return;
    }
    if b22 == 0 && b21 == 0 {
        match op {
            7 => {
                let imm = (bits(word, 16, 5) as i32) * (1i32 << msz);
                prf(out, prf_mnem(msz), Form::Vi, zt, pg, m_vi(rn, dst, imm));
            }
            4 | 6 => {
                if gather64_load_reserved(msz, op == 4) { return; }
                let m = ldnt1_mnem(msz, op == 4);
                ld(out, m, Form::Vs, dst, zt, pg, m_vs(rn, dst, rm));
            }
            _ => {}
        }
        return;
    }
    if b22 == 0 && b21 == 1 {
        let ff = op == 5 || op == 7;
        let signed = op == 4 || op == 5;
        if gather64_load_reserved(msz, signed) { return; }
        let m = gather_mnem(msz, signed, ff);
        let imm = (bits(word, 16, 5) as i32) * (1i32 << msz);
        ld(out, m, Form::Vi, dst, zt, pg, m_vi(rn, dst, imm));
        return;
    }
    let ff = op == 5 || op == 7;
    let signed = op == 4 || op == 5;
    if gather64_load_reserved(msz, signed) { return; }
    let m = gather_mnem(msz, signed, ff);
    let (ext, amt) = gmod(0, true, b21 == 1, msz);
    ld(out, m, Form::G64, dst, zt, pg, m_xz(rn, zm, dst, ext, amt));
}
#[inline] fn decode_ld1r(word: u32, out: &mut Instruction) {
    let key = (bits(word, 23, 2) << 3) | bits(word, 13, 3);
    let (m, a) = match ld1r_entry(key) {
        Some(v) => v,
        None => return,
    };
    let imm = (bits(word, 16, 6) as i32) * ld1r_scale(m);
    ld(
        out,
        m,
        Form::Imm,
        a,
        bits(word, 0, 5),
        bits(word, 10, 3),
        m_imm_hex(bits(word, 5, 5), imm),
    );
}
#[inline] fn decode_ldr_str(word: u32, out: &mut Instruction, store: bool) {
    let rn = bits(word, 5, 5);
    let imm9 = sign_extend(((bits(word, 16, 6) << 3) | bits(word, 10, 3)) as u64, 9) as i32;
    let is_vec = bits(word, 14, 1) == 1;
    let addr = m_mulvl(rn, imm9);
    if is_vec {
        let code = if store { Mnemonic::Str } else { Mnemonic::Ldr };
        out.set(code);
        out.set_alias(if store { Mnemonic::Str } else { Mnemonic::Ldr });
        out.push_operand(zbare(bits(word, 0, 5)));
        out.push_operand(addr);
    } else {
        if bits(word, 4, 1) == 1 { return; }
        let code = if store { Mnemonic::Str } else { Mnemonic::Ldr };
        out.set(code);
        out.set_alias(if store { Mnemonic::Str } else { Mnemonic::Ldr });
        out.push_operand(pbare(bits(word, 0, 4)));
        out.push_operand(addr);
    }
}
