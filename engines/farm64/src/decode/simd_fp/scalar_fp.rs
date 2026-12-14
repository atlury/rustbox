use crate::decode::bits::{bit, bits, vfp_expand_imm};
use crate::enums::Condition;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth, Register};
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prec {
    S,
    D,
    H,
}
impl Prec {
#[inline] fn from_ftype(ftype: u32) -> Option<Prec> {
        match ftype {
            0b00 => Some(Prec::S),
            0b01 => Some(Prec::D),
            0b11 => Some(Prec::H),
            _ => None,
        }
    }
#[inline] fn needs_fp16(self) -> bool {
        matches!(self, Prec::H)
    }
}
#[inline] fn fp_reg(p: Prec, n: u32) -> Operand {
    let n = (n & 0x1f) as u8;
    let reg = match p {
        Prec::S => s_reg(n),
        Prec::D => d_reg(n),
        Prec::H => h_reg(n),
    };
    plain(reg)
}
#[inline] fn plain(reg: Register) -> Operand {
    Operand::Reg { reg, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn gpr(w: RegWidth, n: u32) -> Operand {
    plain(gp_register(false, w, (n & 0x1f) as u8))
}
#[inline] fn width_of(sf: u32) -> RegWidth {
    if sf & 1 == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    }
}
#[inline] pub fn decode_float2fix(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let s = bit(word, 29); // must be 0
    let ftype = bits(word, 22, 2);
    let rmode = bits(word, 19, 2);
    let opcode = bits(word, 16, 3);
    let scale = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    if sf == 0 && bit(scale, 5) == 0 { return; }
    let w = width_of(sf);
    let fbits = 64 - scale; // #fbits operand value.
    let (code, int_to_fp) = match (rmode, opcode) {
        (0b00, 0b010) => (scvtf_fixed_code(p, sf), true),
        (0b00, 0b011) => (ucvtf_fixed_code(p, sf), true),
        (0b11, 0b000) => (fcvtzs_fixed_code(p, sf), false),
        (0b11, 0b001) => (fcvtzu_fixed_code(p, sf), false),
        _ => return,
    };
    out.set(code);
    if int_to_fp {
        out.push_operand(fp_reg(p, rd));
        out.push_operand(gpr(w, rn));
        out.push_operand(Operand::ImmUnsigned(fbits as u64));
    } else {
        out.push_operand(gpr(w, rd));
        out.push_operand(fp_reg(p, rn));
        out.push_operand(Operand::ImmUnsigned(fbits as u64));
    }
}
#[inline] pub fn decode_float2int(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let s = bit(word, 29); // must be 0
    let ftype = bits(word, 22, 2);
    let rmode = bits(word, 19, 2);
    let opcode = bits(word, 16, 3);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if s != 0 { return; }
    if sf == 1 && ftype == 0b10 && rmode == 0b01 {
        match opcode {
            0b110 => {
                out.set(Mnemonic::Fmov);
                out.push_operand(gpr(RegWidth::X64, rd));
                out.push_operand(v_d1(rn));
                return;
            }
            0b111 => {
                out.set(Mnemonic::Fmov);
                out.push_operand(v_d1(rd));
                out.push_operand(gpr(RegWidth::X64, rn));
                return;
            }
            _ => return,
        }
    }
    if sf == 0 && ftype == 0b01 && rmode == 0b11 && opcode == 0b110 {
        out.set(Mnemonic::Fjcvtzs);
        out.push_operand(gpr(RegWidth::W32, rd));
        out.push_operand(fp_reg(Prec::D, rn));
        return;
    }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    let w = width_of(sf);
    if decode_fprcvt(rmode, opcode, sf, p, rn, rd, out) { return; }
    if rmode == 0b00 && (opcode == 0b110 || opcode == 0b111) {
        return fmov_general(word, p, sf, w, opcode, rn, rd, out);
    }
    let (code, int_to_fp) = match (rmode, opcode) {
        (0b00, 0b000) => (Mnemonic::Fcvtns, false),
        (0b00, 0b001) => (Mnemonic::Fcvtnu, false),
        (0b00, 0b010) => (scvtf_int_code(p, sf), true),
        (0b00, 0b011) => (ucvtf_int_code(p, sf), true),
        (0b00, 0b100) => (Mnemonic::Fcvtas, false),
        (0b00, 0b101) => (Mnemonic::Fcvtau, false),
        (0b01, 0b000) => (Mnemonic::Fcvtps, false),
        (0b01, 0b001) => (Mnemonic::Fcvtpu, false),
        (0b10, 0b000) => (Mnemonic::Fcvtms, false),
        (0b10, 0b001) => (Mnemonic::Fcvtmu, false),
        (0b11, 0b000) => (fcvtzs_int_code(p, sf), false),
        (0b11, 0b001) => (fcvtzu_int_code(p, sf), false),
        _ => return,
    };
    out.set(code);
    if int_to_fp {
        out.push_operand(fp_reg(p, rd));
        out.push_operand(gpr(w, rn));
    } else {
        out.push_operand(gpr(w, rd));
        out.push_operand(fp_reg(p, rn));
    }
}
#[inline] fn int_holder_prec(sf: u32) -> Prec {
    if sf & 1 == 1 {
        Prec::D
    } else {
        Prec::S
    }
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_fprcvt(
    rmode: u32,
    opcode: u32,
    sf: u32,
    p: Prec,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) -> bool {
    let (code, int_to_fp) = match (rmode, opcode) {
        (0b01, 0b010) => (Mnemonic::Fcvtns, false),
        (0b01, 0b011) => (Mnemonic::Fcvtnu, false),
        (0b10, 0b010) => (Mnemonic::Fcvtps, false),
        (0b10, 0b011) => (Mnemonic::Fcvtpu, false),
        (0b10, 0b100) => (Mnemonic::Fcvtms, false),
        (0b10, 0b101) => (Mnemonic::Fcvtmu, false),
        (0b10, 0b110) => (Mnemonic::Fcvtzs, false),
        (0b10, 0b111) => (Mnemonic::Fcvtzu, false),
        (0b11, 0b010) => (Mnemonic::Fcvtas, false),
        (0b11, 0b011) => (Mnemonic::Fcvtau, false),
        (0b11, 0b100) => (Mnemonic::Scvtf, true),
        (0b11, 0b101) => (Mnemonic::Ucvtf, true),
        _ => return false,
    };
        let int_p = int_holder_prec(sf); // only ever S or D.
    if p == int_p { return false; }
    if p == Prec::H && false { return false; }
    out.set(code);
    if int_to_fp {
        out.push_operand(fp_reg(p, rd));
        out.push_operand(fp_reg(int_p, rn));
    } else {
        out.push_operand(fp_reg(int_p, rd));
        out.push_operand(fp_reg(p, rn));
    }
    true
}
#[inline] #[allow(clippy::too_many_arguments)]
fn fmov_general(
    _word: u32,
    p: Prec,
    sf: u32,
    w: RegWidth,
    opcode: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let ok = matches!((sf, p), (0, Prec::S) | (1, Prec::D) | (_, Prec::H));
    if !ok { return; }
    let from_fp = opcode == 0b110; // 6 -> FP to GP, 7 -> GP to FP.
    let code = match (p, sf, from_fp) {
        (Prec::S, _, true) => Mnemonic::Fmov,
        (Prec::S, _, false) => Mnemonic::Fmov,
        (Prec::D, _, true) => Mnemonic::Fmov,
        (Prec::D, _, false) => Mnemonic::Fmov,
        (Prec::H, 0, true) => Mnemonic::Fmov,
        (Prec::H, 0, false) => Mnemonic::Fmov,
        (Prec::H, _, true) => Mnemonic::Fmov,
        (Prec::H, _, false) => Mnemonic::Fmov,
    };
    out.set(code);
    if from_fp {
        out.push_operand(gpr(w, rd));
        out.push_operand(fp_reg(p, rn));
    } else {
        out.push_operand(fp_reg(p, rd));
        out.push_operand(gpr(w, rn));
    }
}
#[inline] pub fn decode_floatdp1(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let opcode = bits(word, 15, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if m != 0 || s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    if opcode == 0b000110 {
        if p != Prec::D  { return; }
        out.set(Mnemonic::Bfcvt);
        out.push_operand(plain(h_reg(rd as u8 & 0x1f)));
        out.push_operand(fp_reg(Prec::S, rn));
        return;
    }
    if (opcode & 0b111100) == 0b000100 {
        let dst = match opcode & 0b11 {
            0b00 => Prec::S,
            0b01 => Prec::D,
            0b11 => Prec::H,
            _ => return, // opcode<1:0>==10 is UNALLOCATED.
        };
        if dst == p {
            return; // same-precision FCVT is not allocated.
        }
        let code = match fcvt_code(p, dst) {
            Some(c) => c,
            None => return,
        };
        out.set(code);
        out.push_operand(fp_reg(dst, rd));
        out.push_operand(fp_reg(p, rn));
        return;
    }
    let code = match opcode {
        0b000000 => fmov_dp1_code(p),
        0b000001 => fabs_code(p),
        0b000010 => fneg_code(p),
        0b000011 => fsqrt_code(p),
        0b001000 => frintn_code(p),
        0b001001 => frintp_code(p),
        0b001010 => frintm_code(p),
        0b001011 => frintz_code(p),
        0b001100 => frinta_code(p),
        0b001110 => frintx_code(p),
        0b001111 => frinti_code(p),
        0b010000 => match frint32z_code(p) {
            Some(c) => c,
            None => return,
        },
        0b010001 => match frint32x_code(p) {
            Some(c) => c,
            None => return,
        },
        0b010010 => match frint64z_code(p) {
            Some(c) => c,
            None => return,
        },
        0b010011 => match frint64x_code(p) {
            Some(c) => c,
            None => return,
        },
        _ => return,
    };
    out.set(code);
    out.push_operand(fp_reg(p, rd));
    out.push_operand(fp_reg(p, rn));
}
#[inline] pub fn decode_floatdp2(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let opcode = bits(word, 12, 4);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if m != 0 || s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    let code = match opcode {
        0b0000 => fmul_code(p),
        0b0001 => fdiv_code(p),
        0b0010 => fadd_code(p),
        0b0011 => fsub_code(p),
        0b0100 => fmax_code(p),
        0b0101 => fmin_code(p),
        0b0110 => fmaxnm_code(p),
        0b0111 => fminnm_code(p),
        0b1000 => fnmul_code(p),
        _ => return,
    };
    out.set(code);
    out.push_operand(fp_reg(p, rd));
    out.push_operand(fp_reg(p, rn));
    out.push_operand(fp_reg(p, rm));
}
#[inline] pub fn decode_floatdp3(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let o1 = bit(word, 21);
    let o0 = bit(word, 15);
    let rm = bits(word, 16, 5);
    let ra = bits(word, 10, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if m != 0 || s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    let code = match (o1, o0) {
        (0, 0) => fmadd_code(p),
        (0, 1) => fmsub_code(p),
        (1, 0) => fnmadd_code(p),
        (_, _) => fnmsub_code(p),
    };
    out.set(code);
    out.push_operand(fp_reg(p, rd));
    out.push_operand(fp_reg(p, rn));
    out.push_operand(fp_reg(p, rm));
    out.push_operand(fp_reg(p, ra));
}
#[inline] pub fn decode_floatcmp(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let op = bits(word, 14, 2);
    let opcode2 = bits(word, 0, 5);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    if m != 0 || s != 0 || op != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    if (opcode2 & 0b00111) != 0 { return; }
    let is_zero = bit(opcode2, 3) == 1;
    let is_e = bit(opcode2, 4) == 1;
    let code = if is_e { fcmpe_code(p) } else { fcmp_code(p) };
    out.set(code);
    out.push_operand(fp_reg(p, rn));
    if is_zero { out.push_operand(Operand::FpImm(0.0)); } else { out.push_operand(fp_reg(p, rm)); }
}
#[inline] pub fn decode_floatccmp(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let op = bit(word, 4);
    let rm = bits(word, 16, 5);
    let cond = bits(word, 12, 4);
    let rn = bits(word, 5, 5);
    let nzcv = bits(word, 0, 4);
    if m != 0 || s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    let code = if op == 1 {
        fccmpe_code(p)
    } else {
        fccmp_code(p)
    };
    out.set(code);
    out.push_operand(fp_reg(p, rn));
    out.push_operand(fp_reg(p, rm));
    out.push_operand(Operand::ImmUnsigned(nzcv as u64));
    out.push_operand(Operand::Cond(Condition::from_u4(cond as u8)));
}
#[inline] pub fn decode_floatsel(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let cond = bits(word, 12, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if m != 0 || s != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    out.set(fcsel_code(p));
    out.push_operand(fp_reg(p, rd));
    out.push_operand(fp_reg(p, rn));
    out.push_operand(fp_reg(p, rm));
    out.push_operand(Operand::Cond(Condition::from_u4(cond as u8)));
}
#[inline] pub fn decode_floatimm(word: u32, out: &mut Instruction) {
    let m = bit(word, 31);
    let s = bit(word, 29);
    let ftype = bits(word, 22, 2);
    let imm8 = bits(word, 13, 8);
    let imm5 = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if m != 0 || s != 0 || imm5 != 0 { return; }
    let p = match Prec::from_ftype(ftype) {
        Some(p) => p,
        None => return,
    };
    if p.needs_fp16() && false { return; }
    let bits_val = match p {
        Prec::S => vfp_expand_imm(imm8, 32),
        Prec::D => vfp_expand_imm(imm8, 64),
        Prec::H => vfp_expand_imm(imm8, 16),
    };
    let f = fp_value_as_f32(p, bits_val);
    let code = match p {
        Prec::S => Mnemonic::Fmov,
        Prec::D => Mnemonic::Fmov,
        Prec::H => Mnemonic::Fmov,
    };
    out.set(code);
    out.push_operand(fp_reg(p, rd));
    out.push_operand(Operand::FpImm(f));
}
#[inline] fn fp_value_as_f32(p: Prec, bits_val: u64) -> f32 {
    match p {
        Prec::S => f32::from_bits(bits_val as u32),
        Prec::D => f64::from_bits(bits_val) as f32,
        Prec::H => f16_bits_to_f32(bits_val as u16),
    }
}
#[inline] pub(crate) fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let frac = (h & 0x3ff) as u32;
    let bits = if exp == 0 {
        if frac == 0 {
            sign << 31
        } else {
            let mut e = -1i32;
            let mut f = frac;
            while (f & 0x400) == 0 {
                f <<= 1;
                e -= 1;
            }
            f &= 0x3ff;
            let exp32 = (e + 127 - 15) as u32;
            (sign << 31) | (exp32 << 23) | (f << 13)
        }
    } else if exp == 0x1f {
        (sign << 31) | (0xff << 23) | (frac << 13)
    } else {
        let exp32 = exp + (127 - 15);
        (sign << 31) | (exp32 << 23) | (frac << 13)
    };
    f32::from_bits(bits)
}
#[inline] fn h_reg(n: u8) -> Register {
    fp_view(Register::H0, n)
}
#[inline] fn s_reg(n: u8) -> Register {
    fp_view(Register::S0, n)
}
#[inline] fn d_reg(n: u8) -> Register {
    fp_view(Register::D0, n)
}
#[inline] fn fp_view(base: Register, n: u8) -> Register {
    let n = (n & 0x1f) as usize;
    match base {
        Register::H0 => H_BANK[n],
        Register::S0 => S_BANK[n],
        Register::D0 => D_BANK[n],
        _ => Register::None,
    }
}
#[inline] fn v_d1(n: u32) -> Operand {
    Operand::Reg {
        reg: V_BANK[(n & 0x1f) as usize],
        arr: Some(crate::enums::VectorArrangement::V2D),
        lane: Some(1),
        shift: None,
        extend: None,
        pred: None,
    }
}
const H_BANK: [Register; 32] = crate::register::BANK_H;
const S_BANK: [Register; 32] = crate::register::BANK_S;
const D_BANK: [Register; 32] = crate::register::BANK_D;
const V_BANK: [Register; 32] = crate::register::BANK_V;
macro_rules! by_prec {
    ($name:ident, $m:ident) => {
#[inline] fn $name(_p: Prec) -> Mnemonic { Mnemonic::$m }
    };
}
by_prec!(fmov_dp1_code, Fmov);
by_prec!(fabs_code, Fabs);
by_prec!(fneg_code, Fneg);
by_prec!(fsqrt_code, Fsqrt);
by_prec!(frintn_code, Frintn);
by_prec!(frintp_code, Frintp);
by_prec!(frintm_code, Frintm);
by_prec!(frintz_code, Frintz);
by_prec!(frinta_code, Frinta);
by_prec!(frintx_code, Frintx);
by_prec!(frinti_code, Frinti);
by_prec!(fmul_code, Fmul);
by_prec!(fdiv_code, Fdiv);
by_prec!(fadd_code, Fadd);
by_prec!(fsub_code, Fsub);
by_prec!(fmax_code, Fmax);
by_prec!(fmin_code, Fmin);
by_prec!(fmaxnm_code, Fmaxnm);
by_prec!(fminnm_code, Fminnm);
by_prec!(fnmul_code, Fnmul);
by_prec!(fmadd_code, Fmadd);
by_prec!(fmsub_code, Fmsub);
by_prec!(fnmadd_code, Fnmadd);
by_prec!(fnmsub_code, Fnmsub);
by_prec!(fcmp_code, Fcmp);
by_prec!(fcmpe_code, Fcmpe);
by_prec!(fccmp_code, Fccmp);
by_prec!(fccmpe_code, Fccmpe);
by_prec!(fcsel_code, Fcsel);
#[inline] fn frint32z_code(p: Prec) -> Option<Mnemonic> {
    frintts(p, Mnemonic::Frint32z, Mnemonic::Frint32z)
}
#[inline] fn frint32x_code(p: Prec) -> Option<Mnemonic> {
    frintts(p, Mnemonic::Frint32x, Mnemonic::Frint32x)
}
#[inline] fn frint64z_code(p: Prec) -> Option<Mnemonic> {
    frintts(p, Mnemonic::Frint64z, Mnemonic::Frint64z)
}
#[inline] fn frint64x_code(p: Prec) -> Option<Mnemonic> {
    frintts(p, Mnemonic::Frint64x, Mnemonic::Frint64x)
}
#[inline] fn frintts(p: Prec, s: Mnemonic, d: Mnemonic) -> Option<Mnemonic> {
        match p {
        Prec::S => Some(s),
        Prec::D => Some(d),
        Prec::H => None,
    }
}
#[inline] fn fcvt_code(src: Prec, dst: Prec) -> Option<Mnemonic> {
    let c = match (src, dst) {
        (Prec::S, Prec::D) => Mnemonic::Fcvt,
        (Prec::S, Prec::H) => Mnemonic::Fcvt,
        (Prec::D, Prec::S) => Mnemonic::Fcvt,
        (Prec::D, Prec::H) => Mnemonic::Fcvt,
        (Prec::H, Prec::S) => Mnemonic::Fcvt,
        (Prec::H, Prec::D) => Mnemonic::Fcvt,
        _ => return None,
    };
    Some(c)
}
#[inline] fn scvtf_int_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Scvtf,
        (Prec::S, _) => Mnemonic::Scvtf,
        (Prec::D, 0) => Mnemonic::Scvtf,
        (Prec::D, _) => Mnemonic::Scvtf,
        (Prec::H, 0) => Mnemonic::Scvtf,
        (Prec::H, _) => Mnemonic::Scvtf,
    }
}
#[inline] fn ucvtf_int_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Ucvtf,
        (Prec::S, _) => Mnemonic::Ucvtf,
        (Prec::D, 0) => Mnemonic::Ucvtf,
        (Prec::D, _) => Mnemonic::Ucvtf,
        (Prec::H, 0) => Mnemonic::Ucvtf,
        (Prec::H, _) => Mnemonic::Ucvtf,
    }
}
#[inline] fn fcvtzs_int_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Fcvtzs,
        (Prec::S, _) => Mnemonic::Fcvtzs,
        (Prec::D, 0) => Mnemonic::Fcvtzs,
        (Prec::D, _) => Mnemonic::Fcvtzs,
        (Prec::H, 0) => Mnemonic::Fcvtzs,
        (Prec::H, _) => Mnemonic::Fcvtzs,
    }
}
#[inline] fn fcvtzu_int_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Fcvtzu,
        (Prec::S, _) => Mnemonic::Fcvtzu,
        (Prec::D, 0) => Mnemonic::Fcvtzu,
        (Prec::D, _) => Mnemonic::Fcvtzu,
        (Prec::H, 0) => Mnemonic::Fcvtzu,
        (Prec::H, _) => Mnemonic::Fcvtzu,
    }
}
#[inline] fn scvtf_fixed_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Scvtf,
        (Prec::S, _) => Mnemonic::Scvtf,
        (Prec::D, 0) => Mnemonic::Scvtf,
        (Prec::D, _) => Mnemonic::Scvtf,
        (Prec::H, 0) => Mnemonic::Scvtf,
        (Prec::H, _) => Mnemonic::Scvtf,
    }
}
#[inline] fn ucvtf_fixed_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Ucvtf,
        (Prec::S, _) => Mnemonic::Ucvtf,
        (Prec::D, 0) => Mnemonic::Ucvtf,
        (Prec::D, _) => Mnemonic::Ucvtf,
        (Prec::H, 0) => Mnemonic::Ucvtf,
        (Prec::H, _) => Mnemonic::Ucvtf,
    }
}
#[inline] fn fcvtzs_fixed_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Fcvtzs,
        (Prec::S, _) => Mnemonic::Fcvtzs,
        (Prec::D, 0) => Mnemonic::Fcvtzs,
        (Prec::D, _) => Mnemonic::Fcvtzs,
        (Prec::H, 0) => Mnemonic::Fcvtzs,
        (Prec::H, _) => Mnemonic::Fcvtzs,
    }
}
#[inline] fn fcvtzu_fixed_code(p: Prec, sf: u32) -> Mnemonic {
    match (p, sf) {
        (Prec::S, 0) => Mnemonic::Fcvtzu,
        (Prec::S, _) => Mnemonic::Fcvtzu,
        (Prec::D, 0) => Mnemonic::Fcvtzu,
        (Prec::D, _) => Mnemonic::Fcvtzu,
        (Prec::H, 0) => Mnemonic::Fcvtzu,
        (Prec::H, _) => Mnemonic::Fcvtzu,
    }
}
