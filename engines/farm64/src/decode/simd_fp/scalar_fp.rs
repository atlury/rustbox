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
}
#[inline] fn fp_reg(p: Prec, n: u32) -> Operand {
    let n = (n & 31) as usize;
    plain(match p {
        Prec::S => S_BANK[n],
        Prec::D => D_BANK[n],
        Prec::H => H_BANK[n],
    })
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
    if sf == 0 && bit(scale, 5) == 0 { return; }
    let w = width_of(sf);
    let fbits = 64 - scale; // #fbits operand value.
    let (code, int_to_fp) = match (rmode, opcode) {
        (0b00, 0b010) => (Mnemonic::Scvtf, true),
        (0b00, 0b011) => (Mnemonic::Ucvtf, true),
        (0b11, 0b000) => (Mnemonic::Fcvtzs, false),
        (0b11, 0b001) => (Mnemonic::Fcvtzu, false),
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
    let w = width_of(sf);
    if decode_fprcvt(rmode, opcode, sf, p, rn, rd, out) { return; }
    if rmode == 0b00 && (opcode == 0b110 || opcode == 0b111) {
        return fmov_general(p, sf, w, opcode, rn, rd, out);
    }
    let (code, int_to_fp) = match (rmode, opcode) {
        (0b00, 0b000) => (Mnemonic::Fcvtns, false),
        (0b00, 0b001) => (Mnemonic::Fcvtnu, false),
        (0b00, 0b010) => (Mnemonic::Scvtf, true),
        (0b00, 0b011) => (Mnemonic::Ucvtf, true),
        (0b00, 0b100) => (Mnemonic::Fcvtas, false),
        (0b00, 0b101) => (Mnemonic::Fcvtau, false),
        (0b01, 0b000) => (Mnemonic::Fcvtps, false),
        (0b01, 0b001) => (Mnemonic::Fcvtpu, false),
        (0b10, 0b000) => (Mnemonic::Fcvtms, false),
        (0b10, 0b001) => (Mnemonic::Fcvtmu, false),
        (0b11, 0b000) => (Mnemonic::Fcvtzs, false),
        (0b11, 0b001) => (Mnemonic::Fcvtzu, false),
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
#[inline] fn fmov_general(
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
    out.set(Mnemonic::Fmov);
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
    if opcode == 0b000110 {
        if p != Prec::D  { return; }
        out.set(Mnemonic::Bfcvt);
        out.push_operand(fp_reg(Prec::H, rd));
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
        out.set(Mnemonic::Fcvt);
        out.push_operand(fp_reg(dst, rd));
        out.push_operand(fp_reg(p, rn));
        return;
    }
    let code = match opcode {
        0b000000 => Mnemonic::Fmov,
        0b000001 => Mnemonic::Fabs,
        0b000010 => Mnemonic::Fneg,
        0b000011 => Mnemonic::Fsqrt,
        0b001000 => Mnemonic::Frintn,
        0b001001 => Mnemonic::Frintp,
        0b001010 => Mnemonic::Frintm,
        0b001011 => Mnemonic::Frintz,
        0b001100 => Mnemonic::Frinta,
        0b001110 => Mnemonic::Frintx,
        0b001111 => Mnemonic::Frinti,
        0b010000 if p != Prec::H => Mnemonic::Frint32z,
        0b010001 if p != Prec::H => Mnemonic::Frint32x,
        0b010010 if p != Prec::H => Mnemonic::Frint64z,
        0b010011 if p != Prec::H => Mnemonic::Frint64x,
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
    let code = match opcode {
        0b0000 => Mnemonic::Fmul,
        0b0001 => Mnemonic::Fdiv,
        0b0010 => Mnemonic::Fadd,
        0b0011 => Mnemonic::Fsub,
        0b0100 => Mnemonic::Fmax,
        0b0101 => Mnemonic::Fmin,
        0b0110 => Mnemonic::Fmaxnm,
        0b0111 => Mnemonic::Fminnm,
        0b1000 => Mnemonic::Fnmul,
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
    let code = match (o1, o0) {
        (0, 0) => Mnemonic::Fmadd,
        (0, 1) => Mnemonic::Fmsub,
        (1, 0) => Mnemonic::Fnmadd,
        (_, _) => Mnemonic::Fnmsub,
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
    if (opcode2 & 0b00111) != 0 { return; }
    let is_zero = bit(opcode2, 3) == 1;
    let is_e = bit(opcode2, 4) == 1;
    let code = if is_e { Mnemonic::Fcmpe } else { Mnemonic::Fcmp };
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
    let code = if op == 1 {
        Mnemonic::Fccmpe
    } else {
        Mnemonic::Fccmp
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
    out.set(Mnemonic::Fcsel);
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
    let bits_val = match p {
        Prec::S => vfp_expand_imm(imm8, 32),
        Prec::D => vfp_expand_imm(imm8, 64),
        Prec::H => vfp_expand_imm(imm8, 16),
    };
    let f = fp_value_as_f32(p, bits_val);
    out.set(Mnemonic::Fmov);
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
use crate::register::BANK_H as H_BANK;
use crate::register::BANK_S as S_BANK;
use crate::register::BANK_D as D_BANK;
use crate::register::BANK_V as V_BANK;
