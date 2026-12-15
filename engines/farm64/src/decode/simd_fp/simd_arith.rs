use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::Register;
const V: [Register; 32] = crate::register::BANK_V;
const BR: [Register; 32] = crate::register::BANK_B;
const HR: [Register; 32] = crate::register::BANK_H;
const SR: [Register; 32] = crate::register::BANK_S;
const DR: [Register; 32] = crate::register::BANK_D;
const QR: [Register; 32] = crate::register::BANK_Q;
#[inline] fn plain(reg: Register) -> Operand {
    Operand::Reg { reg, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn vreg(n: u32, arr: VA) -> Operand {
    Operand::Reg { reg: V[(n & 0x1f) as usize], arr: Some(arr), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn vreg_idx(n: u32, arr: VA, index: u8) -> Operand {
    Operand::Reg {
        reg: V[(n & 0x1f) as usize],
        arr: Some(arr),
        lane: Some(index),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn sca(n: u32, eb: u16) -> Operand {
    let n = (n & 0x1f) as usize;
    let reg = match eb {
        8 => BR[n],
        16 => HR[n],
        32 => SR[n],
        64 => DR[n],
        _ => QR[n],
    };
    plain(reg)
}
#[inline] fn arr_sizeq(size: u32, q: u32) -> VA {
    let q = q & 1 == 1;
    match size & 3 {
        0 => {
            if q {
                VA::V16B
            } else {
                VA::V8B
            }
        }
        1 => {
            if q {
                VA::V8H
            } else {
                VA::V4H
            }
        }
        2 => {
            if q {
                VA::V4S
            } else {
                VA::V2S
            }
        }
        _ => {
            if q {
                VA::V2D
            } else {
                VA::V1D
            }
        }
    }
}
#[inline] fn arr_fp(sz: u32, q: u32) -> Option<VA> {
    let q = q & 1 == 1;
    if sz & 1 == 0 {
        Some(if q { VA::V4S } else { VA::V2S })
    } else if q {
        Some(VA::V2D)
    } else {
        None // .1d not allowed
    }
}
#[inline] fn arr_fp16(q: u32) -> VA {
    if q & 1 == 1 {
        VA::V8H
    } else {
        VA::V4H
    }
}
#[inline] fn esize(size: u32) -> u16 {
    match size & 3 {
        0 => 8,
        1 => 16,
        2 => 32,
        _ => 64,
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
    if bit(word, 31) != 0 {
        return; // bit31 must be 0 for this whole arithmetic family.
    }
    let top = bits(word, 24, 5); // word<28:24>
    match top {
        0b01110 => decode_vector(word, false, out),
        0b11110 => decode_vector(word, true, out),
        0b01111 => decode_by_element(word, false, out),
        0b11111 => decode_by_element(word, true, out),
        _ => {}
    }
}
#[inline] fn decode_vector(word: u32, scalar: bool, out: &mut Instruction) {
    let b21 = bit(word, 21);
    let b11_10 = bits(word, 10, 2);
    let bits21_17 = bits(word, 17, 5);
    if b21 == 1 {
        if bit(word, 10) == 1 {
            three_same(word, scalar, out);
        } else if b11_10 == 0b00 {
            three_different(word, scalar, out);
        } else if b11_10 == 0b10 {
            if bits21_17 == 0b10000 {
                two_reg_misc(word, scalar, out);
            } else if bits21_17 == 0b11000 {
                across_lanes(word, scalar, out);
            } else if bits21_17 == 0b11100 {
                fp16_two_reg_misc(word, scalar, out);
            }
        }
        return;
    }
    three_same_extra_or_fp16(word, scalar, out);
}
#[inline] fn three_same(word: u32, scalar: bool, out: &mut Instruction) {
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 11, 5);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if (opcode & 0b11000) == 0b11000 {
        fp_three_same(word, scalar, q, u, size, opcode, rm, rn, rd, out);
        return;
    }
    if opcode == 0b00011 {
        if !scalar {
            three_same_logical(q, u, size, rm, rn, rd, out);
        }
        return;
    }
    let code = match int_three_same_code(u, opcode) {
        Some(c) => c,
        None => return,
    };
    let is_cmp = matches!(opcode, 0b00110 | 0b00111 | 0b10001);
    if scalar {
        let eb = match scalar_three_same_width(opcode, size) {
            Some(e) => e,
            None => return,
        };
        out.set(code);
        out.push_operand(sca(rd, eb));
        out.push_operand(sca(rn, eb));
        out.push_operand(sca(rm, eb));
        return;
    }
    if !int_three_same_size_ok(opcode, u, size, q) { return; }
    let arr = arr_sizeq(size, q);
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
    let _ = is_cmp;
}
#[inline] fn int_three_same_code(u: u32, opcode: u32) -> Option<Mnemonic> {
    let c = match (u, opcode) {
        (0, 0b00000) => Mnemonic::Shadd,
        (0, 0b00001) => Mnemonic::Sqadd,
        (0, 0b00010) => Mnemonic::Srhadd,
        (0, 0b00100) => Mnemonic::Shsub,
        (0, 0b00101) => Mnemonic::Sqsub,
        (0, 0b00110) => Mnemonic::Cmgt,
        (0, 0b00111) => Mnemonic::Cmge,
        (0, 0b01000) => Mnemonic::Sshl,
        (0, 0b01001) => Mnemonic::Sqshl,
        (0, 0b01010) => Mnemonic::Srshl,
        (0, 0b01011) => Mnemonic::Sqrshl,
        (0, 0b01100) => Mnemonic::Smax,
        (0, 0b01101) => Mnemonic::Smin,
        (0, 0b01110) => Mnemonic::Sabd,
        (0, 0b01111) => Mnemonic::Saba,
        (0, 0b10000) => Mnemonic::Add,
        (0, 0b10001) => Mnemonic::Cmtst,
        (0, 0b10010) => Mnemonic::Mla,
        (0, 0b10011) => Mnemonic::Mul,
        (0, 0b10100) => Mnemonic::Smaxp,
        (0, 0b10101) => Mnemonic::Sminp,
        (0, 0b10110) => Mnemonic::Sqdmulh,
        (0, 0b10111) => Mnemonic::Addp,
        (1, 0b00000) => Mnemonic::Uhadd,
        (1, 0b00001) => Mnemonic::Uqadd,
        (1, 0b00010) => Mnemonic::Urhadd,
        (1, 0b00100) => Mnemonic::Uhsub,
        (1, 0b00101) => Mnemonic::Uqsub,
        (1, 0b00110) => Mnemonic::Cmhi,
        (1, 0b00111) => Mnemonic::Cmhs,
        (1, 0b01000) => Mnemonic::Ushl,
        (1, 0b01001) => Mnemonic::Uqshl,
        (1, 0b01010) => Mnemonic::Urshl,
        (1, 0b01011) => Mnemonic::Uqrshl,
        (1, 0b01100) => Mnemonic::Umax,
        (1, 0b01101) => Mnemonic::Umin,
        (1, 0b01110) => Mnemonic::Uabd,
        (1, 0b01111) => Mnemonic::Uaba,
        (1, 0b10000) => Mnemonic::Sub,
        (1, 0b10001) => Mnemonic::Cmeq,
        (1, 0b10010) => Mnemonic::Mls,
        (1, 0b10011) => Mnemonic::Pmul,
        (1, 0b10100) => Mnemonic::Umaxp,
        (1, 0b10101) => Mnemonic::Uminp,
        (1, 0b10110) => Mnemonic::Sqrdmulh,
        _ => return None,
    };
    Some(c)
}
#[inline] fn three_same_logical(q: u32, u: u32, size: u32, rm: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let arr = if q == 1 { VA::V16B } else { VA::V8B };
    let code = match (u, size & 3) {
        (0, 0b00) => Mnemonic::And,
        (0, 0b01) => Mnemonic::Bic,
        (0, 0b10) => Mnemonic::Orr,
        (0, 0b11) => Mnemonic::Orn,
        (1, 0b00) => Mnemonic::Eor,
        (1, 0b01) => Mnemonic::Bsl,
        (1, 0b10) => Mnemonic::Bit,
        _ => Mnemonic::Bif, // (1, 0b11)
    };
    if code == Mnemonic::Orr && rn == rm {
        out.set(Mnemonic::Orr);
        out.set_alias(crate::mnemonic::Mnemonic::Mov);
        out.push_operand(vreg(rd, arr));
        out.push_operand(vreg(rn, arr));
        return;
    }
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn int_three_same_size_ok(opcode: u32, u: u32, size: u32, q: u32) -> bool {
    if u == 1 && opcode == 0b10011 {
        return size == 0b00;
    }
    if opcode == 0b10110 {
        return size == 0b01 || size == 0b10;
    }
    if size == 0b11 {
        if q == 0 {
            return false; // `.1d` never valid.
        }
        return matches!(
            opcode,
            0b00001 // SQADD/UQADD
                | 0b00101 // SQSUB/UQSUB
                | 0b00110 // CMGT/CMHI
                | 0b00111 // CMGE/CMHS
                | 0b01000 // SSHL/USHL
                | 0b01001 // SQSHL/UQSHL
                | 0b01010 // SRSHL/URSHL
                | 0b01011 // SQRSHL/UQRSHL
                | 0b10000 // ADD/SUB
                | 0b10001 // CMTST/CMEQ
                | 0b10111 // ADDP
        );
    }
    true
}
#[inline] fn scalar_three_same_width(opcode: u32, size: u32) -> Option<u16> {
    match opcode {
        0b10000 | 0b10001 | 0b00110 | 0b00111 => {
            if size == 0b11 {
                Some(64)
            } else {
                None
            }
        }
        0b01000 | 0b01010 => {
            if size == 0b11 {
                Some(64)
            } else {
                None
            }
        }
        0b00001 // SQADD/UQADD
        | 0b00101 // SQSUB/UQSUB
        | 0b01001 // SQSHL/UQSHL
        | 0b01011 // SQRSHL/UQRSHL
            => Some(esize(size)),
        0b10110 => {
            if size == 0b01 || size == 0b10 {
                Some(esize(size))
            } else {
                None
            }
        }
        _ => None,
    }
}
#[allow(clippy::too_many_arguments)]
#[inline] fn fp_three_same(
    word: u32,
    scalar: bool,
    q: u32,
    u: u32,
    size: u32,
    opcode: u32,
    rm: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let _ = word;
    let a = bit(size, 1);
    let fmlal_code = match (u, opcode) {
        (0, 0b11101) => Some(if a == 0 {
            Mnemonic::Fmlal
        } else {
            Mnemonic::Fmlsl
        }),
        (1, 0b11001) => Some(if a == 0 {
            Mnemonic::Fmlal2
        } else {
            Mnemonic::Fmlsl2
        }),
        _ => None,
    };
    if let Some(code) = fmlal_code {
        if scalar { return; }
        if bit(size, 0) != 0 { return; }
        let ta = if q == 1 { VA::V4S } else { VA::V2S };
        let tb = if q == 1 { VA::V4H } else { VA::V2H };
        out.set(code);
        out.push_operand(vreg(rd, ta));
        out.push_operand(vreg(rn, tb));
        out.push_operand(vreg(rm, tb));
        return;
    }
    let o1 = bit(size, 1);
    let code = match (u, o1, opcode) {
        (0, 0, 0b11000) => Mnemonic::Fmaxnm,
        (0, 0, 0b11001) => Mnemonic::Fmla,
        (0, 0, 0b11010) => Mnemonic::Fadd,
        (0, 0, 0b11011) => Mnemonic::Fmulx,
        (0, 0, 0b11100) => Mnemonic::Fcmeq,
        (0, 0, 0b11110) => Mnemonic::Fmax,
        (0, 0, 0b11111) => Mnemonic::Frecps,
        (0, 1, 0b11011) => Mnemonic::Famax,
        (0, 1, 0b11000) => Mnemonic::Fminnm,
        (0, 1, 0b11001) => Mnemonic::Fmls,
        (0, 1, 0b11010) => Mnemonic::Fsub,
        (0, 1, 0b11110) => Mnemonic::Fmin,
        (0, 1, 0b11111) => Mnemonic::Frsqrts,
        (1, 0, 0b11000) => Mnemonic::Fmaxnmp,
        (1, 0, 0b11010) => Mnemonic::Faddp,
        (1, 0, 0b11011) => Mnemonic::Fmul,
        (1, 0, 0b11100) => Mnemonic::Fcmge,
        (1, 0, 0b11101) => Mnemonic::Facge,
        (1, 0, 0b11110) => Mnemonic::Fmaxp,
        (1, 0, 0b11111) => Mnemonic::Fdiv,
        (1, 1, 0b11000) => Mnemonic::Fminnmp,
        (1, 1, 0b11010) => Mnemonic::Fabd,
        (1, 1, 0b11011) => Mnemonic::Famin,
        (1, 1, 0b11100) => Mnemonic::Fcmgt,
        (1, 1, 0b11101) => Mnemonic::Facgt,
        (1, 1, 0b11110) => Mnemonic::Fminp,
        (1, 1, 0b11111) => Mnemonic::Fscale,
        _ => return,
    };
    match code {
        Mnemonic::Famax | Mnemonic::Famin if scalar  => return,
        Mnemonic::Fscale if scalar  => return,
        _ => {}
    }
    if scalar {
        let scalar_ok = matches!(
            (u, o1, opcode),
            (0, 0, 0b11011) // FMULX
                | (0, 0, 0b11100) // FCMEQ
                | (0, 0, 0b11111) // FRECPS
                | (0, 1, 0b11111) // FRSQRTS
                | (1, 0, 0b11100) // FCMGE
                | (1, 0, 0b11101) // FACGE
                | (1, 1, 0b11010) // FABD
                | (1, 1, 0b11100) // FCMGT
                | (1, 1, 0b11101) // FACGT
        );
        if !scalar_ok { return; }
        let eb: u16 = if bit(size, 0) == 1 { 64 } else { 32 };
        out.set(code);
        out.push_operand(sca(rd, eb));
        out.push_operand(sca(rn, eb));
        out.push_operand(sca(rm, eb));
        return;
    }
    let arr = match arr_fp(bit(size, 0), q) {
        Some(a) => a,
        None => return,
    };
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn three_same_extra_or_fp16(word: u32, scalar: bool, out: &mut Instruction) {
    if !scalar && simd_three_reg_ext(word, out) { return; }
    if bits(word, 22, 2) == 0 { return; }
    let u = bit(word, 29);
    if bit(word, 10) != 1 { return; }
    if bits(word, 14, 2) == 0b00 {
        fp16_three_same(word, scalar, out);
        return;
    }
    if bits(word, 10, 6) == 0b100101 && bits(word, 22, 2) == 0b10 && !scalar {
        let q = bit(word, 30);
        let rm = bits(word, 16, 5);
        let rn = bits(word, 5, 5);
        let rd = bits(word, 0, 5);
        let code = if u == 0 { Mnemonic::Sdot } else { Mnemonic::Udot };
        let ta = arr_sizeq(0b10, q); // .2s / .4s accumulator
        let tb = arr_sizeq(0b00, q); // .8b / .16b sources
        out.set(code);
        out.push_operand(vreg(rd, ta));
        out.push_operand(vreg(rn, tb));
        out.push_operand(vreg(rm, tb));
        return;
    }
    if u != 1 { return; }
    match bits(word, 13, 3) {
        0b100 => sqrdml_extra(word, scalar, out),
        0b110 | 0b111 => complex_fp(word, scalar, out),
        _ => {}
    }
}
#[inline] fn sqrdml_extra(word: u32, scalar: bool, out: &mut Instruction) {
    let q = bit(word, 30);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 11, 5);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let code = match opcode {
        0b10000 => Mnemonic::Sqrdmlah,
        0b10001 => Mnemonic::Sqrdmlsh,
        _ => return,
    };
    if size != 0b01 && size != 0b10 { return; }
    if scalar {
        let eb = esize(size);
        out.set(code);
        out.push_operand(sca(rd, eb));
        out.push_operand(sca(rn, eb));
        out.push_operand(sca(rm, eb));
        return;
    }
    if size == 0b11 && q == 0 { return; }
    let arr = arr_sizeq(size, q);
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn fp16_three_same(word: u32, scalar: bool, out: &mut Instruction) {
        if bit(word, 22) == 0 { return; }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let a = bit(word, 23); // size<1>
    let opcode = bits(word, 11, 3);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let code = match (u, a, opcode) {
        (0, 0, 0b000) => Mnemonic::Fmaxnm,
        (0, 0, 0b001) => Mnemonic::Fmla,
        (0, 0, 0b010) => Mnemonic::Fadd,
        (0, 0, 0b011) => Mnemonic::Fmulx,
        (0, 0, 0b100) => Mnemonic::Fcmeq,
        (0, 0, 0b110) => Mnemonic::Fmax,
        (0, 0, 0b111) => Mnemonic::Frecps,
        (0, 1, 0b011) => Mnemonic::Famax,
        (0, 1, 0b000) => Mnemonic::Fminnm,
        (0, 1, 0b001) => Mnemonic::Fmls,
        (0, 1, 0b010) => Mnemonic::Fsub,
        (0, 1, 0b110) => Mnemonic::Fmin,
        (0, 1, 0b111) => Mnemonic::Frsqrts,
        (1, 0, 0b000) => Mnemonic::Fmaxnmp,
        (1, 0, 0b010) => Mnemonic::Faddp,
        (1, 0, 0b011) => Mnemonic::Fmul,
        (1, 0, 0b100) => Mnemonic::Fcmge,
        (1, 0, 0b101) => Mnemonic::Facge,
        (1, 0, 0b110) => Mnemonic::Fmaxp,
        (1, 0, 0b111) => Mnemonic::Fdiv,
        (1, 1, 0b000) => Mnemonic::Fminnmp,
        (1, 1, 0b010) => Mnemonic::Fabd,
        (1, 1, 0b011) => Mnemonic::Famin,
        (1, 1, 0b100) => Mnemonic::Fcmgt,
        (1, 1, 0b101) => Mnemonic::Facgt,
        (1, 1, 0b110) => Mnemonic::Fminp,
        (1, 1, 0b111) => Mnemonic::Fscale,
        _ => return,
    };
    match code {
        Mnemonic::Famax | Mnemonic::Famin if scalar  => return,
        Mnemonic::Fscale if scalar  => return,
        _ => {}
    }
    if scalar {
        let scalar_ok = matches!(
            (u, a, opcode),
            (0, 0, 0b011) // FMULX
                | (0, 0, 0b100) // FCMEQ
                | (0, 0, 0b111) // FRECPS
                | (0, 1, 0b111) // FRSQRTS
                | (1, 0, 0b100) // FCMGE
                | (1, 0, 0b101) // FACGE
                | (1, 1, 0b010) // FABD
                | (1, 1, 0b100) // FCMGT
                | (1, 1, 0b101) // FACGT
        );
        if !scalar_ok { return; }
        out.set(code);
        out.push_operand(sca(rd, 16));
        out.push_operand(sca(rn, 16));
        out.push_operand(sca(rm, 16));
        return;
    }
    let arr = arr_fp16(q);
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn complex_fp(word: u32, scalar: bool, out: &mut Instruction) {
    if scalar {
        return; // no scalar complex forms in this group.
    }
    let q = bit(word, 30);
    let size = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let hi = bits(word, 13, 3); // word<15:13>
    if hi == 0b110 {
        let rot = bits(word, 11, 2);
        let deg = (rot * 90) as u64;
        let (arr, fp16) = match size {
            0b01 => (arr_fp16(q), true),
            0b10 => (if q == 1 { VA::V4S } else { VA::V2S }, false),
            0b11 => {
                if q == 0 { return; }
                (VA::V2D, false)
            }
            _ => return,
        };
        if fp16 && false { return; }
        out.set(Mnemonic::Fcmla);
        out.push_operand(vreg(rd, arr));
        out.push_operand(vreg(rn, arr));
        out.push_operand(vreg(rm, arr));
        out.push_operand(Operand::ImmUnsigned(deg));
        return;
    }
    if hi == 0b111 {
        let rot1 = bit(word, 12);
        let deg = if rot1 == 0 { 90u64 } else { 270u64 };
        let (arr, fp16) = match size {
            0b01 => (arr_fp16(q), true),
            0b10 => (if q == 1 { VA::V4S } else { VA::V2S }, false),
            0b11 => {
                if q == 0 { return; }
                (VA::V2D, false)
            }
            _ => return,
        };
        if fp16 && false { return; }
        out.set(Mnemonic::Fcadd);
        out.push_operand(vreg(rd, arr));
        out.push_operand(vreg(rn, arr));
        out.push_operand(vreg(rm, arr));
        out.push_operand(Operand::ImmUnsigned(deg));
    }
}
#[inline] #[allow(clippy::too_many_arguments)]
fn emit3(out: &mut Instruction, code: Mnemonic, rd: u32, ta: VA, rn: u32, tb: VA, rm: u32, tc: VA) {
    out.set(code);
    out.push_operand(vreg(rd, ta));
    out.push_operand(vreg(rn, tb));
    out.push_operand(vreg(rm, tc));
}
#[inline] fn simd_three_reg_ext(word: u32, out: &mut Instruction) -> bool {
    if bit(word, 15) != 1 || bit(word, 10) != 1 { return false; }
    let lo = bits(word, 10, 6); // word<15:10>
    let u = bit(word, 29);
    let q = bit(word, 30);
    let size = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match lo {
        0b111111 => {
            match (u, size) {
                (0, 0b00) if true => {
                    let (ta, tb) = (arr_sizeq(0b10, q), arr_sizeq(0b00, q));
                    emit3(out, Mnemonic::Fdot, rd, ta, rn, tb, rm, tb);
                }
                (0, 0b01) if true => {
                    let (ta, tb) = (arr_fp16(q), arr_sizeq(0b00, q));
                    emit3(out, Mnemonic::Fdot, rd, ta, rn, tb, rm, tb);
                }
                (0, 0b10) if true => {
                    let (ta, tb) = (arr_sizeq(0b10, q), arr_fp16(q));
                    emit3(out, Mnemonic::Fdot, rd, ta, rn, tb, rm, tb);
                }
                (0, 0b11) if true => {
                    let code = if q == 0 {
                        Mnemonic::Fmlalb
                    } else {
                        Mnemonic::Fmlalt
                    };
                    emit3(out, code, rd, VA::V8H, rn, VA::V16B, rm, VA::V16B);
                }
                (1, 0b01) if true => {
                    let (ta, tb) = (arr_sizeq(0b10, q), arr_fp16(q));
                    emit3(out, Mnemonic::Bfdot, rd, ta, rn, tb, rm, tb);
                }
                (1, 0b11) if true => {
                    let code = if q == 0 {
                        Mnemonic::Bfmlalb
                    } else {
                        Mnemonic::Bfmlalt
                    };
                    emit3(out, code, rd, VA::V4S, rn, VA::V8H, rm, VA::V8H);
                }
                _ => {}
            }
            true
        }
        0b100111 if u == 0 && size == 0b10 => {
            if true {
                let (ta, tb) = (arr_sizeq(0b10, q), arr_sizeq(0b00, q));
                emit3(out, Mnemonic::Usdot, rd, ta, rn, tb, rm, tb);
            }
            true
        }
        0b111011 => {
            if q == 1 {
                match (u, size) {
                    (0, 0b01) if true => {
                        emit3(
                            out,
                            Mnemonic::Fmmla,
                            rd,
                            VA::V4S,
                            rn,
                            VA::V8H,
                            rm,
                            VA::V8H,
                        );
                    }
                    (0, 0b11) if true => {
                        emit3(
                            out,
                            Mnemonic::Fmmla,
                            rd,
                            VA::V8H,
                            rn,
                            VA::V8H,
                            rm,
                            VA::V8H,
                        );
                    }
                    (1, 0b00) if true => {
                        emit3(
                            out,
                            Mnemonic::Fmmla,
                            rd,
                            VA::V8H,
                            rn,
                            VA::V16B,
                            rm,
                            VA::V16B,
                        );
                    }
                    (1, 0b10) if true => {
                        emit3(
                            out,
                            Mnemonic::Fmmla,
                            rd,
                            VA::V4S,
                            rn,
                            VA::V16B,
                            rm,
                            VA::V16B,
                        );
                    }
                    (1, 0b01) if true => {
                        emit3(out, Mnemonic::Bfmmla, rd, VA::V4S, rn, VA::V8H, rm, VA::V8H);
                    }
                    _ => {}
                }
            }
            true
        }
        0b101001 | 0b101011 if size == 0b10 && q == 1 => {
            if true {
                let b = (lo >> 1) & 1; // word<11>
                let code = match (u, b) {
                    (0, 0) => Mnemonic::Smmla,
                    (0, _) => Mnemonic::Usmmla,
                    (1, 0) => Mnemonic::Ummla,
                    _ => return true, // (U=1, B=1) unallocated.
                };
                emit3(out, code, rd, VA::V4S, rn, VA::V16B, rm, VA::V16B);
            }
            true
        }
        0b110001 if u == 0 && (size == 0b00 || size == 0b01) => {
            if true {
                let code = match (q, size & 1) {
                    (0, 0) => Mnemonic::Fmlallbb,
                    (0, _) => Mnemonic::Fmlallbt,
                    (1, 0) => Mnemonic::Fmlalltb,
                    (_, _) => Mnemonic::Fmlalltt,
                };
                emit3(out, code, rd, VA::V4S, rn, VA::V16B, rm, VA::V16B);
            }
            true
        }
        0b111101 if u == 0 => {
            if true {
                match size {
                    0b00 => {
                        let (code, ta) = if q == 0 {
                            (Mnemonic::Fcvtn, VA::V8B)
                        } else {
                            (Mnemonic::Fcvtn2, VA::V16B)
                        };
                        emit3(out, code, rd, ta, rn, VA::V4S, rm, VA::V4S);
                    }
                    0b01 => {
                        let (ta, tb) = if q == 0 {
                            (VA::V8B, VA::V4H)
                        } else {
                            (VA::V16B, VA::V8H)
                        };
                        emit3(out, Mnemonic::Fcvtn, rd, ta, rn, tb, rm, tb);
                    }
                    _ => {}
                }
            }
            true
        }
        _ => false,
    }
}
#[inline] fn three_different(word: u32, scalar: bool, out: &mut Instruction) {
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 4);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if scalar {
        let code = match (u, opcode) {
            (0, 0b1101) => Mnemonic::Sqdmull,
            (0, 0b1001) => Mnemonic::Sqdmlal,
            (0, 0b1011) => Mnemonic::Sqdmlsl,
            _ => return,
        };
        if size != 0b01 && size != 0b10 { return; }
        let eb = esize(size);
        out.set(code);
        out.push_operand(sca(rd, eb * 2));
        out.push_operand(sca(rn, eb));
        out.push_operand(sca(rm, eb));
        return;
    }
    let (code, shape) = match (u, opcode) {
        (0, 0b0000) => (Mnemonic::Saddl2, Shape3D::LongL),
        (0, 0b0001) => (Mnemonic::Saddw2, Shape3D::WideW),
        (0, 0b0010) => (Mnemonic::Ssubl2, Shape3D::LongL),
        (0, 0b0011) => (Mnemonic::Ssubw2, Shape3D::WideW),
        (0, 0b0100) => (Mnemonic::Addhn2, Shape3D::NarrowHN),
        (0, 0b0101) => (Mnemonic::Sabal2, Shape3D::LongL),
        (0, 0b0110) => (Mnemonic::Subhn2, Shape3D::NarrowHN),
        (0, 0b0111) => (Mnemonic::Sabdl2, Shape3D::LongL),
        (0, 0b1000) => (Mnemonic::Smlal2, Shape3D::LongL),
        (0, 0b1001) => (Mnemonic::Sqdmlal2, Shape3D::LongLSat),
        (0, 0b1010) => (Mnemonic::Smlsl2, Shape3D::LongL),
        (0, 0b1011) => (Mnemonic::Sqdmlsl2, Shape3D::LongLSat),
        (0, 0b1100) => (Mnemonic::Smull2, Shape3D::LongL),
        (0, 0b1101) => (Mnemonic::Sqdmull2, Shape3D::LongLSat),
        (0, 0b1110) => (Mnemonic::Pmull2, Shape3D::Pmull),
        (1, 0b0000) => (Mnemonic::Uaddl2, Shape3D::LongL),
        (1, 0b0001) => (Mnemonic::Uaddw2, Shape3D::WideW),
        (1, 0b0010) => (Mnemonic::Usubl2, Shape3D::LongL),
        (1, 0b0011) => (Mnemonic::Usubw2, Shape3D::WideW),
        (1, 0b0100) => (Mnemonic::Raddhn2, Shape3D::NarrowHN),
        (1, 0b0101) => (Mnemonic::Uabal2, Shape3D::LongL),
        (1, 0b0110) => (Mnemonic::Rsubhn2, Shape3D::NarrowHN),
        (1, 0b0111) => (Mnemonic::Uabdl2, Shape3D::LongL),
        (1, 0b1000) => (Mnemonic::Umlal2, Shape3D::LongL),
        (1, 0b1010) => (Mnemonic::Umlsl2, Shape3D::LongL),
        (1, 0b1100) => (Mnemonic::Umull2, Shape3D::LongL),
        _ => return,
    };
    let code = if q == 0 { three_diff_base(code) } else { code };
    match shape {
        Shape3D::LongL | Shape3D::LongLSat => {
            if matches!(shape, Shape3D::LongLSat) && !(size == 0b01 || size == 0b10) { return; }
            if size == 0b11 {
                return; // long source size of D would overflow to .1q (only PMULL).
            }
            let ta = wide_arr(size);
            let tb = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(vreg(rm, tb));
        }
        Shape3D::WideW => {
            if size == 0b11 { return; }
            let ta = wide_arr(size);
            let tb = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, ta));
            out.push_operand(vreg(rm, tb));
        }
        Shape3D::NarrowHN => {
            if size == 0b11 { return; }
            let ta = wide_arr(size);
            let tb = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, tb));
            out.push_operand(vreg(rn, ta));
            out.push_operand(vreg(rm, ta));
        }
        Shape3D::Pmull => {
            let (ta, tb) = match size {
                0b00 => (VA::V8H, if q == 1 { VA::V16B } else { VA::V8B }),
                0b11 => (VA::V1Q, if q == 1 { VA::V2D } else { VA::V1D }),
                _ => return,
            };
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(vreg(rm, tb));
        }
    }
}
#[derive(Clone, Copy)]
enum Shape3D {
    LongL,
    LongLSat,
    WideW,
    NarrowHN,
    Pmull,
}
#[inline] fn wide_arr(size: u32) -> VA {
    match size & 3 {
        0 => VA::V8H,
        1 => VA::V4S,
        _ => VA::V2D,
    }
}
#[inline] fn wide_arr_q(size: u32, q: u32) -> VA {
    arr_sizeq((size & 3) + 1, q)
}
#[inline] fn three_diff_base(code: Mnemonic) -> Mnemonic {
    match code {
        Mnemonic::Saddl2 => Mnemonic::Saddl,
        Mnemonic::Saddw2 => Mnemonic::Saddw,
        Mnemonic::Ssubl2 => Mnemonic::Ssubl,
        Mnemonic::Ssubw2 => Mnemonic::Ssubw,
        Mnemonic::Addhn2 => Mnemonic::Addhn,
        Mnemonic::Sabal2 => Mnemonic::Sabal,
        Mnemonic::Subhn2 => Mnemonic::Subhn,
        Mnemonic::Sabdl2 => Mnemonic::Sabdl,
        Mnemonic::Smlal2 => Mnemonic::Smlal,
        Mnemonic::Sqdmlal2 => Mnemonic::Sqdmlal,
        Mnemonic::Smlsl2 => Mnemonic::Smlsl,
        Mnemonic::Sqdmlsl2 => Mnemonic::Sqdmlsl,
        Mnemonic::Smull2 => Mnemonic::Smull,
        Mnemonic::Sqdmull2 => Mnemonic::Sqdmull,
        Mnemonic::Pmull2 => Mnemonic::Pmull,
        Mnemonic::Uaddl2 => Mnemonic::Uaddl,
        Mnemonic::Uaddw2 => Mnemonic::Uaddw,
        Mnemonic::Usubl2 => Mnemonic::Usubl,
        Mnemonic::Usubw2 => Mnemonic::Usubw,
        Mnemonic::Raddhn2 => Mnemonic::Raddhn,
        Mnemonic::Uabal2 => Mnemonic::Uabal,
        Mnemonic::Rsubhn2 => Mnemonic::Rsubhn,
        Mnemonic::Uabdl2 => Mnemonic::Uabdl,
        Mnemonic::Umlal2 => Mnemonic::Umlal,
        Mnemonic::Umlsl2 => Mnemonic::Umlsl,
        Mnemonic::Umull2 => Mnemonic::Umull,
        other => other,
    }
}
#[inline] fn two_reg_misc(word: u32, scalar: bool, out: &mut Instruction) {
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let is_fp = (opcode & 0b11100) == 0b01100
        || (opcode & 0b11110) == 0b10110
        || (opcode & 0b11000) == 0b11000;
    if is_fp {
        fp_two_reg_misc(word, scalar, q, u, size, opcode, rn, rd, out);
        return;
    }
    int_two_reg_misc(word, scalar, q, u, size, opcode, rn, rd, out);
}
#[allow(clippy::too_many_arguments)]
#[inline] fn int_two_reg_misc(
    word: u32,
    scalar: bool,
    q: u32,
    u: u32,
    size: u32,
    opcode: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let _ = word;
    enum Misc {
        Same(Mnemonic),    // Vd.T, Vn.T
        CmpZero(Mnemonic), // Vd.T, Vn.T, #0
        Narrow(Mnemonic),  // Vd.<Tb>, Vn.<Ta>  (XTN/SQXTN/...)
        Long(Mnemonic),    // SADDLP/UADDLP/SADALP/UADALP: Vd.<Ta>, Vn.<Tb>
        Rev(Mnemonic, u8), // REV with element grouping (containers)
        ShllOp,        // SHLL/SHLL2 (special shift)
        Bitwise(Mnemonic), // MVN/RBIT: Vd.T, Vn.T with T always .8b/.16b
    }
    let m = match (u, opcode) {
        (0, 0b00000) => Misc::Rev(Mnemonic::Rev64, 64),
        (0, 0b00001) => Misc::Rev(Mnemonic::Rev16, 16),
        (0, 0b00010) => Misc::Long(Mnemonic::Saddlp),
        (0, 0b00011) => Misc::Same(Mnemonic::Suqadd),
        (0, 0b00100) => Misc::Same(Mnemonic::Cls),
        (0, 0b00101) => Misc::Same(Mnemonic::Cnt),
        (0, 0b00110) => Misc::Long(Mnemonic::Sadalp),
        (0, 0b00111) => Misc::Same(Mnemonic::Sqabs),
        (0, 0b01000) => Misc::CmpZero(Mnemonic::Cmgt),
        (0, 0b01001) => Misc::CmpZero(Mnemonic::Cmeq),
        (0, 0b01010) => Misc::CmpZero(Mnemonic::Cmlt),
        (0, 0b01011) => Misc::Same(Mnemonic::Abs),
        (0, 0b10010) => Misc::Narrow(Mnemonic::Xtn),
        (0, 0b10100) => Misc::Narrow(Mnemonic::Sqxtn),
        (1, 0b00000) => Misc::Rev(Mnemonic::Rev32, 32),
        (1, 0b00010) => Misc::Long(Mnemonic::Uaddlp),
        (1, 0b00011) => Misc::Same(Mnemonic::Usqadd),
        (1, 0b00100) => Misc::Same(Mnemonic::Clz),
        (1, 0b00101) => match size {
            0b00 => Misc::Bitwise(Mnemonic::Mvn),
            0b01 => Misc::Bitwise(Mnemonic::Rbit),
            _ => return,
        },
        (1, 0b00110) => Misc::Long(Mnemonic::Uadalp),
        (1, 0b00111) => Misc::Same(Mnemonic::Sqneg),
        (1, 0b01000) => Misc::CmpZero(Mnemonic::Cmge),
        (1, 0b01001) => Misc::CmpZero(Mnemonic::Cmle),
        (1, 0b01011) => Misc::Same(Mnemonic::Neg),
        (1, 0b10010) => Misc::Narrow(Mnemonic::Sqxtun),
        (1, 0b10011) => Misc::ShllOp, // SHLL/SHLL2 (U=1, opcode 10011)
        (1, 0b10100) => Misc::Narrow(Mnemonic::Uqxtn),
        _ => return,
    };
    if scalar
        && matches!(
            m,
            Misc::Long(_) | Misc::Rev(_, _) | Misc::ShllOp | Misc::Bitwise(_)
        )
    { return; }
    match m {
        Misc::Same(code) => {
            if scalar {
                let eb = match code {
                    Mnemonic::Abs | Mnemonic::Neg => {
                        if size == 0b11 {
                            64
                        } else { return; }
                    }
                    Mnemonic::Suqadd | Mnemonic::Usqadd | Mnemonic::Sqabs | Mnemonic::Sqneg => {
                        esize(size)
                    }
                    _ => return,
                };
                out.set(code);
                out.push_operand(sca(rd, eb));
                out.push_operand(sca(rn, eb));
                return;
            }
            if !int_misc_size_ok(code, size, q) { return; }
            let arr = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
        }
        Misc::CmpZero(code) => {
            if scalar {
                if size != 0b11 { return; }
                out.set(code);
                out.push_operand(sca(rd, 64));
                out.push_operand(sca(rn, 64));
                out.push_operand(Operand::ImmUnsigned(0));
                return;
            }
            if size == 0b11 && q == 0 { return; }
            let arr = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
            out.push_operand(Operand::ImmUnsigned(0));
        }
        Misc::Narrow(code) => {
            if size == 0b11 { return; }
            if scalar {
                if code == Mnemonic::Xtn { return; }
                let eb = esize(size);
                let src_eb = eb * 2;
                out.set(code);
                out.push_operand(sca(rd, eb));
                out.push_operand(sca(rn, src_eb));
                return;
            }
            let code = if q == 1 { narrow_to_2(code) } else { code };
            let tb = arr_sizeq(size, q); // narrow result (Q -> hi half / "2")
            let ta = wide_arr(size); // wide source
            out.set(code);
            out.push_operand(vreg(rd, tb));
            out.push_operand(vreg(rn, ta));
        }
        Misc::Long(code) => {
            if size == 0b11 { return; }
            let ta = wide_arr_q(size, q);
            let tb = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
        }
        Misc::Rev(code, container) => {
            let ok = match container {
                64 => size <= 0b10,
                32 => size <= 0b01,
                _ => size == 0b00,
            };
            if !ok { return; }
            let arr = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
        }
        Misc::ShllOp => {
            if size == 0b11 { return; }
            let ta = wide_arr(size);
            let tb = arr_sizeq(size, q);
            let shift = esize(size) as u64; // 8/16/32
            out.set(if q == 1 {
                Mnemonic::Shll2
            } else {
                Mnemonic::Shll
            });
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(Operand::ImmUnsigned(shift));
        }
        Misc::Bitwise(code) => {
            if scalar { return; }
            let arr = if q == 1 { VA::V16B } else { VA::V8B };
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
        }
    }
}
#[inline] fn int_misc_size_ok(code: Mnemonic, size: u32, q: u32) -> bool {
    match code {
        Mnemonic::Cnt => size == 0b00,
        Mnemonic::Cls | Mnemonic::Clz => size <= 0b10,
        Mnemonic::Abs
        | Mnemonic::Neg
        | Mnemonic::Sqabs
        | Mnemonic::Sqneg
        | Mnemonic::Suqadd
        | Mnemonic::Usqadd => !(size == 0b11 && q == 0),
        _ => !(size == 0b11 && q == 0),
    }
}
#[allow(clippy::too_many_arguments)]
#[inline] fn fp_two_reg_misc(
    word: u32,
    scalar: bool,
    q: u32,
    u: u32,
    size: u32,
    opcode: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let a = bit(word, 23);
    let sz = bit(word, 22);
    if scalar {
        if u == 0 && a == 1 && opcode == 0b11111 {
            let eb: u16 = if sz == 1 { 64 } else { 32 };
            out.set(Mnemonic::Frecpx);
            out.push_operand(sca(rd, eb));
            out.push_operand(sca(rn, eb));
            return;
        }
        if u == 1 && opcode == 0b10110 {
            if a == 0 && sz == 1 {
                out.set(Mnemonic::Fcvtxn);
                out.push_operand(sca(rd, 32));
                out.push_operand(sca(rn, 64));
            }
            return;
        }
    }
    if !scalar {
        if u == 0 && opcode == 0b10110 && size == 0b10 {
            if true {
                let (code, ta) = if q == 0 {
                    (Mnemonic::Bfcvtn, VA::V4H)
                } else {
                    (Mnemonic::Bfcvtn2, VA::V8H)
                };
                out.set(code);
                out.push_operand(vreg(rd, ta));
                out.push_operand(vreg(rn, VA::V4S));
            }
            return;
        }
        if u == 1 && opcode == 0b10111 {
            if true {
                let (code, tb) = match (size, q) {
                    (0b00, 0) => (Mnemonic::F1cvtl, VA::V8B),
                    (0b00, _) => (Mnemonic::F1cvtl2, VA::V16B),
                    (0b01, 0) => (Mnemonic::F2cvtl, VA::V8B),
                    (0b01, _) => (Mnemonic::F2cvtl2, VA::V16B),
                    (0b10, 0) => (Mnemonic::Bf1cvtl, VA::V8B),
                    (0b10, _) => (Mnemonic::Bf1cvtl2, VA::V16B),
                    (0b11, 0) => (Mnemonic::Bf2cvtl, VA::V8B),
                    (_, _) => (Mnemonic::Bf2cvtl2, VA::V16B),
                };
                out.set(code);
                out.push_operand(vreg(rd, VA::V8H));
                out.push_operand(vreg(rn, tb));
            }
            return;
        }
    }
    if let Some(special) = fp_misc_special(u, a, opcode) {
        if !scalar {
            fp_misc_widenarrow(special, q, sz, rd, rn, out);
        }
        return;
    }
    let code = match fp_misc_code(u, a, opcode) {
        Some(c) => c,
        None => return,
    };
    let is_cmp_zero = matches!(
        code,
        Mnemonic::Fcmgt | Mnemonic::Fcmge | Mnemonic::Fcmeq | Mnemonic::Fcmle | Mnemonic::Fcmlt
    );
    if scalar {
        if !fp_misc_scalar_allowed(a, opcode) { return; }
        let eb: u16 = if sz == 1 { 64 } else { 32 };
        out.set(code);
        out.push_operand(sca(rd, eb));
        out.push_operand(sca(rn, eb));
        if is_cmp_zero { out.push_operand(Operand::FpImm(0.0)); }
        return;
    }
    let arr = match arr_fp(sz, q) {
        Some(x) => x,
        None => return,
    };
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    if is_cmp_zero { out.push_operand(Operand::FpImm(0.0)); }
}
#[inline] fn fp16_two_reg_misc(word: u32, scalar: bool, out: &mut Instruction) {
        if bit(word, 22) == 0 { return; }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let a = bit(word, 23);
    let opcode = bits(word, 12, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if (a == 0 && (opcode == 0b11110 || opcode == 0b11111)) || (a == 1 && opcode == 0b11100) { return; }
    if scalar && u == 0 && a == 1 && opcode == 0b11111 {
        out.set(Mnemonic::Frecpx);
        out.push_operand(sca(rd, 16));
        out.push_operand(sca(rn, 16));
        return;
    }
    let code = match fp_misc_code(u, a, opcode) {
        Some(c) => c,
        None => return,
    };
    let is_cmp_zero = matches!(
        code,
        Mnemonic::Fcmgt | Mnemonic::Fcmge | Mnemonic::Fcmeq | Mnemonic::Fcmle | Mnemonic::Fcmlt
    );
    if scalar {
        if !fp_misc_scalar_allowed(a, opcode) { return; }
        out.set(code);
        out.push_operand(sca(rd, 16));
        out.push_operand(sca(rn, 16));
        if is_cmp_zero { out.push_operand(Operand::FpImm(0.0)); }
        return;
    }
    let arr = arr_fp16(q);
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    if is_cmp_zero { out.push_operand(Operand::FpImm(0.0)); }
}
#[inline] fn fp_misc_code(u: u32, a: u32, opcode: u32) -> Option<Mnemonic> {
    let c = match (u, a, opcode) {
        (0, 0, 0b11000) => Mnemonic::Frintn,
        (0, 0, 0b11001) => Mnemonic::Frintm,
        (0, 0, 0b11010) => Mnemonic::Fcvtns,
        (0, 0, 0b11011) => Mnemonic::Fcvtms,
        (0, 0, 0b11100) => Mnemonic::Fcvtas,
        (0, 0, 0b11101) => Mnemonic::Scvtf,
        (0, 0, 0b11110) => Mnemonic::Frint32z,
        (0, 0, 0b11111) => Mnemonic::Frint64z,
        (0, 1, 0b01100) => Mnemonic::Fcmgt, // FCMGT #0
        (0, 1, 0b01101) => Mnemonic::Fcmeq, // FCMEQ #0
        (0, 1, 0b01110) => Mnemonic::Fcmlt, // FCMLT #0
        (0, 1, 0b01111) => Mnemonic::Fabs,
        (0, 1, 0b11000) => Mnemonic::Frintp,
        (0, 1, 0b11001) => Mnemonic::Frintz,
        (0, 1, 0b11010) => Mnemonic::Fcvtps,
        (0, 1, 0b11011) => Mnemonic::Fcvtzs,
        (0, 1, 0b11100) => Mnemonic::Urecpe,
        (0, 1, 0b11101) => Mnemonic::Frecpe,
        (1, 0, 0b11000) => Mnemonic::Frinta,
        (1, 0, 0b11001) => Mnemonic::Frintx,
        (1, 0, 0b11010) => Mnemonic::Fcvtnu,
        (1, 0, 0b11011) => Mnemonic::Fcvtmu,
        (1, 0, 0b11100) => Mnemonic::Fcvtau,
        (1, 0, 0b11101) => Mnemonic::Ucvtf,
        (1, 0, 0b11110) => Mnemonic::Frint32x,
        (1, 0, 0b11111) => Mnemonic::Frint64x,
        (1, 1, 0b01100) => Mnemonic::Fcmge, // FCMGE #0
        (1, 1, 0b01101) => Mnemonic::Fcmle, // FCMLE #0
        (1, 1, 0b01111) => Mnemonic::Fneg,
        (1, 1, 0b11001) => Mnemonic::Frinti,
        (1, 1, 0b11010) => Mnemonic::Fcvtpu,
        (1, 1, 0b11011) => Mnemonic::Fcvtzu,
        (1, 1, 0b11100) => Mnemonic::Ursqrte,
        (1, 1, 0b11101) => Mnemonic::Frsqrte,
        (1, 1, 0b11111) => Mnemonic::Fsqrt,
        _ => return None,
    };
    Some(c)
}
#[inline] fn fp_misc_scalar_allowed(a: u32, opcode: u32) -> bool {
    match (a, opcode) {
        (0, 0b11010..=0b11101) => true,
        (1, 0b01100 | 0b01101 | 0b01110 | 0b11010 | 0b11011 | 0b11101) => true,
        _ => false,
    }
}
#[inline] fn fp_misc_special(u: u32, a: u32, opcode: u32) -> Option<FpSpecial> {
    match (u, a, opcode) {
        (0, 0, 0b10111) => Some(FpSpecial::Fcvtl),
        (0, 0, 0b10110) => Some(FpSpecial::Fcvtn),
        (1, 0, 0b10110) => Some(FpSpecial::Fcvtxn),
        _ => None,
    }
}
#[derive(Clone, Copy)]
enum FpSpecial {
    Fcvtl,
    Fcvtn,
    Fcvtxn,
}
#[inline] fn fp_misc_widenarrow(
    special: FpSpecial,
    q: u32,
    sz: u32,
    rd: u32,
    rn: u32,
    out: &mut Instruction,
) {
    match special {
        FpSpecial::Fcvtl => {
            let (ta, tb) = if sz == 0 {
                (VA::V4S, if q == 1 { VA::V8H } else { VA::V4H })
            } else {
                (VA::V2D, if q == 1 { VA::V4S } else { VA::V2S })
            };
            out.set(if q == 1 {
                Mnemonic::Fcvtl2
            } else {
                Mnemonic::Fcvtl
            });
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
        }
        FpSpecial::Fcvtn => {
            let (ta, tb) = if sz == 0 {
                (VA::V4S, if q == 1 { VA::V8H } else { VA::V4H })
            } else {
                (VA::V2D, if q == 1 { VA::V4S } else { VA::V2S })
            };
            out.set(if q == 1 {
                Mnemonic::Fcvtn2
            } else {
                Mnemonic::Fcvtn
            });
            out.push_operand(vreg(rd, tb));
            out.push_operand(vreg(rn, ta));
        }
        FpSpecial::Fcvtxn => {
            let ta = VA::V2D;
            let tb = if q == 1 { VA::V4S } else { VA::V2S };
            out.set(if q == 1 {
                Mnemonic::Fcvtxn2
            } else {
                Mnemonic::Fcvtxn
            });
            out.push_operand(vreg(rd, tb));
            out.push_operand(vreg(rn, ta));
        }
    }
}
#[inline] fn scalar_pairwise(word: u32, out: &mut Instruction) {
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if u == 0 && opcode == 0b11011 {
        if size != 0b11 { return; }
        out.set(Mnemonic::Addp);
        out.push_operand(sca(rd, 64));
        out.push_operand(vreg(rn, VA::V2D));
        return;
    }
    let half = u == 0; // U==0 rows are the FP16 family here.
    let is_min = bit(size, 1) == 1;
    let code = match opcode {
        0b01101 => {
            if is_min { return; }
            Mnemonic::Faddp
        }
        0b01100 => {
            if is_min {
                Mnemonic::Fminnmp
            } else {
                Mnemonic::Fmaxnmp
            }
        }
        0b01111 => {
            if is_min {
                Mnemonic::Fminp
            } else {
                Mnemonic::Fmaxp
            }
        }
        _ => return,
    };
    let (eb, arr) = if half {
        if false || bit(size, 0) == 1 { return; }
        (16u16, VA::V2H)
    } else if bit(size, 0) == 0 {
        (32, VA::V2S)
    } else {
        (64, VA::V2D)
    };
    out.set(code);
    out.push_operand(sca(rd, eb));
    out.push_operand(vreg(rn, arr));
}
#[inline] fn across_lanes(word: u32, scalar: bool, out: &mut Instruction) {
    if scalar {
        scalar_pairwise(word, out);
        return;
    }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if opcode == 0b01100 || opcode == 0b01111 {
        let a = bit(word, 23);
        let is_nm = opcode == 0b01100;
        let code = match (a, is_nm) {
            (0, true) => Mnemonic::Fmaxnmv,
            (0, false) => Mnemonic::Fmaxv,
            (1, true) => Mnemonic::Fminnmv,
            (_, _) => Mnemonic::Fminv,
        };
        if u == 0 {
                        let arr = arr_fp16(q);
            out.set(code);
            out.push_operand(sca(rd, 16));
            out.push_operand(vreg(rn, arr));
        } else {
            if q == 0 { return; }
            out.set(code);
            out.push_operand(sca(rd, 32));
            out.push_operand(vreg(rn, VA::V4S));
        }
        return;
    }
    let code = match (u, opcode) {
        (0, 0b00011) => Mnemonic::Saddlv,
        (0, 0b01010) => Mnemonic::Smaxv,
        (0, 0b11010) => Mnemonic::Sminv,
        (0, 0b11011) => Mnemonic::Addv,
        (1, 0b00011) => Mnemonic::Uaddlv,
        (1, 0b01010) => Mnemonic::Umaxv,
        (1, 0b11010) => Mnemonic::Uminv,
        _ => return,
    };
    let is_long = matches!(code, Mnemonic::Saddlv | Mnemonic::Uaddlv);
    if size == 0b11 { return; }
    if size == 0b10 && q == 0 { return; }
    let src = arr_sizeq(size, q);
    let dst_eb = if is_long {
        esize(size) * 2
    } else {
        esize(size)
    };
    out.set(code);
    out.push_operand(sca(rd, dst_eb));
    out.push_operand(vreg(rn, src));
}
#[inline] fn decode_by_element(word: u32, scalar: bool, out: &mut Instruction) {
    if bit(word, 10) != 0 { return; }
    let q = bit(word, 30);
    let u = bit(word, 29);
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let (vm, index, idx_arr) = decode_index(word, size);
    #[derive(Clone, Copy)]
    enum ByEl {
        SameInt(Mnemonic), // MUL/MLA/MLS: Vd.T, Vn.T, Vm.Ts[i]
        SameFp(Mnemonic),  // FMUL/FMLA/...: Vd.T(fp), Vn.T(fp), Vm.Ts[i]
        LongInt(Mnemonic), // SMULL/UMULL/SMLAL/...: Vd.<2×>, Vn.<n>, Vm.Ts[i]
        LongSat(Mnemonic), // SQDMULL/SQDMLAL/SQDMLSL
        SatSame(Mnemonic), // SQDMULH/SQRDMULH/SQRDMLAH/SQRDMLSH
        Fmlal(Mnemonic),   // FMLAL/FMLSL (widening .2s/.4s <- .2h/.4h)
        Dot(Mnemonic),     // SDOT/UDOT by element: Vd.<2s/4s>, Vn.<8b/16b>, Vm.4b[i]
    }
    if u == 1 && (opcode & 0b1001) == 0b0001 {
        by_element_fcmla(word, scalar, out);
        return;
    }
    if !scalar && by_element_ext(word, u, size, opcode, out) { return; }
    let kind = match (u, opcode) {
        (0, 0b0000) => Some(ByEl::Fmlal(Mnemonic::Fmlal)),
        (0, 0b0001) => Some(ByEl::SameFp(Mnemonic::Fmla)),
        (0, 0b0010) => Some(ByEl::LongInt(Mnemonic::Smlal)),
        (0, 0b0011) => Some(ByEl::LongSat(Mnemonic::Sqdmlal)),
        (0, 0b0100) => Some(ByEl::Fmlal(Mnemonic::Fmlsl)),
        (0, 0b0101) => Some(ByEl::SameFp(Mnemonic::Fmls)),
        (0, 0b0110) => Some(ByEl::LongInt(Mnemonic::Smlsl)),
        (0, 0b0111) => Some(ByEl::LongSat(Mnemonic::Sqdmlsl)),
        (0, 0b1000) => Some(ByEl::SameInt(Mnemonic::Mul)),
        (0, 0b1001) => Some(ByEl::SameFp(Mnemonic::Fmul)),
        (0, 0b1010) => Some(ByEl::LongInt(Mnemonic::Smull)),
        (0, 0b1011) => Some(ByEl::LongSat(Mnemonic::Sqdmull)),
        (0, 0b1100) => Some(ByEl::SatSame(Mnemonic::Sqdmulh)),
        (0, 0b1101) => Some(ByEl::SatSame(Mnemonic::Sqrdmulh)),
        (0, 0b1110) => Some(ByEl::Dot(Mnemonic::Sdot)),
        (1, 0b1110) => Some(ByEl::Dot(Mnemonic::Udot)),
        (1, 0b0000) => Some(ByEl::SameInt(Mnemonic::Mla)),
        (1, 0b0010) => Some(ByEl::LongInt(Mnemonic::Umlal)),
        (1, 0b0100) => Some(ByEl::SameInt(Mnemonic::Mls)),
        (1, 0b0110) => Some(ByEl::LongInt(Mnemonic::Umlsl)),
        (1, 0b1000) => Some(ByEl::Fmlal(Mnemonic::Fmlal2)),
        (1, 0b1001) => Some(ByEl::SameFp(Mnemonic::Fmulx)),
        (1, 0b1010) => Some(ByEl::LongInt(Mnemonic::Umull)),
        (1, 0b1100) => Some(ByEl::Fmlal(Mnemonic::Fmlsl2)),
        (1, 0b1101) => Some(ByEl::SatSame(Mnemonic::Sqrdmlah)),
        (1, 0b1111) => Some(ByEl::SatSame(Mnemonic::Sqrdmlsh)),
        _ => None,
    };
    let kind = match kind {
        Some(k) => k,
        None => return,
    };
    match kind {
        ByEl::SameInt(code) => {
            if size != 0b01 && size != 0b10 { return; }
            if scalar {
                return; // no scalar MUL-by-element.
            }
            let arr = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
            out.push_operand(vreg_idx(vm, idx_arr, index));
        }
        ByEl::SameFp(code) => {
            if size == 0b00 {
                                let (vm_h, idx_h) = decode_index_h(word);
                if scalar {
                    out.set(code);
                    out.push_operand(sca(rd, 16));
                    out.push_operand(sca(rn, 16));
                    out.push_operand(vreg_idx(vm_h, VA::Sh, idx_h));
                    return;
                }
                let arr = arr_fp16(q);
                out.set(code);
                out.push_operand(vreg(rd, arr));
                out.push_operand(vreg(rn, arr));
                out.push_operand(vreg_idx(vm_h, VA::Sh, idx_h));
                return;
            }
            if size == 0b01 {
                return; // unallocated FP-by-element precision.
            }
            if size == 0b11 && bit(word, 21) != 0 { return; }
            if scalar {
                let eb: u16 = if size == 0b11 { 64 } else { 32 };
                out.set(code);
                out.push_operand(sca(rd, eb));
                out.push_operand(sca(rn, eb));
                out.push_operand(vreg_idx(vm, idx_arr, index));
                return;
            }
            let arr = match arr_fp(bit(size, 0), q) {
                Some(a) => a,
                None => return,
            };
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
            out.push_operand(vreg_idx(vm, idx_arr, index));
        }
        ByEl::LongInt(code) | ByEl::LongSat(code) => {
            if size != 0b01 && size != 0b10 { return; }
            let is_sat = matches!(kind, ByEl::LongSat(_));
            if scalar {
                if !is_sat {
                    return; // only SQDMULL/SQDMLAL/SQDMLSL have scalar forms.
                }
                let eb = esize(size);
                out.set(code);
                out.push_operand(sca(rd, eb * 2));
                out.push_operand(sca(rn, eb));
                out.push_operand(vreg_idx(vm, idx_arr, index));
                return;
            }
            let code = if q == 1 { long_to_2(code) } else { code };
            let ta = wide_arr(size);
            let tb = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(vreg_idx(vm, idx_arr, index));
        }
        ByEl::SatSame(code) => {
            if size != 0b01 && size != 0b10 { return; }
            if scalar {
                let eb = esize(size);
                out.set(code);
                out.push_operand(sca(rd, eb));
                out.push_operand(sca(rn, eb));
                out.push_operand(vreg_idx(vm, idx_arr, index));
                return;
            }
            let arr = arr_sizeq(size, q);
            out.set(code);
            out.push_operand(vreg(rd, arr));
            out.push_operand(vreg(rn, arr));
            out.push_operand(vreg_idx(vm, idx_arr, index));
        }
        ByEl::Fmlal(code) => {
            if scalar || size != 0b10 { return; }
            let (ta, tb) = if q == 1 {
                (VA::V4S, VA::V4H)
            } else {
                (VA::V2S, VA::V2H)
            };
            let (vm_h, idx_h) = decode_index_h(word);
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(vreg_idx(vm_h, VA::Sh, idx_h));
        }
        ByEl::Dot(code) => {
            if size != 0b10 || scalar { return; }
            let ta = arr_sizeq(0b10, q); // .2s / .4s
            let tb = arr_sizeq(0b00, q); // .8b / .16b
            out.set(code);
            out.push_operand(vreg(rd, ta));
            out.push_operand(vreg(rn, tb));
            out.push_operand(vreg_idx(vm, VA::V4B, index));
        }
    }
}
#[inline] fn by_element_fcmla(word: u32, scalar: bool, out: &mut Instruction) {
    if scalar { return; }
    let q = bit(word, 30);
    let size = bits(word, 22, 2);
    let rot = bits(word, 13, 2);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let deg = (rot * 90) as u64;
    let h = bit(word, 11);
    let l = bit(word, 21);
    let (arr, ts, vm, index) = match size {
        0b01 => {
                        if q == 0 && h != 0 { return; }
            let vm = bits(word, 16, 5);
            (arr_fp16(q), VA::Sh, vm, ((h << 1) | l) as u8)
        }
        0b10 => {
            if q == 0 {
                return; // FCMLA .2s by element is not allocated.
            }
            if l != 0 { return; }
            let vm = bits(word, 16, 5);
            (VA::V4S, VA::Ss, vm, h as u8)
        }
        _ => return,
    };
    out.set(Mnemonic::Fcmla);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg_idx(vm, ts, index));
    out.push_operand(Operand::ImmUnsigned(deg));
}
#[inline] fn by_element_ext(
    word: u32,
    u: u32,
    size: u32,
    opcode: u32,
    out: &mut Instruction,
) -> bool {
    let q = bit(word, 30);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let dot_idx = || decode_index(word, 0b10);
    match (u, opcode) {
        (0, 0b0000) => {
            match size {
                0b00 => {
                    if true {
                        let (vm, idx, _) = dot_idx();
                        let (ta, tb) = (arr_sizeq(0b10, q), arr_sizeq(0b00, q));
                        out.set(Mnemonic::Fdot);
                        out.push_operand(vreg(rd, ta));
                        out.push_operand(vreg(rn, tb));
                        out.push_operand(vreg_idx(vm, VA::V4B, idx));
                    }
                    true
                }
                0b01 => {
                    if true {
                        let (vm, idx) = decode_index_h(word); // H:L:M, 4-bit Vm
                        let (ta, tb) = (arr_fp16(q), arr_sizeq(0b00, q));
                        out.set(Mnemonic::Fdot);
                        out.push_operand(vreg(rd, ta));
                        out.push_operand(vreg(rn, tb));
                        out.push_operand(vreg_idx(vm, VA::V2B, idx));
                    }
                    true
                }
                0b11 => {
                    if true {
                        let (vm, idx) = decode_index_b(word);
                        let code = if q == 0 {
                            Mnemonic::Fmlalb
                        } else {
                            Mnemonic::Fmlalt
                        };
                        out.set(code);
                        out.push_operand(vreg(rd, VA::V8H));
                        out.push_operand(vreg(rn, VA::V16B));
                        out.push_operand(vreg_idx(vm, VA::Sb, idx));
                    }
                    true
                }
                _ => false, // size10 -> FP16 FMLAL by element.
            }
        }
        (0, 0b1001) => {
            if size != 0b01 { return false; }
            if true {
                let (ta, tb) = (arr_sizeq(0b10, q), arr_fp16(q));
                let vm = bits(word, 16, 5);
                let idx = ((bit(word, 11) << 1) | bit(word, 21)) as u8;
                out.set(Mnemonic::Fdot);
                out.push_operand(vreg(rd, ta));
                out.push_operand(vreg(rn, tb));
                out.push_operand(vreg_idx(vm, VA::V2H, idx));
            }
            true
        }
        (1, 0b1000) => match size {
            0b00 | 0b01 => {
                if true {
                    let (vm, idx) = decode_index_b(word);
                    let code = match (q, size & 1) {
                        (0, 0) => Mnemonic::Fmlallbb,
                        (0, _) => Mnemonic::Fmlallbt,
                        (1, 0) => Mnemonic::Fmlalltb,
                        (_, _) => Mnemonic::Fmlalltt,
                    };
                    out.set(code);
                    out.push_operand(vreg(rd, VA::V4S));
                    out.push_operand(vreg(rn, VA::V16B));
                    out.push_operand(vreg_idx(vm, VA::Sb, idx));
                }
                true
            }
            _ => false, // size10 -> FP16 FMLAL2 by element.
        },
        (0, 0b1111) => {
            match size {
                0b00 => {
                    if true {
                        let (vm, idx, _) = dot_idx();
                        let (ta, tb) = (arr_sizeq(0b10, q), arr_sizeq(0b00, q));
                        out.set(Mnemonic::Sudot);
                        out.push_operand(vreg(rd, ta));
                        out.push_operand(vreg(rn, tb));
                        out.push_operand(vreg_idx(vm, VA::V4B, idx));
                    }
                }
                0b01 => {
                    if true {
                        let (vm, idx, _) = dot_idx();
                        let (ta, tb) = (arr_sizeq(0b10, q), arr_fp16(q));
                        out.set(Mnemonic::Bfdot);
                        out.push_operand(vreg(rd, ta));
                        out.push_operand(vreg(rn, tb));
                        out.push_operand(vreg_idx(vm, VA::V2H, idx));
                    }
                }
                0b10 => {
                    if true {
                        let (vm, idx, _) = dot_idx();
                        let (ta, tb) = (arr_sizeq(0b10, q), arr_sizeq(0b00, q));
                        out.set(Mnemonic::Usdot);
                        out.push_operand(vreg(rd, ta));
                        out.push_operand(vreg(rn, tb));
                        out.push_operand(vreg_idx(vm, VA::V4B, idx));
                    }
                }
                _ => {
                    if true {
                        let (vm, idx) = decode_index_h(word);
                        let code = if q == 0 {
                            Mnemonic::Bfmlalb
                        } else {
                            Mnemonic::Bfmlalt
                        };
                        out.set(code);
                        out.push_operand(vreg(rd, VA::V4S));
                        out.push_operand(vreg(rn, VA::V8H));
                        out.push_operand(vreg_idx(vm, VA::Sh, idx));
                    }
                }
            }
            true
        }
        _ => false,
    }
}
#[inline] fn decode_index_b(word: u32) -> (u32, u8) {
    let h = bit(word, 11);
    let i2 = bit(word, 21);
    let i1 = bit(word, 20);
    let i0 = bit(word, 19);
    let vm = bits(word, 16, 3);
    let idx = ((h << 3) | (i2 << 2) | (i1 << 1) | i0) as u8;
    (vm, idx)
}
#[inline] fn decode_index(word: u32, size: u32) -> (u32, u8, VA) {
    let l = bit(word, 21);
    let m = bit(word, 20);
    let h = bit(word, 11);
    match size {
        0b01 => {
            let vm = bits(word, 16, 4);
            let idx = ((h << 2) | (l << 1) | m) as u8;
            (vm, idx, VA::Sh)
        }
        0b10 => {
            let vm = bits(word, 16, 5);
            let idx = ((h << 1) | l) as u8;
            (vm, idx, VA::Ss)
        }
        _ => {
            let vm = bits(word, 16, 5);
            let idx = h as u8;
            (vm, idx, VA::Sd)
        }
    }
}
#[inline] fn decode_index_h(word: u32) -> (u32, u8) {
    let l = bit(word, 21);
    let m = bit(word, 20);
    let h = bit(word, 11);
    let vm = bits(word, 16, 4);
    let idx = ((h << 2) | (l << 1) | m) as u8;
    (vm, idx)
}
#[inline] fn narrow_to_2(code: Mnemonic) -> Mnemonic {
    match code {
        Mnemonic::Xtn => Mnemonic::Xtn2,
        Mnemonic::Sqxtn => Mnemonic::Sqxtn2,
        Mnemonic::Uqxtn => Mnemonic::Uqxtn2,
        Mnemonic::Sqxtun => Mnemonic::Sqxtun2,
        other => other,
    }
}
#[inline] fn long_to_2(code: Mnemonic) -> Mnemonic {
    match code {
        Mnemonic::Smlal => Mnemonic::Smlal2,
        Mnemonic::Smlsl => Mnemonic::Smlsl2,
        Mnemonic::Smull => Mnemonic::Smull2,
        Mnemonic::Umlal => Mnemonic::Umlal2,
        Mnemonic::Umlsl => Mnemonic::Umlsl2,
        Mnemonic::Umull => Mnemonic::Umull2,
        Mnemonic::Sqdmlal => Mnemonic::Sqdmlal2,
        Mnemonic::Sqdmlsl => Mnemonic::Sqdmlsl2,
        Mnemonic::Sqdmull => Mnemonic::Sqdmull2,
        other => other,
    }
}
