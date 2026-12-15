use crate::decode::bits::{adv_simd_expand_imm, bit, bits, vfp_expand_imm};
use crate::enums::VectorArrangement;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth, Register};
const V_BANK: [Register; 32] = crate::register::BANK_V;
const B_BANK: [Register; 32] = crate::register::BANK_B;
const H_BANK: [Register; 32] = crate::register::BANK_H;
const S_BANK: [Register; 32] = crate::register::BANK_S;
const D_BANK: [Register; 32] = crate::register::BANK_D;
const Q_BANK: [Register; 32] = crate::register::BANK_Q;
#[inline] fn vreg(n: u32, arr: VectorArrangement) -> Operand {
    Operand::Reg {
        reg: V_BANK[(n & 0x1f) as usize],
        arr: Some(arr),
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn vreg_lane(n: u32, arr: VectorArrangement, lane: u8) -> Operand {
    Operand::Reg {
        reg: V_BANK[(n & 0x1f) as usize],
        arr: Some(arr),
        lane: Some(lane),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn scalar_reg(n: u32, esize: u32) -> Operand {
    let n = (n & 0x1f) as usize;
    let reg = match esize {
        8 => B_BANK[n],
        16 => H_BANK[n],
        32 => S_BANK[n],
        64 => D_BANK[n],
        _ => Q_BANK[n],
    };
    plain(reg)
}
#[inline] fn plain(reg: Register) -> Operand {
    Operand::Reg { reg, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn gpr(w: RegWidth, n: u32) -> Operand {
    plain(gp_register(false, w, (n & 0x1f) as u8))
}
#[inline] fn vlist_16b(first: u32, count: u8) -> Operand {
    let mut regs = [Register::None; 4];
    let count = count.clamp(1, 4);
    let mut i = 0u32;
    while i < count as u32 {
        regs[i as usize] = V_BANK[((first + i) & 0x1f) as usize];
        i += 1;
    }
    Operand::MultiReg { regs, count, arr: Some(VectorArrangement::V16B), lane: None, }
}
#[inline] fn vlist1(first: u32, arr: VectorArrangement) -> Operand {
    Operand::MultiReg {
        regs: [
            V_BANK[(first & 0x1f) as usize],
            Register::None,
            Register::None,
            Register::None,
        ],
        count: 1,
        arr: Some(arr),
        lane: None,
    }
}
#[inline] fn vlist2(first: u32, arr: VectorArrangement) -> Operand {
    Operand::MultiReg {
        regs: [
            V_BANK[(first & 0x1f) as usize],
            V_BANK[((first + 1) & 0x1f) as usize],
            Register::None,
            Register::None,
        ],
        count: 2,
        arr: Some(arr),
        lane: None,
    }
}
#[inline] fn vidx(m: u32, index: u32) -> Operand {
    Operand::Reg {
        reg: V_BANK[(m & 0x1f) as usize],
        arr: None,
        lane: Some(index as u8),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
    if bit(word, 31) == 1 { return; }
    let b28_24 = bits(word, 24, 5);
    if bits(word, 23, 5) == 0b11110 && bit(word, 10) == 1 {
        let immh = bits(word, 19, 4);
        if immh == 0 {
            if bit(word, 28) == 0 {
                decode_modified_immediate(word, out);
            }
            return;
        }
        decode_shift_by_immediate(word, out);
        return;
    }
    if bits(word, 30, 2) == 0b01
        && bits(word, 21, 8) == 0b11110000
        && bit(word, 15) == 0
        && bit(word, 10) == 1
    {
        if bit(word, 29) == 0 && bits(word, 11, 4) == 0 {
            decode_dup_element_scalar(word, out);
        }
        return;
    }
    if b28_24 == 0b01110 && bit(word, 15) == 0 {
        if bit(word, 10) == 1 {
            if bits(word, 21, 3) == 0b000 {
                decode_copy(word, out);
            }
            return;
        }
        if bit(word, 29) == 1 {
            if bits(word, 21, 3) == 0b000 {
                decode_ext(word, out);
            }
            return;
        }
        match bits(word, 10, 2) {
            0b00 if bits(word, 21, 3) == 0b000 => decode_table(word, out),
            0b00 if bit(word, 21) == 0 => decode_luti_neon(word, out),
            0b10 if bit(word, 21) == 0 => decode_permute(word, out),
            _ => {}
        }
    }
}
#[inline] fn decode_luti_neon(word: u32, out: &mut Instruction) {
        if bit(word, 30) != 1 { return; }
    let b14 = bit(word, 14);
    let b13 = bit(word, 13);
    let b12 = bit(word, 12);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match bits(word, 22, 2) {
        0b01 => {
            if b12 == 1 {
                let index = (b14 << 1) | b13;
                out.set(Mnemonic::Luti4);
                out.set_alias(Mnemonic::Luti4);
                out.push_operand(vreg(rd, VectorArrangement::V8H));
                out.push_operand(vlist2(rn, VectorArrangement::V8H));
                out.push_operand(vidx(rm, index));
            } else if b13 == 1 {
                out.set(Mnemonic::Luti4);
                out.set_alias(Mnemonic::Luti4);
                out.push_operand(vreg(rd, VectorArrangement::V16B));
                out.push_operand(vlist1(rn, VectorArrangement::V16B));
                out.push_operand(vidx(rm, b14));
            }
        }
        0b10 => {
            if b12 == 1 {
                let index = (b14 << 1) | b13;
                out.set(Mnemonic::Luti2);
                out.set_alias(Mnemonic::Luti2);
                out.push_operand(vreg(rd, VectorArrangement::V16B));
                out.push_operand(vlist1(rn, VectorArrangement::V16B));
                out.push_operand(vidx(rm, index));
            }
        }
        0b11 => {
            let index = (b14 << 2) | (b13 << 1) | b12;
            out.set(Mnemonic::Luti2);
            out.set_alias(Mnemonic::Luti2);
            out.push_operand(vreg(rd, VectorArrangement::V8H));
            out.push_operand(vlist1(rn, VectorArrangement::V8H));
            out.push_operand(vidx(rm, index));
        }
        _ => {}
    }
}
#[inline] fn decode_copy(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let op = bit(word, 29);
    let imm5 = bits(word, 16, 5);
    let imm4 = bits(word, 11, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if op == 1 {
        decode_ins_element(q, imm5, imm4, rn, rd, out);
        return;
    }
    match imm4 {
        0b0000 => decode_dup_element(q, imm5, rn, rd, out),
        0b0001 => decode_dup_general(q, imm5, rn, rd, out),
        0b0011 => decode_ins_general(q, imm5, rn, rd, out),
        0b0101 => decode_smov(q, imm5, rn, rd, out),
        0b0111 => decode_umov(q, imm5, rn, rd, out),
        _ => {}
    }
}
#[inline] fn imm5_size_index(imm5: u32) -> Option<(u32, u8)> {
    if imm5 & 0b00001 != 0 {
        Some((8, (imm5 >> 1) as u8 & 0b1111))
    } else if imm5 & 0b00010 != 0 {
        Some((16, (imm5 >> 2) as u8 & 0b111))
    } else if imm5 & 0b00100 != 0 {
        Some((32, (imm5 >> 3) as u8 & 0b11))
    } else if imm5 & 0b01000 != 0 {
        Some((64, (imm5 >> 4) as u8 & 0b1))
    } else {
        None
    }
}
#[inline] fn vec_arr(esize: u32, q: u32) -> Option<VectorArrangement> {
    Some(match (esize, q) {
        (8, 0) => VectorArrangement::V8B,
        (8, _) => VectorArrangement::V16B,
        (16, 0) => VectorArrangement::V4H,
        (16, _) => VectorArrangement::V8H,
        (32, 0) => VectorArrangement::V2S,
        (32, _) => VectorArrangement::V4S,
        (64, 0) => return None, // .1d is not a valid SIMD data arrangement here
        (64, _) => VectorArrangement::V2D,
        _ => return None,
    })
}
#[inline] fn elem_arr(esize: u32) -> VectorArrangement {
    match esize {
        8 => VectorArrangement::V16B,
        16 => VectorArrangement::V8H,
        32 => VectorArrangement::V4S,
        _ => VectorArrangement::V2D,
    }
}
#[inline] fn decode_dup_element(q: u32, imm5: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let arr = match vec_arr(esize, q) {
        Some(a) => a,
        None => return,
    };
    out.set(Mnemonic::Dup);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg_lane(rn, elem_arr(esize), index));
}
#[inline] fn decode_dup_element_scalar(word: u32, out: &mut Instruction) {
    let imm5 = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let (esize, index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    out.set(Mnemonic::Dup);
    out.set_alias(Mnemonic::Mov);
    out.push_operand(scalar_reg(rd, esize));
    out.push_operand(vreg_lane(rn, elem_arr(esize), index));
}
#[inline] fn decode_dup_general(q: u32, imm5: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, _index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let arr = match vec_arr(esize, q) {
        Some(a) => a,
        None => return,
    };
    let w = if esize == 64 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    out.set(Mnemonic::Dup);
    out.push_operand(vreg(rd, arr));
    out.push_operand(gpr(w, rn));
}
#[inline] fn decode_ins_general(q: u32, imm5: u32, rn: u32, rd: u32, out: &mut Instruction) {
    if q != 1 { return; }
    let (esize, index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let w = if esize == 64 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    out.set(Mnemonic::Ins);
    out.set_alias(Mnemonic::Mov);
    out.push_operand(vreg_lane(rd, elem_arr(esize), index));
    out.push_operand(gpr(w, rn));
}
#[inline] fn decode_ins_element(q: u32, imm5: u32, imm4: u32, rn: u32, rd: u32, out: &mut Instruction) {
    if q != 1 { return; }
    let (esize, dst_index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let shift = match esize {
        8 => 0,
        16 => 1,
        32 => 2,
        _ => 3,
    };
    let src_index = (imm4 >> shift) as u8;
    let arr = elem_arr(esize);
    out.set(Mnemonic::Ins);
    out.set_alias(Mnemonic::Mov);
    out.push_operand(vreg_lane(rd, arr, dst_index));
    out.push_operand(vreg_lane(rn, arr, src_index));
}
#[inline] fn decode_smov(q: u32, imm5: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let w = if q == 1 { RegWidth::X64 } else { RegWidth::W32 };
    match (esize, q) {
        (8, _) | (16, _) => {}
        (32, 1) => {}
        _ => return,
    }
    out.set(Mnemonic::Smov);
    out.push_operand(gpr(w, rd));
    out.push_operand(vreg_lane(rn, elem_arr(esize), index));
}
#[inline] fn decode_umov(q: u32, imm5: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, index) = match imm5_size_index(imm5) {
        Some(v) => v,
        None => return,
    };
    let w = if esize == 64 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    match (esize, q) {
        (8, 0) | (16, 0) | (32, 0) => {}
        (64, 1) => {}
        _ => return,
    }
    out.set(Mnemonic::Umov);
    if esize == 32 || esize == 64 { out.set_alias(Mnemonic::Mov); }
    out.push_operand(gpr(w, rd));
    out.push_operand(vreg_lane(rn, elem_arr(esize), index));
}
#[inline] fn decode_permute(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let size = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let opcode = bits(word, 12, 3);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let code = match opcode {
        0b001 => Mnemonic::Uzp1,
        0b010 => Mnemonic::Trn1,
        0b011 => Mnemonic::Zip1,
        0b101 => Mnemonic::Uzp2,
        0b110 => Mnemonic::Trn2,
        0b111 => Mnemonic::Zip2,
        _ => return,
    };
    let arr = match three_same_arr(size, q) {
        Some(a) => a,
        None => return,
    };
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn three_same_arr(size: u32, q: u32) -> Option<VectorArrangement> {
    Some(match (size, q) {
        (0b00, 0) => VectorArrangement::V8B,
        (0b00, _) => VectorArrangement::V16B,
        (0b01, 0) => VectorArrangement::V4H,
        (0b01, _) => VectorArrangement::V8H,
        (0b10, 0) => VectorArrangement::V2S,
        (0b10, _) => VectorArrangement::V4S,
        (0b11, 0) => return None,
        (0b11, _) => VectorArrangement::V2D,
        _ => return None,
    })
}
#[inline] fn decode_ext(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let rm = bits(word, 16, 5);
    let imm4 = bits(word, 11, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if q == 0 && bit(imm4, 3) == 1 { return; }
    let arr = if q == 1 {
        VectorArrangement::V16B
    } else {
        VectorArrangement::V8B
    };
    out.set(Mnemonic::Ext);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
    out.push_operand(Operand::ImmUnsigned(imm4 as u64));
}
#[inline] fn decode_table(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let rm = bits(word, 16, 5);
    let len = bits(word, 13, 2);
    let op = bit(word, 12);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let arr = if q == 1 {
        VectorArrangement::V16B
    } else {
        VectorArrangement::V8B
    };
    out.set(if op == 1 { Mnemonic::Tbx } else { Mnemonic::Tbl });
    out.push_operand(vreg(rd, arr));
    out.push_operand(vlist_16b(rn, (len + 1) as u8));
    out.push_operand(vreg(rm, arr));
}
#[inline] fn decode_modified_immediate(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let op = bit(word, 29);
    let cmode = bits(word, 12, 4);
    let o2 = bit(word, 11);
    let rd = bits(word, 0, 5);
    let abc = bits(word, 16, 3);
    let defgh = bits(word, 5, 5);
    let imm8 = (abc << 5) | defgh;
    let cmode_hi = bits(cmode, 1, 3); // cmode<3:1>
    let cmode0 = cmode & 1;
    if cmode == 0b1110 {
        if o2 != 0 { return; }
        if op == 0 {
            let arr = if q == 1 {
                VectorArrangement::V16B
            } else {
                VectorArrangement::V8B
            };
            out.set(Mnemonic::Movi);
            out.push_operand(vreg(rd, arr));
            out.push_operand(Operand::ImmUnsigned(imm8 as u64));
            return;
        }
        let val = adv_simd_expand_imm(op, cmode, imm8);
        if q == 0 {
            out.set(Mnemonic::Movi);
            out.push_operand(scalar_reg(rd, 64));
            out.push_operand(Operand::ImmUnsigned(val));
        } else {
            out.set(Mnemonic::Movi);
            out.push_operand(vreg(rd, VectorArrangement::V2D));
            out.push_operand(Operand::ImmUnsigned(val));
        }
        return;
    }
    if cmode == 0b1111 {
        if op == 0 && o2 == 0 {
            let arr = if q == 1 {
                VectorArrangement::V4S
            } else {
                VectorArrangement::V2S
            };
            let f = f32::from_bits(vfp_expand_imm(imm8, 32) as u32);
            out.set(Mnemonic::Fmov);
            out.push_operand(vreg(rd, arr));
            out.push_operand(Operand::FpImm(f));
            return;
        }
        if op == 0 && o2 == 1 {
                        let arr = if q == 1 {
                VectorArrangement::V8H
            } else {
                VectorArrangement::V4H
            };
            let f =
                crate::decode::simd_fp::scalar_fp::f16_bits_to_f32(vfp_expand_imm(imm8, 16) as u16);
            out.set(Mnemonic::Fmov);
            out.push_operand(vreg(rd, arr));
            out.push_operand(Operand::FpImm(f));
            return;
        }
        if op == 1 && o2 == 0 {
            if q == 0 { return; }
            let f = f64::from_bits(vfp_expand_imm(imm8, 64)) as f32;
            out.set(Mnemonic::Fmov);
            out.push_operand(vreg(rd, VectorArrangement::V2D));
            out.push_operand(Operand::FpImm(f));
            return;
        }
        return;
    }
    if o2 != 0 { return; }
    if cmode_hi == 0b110 {
        let amt: u8 = if cmode0 == 0 { 8 } else { 16 };
        let arr = if q == 1 {
            VectorArrangement::V4S
        } else {
            VectorArrangement::V2S
        };
        let code = if op == 1 {
            Mnemonic::Mvni
        } else {
            Mnemonic::Movi
        };
        out.set(code);
        out.push_operand(vreg(rd, arr));
        out.push_operand(Operand::ImmShiftedMsl { imm: imm8 as u16, msl: amt, });
        return;
    }
    if (cmode >> 2) == 0b10 {
        let amt: u8 = if bit(cmode, 1) == 0 { 0 } else { 8 };
        let arr = if q == 1 {
            VectorArrangement::V8H
        } else {
            VectorArrangement::V4H
        };
        emit_movi_or_logical(cmode0, op, arr, rd, imm8, amt, out);
        return;
    }
    if bit(cmode, 3) == 0 {
        let amt: u8 = (((cmode >> 1) & 0b11) * 8) as u8;
        let arr = if q == 1 {
            VectorArrangement::V4S
        } else {
            VectorArrangement::V2S
        };
        emit_movi_or_logical(cmode0, op, arr, rd, imm8, amt, out);
    }
}
#[inline] #[allow(clippy::too_many_arguments)]
fn emit_movi_or_logical(
    cmode0: u32,
    op: u32,
    arr: VectorArrangement,
    rd: u32,
    imm8: u32,
    amt: u8,
    out: &mut Instruction,
) {
    let code = if cmode0 == 0 {
        if op == 1 {
            Mnemonic::Mvni
        } else {
            Mnemonic::Movi
        }
    } else if op == 1 {
        Mnemonic::Bic
    } else {
        Mnemonic::Orr
    };
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(Operand::ImmShiftedMove { imm: imm8 as u16, lsl: amt, });
}
#[inline] fn decode_shift_by_immediate(word: u32, out: &mut Instruction) {
    if bit(word, 28) == 1 {
        decode_shift_scalar(word, out);
    } else {
        decode_shift_vector(word, out);
    }
}
#[inline] fn left_shift_size(immh: u32, immb: u32) -> Option<(u32, u32)> {
    let val = (immh << 3) | immb; // 7-bit immh:immb
    let esize = match immh {
        0b0001 => 8,
        0b0010..=0b0011 => 16,
        0b0100..=0b0111 => 32,
        0b1000..=0b1111 => 64,
        _ => return None,
    };
    Some((esize, val - esize))
}
#[inline] fn right_shift_size(immh: u32, immb: u32) -> Option<(u32, u32)> {
    let val = (immh << 3) | immb;
    let esize = match immh {
        0b0001 => 8,
        0b0010..=0b0011 => 16,
        0b0100..=0b0111 => 32,
        0b1000..=0b1111 => 64,
        _ => return None,
    };
    Some((esize, 2 * esize - val))
}
#[inline] fn narrow_shift_size(immh: u32, immb: u32) -> Option<(u32, u32)> {
    if immh == 0 || bit(immh, 3) == 1 { return None; }
    let val = (immh << 3) | immb;
    let esize = match immh {
        0b0001 => 8,
        0b0010..=0b0011 => 16,
        0b0100..=0b0111 => 32,
        _ => return None,
    };
    Some((esize, 2 * esize - val))
}
#[inline] fn decode_shift_vector(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let u = bit(word, 29);
    let immh = bits(word, 19, 4);
    let immb = bits(word, 16, 3);
    let opcode = bits(word, 11, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match opcode {
        0b00000 => right_shift(
            if u == 0 { Mnemonic::Sshr } else { Mnemonic::Ushr },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b00010 => right_shift(
            if u == 0 { Mnemonic::Ssra } else { Mnemonic::Usra },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b00100 => right_shift(
            if u == 0 {
                Mnemonic::Srshr
            } else {
                Mnemonic::Urshr
            },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b00110 => right_shift(
            if u == 0 {
                Mnemonic::Srsra
            } else {
                Mnemonic::Ursra
            },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b01000 if u == 1 => right_shift(Mnemonic::Sri, q, immh, immb, rn, rd, out),
        0b01010 => left_shift(
            if u == 0 { Mnemonic::Shl } else { Mnemonic::Sli },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b01100 if u == 1 => left_shift(Mnemonic::Sqshlu, q, immh, immb, rn, rd, out),
        0b01110 => left_shift(
            if u == 0 {
                Mnemonic::Sqshl
            } else {
                Mnemonic::Uqshl
            },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b10000..=0b10011 => decode_narrow(q, u, opcode, immh, immb, rn, rd, out),
        0b10100 => decode_shll(q, u, immh, immb, rn, rd, out),
        0b11100 => fixed_cvt(
            if u == 0 {
                Mnemonic::Scvtf
            } else {
                Mnemonic::Ucvtf
            },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b11111 => fixed_cvt(
            if u == 0 {
                Mnemonic::Fcvtzs
            } else {
                Mnemonic::Fcvtzu
            },
            q,
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        _ => {}
    }
}
#[inline] fn right_shift(code: Mnemonic, q: u32, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match right_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    let arr = match shift_arr(esize, q) {
        Some(a) => a,
        None => return,
    };
    out.set(code);
    push_shift3(out, rd, rn, arr, shift);
}
#[inline] fn left_shift(code: Mnemonic, q: u32, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match left_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    let arr = match shift_arr(esize, q) {
        Some(a) => a,
        None => return,
    };
    out.set(code);
    push_shift3(out, rd, rn, arr, shift);
}
#[inline] fn shift_arr(esize: u32, q: u32) -> Option<VectorArrangement> {
    Some(match (esize, q) {
        (8, 0) => VectorArrangement::V8B,
        (8, _) => VectorArrangement::V16B,
        (16, 0) => VectorArrangement::V4H,
        (16, _) => VectorArrangement::V8H,
        (32, 0) => VectorArrangement::V2S,
        (32, _) => VectorArrangement::V4S,
        (64, 0) => return None,
        (64, _) => VectorArrangement::V2D,
        _ => return None,
    })
}
#[inline] fn push_shift3(out: &mut Instruction, rd: u32, rn: u32, arr: VectorArrangement, shift: u32) {
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_narrow(
    q: u32,
    u: u32,
    opcode: u32,
    immh: u32,
    immb: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let (dst_esize, shift) = match narrow_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    let (dst_arr, src_arr) = match narrow_arrs(dst_esize, q) {
        Some(v) => v,
        None => return,
    };
    let upper = q == 1;
    let code = match (u, opcode, upper) {
        (0, 0b10000, false) => Mnemonic::Shrn,
        (0, 0b10000, true) => Mnemonic::Shrn2,
        (0, 0b10001, false) => Mnemonic::Rshrn,
        (0, 0b10001, true) => Mnemonic::Rshrn2,
        (0, 0b10010, false) => Mnemonic::Sqshrn,
        (0, 0b10010, true) => Mnemonic::Sqshrn2,
        (0, 0b10011, false) => Mnemonic::Sqrshrn,
        (0, 0b10011, true) => Mnemonic::Sqrshrn2,
        (1, 0b10000, false) => Mnemonic::Sqshrun,
        (1, 0b10000, true) => Mnemonic::Sqshrun2,
        (1, 0b10001, false) => Mnemonic::Sqrshrun,
        (1, 0b10001, true) => Mnemonic::Sqrshrun2,
        (1, 0b10010, false) => Mnemonic::Uqshrn,
        (1, 0b10010, true) => Mnemonic::Uqshrn2,
        (1, 0b10011, false) => Mnemonic::Uqrshrn,
        (1, 0b10011, true) => Mnemonic::Uqrshrn2,
        _ => return,
    };
    out.set(code);
    out.push_operand(vreg(rd, dst_arr));
    out.push_operand(vreg(rn, src_arr));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] fn narrow_arrs(dst_esize: u32, q: u32) -> Option<(VectorArrangement, VectorArrangement)> {
    Some(match dst_esize {
        8 => (
            if q == 1 {
                VectorArrangement::V16B
            } else {
                VectorArrangement::V8B
            },
            VectorArrangement::V8H,
        ),
        16 => (
            if q == 1 {
                VectorArrangement::V8H
            } else {
                VectorArrangement::V4H
            },
            VectorArrangement::V4S,
        ),
        32 => (
            if q == 1 {
                VectorArrangement::V4S
            } else {
                VectorArrangement::V2S
            },
            VectorArrangement::V2D,
        ),
        _ => return None,
    })
}
#[inline] fn decode_shll(q: u32, u: u32, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (src_esize, shift) = match left_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    if src_esize == 64 {
        return; // no long form past 32->64.
    }
    let (dst_arr, src_arr) = match long_arrs(src_esize, q) {
        Some(v) => v,
        None => return,
    };
    let upper = q == 1;
    if shift == 0 {
        let code = match (u, upper) {
            (0, false) => Mnemonic::Sxtl,
            (0, true) => Mnemonic::Sxtl2,
            (1, false) => Mnemonic::Uxtl,
            (_, _) => Mnemonic::Uxtl2,
        };
        out.set(code);
        out.push_operand(vreg(rd, dst_arr));
        out.push_operand(vreg(rn, src_arr));
        return;
    }
    let code = match (u, upper) {
        (0, false) => Mnemonic::Sshll,
        (0, true) => Mnemonic::Sshll2,
        (1, false) => Mnemonic::Ushll,
        (_, _) => Mnemonic::Ushll2,
    };
    out.set(code);
    out.push_operand(vreg(rd, dst_arr));
    out.push_operand(vreg(rn, src_arr));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] fn long_arrs(src_esize: u32, q: u32) -> Option<(VectorArrangement, VectorArrangement)> {
    Some(match src_esize {
        8 => (
            VectorArrangement::V8H,
            if q == 1 {
                VectorArrangement::V16B
            } else {
                VectorArrangement::V8B
            },
        ),
        16 => (
            VectorArrangement::V4S,
            if q == 1 {
                VectorArrangement::V8H
            } else {
                VectorArrangement::V4H
            },
        ),
        32 => (
            VectorArrangement::V2D,
            if q == 1 {
                VectorArrangement::V4S
            } else {
                VectorArrangement::V2S
            },
        ),
        _ => return None,
    })
}
#[inline] fn fixed_cvt(code: Mnemonic, q: u32, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match right_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    if esize == 8 { return; }
    let arr = match shift_arr(esize, q) {
        Some(a) => a,
        None => return,
    };
    out.set(code);
    push_shift3(out, rd, rn, arr, shift);
}
#[inline] fn decode_shift_scalar(word: u32, out: &mut Instruction) {
    let u = bit(word, 29);
    let immh = bits(word, 19, 4);
    let immb = bits(word, 16, 3);
    let opcode = bits(word, 11, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match opcode {
        0b00000 | 0b00010 | 0b00100 | 0b00110 | 0b01000 => {
            let (esize, shift) = match right_shift_size(immh, immb) {
                Some(v) => v,
                None => return,
            };
            if esize != 64 { return; }
            let code = match (u, opcode) {
                (0, 0b00000) => Mnemonic::Sshr,
                (1, 0b00000) => Mnemonic::Ushr,
                (0, 0b00010) => Mnemonic::Ssra,
                (1, 0b00010) => Mnemonic::Usra,
                (0, 0b00100) => Mnemonic::Srshr,
                (1, 0b00100) => Mnemonic::Urshr,
                (0, 0b00110) => Mnemonic::Srsra,
                (1, 0b00110) => Mnemonic::Ursra,
                (1, 0b01000) => Mnemonic::Sri,
                _ => return,
            };
            out.set(code);
            out.push_operand(scalar_reg(rd, esize));
            out.push_operand(scalar_reg(rn, esize));
            out.push_operand(Operand::ImmUnsigned(shift as u64));
        }
        0b01010 => scalar_left(
            if u == 0 {
                Mnemonic::Shl
            } else {
                Mnemonic::Sli
            },
            immh,
            immb,
            rn,
            rd,
            out,
        ),
        0b01100 if u == 1 => scalar_left_any(Mnemonic::Sqshlu, immh, immb, rn, rd, out),
        0b01110 => {
            let code = if u == 0 {
                Mnemonic::Sqshl
            } else {
                Mnemonic::Uqshl
            };
            scalar_left_any(code, immh, immb, rn, rd, out);
        }
        0b10000..=0b10011 => scalar_narrow(u, opcode, immh, immb, rn, rd, out),
        0b11100 => {
            let code = if u == 0 {
                Mnemonic::Scvtf
            } else {
                Mnemonic::Ucvtf
            };
            scalar_fixed_cvt(code, immh, immb, rn, rd, out);
        }
        0b11111 => {
            let code = if u == 0 {
                Mnemonic::Fcvtzs
            } else {
                Mnemonic::Fcvtzu
            };
            scalar_fixed_cvt(code, immh, immb, rn, rd, out);
        }
        _ => {}
    }
}
#[inline] fn scalar_left(code: Mnemonic, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match left_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    if esize != 64 { return; }
    out.set(code);
    out.push_operand(scalar_reg(rd, esize));
    out.push_operand(scalar_reg(rn, esize));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] fn scalar_left_any(code: Mnemonic, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match left_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    out.set(code);
    out.push_operand(scalar_reg(rd, esize));
    out.push_operand(scalar_reg(rn, esize));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn scalar_narrow(
    u: u32,
    opcode: u32,
    immh: u32,
    immb: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let (dst_esize, shift) = match narrow_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    let src_esize = dst_esize * 2;
    let code = match (u, opcode) {
        (0, 0b10010) => Mnemonic::Sqshrn,
        (0, 0b10011) => Mnemonic::Sqrshrn,
        (1, 0b10000) => Mnemonic::Sqshrun,
        (1, 0b10001) => Mnemonic::Sqrshrun,
        (1, 0b10010) => Mnemonic::Uqshrn,
        (1, 0b10011) => Mnemonic::Uqrshrn,
        _ => return,
    };
    out.set(code);
    out.push_operand(scalar_reg(rd, dst_esize));
    out.push_operand(scalar_reg(rn, src_esize));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
#[inline] fn scalar_fixed_cvt(code: Mnemonic, immh: u32, immb: u32, rn: u32, rd: u32, out: &mut Instruction) {
    let (esize, shift) = match right_shift_size(immh, immb) {
        Some(v) => v,
        None => return,
    };
    if esize == 8 { return; }
    out.set(code);
    out.push_operand(scalar_reg(rd, esize));
    out.push_operand(scalar_reg(rn, esize));
    out.push_operand(Operand::ImmUnsigned(shift as u64));
}
