use crate::decode::bits::{bit, bits, bits64, decode_bit_masks, sign_extend};
use crate::enums::{ExtendType, VectorArrangement as VA};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, PredQual, SveMemMode};
use crate::register::{gp_register, RegWidth, Register};
const Z: [Register; 32] = crate::register::BANK_Z;
const P: [Register; 16] = crate::register::BANK_P;
const BR: [Register; 32] = crate::register::BANK_B;
const HR: [Register; 32] = crate::register::BANK_H;
const SR: [Register; 32] = crate::register::BANK_S;
const DR: [Register; 32] = crate::register::BANK_D;
#[inline] fn arr(size: u32) -> VA {
    match size & 3 {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        _ => VA::Sd,
    }
}
#[inline] fn zreg(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn zreg_idx(n: u32, a: VA, lane: u8) -> Operand {
    Operand::Reg {
        reg: Z[(n & 0x1f) as usize],
        arr: Some(a),
        lane: Some(lane),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn preg_q(n: u32, q: PredQual) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: Some(q), }
}
#[inline] fn preg(n: u32) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn preg_sz(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn gpr(n: u32, w: RegWidth) -> Operand {
    Operand::Reg { reg: gp_register(false, w, n as u8), arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn gpr_sp(n: u32, w: RegWidth) -> Operand {
    Operand::Reg { reg: gp_register(true, w, n as u8), arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn scalar_fp(n: u32, size: u32) -> Operand {
    let n = (n & 0x1f) as usize;
    let reg = match size & 3 {
        0 => BR[n],
        1 => HR[n],
        2 => SR[n],
        _ => DR[n],
    };
    Operand::Reg { reg, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn pred_binary(out: &mut Instruction, zdn: u32, pg: u32, zm: u32, a: VA) {
    out.push_operand(zreg(zdn, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn push_pattern_mul(out: &mut Instruction, pattern: u32, imm1: u32) {
    let print_mul = imm1 != 1;
    let print_pattern = print_mul || pattern != 0x1f;
    if print_pattern { out.push_operand(Operand::SvePattern((pattern & 0x1f) as u8)); }
    if print_mul { out.push_operand(Operand::SveMul(imm1 as u8)); }
}
#[inline] fn arr_hsd(size: u32) -> VA {
    match size & 3 {
        1 => VA::Sh,
        2 => VA::Ss,
        _ => VA::Sd,
    }
}
#[inline] fn sve_bitmask(imm13: u32) -> Option<u64> {
    let imm_n = bit(imm13, 12);
    let immr = bits(imm13, 6, 6);
    let imms = bits(imm13, 0, 6);
    decode_bit_masks(imm_n, imms, immr, true, 64).map(|m| m.wmask)
}
#[inline] fn sve_move_mask_preferred(imm: u64) -> bool {
    let f = |hi: u32, lo: u32| -> u64 { bits64(imm, lo, hi - lo + 1) };
    let is_zero = |hi: u32, lo: u32| f(hi, lo) == 0;
    let is_ones = |hi: u32, lo: u32| {
        let w = hi - lo + 1;
        f(hi, lo) == (u64::MAX >> (64 - w))
    };
    if (imm & 0xff) != 0 {
        if imm == (imm & 0xff).wrapping_mul(0x0101_0101_0101_0101) { return false; }
        if is_zero(63, 8) || is_ones(63, 8) { return false; }
        if f(63, 32) == f(31, 0) && (is_zero(31, 8) || is_ones(31, 8)) { return false; }
        if f(63, 48) == f(31, 16) && f(63, 48) == f(47, 32) && (is_zero(15, 8) || is_ones(15, 8)) { return false; }
    } else {
        if is_zero(63, 16) || is_ones(63, 16) { return false; }
        if f(63, 32) == f(31, 0) && (is_zero(31, 16) || is_ones(31, 16)) { return false; }
        if f(63, 48) == f(31, 16) && f(63, 48) == f(47, 32) { return false; }
    }
    true
}
#[inline] fn tsz_size(tsz: u32) -> Option<u32> {
    if tsz == 0 {
        None
    } else {
        Some(31 - (tsz & 0xf).leading_zeros())
    }
}
#[inline] fn right_shift_amount(tsz: u32, imm3: u32) -> Option<(VA, u32)> {
    let idx = tsz_size(tsz)?;
    let esize = 8u32 << idx;
    let val = (tsz << 3) | (imm3 & 7);
    Some((arr(idx), 2 * esize - val))
}
#[inline] fn left_shift_amount(tsz: u32, imm3: u32) -> Option<(VA, u32)> {
    let idx = tsz_size(tsz)?;
    let esize = 8u32 << idx;
    let val = (tsz << 3) | (imm3 & 7);
    Some((arr(idx), val - esize))
}
#[inline] fn decode_05(word: u32, out: &mut Instruction) {
    if bits(word, 19, 3) == 0 {
        if bit(word, 18) == 0 {
            decode_logical_imm(word, out);
        }
        return;
    }
    if bits(word, 20, 2) == 0b01 && bit(word, 15) == 0 {
        decode_cpy_imm(word, out);
        return;
    }
    let sel = bits(word, 13, 3); // word<15:13>
    let opc2016 = bits(word, 16, 5);
    let size = bits(word, 22, 2);
    let zd = bits(word, 0, 5);
    match sel {
        0b001 => {
            if opc2016 == 0b00000 && bits(word, 10, 6) == 0b001110 {
                let w = if size == 3 {
                    RegWidth::X64
                } else {
                    RegWidth::W32
                };
                out.set(Mnemonic::Mov);
                out.set_alias(Mnemonic::Mov);
                out.push_operand(zreg(zd, arr(size)));
                out.push_operand(gpr_sp(bits(word, 5, 5), w));
            } else if opc2016 == 0b00100 && bits(word, 10, 6) == 0b001110 {
                let w = if size == 3 {
                    RegWidth::X64
                } else {
                    RegWidth::W32
                };
                out.set(Mnemonic::Insr);
                out.push_operand(zreg(zd, arr(size)));
                out.push_operand(gpr(bits(word, 5, 5), w));
            } else if opc2016 == 0b10100 && bits(word, 10, 6) == 0b001110 {
                out.set(Mnemonic::Insr);
                out.push_operand(zreg(zd, arr(size)));
                out.push_operand(scalar_fp(bits(word, 5, 5), size));
            } else if bit(word, 21) == 1 && bits(word, 10, 3) == 0b000 {
                decode_dup_indexed(word, out);
            } else if bit(word, 21) == 1 && bits(word, 10, 3) == 0b001 {
                match size {
                    0b00 => decode_dupq(word, out),
                    0b01 => decode_extq(word, out),
                    _ => {}
                }
            } else if bit(word, 21) == 1
                && bits(word, 10, 3) == 0b110
                && bit(word, 20) == 0
                && bit(word, 19) == 1
            {
                decode_pmov(word, out);
            }
        }
        0b101 if opc2016 == 0b01000 && bit(word, 21) == 1 => {
            let w = if size == 3 {
                RegWidth::X64
            } else {
                RegWidth::W32
            };
            out.set(Mnemonic::Cpy);
            out.set_alias(Mnemonic::Mov);
            out.push_operand(zreg(zd, arr(size)));
            out.push_operand(preg_q(bits(word, 10, 3), PredQual::Merging));
            out.push_operand(gpr_sp(bits(word, 5, 5), w));
        }
        0b100 => {
            let pg = bits(word, 10, 3);
            let zn = bits(word, 5, 5);
            match opc2016 {
                0b00000 => {
                    out.set(Mnemonic::Cpy);
                    out.set_alias(Mnemonic::Mov);
                    out.push_operand(zreg(zd, arr(size)));
                    out.push_operand(preg_q(pg, PredQual::Merging));
                    out.push_operand(scalar_fp(zn, size));
                }
                0b00111 => {
                    out.set(Mnemonic::Rbit);
                    out.push_operand(zreg(zd, arr(size)));
                    out.push_operand(preg_q(pg, PredQual::Merging));
                    out.push_operand(zreg(zn, arr(size)));
                }
                0b10001 if bit(word, 21) == 1 => {
                    out.set(Mnemonic::Expand);
                    out.push_operand(zreg(zd, arr(size)));
                    out.push_operand(preg(pg));
                    out.push_operand(zreg(zn, arr(size)));
                }
                _ => {}
            }
        }
        0b101 if bit(word, 21) == 1 && (0b00100..=0b00111).contains(&opc2016) => {
            let pg = bits(word, 10, 3);
            let zn = bits(word, 5, 5);
            let a = arr(size);
            let (code, mnem, min_size) = match opc2016 {
                0b00100 => (Mnemonic::Revb, Mnemonic::Revb, 1),
                0b00101 => (Mnemonic::Revb, Mnemonic::Revh, 2),
                0b00110 => (Mnemonic::Revb, Mnemonic::Revw, 3),
                _ => (Mnemonic::Rbit, Mnemonic::Rbit, 0),
            };
            if size < min_size { return; }
            out.set(code);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, a));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(zreg(zn, a));
        }
        0b110 | 0b111 if bit(word, 21) == 1 => {
            let zm = bits(word, 16, 5);
            let pg = bits(word, 10, 4);
            let zn = bits(word, 5, 5);
            let a = arr(size);
            if zm == zd {
                out.set(Mnemonic::Sel);
                out.set_alias(Mnemonic::Mov);
                out.push_operand(zreg(zd, a));
                out.push_operand(preg_q(pg, PredQual::Merging));
                out.push_operand(zreg(zn, a));
            } else {
                out.set(Mnemonic::Sel);
                out.push_operand(zreg(zd, a));
                out.push_operand(preg(pg));
                out.push_operand(zreg(zn, a));
                out.push_operand(zreg(zm, a));
            }
        }
        _ => {}
    }
}
#[inline] fn decode_cpy_imm(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let pg = bits(word, 16, 4);
    let merging = bit(word, 14) == 1;
    let sh = bit(word, 13);
    let imm8 = bits(word, 5, 8);
    let zd = bits(word, 0, 5);
    if size == 0b00 && sh == 1 { return; }
    out.set(if merging {
        Mnemonic::Cpy
    } else {
        Mnemonic::Cpy
    });
    out.set_alias(Mnemonic::Mov);
    out.push_operand(zreg(zd, arr(size)));
    out.push_operand(preg_q(
        pg,
        if merging {
            PredQual::Merging
        } else {
            PredQual::Zeroing
        },
    ));
    push_dup_imm(out, imm8, sh);
}
#[inline] fn decode_logical_imm(word: u32, out: &mut Instruction) {
    let opc = bits(word, 22, 2);
    let imm13 = bits(word, 5, 13);
    let zdn = bits(word, 0, 5);
    let Some(val) = sve_bitmask(imm13) else { return; };
    let a = imm_arrangement(val);
    match opc {
        0b00 => {
            out.set(Mnemonic::Orr);
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            out.push_operand(Operand::ImmUnsigned(element_value(val, a)));
        }
        0b01 => {
            out.set(Mnemonic::Eor);
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            out.push_operand(Operand::ImmUnsigned(element_value(val, a)));
        }
        0b10 => {
            out.set(Mnemonic::And);
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            out.push_operand(Operand::ImmUnsigned(element_value(val, a)));
        }
        _ => {
            out.set(Mnemonic::Dupm);
            out.set_alias(if sve_move_mask_preferred(val) {
                Mnemonic::Mov
            } else {
                Mnemonic::Dupm
            });
            out.push_operand(zreg(zd_of(word), a));
            out.push_operand(Operand::ImmUnsigned(element_value(val, a)));
        }
    }
}
#[inline] fn zd_of(word: u32) -> u32 {
    bits(word, 0, 5)
}
#[inline] fn imm_arrangement(val: u64) -> VA {
    let b = val & 0xff;
    if b * 0x0101_0101_0101_0101 == val { return VA::Sb; }
    let h = val & 0xffff;
    if h * 0x0001_0001_0001_0001 == val { return VA::Sh; }
    let s = val & 0xffff_ffff;
    if s * 0x0000_0001_0000_0001 == val { return VA::Ss; }
    VA::Sd
}
#[inline] fn element_value(val: u64, a: VA) -> u64 {
    match a {
        VA::Sb => val & 0xff,
        VA::Sh => val & 0xffff,
        VA::Ss => val & 0xffff_ffff,
        _ => val,
    }
}
#[inline] fn decode_dup_indexed(word: u32, out: &mut Instruction) {
    let tsz = (bits(word, 22, 2) << 5) | bits(word, 16, 5); // 7-bit imm2:tsz
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let (a, esize, idx) = match tsz & 0x7f {
        t if t & 0b1 != 0 => (VA::Sb, 0u32, t >> 1),
        t if t & 0b10 != 0 => (VA::Sh, 1, t >> 2),
        t if t & 0b100 != 0 => (VA::Ss, 2, t >> 3),
        t if t & 0b1000 != 0 => (VA::Sd, 3, t >> 4),
        t if t & 0b1_0000 != 0 => (VA::Sq, 4, t >> 5),
        _ => return,
    };
    out.set(Mnemonic::Mov);
    out.set_alias(Mnemonic::Mov);
    out.push_operand(zreg(zd, a));
    if idx == 0 { out.push_operand(scalar_fp_q(zn, esize)); } else { out.push_operand(zreg_idx(zn, a, idx as u8)); }
}
#[inline] fn decode_dupq(word: u32, out: &mut Instruction) {
    let tsz = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let (a, idx) = match tsz {
        t if t & 0b1 != 0 => (VA::Sb, t >> 1),
        t if t & 0b10 != 0 => (VA::Sh, t >> 2),
        t if t & 0b100 != 0 => (VA::Ss, t >> 3),
        t if t & 0b1000 != 0 => (VA::Sd, t >> 4),
        _ => return,
    };
    out.set(Mnemonic::Dupq);
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg_idx(zn, a, idx as u8));
}
#[inline] fn decode_extq(word: u32, out: &mut Instruction) {
    let imm = bits(word, 16, 5);
    if imm > 15 {
        return; // <20>=1 is unallocated.
    }
    let zm = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    out.set(Mnemonic::Extq);
    out.push_operand(zreg(zd, VA::Sb));
    out.push_operand(zreg(zd, VA::Sb));
    out.push_operand(zreg(zm, VA::Sb));
    out.push_operand(Operand::ImmUnsigned(imm as u64));
}
#[inline] fn decode_pmov(word: u32, out: &mut Instruction) {
    let t = (bit(word, 23) << 3) | (bit(word, 22) << 2) | (bit(word, 18) << 1) | bit(word, 17);
    let (a, pos) = match t {
        t if t & 0b1000 != 0 => (VA::Sd, 3),
        t if t & 0b100 != 0 => (VA::Ss, 2),
        t if t & 0b10 != 0 => (VA::Sh, 1),
        t if t & 0b1 != 0 => (VA::Sb, 0),
        _ => return,
    };
    let idx = (t & ((1 << pos) - 1)) as u8;
    if bit(word, 16) == 1 && bit(word, 9) == 1 { return; }
    if bit(word, 16) == 0 && bit(word, 4) == 1 { return; }
    let n5 = bits(word, 5, 5);
    let d5 = bits(word, 0, 5);
    out.set(Mnemonic::Pmov);
    let zoperand = |reg: u32| {
        if pos == 0 {
            plain_z(reg)
        } else {
            plain_z_idx(reg, idx)
        }
    };
    if bit(word, 16) == 0 {
        out.push_operand(preg_sz(d5, a));
        out.push_operand(zoperand(n5));
    } else {
        out.push_operand(zoperand(d5));
        out.push_operand(preg_sz(n5, a));
    }
}
#[inline] fn scalar_fp_q(n: u32, esize: u32) -> Operand {
    if esize >= 4 {
        const QR: [Register; 32] = crate::register::BANK_Q;
        Operand::Reg { reg: QR[(n & 0x1f) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
    } else {
        scalar_fp(n, esize)
    }
}
#[inline] fn decode_arith_zzz(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let a = arr(size);
    if matches!(bits(word, 10, 3), 0b010 | 0b011) {
        if size != 0b11 { return; }
        out.set(if bit(word, 10) == 0 {
            Mnemonic::Addpt
        } else {
            Mnemonic::Subpt
        });
        out.push_operand(zreg(zd, a));
        out.push_operand(zreg(zn, a));
        out.push_operand(zreg(zm, a));
        return;
    }
    let code = match bits(word, 10, 3) {
        0b000 => Mnemonic::Add,
        0b001 => Mnemonic::Sub,
        0b100 => Mnemonic::Sqadd,
        0b101 => Mnemonic::Uqadd,
        0b110 => Mnemonic::Sqsub,
        0b111 => Mnemonic::Uqsub,
        _ => return,
    };
    out.set(code);
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_logical_zzz(word: u32, out: &mut Instruction) {
    match bits(word, 10, 3) {
        0b100 => {} // fall through to the plain-logical decode below.
        0b101 => {
            decode_sve2_xar(word, out);
            return;
        }
        0b110 | 0b111 => {
            decode_sve2_bitwise_ternary(word, out);
            return;
        }
        _ => return,
    }
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let a = VA::Sd; // all four are `.d`-typed.
    match bits(word, 22, 2) {
        0b00 => {
            out.set(Mnemonic::And);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
        0b01 => {
            if zn == zm {
                out.set(Mnemonic::Mov);
                out.set_alias(Mnemonic::Mov);
                out.push_operand(zreg(zd, a));
                out.push_operand(zreg(zn, a));
            } else {
                out.set(Mnemonic::Orr);
                out.push_operand(zreg(zd, a));
                out.push_operand(zreg(zn, a));
                out.push_operand(zreg(zm, a));
            }
        }
        0b10 => {
            out.set(Mnemonic::Eor);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
        _ => {
            out.set(Mnemonic::Bic);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
    }
}
#[inline] fn decode_sve2_bitwise_ternary(word: u32, out: &mut Instruction) {
    let opc = bits(word, 22, 2);
    let o2 = bit(word, 10);
    let zm = bits(word, 16, 5);
    let zk = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let (code, mnem) = match (opc, o2) {
        (0b00, 0) => (Mnemonic::Eor3, Mnemonic::Eor3),
        (0b01, 0) => (Mnemonic::Bcax, Mnemonic::Bcax),
        (0b00, 1) => (Mnemonic::Bsl, Mnemonic::Bsl),
        (0b01, 1) => (Mnemonic::Bsl1n, Mnemonic::Bsl1n),
        (0b10, 1) => (Mnemonic::Bsl2n, Mnemonic::Bsl2n),
        (0b11, 1) => (Mnemonic::Nbsl, Mnemonic::Nbsl),
        _ => return,
    };
    let a = VA::Sd;
    out.set(code);
    out.set_alias(mnem);
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zm, a));
    out.push_operand(zreg(zk, a));
}
#[inline] fn decode_sve2_xar(word: u32, out: &mut Instruction) {
    let tsz = (bits(word, 22, 2) << 2) | bits(word, 19, 2);
    let imm3 = bits(word, 16, 3);
    let Some((a, amount)) = right_shift_amount(tsz, imm3) else { return; };
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    out.set(Mnemonic::Xar);
    out.set_alias(Mnemonic::Xar);
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zm, a));
    out.push_operand(Operand::ImmUnsigned(amount as u64));
}
#[inline] fn decode_mul_zzz(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let a = arr(size);
    let (code, mnem) = match bits(word, 10, 3) {
        0b000 => (Mnemonic::Mul, None),
        0b001 => (Mnemonic::Pmul, None),
        0b010 => (Mnemonic::Smulh, None),
        0b011 => (Mnemonic::Umulh, None),
        0b100 => (Mnemonic::Mul, Some(Mnemonic::Sqdmulh)),
        0b101 => (Mnemonic::Mul, Some(Mnemonic::Sqrdmulh)),
        0b110 | 0b111 => {
                        out.set(if bit(word, 10) == 0 {
                Mnemonic::Addqp
            } else {
                Mnemonic::Addsubp
            });
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
            return;
        }
        _ => return,
    };
    if matches!(code, Mnemonic::Pmul) && size != 0 { return; }
    out.set(code);
    if let Some(m) = mnem { out.set_alias(m); }
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_index_addvl(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let w = if size == 3 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    match bits(word, 10, 3) {
        0b000 => {
            out.set(Mnemonic::Index);
            out.push_operand(zreg(bits(word, 0, 5), a));
            out.push_operand(Operand::ImmSignedDec(sign_extend(
                bits(word, 5, 5) as u64,
                5,
            )));
            out.push_operand(Operand::ImmSignedDec(sign_extend(
                bits(word, 16, 5) as u64,
                5,
            )));
        }
        0b001 => {
            out.set(Mnemonic::Index);
            out.push_operand(zreg(bits(word, 0, 5), a));
            out.push_operand(gpr(bits(word, 5, 5), w));
            out.push_operand(Operand::ImmSignedDec(sign_extend(
                bits(word, 16, 5) as u64,
                5,
            )));
        }
        0b010 => {
            out.set(Mnemonic::Index);
            out.push_operand(zreg(bits(word, 0, 5), a));
            out.push_operand(Operand::ImmSignedDec(sign_extend(
                bits(word, 5, 5) as u64,
                5,
            )));
            out.push_operand(gpr(bits(word, 16, 5), w));
        }
        0b011 => {
            out.set(Mnemonic::Index);
            out.push_operand(zreg(bits(word, 0, 5), a));
            out.push_operand(gpr(bits(word, 5, 5), w));
            out.push_operand(gpr(bits(word, 16, 5), w));
        }
        0b100 | 0b101 => {
            let rn = bits(word, 16, 5);
            let rd = bits(word, 0, 5);
            let imm6 = sign_extend(bits(word, 5, 6) as u64, 6);
            match bits(word, 22, 2) {
                0b00 => {
                    out.set(Mnemonic::Addvl);
                    out.push_operand(gpr_sp(rd, RegWidth::X64));
                    out.push_operand(gpr_sp(rn, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                0b01 => {
                    out.set(Mnemonic::Addpl);
                    out.push_operand(gpr_sp(rd, RegWidth::X64));
                    out.push_operand(gpr_sp(rn, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                0b10 => {
                    if rn != 0b11111 { return; }
                    out.set(Mnemonic::Rdvl);
                    out.push_operand(gpr(rd, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                _ => {}
            }
        }
        0b110 | 0b111 => {
                        let rn = bits(word, 16, 5);
            let rd = bits(word, 0, 5);
            let imm6 = sign_extend(bits(word, 5, 6) as u64, 6);
            match bits(word, 22, 2) {
                0b00 => {
                    out.set(Mnemonic::Addsvl);
                    out.push_operand(gpr_sp(rd, RegWidth::X64));
                    out.push_operand(gpr_sp(rn, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                0b01 => {
                    out.set(Mnemonic::Addspl);
                    out.push_operand(gpr_sp(rd, RegWidth::X64));
                    out.push_operand(gpr_sp(rn, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                0b10 => {
                    if rn != 0b11111 { return; }
                    out.set(Mnemonic::Rdsvl);
                    out.push_operand(gpr(rd, RegWidth::X64));
                    out.push_operand(Operand::ImmSignedDec(imm6));
                }
                _ => {}
            }
        }
        _ => {}
    }
}
#[inline] fn decode_shift_unpred(word: u32, out: &mut Instruction) {
    match bits(word, 10, 3) {
        0b000 | 0b001 | 0b011 => {
            let size = bits(word, 22, 2);
            if size == 3 { return; }
            let a = arr(size);
            let zm = bits(word, 16, 5);
            let zn = bits(word, 5, 5);
            let zd = bits(word, 0, 5);
            let code = match bits(word, 10, 3) {
                0b000 => Mnemonic::Asr,
                0b001 => Mnemonic::Lsr,
                _ => Mnemonic::Lsl,
            };
            out.set(code);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, VA::Sd));
        }
        0b100 | 0b101 | 0b111 => {
            let tsz = (bits(word, 22, 2) << 2) | bits(word, 19, 2);
            let imm3 = bits(word, 16, 3);
            let zn = bits(word, 5, 5);
            let zd = bits(word, 0, 5);
            let (code, sh) = match bits(word, 10, 3) {
                0b100 => (Mnemonic::Asr, right_shift_amount(tsz, imm3)),
                0b101 => (Mnemonic::Lsr, right_shift_amount(tsz, imm3)),
                _ => (Mnemonic::Lsl, left_shift_amount(tsz, imm3)),
            };
            let Some((a, amt)) = sh else { return };
            out.set(code);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(Operand::ImmUnsigned(amt as u64));
        }
        _ => {}
    }
}
#[inline] fn decode_adr_movprfx(word: u32, out: &mut Instruction) {
    let op2210 = bits(word, 10, 3);
    if bits(word, 22, 2) == 0b00 && bits(word, 16, 5) == 0b00000 && op2210 == 0b111 {
        out.set(Mnemonic::Movprfx);
        out.push_operand(plain_z(bits(word, 0, 5)));
        out.push_operand(plain_z(bits(word, 5, 5)));
        return;
    }
    if bits(word, 12, 4) == 0b1010 {
        decode_adr_vec(word, out);
    }
}
#[inline] fn decode_adr_vec(word: u32, out: &mut Instruction) {
    let opc = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let msz = bits(word, 10, 2);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let (code, a, ext) = match opc {
        0b00 => (Mnemonic::Adr, VA::Sd, ExtendType::Sxtw),
        0b01 => (Mnemonic::Adr, VA::Sd, ExtendType::Uxtw),
        _ => (
            Mnemonic::Adr,
            if bit(word, 22) == 1 { VA::Sd } else { VA::Ss },
            ExtendType::Uxtx,
        ),
    };
    out.set(code);
    out.push_operand(zreg(zd, a));
    out.push_operand(Operand::SveMem {
        base: Z[(zn & 0x1f) as usize],
        offset: Z[(zm & 0x1f) as usize],
        arr: Some(a),
        extend: ext,
        imm: 0,
        amount: msz as u8,
        mode: SveMemMode::VecVec,
    });
}
#[inline] fn plain_z(n: u32) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn plain_z_idx(n: u32, lane: u8) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: None, lane: Some(lane), shift: None, extend: None, pred: None, }
}
#[inline] fn vreg(n: u32, a: VA) -> Operand {
    Operand::Reg {
        reg: crate::register::v_numbered((n & 0x1f) as u8),
        arr: Some(a),
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn va_neon(size: u32) -> VA {
    match size & 3 {
        0 => VA::V16B,
        1 => VA::V8H,
        2 => VA::V4S,
        _ => VA::V2D,
    }
}
#[inline] fn decode_incdec_vec(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 {
        return; // byte vector INC/DEC does not exist.
    }
    if bit(word, 12) != 0 { return; }
    if bit(word, 20) == 1 && bit(word, 11) != 0 { return; }
    let a = arr_hsd(size);
    let imm4 = bits(word, 16, 4) + 1;
    let pattern = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let nonsat = bit(word, 20) == 1;
    let code = if nonsat {
        let dec = bit(word, 10) == 1;
        match (dec, size) {
            (false, 1) => Mnemonic::Inch, // inch
            (false, 2) => Mnemonic::Inch, // incw
            (false, _) => Mnemonic::Inch, // incd
            (true, _) => Mnemonic::Inch,
        }
    } else {
        Mnemonic::Inch
    };
    out.set(code);
    out.set_alias(incdec_vec_mnemonic(word, size));
    out.push_operand(zreg(zdn, a));
    push_pattern_mul(out, pattern, imm4);
    let _ = code;
}
#[inline] fn incdec_vec_mnemonic(word: u32, size: u32) -> Mnemonic {
    let nonsat = bit(word, 20) == 1;
    if nonsat {
        let dec = bit(word, 10) == 1;
        match (dec, size) {
            (false, 1) => Mnemonic::Inch,
            (false, 2) => Mnemonic::Incw,
            (false, _) => Mnemonic::Incd,
            (true, 1) => Mnemonic::Dech,
            (true, 2) => Mnemonic::Decw,
            (true, _) => Mnemonic::Decd,
        }
    } else {
        let dec = bit(word, 11) == 1;
        let unsigned = bit(word, 10) == 1;
        match (unsigned, dec, size) {
            (false, false, 1) => Mnemonic::Sqinch,
            (false, false, 2) => Mnemonic::Sqincw,
            (false, false, _) => Mnemonic::Sqincd,
            (true, false, 1) => Mnemonic::Uqinch,
            (true, false, 2) => Mnemonic::Uqincw,
            (true, false, _) => Mnemonic::Uqincd,
            (false, true, 1) => Mnemonic::Sqdech,
            (false, true, 2) => Mnemonic::Sqdecw,
            (false, true, _) => Mnemonic::Sqdecd,
            (true, true, 1) => Mnemonic::Uqdech,
            (true, true, 2) => Mnemonic::Uqdecw,
            (true, true, _) => Mnemonic::Uqdecd,
        }
    }
}
#[inline] fn decode_cnt_incdec_scalar(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let imm4 = bits(word, 16, 4) + 1;
    let pattern = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let op = bits(word, 10, 3); // <12:10>
    let b20 = bit(word, 20);
    match op {
        0b000 => {
            if b20 == 0 {
                out.set(Mnemonic::Cntb);
                out.set_alias(cnt_mnemonic(size));
                out.push_operand(gpr(rd, RegWidth::X64));
                push_pattern_mul(out, pattern, imm4);
            } else {
                out.set(Mnemonic::Incb);
                out.set_alias(match size {
                    0 => Mnemonic::Incb,
                    1 => Mnemonic::Inch,
                    2 => Mnemonic::Incw,
                    _ => Mnemonic::Incd,
                });
                out.push_operand(gpr(rd, RegWidth::X64));
                push_pattern_mul(out, pattern, imm4);
            }
        }
        0b001 => {
            if b20 == 1 {
                out.set(Mnemonic::Incb);
                out.set_alias(match size {
                    0 => Mnemonic::Decb,
                    1 => Mnemonic::Dech,
                    2 => Mnemonic::Decw,
                    _ => Mnemonic::Decd,
                });
                out.push_operand(gpr(rd, RegWidth::X64));
                push_pattern_mul(out, pattern, imm4);
            }
        }
        0b100..=0b111 => {
            let unsigned = bit(word, 10) == 1; // U
            let dec = bit(word, 11) == 1; // D
            let mnem = sat_scalar_mnemonic(unsigned, dec, size);
            out.set(
                if matches!(
                    mnem,
                    Mnemonic::Sqincb | Mnemonic::Sqinch | Mnemonic::Sqincw | Mnemonic::Sqincd
                ) {
                    Mnemonic::Sqincb
                } else {
                    Mnemonic::Incb
                },
            );
            out.set_alias(mnem);
            if !unsigned {
                if b20 == 1 { out.push_operand(gpr(rd, RegWidth::X64)); } else {
                    out.push_operand(gpr(rd, RegWidth::X64));
                    out.push_operand(gpr(rd, RegWidth::W32));
                }
            } else {
                if b20 == 1 { out.push_operand(gpr(rd, RegWidth::X64)); } else { out.push_operand(gpr(rd, RegWidth::W32)); }
            }
            push_pattern_mul(out, pattern, imm4);
        }
        _ => {}
    }
}
#[inline] fn cnt_mnemonic(size: u32) -> Mnemonic {
    match size {
        0 => Mnemonic::Cntb,
        1 => Mnemonic::Cnth,
        2 => Mnemonic::Cntw,
        _ => Mnemonic::Cntd,
    }
}
#[inline] fn decode_24(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let pd = bits(word, 0, 4);
    let a = arr(size);
    if bit(word, 21) == 1 {
        let imm = bits(word, 14, 7);
        let b13 = bit(word, 13);
        let ne = bit(word, 4);
        let (code, mnem) = match (b13, ne) {
            (0, 0) => (Mnemonic::Cmpeq, Mnemonic::Cmphs),
            (0, 1) => (Mnemonic::Cmpeq, Mnemonic::Cmphi),
            (1, 0) => (Mnemonic::Cmpeq, Mnemonic::Cmplo),
            _ => (Mnemonic::Cmpeq, Mnemonic::Cmpls),
        };
        out.set(code);
        out.set_alias(mnem);
        out.push_operand(preg_sz(pd, a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        out.push_operand(Operand::ImmUnsigned(imm as u64));
        return;
    }
    let op = bit(word, 15);
    let b14 = bit(word, 14);
    let b13 = bit(word, 13);
    let ne = bit(word, 4);
    let zm = bits(word, 16, 5);
    let (mnem, wide) = match (op, b14, b13, ne) {
        (0, 0, 0, 0) => (Mnemonic::Cmphs, false),
        (0, 0, 0, 1) => (Mnemonic::Cmphi, false),
        (0, 0, 1, 0) => (Mnemonic::Cmpeq, true),
        (0, 0, 1, 1) => (Mnemonic::Cmpne, true),
        (0, 1, 0, 0) => (Mnemonic::Cmpge, true),
        (0, 1, 0, 1) => (Mnemonic::Cmpgt, true),
        (0, 1, 1, 0) => (Mnemonic::Cmplt, true),
        (0, 1, 1, 1) => (Mnemonic::Cmple, true),
        (1, 0, 0, 0) => (Mnemonic::Cmpge, false),
        (1, 0, 0, 1) => (Mnemonic::Cmpgt, false),
        (1, 0, 1, 0) => (Mnemonic::Cmpeq, false),
        (1, 0, 1, 1) => (Mnemonic::Cmpne, false),
        (1, 1, 0, 0) => (Mnemonic::Cmphs, true),
        (1, 1, 0, 1) => (Mnemonic::Cmphi, true),
        (1, 1, 1, 0) => (Mnemonic::Cmplo, true),
        _ => (Mnemonic::Cmpls, true),
    };
    if wide && size == 0b11 { return; }
    out.set(if wide { Mnemonic::Cmpeq } else { Mnemonic::Cmpeq });
    out.set_alias(mnem);
    out.push_operand(preg_sz(pd, a));
    out.push_operand(preg_q(pg, PredQual::Zeroing));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, if wide { VA::Sd } else { a }));
}
#[inline] fn decode_25(word: u32, out: &mut Instruction) {
    let sel = bits(word, 13, 3); // word<15:13>
    if bits(word, 20, 2) == 0b10
        && bits(word, 16, 4) == 0
        && bits(word, 14, 2) == 0b10
        && bit(word, 9) == 0
    {
        decode_cntp(word, out);
        return;
    }
    if bit(word, 21) == 1
        && bits(word, 14, 2) == 0b10
        && bit(word, 9) == 0
        && (bits(word, 16, 5) == 0b00010 || bits(word, 16, 5) == 0b00001)
    {
        let a = arr(bits(word, 22, 2));
        let pg = bits(word, 10, 4);
        let pn = bits(word, 5, 4);
        let rd = bits(word, 0, 5);
        let is_lastp = bits(word, 16, 5) == 0b00010;
        out.set(if is_lastp {
            Mnemonic::Lastp
        } else {
            Mnemonic::Firstp
        });
        out.push_operand(gpr(rd, RegWidth::X64));
        out.push_operand(preg(pg));
        out.push_operand(preg_sz(pn, a));
        return;
    }
    match sel {
        0b000 | 0b001 => {
            if bit(word, 14) == 0 && is_cmp_imm_signed(word) {
                decode_cmp_imm_signed(word, out);
            }
        }
        0b100 => {
            if bit(word, 21) == 0 {
                decode_cmp_imm_signed(word, out);
            } else if bits(word, 16, 5) == 0b00000
                && bits(word, 11, 5) == 0b10000
                && bit(word, 9) == 1
            {
                if true {
                    decode_cntp_count(word, out);
                }
            } else if bits(word, 12, 4) == 0b1000 {
                decode_incdec_pred(word, out);
            }
        }
        0b110 | 0b111 if bit(word, 21) == 1 => {
            decode_int_imm(word, out);
        }
        _ => {}
    }
}
#[inline] fn is_cmp_imm_signed(word: u32) -> bool {
    bit(word, 21) == 0
}
#[inline] fn decode_cmp_imm_signed(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let imm5 = sign_extend(bits(word, 16, 5) as u64, 5);
    let op = bit(word, 15);
    let lt = bit(word, 13);
    let ne = bit(word, 4);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let pd = bits(word, 0, 4);
    let mnem = match (op, lt, ne) {
        (0, 0, 0) => Mnemonic::Cmpge,
        (0, 0, 1) => Mnemonic::Cmpgt,
        (0, 1, 0) => Mnemonic::Cmplt,
        (0, 1, 1) => Mnemonic::Cmple,
        (1, 0, 0) => Mnemonic::Cmpeq,
        (1, 0, 1) => Mnemonic::Cmpne,
        _ => return,
    };
    out.set(Mnemonic::Cmpeq);
    out.set_alias(mnem);
    out.push_operand(preg_sz(pd, a));
    out.push_operand(preg_q(pg, PredQual::Zeroing));
    out.push_operand(zreg(zn, a));
    out.push_operand(Operand::ImmSignedDec(imm5));
}
#[inline] fn decode_int_imm(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let zdn = bits(word, 0, 5);
    let imm8 = bits(word, 5, 8);
    let sh = bit(word, 13);
    match bits(word, 19, 2) {
        0b00 => {
            if size == 0b00 && sh == 1 { return; }
            let code = match bits(word, 16, 3) {
                0b000 => Mnemonic::Add,
                0b001 => Mnemonic::Sub,
                0b011 => Mnemonic::Subr,
                0b100 => Mnemonic::Sqadd,
                0b101 => Mnemonic::Uqadd,
                0b110 => Mnemonic::Sqsub,
                0b111 => Mnemonic::Uqsub,
                _ => return,
            };
            out.set(code);
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            push_imm8_shift(out, imm8, sh);
        }
        0b01 => {
            if sh != 0 { return; }
            let u = bit(word, 16);
            match bits(word, 17, 2) {
                0b00 => out.set(if u == 0 {
                    Mnemonic::Smax
                } else {
                    Mnemonic::Umax
                }),
                0b01 => out.set(if u == 0 {
                    Mnemonic::Smin
                } else {
                    Mnemonic::Umin
                }),
                _ => return,
            }
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            out.push_operand(minmax_imm(imm8, u == 0));
        }
        0b10 => {
            if bits(word, 16, 3) != 0b000 || sh != 0 { return; }
            out.set(Mnemonic::Mul);
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zdn, a));
            out.push_operand(Operand::ImmSignedDec(sign_extend(imm8 as u64, 8)));
        }
        _ => {
            if bit(word, 16) == 1 { return; }
            if bits(word, 17, 2) != 0 { return; }
            if size == 0b00 && sh == 1 { return; }
            out.set(Mnemonic::Mov);
            out.set_alias(Mnemonic::Mov);
            out.push_operand(zreg(zdn, a));
            push_dup_imm(out, imm8, bit(word, 13));
        }
    }
}
#[inline] fn push_dup_imm(out: &mut Instruction, imm8: u32, sh: u32) {
    let v = sign_extend(imm8 as u64, 8);
    if sh == 1 { out.push_operand(Operand::ImmSignedDec(v << 8)); } else { out.push_operand(Operand::ImmSignedDec(v)); }
}
#[inline] fn minmax_imm(imm8: u32, signed: bool) -> Operand {
    if signed {
        Operand::ImmSignedDec(sign_extend(imm8 as u64, 8))
    } else {
        Operand::ImmUnsigned(imm8 as u64)
    }
}
#[inline] fn push_imm8_shift(out: &mut Instruction, imm8: u32, sh: u32) {
    if sh == 1 {
        if imm8 == 0 { out.push_operand(Operand::ImmShiftedMove { imm: 0, lsl: 8 }); } else { out.push_operand(Operand::ImmUnsigned((imm8 << 8) as u64)); }
    } else { out.push_operand(Operand::ImmUnsigned(imm8 as u64)); }
}
#[inline] fn decode_cntp(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let pg = bits(word, 10, 4);
    let pn = bits(word, 5, 4);
    let rd = bits(word, 0, 5);
    out.set(Mnemonic::Cntp);
    out.push_operand(gpr(rd, RegWidth::X64));
    out.push_operand(preg(pg));
    out.push_operand(preg_sz(pn, a));
}
#[inline] fn decode_cntp_count(word: u32, out: &mut Instruction) {
    let a = arr(bits(word, 22, 2));
    let pn = bits(word, 5, 4); // PN<3:0>, with <8>=1 already giving 8..15.
    let rd = bits(word, 0, 5);
    out.set(Mnemonic::Cntp);
    out.push_operand(gpr(rd, RegWidth::X64));
    out.push_operand(Operand::PredCounter { reg: P[(pn & 0xf) as usize], zeroing: false, arr: Some(a), index: None, });
    out.push_operand(Operand::VlMul(if bit(word, 10) == 1 { 4 } else { 2 }));
}
#[inline] fn decode_incdec_pred(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let pm = bits(word, 5, 4);
    let rdn = bits(word, 0, 5);
    let is_vector = bit(word, 11) == 0;
    let opc = bits(word, 16, 3); // word<18:16>
    if bit(word, 20) != 0 || bit(word, 19) != 1 || bit(word, 9) != 0 { return; }
    if (is_vector || opc == 0b100 || opc == 0b101) && bit(word, 10) != 0 { return; }
    if is_vector && size == 0b00 { return; }
    if opc == 0b100 || opc == 0b101 {
        let mnem = if opc == 0b101 {
            Mnemonic::Decp
        } else {
            Mnemonic::Incp
        };
        if is_vector {
            out.set(Mnemonic::Incp);
            out.set_alias(mnem);
            out.push_operand(zreg(rdn, a));
            out.push_operand(preg(pm));
        } else {
            out.set(Mnemonic::Incp);
            out.set_alias(mnem);
            out.push_operand(gpr(rdn, RegWidth::X64));
            out.push_operand(preg_sz(pm, a));
        }
        return;
    }
    let mnem = match opc {
        0b000 => Mnemonic::Sqincp,
        0b001 => Mnemonic::Uqincp,
        0b010 => Mnemonic::Sqdecp,
        0b011 => Mnemonic::Uqdecp,
        _ => return,
    };
    let unsigned = matches!(mnem, Mnemonic::Uqincp | Mnemonic::Uqdecp);
    if is_vector {
        out.set(Mnemonic::Incp);
        out.set_alias(mnem);
        out.push_operand(zreg(rdn, a));
        out.push_operand(preg(pm));
    } else {
        let sf = bit(word, 10);
        out.set(Mnemonic::Sqincp);
        out.set_alias(mnem);
        if !unsigned {
            out.push_operand(gpr(rdn, RegWidth::X64));
            out.push_operand(preg_sz(pm, a));
            if sf == 0 { out.push_operand(gpr(rdn, RegWidth::W32)); }
        } else {
            out.push_operand(gpr(
                rdn,
                if sf == 1 {
                    RegWidth::X64
                } else {
                    RegWidth::W32
                },
            ));
            out.push_operand(preg_sz(pm, a));
        }
    }
}
#[inline] fn decode_44(word: u32, out: &mut Instruction) {
    if bit(word, 21) == 0 {
        decode_44_vector(word, out);
    } else {
        decode_44_indexed(word, out);
    }
}
#[inline] fn rot_imm(rot: u32) -> Operand {
    Operand::ImmUnsigned(match rot & 3 {
        0 => 0,
        1 => 90,
        2 => 180,
        _ => 270,
    })
}
#[inline] fn widen2(size: u32) -> Option<(VA, VA)> {
    match size {
        0b01 => Some((VA::Sh, VA::Sb)),
        0b10 => Some((VA::Ss, VA::Sh)),
        0b11 => Some((VA::Sd, VA::Ss)),
        _ => None,
    }
}
#[inline] fn decode_44_vector(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let s1513 = bits(word, 13, 3);
    match s1513 {
        0b000 if bits(word, 11, 2) == 0 => {
            let u = bit(word, 10);
            if size == 1 {
                                out.set(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.set_alias(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.push_operand(zreg(zda, VA::Sh));
                out.push_operand(zreg(zn, VA::Sb));
                out.push_operand(zreg(zm, VA::Sb));
                return;
            }
            if size < 2 { return; }
            let (da, sb) = if size == 2 {
                (VA::Ss, VA::Sb)
            } else {
                (VA::Sd, VA::Sh)
            };
            out.set(if u == 0 { Mnemonic::Sdot } else { Mnemonic::Udot });
            out.set_alias(if u == 0 {
                Mnemonic::Sdot
            } else {
                Mnemonic::Udot
            });
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sb));
            out.push_operand(zreg(zm, sb));
        }
        0b000 if bits(word, 11, 2) == 0b01 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 10);
            out.set(Mnemonic::Sqdmlalbt);
            out.set_alias(if s == 0 {
                Mnemonic::Sqdmlalbt
            } else {
                Mnemonic::Sqdmlslbt
            });
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b000 => {
            if bits(word, 12, 1) != 1 || size < 2 { return; }
            let (da, sb) = if size == 2 {
                (VA::Ss, VA::Sb)
            } else {
                (VA::Sd, VA::Sh)
            };
            out.set(Mnemonic::Cdot);
            out.set_alias(Mnemonic::Cdot);
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sb));
            out.push_operand(zreg(zm, sb));
            out.push_operand(rot_imm(bits(word, 10, 2)));
        }
        0b001 => {
            let a = arr(size);
            let op = bit(word, 12);
            out.set(if op == 0 {
                Mnemonic::Cmla
            } else {
                Mnemonic::Sqrdcmlah
            });
            out.set_alias(if op == 0 {
                Mnemonic::Cmla
            } else {
                Mnemonic::Sqrdcmlah
            });
            out.push_operand(zreg(zda, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
            out.push_operand(rot_imm(bits(word, 10, 2)));
        }
        0b010 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 12);
            let u = bit(word, 11);
            let t = bit(word, 10);
            let mnem = match (s, u, t) {
                (0, 0, 0) => Mnemonic::Smlalb,
                (0, 0, 1) => Mnemonic::Smlalt,
                (0, 1, 0) => Mnemonic::Umlalb,
                (0, 1, 1) => Mnemonic::Umlalt,
                (1, 0, 0) => Mnemonic::Smlslb,
                (1, 0, 1) => Mnemonic::Smlslt,
                (1, 1, 0) => Mnemonic::Umlslb,
                _ => Mnemonic::Umlslt,
            };
            out.set(Mnemonic::Smlalb);
            out.set_alias(mnem);
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b011 if bit(word, 12) == 0 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 11);
            let t = bit(word, 10);
            let mnem = match (s, t) {
                (0, 0) => Mnemonic::Sqdmlalb,
                (0, 1) => Mnemonic::Sqdmlalt,
                (1, 0) => Mnemonic::Sqdmlslb,
                _ => Mnemonic::Sqdmlslt,
            };
            out.set(Mnemonic::Sqdmlalb);
            out.set_alias(mnem);
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b011 => {
            if bits(word, 10, 6) == 0b011110 {
                if size != 2 { return; }
                out.set(Mnemonic::Usdot);
                out.set_alias(Mnemonic::Usdot);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sb));
                out.push_operand(zreg(zm, VA::Sb));
            } else if bits(word, 11, 2) == 0b10 {
                decode_44_sqrdml_vec(word, out);
            }
        }
        0b100 | 0b101 => decode_44_pred(word, out),
        0b110 if bits(word, 11, 2) == 0 => {
            let a = arr(size);
            let u = bit(word, 10);
            out.set(if u == 0 {
                Mnemonic::Sclamp
            } else {
                Mnemonic::Uclamp
            });
            out.push_operand(zreg(zda, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
        0b110 if bits(word, 11, 2) == 0b01 => {
            let u = bit(word, 10);
            if bit(word, 23) == 0 {
                if size != 0 { return; }
                out.set(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.set_alias(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg(zm, VA::Sh));
            } else {
                if bit(word, 22) != 0 { return; }
                out.set(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.set_alias(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                let idx = bits(word, 19, 2);
                let zm = bits(word, 16, 3);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg_idx(zm, VA::Sh, idx as u8));
            }
        }
        0b110 if bit(word, 21) == 0 && bit(word, 10) == 1 && bit(word, 12) == 1 => {
            let Some((da, sa)) = widen2(size) else { return };
            let u = bit(word, 11);
            out.set(if u == 0 {
                Mnemonic::Sabal
            } else {
                Mnemonic::Uabal
            });
            out.push_operand(zreg(zda, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b110 if bit(word, 10) == 0 && (bits(word, 11, 2) == 0b11 || bits(word, 11, 2) == 0b10) => {
            if size != 0b11  { return; }
            if bits(word, 11, 2) == 0b11 {
                out.set(Mnemonic::Madpt);
                out.push_operand(zreg(zda, VA::Sd));
                out.push_operand(zreg(zm, VA::Sd));
                out.push_operand(zreg(zn, VA::Sd));
            } else {
                out.set(Mnemonic::Mlapt);
                out.push_operand(zreg(zda, VA::Sd));
                out.push_operand(zreg(zn, VA::Sd));
                out.push_operand(zreg(zm, VA::Sd));
            }
        }
        0b111 => {
            let a = arr(size);
            match bits(word, 10, 3) {
                0b000..=0b011 => {
                    let mnem = match bits(word, 10, 3) {
                        0b000 => Mnemonic::Zipq1,
                        0b001 => Mnemonic::Zipq2,
                        0b010 => Mnemonic::Uzpq1,
                        _ => Mnemonic::Uzpq2,
                    };
                    out.set(Mnemonic::Zipq1);
                    out.set_alias(mnem);
                    out.push_operand(zreg(zda, a));
                    out.push_operand(zreg(zn, a));
                    out.push_operand(zreg(zm, a));
                }
                0b110 => {
                    out.set(Mnemonic::Tblq);
                    out.push_operand(zreg(zda, a));
                    out.push_operand(zlist1(zn, a));
                    out.push_operand(zreg(zm, a));
                }
                _ => {}
            }
        }
        _ => {}
    }
}
#[inline] fn zlist1(n: u32, a: VA) -> Operand {
    Operand::MultiReg {
        regs: [
            Z[(n & 0x1f) as usize],
            Register::None,
            Register::None,
            Register::None,
        ],
        count: 1,
        arr: Some(a),
        lane: None,
    }
}
#[inline] fn decode_44_pred(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let pg = bits(word, 10, 3);
    let zm = bits(word, 5, 5);
    let zn = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let u = bit(word, 16);
    if bit(word, 13) == 0 {
        let (code, mnem) = match bits(word, 19, 3) {
            0b010 => (
                Mnemonic::Shadd,
                match bits(word, 16, 3) {
                    0b000 => Mnemonic::Shadd,
                    0b001 => Mnemonic::Uhadd,
                    0b010 => Mnemonic::Shsub,
                    0b011 => Mnemonic::Uhsub,
                    0b100 => Mnemonic::Srhadd,
                    0b101 => Mnemonic::Urhadd,
                    0b110 => Mnemonic::Shsubr,
                    _ => Mnemonic::Uhsubr,
                },
            ),
            0b011 => (
                Mnemonic::Sqsub,
                match bits(word, 16, 3) {
                    0b000 => Mnemonic::Sqadd,
                    0b001 => Mnemonic::Uqadd,
                    0b010 => Mnemonic::Sqsub,
                    0b011 => Mnemonic::Uqsub,
                    0b100 => Mnemonic::Suqadd,
                    0b101 => Mnemonic::Usqadd,
                    0b110 => Mnemonic::Sqsubr,
                    _ => Mnemonic::Uqsubr,
                },
            ),
            0b000 | 0b001 => {
                let q = bit(word, 19);
                let r = bit(word, 18);
                let n = bit(word, 17);
                let mnem = match (q, r, n, u) {
                    (0, 0, 1, 0) => Mnemonic::Srshl,
                    (0, 0, 1, 1) => Mnemonic::Urshl,
                    (0, 1, 1, 0) => Mnemonic::Srshlr,
                    (0, 1, 1, 1) => Mnemonic::Urshlr,
                    (1, 0, 0, 0) => Mnemonic::Sqshl,
                    (1, 0, 0, 1) => Mnemonic::Uqshl,
                    (1, 0, 1, 0) => Mnemonic::Sqrshl,
                    (1, 0, 1, 1) => Mnemonic::Uqrshl,
                    (1, 1, 0, 0) => Mnemonic::Sqshlr,
                    (1, 1, 0, 1) => Mnemonic::Uqshlr,
                    (1, 1, 1, 0) => Mnemonic::Sqrshlr,
                    (1, 1, 1, 1) => Mnemonic::Uqrshlr,
                    _ => return,
                };
                (Mnemonic::Sqsub, mnem)
            }
            _ => return,
        };
        out.set(code);
        out.set_alias(mnem);
        out.push_operand(zreg(zdn, a));
        out.push_operand(preg_q(pg, PredQual::Merging));
        out.push_operand(zreg(zdn, a));
        out.push_operand(zreg(zm, a));
        return;
    }
    match bits(word, 19, 3) {
        0b010 => {
            if bits(word, 16, 3) == 0b000 {
                                out.set(Mnemonic::Subp);
                out.push_operand(zreg(zdn, a));
                out.push_operand(preg_q(pg, PredQual::Merging));
                out.push_operand(zreg(zdn, a));
                out.push_operand(zreg(zm, a));
                return;
            }
            let mnem = match bits(word, 16, 3) {
                0b001 => Mnemonic::Addp,
                0b100 => Mnemonic::Smaxp,
                0b101 => Mnemonic::Umaxp,
                0b110 => Mnemonic::Sminp,
                0b111 => Mnemonic::Uminp,
                _ => return,
            };
            out.set(Mnemonic::Smaxp);
            out.set_alias(mnem);
            out.push_operand(zreg(zdn, a));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zm, a));
        }
        0b000 | 0b001 => {
            if bit(word, 19) == 0 && bits(word, 17, 2) == 0b10 {
                let Some((da, sa)) = widen2(size) else { return };
                out.set(Mnemonic::Sadalp);
                out.set_alias(if u == 0 {
                    Mnemonic::Sadalp
                } else {
                    Mnemonic::Uadalp
                });
                out.push_operand(zreg(zdn, da));
                out.push_operand(preg_q(pg, PredQual::Merging));
                out.push_operand(zreg(zn, sa));
            } else if bit(word, 19) == 1 && bits(word, 17, 2) == 0b00 {
                out.set(Mnemonic::Sqabs);
                out.set_alias(if bit(word, 16) == 0 {
                    Mnemonic::Sqabs
                } else {
                    Mnemonic::Sqneg
                });
                out.push_operand(zreg(zdn, a));
                out.push_operand(preg_q(pg, PredQual::Merging));
                out.push_operand(zreg(zn, a));
            } else if bit(word, 19) == 1 && bits(word, 17, 2) == 0b01 {
                                out.set(if bit(word, 16) == 0 {
                    Mnemonic::Sqabs
                } else {
                    Mnemonic::Sqneg
                });
                out.push_operand(zreg(zdn, a));
                out.push_operand(preg_q(pg, PredQual::Zeroing));
                out.push_operand(zreg(zn, a));
            } else if bit(word, 19) == 0 && bits(word, 17, 2) == 0b00 {
                if size != 2 { return; }
                out.set(Mnemonic::Urecpe);
                out.set_alias(if bit(word, 16) == 0 {
                    Mnemonic::Urecpe
                } else {
                    Mnemonic::Ursqrte
                });
                out.push_operand(zreg(zdn, a));
                out.push_operand(preg_q(pg, PredQual::Merging));
                out.push_operand(zreg(zn, a));
            } else if bit(word, 19) == 0 && bits(word, 17, 2) == 0b01 {
                if size != 2 { return; }
                                out.set(if bit(word, 16) == 0 {
                    Mnemonic::Urecpe
                } else {
                    Mnemonic::Ursqrte
                });
                out.push_operand(zreg(zdn, a));
                out.push_operand(preg_q(pg, PredQual::Zeroing));
                out.push_operand(zreg(zn, a));
            }
        }
        _ => {}
    }
}
#[inline] fn decode_44_indexed(word: u32, out: &mut Instruction) {
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let s1513 = bits(word, 13, 3);
    match s1513 {
        0b000 => {
            let s1211 = bits(word, 11, 2);
            if s1211 == 0b00 {
                let u = bit(word, 10);
                out.set(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                out.set_alias(if u == 0 {
                    Mnemonic::Sdot
                } else {
                    Mnemonic::Udot
                });
                if bit(word, 22) == 0 {
                    let idx = bits(word, 19, 2);
                    let zm = bits(word, 16, 3);
                    out.push_operand(zreg(zda, VA::Ss));
                    out.push_operand(zreg(zn, VA::Sb));
                    out.push_operand(zreg_idx(zm, VA::Sb, idx as u8));
                } else {
                    let idx = bit(word, 20);
                    let zm = bits(word, 16, 4);
                    out.push_operand(zreg(zda, VA::Sd));
                    out.push_operand(zreg(zn, VA::Sh));
                    out.push_operand(zreg_idx(zm, VA::Sh, idx as u8));
                }
            } else if s1211 == 0b01 {
                let s = bit(word, 10);
                out.set(if s == 0 {
                    Mnemonic::Mla
                } else {
                    Mnemonic::Mls
                });
                out.set_alias(if s == 0 { Mnemonic::Mla } else { Mnemonic::Mls });
                push_sve2_idx_same(word, out, zda, zn);
            } else if s1211 == 0b10 {
                decode_44_sqrdml_idx(word, out);
            } else {
                if bits(word, 22, 2) != 0b10 { return; }
                let u = bit(word, 10);
                out.set(Mnemonic::Usdot);
                out.set_alias(if u == 0 {
                    Mnemonic::Usdot
                } else {
                    Mnemonic::Sudot
                });
                let idx = bits(word, 19, 2);
                let zm = bits(word, 16, 3);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sb));
                out.push_operand(zreg_idx(zm, VA::Sb, idx as u8));
            }
        }
        0b001 => decode_44_idx_sqdmlal(word, out),
        0b010 if bit(word, 12) == 0 => decode_44_idx_cdot(word, out),
        0b011 => decode_44_idx_cmla(word, out),
        0b100 | 0b101 => decode_44_idx_mlal(word, out),
        0b110 => decode_44_idx_mull(word, out),
        0b111 => decode_44_idx_mul(word, out),
        _ => {}
    }
}
#[inline] fn decode_44_idx_mull(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let Some((da, sa)) = widen2(size) else { return };
    if size < 2 { return; }
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let u = bit(word, 12);
    let t = bit(word, 10);
    let mnem = match (u, t) {
        (0, 0) => Mnemonic::Smullb,
        (0, 1) => Mnemonic::Smullt,
        (1, 0) => Mnemonic::Umullb,
        _ => Mnemonic::Umullt,
    };
    let (idx, zm) = if size == 2 {
        (
            ((bits(word, 19, 2) << 1) | bit(word, 11)),
            bits(word, 16, 3),
        )
    } else {
        (((bit(word, 20) << 1) | bit(word, 11)), bits(word, 16, 4))
    };
    out.set(Mnemonic::Smullb);
    out.set_alias(mnem);
    out.push_operand(zreg(zd, da));
    out.push_operand(zreg(zn, sa));
    out.push_operand(zreg_idx(zm, sa, idx as u8));
}
#[inline] fn decode_44_idx_cdot(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size < 2 { return; }
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    out.set(Mnemonic::Cdot);
    out.set_alias(Mnemonic::Cdot);
    if size == 2 {
        let idx = bits(word, 19, 2);
        let zm = bits(word, 16, 3);
        out.push_operand(zreg(zda, VA::Ss));
        out.push_operand(zreg(zn, VA::Sb));
        out.push_operand(zreg_idx(zm, VA::Sb, idx as u8));
    } else {
        let idx = bit(word, 20);
        let zm = bits(word, 16, 4);
        out.push_operand(zreg(zda, VA::Sd));
        out.push_operand(zreg(zn, VA::Sh));
        out.push_operand(zreg_idx(zm, VA::Sh, idx as u8));
    }
    out.push_operand(rot_imm(bits(word, 10, 2)));
}
#[inline] fn decode_44_idx_sqdmlal(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let Some((da, sa)) = widen2(size) else { return };
    if size < 2 { return; }
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let s = bit(word, 12);
    let t = bit(word, 10);
    let mnem = match (s, t) {
        (0, 0) => Mnemonic::Sqdmlalb,
        (0, 1) => Mnemonic::Sqdmlalt,
        (1, 0) => Mnemonic::Sqdmlslb,
        _ => Mnemonic::Sqdmlslt,
    };
    let (idx, zm) = if size == 2 {
        (
            ((bits(word, 19, 2) << 1) | bit(word, 11)),
            bits(word, 16, 3),
        )
    } else {
        (((bit(word, 20) << 1) | bit(word, 11)), bits(word, 16, 4))
    };
    out.set(Mnemonic::Sqdmlalb);
    out.set_alias(mnem);
    out.push_operand(zreg(zda, da));
    out.push_operand(zreg(zn, sa));
    out.push_operand(zreg_idx(zm, sa, idx as u8));
}
#[inline] fn decode_44_idx_cmla(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size < 2 { return; }
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let op = bit(word, 12); // 0 -> CMLA (`0110`), 1 -> SQRDCMLAH (`0111`).
    out.set(if op == 0 {
        Mnemonic::Cmla
    } else {
        Mnemonic::Sqrdcmlah
    });
    out.set_alias(if op == 0 {
        Mnemonic::Cmla
    } else {
        Mnemonic::Sqrdcmlah
    });
    let a = if size == 2 { VA::Sh } else { VA::Ss };
    let (idx, zm) = if size == 2 {
        (bits(word, 19, 2), bits(word, 16, 3))
    } else {
        (bit(word, 20), bits(word, 16, 4))
    };
    out.push_operand(zreg(zda, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg_idx(zm, a, idx as u8));
    out.push_operand(rot_imm(bits(word, 10, 2)));
}
#[inline] fn decode_44_idx_mlal(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let Some((da, sa)) = widen2(size) else { return };
    if size < 2 { return; }
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let s = bit(word, 13);
    let u = bit(word, 12);
    let t = bit(word, 10);
    let mnem = match (s, u, t) {
        (0, 0, 0) => Mnemonic::Smlalb,
        (0, 0, 1) => Mnemonic::Smlalt,
        (0, 1, 0) => Mnemonic::Umlalb,
        (0, 1, 1) => Mnemonic::Umlalt,
        (1, 0, 0) => Mnemonic::Smlslb,
        (1, 0, 1) => Mnemonic::Smlslt,
        (1, 1, 0) => Mnemonic::Umlslb,
        _ => Mnemonic::Umlslt,
    };
    let (idx, zm) = if size == 2 {
        (
            ((bits(word, 19, 2) << 1) | bit(word, 11)),
            bits(word, 16, 3),
        )
    } else {
        (((bit(word, 20) << 1) | bit(word, 11)), bits(word, 16, 4))
    };
    out.set(Mnemonic::Smlalb);
    out.set_alias(mnem);
    out.push_operand(zreg(zda, da));
    out.push_operand(zreg(zn, sa));
    out.push_operand(zreg_idx(zm, sa, idx as u8));
}
#[inline] fn decode_44_idx_mul(word: u32, out: &mut Instruction) {
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let s1210 = bits(word, 10, 3);
    let s1511 = bits(word, 11, 5);
    if s1511 == 0b11110 {
        let r = bit(word, 10);
        out.set(if r == 0 {
            Mnemonic::Sqdmulh
        } else {
            Mnemonic::Sqrdmulh
        });
        out.set_alias(if r == 0 {
            Mnemonic::Sqdmulh
        } else {
            Mnemonic::Sqrdmulh
        });
        push_sve2_idx_same(word, out, zd, zn);
        return;
    }
    if s1210 == 0b110 {
        out.set(Mnemonic::Mul);
        out.set_alias(Mnemonic::Mul);
        push_sve2_idx_same(word, out, zd, zn);
        return;
    }
    if bits(word, 12, 4) == 0b1110 {
        let size = bits(word, 22, 2);
        let Some((da, sa)) = widen2(size) else { return };
        if size < 2 { return; }
        let t = bit(word, 10);
        let (idx, zm) = if size == 2 {
            (
                ((bits(word, 19, 2) << 1) | bit(word, 11)),
                bits(word, 16, 3),
            )
        } else {
            (((bit(word, 20) << 1) | bit(word, 11)), bits(word, 16, 4))
        };
        out.set(Mnemonic::Sqdmullb);
        out.set_alias(if t == 0 {
            Mnemonic::Sqdmullb
        } else {
            Mnemonic::Sqdmullt
        });
        out.push_operand(zreg(zd, da));
        out.push_operand(zreg(zn, sa));
        out.push_operand(zreg_idx(zm, sa, idx as u8));
    }
}
#[inline] fn push_sve2_idx_same(word: u32, out: &mut Instruction, zd: u32, zn: u32) {
    let (a, idx, zm) = if bit(word, 23) == 0 {
        (
            VA::Sh,
            (bit(word, 22) << 2) | bits(word, 19, 2),
            bits(word, 16, 3),
        )
    } else if bit(word, 22) == 0 {
        (VA::Ss, bits(word, 19, 2), bits(word, 16, 3))
    } else {
        (VA::Sd, bit(word, 20), bits(word, 16, 4))
    };
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg_idx(zm, a, idx as u8));
}
#[inline] fn decode_44_sqrdml_vec(word: u32, out: &mut Instruction) {
    let s = bit(word, 10);
    let a = arr(bits(word, 22, 2));
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    if s == 0 {
        out.set(Mnemonic::Sqrdmlah);
        out.set_alias(Mnemonic::Sqrdmlah);
    } else {
        out.set(Mnemonic::Sqrdmlsh);
        out.set_alias(Mnemonic::Sqrdmlsh);
    }
    out.push_operand(zreg(zda, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_44_sqrdml_idx(word: u32, out: &mut Instruction) {
    let s = bit(word, 10);
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    if s == 0 {
        out.set(Mnemonic::Sqrdmlah);
        out.set_alias(Mnemonic::Sqrdmlah);
    } else {
        out.set(Mnemonic::Sqrdmlsh);
        out.set_alias(Mnemonic::Sqrdmlsh);
    }
    if bit(word, 23) == 0 {
        let idx = ((bit(word, 22) << 2) | bits(word, 19, 2)) as u8;
        let zm = bits(word, 16, 3);
        out.push_operand(zreg(zda, VA::Sh));
        out.push_operand(zreg(zn, VA::Sh));
        out.push_operand(zreg_idx(zm, VA::Sh, idx));
    } else if bit(word, 22) == 0 {
        let idx = bits(word, 19, 2) as u8;
        let zm = bits(word, 16, 3);
        out.push_operand(zreg(zda, VA::Ss));
        out.push_operand(zreg(zn, VA::Ss));
        out.push_operand(zreg_idx(zm, VA::Ss, idx));
    } else {
        let idx = bit(word, 20) as u8;
        let zm = bits(word, 16, 4);
        out.push_operand(zreg(zda, VA::Sd));
        out.push_operand(zreg(zn, VA::Sd));
        out.push_operand(zreg_idx(zm, VA::Sd, idx));
    }
}
#[inline] fn decode_45(word: u32, out: &mut Instruction) {
    decode_45_aes2(word, out);
    if !out.is_invalid() { return; }
    if bits(word, 11, 5) == 0b11110 && bit(word, 10) == 1 && bits(word, 21, 3) == 0b001 {
        let a = VA::Sd;
        out.set(Mnemonic::Rax1);
        out.set_alias(Mnemonic::Rax1);
        out.push_operand(zreg(bits(word, 0, 5), a));
        out.push_operand(zreg(bits(word, 5, 5), a));
        out.push_operand(zreg(bits(word, 16, 5), a));
        return;
    }
    decode_45_shift(word, out);
    if !out.is_invalid() { return; }
    decode_45_addsub(word, out);
    if !out.is_invalid() { return; }
    decode_45_misc(word, out);
    if !out.is_invalid() { return; }
    if bits(word, 13, 3) != 0b011 || bit(word, 21) != 0 { return; }
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let (code, mnem) = match bits(word, 10, 4) {
        0b1000 => (Mnemonic::Sqdmullb, Mnemonic::Sqdmullb),
        0b1001 => (Mnemonic::Sqdmullb, Mnemonic::Sqdmullt),
        0b1010 => (Mnemonic::Pmullb, Mnemonic::Pmullb),
        0b1011 => (Mnemonic::Pmullb, Mnemonic::Pmullt),
        0b1100 => (Mnemonic::Smullb, Mnemonic::Smullb),
        0b1101 => (Mnemonic::Smullb, Mnemonic::Smullt),
        0b1110 => (Mnemonic::Smullb, Mnemonic::Umullb),
        0b1111 => (Mnemonic::Smullb, Mnemonic::Umullt),
        _ => return,
    };
    let is_pmull = matches!(code, Mnemonic::Pmullb);
    let (da, sa) = match size {
        0b00 if is_pmull => (VA::Sq, VA::Sd),
        0b01 => (VA::Sh, VA::Sb),
        0b10 if is_pmull => return,
        0b10 => (VA::Ss, VA::Sh),
        0b11 => (VA::Sd, VA::Ss),
        _ => return,
    };
    out.set(code);
    out.set_alias(mnem);
    out.push_operand(zreg(zd, da));
    out.push_operand(zreg(zn, sa));
    out.push_operand(zreg(zm, sa));
}
#[inline] fn zgroup(first: u32, count: u8, a: VA) -> Operand {
    Operand::SveVecGroup {
        first: Z[(first & 0x1f) as usize],
        count,
        arr: Some(a),
        range: count == 4,
        stride: 1,
        lane: None,
    }
}
#[inline] fn decode_45_aes2(word: u32, out: &mut Instruction) {
    if bits(word, 22, 2) != 0 || bit(word, 21) != 1 { return; }
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if bits(word, 13, 3) == 0b111 {
                match bits(word, 10, 3) {
            0b110 | 0b111 => {
                if zd & 1 != 0 {
                    return; // pair base must be even.
                }
                out.set(if bit(word, 10) == 0 {
                    Mnemonic::Pmull
                } else {
                    Mnemonic::Pmlal
                });
                out.push_operand(zgroup(zd, 2, VA::Sq));
                out.push_operand(zreg(zn, VA::Sd));
                out.push_operand(zreg(zm, VA::Sd));
            }
            0b010 | 0b011 => {
                if bit(word, 17) != 1 { return; }
                let dec = bit(word, 10); // 0=encrypt, 1=decrypt
                let mc = bit(word, 16); // mix-columns
                let quad = bit(word, 18) == 1;
                let count: u8 = if quad { 4 } else { 2 };
                let mask = if quad { 0b11 } else { 0b1 };
                if zd & mask != 0 { return; }
                let idx = bits(word, 19, 2) as u8; // quadword index
                let code = match (mc, dec) {
                    (0, 0) => Mnemonic::Aese,
                    (0, 1) => Mnemonic::Aesd,
                    (1, 0) => Mnemonic::Aesemc,
                    _ => Mnemonic::Aesdimc,
                };
                out.set(code);
                out.push_operand(zgroup(zd, count, VA::Sb));
                out.push_operand(zgroup(zd, count, VA::Sb));
                out.push_operand(zreg_idx(zn, VA::Sq, idx));
            }
            _ => {}
        }
        return;
    }
    if bits(word, 13, 3) == 0b010 && bits(word, 16, 5) == 0b10001 {
                if zn & 1 != 0 {
            return; // source pair base must be even.
        }
        let code = match bits(word, 10, 3) {
            0b000 => Mnemonic::Sqcvtn,
            0b010 => Mnemonic::Uqcvtn,
            0b100 => Mnemonic::Sqcvtun,
            _ => return,
        };
        out.set(code);
        out.push_operand(zreg(zd, VA::Sh));
        out.push_operand(zgroup(zn, 2, VA::Ss));
    }
}
#[inline] fn decode_45_misc(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let a = arr(size);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if bit(word, 21) == 0 {
        if bits(word, 11, 5) == 0b10010 {
            out.set(Mnemonic::Eorbt);
            out.set_alias(if bit(word, 10) == 0 {
                Mnemonic::Eorbt
            } else {
                Mnemonic::Eortb
            });
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
            return;
        }
        if bits(word, 12, 4) == 0b1011 {
            let mnem = match bits(word, 10, 2) {
                0b00 => Mnemonic::Bext,
                0b01 => Mnemonic::Bdep,
                0b10 => Mnemonic::Bgrp,
                _ => return,
            };
            out.set(Mnemonic::Bext);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
            return;
        }
        if bits(word, 10, 6) == 0b100110 {
            let mnem = match size {
                0b00 => Mnemonic::Smmla,
                0b10 => Mnemonic::Usmmla,
                0b11 => Mnemonic::Ummla,
                _ => return,
            };
            out.set(Mnemonic::Smmla);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, VA::Ss));
            out.push_operand(zreg(zn, VA::Sb));
            out.push_operand(zreg(zm, VA::Sb));
            return;
        }
        if bits(word, 11, 5) == 0b11111 {
            out.set(Mnemonic::Saba);
            out.set_alias(if bit(word, 10) == 0 {
                Mnemonic::Saba
            } else {
                Mnemonic::Uaba
            });
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
            return;
        }
        return;
    }
    if bits(word, 13, 3) == 0b100 {
        if size >= 2 { return; }
        let pg = bits(word, 10, 3);
        out.set(Mnemonic::Match);
        out.set_alias(if bit(word, 4) == 0 {
            Mnemonic::Match
        } else {
            Mnemonic::Nmatch
        });
        out.push_operand(preg_sz(bits(word, 0, 4), a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        out.push_operand(zreg(zm, a));
        return;
    }
    if bits(word, 16, 6) == 0b100000
        && bits(word, 11, 5) == 0b11100
        && bits(word, 5, 5) == 0
        && size == 0
    {
        out.set(Mnemonic::Aesmc);
        out.set_alias(if bit(word, 10) == 0 {
            Mnemonic::Aesmc
        } else {
            Mnemonic::Aesimc
        });
        out.push_operand(zreg(zd, VA::Sb));
        out.push_operand(zreg(zd, VA::Sb));
        return;
    }
    if bits(word, 16, 6) == 0b100010 && bits(word, 11, 5) == 0b11100 && size == 0 {
        out.set(Mnemonic::Aesd);
        out.set_alias(if bit(word, 10) == 0 {
            Mnemonic::Aese
        } else {
            Mnemonic::Aesd
        });
        out.push_operand(zreg(zd, VA::Sb));
        out.push_operand(zreg(zd, VA::Sb));
        out.push_operand(zreg(zn, VA::Sb));
        return;
    }
    if bits(word, 13, 3) == 0b110 {
        if size < 2 { return; }
        let pg = bits(word, 10, 3);
        out.set(Mnemonic::Histcnt);
        out.set_alias(Mnemonic::Histcnt);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        out.push_operand(zreg(zm, a));
        return;
    }
    if bits(word, 10, 6) == 0b101000 && size == 0 {
        out.set(Mnemonic::Histseg);
        out.set_alias(Mnemonic::Histseg);
        out.push_operand(zreg(zd, VA::Sb));
        out.push_operand(zreg(zn, VA::Sb));
        out.push_operand(zreg(zm, VA::Sb));
        return;
    }
    if bits(word, 11, 5) == 0b11110 && bit(word, 10) == 0 && size == 0 {
        out.set(Mnemonic::Sm4ekey);
        out.set_alias(Mnemonic::Sm4ekey);
        out.push_operand(zreg(zd, VA::Ss));
        out.push_operand(zreg(zn, VA::Ss));
        out.push_operand(zreg(zm, VA::Ss));
        return;
    }
    if bits(word, 16, 6) == 0b100011 && bits(word, 10, 6) == 0b111000 && size == 0 {
        out.set(Mnemonic::Sm4e);
        out.set_alias(Mnemonic::Sm4e);
        out.push_operand(zreg(zd, VA::Ss));
        out.push_operand(zreg(zd, VA::Ss));
        out.push_operand(zreg(zn, VA::Ss));
    }
}
#[inline] fn decode_45_shift(word: u32, out: &mut Instruction) {
    let imm3 = bits(word, 16, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if bit(word, 21) == 0 {
        let tsz = (bits(word, 22, 2) << 2) | bits(word, 19, 2);
        match bits(word, 12, 4) {
            0b1110 => {
                let Some((a, amt)) = right_shift_amount(tsz, imm3) else { return; };
                let r = bit(word, 11);
                let u = bit(word, 10);
                let mnem = match (r, u) {
                    (0, 0) => Mnemonic::Ssra,
                    (0, 1) => Mnemonic::Usra,
                    (1, 0) => Mnemonic::Srsra,
                    _ => Mnemonic::Ursra,
                };
                out.set(Mnemonic::Ssra);
                out.set_alias(mnem);
                out.push_operand(zreg(zd, a));
                out.push_operand(zreg(zn, a));
                out.push_operand(Operand::ImmUnsigned(amt as u64));
            }
            0b1010 => {
                let Some((sa, amt)) = left_shift_amount(tsz, imm3) else { return; };
                let da = match sa {
                    VA::Sb => VA::Sh,
                    VA::Sh => VA::Ss,
                    VA::Ss => VA::Sd,
                    _ => return,
                };
                let u = bit(word, 11);
                let t = bit(word, 10);
                let mnem = match (u, t) {
                    (0, 0) => Mnemonic::Sshllb,
                    (0, 1) => Mnemonic::Sshllt,
                    (1, 0) => Mnemonic::Ushllb,
                    _ => Mnemonic::Ushllt,
                };
                out.set(Mnemonic::Sshllb);
                out.set_alias(mnem);
                out.push_operand(zreg(zd, da));
                out.push_operand(zreg(zn, sa));
                out.push_operand(Operand::ImmUnsigned(amt as u64));
            }
            _ => {
                if bits(word, 11, 5) == 0b11110 {
                    let op = bit(word, 10);
                    let res = if op == 1 {
                        left_shift_amount(tsz, imm3)
                    } else {
                        right_shift_amount(tsz, imm3)
                    };
                    let Some((a, amt)) = res else { return };
                    out.set(Mnemonic::Sli);
                    out.set_alias(if op == 1 {
                        Mnemonic::Sli
                    } else {
                        Mnemonic::Sri
                    });
                    out.push_operand(zreg(zd, a));
                    out.push_operand(zreg(zn, a));
                    out.push_operand(Operand::ImmUnsigned(amt as u64));
                }
            }
        }
        return;
    }
    if bit(word, 23) != 0 {
        decode_45_shift_narrow_multi(word, out);
        return;
    }
    let tszn = (bit(word, 22) << 2) | bits(word, 19, 2);
    if bits(word, 13, 6) == 0b000010 {
        if tszn == 0 || tszn.count_ones() != 1 || tszn > 0b100 { return; }
        let Some(idx) = tsz_size(tszn) else { return };
        let da = arr(idx); // narrow element.
        let sa = match idx {
            0 => VA::Sh,
            1 => VA::Ss,
            2 => VA::Sd,
            _ => return,
        };
        let t = bit(word, 10);
        let mnem = match (bits(word, 11, 2), t) {
            (0b00, 0) => Mnemonic::Sqxtnb,
            (0b00, 1) => Mnemonic::Sqxtnt,
            (0b01, 0) => Mnemonic::Uqxtnb,
            (0b01, 1) => Mnemonic::Uqxtnt,
            (0b10, 0) => Mnemonic::Sqxtunb,
            (0b10, 1) => Mnemonic::Sqxtunt,
            _ => return,
        };
        out.set(Mnemonic::Sqxtnb);
        out.set_alias(mnem);
        out.push_operand(zreg(zd, da));
        out.push_operand(zreg(zn, sa));
        return;
    }
    if bits(word, 14, 2) == 0b00 {
        let Some((da, amt)) = right_shift_amount(tszn, imm3) else { return; };
        let sa = match da {
            VA::Sb => VA::Sh,
            VA::Sh => VA::Ss,
            VA::Ss => VA::Sd,
            _ => return,
        };
        let op = bit(word, 13);
        let u = bit(word, 12);
        let r = bit(word, 11);
        let t = bit(word, 10);
        let mnem = match (op, u, r, t) {
            (0, 1, 0, 0) => Mnemonic::Shrnb,
            (0, 1, 0, 1) => Mnemonic::Shrnt,
            (0, 1, 1, 0) => Mnemonic::Rshrnb,
            (0, 1, 1, 1) => Mnemonic::Rshrnt,
            (1, 0, 0, 0) => Mnemonic::Sqshrnb,
            (1, 0, 0, 1) => Mnemonic::Sqshrnt,
            (1, 0, 1, 0) => Mnemonic::Sqrshrnb,
            (1, 0, 1, 1) => Mnemonic::Sqrshrnt,
            (0, 0, 0, 0) => Mnemonic::Sqshrunb,
            (0, 0, 0, 1) => Mnemonic::Sqshrunt,
            (0, 0, 1, 0) => Mnemonic::Sqrshrunb,
            (0, 0, 1, 1) => Mnemonic::Sqrshrunt,
            (1, 1, 0, 0) => Mnemonic::Uqshrnb,
            (1, 1, 0, 1) => Mnemonic::Uqshrnt,
            (1, 1, 1, 0) => Mnemonic::Uqrshrnb,
            _ => Mnemonic::Uqrshrnt,
        };
        out.set(Mnemonic::Shrnb);
        out.set_alias(mnem);
        out.push_operand(zreg(zd, da));
        out.push_operand(zreg(zn, sa));
        out.push_operand(Operand::ImmUnsigned(amt as u64));
    }
}
#[inline] fn decode_45_shift_narrow_multi(word: u32, out: &mut Instruction) {
        if bits(word, 14, 2) != 0 || bit(word, 10) != 0 { return; }
    let imm3 = bits(word, 16, 3);
    let tszn = (bit(word, 22) << 2) | bits(word, 19, 2);
    let Some((da, amt)) = right_shift_amount(tszn, imm3) else { return; };
    let sa = match da {
        VA::Sb => VA::Sh,
        VA::Sh => VA::Ss,
        _ => return,
    };
    let mnem = match bits(word, 11, 3) {
        0b000 => Mnemonic::Sqshrn,
        0b001 => Mnemonic::Sqrshrun,
        0b010 => Mnemonic::Uqshrn,
        0b100 => Mnemonic::Sqshrun,
        0b101 => Mnemonic::Sqrshrn,
        0b111 => Mnemonic::Uqrshrn,
        _ => return,
    };
    let zn = bits(word, 5, 5);
    if zn & 1 != 0 {
        return; // source pair base must be even.
    }
    let zd = bits(word, 0, 5);
    out.set(Mnemonic::Sqshrn);
    out.set_alias(mnem);
    out.push_operand(zreg(zd, da));
    out.push_operand(zgroup(zn, 2, sa));
    out.push_operand(Operand::ImmUnsigned(amt as u64));
}
#[inline] fn decode_45_addsub(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let t = bit(word, 10);
    match bits(word, 13, 3) {
        0b000 | 0b001 if bit(word, 21) == 0 => {
            let Some((da, sa)) = widen2(size) else { return };
            let abd = bit(word, 13) == 1; // <15:13>=001 -> ABDL.
            if abd && bit(word, 12) == 0 { return; }
            let s = bit(word, 12);
            let u = bit(word, 11);
            let mnem = if abd {
                match (u, t) {
                    (0, 0) => Mnemonic::Sabdlb,
                    (0, 1) => Mnemonic::Sabdlt,
                    (1, 0) => Mnemonic::Uabdlb,
                    _ => Mnemonic::Uabdlt,
                }
            } else {
                match (s, u, t) {
                    (0, 0, 0) => Mnemonic::Saddlb,
                    (0, 0, 1) => Mnemonic::Saddlt,
                    (0, 1, 0) => Mnemonic::Uaddlb,
                    (0, 1, 1) => Mnemonic::Uaddlt,
                    (1, 0, 0) => Mnemonic::Ssublb,
                    (1, 0, 1) => Mnemonic::Ssublt,
                    (1, 1, 0) => Mnemonic::Usublb,
                    _ => Mnemonic::Usublt,
                }
            };
            out.set(if abd {
                Mnemonic::Sabdlb
            } else {
                Mnemonic::Saddlb
            });
            out.set_alias(mnem);
            out.push_operand(zreg(zd, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b010 if bit(word, 21) == 0 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 12);
            let u = bit(word, 11);
            let mnem = match (s, u, t) {
                (0, 0, 0) => Mnemonic::Saddwb,
                (0, 0, 1) => Mnemonic::Saddwt,
                (0, 1, 0) => Mnemonic::Uaddwb,
                (0, 1, 1) => Mnemonic::Uaddwt,
                (1, 0, 0) => Mnemonic::Ssubwb,
                (1, 0, 1) => Mnemonic::Ssubwt,
                (1, 1, 0) => Mnemonic::Usubwb,
                _ => Mnemonic::Usubwt,
            };
            out.set(Mnemonic::Saddwb);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, da));
            out.push_operand(zreg(zn, da));
            out.push_operand(zreg(zm, sa));
        }
        0b011 if bit(word, 21) == 1 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 12);
            let r = bit(word, 11);
            let mnem = match (s, r, t) {
                (0, 0, 0) => Mnemonic::Addhnb,
                (0, 0, 1) => Mnemonic::Addhnt,
                (0, 1, 0) => Mnemonic::Raddhnb,
                (0, 1, 1) => Mnemonic::Raddhnt,
                (1, 0, 0) => Mnemonic::Subhnb,
                (1, 0, 1) => Mnemonic::Subhnt,
                (1, 1, 0) => Mnemonic::Rsubhnb,
                _ => Mnemonic::Rsubhnt,
            };
            out.set(Mnemonic::Addhnb);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, sa));
            out.push_operand(zreg(zn, da));
            out.push_operand(zreg(zm, da));
        }
        0b100 if bit(word, 21) == 0 && bit(word, 12) == 0 => {
            let Some((da, sa)) = widen2(size) else { return };
            let s = bit(word, 11);
            let tb = bit(word, 10);
            let mnem = match (s, tb) {
                (0, 0) => Mnemonic::Saddlbt,
                (0, _) => return,
                (1, 0) => Mnemonic::Ssublbt,
                _ => Mnemonic::Ssubltb,
            };
            out.set(Mnemonic::Saddlbt);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, da));
            out.push_operand(zreg(zn, sa));
            out.push_operand(zreg(zm, sa));
        }
        0b110 => {
            match bits(word, 10, 3) {
                0b000..=0b011 if bit(word, 21) == 0 => {
                    let Some((da, sa)) = widen2(size) else { return };
                    let u = bit(word, 11);
                    let mnem = match (u, t) {
                        (0, 0) => Mnemonic::Sabalb,
                        (0, 1) => Mnemonic::Sabalt,
                        (1, 0) => Mnemonic::Uabalb,
                        _ => Mnemonic::Uabalt,
                    };
                    out.set(Mnemonic::Sabalb);
                    out.set_alias(mnem);
                    out.push_operand(zreg(zd, da));
                    out.push_operand(zreg(zn, sa));
                    out.push_operand(zreg(zm, sa));
                }
                0b100 | 0b101 if bit(word, 21) == 0 => {
                    let op = bit(word, 23);
                    let a = if bit(word, 22) == 1 { VA::Sd } else { VA::Ss };
                    let mnem = match (op, t) {
                        (0, 0) => Mnemonic::Adclb,
                        (0, 1) => Mnemonic::Adclt,
                        (1, 0) => Mnemonic::Sbclb,
                        _ => Mnemonic::Sbclt,
                    };
                    out.set(Mnemonic::Adclb);
                    out.set_alias(mnem);
                    out.push_operand(zreg(zd, a));
                    out.push_operand(zreg(zn, a));
                    out.push_operand(zreg(zm, a));
                }
                0b110 | 0b111 if bit(word, 21) == 0 && bits(word, 17, 4) == 0 => {
                    let sqr = bit(word, 16) == 1;
                    let rot = bit(word, 10);
                    let zmc = bits(word, 5, 5);
                    out.set(if sqr { Mnemonic::Sqcadd } else { Mnemonic::Cadd });
                    out.set_alias(if sqr {
                        Mnemonic::Sqcadd
                    } else {
                        Mnemonic::Cadd
                    });
                    out.push_operand(zreg(zd, arr(size)));
                    out.push_operand(zreg(zd, arr(size)));
                    out.push_operand(zreg(zmc, arr(size)));
                    out.push_operand(Operand::ImmUnsigned(if rot == 0 { 90 } else { 270 }));
                }
                _ => {}
            }
        }
        _ => {}
    }
}
#[inline] fn sat_scalar_mnemonic(unsigned: bool, dec: bool, size: u32) -> Mnemonic {
    match (unsigned, dec, size) {
        (false, false, 0) => Mnemonic::Sqincb,
        (false, false, 1) => Mnemonic::Sqinch,
        (false, false, 2) => Mnemonic::Sqincw,
        (false, false, _) => Mnemonic::Sqincd,
        (true, false, 0) => Mnemonic::Uqincb,
        (true, false, 1) => Mnemonic::Uqinch,
        (true, false, 2) => Mnemonic::Uqincw,
        (true, false, _) => Mnemonic::Uqincd,
        (false, true, 0) => Mnemonic::Sqdecb,
        (false, true, 1) => Mnemonic::Sqdech,
        (false, true, 2) => Mnemonic::Sqdecw,
        (false, true, _) => Mnemonic::Sqdecd,
        (true, true, 0) => Mnemonic::Uqdecb,
        (true, true, 1) => Mnemonic::Uqdech,
        (true, true, 2) => Mnemonic::Uqdecw,
        (true, true, _) => Mnemonic::Uqdecd,
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
        let hi = bits(word, 24, 8); // word<31:24>
    match hi {
        0x04 => decode_04(word, out),
        0x05 => decode_05(word, out),
        0x25 => decode_25(word, out),
        0x24 => decode_24(word, out),
        0x44 => decode_44(word, out),
        0x45 => decode_45(word, out),
        _ => {}
    }
}
#[inline] fn decode_04(word: u32, out: &mut Instruction) {
    let b21 = bit(word, 21);
    let sel = bits(word, 13, 3); // word<15:13>
    match (b21, sel) {
        (0, 0b000) => decode_pred_binary(word, out),
        (0, 0b001) => decode_reduction(word, out),
        (0, 0b010) => decode_mla_mls(word, out, false),
        (0, 0b011) => decode_mla_mls(word, out, true),
        (0, 0b100) => decode_shift_pred(word, out),
        (0, 0b101) => decode_unary_pred(word, out),
        (0, 0b110) => decode_mad_msb(word, out, false),
        (0, 0b111) => decode_mad_msb(word, out, true),
        (1, 0b000) => decode_arith_zzz(word, out),
        (1, 0b001) => decode_logical_zzz(word, out),
        (1, 0b010) => decode_index_addvl(word, out),
        (1, 0b011) => decode_mul_zzz(word, out),
        (1, 0b100) => decode_shift_unpred(word, out),
        (1, 0b101) => decode_adr_movprfx(word, out),
        (1, 0b110) => decode_incdec_vec(word, out),
        (1, 0b111) => decode_cnt_incdec_scalar(word, out),
        _ => {}
    }
}
#[inline] fn decode_pred_binary(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let a = arr(size);
    if matches!(opc, 0b00100 | 0b00101) {
        if size != 0b11 { return; }
        out.set(if opc == 0b00100 {
            Mnemonic::Addpt
        } else {
            Mnemonic::Subpt
        });
        pred_binary(out, zdn, pg, zm, a);
        return;
    }
    let code = match opc {
        0b00000 => Mnemonic::Add,
        0b00001 => Mnemonic::Sub,
        0b00011 => Mnemonic::Subr,
        0b01000 => Mnemonic::Smax,
        0b01001 => Mnemonic::Umax,
        0b01010 => Mnemonic::Smin,
        0b01011 => Mnemonic::Umin,
        0b01100 => Mnemonic::Sabd,
        0b01101 => Mnemonic::Uabd,
        0b10000 => Mnemonic::Mul,
        0b10010 => Mnemonic::Smulh,
        0b10011 => Mnemonic::Umulh,
        0b10100 => Mnemonic::Sdiv,
        0b10101 => Mnemonic::Udiv,
        0b10110 => Mnemonic::Sdivr,
        0b10111 => Mnemonic::Udivr,
        0b11000 => Mnemonic::Orr,
        0b11001 => Mnemonic::Eor,
        0b11010 => Mnemonic::And,
        0b11011 => Mnemonic::Bic,
        _ => return,
    };
    if matches!(
        code,
        Mnemonic::Sdiv | Mnemonic::Udiv | Mnemonic::Sdivr | Mnemonic::Udivr
    ) && size < 2
    { return; }
    out.set(code);
    pred_binary(out, zdn, pg, zm, a);
}
#[inline] fn decode_reduction(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let a = arr(size);
    match opc {
        0b00000 => {
            if size == 0b11 { return; }
            out.set(Mnemonic::Saddv);
            out.push_operand(scalar_fp(rd, 3));
            out.push_operand(preg(pg));
            out.push_operand(zreg(zn, a));
        }
        0b00001 => {
            out.set(Mnemonic::Uaddv);
            out.push_operand(scalar_fp(rd, 3));
            out.push_operand(preg(pg));
            out.push_operand(zreg(zn, a));
        }
        0b01000 => reduction_scalar(out, Mnemonic::Smaxv, rd, pg, zn, size, a),
        0b01001 => reduction_scalar(out, Mnemonic::Umaxv, rd, pg, zn, size, a),
        0b01010 => reduction_scalar(out, Mnemonic::Sminv, rd, pg, zn, size, a),
        0b01011 => reduction_scalar(out, Mnemonic::Uminv, rd, pg, zn, size, a),
        0b11000 => reduction_scalar(out, Mnemonic::Orv, rd, pg, zn, size, a),
        0b11001 => reduction_scalar(out, Mnemonic::Eorv, rd, pg, zn, size, a),
        0b11010 => reduction_scalar(out, Mnemonic::Andv, rd, pg, zn, size, a),
        0b00101 => reduction_qv(out, Mnemonic::Addqv, rd, pg, zn, size),
        0b01100 => reduction_qv(out, Mnemonic::Smaxqv, rd, pg, zn, size),
        0b01101 => reduction_qv(out, Mnemonic::Umaxqv, rd, pg, zn, size),
        0b01110 => reduction_qv(out, Mnemonic::Sminqv, rd, pg, zn, size),
        0b01111 => reduction_qv(out, Mnemonic::Uminqv, rd, pg, zn, size),
        0b11100 => reduction_qv(out, Mnemonic::Orqv, rd, pg, zn, size),
        0b11101 => reduction_qv(out, Mnemonic::Eorqv, rd, pg, zn, size),
        0b11110 => reduction_qv(out, Mnemonic::Andqv, rd, pg, zn, size),
        0b10000 | 0b10001 => {
            let merging = bit(word, 16) == 1;
            out.set(Mnemonic::Movprfx);
            out.push_operand(zreg(rd, a));
            out.push_operand(preg_q(
                pg,
                if merging {
                    PredQual::Merging
                } else {
                    PredQual::Zeroing
                },
            ));
            out.push_operand(zreg(zn, a));
        }
        _ => {}
    }
}
#[inline] fn reduction_scalar(
    out: &mut Instruction,
    code: Mnemonic,
    rd: u32,
    pg: u32,
    zn: u32,
    size: u32,
    a: VA,
) {
    out.set(code);
    out.push_operand(scalar_fp(rd, size));
    out.push_operand(preg(pg));
    out.push_operand(zreg(zn, a));
}
#[inline] fn reduction_qv(out: &mut Instruction, code: Mnemonic, rd: u32, pg: u32, zn: u32, size: u32) {
    out.set(code);
    out.push_operand(vreg(rd, va_neon(size)));
    out.push_operand(preg(pg));
    out.push_operand(zreg(zn, arr(size)));
}
#[inline] fn decode_mla_mls(word: u32, out: &mut Instruction, is_mls: bool) {
    let size = bits(word, 22, 2);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let zm = bits(word, 16, 5);
    let a = arr(size);
    out.set(if is_mls {
        Mnemonic::Mls
    } else {
        Mnemonic::Mla
    });
    out.push_operand(zreg(zda, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_mad_msb(word: u32, out: &mut Instruction, is_msb: bool) {
    let size = bits(word, 22, 2);
    let pg = bits(word, 10, 3);
    let zm = bits(word, 16, 5);
    let za = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let a = arr(size);
    out.set(if is_msb {
        Mnemonic::Msb
    } else {
        Mnemonic::Mad
    });
    out.push_operand(zreg(zdn, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zm, a));
    out.push_operand(zreg(za, a));
}
#[inline] fn decode_shift_pred(word: u32, out: &mut Instruction) {
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zdn = bits(word, 0, 5);
    match opc {
        0b00000 | 0b00001 | 0b00011 | 0b00100 | 0b00110 | 0b00111 | 0b01100 | 0b01101 | 0b01111 => {
            let tsz = (bits(word, 22, 2) << 2) | bits(word, 8, 2);
            let imm3 = bits(word, 5, 3);
            let (code, mnem, sh) = match opc {
                0b00000 => (
                    Mnemonic::Asr,
                    Mnemonic::Asr,
                    right_shift_amount(tsz, imm3),
                ),
                0b00001 => (
                    Mnemonic::Lsr,
                    Mnemonic::Lsr,
                    right_shift_amount(tsz, imm3),
                ),
                0b00011 => (
                    Mnemonic::Lsl,
                    Mnemonic::Lsl,
                    left_shift_amount(tsz, imm3),
                ),
                0b00100 => (
                    Mnemonic::Asrd,
                    Mnemonic::Asrd,
                    right_shift_amount(tsz, imm3),
                ),
                0b00110 => (
                    Mnemonic::Lsl,
                    Mnemonic::Sqshl,
                    left_shift_amount(tsz, imm3),
                ),
                0b00111 => (
                    Mnemonic::Lsl,
                    Mnemonic::Uqshl,
                    left_shift_amount(tsz, imm3),
                ),
                0b01100 => (
                    Mnemonic::Asr,
                    Mnemonic::Srshr,
                    right_shift_amount(tsz, imm3),
                ),
                0b01101 => (
                    Mnemonic::Lsr,
                    Mnemonic::Urshr,
                    right_shift_amount(tsz, imm3),
                ),
                _ => (
                    Mnemonic::Lsl,
                    Mnemonic::Sqshlu,
                    left_shift_amount(tsz, imm3),
                ),
            };
            let Some((a, amt)) = sh else { return };
            out.set(code);
            out.set_alias(mnem);
            out.push_operand(zreg(zdn, a));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(zdn, a));
            out.push_operand(Operand::ImmUnsigned(amt as u64));
        }
        0b10000 | 0b10001 | 0b10011 | 0b10100 | 0b10101 | 0b10111 => {
            let size = bits(word, 22, 2);
            let a = arr(size);
            let zm = bits(word, 5, 5);
            let code = match opc {
                0b10000 => Mnemonic::Asr,
                0b10001 => Mnemonic::Lsr,
                0b10011 => Mnemonic::Lsl,
                0b10100 => Mnemonic::Asrr,
                0b10101 => Mnemonic::Lsrr,
                _ => Mnemonic::Lslr,
            };
            out.set(code);
            pred_binary(out, zdn, pg, zm, a);
        }
        0b11000 | 0b11001 | 0b11011 => {
            let size = bits(word, 22, 2);
            if size == 3 {
                return; // .d source elements reserved.
            }
            let a = arr(size);
            let zm = bits(word, 5, 5);
            let code = match opc {
                0b11000 => Mnemonic::Asr,
                0b11001 => Mnemonic::Lsr,
                _ => Mnemonic::Lsl,
            };
            out.set(code);
            out.push_operand(zreg(zdn, a));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(zdn, a));
            out.push_operand(zreg(zm, VA::Sd));
        }
        _ => {}
    }
}
#[inline] fn decode_unary_pred(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let op4 = bits(word, 16, 4); // word<19:16>: operation selector
    let merging = bit(word, 20) == 1; // <20>: 1 = /m (SVE), 0 = /z (SVE2.1)
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let a = arr(size);
    let code = match op4 {
        0b0000 if size >= 1 => Mnemonic::Sxtb,
        0b0001 if size >= 1 => Mnemonic::Uxtb,
        0b0010 if size >= 2 => Mnemonic::Sxth,
        0b0011 if size >= 2 => Mnemonic::Uxth,
        0b0100 if size == 3 => Mnemonic::Sxtw,
        0b0101 if size == 3 => Mnemonic::Uxtw,
        0b0110 => Mnemonic::Abs,
        0b0111 => Mnemonic::Neg,
        0b1000 => Mnemonic::Cls,
        0b1001 => Mnemonic::Clz,
        0b1010 => Mnemonic::Cnt,
        0b1011 => Mnemonic::Cnot,
        0b1110 => Mnemonic::Not,
        _ => return,
    };
    out.set(code);
    out.push_operand(zreg(zd, a));
    out.push_operand(preg_q(
        pg,
        if merging {
            PredQual::Merging
        } else {
            PredQual::Zeroing
        },
    ));
    out.push_operand(zreg(zn, a));
}
