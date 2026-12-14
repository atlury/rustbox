use crate::decode::bits::{bit, bits};
use crate::enums::{ExtendType, VectorArrangement as VA};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, PredQual, SliceIndicator, SveMemMode};
use crate::register::{gp_register, RegWidth, Register};
pub(crate) mod sme2;
pub(crate) mod sme_lut;
pub(crate) mod sme_za_move;
pub(crate) mod sme_zero_movt;
const Z: [Register; 32] = crate::register::BANK_Z;
const P: [Register; 16] = crate::register::BANK_P;
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
        let sme2 = true;
    match bits(word, 29, 3) {
        0b100 => {
            if sme2 && bits(word, 22, 2) == 0b01 {
                sme2::decode_tmopa(word, out);
            } else if is_mop4(word) {
                decode_mop4(word, out);
            } else {
                decode_mopa_fp(word, out);
            }
        }
        0b101 => {
            if sme2 && bit(word, 23) == 0 {
                sme2::decode_mem(word, out);
            } else if is_mop4(word) {
                decode_mop4(word, out);
            } else {
                decode_mopa_int(word, out);
            }
        }
        0b110 => {
            if sme2 && bit(word, 24) == 1 {
                sme2::decode_mul(word, out);
            } else {
                decode_mova_add(word, out);
            }
        }
        0b111 => decode_za_ldst(word, out),
        _ => {}
    }
}
#[inline] fn zreg(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn preg_m(n: u32) -> Operand {
    Operand::Reg {
        reg: P[(n & 0x7) as usize],
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: Some(PredQual::Merging),
    }
}
#[inline] fn preg_q(n: u32, q: PredQual) -> Operand {
    Operand::Reg { reg: P[(n & 0x7) as usize], arr: None, lane: None, shift: None, extend: None, pred: Some(q), }
}
#[inline] fn wsel(rs: u32) -> Register {
    gp_register(false, RegWidth::W32, 12 + (rs & 3) as u8)
}
#[inline] fn tile_slice(tile: u32, vertical: bool, arr: VA, rs: u32, imm: Option<i16>) -> Operand {
    Operand::SmeTileSlice {
        reg: Z[(tile & 0x1f) as usize],
        slice: if vertical {
            SliceIndicator::Vertical
        } else {
            SliceIndicator::Horizontal
        },
        arr: Some(arr),
        sel: wsel(rs),
        imm: imm.unwrap_or(0),
        has_imm: imm.is_some(),
    }
}
#[inline] fn zada_field(word: u32, dst: VA) -> Option<u32> {
    match dst {
        VA::Sd => Some(bits(word, 0, 3)),
        VA::Ss => {
            if bit(word, 2) != 0 { return None; }
            Some(bits(word, 0, 2))
        }
        VA::Sh => {
            if bits(word, 1, 2) != 0 { return None; }
            Some(bits(word, 0, 1))
        }
        _ => None,
    }
}
#[inline] fn emit_mopa(word: u32, code: Mnemonic, dst: VA, src: VA, out: &mut Instruction) {
    let zada = match zada_field(word, dst) {
        Some(z) => z,
        None => return,
    };
    let pn = bits(word, 10, 3);
    let pm = bits(word, 13, 3);
    let zn = bits(word, 5, 5);
    let zm = bits(word, 16, 5);
    out.set(code);
    out.push_operand(zreg(zada, dst));
    out.push_operand(preg_m(pn));
    out.push_operand(preg_m(pm));
    out.push_operand(zreg(zn, src));
    out.push_operand(zreg(zm, src));
}
fn decode_mopa_fp(word: u32, out: &mut Instruction) {
    let s = bit(word, 4);
    let op24 = bit(word, 24);
    let sz = bits(word, 22, 2);
    let b21 = bit(word, 21);
    let b3 = bit(word, 3);
    let sel: Option<(Mnemonic, VA, VA, u8)> = if op24 == 0 {
        match (sz, b21, b3) {
            (0b10, 0, 0) => Some((
                if s == 0 {
                    Mnemonic::Fmopa
                } else {
                    Mnemonic::Fmops
                },
                VA::Ss,
                VA::Ss,
                0u8,
            )),
            (0b10, 0, 1) => Some((
                if s == 0 {
                    Mnemonic::Bmopa
                } else {
                    Mnemonic::Bmops
                },
                VA::Ss,
                VA::Ss,
                0u8,
            )),
            (0b10, 1, 0) if s == 0 => Some((Mnemonic::Fmopa, VA::Ss, VA::Sb, 0u8)),
            (0b10, 1, 1) if s == 0 => Some((Mnemonic::Fmopa, VA::Sh, VA::Sb, 0u8)),
            (0b11, 0, 0) => Some((
                if s == 0 {
                    Mnemonic::Fmopa
                } else {
                    Mnemonic::Fmops
                },
                VA::Sd,
                VA::Sd,
                0u8,
            )),
            _ => None,
        }
    } else {
        match (sz, b21, b3) {
            (0b10, 0, 0) => Some((
                if s == 0 {
                    Mnemonic::Bfmopa
                } else {
                    Mnemonic::Bfmops
                },
                VA::Ss,
                VA::Sh,
                0u8,
            )),
            (0b10, 0, 1) => Some((
                if s == 0 {
                    Mnemonic::Fmopa
                } else {
                    Mnemonic::Fmops
                },
                VA::Sh,
                VA::Sh,
                0u8,
            )),
            (0b10, 1, 0) => Some((
                if s == 0 {
                    Mnemonic::Fmopa
                } else {
                    Mnemonic::Fmops
                },
                VA::Ss,
                VA::Sh,
                0u8,
            )),
            (0b10, 1, 1) => Some((
                if s == 0 {
                    Mnemonic::Bfmopa
                } else {
                    Mnemonic::Bfmops
                },
                VA::Sh,
                VA::Sh,
                0u8,
            )),
            _ => None,
        }
    };
    if let Some((code, dst, src, _feat)) = sel {
                emit_mopa(word, code, dst, src, out);
    }
}
fn decode_mopa_int(word: u32, out: &mut Instruction) {
    let u0 = bit(word, 24);
    let u1 = bit(word, 21);
    let sz = bits(word, 22, 2);
    let b3 = bit(word, 3);
    let sel: Option<(Mnemonic, VA, VA, u8)> = match (sz, b3) {
        (0b10, 0) => {
            let code = mopa_int_code((u0, u1), bit(word, 4), IntForm::SByte);
            code.map(|c| (c, VA::Ss, VA::Sb, 0u8))
        }
        (0b10, 1) => {
            let code = mopa_int_code((u0, u1), bit(word, 4), IntForm::SHalf);
            code.map(|c| (c, VA::Ss, VA::Sh, 0u8))
        }
        (0b11, 0) => {
            let code = mopa_int_code((u0, u1), bit(word, 4), IntForm::DHalf);
            code.map(|c| (c, VA::Sd, VA::Sh, 0u8))
        }
        _ => None,
    };
    if let Some((code, dst, src, _feat)) = sel {
                emit_mopa(word, code, dst, src, out);
    }
}
#[derive(Clone, Copy)]
enum IntForm {
    SByte,
    SHalf,
    DHalf,
}
#[inline] fn mopa_int_code(uu: (u32, u32), s: u32, form: IntForm) -> Option<Mnemonic> {
    use Mnemonic::*;
    let acc_sub = |a: Mnemonic, sub: Mnemonic| if s == 0 { a } else { sub };
    Some(match form {
        IntForm::SHalf => match uu {
            (0, 0) => acc_sub(Smopa, Smops),
            (1, 0) => acc_sub(Umopa, Umops),
            _ => return None,
        },
        IntForm::SByte | IntForm::DHalf => match uu {
            (0, 0) => acc_sub(Smopa, Smops),
            (0, 1) => acc_sub(Sumopa, Sumops),
            (1, 0) => acc_sub(Usmopa, Usmops),
            (1, 1) => acc_sub(Umopa, Umops),
            _ => return None,
        },
    })
}
#[inline] fn is_mop4(word: u32) -> bool {
    match bits(word, 22, 2) {
        0b00 => true,
        0b11 => bit(word, 3) == 1,
        _ => false,
    }
}
#[inline] fn mop4_int_s_code(uu: (u32, u32), b3: u32, s: u32) -> Option<(Mnemonic, VA)> {
    use Mnemonic::*;
    let acc_sub = |a: Mnemonic, sub: Mnemonic| if s == 0 { a } else { sub };
    Some(match (uu, b3) {
        ((0, 0), 0) => (acc_sub(Smop4a, Smop4s), VA::Sb),
        ((0, 1), 0) => (acc_sub(Sumop4a, Sumop4s), VA::Sb),
        ((1, 0), 0) => (acc_sub(Usmop4a, Usmop4s), VA::Sb),
        ((1, 1), 0) => (acc_sub(Umop4a, Umop4s), VA::Sb),
        ((0, 0), 1) => (acc_sub(Smop4a, Smop4s), VA::Sh),
        ((1, 0), 1) => (acc_sub(Umop4a, Umop4s), VA::Sh),
        _ => return None,
    })
}
#[inline] fn mop4_int_d_code(uu: (u32, u32), s: u32) -> Option<Mnemonic> {
    use Mnemonic::*;
    let acc_sub = |a: Mnemonic, sub: Mnemonic| if s == 0 { a } else { sub };
    Some(match uu {
        (0, 0) => acc_sub(Smop4a, Smop4s),
        (0, 1) => acc_sub(Sumop4a, Sumop4s),
        (1, 0) => acc_sub(Usmop4a, Usmop4s),
        (1, 1) => acc_sub(Umop4a, Umop4s),
        _ => return None,
    })
}
#[inline] fn mop4_zn(word: u32, arr: VA) -> Option<Operand> {
    if bit(word, 5) != 0 { return None; }
    let base = bits(word, 5, 5) & 0x0E;
    Some(if bit(word, 9) == 1 {
        vec_pair(base, arr)
    } else {
        zreg(base, arr)
    })
}
#[inline] fn mop4_zm(word: u32, arr: VA) -> Option<Operand> {
    if bit(word, 16) != 0 { return None; }
    let base = 16 + (bits(word, 16, 5) & 0x0E);
    Some(if bit(word, 20) == 1 {
        vec_pair(base, arr)
    } else {
        zreg(base, arr)
    })
}
#[inline] fn vec_pair(first: u32, arr: VA) -> Operand {
    Operand::SveVecGroup {
        first: Z[(first & 0x1f) as usize],
        count: 2,
        arr: Some(arr),
        range: false,
        stride: 1,
        lane: None,
    }
}
fn decode_mop4(word: u32, out: &mut Instruction) {
    if bits(word, 10, 5) != 0 || bit(word, 16) != 0 { return; }
        let op29 = bit(word, 29);
    let op24 = bit(word, 24);
    let sz = bits(word, 22, 2);
    let u1 = bit(word, 21);
    let s = bit(word, 4);
    let b15 = bit(word, 15);
    let b3 = bit(word, 3);
    let acc_sub = |a: Mnemonic, sub: Mnemonic| if s == 0 { a } else { sub };
    let sel: Option<(Mnemonic, VA, VA)> = match (op29, sz) {
        (0, 0b00) if b15 == 0 => match (op24, u1, b3, s) {
            (0, 0, 0, _) => Some((acc_sub(Mnemonic::Fmop4a, Mnemonic::Fmop4s), VA::Ss, VA::Ss)),
            (0, 1, 0, 0) => Some((Mnemonic::Fmop4a, VA::Ss, VA::Sb)),
            (0, 1, 1, 0) => Some((Mnemonic::Fmop4a, VA::Sh, VA::Sb)),
            (1, 0, 0, _) => Some((acc_sub(Mnemonic::Bfmop4a, Mnemonic::Bfmop4s), VA::Ss, VA::Sh)),
            (1, 0, 1, _) => Some((acc_sub(Mnemonic::Fmop4a, Mnemonic::Fmop4s), VA::Sh, VA::Sh)),
            (1, 1, 0, _) => Some((acc_sub(Mnemonic::Fmop4a, Mnemonic::Fmop4s), VA::Ss, VA::Sh)),
            (1, 1, 1, _) => Some((acc_sub(Mnemonic::Bfmop4a, Mnemonic::Bfmop4s), VA::Sh, VA::Sh)),
            _ => None,
        },
        (0, 0b00) /* b15 == 1 */ => {
            mop4_int_s_code((op24, u1), b3, s).map(|(c, src)| (c, VA::Ss, src))
        }
        (0, 0b11) if b3 == 1 && b15 == 0 && op24 == 0 && u1 == 0 => {
            Some((acc_sub(Mnemonic::Fmop4a, Mnemonic::Fmop4s), VA::Sd, VA::Sd))
        }
        (1, 0b11) if b3 == 1 && b15 == 0 => {
            mop4_int_d_code((op24, u1), s).map(|c| (c, VA::Sd, VA::Sh))
        }
        _ => None,
    };
    let (code, dst, src) = match sel {
        Some(v) => v,
        None => return,
    };
    let zada = match zada_field(word, dst) {
        Some(z) => z,
        None => return,
    };
    let zn = match mop4_zn(word, src) {
        Some(z) => z,
        None => return,
    };
    let zm = match mop4_zm(word, src) {
        Some(z) => z,
        None => return,
    };
    out.set(code);
    out.push_operand(zreg(zada, dst));
    out.push_operand(zn);
    out.push_operand(zm);
}
fn decode_mova_add(word: u32, out: &mut Instruction) {
    if bit(word, 24) != 0 { return; }
    if true && bit(word, 23) == 1 && bit(word, 21) == 0 && bit(word, 19) == 1
    {
        sme_lut::decode(word, out);
        return;
    }
    if true
        && bits(word, 19, 3) == 0b000
        && bit(word, 18) == 1
        && bit(word, 16) == 0
        && bits(word, 11, 2) == 0
    {
        sme_za_move::decode(word, out);
        return;
    }
    if true
        && bits(word, 19, 3) == 0b000
        && bit(word, 18) == 1
        && bit(word, 16) == 0
        && bit(word, 11) == 1
        && bit(word, 12) == 0
    {
        sme_za_move::decode_array(word, out);
        return;
    }
    if bit(word, 23) == 0 && bit(word, 19) == 1 {
        sme_zero_movt::decode(word, out);
        return;
    }
    if bit(word, 23) == 1 && bit(word, 21) == 0 && bit(word, 20) == 1 && bits(word, 17, 3) == 0 {
        decode_addha_addva(word, out);
    } else if bits(word, 18, 4) == 0 {
        decode_mova(word, out);
    }
}
fn decode_addha_addva(word: u32, out: &mut Instruction) {
    let v = bit(word, 16);
    let pm = bits(word, 13, 3);
    let pn = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let is64 = bit(word, 22) == 1;
    let arr = if is64 { VA::Sd } else { VA::Ss };
    let zada_width = if is64 { 3 } else { 2 };
    if bits(word, zada_width, 5 - zada_width) != 0 { return; }
    let zada = bits(word, 0, zada_width);
    out.set(if v == 0 {
        Mnemonic::Addha
    } else {
        Mnemonic::Addva
    });
    out.push_operand(zreg(zada, arr));
    out.push_operand(preg_m(pn));
    out.push_operand(preg_m(pm));
    out.push_operand(zreg(zn, arr));
}
fn decode_mova(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let q = bit(word, 16);
    let vertical = bit(word, 15) == 1;
    let rs = bits(word, 13, 2);
    let pg = bits(word, 10, 3);
    if q == 1 && size != 0b11 { return; }
    let (arr, imm_bits) = match size {
        0b00 => (VA::Sb, 4u32),
        0b01 => (VA::Sh, 3),
        0b10 => (VA::Ss, 2),
        0b11 => {
            if q == 1 {
                (VA::Sq, 0)
            } else {
                (VA::Sd, 1)
            }
        }
        _ => return,
    };
    let to_vector = bit(word, 17) == 1;
    if to_vector {
        let zd = bits(word, 0, 5);
        let field = bits(word, 5, 4);
        let (tile, imm) = split_tile_field(field, imm_bits);
        if bit(word, 9) == 1 {
            if false || pg != 0 { return; }
            out.set(Mnemonic::Movaz);
            out.push_operand(zreg(zd, arr));
            out.push_operand(tile_slice(tile, vertical, arr, rs, imm));
            return;
        }
        out.set(Mnemonic::Mova);
        out.push_operand(zreg(zd, arr));
        out.push_operand(preg_m(pg));
        out.push_operand(tile_slice(tile, vertical, arr, rs, imm));
    } else {
        if bit(word, 4) != 0 { return; }
        let zn = bits(word, 5, 5);
        let field = bits(word, 0, 4);
        let (tile, imm) = split_tile_field(field, imm_bits);
        out.set(Mnemonic::Mova);
        out.push_operand(tile_slice(tile, vertical, arr, rs, imm));
        out.push_operand(preg_m(pg));
        out.push_operand(zreg(zn, arr));
    }
}
#[inline] fn split_tile_field(field: u32, imm_bits: u32) -> (u32, Option<i16>) {
    let imm_mask = (1u32 << imm_bits) - 1;
    let imm = field & imm_mask;
    let tile = field >> imm_bits;
    if imm_bits == 0 {
        (tile, None)
    } else {
        (tile, Some(imm as i16))
    }
}
fn decode_za_ldst(word: u32, out: &mut Instruction) {
    if bit(word, 24) == 1 && bits(word, 22, 2) == 0 {
        decode_ldr_str_za(word, out);
    } else {
        decode_ld1_st1_za(word, out);
    }
}
fn decode_ld1_st1_za(word: u32, out: &mut Instruction) {
    let is_q = bit(word, 24) == 1;
    let size = bits(word, 22, 2);
    let is_store = bit(word, 21) == 1;
    let rm = bits(word, 16, 5);
    let vertical = bit(word, 15) == 1;
    let rs = bits(word, 13, 2);
    let pg = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    if bit(word, 4) != 0 { return; }
    let (code_ld, code_st, arr, log2, imm_bits): (Mnemonic, Mnemonic, VA, u8, u32) = if is_q {
        if size != 0b11 { return; }
        (Mnemonic::Ld1q, Mnemonic::St1q, VA::Sq, 4, 0)
    } else {
        match size {
            0b00 => (Mnemonic::Ld1b, Mnemonic::St1b, VA::Sb, 0, 4),
            0b01 => (Mnemonic::Ld1h, Mnemonic::St1h, VA::Sh, 1, 3),
            0b10 => (Mnemonic::Ld1w, Mnemonic::St1w, VA::Ss, 2, 2),
            0b11 => (Mnemonic::Ld1d, Mnemonic::St1d, VA::Sd, 3, 1),
            _ => return,
        }
    };
    let imm = if imm_bits == 0 {
        None
    } else {
        Some((bits(word, 0, imm_bits) & ((1 << imm_bits) - 1)) as i16)
    };
    let code = if is_store { code_st } else { code_ld };
    let pred = if is_store {
        preg_q(pg, PredQual::None)
    } else {
        preg_q(pg, PredQual::Zeroing)
    };
    let base = gp_register(true, RegWidth::X64, rn as u8);
    let index = gp_register(false, RegWidth::X64, rm as u8);
    let shift = if log2 == 0 { 0 } else { 0x80 | log2 };
    let mem = Operand::MemExt { base, index, extend: ExtendType::Uxtx, shift, };
    out.set(code);
    out.push_operand(tile_slice(0, vertical, arr, rs, imm));
    out.push_operand(pred);
    out.push_operand(mem);
}
fn decode_ldr_str_za(word: u32, out: &mut Instruction) {
    if bits(word, 16, 5) != 0 || bit(word, 15) != 0 || bits(word, 10, 3) != 0 || bit(word, 4) != 0 { return; }
    let is_store = bit(word, 21) == 1;
    let rv = bits(word, 13, 2);
    let rn = bits(word, 5, 5);
    let imm4 = bits(word, 0, 4) as i32;
    let select = Operand::SmeTileSlice {
        reg: Register::None,
        slice: SliceIndicator::None,
        arr: None,
        sel: wsel(rv),
        imm: imm4 as i16,
        has_imm: true,
    };
    let mem = Operand::SveMem {
        base: gp_register(true, RegWidth::X64, rn as u8),
        offset: Register::None,
        arr: None,
        extend: ExtendType::Uxtx,
        imm: imm4,
        amount: 0,
        mode: SveMemMode::ScalarImmMulVl,
    };
    out.set(if is_store {
        Mnemonic::Str
    } else {
        Mnemonic::Ldr
    });
    out.push_operand(select);
    out.push_operand(mem);
}
