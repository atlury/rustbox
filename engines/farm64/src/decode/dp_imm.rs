use crate::decode::bits::{bit, bits, decode_bit_masks, move_wide_preferred, sign_extend};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth};
#[inline] fn reg(use_sp: bool, width: RegWidth, n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(use_sp, width, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn width_of(sf: u32) -> RegWidth {
    if sf & 1 == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    if (word & 0xFFC0_001F) == 0xF380_001F {
        if true {
            crate::decode::branch_sys::decode_auti_sppc(word, out);
        }
        return;
    }
    let op1 = bits(word, 23, 3);
    match op1 {
        0b000 | 0b001 => decode_pc_rel(word, ip, out),
        0b010 => decode_addsub_imm(word, out),
        0b011 => {
            if bit(word, 22) == 1 {
                decode_minmax_imm(word, out);
            } else {
                decode_addsub_imm_tags(word, out);
            }
        }
        0b100 => decode_logical_imm(word, out),
        0b101 => decode_move_wide(word, out),
        0b110 => decode_bitfield(word, out),
        0b111 => decode_extract(word, out),
        _ => {}
    }
}
#[inline] fn decode_pc_rel(word: u32, ip: u64, out: &mut Instruction) {
    let op = bit(word, 31);
    let rd = bits(word, 0, 5);
    let immlo = bits(word, 29, 2);
    let immhi = bits(word, 5, 19);
    let imm21 = (immhi << 2) | immlo; // immhi:immlo
    let target = if op == 1 {
        let imm = sign_extend((imm21 as u64) << 12, 33);
        let base = ip & !0xFFF;
        base.wrapping_add(imm as u64)
    } else {
        let imm = sign_extend(imm21 as u64, 21);
        ip.wrapping_add(imm as u64)
    };
    out.set(if op == 1 { Mnemonic::Adrp } else { Mnemonic::Adr });
    out.push_operand(reg(false, RegWidth::X64, rd));
    out.push_operand(Operand::Label(target));
}
#[inline] fn decode_addsub_imm(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30); // 0 = ADD, 1 = SUB
    let s = bit(word, 29); // flag-setting
    let sh = bit(word, 22); // shift the imm12 left by 12
    let imm12 = bits(word, 10, 12);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let w = width_of(sf);
    let imm_op = Operand::ImmShiftedMove {
        imm: imm12 as u16,
        lsl: if sh == 1 { 12 } else { 0 },
    };
    let code = match (sf, op, s) {
        (0, 0, 0) => Mnemonic::Add,
        (1, 0, 0) => Mnemonic::Add,
        (0, 0, 1) => Mnemonic::Adds,
        (1, 0, 1) => Mnemonic::Adds,
        (0, 1, 0) => Mnemonic::Sub,
        (1, 1, 0) => Mnemonic::Sub,
        (0, 1, 1) => Mnemonic::Subs,
        _ => Mnemonic::Subs,
    };
    out.set(code);
    let flag_setting = s == 1;
    let rd_is_31 = rd == 31;
    let rn_is_31 = rn == 31;
    if !flag_setting && op == 0 && sh == 0 && imm12 == 0 && (rd_is_31 || rn_is_31) {
        out.set_alias(Mnemonic::Mov);
        out.push_operand(reg(true, w, rd));
        out.push_operand(reg(true, w, rn));
        return;
    }
    if flag_setting && rd_is_31 {
        out.set_alias(if op == 1 {
            Mnemonic::Cmp
        } else {
            Mnemonic::Cmn
        });
        out.push_operand(reg(true, w, rn));
        out.push_operand(imm_op);
        return;
    }
    out.push_operand(reg(!flag_setting, w, rd));
    out.push_operand(reg(true, w, rn));
    out.push_operand(imm_op);
}
#[inline] fn decode_addsub_imm_tags(word: u32, out: &mut Instruction) {
    if false {
        return; // leave Invalid
    }
    let sf = bit(word, 31);
    let s = bit(word, 29);
    let o2 = bit(word, 22);
    if sf != 1 || s != 0 || o2 != 0 { return; }
    let op = bit(word, 30); // 0 = ADDG, 1 = SUBG
    let uimm6 = bits(word, 16, 6);
    let uimm4 = bits(word, 10, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    out.set(if op == 1 {
        Mnemonic::Subg
    } else {
        Mnemonic::Addg
    });
    out.push_operand(reg(true, RegWidth::X64, rd));
    out.push_operand(reg(true, RegWidth::X64, rn));
    out.push_operand(Operand::ImmUnsigned((uimm6 as u64) << 4));
    out.push_operand(Operand::ImmUnsigned(uimm4 as u64));
}
#[inline] fn decode_minmax_imm(word: u32, out: &mut Instruction) {
    if false {
        return; // leave Invalid
    }
    if bit(word, 30) != 0 || bit(word, 29) != 0 || bits(word, 20, 2) != 0 { return; }
    let sf = bit(word, 31);
    let opc = bits(word, 18, 2);
    let imm8 = bits(word, 10, 8);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let w = width_of(sf);
    let code = match (sf, opc) {
        (0, 0b00) => Mnemonic::Smax,
        (1, 0b00) => Mnemonic::Smax,
        (0, 0b01) => Mnemonic::Umax,
        (1, 0b01) => Mnemonic::Umax,
        (0, 0b10) => Mnemonic::Smin,
        (1, 0b10) => Mnemonic::Smin,
        (0, 0b11) => Mnemonic::Umin,
        _ => Mnemonic::Umin,
    };
    out.set(code);
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    let is_signed = bit(opc, 0) == 0;
    if is_signed { out.push_operand(Operand::ImmSigned(sign_extend(imm8 as u64, 8))); } else { out.push_operand(Operand::ImmUnsigned(imm8 as u64)); }
}
#[inline] fn decode_logical_imm(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let opc = bits(word, 29, 2);
    let n = bit(word, 22);
    let immr = bits(word, 16, 6);
    let imms = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if sf == 0 && n == 1 { return; }
    let datasize = if sf == 1 { 64 } else { 32 };
    let masks = match decode_bit_masks(n, imms, immr, true, datasize) {
        Some(m) => m,
        None => return, // reserved encoding
    };
    let imm = if datasize == 32 {
        (masks.wmask as u32) as u64
    } else {
        masks.wmask
    };
    let w = width_of(sf);
    let code = match (sf, opc) {
        (0, 0b00) => Mnemonic::And,
        (1, 0b00) => Mnemonic::And,
        (0, 0b01) => Mnemonic::Orr,
        (1, 0b01) => Mnemonic::Orr,
        (0, 0b10) => Mnemonic::Eor,
        (1, 0b10) => Mnemonic::Eor,
        (0, _) => Mnemonic::Ands,
        (_, _) => Mnemonic::Ands,
    };
    out.set(code);
    if opc == 0b11 && rd == 31 {
        out.set_alias(Mnemonic::Tst);
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmLogical(imm));
        return;
    }
    if opc == 0b01 && rn == 31 && !move_wide_preferred(sf, n, imms, immr) {
        out.set_alias(Mnemonic::Mov);
        out.push_operand(reg(true, w, rd));
        out.push_operand(Operand::ImmSigned(signed_imm(imm, datasize)));
        return;
    }
    let rd_use_sp = opc != 0b11;
    out.push_operand(reg(rd_use_sp, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(Operand::ImmLogical(imm));
}
#[inline] fn signed_imm(imm: u64, datasize: u32) -> i64 {
    sign_extend(imm, datasize)
}
#[inline] fn decode_move_wide(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let opc = bits(word, 29, 2);
    let hw = bits(word, 21, 2);
    let imm16 = bits(word, 5, 16);
    let rd = bits(word, 0, 5);
    if opc == 0b01 { return; }
    if sf == 0 && (hw & 0b10) != 0 { return; }
    let w = width_of(sf);
    let shift = (hw * 16) as u8;
    let datasize = if sf == 1 { 64 } else { 32 };
    let code = match (sf, opc) {
        (0, 0b00) => Mnemonic::Movn,
        (1, 0b00) => Mnemonic::Movn,
        (0, 0b10) => Mnemonic::Movz,
        (1, 0b10) => Mnemonic::Movz,
        (0, _) => Mnemonic::Movk,
        _ => Mnemonic::Movk,
    };
    out.set(code);
    let is_movn = opc == 0b00;
    let is_movz = opc == 0b10;
    if is_movz {
        let imm_is_zero_shifted = imm16 == 0 && hw != 0;
        if !imm_is_zero_shifted {
            let val = (imm16 as u64) << shift;
            out.set_alias(Mnemonic::Mov);
            out.push_operand(reg(false, w, rd));
            out.push_operand(Operand::ImmSigned(signed_imm(val, datasize)));
            return;
        }
    } else if is_movn {
        let imm_is_zero_shifted = imm16 == 0 && hw != 0;
        let is_32_all_ones = sf == 0 && imm16 == 0xffff;
        if !imm_is_zero_shifted && !is_32_all_ones {
            let raw = !((imm16 as u64) << shift);
            let val = if datasize == 32 {
                raw & 0xffff_ffff
            } else {
                raw
            };
            out.set_alias(Mnemonic::Mov);
            out.push_operand(reg(false, w, rd));
            out.push_operand(Operand::ImmSigned(signed_imm(val, datasize)));
            return;
        }
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(Operand::ImmShiftedMove { imm: imm16 as u16, lsl: shift, });
}
#[inline] fn decode_bitfield(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let opc = bits(word, 29, 2);
    let n = bit(word, 22);
    let immr = bits(word, 16, 6);
    let imms = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if opc == 0b11 { return; }
    if n != sf { return; }
    if sf == 0 && (bit(immr, 5) == 1 || bit(imms, 5) == 1) { return; }
    let w = width_of(sf);
    let datasize = if sf == 1 { 64u32 } else { 32u32 };
    let r = immr;
    let s = imms;
    let code = match (sf, opc) {
        (0, 0b00) => Mnemonic::Sbfm,
        (1, 0b00) => Mnemonic::Sbfm,
        (0, 0b01) => Mnemonic::Bfm,
        (1, 0b01) => Mnemonic::Bfm,
        (0, _) => Mnemonic::Ubfm,
        _ => Mnemonic::Ubfm,
    };
    out.set(code);
    match opc {
        0b00 => emit_sbfm_alias(out, w, datasize, r, s, rn, rd),
        0b01 => emit_bfm_alias(out, w, datasize, r, s, rn, rd),
        _ => emit_ubfm_alias(out, w, datasize, r, s, rn, rd),
    }
}
#[inline] fn emit_sbfm_alias(
    out: &mut Instruction,
    w: RegWidth,
    datasize: u32,
    immr: u32,
    imms: u32,
    rn: u32,
    rd: u32,
) {
    let max = datasize - 1;
    if immr == 0 {
        let ext = match imms {
            7 => Some(Mnemonic::Sxtb),
            15 => Some(Mnemonic::Sxth),
            31 if datasize == 64 => Some(Mnemonic::Sxtw),
            _ => None,
        };
        if let Some(m) = ext {
            out.set_alias(m);
            out.push_operand(reg(false, w, rd));
            out.push_operand(reg(false, RegWidth::W32, rn));
            return;
        }
    }
    if imms == max {
        out.set_alias(Mnemonic::Asr);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned(immr as u64));
        return;
    }
    if imms < immr {
        out.set_alias(Mnemonic::Sbfiz);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned(((datasize - immr) % datasize) as u64));
        out.push_operand(Operand::ImmUnsigned((imms + 1) as u64));
        return;
    }
    out.set_alias(Mnemonic::Sbfx);
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(Operand::ImmUnsigned(immr as u64));
    out.push_operand(Operand::ImmUnsigned((imms - immr + 1) as u64));
}
#[inline] fn emit_ubfm_alias(
    out: &mut Instruction,
    w: RegWidth,
    datasize: u32,
    immr: u32,
    imms: u32,
    rn: u32,
    rd: u32,
) {
    let max = datasize - 1;
    if immr == 0 && datasize == 32 {
        let ext = match imms {
            7 => Some(Mnemonic::Uxtb),
            15 => Some(Mnemonic::Uxth),
            _ => None,
        };
        if let Some(m) = ext {
            out.set_alias(m);
            out.push_operand(reg(false, w, rd));
            out.push_operand(reg(false, RegWidth::W32, rn));
            return;
        }
    }
    if imms != max && imms + 1 == immr {
        out.set_alias(Mnemonic::Lsl);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned((max - imms) as u64));
        return;
    }
    if imms == max {
        out.set_alias(Mnemonic::Lsr);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned(immr as u64));
        return;
    }
    if imms < immr {
        out.set_alias(Mnemonic::Ubfiz);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned(((datasize - immr) % datasize) as u64));
        out.push_operand(Operand::ImmUnsigned((imms + 1) as u64));
        return;
    }
    out.set_alias(Mnemonic::Ubfx);
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(Operand::ImmUnsigned(immr as u64));
    out.push_operand(Operand::ImmUnsigned((imms - immr + 1) as u64));
}
#[inline] fn emit_bfm_alias(
    out: &mut Instruction,
    w: RegWidth,
    datasize: u32,
    immr: u32,
    imms: u32,
    rn: u32,
    rd: u32,
) {
    if imms < immr {
        let lsb = (datasize - immr) % datasize;
        let width = imms + 1;
        if rn == 31 {
            out.set_alias(Mnemonic::Bfc);
            out.push_operand(reg(false, w, rd));
            out.push_operand(Operand::ImmUnsigned(lsb as u64));
            out.push_operand(Operand::ImmUnsigned(width as u64));
        } else {
            out.set_alias(Mnemonic::Bfi);
            out.push_operand(reg(false, w, rd));
            out.push_operand(reg(false, w, rn));
            out.push_operand(Operand::ImmUnsigned(lsb as u64));
            out.push_operand(Operand::ImmUnsigned(width as u64));
        }
        return;
    }
    out.set_alias(Mnemonic::Bfxil);
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(Operand::ImmUnsigned(immr as u64));
    out.push_operand(Operand::ImmUnsigned((imms - immr + 1) as u64));
}
#[inline] fn decode_extract(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op21 = bits(word, 29, 2); // must be 00
    let n = bit(word, 22);
    let o0 = bit(word, 21); // must be 0
    let rm = bits(word, 16, 5);
    let imms = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if op21 != 0 || o0 != 0 { return; }
    if n != sf { return; }
    if sf == 0 && bit(imms, 5) == 1 { return; }
    let w = width_of(sf);
    out.set(if sf == 1 { Mnemonic::Extr } else { Mnemonic::Extr });
    if rn == rm {
        out.set_alias(Mnemonic::Ror);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::ImmUnsigned(imms as u64));
        return;
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg(false, w, rm));
    out.push_operand(Operand::ImmUnsigned(imms as u64));
}
