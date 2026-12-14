use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, SliceIndicator};
use crate::register::{gp_register, sve_register, RegWidth};
#[inline] pub fn decode(word: u32, out: &mut Instruction) {
    if bits(word, 24, 8) != 0xC0 || bit(word, 23) != 0 || bit(word, 19) != 1 { return; }
    if bits(word, 20, 2) != 0 { return; }
    match (bit(word, 22), bit(word, 18)) {
        (0, 0) => decode_zero_mask(word, out),
        (0, 1) => decode_zero_array(word, out),
        (1, 0) => decode_zero_zt0(word, out),
        (1, 1) => decode_movt(word, out),
        _ => {}
    }
}
#[inline] fn decode_zero_mask(word: u32, out: &mut Instruction) {
    if bits(word, 16, 2) != 0 || bits(word, 8, 8) != 0 { return; }
    let mask = bits(word, 0, 8) as u8;
    out.set(Mnemonic::Zero);
    out.push_operand(Operand::SmeZaMask { mask, zt0: false });
}
#[inline] fn decode_zero_zt0(word: u32, out: &mut Instruction) {
        if word == 0xC048_0001 {
        out.set(Mnemonic::Zero);
        out.push_operand(Operand::SmeZaMask { mask: 0, zt0: true });
    }
}
#[inline] fn decode_movt(word: u32, out: &mut Instruction) {
        if bits(word, 5, 7) != 0x1F { return; }
    match bits(word, 16, 2) {
        0b11 => {
            if bits(word, 14, 2) != 0 { return; }
            let index = bits(word, 12, 2) as u8;
            let zt = bits(word, 0, 5);
            out.set(Mnemonic::Movt);
            out.push_operand(Operand::SmeZt0Index { index, mul_vl: true, });
            out.push_operand(zreg(zt));
        }
        0b10 => {
            if bit(word, 15) != 0 { return; }
            let off = (bits(word, 12, 3) * 8) as u8;
            let xt = bits(word, 0, 5);
            out.set(Mnemonic::Movt);
            out.push_operand(Operand::SmeZt0Index { index: off, mul_vl: false, });
            out.push_operand(xreg(xt));
        }
        0b00 => {
            if bit(word, 15) != 0 { return; }
            let off = (bits(word, 12, 3) * 8) as u8;
            let xt = bits(word, 0, 5);
            out.set(Mnemonic::Movt);
            out.push_operand(xreg(xt));
            out.push_operand(Operand::SmeZt0Index { index: off, mul_vl: false, });
        }
        _ => {}
    }
}
#[inline] fn decode_zero_array(word: u32, out: &mut Instruction) {
        if bits(word, 20, 3) != 0 || bits(word, 3, 10) != 0 { return; }
    let g = bit(word, 17);
    let v = bit(word, 16);
    let r = bit(word, 15);
    let ws = bits(word, 13, 2);
    let fld = bits(word, 0, 3);
    let (span, vg, max_field): (u8, u8, u32) = match (g, v, r) {
        (0, 0, 0) => (1, 2, 7),
        (1, 0, 0) => (1, 4, 7),
        (0, 0, 1) => (2, 0, 7),
        (1, 0, 1) => (4, 0, 3),
        (0, 1, 0) => (2, 2, 3),
        (0, 1, 1) => (2, 4, 3),
        (1, 1, 0) => (4, 2, 1),
        (1, 1, 1) => (4, 4, 1),
        _ => return,
    };
    if fld > max_field { return; }
    let off = (fld as u8) * span;
    out.set(Mnemonic::Zero);
    out.push_operand(Operand::SmeZaSlice {
        arr: Some(VA::Sd),
        sel: gp_register(false, RegWidth::W32, (8 + ws) as u8),
        off,
        span,
        vg,
        tile: 0,
        slice: SliceIndicator::None,
    });
}
#[inline] fn zreg(n: u32) -> Operand {
    Operand::Reg { reg: sve_register((n & 0x1f) as u8), arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn xreg(n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(false, RegWidth::X64, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
