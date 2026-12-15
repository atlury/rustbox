use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{sve_register, Register};
#[inline] fn zgroup(first: u32, count: u8, arr: VA, stride: u8) -> Operand {
    Operand::SveVecGroup {
        first: sve_register(first as u8),
        count,
        arr: Some(arr),
        range: stride == 1 && count == 4 && (first + 3) < 32,
        stride,
        lane: None,
    }
}
#[inline] fn zpair(first: u32) -> Operand {
    Operand::SveVecGroup {
        first: sve_register(first as u8),
        count: 2,
        arr: None,
        range: false,
        stride: 1,
        lane: None,
    }
}
#[inline] fn ztriple(first: u32) -> Operand {
    Operand::SveVecGroup { first: sve_register(first as u8), count: 3, arr: None, range: true, stride: 1, lane: None, }
}
#[inline] fn zidx(m: u32, index: u32) -> Operand {
    Operand::Reg {
        reg: sve_register(m as u8),
        arr: None,
        lane: Some(index as u8),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn zt0() -> Operand {
    Operand::Reg { reg: Register::Zt0, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] pub fn decode(word: u32, out: &mut Instruction) {
    if bits(word, 24, 8) != 0xC0 || bit(word, 23) != 1 || bit(word, 21) != 0 || bit(word, 19) != 1 { return; }
    if bits(word, 10, 2) != 0 { return; }
    if bits(word, 16, 8) == 0xC8 && bits(word, 10, 6) == 0b010000 {
        out.set(Mnemonic::Luti6);
        out.push_operand(Operand::Reg {
            reg: sve_register(bits(word, 0, 5) as u8),
            arr: Some(VA::Sb),
            lane: None,
            shift: None,
            extend: None,
            pred: None,
        });
        out.push_operand(zt0());
        out.push_operand(Operand::Reg {
            reg: sve_register(bits(word, 5, 5) as u8),
            arr: None,
            lane: None,
            shift: None,
            extend: None,
            pred: None,
        });
        return;
    }
    if bit(word, 22) == 0 && bits(word, 16, 3) == 0b010 && bits(word, 10, 6) == 0 {
        if bits(word, 5, 2) != 0 { return; }
        let zn = bits(word, 7, 3);
        let zd = bits(word, 0, 5);
        let dst = if bit(word, 20) == 0 {
            if zd & 0b11 != 0 { return; }
            zgroup(zd, 4, VA::Sb, 1)
        } else {
            if zd & 0b1100 != 0 { return; }
            zgroup(zd, 4, VA::Sb, 4)
        };
        out.set(Mnemonic::Luti6);
        out.push_operand(dst);
        out.push_operand(zt0());
        out.push_operand(ztriple(zn));
        return;
    }
    let single = bit(word, 22) == 1;
    let strided = bit(word, 20) == 1;
    let is_l2 = bit(word, 18) == 1;
    if !is_l2 && bit(word, 17) != 1 { return; }
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if !is_l2 && !single && bit(word, 16) == 1 && bits(word, 14, 2) == 0 && bits(word, 12, 2) == 0 {
        if zn & 1 != 0 { return; }
        let dst = if !strided {
            if zd & 0b11 != 0 { return; }
            zgroup(zd, 4, VA::Sb, 1)
        } else {
            if zd & 0b1100 != 0 { return; }
            zgroup(zd, 4, VA::Sb, 4)
        };
        out.set(Mnemonic::Luti4);
        out.set_alias(Mnemonic::Luti4);
        out.push_operand(dst);
        out.push_operand(zt0());
        out.push_operand(zpair(zn));
        return;
    }
    let arr = match bits(word, 12, 2) {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        _ => return,
    };
    let top = if is_l2 { 17 } else { 16 };
    let (count, idx_lsb): (u8, u32) = if single {
        if strided { return; }
        (1, 14)
    } else if bit(word, 14) == 1 {
        (2, 15)
    } else if bit(word, 15) == 1 {
        (4, 16)
    } else { return; };
    if idx_lsb > top { return; }
    if !is_l2 && count == 4 && matches!(arr, VA::Sb) { return; }
    if strided {
        if matches!(arr, VA::Ss) { return; }
        if !is_l2 && count == 4 && !matches!(arr, VA::Sh) { return; }
    }
    let idx_bits = top - idx_lsb + 1;
    let index = bits(word, idx_lsb, idx_bits);
    let stride: u8 = if !strided {
        if (count as u32 - 1) & zd != 0 { return; }
        1
    } else if count == 2 {
        if zd & 0b1000 != 0 { return; }
        8
    } else {
        if zd & 0b1100 != 0 { return; }
        4
    };
    out.set(if is_l2 {
        Mnemonic::Luti2
    } else {
        Mnemonic::Luti4
    });
    out.set_alias(if is_l2 {
        Mnemonic::Luti2
    } else {
        Mnemonic::Luti4
    });
    if count == 1 {
        out.push_operand(Operand::Reg { reg: sve_register(zd as u8), arr: Some(arr), lane: None, shift: None, extend: None, pred: None, });
    } else { out.push_operand(zgroup(zd, count, arr, stride)); }
    out.push_operand(zt0());
    out.push_operand(zidx(zn, index));
}
