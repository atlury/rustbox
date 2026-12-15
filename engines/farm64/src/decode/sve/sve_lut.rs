use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::Register;
const Z: [Register; 32] = crate::register::BANK_Z;
#[inline] fn zreg(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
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
#[inline] fn zlist2(n: u32, a: VA) -> Operand {
    let n0 = (n & 0x1f) as usize;
    let n1 = ((n + 1) & 0x1f) as usize;
    Operand::MultiReg { regs: [Z[n0], Z[n1], Register::None, Register::None], count: 2, arr: Some(a), lane: None, }
}
#[inline] fn zidx(m: u32, index: u32) -> Operand {
    Operand::Reg {
        reg: Z[(m & 0x1f) as usize],
        arr: None,
        lane: Some(index as u8),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] pub fn decode(word: u32, out: &mut Instruction) {
    if bits(word, 24, 8) != 0b0100_0101 || bit(word, 21) != 1 || bits(word, 13, 3) != 0b101 { return; }
        let zm = bits(word, 16, 5);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let b23 = bit(word, 23);
    let b22 = bit(word, 22);
    let b12 = bit(word, 12);
    if bit(word, 10) == 0 {
        if bit(word, 11) == 0 {
            if b12 != 1 { return; }
            let index = (b23 << 1) | b22;
            out.set(Mnemonic::Luti2);
            out.set_alias(Mnemonic::Luti2);
            out.push_operand(zreg(zd, VA::Sb));
            out.push_operand(zlist1(zn, VA::Sb));
            out.push_operand(zidx(zm, index));
        } else {
            let index = (b23 << 2) | (b22 << 1) | b12;
            out.set(Mnemonic::Luti2);
            out.set_alias(Mnemonic::Luti2);
            out.push_operand(zreg(zd, VA::Sh));
            out.push_operand(zlist1(zn, VA::Sh));
            out.push_operand(zidx(zm, index));
        }
    } else {
        match (b12, bit(word, 11)) {
            (0, 0) => {
                if b22 != 1 { return; }
                let index = b23;
                out.set(Mnemonic::Luti4);
                out.set_alias(Mnemonic::Luti4);
                out.push_operand(zreg(zd, VA::Sb));
                out.push_operand(zlist1(zn, VA::Sb));
                out.push_operand(zidx(zm, index));
            }
            (1, 1) => {
                let index = (b23 << 1) | b22;
                out.set(Mnemonic::Luti4);
                out.set_alias(Mnemonic::Luti4);
                out.push_operand(zreg(zd, VA::Sh));
                out.push_operand(zlist1(zn, VA::Sh));
                out.push_operand(zidx(zm, index));
            }
            (1, 0) => {
                let index = (b23 << 1) | b22;
                out.set(Mnemonic::Luti4);
                out.set_alias(Mnemonic::Luti4);
                out.push_operand(zreg(zd, VA::Sh));
                out.push_operand(zlist2(zn, VA::Sh));
                out.push_operand(zidx(zm, index));
            }
            (0, 1) => {
                if b22 == 0 {
                    if b23 != 0 { return; }
                    out.set(Mnemonic::Luti6);
                    out.push_operand(zreg(zd, VA::Sb));
                    out.push_operand(zlist2(zn, VA::Sb));
                    out.push_operand(Operand::Reg { reg: Z[(zm & 0x1f) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, });
                } else {
                    out.set(Mnemonic::Luti6);
                    out.push_operand(zreg(zd, VA::Sh));
                    out.push_operand(zlist2(zn, VA::Sh));
                    out.push_operand(zidx(zm, b23));
                }
            }
            _ => {}
        }
    }
}
