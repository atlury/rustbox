pub mod sve_fp;
pub mod sve_int;
pub mod sve_lut;
pub mod sve_mem;
pub mod sve_perm;
use crate::decode::bits::bits;
use crate::instruction::Instruction;
use crate::enums::VectorArrangement as VA;
use crate::operand::{Operand, PredQual};
use crate::register::{gp_register, RegWidth, Register, BANK_B as BR, BANK_H as HR, BANK_S as SR, BANK_D as DR, BANK_Z as Z, BANK_P as P};
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    match bits(word, 29, 3) {
        0b000 | 0b001 => {
            sve_int::decode(word, ip, out);
            if out.is_invalid() {
                sve_perm::decode(word, ip, out);
            }
            if out.is_invalid() {
                match bits(word, 24, 8) {
                    0x04 => sve_fp::decode_fp_misc_04(word, out),
                    0x05 => sve_fp::decode_fcpy_05(word, out),
                    0x25 => sve_fp::decode_fdup_25(word, out),
                    _ => {}
                }
            }
        }
        0b010 => {
            sve_int::decode(word, ip, out);
            if out.is_invalid() {
                sve_perm::decode(word, ip, out);
            }
            if out.is_invalid() {
                sve_lut::decode(word, out);
            }
        }
        0b011 => sve_fp::decode(word, ip, out),
        0b100..=0b111 => sve_mem::decode(word, ip, out),
        _ => {}
    }
}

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
#[inline] fn zd_of(word: u32) -> u32 {
    bits(word, 0, 5)
}
#[inline] fn gpr(n: u32, w: RegWidth) -> Operand {
    Operand::Reg { reg: gp_register(false, w, n as u8), arr: None, lane: None, shift: None, extend: None, pred: None, }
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
