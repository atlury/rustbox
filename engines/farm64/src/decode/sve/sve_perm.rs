use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, PredQual};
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
#[inline] fn zreg_q(n: u32) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: Some(VA::Sq), lane: None, shift: None, extend: None, pred: None, }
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
#[inline] fn zlist2(n: u32, a: VA) -> Operand {
    let n0 = (n & 0x1f) as usize;
    let n1 = ((n + 1) & 0x1f) as usize;
    Operand::MultiReg { regs: [Z[n0], Z[n1], Register::None, Register::None], count: 2, arr: Some(a), lane: None, }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
        match bits(word, 24, 8) {
        0x05 => decode_perm(word, out),
        0x25 => decode_pred(word, out),
        _ => {}
    }
}
#[inline] fn decode_perm(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let s1513 = bits(word, 13, 3); // word<15:13>
    match s1513 {
        0b011 if bit(word, 21) == 1 => {
            let mnem = match bits(word, 10, 3) {
                0b000 => Mnemonic::Zip1,
                0b001 => Mnemonic::Zip2,
                0b010 => Mnemonic::Uzp1,
                0b011 => Mnemonic::Uzp2,
                0b100 => Mnemonic::Trn1,
                0b101 => Mnemonic::Trn2,
                _ => return,
            };
            let a = arr(size);
            let zm = bits(word, 16, 5);
            let zn = bits(word, 5, 5);
            let zd = bits(word, 0, 5);
            out.set(Mnemonic::Zip1);
            out.set_alias(mnem);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
        0b001 if bit(word, 21) == 1 => {
            match bits(word, 10, 6) {
                0b001100 => {
                    let a = arr(size);
                    let zm = bits(word, 16, 5);
                    let zn = bits(word, 5, 5);
                    let zd = bits(word, 0, 5);
                    out.set(Mnemonic::Tbl);
                    out.set_alias(Mnemonic::Tbl);
                    out.push_operand(zreg(zd, a));
                    out.push_operand(zlist1(zn, a));
                    out.push_operand(zreg(zm, a));
                }
                0b001010 | 0b001011 => {
                    let a = arr(size);
                    let zm = bits(word, 16, 5);
                    let zn = bits(word, 5, 5);
                    let zd = bits(word, 0, 5);
                    if bit(word, 10) == 0 {
                        out.set(Mnemonic::Tbl);
                        out.set_alias(Mnemonic::Tbl);
                        out.push_operand(zreg(zd, a));
                        out.push_operand(zlist2(zn, a));
                        out.push_operand(zreg(zm, a));
                    } else {
                        out.set(Mnemonic::Tbx);
                        out.set_alias(Mnemonic::Tbx);
                        out.push_operand(zreg(zd, a));
                        out.push_operand(zreg(zn, a));
                        out.push_operand(zreg(zm, a));
                    }
                }
                0b001101 => {
                    let a = arr(size);
                    let zm = bits(word, 16, 5);
                    let zn = bits(word, 5, 5);
                    let zd = bits(word, 0, 5);
                    out.set(Mnemonic::Tbxq);
                    out.push_operand(zreg(zd, a));
                    out.push_operand(zreg(zn, a));
                    out.push_operand(zreg(zm, a));
                }
                0b001110 => {
                    let op2016 = bits(word, 16, 5);
                    if op2016 == 0b11000 {
                        let a = arr(size);
                        let zn = bits(word, 5, 5);
                        let zd = bits(word, 0, 5);
                        out.set(Mnemonic::Rev);
                        out.set_alias(Mnemonic::Rev);
                        out.push_operand(zreg(zd, a));
                        out.push_operand(zreg(zn, a));
                    } else if bits(word, 18, 3) == 0b100 {
                        let u = bit(word, 17);
                        let h = bit(word, 16);
                        let src = match size {
                            1 => VA::Sb,
                            2 => VA::Sh,
                            3 => VA::Ss,
                            _ => return,
                        };
                        let a = arr(size);
                        let mnem = match (u, h) {
                            (0, 0) => Mnemonic::Sunpklo,
                            (0, 1) => Mnemonic::Sunpkhi,
                            (1, 0) => Mnemonic::Uunpklo,
                            _ => Mnemonic::Uunpkhi,
                        };
                        let zn = bits(word, 5, 5);
                        let zd = bits(word, 0, 5);
                        out.set(Mnemonic::Sunpkhi);
                        out.set_alias(mnem);
                        out.push_operand(zreg(zd, a));
                        out.push_operand(zreg(zn, src));
                    }
                }
                _ => {}
            }
        }
        0b000 => {
            if bits(word, 11, 2) <= 0b11
                && bits(word, 14, 2) == 0b00
                && bits(word, 13, 1) == 0
                && bit(word, 21) == 1
                && is_q_perm(word)
            {
                let fam = bits(word, 11, 2);
                let h = bit(word, 10);
                let mnem = match (fam, h) {
                    (0b00, 0) => Mnemonic::Zip1,
                    (0b00, 1) => Mnemonic::Zip2,
                    (0b01, 0) => Mnemonic::Uzp1,
                    (0b01, 1) => Mnemonic::Uzp2,
                    (0b11, 0) => Mnemonic::Trn1,
                    (0b11, 1) => Mnemonic::Trn2,
                    _ => return,
                };
                let zm = bits(word, 16, 5);
                let zn = bits(word, 5, 5);
                let zd = bits(word, 0, 5);
                out.set(Mnemonic::Zip1);
                out.set_alias(mnem);
                out.push_operand(zreg_q(zd));
                out.push_operand(zreg_q(zn));
                out.push_operand(zreg_q(zm));
                return;
            }
            if bit(word, 23) != 0 || bit(word, 21) != 1 { return; }
            if bit(word, 22) == 0 {
                decode_ext_des(word, out);
            } else {
                decode_ext_con(word, out);
            }
        }
        0b010 if bit(word, 21) == 1 => decode_pred_perm(word, out),
        0b100 | 0b101 if bit(word, 21) == 1 => decode_perm_misc(word, out),
        _ => {}
    }
}
#[inline] fn is_q_perm(word: u32) -> bool {
    bits(word, 22, 2) == 0b10
        && bit(word, 21) == 1
        && matches!(bits(word, 11, 2), 0b00 | 0b01 | 0b11)
}
#[inline] fn decode_pred_perm(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let pn = bits(word, 5, 4);
    let pd = bits(word, 0, 4);
    if bit(word, 4) != 0 || bit(word, 9) != 0 { return; }
    if bit(word, 20) == 0 {
        let mnem = match bits(word, 10, 3) {
            0b000 => Mnemonic::Zip1,
            0b001 => Mnemonic::Zip2,
            0b010 => Mnemonic::Uzp1,
            0b011 => Mnemonic::Uzp2,
            0b100 => Mnemonic::Trn1,
            0b101 => Mnemonic::Trn2,
            _ => return,
        };
        let a = arr(size);
        let pm = bits(word, 16, 4);
        out.set(Mnemonic::Zip1);
        out.set_alias(mnem);
        out.push_operand(preg_sz(pd, a));
        out.push_operand(preg_sz(pn, a));
        out.push_operand(preg_sz(pm, a));
        return;
    }
    if bits(word, 10, 3) != 0 { return; }
    let op2016 = bits(word, 16, 5);
    if op2016 == 0b10100 {
        let a = arr(size);
        out.set(Mnemonic::Rev);
        out.set_alias(Mnemonic::Rev);
        out.push_operand(preg_sz(pd, a));
        out.push_operand(preg_sz(pn, a));
    } else if bits(word, 17, 4) == 0b1000 && size == 0 {
        let hi = bit(word, 16) == 1;
        out.set(Mnemonic::Punpkhi);
        out.set_alias(if hi {
            Mnemonic::Punpkhi
        } else {
            Mnemonic::Punpklo
        });
        out.push_operand(preg_sz(pd, VA::Sh));
        out.push_operand(preg_sz(pn, VA::Sb));
    }
}
#[inline] fn decode_perm_misc(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let op2016 = bits(word, 16, 5);
    let pg = bits(word, 10, 3);
    let s1 = bits(word, 5, 5);
    let d = bits(word, 0, 5);
    if bits(word, 13, 3) == 0b101 {
        match op2016 {
            0b10000 | 0b10001 => {
                let b = bit(word, 16);
                let w = if size == 3 {
                    RegWidth::X64
                } else {
                    RegWidth::W32
                };
                out.set(Mnemonic::Clasta);
                out.set_alias(if b == 0 {
                    Mnemonic::Clasta
                } else {
                    Mnemonic::Clastb
                });
                out.push_operand(gpr(d, w));
                out.push_operand(preg(pg));
                out.push_operand(gpr(d, w));
                out.push_operand(zreg(s1, arr(size)));
            }
            0b00000 | 0b00001 => {
                let b = bit(word, 16);
                let w = if size == 3 {
                    RegWidth::X64
                } else {
                    RegWidth::W32
                };
                out.set(Mnemonic::Lasta);
                out.set_alias(if b == 0 {
                    Mnemonic::Lasta
                } else {
                    Mnemonic::Lastb
                });
                out.push_operand(gpr(d, w));
                out.push_operand(preg(pg));
                out.push_operand(zreg(s1, arr(size)));
            }
            0b01110 if size == 0 && bit(word, 21) == 1  => {
                out.set(Mnemonic::Revd);
                out.set_alias(Mnemonic::Revd);
                out.push_operand(zreg_q(d));
                out.push_operand(preg_q(pg, PredQual::Zeroing));
                out.push_operand(zreg_q(s1));
            }
            _ => {}
        }
        return;
    }
    match op2016 {
        0b00001 => {
            let a = if bit(word, 22) == 0 { VA::Ss } else { VA::Sd };
            out.set(Mnemonic::Compact);
            out.set_alias(Mnemonic::Compact);
            out.push_operand(zreg(d, a));
            out.push_operand(preg(pg));
            out.push_operand(zreg(s1, a));
        }
        0b01100 => {
            let a = arr(size);
            out.set(Mnemonic::Splice);
            out.set_alias(Mnemonic::Splice);
            out.push_operand(zreg(d, a));
            out.push_operand(preg(pg));
            out.push_operand(zreg(d, a));
            out.push_operand(zreg(s1, a));
        }
        0b01101 => {
            let a = arr(size);
            out.set(Mnemonic::Splice);
            out.set_alias(Mnemonic::Splice);
            out.push_operand(zreg(d, a));
            out.push_operand(preg(pg));
            out.push_operand(zlist2(s1, a));
        }
        0b01000 | 0b01001 => {
            let b = bit(word, 16);
            let a = arr(size);
            out.set(Mnemonic::Clasta);
            out.set_alias(if b == 0 {
                Mnemonic::Clasta
            } else {
                Mnemonic::Clastb
            });
            out.push_operand(zreg(d, a));
            out.push_operand(preg(pg));
            out.push_operand(zreg(d, a));
            out.push_operand(zreg(s1, a));
        }
        0b01010 | 0b01011 => {
            let b = bit(word, 16);
            out.set(Mnemonic::Clasta);
            out.set_alias(if b == 0 {
                Mnemonic::Clasta
            } else {
                Mnemonic::Clastb
            });
            out.push_operand(scalar_fp(d, size));
            out.push_operand(preg(pg));
            out.push_operand(scalar_fp(d, size));
            out.push_operand(zreg(s1, arr(size)));
        }
        0b00010 | 0b00011 => {
            let b = bit(word, 16);
            out.set(Mnemonic::Lasta);
            out.set_alias(if b == 0 {
                Mnemonic::Lasta
            } else {
                Mnemonic::Lastb
            });
            out.push_operand(scalar_fp(d, size));
            out.push_operand(preg(pg));
            out.push_operand(zreg(s1, arr(size)));
        }
        0b00100..=0b00110 => {
            let (mnem, min_size) = match op2016 {
                0b00100 => (Mnemonic::Revb, 1),
                0b00101 => (Mnemonic::Revh, 2),
                _ => (Mnemonic::Revw, 3),
            };
            if size < min_size { return; }
            let a = arr(size);
            out.set(Mnemonic::Revb);
            out.set_alias(mnem);
            out.push_operand(zreg(d, a));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(s1, a));
        }
        0b01110 => {
            if size != 0 || bit(word, 21) != 1 {
                return; // size field reserved; `<21>` must be 1.
            }
            out.set(Mnemonic::Revd);
            out.set_alias(Mnemonic::Revd);
            out.push_operand(zreg_q(d));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg_q(s1));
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
#[inline] fn decode_ext_des(word: u32, out: &mut Instruction) {
    let imm8h = bits(word, 16, 5);
    let imm8l = bits(word, 10, 3);
    let imm = (imm8h << 3) | imm8l;
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    out.set(Mnemonic::Ext);
    out.set_alias(Mnemonic::Ext);
    out.push_operand(zreg(zdn, VA::Sb));
    out.push_operand(zreg(zdn, VA::Sb));
    out.push_operand(zreg(zm, VA::Sb));
    out.push_operand(Operand::ImmUnsigned(imm as u64));
}
#[inline] fn decode_ext_con(word: u32, out: &mut Instruction) {
    let imm8h = bits(word, 16, 5);
    let imm8l = bits(word, 10, 3);
    let imm = (imm8h << 3) | imm8l;
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    out.set(Mnemonic::Ext);
    out.set_alias(Mnemonic::Ext);
    out.push_operand(zreg(zd, VA::Sb));
    out.push_operand(zlist2(zn, VA::Sb));
    out.push_operand(zreg(0, VA::Sb)); // Binary Ninja's spurious `z0.b`.
    out.push_operand(Operand::ImmUnsigned(imm as u64));
}
#[inline] fn decode_pred(word: u32, out: &mut Instruction) {
    match bits(word, 14, 2) {
        0b00 => {
            if bit(word, 13) == 0 {
                decode_while_dup(word, out);
            } else if bits(word, 10, 3) == 0b100 {
                decode_while_rw(word, out);
            } else {
                decode_cterm(word, out);
            }
        }
        0b01..=0b11 => {
            if true {
                decode_pext_ptrue_pn(word, out);
                if out.is_invalid() {
                    decode_while_pair_pn(word, out);
                }
            }
            if out.is_invalid() {
                decode_pred_misc(word, out);
            }
        }
        _ => {}
    }
}
#[inline] fn decode_while_pair_pn(word: u32, out: &mut Instruction) {
    if bits(word, 13, 3) != 0b010 && bits(word, 13, 3) != 0b011 { return; }
    if bit(word, 21) != 1 || bit(word, 4) != 1 { return; }
    let size = bits(word, 22, 2);
    let a = arr(size);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let u = bit(word, 11);
    let lt = bit(word, 10);
    let is_pair = bit(word, 12) == 1;
    if is_pair && bit(word, 13) != 0 { return; }
    let eq = if is_pair { bit(word, 0) } else { bit(word, 3) };
    let mnem = match (u, lt, eq) {
        (0, 1, 0) => Mnemonic::Whilelt,
        (0, 1, 1) => Mnemonic::Whilele,
        (1, 1, 0) => Mnemonic::Whilelo,
        (1, 1, 1) => Mnemonic::Whilels,
        (0, 0, 0) => Mnemonic::Whilege,
        (0, 0, 1) => Mnemonic::Whilegt,
        (1, 0, 1) => Mnemonic::Whilehi,
        _ => Mnemonic::Whilehs,
    };
    if is_pair {
        let k = bits(word, 1, 3);
        let first = (2 * k) & 0xf;
        out.set(Mnemonic::Whilege);
        out.set_alias(mnem);
        out.push_operand(pred_pair(first, a));
    } else {
        let pn = 8 + bits(word, 0, 3);
        out.set(Mnemonic::Whilege);
        out.set_alias(mnem);
        out.push_operand(Operand::PredCounter { reg: P[(pn & 0xf) as usize], zeroing: false, arr: Some(a), index: None, });
    }
    out.push_operand(gpr(rn, RegWidth::X64));
    out.push_operand(gpr(rm, RegWidth::X64));
    if !is_pair {
        let mul = if bit(word, 13) == 1 { 4 } else { 2 };
        out.push_operand(Operand::VlMul(mul));
    }
}
#[inline] fn decode_pext_ptrue_pn(word: u32, out: &mut Instruction) {
    if bit(word, 21) != 1 || bits(word, 16, 5) != 0 || bits(word, 14, 2) != 0b01 { return; }
    let size = bits(word, 22, 2);
    let a = arr(size);
    match bits(word, 11, 5) {
        0b01110 => {
            if bit(word, 4) != 1 { return; }
            let pnn = 8 + bits(word, 5, 3);
            if bit(word, 10) == 0 {
                let index = bits(word, 8, 2) as u8;
                let src = Operand::PredCounter { reg: P[(pnn & 0xf) as usize], zeroing: false, arr: None, index: Some(index), };
                let pd = bits(word, 0, 4);
                out.set(Mnemonic::Pext);
                out.set_alias(Mnemonic::Pext);
                out.push_operand(preg_sz(pd, a));
                out.push_operand(src);
            } else {
                if bit(word, 9) != 0 { return; }
                let index = bit(word, 8) as u8;
                let src = Operand::PredCounter { reg: P[(pnn & 0xf) as usize], zeroing: false, arr: None, index: Some(index), };
                let pd = bits(word, 0, 4);
                out.set(Mnemonic::Pext);
                out.set_alias(Mnemonic::Pext);
                out.push_operand(pred_pair(pd, a));
                out.push_operand(src);
            }
        }
        0b01111 => {
            if bits(word, 4, 7) != 0b0000001 { return; }
            let pnd = 8 + bits(word, 0, 3);
            if bit(word, 3) != 0 { return; }
            out.set(Mnemonic::Ptrue);
            out.set_alias(Mnemonic::Ptrue);
            out.push_operand(Operand::PredCounter { reg: P[(pnd & 0xf) as usize], zeroing: false, arr: Some(a), index: None, });
        }
        _ => {}
    }
}
#[inline] fn pred_pair(first: u32, a: VA) -> Operand {
    Operand::MultiReg {
        regs: [
            P[(first & 0xf) as usize],
            P[((first + 1) & 0xf) as usize],
            Register::None,
            Register::None,
        ],
        count: 2,
        arr: Some(a),
        lane: None,
    }
}
#[inline] fn decode_while_dup(word: u32, out: &mut Instruction) {
    if bit(word, 21) != 1 { return; }
    let size = bits(word, 22, 2);
    let a = arr(size);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let pd = bits(word, 0, 4);
    let sf = bit(word, 12);
    let w = if sf == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    let u = bit(word, 11);
    let lt = bit(word, 10);
    let eq = bit(word, 4);
    let mnem = match (u, lt, eq) {
        (0, 1, 0) => Mnemonic::Whilelt,
        (0, 1, 1) => Mnemonic::Whilele,
        (1, 1, 0) => Mnemonic::Whilelo,
        (1, 1, 1) => Mnemonic::Whilels,
        (0, 0, 0) => Mnemonic::Whilege,
        (0, 0, 1) => Mnemonic::Whilegt,
        (1, 0, 1) => Mnemonic::Whilehi,
        (1, 0, 0) => Mnemonic::Whilehs,
        _ => return,
    };
    out.set(Mnemonic::Whilelt);
    out.set_alias(mnem);
    out.push_operand(preg_sz(pd, a));
    out.push_operand(gpr(rn, w));
    out.push_operand(gpr(rm, w));
}
#[inline] fn decode_while_rw(word: u32, out: &mut Instruction) {
    if bit(word, 21) != 1 { return; }
    let a = arr(bits(word, 22, 2));
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let pd = bits(word, 0, 4);
    let rw = bit(word, 4);
    out.set(Mnemonic::Whilerw);
    out.set_alias(if rw == 1 {
        Mnemonic::Whilerw
    } else {
        Mnemonic::Whilewr
    });
    out.push_operand(preg_sz(pd, a));
    out.push_operand(gpr(rn, RegWidth::X64));
    out.push_operand(gpr(rm, RegWidth::X64));
}
#[inline] fn decode_cterm(word: u32, out: &mut Instruction) {
    if bit(word, 23) != 1 || bits(word, 10, 6) != 0b001000 || bits(word, 0, 4) != 0 { return; }
    let sz = bit(word, 22);
    let w = if sz == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let op = bit(word, 4);
    out.set(Mnemonic::Ctermeq);
    out.set_alias(if op == 0 {
        Mnemonic::Ctermeq
    } else {
        Mnemonic::Ctermne
    });
    out.push_operand(gpr(rn, w));
    out.push_operand(gpr(rm, w));
}
#[inline] fn decode_pred_misc(word: u32, out: &mut Instruction) {
    decode_pred_gen(word, out);
    if !out.is_invalid() { return; }
    if bits(word, 14, 2) == 0b11 {
        decode_brkp(word, out);
        return;
    }
    decode_break(word, out);
    if !out.is_invalid() { return; }
    if bit(word, 21) == 1 && decode_dup_pred(word, out) { return; }
    if bits(word, 14, 2) != 0b01 || bits(word, 20, 2) != 0b00 { return; }
    let pm = bits(word, 16, 4);
    let pg = bits(word, 10, 4);
    let pn = bits(word, 5, 4);
    let pd = bits(word, 0, 4);
    let op = bit(word, 23);
    let s = bit(word, 22);
    let o2 = bit(word, 9);
    let o3 = bit(word, 4);
    let key = (op << 3) | (s << 2) | (o2 << 1) | o3;
    if key == 0b0011 {
        if pm == pd {
            out.set(Mnemonic::Sel);
            out.set_alias(Mnemonic::Mov);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(preg_sz(pn, VA::Sb));
        } else {
            out.set(Mnemonic::Sel);
            out.set_alias(Mnemonic::Sel);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg(pg));
            out.push_operand(preg_sz(pn, VA::Sb));
            out.push_operand(preg_sz(pm, VA::Sb));
        }
        return;
    }
    let mnem = match key {
        0b0000 => Mnemonic::And,
        0b0001 => Mnemonic::Bic,
        0b0010 => Mnemonic::Eor,
        0b0100 => Mnemonic::Ands,
        0b0101 => Mnemonic::Bics,
        0b0110 => Mnemonic::Eors,
        0b1000 => Mnemonic::Orr,
        0b1001 => Mnemonic::Orn,
        0b1010 => Mnemonic::Nor,
        0b1011 => Mnemonic::Nand,
        0b1100 => Mnemonic::Orrs,
        0b1101 => Mnemonic::Orns,
        0b1110 => Mnemonic::Nors,
        0b1111 => Mnemonic::Nands,
        _ => return,
    };
    emit_pred_logical(out, mnem, pd, pg, pn, pm);
}
#[inline] fn decode_dup_pred(word: u32, out: &mut Instruction) -> bool {
    if bits(word, 14, 2) != 0b01 || bit(word, 9) != 0 || bit(word, 4) != 0 { return false; }
    let tsz = (bits(word, 22, 2) << 3) | bits(word, 18, 3);
    if tsz == 0 {
        return false; // reserved
    }
    let esize = tsz.trailing_zeros(); // 0=>.b,1=>.h,2=>.s,3=>.d
    let a = match esize {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        3 => VA::Sd,
        _ => return false, // `tsz==10000`: no element marker, reserved
    };
    let imm = (tsz >> (esize + 1)) as i64;
    let wv = 12 + bits(word, 16, 2); // W12..W15
    let pm = bits(word, 5, 4);
    let pn = bits(word, 10, 4);
    let pd = bits(word, 0, 4);
    out.set(Mnemonic::Psel);
    out.push_operand(preg(pd));
    out.push_operand(preg(pn));
    out.push_operand(Operand::IndexedElement {
        reg: P[(pm & 0xf) as usize],
        arr: Some(a),
        index: gp_register(false, RegWidth::W32, wv as u8),
        imm,
    });
    true
}
#[inline] fn emit_pred_logical(out: &mut Instruction, mnem: Mnemonic, pd: u32, pg: u32, pn: u32, pm: u32) {
    out.set(Mnemonic::And);
    match mnem {
        Mnemonic::Orr if pg == pn && pn == pm => {
            out.set_alias(Mnemonic::Mov);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        Mnemonic::Orrs if pg == pn && pn == pm => {
            out.set_alias(Mnemonic::Movs);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        Mnemonic::And if pn == pm => {
            out.set_alias(Mnemonic::Mov);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        Mnemonic::Ands if pn == pm => {
            out.set_alias(Mnemonic::Movs);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        Mnemonic::Eor if pm == pg => {
            out.set_alias(Mnemonic::Not);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        Mnemonic::Eors if pm == pg => {
            out.set_alias(Mnemonic::Nots);
            out.push_operand(preg_sz(pd, VA::Sb));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(preg_sz(pn, VA::Sb));
            return;
        }
        _ => {}
    }
    out.set_alias(mnem);
    out.push_operand(preg_sz(pd, VA::Sb));
    out.push_operand(preg_q(pg, PredQual::Zeroing));
    out.push_operand(preg_sz(pn, VA::Sb));
    out.push_operand(preg_sz(pm, VA::Sb));
}
#[inline] fn decode_brkp(word: u32, out: &mut Instruction) {
    if bits(word, 20, 2) != 0b00 || bit(word, 23) != 0 || bit(word, 9) != 0 { return; }
    let s = bit(word, 22);
    let b = bit(word, 4);
    let pm = bits(word, 16, 4);
    let pg = bits(word, 10, 4);
    let pn = bits(word, 5, 4);
    let pd = bits(word, 0, 4);
    let mnem = match (b, s) {
        (0, 0) => Mnemonic::Brkpa,
        (0, 1) => Mnemonic::Brkpas,
        (1, 0) => Mnemonic::Brkpb,
        _ => Mnemonic::Brkpbs,
    };
    out.set(Mnemonic::Brkpa);
    out.set_alias(mnem);
    out.push_operand(preg_sz(pd, VA::Sb));
    out.push_operand(preg_q(pg, PredQual::Zeroing));
    out.push_operand(preg_sz(pn, VA::Sb));
    out.push_operand(preg_sz(pm, VA::Sb));
}
#[inline] fn decode_break(word: u32, out: &mut Instruction) {
    let pg = bits(word, 10, 4);
    let pn = bits(word, 5, 4);
    let pd = bits(word, 0, 4);
    if bits(word, 16, 6) == 0b010000 && bits(word, 14, 2) == 0b01 && bit(word, 9) == 0 {
        let bb = bit(word, 23); // 0=A,1=B
        let s = bit(word, 22);
        let mnem = match (bb, s) {
            (0, 0) => Mnemonic::Brka,
            (0, 1) => Mnemonic::Brkas,
            (1, 0) => Mnemonic::Brkb,
            _ => Mnemonic::Brkbs,
        };
        let m = bit(word, 4);
        if s == 1 && m == 1 { return; }
        let q = if s == 0 && m == 1 {
            PredQual::Merging
        } else {
            PredQual::Zeroing
        };
        out.set(Mnemonic::Brka);
        out.set_alias(mnem);
        out.push_operand(preg_sz(pd, VA::Sb));
        out.push_operand(preg_q(pg, q));
        out.push_operand(preg_sz(pn, VA::Sb));
        return;
    }
    if bits(word, 16, 6) == 0b011000
        && bits(word, 14, 2) == 0b01
        && bit(word, 9) == 0
        && bit(word, 4) == 0
        && bit(word, 23) == 0
    {
        let s = bit(word, 22);
        out.set(Mnemonic::Brkn);
        out.set_alias(if s == 0 {
            Mnemonic::Brkn
        } else {
            Mnemonic::Brkns
        });
        out.push_operand(preg_sz(pd, VA::Sb));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(preg_sz(pn, VA::Sb));
        out.push_operand(preg_sz(pd, VA::Sb));
    }
}
#[inline] fn decode_pred_gen(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if word & 0x00FF_FFFF == 0x002C_9000 {
        out.set(Mnemonic::Setffr);
        out.set_alias(Mnemonic::Setffr);
        return;
    }
    if bits(word, 12, 12) == 0b001010001001 && bits(word, 9, 3) == 0 && bits(word, 0, 5) == 0 {
        let pn = bits(word, 5, 4);
        out.set(Mnemonic::Wrffr);
        out.set_alias(Mnemonic::Wrffr);
        out.push_operand(preg_sz(pn, VA::Sb));
        return;
    }
    if bits(word, 4, 20) == 0b00011000111001000000 {
        let pd = bits(word, 0, 4);
        out.set(Mnemonic::Pfalse);
        out.set_alias(Mnemonic::Pfalse);
        out.push_operand(preg_sz(pd, VA::Sb));
        return;
    }
    if bits(word, 4, 20) == 0b00011001111100000000 {
        let pd = bits(word, 0, 4);
        out.set(Mnemonic::Rdffr);
        out.set_alias(Mnemonic::Rdffr);
        out.push_operand(preg_sz(pd, VA::Sb));
        return;
    }
    if bit(word, 23) == 0
        && bits(word, 16, 6) == 0b011000
        && bits(word, 9, 7) == 0b1111000
        && bit(word, 4) == 0
    {
        let s = bit(word, 22);
        let pg = bits(word, 5, 4);
        let pd = bits(word, 0, 4);
        out.set(Mnemonic::Rdffr);
        out.set_alias(if s == 0 {
            Mnemonic::Rdffr
        } else {
            Mnemonic::Rdffrs
        });
        out.push_operand(preg_sz(pd, VA::Sb));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        return;
    }
    if bits(word, 16, 8) == 0b01010000
        && bits(word, 14, 2) == 0b11
        && bit(word, 9) == 0
        && bits(word, 0, 5) == 0
    {
        let pg = bits(word, 10, 4);
        let pn = bits(word, 5, 4);
        out.set(Mnemonic::Ptest);
        out.set_alias(Mnemonic::Ptest);
        out.push_operand(preg(pg));
        out.push_operand(preg_sz(pn, VA::Sb));
        return;
    }
    if bits(word, 16, 8) == 0b01011000 && bits(word, 9, 7) == 0b1100000 && bit(word, 4) == 0 {
        let pg = bits(word, 5, 4);
        let pdn = bits(word, 0, 4);
        out.set(Mnemonic::Pfirst);
        out.set_alias(Mnemonic::Pfirst);
        out.push_operand(preg_sz(pdn, VA::Sb));
        out.push_operand(preg(pg));
        out.push_operand(preg_sz(pdn, VA::Sb));
        return;
    }
    if bits(word, 16, 6) == 0b011001
        && bits(word, 11, 5) == 0b11000
        && bit(word, 10) == 1
        && bit(word, 9) == 0
        && bit(word, 4) == 0
    {
        let a = arr(size);
        let pg = bits(word, 5, 4);
        let pdn = bits(word, 0, 4);
        out.set(Mnemonic::Pnext);
        out.set_alias(Mnemonic::Pnext);
        out.push_operand(preg_sz(pdn, a));
        out.push_operand(preg(pg));
        out.push_operand(preg_sz(pdn, a));
        return;
    }
    if bit(word, 21) == 0
        && bits(word, 17, 4) == 0b1100
        && bits(word, 11, 5) == 0b11100
        && bit(word, 10) == 0
        && bit(word, 4) == 0
    {
        let s = bit(word, 16);
        let a = arr(size);
        let pattern = bits(word, 5, 5);
        let pd = bits(word, 0, 4);
        out.set(Mnemonic::Ptrue);
        out.set_alias(if s == 0 {
            Mnemonic::Ptrue
        } else {
            Mnemonic::Ptrues
        });
        out.push_operand(preg_sz(pd, a));
        push_pattern(out, pattern);
    }
}
#[inline] fn push_pattern(out: &mut Instruction, pattern: u32) {
    if pattern & 0x1f != 0x1f { out.push_operand(Operand::SvePattern((pattern & 0x1f) as u8)); }
}
