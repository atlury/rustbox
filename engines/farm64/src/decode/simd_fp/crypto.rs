use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::Register;
const V: [Register; 32] = crate::register::BANK_V;
const SR: [Register; 32] = crate::register::BANK_S;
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
#[inline] fn qreg(n: u32) -> Operand {
    plain(QR[(n & 0x1f) as usize])
}
#[inline] fn sreg(n: u32) -> Operand {
    plain(SR[(n & 0x1f) as usize])
}
#[inline] pub fn decode(
    word: u32,
    op0: u32,
    op1: u32,
    op2: u32,
    op3: u32,
    out: &mut Instruction,
) -> bool {
        if op0 == 4 && (op1 & 2) == 0 && (op2 & 7) == 5 && (op3 & 0x183) == 2 {
        decode_aes(word, out);
        return true;
    }
    if op0 == 5 && (op1 & 2) == 0 && (op2 & 4) == 0 && (op3 & 0x23) == 0 {
        decode_sha3(word, out);
        return true;
    }
    if op0 == 5 && (op1 & 2) == 0 && (op2 & 7) == 5 && (op3 & 0x183) == 2 {
        decode_sha2(word, out);
        return true;
    }
    if op0 == 12 {
        if op1 == 0 && (op2 & 12) == 8 && (op3 & 0x30) == 0x20 {
            decode_sm3tt(word, out);
            return true;
        }
        if op1 == 0 && (op2 & 12) == 12 && (op3 & 0x2c) == 0x20 {
            decode_sha512_3(word, out);
            return true;
        }
        if op1 == 0 && (op3 & 0x20) == 0 {
            decode_crypto4(word, out);
            return true;
        }
        if op1 == 1 && (op2 & 12) == 0 {
            decode_xar(word, out);
            return true;
        }
        if op1 == 1 && op2 == 8 && (op3 & 0x1fc) == 0x20 {
            decode_sha512_2(word, out);
            return true;
        }
    }
    false
}
fn decode_aes(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 5);
    if size != 0 { return; }
    let code = match opcode {
        4 => Mnemonic::Aese,
        5 => Mnemonic::Aesd,
        6 => Mnemonic::Aesmc,
        7 => Mnemonic::Aesimc,
        _ => return,
    };
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    out.set(code);
    out.push_operand(vreg(rd, VA::V16B));
    out.push_operand(vreg(rn, VA::V16B));
}
fn decode_sha3(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 3);
    if size != 0 { return; }
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match opcode {
        0..=2 => {
            let code = match opcode {
                0 => Mnemonic::Sha1c,
                1 => Mnemonic::Sha1p,
                _ => Mnemonic::Sha1m,
            };
            out.set(code);
            out.push_operand(qreg(rd));
            out.push_operand(sreg(rn));
            out.push_operand(vreg(rm, VA::V4S));
        }
        3 => {
            out.set(Mnemonic::Sha1su0);
            out.push_operand(vreg(rd, VA::V4S));
            out.push_operand(vreg(rn, VA::V4S));
            out.push_operand(vreg(rm, VA::V4S));
        }
        4 | 5 => {
            out.set(if opcode == 4 {
                Mnemonic::Sha256h
            } else {
                Mnemonic::Sha256h2
            });
            out.push_operand(qreg(rd));
            out.push_operand(qreg(rn));
            out.push_operand(vreg(rm, VA::V4S));
        }
        6 => {
            out.set(Mnemonic::Sha256su1);
            out.push_operand(vreg(rd, VA::V4S));
            out.push_operand(vreg(rn, VA::V4S));
            out.push_operand(vreg(rm, VA::V4S));
        }
        _ => {}
    }
}
fn decode_sha2(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opcode = bits(word, 12, 5);
    if size != 0 { return; }
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match opcode {
        0 => {
            out.set(Mnemonic::Sha1h);
            out.push_operand(sreg(rd));
            out.push_operand(sreg(rn));
        }
        1 => {
            out.set(Mnemonic::Sha1su1);
            out.push_operand(vreg(rd, VA::V4S));
            out.push_operand(vreg(rn, VA::V4S));
        }
        2 => {
            out.set(Mnemonic::Sha256su0);
            out.push_operand(vreg(rd, VA::V4S));
            out.push_operand(vreg(rn, VA::V4S));
        }
        _ => {}
    }
}
fn decode_sha512_3(word: u32, out: &mut Instruction) {
    let o = bit(word, 14);
    let opcode = bits(word, 10, 2);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if o == 0 {
        match opcode {
            0 | 1 => {
                out.set(if opcode == 0 {
                    Mnemonic::Sha512h
                } else {
                    Mnemonic::Sha512h2
                });
                out.push_operand(qreg(rd));
                out.push_operand(qreg(rn));
                out.push_operand(vreg(rm, VA::V2D));
            }
            2 => {
                out.set(Mnemonic::Sha512su1);
                out.push_operand(vreg(rd, VA::V2D));
                out.push_operand(vreg(rn, VA::V2D));
                out.push_operand(vreg(rm, VA::V2D));
            }
            _ => {
                out.set(Mnemonic::Rax1);
                out.push_operand(vreg(rd, VA::V2D));
                out.push_operand(vreg(rn, VA::V2D));
                out.push_operand(vreg(rm, VA::V2D));
            }
        }
    } else {
        match opcode {
            0 | 1 => {
                out.set(if opcode == 0 {
                    Mnemonic::Sm3partw1
                } else {
                    Mnemonic::Sm3partw2
                });
                out.push_operand(vreg(rd, VA::V4S));
                out.push_operand(vreg(rn, VA::V4S));
                out.push_operand(vreg(rm, VA::V4S));
            }
            2 => {
                out.set(Mnemonic::Sm4ekey);
                out.push_operand(vreg(rd, VA::V4S));
                out.push_operand(vreg(rn, VA::V4S));
                out.push_operand(vreg(rm, VA::V4S));
            }
            _ => {}
        }
    }
}
fn decode_sha512_2(word: u32, out: &mut Instruction) {
    let opcode = bits(word, 10, 2);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    match opcode {
        0 => {
            out.set(Mnemonic::Sha512su0);
            out.push_operand(vreg(rd, VA::V2D));
            out.push_operand(vreg(rn, VA::V2D));
        }
        1 => {
            out.set(Mnemonic::Sm4e);
            out.push_operand(vreg(rd, VA::V4S));
            out.push_operand(vreg(rn, VA::V4S));
        }
        _ => {}
    }
}
fn decode_crypto4(word: u32, out: &mut Instruction) {
    let op0 = bits(word, 21, 2);
    let rm = bits(word, 16, 5);
    let ra = bits(word, 10, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let (code, arr) = match op0 {
        0 => (Mnemonic::Eor3, VA::V16B),
        1 => (Mnemonic::Bcax, VA::V16B),
        2 => (Mnemonic::Sm3ss1, VA::V4S),
        _ => return,
    };
    out.set(code);
    out.push_operand(vreg(rd, arr));
    out.push_operand(vreg(rn, arr));
    out.push_operand(vreg(rm, arr));
    out.push_operand(vreg(ra, arr));
}
fn decode_sm3tt(word: u32, out: &mut Instruction) {
    let opcode = bits(word, 10, 2);
    let imm2 = bits(word, 12, 2) as u8;
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let code = match opcode {
        0 => Mnemonic::Sm3tt1a,
        1 => Mnemonic::Sm3tt1b,
        2 => Mnemonic::Sm3tt2a,
        _ => Mnemonic::Sm3tt2b,
    };
    out.set(code);
    out.push_operand(vreg(rd, VA::V4S));
    out.push_operand(vreg(rn, VA::V4S));
    out.push_operand(vreg_idx(rm, VA::Ss, imm2));
}
fn decode_xar(word: u32, out: &mut Instruction) {
    let rm = bits(word, 16, 5);
    let imm6 = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    out.set(Mnemonic::Xar);
    out.push_operand(vreg(rd, VA::V2D));
    out.push_operand(vreg(rn, VA::V2D));
    out.push_operand(vreg(rm, VA::V2D));
    out.push_operand(Operand::ImmUnsigned(imm6 as u64));
}
