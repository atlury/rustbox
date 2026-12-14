use crate::decode::bits::{bit, bits};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{MemIndexMode, Operand};
use crate::register::{gp_register, RegWidth};
#[inline] fn mem_bang(n: u32) -> Operand {
    Operand::MemImm {
        base: gp_register(false, RegWidth::X64, (n & 0x1f) as u8),
        imm: 0,
        mode: MemIndexMode::PreNoOffset,
    }
}
#[inline] fn reg_bang(n: u32) -> Operand {
    Operand::RegBang(gp_register(false, RegWidth::X64, (n & 0x1f) as u8))
}
#[inline] fn x_reg(n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(false, RegWidth::X64, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] pub fn decode(word: u32, out: &mut Instruction) {
    if bits(word, 30, 2) != 0b00 || bits(word, 24, 2) != 0b01 || bits(word, 10, 2) != 0b01 { return; }
    let family = bit(word, 26); // 0 = CPYF/SET, 1 = CPY/SETG
    let op1 = bits(word, 21, 3);
    let op2 = bits(word, 12, 4);
    let rn = bits(word, 16, 5); // src (copy) / value (set)
    let rs = bits(word, 5, 5); //  size / count
    let rd = bits(word, 0, 5); //  dst
    let code = match (family, op1, op2) {
        (0, 0, 0) => Mnemonic::Cpyfp,
        (0, 0, 1) => Mnemonic::Cpyfpwt,
        (0, 0, 2) => Mnemonic::Cpyfprt,
        (0, 0, 3) => Mnemonic::Cpyfpt,
        (0, 0, 4) => Mnemonic::Cpyfpwn,
        (0, 0, 5) => Mnemonic::Cpyfpwtwn,
        (0, 0, 6) => Mnemonic::Cpyfprtwn,
        (0, 0, 7) => Mnemonic::Cpyfptwn,
        (0, 0, 8) => Mnemonic::Cpyfprn,
        (0, 0, 9) => Mnemonic::Cpyfpwtrn,
        (0, 0, 10) => Mnemonic::Cpyfprtrn,
        (0, 0, 11) => Mnemonic::Cpyfptrn,
        (0, 0, 12) => Mnemonic::Cpyfpn,
        (0, 0, 13) => Mnemonic::Cpyfpwtn,
        (0, 0, 14) => Mnemonic::Cpyfprtn,
        (0, 0, 15) => Mnemonic::Cpyfptn,
        (0, 2, 0) => Mnemonic::Cpyfm,
        (0, 2, 1) => Mnemonic::Cpyfmwt,
        (0, 2, 2) => Mnemonic::Cpyfmrt,
        (0, 2, 3) => Mnemonic::Cpyfmt,
        (0, 2, 4) => Mnemonic::Cpyfmwn,
        (0, 2, 5) => Mnemonic::Cpyfmwtwn,
        (0, 2, 6) => Mnemonic::Cpyfmrtwn,
        (0, 2, 7) => Mnemonic::Cpyfmtwn,
        (0, 2, 8) => Mnemonic::Cpyfmrn,
        (0, 2, 9) => Mnemonic::Cpyfmwtrn,
        (0, 2, 10) => Mnemonic::Cpyfmrtrn,
        (0, 2, 11) => Mnemonic::Cpyfmtrn,
        (0, 2, 12) => Mnemonic::Cpyfmn,
        (0, 2, 13) => Mnemonic::Cpyfmwtn,
        (0, 2, 14) => Mnemonic::Cpyfmrtn,
        (0, 2, 15) => Mnemonic::Cpyfmtn,
        (0, 4, 0) => Mnemonic::Cpyfe,
        (0, 4, 1) => Mnemonic::Cpyfewt,
        (0, 4, 2) => Mnemonic::Cpyfert,
        (0, 4, 3) => Mnemonic::Cpyfet,
        (0, 4, 4) => Mnemonic::Cpyfewn,
        (0, 4, 5) => Mnemonic::Cpyfewtwn,
        (0, 4, 6) => Mnemonic::Cpyfertwn,
        (0, 4, 7) => Mnemonic::Cpyfetwn,
        (0, 4, 8) => Mnemonic::Cpyfern,
        (0, 4, 9) => Mnemonic::Cpyfewtrn,
        (0, 4, 10) => Mnemonic::Cpyfertrn,
        (0, 4, 11) => Mnemonic::Cpyfetrn,
        (0, 4, 12) => Mnemonic::Cpyfen,
        (0, 4, 13) => Mnemonic::Cpyfewtn,
        (0, 4, 14) => Mnemonic::Cpyfertn,
        (0, 4, 15) => Mnemonic::Cpyfetn,
        (0, 6, 0) => Mnemonic::Setp,
        (0, 6, 1) => Mnemonic::Setpt,
        (0, 6, 2) => Mnemonic::Setpn,
        (0, 6, 3) => Mnemonic::Setptn,
        (0, 6, 4) => Mnemonic::Setm,
        (0, 6, 5) => Mnemonic::Setmt,
        (0, 6, 6) => Mnemonic::Setmn,
        (0, 6, 7) => Mnemonic::Setmtn,
        (0, 6, 8) => Mnemonic::Sete,
        (0, 6, 9) => Mnemonic::Setet,
        (0, 6, 10) => Mnemonic::Seten,
        (0, 6, 11) => Mnemonic::Setetn,
        (1, 0, 0) => Mnemonic::Cpyp,
        (1, 0, 1) => Mnemonic::Cpypwt,
        (1, 0, 2) => Mnemonic::Cpyprt,
        (1, 0, 3) => Mnemonic::Cpypt,
        (1, 0, 4) => Mnemonic::Cpypwn,
        (1, 0, 5) => Mnemonic::Cpypwtwn,
        (1, 0, 6) => Mnemonic::Cpyprtwn,
        (1, 0, 7) => Mnemonic::Cpyptwn,
        (1, 0, 8) => Mnemonic::Cpyprn,
        (1, 0, 9) => Mnemonic::Cpypwtrn,
        (1, 0, 10) => Mnemonic::Cpyprtrn,
        (1, 0, 11) => Mnemonic::Cpyptrn,
        (1, 0, 12) => Mnemonic::Cpypn,
        (1, 0, 13) => Mnemonic::Cpypwtn,
        (1, 0, 14) => Mnemonic::Cpyprtn,
        (1, 0, 15) => Mnemonic::Cpyptn,
        (1, 2, 0) => Mnemonic::Cpym,
        (1, 2, 1) => Mnemonic::Cpymwt,
        (1, 2, 2) => Mnemonic::Cpymrt,
        (1, 2, 3) => Mnemonic::Cpymt,
        (1, 2, 4) => Mnemonic::Cpymwn,
        (1, 2, 5) => Mnemonic::Cpymwtwn,
        (1, 2, 6) => Mnemonic::Cpymrtwn,
        (1, 2, 7) => Mnemonic::Cpymtwn,
        (1, 2, 8) => Mnemonic::Cpymrn,
        (1, 2, 9) => Mnemonic::Cpymwtrn,
        (1, 2, 10) => Mnemonic::Cpymrtrn,
        (1, 2, 11) => Mnemonic::Cpymtrn,
        (1, 2, 12) => Mnemonic::Cpymn,
        (1, 2, 13) => Mnemonic::Cpymwtn,
        (1, 2, 14) => Mnemonic::Cpymrtn,
        (1, 2, 15) => Mnemonic::Cpymtn,
        (1, 4, 0) => Mnemonic::Cpye,
        (1, 4, 1) => Mnemonic::Cpyewt,
        (1, 4, 2) => Mnemonic::Cpyert,
        (1, 4, 3) => Mnemonic::Cpyet,
        (1, 4, 4) => Mnemonic::Cpyewn,
        (1, 4, 5) => Mnemonic::Cpyewtwn,
        (1, 4, 6) => Mnemonic::Cpyertwn,
        (1, 4, 7) => Mnemonic::Cpyetwn,
        (1, 4, 8) => Mnemonic::Cpyern,
        (1, 4, 9) => Mnemonic::Cpyewtrn,
        (1, 4, 10) => Mnemonic::Cpyertrn,
        (1, 4, 11) => Mnemonic::Cpyetrn,
        (1, 4, 12) => Mnemonic::Cpyen,
        (1, 4, 13) => Mnemonic::Cpyewtn,
        (1, 4, 14) => Mnemonic::Cpyertn,
        (1, 4, 15) => Mnemonic::Cpyetn,
        (1, 6, 0) => Mnemonic::Setgp,
        (1, 6, 1) => Mnemonic::Setgpt,
        (1, 6, 2) => Mnemonic::Setgpn,
        (1, 6, 3) => Mnemonic::Setgptn,
        (1, 6, 4) => Mnemonic::Setgm,
        (1, 6, 5) => Mnemonic::Setgmt,
        (1, 6, 6) => Mnemonic::Setgmn,
        (1, 6, 7) => Mnemonic::Setgmtn,
        (1, 6, 8) => Mnemonic::Setge,
        (1, 6, 9) => Mnemonic::Setget,
        (1, 6, 10) => Mnemonic::Setgen,
        (1, 6, 11) => Mnemonic::Setgetn,
        _ => return,
    };
    if rd == rs || rd == rn || rs == rn || rd == 31 { return; }
    let is_set = op1 == 6;
    if is_set {
        out.set(code);
        out.push_operand(mem_bang(rd));
        out.push_operand(reg_bang(rs));
        out.push_operand(x_reg(rn));
    } else {
        if rn == 31 { return; }
        out.set(code);
        out.push_operand(mem_bang(rd));
        out.push_operand(mem_bang(rn));
        out.push_operand(reg_bang(rs));
    }
}
#[inline] pub fn decode_setg_option(word: u32, out: &mut Instruction) {
    if bits(word, 16, 5) != 0b11111 { return; }
    let op2 = bits(word, 12, 4);
    let rs = bits(word, 5, 5); // size / count
    let rd = bits(word, 0, 5); // dst
    let code = match op2 {
        0 => Mnemonic::Setgop,
        1 => Mnemonic::Setgopt,
        2 => Mnemonic::Setgopn,
        3 => Mnemonic::Setgoptn,
        4 => Mnemonic::Setgom,
        5 => Mnemonic::Setgomt,
        6 => Mnemonic::Setgomn,
        7 => Mnemonic::Setgomtn,
        8 => Mnemonic::Setgoe,
        9 => Mnemonic::Setgoet,
        10 => Mnemonic::Setgoen,
        11 => Mnemonic::Setgoetn,
        _ => return,
    };
    if rd == 31 || rd == rs { return; }
    out.set(code);
    out.push_operand(mem_bang(rd));
    out.push_operand(reg_bang(rs));
}
