use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{MemIndexMode, Operand};
use crate::register::{gp_register, RegWidth, Register};
#[rustfmt::skip]
const V: [Register; 32] = crate::register::BANK_V;
#[inline] fn vlist(first: u32, count: u8, arr: VectorArrangement, lane: Option<u8>) -> Operand {
    let count = count.clamp(1, 4);
    let mut regs = [Register::None; 4];
    let mut i = 0u32;
    while i < count as u32 {
        regs[i as usize] = V[((first + i) & 0x1f) as usize];
        i += 1;
    }
    Operand::MultiReg { regs, count, arr: Some(arr), lane, }
}
#[inline] fn mem_base(rn: u32) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm: 0, mode: MemIndexMode::Offset, }
}
#[inline] fn mem_post_imm(rn: u32, imm: i64) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm, mode: MemIndexMode::PostImm, }
}
#[inline] fn mem_post_reg(rn: u32) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm: 0, mode: MemIndexMode::PostReg, }
}
#[inline] fn xm(rm: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(false, RegWidth::X64, (rm & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn arr_mult(size: u32, q: u32) -> VectorArrangement {
    match (size, q) {
        (0, 0) => VectorArrangement::V8B,
        (0, _) => VectorArrangement::V16B,
        (1, 0) => VectorArrangement::V4H,
        (1, _) => VectorArrangement::V8H,
        (2, 0) => VectorArrangement::V2S,
        (2, _) => VectorArrangement::V4S,
        (3, 0) => VectorArrangement::V1D,
        _ => VectorArrangement::V2D,
    }
}
#[inline] fn elem_bytes(arr: VectorArrangement) -> i64 {
    (arr.element_bits() / 8) as i64
}
#[inline] fn push_addr(out: &mut Instruction, post: bool, rm: u32, rn: u32, total_bytes: i64) {
    if !post { out.push_operand(mem_base(rn)); } else if rm == 0b11111 { out.push_operand(mem_post_imm(rn, total_bytes)); } else {
        out.push_operand(mem_post_reg(rn));
        out.push_operand(xm(rm));
    }
}
#[inline] pub(super) fn decode(word: u32, out: &mut Instruction) {
    if bit(word, 31) != 0 { return; }
    match bits(word, 24, 6) {
        0b001100 => decode_multiple(word, out),
        0b001101 => decode_single(word, out),
        _ => {}
    }
}
#[inline] fn decode_multiple(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let post = bit(word, 23) == 1;
    let l = bit(word, 22);
    let rm = bits(word, 16, 5);
    let opcode = bits(word, 12, 4);
    let size = bits(word, 10, 2);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if bit(word, 21) != 0 { return; }
    if !post && rm != 0 { return; }
    let load = l == 1;
    let (code, mnem, nregs, multi_struct) = match opcode {
        0b0000 => mk_mult(
            load,
            4,
            Mnemonic::Ld4,
            Mnemonic::St4,
            Mnemonic::Ld4,
            Mnemonic::St4,
            true,
        ),
        0b0010 => mk_mult(
            load,
            4,
            Mnemonic::Ld1,
            Mnemonic::St1,
            Mnemonic::Ld1,
            Mnemonic::St1,
            false,
        ),
        0b0100 => mk_mult(
            load,
            3,
            Mnemonic::Ld3,
            Mnemonic::St3,
            Mnemonic::Ld3,
            Mnemonic::St3,
            true,
        ),
        0b0110 => mk_mult(
            load,
            3,
            Mnemonic::Ld1,
            Mnemonic::St1,
            Mnemonic::Ld1,
            Mnemonic::St1,
            false,
        ),
        0b0111 => mk_mult(
            load,
            1,
            Mnemonic::Ld1,
            Mnemonic::St1,
            Mnemonic::Ld1,
            Mnemonic::St1,
            false,
        ),
        0b1000 => mk_mult(
            load,
            2,
            Mnemonic::Ld2,
            Mnemonic::St2,
            Mnemonic::Ld2,
            Mnemonic::St2,
            true,
        ),
        0b1010 => mk_mult(
            load,
            2,
            Mnemonic::Ld1,
            Mnemonic::St1,
            Mnemonic::Ld1,
            Mnemonic::St1,
            false,
        ),
        _ => return, // unallocated opcode
    };
    if multi_struct && size == 0b11 && q == 0 { return; }
    let arr = arr_mult(size, q);
    let reg_bytes: i64 = if q == 1 { 16 } else { 8 };
    let total = nregs as i64 * reg_bytes;
    out.set(code);
    out.set_alias(mnem);
    out.push_operand(vlist(rt, nregs, arr, None));
    push_addr(out, post, rm, rn, total);
}
#[inline] fn mk_mult(
    load: bool,
    nregs: u8,
    ld_mn: Mnemonic,
    st_mn: Mnemonic,
    ld_code: Mnemonic,
    st_code: Mnemonic,
    multi_struct: bool,
) -> (Mnemonic, Mnemonic, u8, bool) {
    if load {
        (ld_code, ld_mn, nregs, multi_struct)
    } else {
        (st_code, st_mn, nregs, multi_struct)
    }
}
#[inline] fn decode_single(word: u32, out: &mut Instruction) {
    let q = bit(word, 30);
    let post = bit(word, 23) == 1;
    let l = bit(word, 22);
    let r = bit(word, 21);
    let rm = bits(word, 16, 5);
    let opcode = bits(word, 13, 3);
    let s = bit(word, 12);
    let size = bits(word, 10, 2);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let nregs = (((opcode & 1) << 1) + r + 1) as u8;
    let scale = opcode >> 1; // opcode<2:1>
    let load = l == 1;
    if !post && rm != 0 { return; }
    if scale == 0b11 {
        if !load { return; }
        if s != 0 { return; }
        decode_replicate(word, post, rm, rn, rt, size, q, nregs, out);
        return;
    }
    let (arr, index, ebytes) = match scale {
        0b00 => (VectorArrangement::V8B, (q << 3) | (s << 2) | size, 1i64),
        0b01 => {
            if size & 1 != 0 { return; }
            (VectorArrangement::V4H, (q << 2) | (s << 1) | (size >> 1), 2)
        }
        _ => {
            if size >> 1 != 0 { return; }
            if size & 1 == 0 {
                (VectorArrangement::V2S, (q << 1) | s, 4)
            } else {
                if s != 0 { return; }
                (VectorArrangement::V1D, q, 8)
            }
        }
    };
    let (code, mnem) = single_code(load, nregs);
    let total = nregs as i64 * ebytes;
    out.set(code);
    out.set_alias(mnem);
    out.push_operand(vlist(rt, nregs, arr, Some(index as u8)));
    push_addr(out, post, rm, rn, total);
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_replicate(
    _word: u32,
    post: bool,
    rm: u32,
    rn: u32,
    rt: u32,
    size: u32,
    q: u32,
    nregs: u8,
    out: &mut Instruction,
) {
    let arr = arr_mult(size, q);
    let (code, mnem) = rep_code(nregs);
    let total = nregs as i64 * elem_bytes(arr);
    out.set(code);
    out.set_alias(mnem);
    out.push_operand(vlist(rt, nregs, arr, None));
    push_addr(out, post, rm, rn, total);
}
#[inline] fn single_code(load: bool, nregs: u8) -> (Mnemonic, Mnemonic) {
    match (load, nregs) {
        (true, 1) => (Mnemonic::Ld1, Mnemonic::Ld1),
        (true, 2) => (Mnemonic::Ld2, Mnemonic::Ld2),
        (true, 3) => (Mnemonic::Ld3, Mnemonic::Ld3),
        (true, _) => (Mnemonic::Ld4, Mnemonic::Ld4),
        (false, 1) => (Mnemonic::St1, Mnemonic::St1),
        (false, 2) => (Mnemonic::St2, Mnemonic::St2),
        (false, 3) => (Mnemonic::St3, Mnemonic::St3),
        (false, _) => (Mnemonic::St4, Mnemonic::St4),
    }
}
#[inline] fn rep_code(nregs: u8) -> (Mnemonic, Mnemonic) {
    match nregs {
        1 => (Mnemonic::Ld1r, Mnemonic::Ld1r),
        2 => (Mnemonic::Ld2r, Mnemonic::Ld2r),
        3 => (Mnemonic::Ld3r, Mnemonic::Ld3r),
        _ => (Mnemonic::Ld4r, Mnemonic::Ld4r),
    }
}
