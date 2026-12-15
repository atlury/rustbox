pub mod bits;
pub mod apple;
pub mod branch_sys;
pub mod dp_imm;
pub mod dp_reg;
pub mod ldst;
pub mod ldst_simd;
pub mod mops;
pub mod simd_fp;
#[cfg(feature = "sme")]
pub mod sme;
#[cfg(feature = "sve")]
pub mod sve;
use crate::instruction::Instruction;
use crate::INSN_LEN;
#[inline] pub fn decode_into(word: u32, ip: u64, out: &mut Instruction) {
    out.reset_invalid(word, ip);
    let op0 = (word >> 25) & 0xF;
    match op0 {
        0b0000 => decode_reserved(word, ip, out),
        0b0001 | 0b0011 => { /* unallocated: leave invalid */ }
        0b0010 => decode_sve(word, ip, out),
        0b1000 | 0b1001 => dp_imm::decode(word, ip, out),
        0b1010 | 0b1011 => branch_sys::decode(word, ip, out),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => ldst::decode(word, ip, out),
        0b0101 | 0b1101 => dp_reg::decode(word, ip, out),
        0b0111 | 0b1111 => simd_fp::decode(word, ip, out),
        _ => {}
    }
    debug_assert_eq!(out.len(), INSN_LEN);
}
#[inline] pub fn decode(word: u32, ip: u64) -> Instruction {
    let mut out = Instruction::default();
    decode_into(word, ip, &mut out);
    out
}
#[inline] fn decode_reserved(word: u32, ip: u64, out: &mut Instruction) {
    use crate::mnemonic::Mnemonic;
    use crate::operand::Operand;
    if (word >> 16) == 0 {
        out.set(Mnemonic::Udf);
        out.push_operand(Operand::ImmUnsigned((word & 0xffff) as u64));
        return;
    }
    if (word & 0xffff_f800) == 0x0020_1000 {
        apple::decode_apple(word, out);
        return;
    }
    if (word >> 31) == 1 {
        decode_sme(word, ip, out);
    }
}
#[inline] fn decode_sme(word: u32, ip: u64, out: &mut Instruction) {
    #[cfg(feature = "sme")]
    sme::decode(word, ip, out);
    #[cfg(not(feature = "sme"))]
    let _ = (word, ip, out);
}
#[inline] fn decode_sve(word: u32, ip: u64, out: &mut Instruction) {
    #[cfg(feature = "sve")]
    sve::decode(word, ip, out);
    #[cfg(not(feature = "sve"))]
    let _ = (word, ip, out);
}
