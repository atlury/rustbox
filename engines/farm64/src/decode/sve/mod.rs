pub mod sve_fp;
pub mod sve_int;
pub mod sve_lut;
pub mod sve_mem;
pub mod sve_perm;
use crate::decode::bits::bits;
use crate::instruction::Instruction;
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
