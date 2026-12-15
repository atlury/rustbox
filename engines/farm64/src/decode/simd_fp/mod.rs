#[cfg(feature = "crypto")]
pub mod crypto;
pub mod scalar_fp;
pub mod simd_arith;
pub mod simd_data;
use crate::decode::bits::{bit, bits};
use crate::instruction::Instruction;
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
    let op0 = bits(word, 28, 4); // word<31:28>
    let op1 = bits(word, 23, 2); // word<24:23>
    let op2 = bits(word, 19, 4); // word<22:19>
    let op3 = bits(word, 10, 9); // word<18:10>
    if (op0 & 0b0101) == 0b0001 {
        if (op1 & 0b10) == 0 {
            if (op2 & 0b0100) == 0 {
                scalar_fp::decode_float2fix(word, out);
                return;
            }
            if (op3 & 0b0_0011_1111) == 0 {
                scalar_fp::decode_float2int(word, out);
                return;
            }
            if (op3 & 0b0_0001_1111) == 0b0_0001_0000 {
                scalar_fp::decode_floatdp1(word, out);
                return;
            }
            if (op3 & 0b0_0000_1111) == 0b0_0000_1000 {
                scalar_fp::decode_floatcmp(word, out);
                return;
            }
            if (op3 & 0b0_0000_0111) == 0b0_0000_0100 {
                scalar_fp::decode_floatimm(word, out);
                return;
            }
            if (op3 & 0b0_0000_0011) == 0b0_0000_0001 {
                scalar_fp::decode_floatccmp(word, out);
                return;
            }
            if (op3 & 0b0_0000_0011) == 0b0_0000_0010 {
                scalar_fp::decode_floatdp2(word, out);
                return;
            }
            if (op3 & 0b0_0000_0011) == 0b0_0000_0011 {
                scalar_fp::decode_floatsel(word, out);
                return;
            }
            return;
        }
        scalar_fp::decode_floatdp3(word, out);
        return;
    }
    #[cfg(feature = "crypto")]
    if crypto::decode(word, op0, op1, op2, op3, out) { return; }
    let _ = bit(word, 28);
    simd_arith::decode(word, ip, out);
    if out.is_invalid() {
        simd_data::decode(word, ip, out);
    }
}
