use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth};
#[inline] fn xn(n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(false, RegWidth::X64, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] pub(crate) fn decode_apple(word: u32, out: &mut Instruction) {
    if (word & 0xffff_fc00) == 0x0020_1000 {
        if true {
            decode_amx((word >> 5) & 0x1f, word & 0x1f, out);
        }
        return;
    }
    if (word & 0xffff_fc00) == 0x0020_1400  {
        decode_gxf((word >> 5) & 0x1f, word & 0x1f, out);
    }
}
#[inline] fn decode_amx(op: u32, operand: u32, out: &mut Instruction) {
    if op == 17 {
        match operand {
            0 => out.set(Mnemonic::AmxSet),
            1 => out.set(Mnemonic::AmxClr),
            _ => {}
        }
        return;
    }
    let code = match op {
        0 => Mnemonic::AmxLdx,
        1 => Mnemonic::AmxLdy,
        2 => Mnemonic::AmxStx,
        3 => Mnemonic::AmxSty,
        4 => Mnemonic::AmxLdz,
        5 => Mnemonic::AmxStz,
        6 => Mnemonic::AmxLdzi,
        7 => Mnemonic::AmxStzi,
        8 => Mnemonic::AmxExtrx,
        9 => Mnemonic::AmxExtry,
        10 => Mnemonic::AmxFma64,
        11 => Mnemonic::AmxFms64,
        12 => Mnemonic::AmxFma32,
        13 => Mnemonic::AmxFms32,
        14 => Mnemonic::AmxMac16,
        15 => Mnemonic::AmxFma16,
        16 => Mnemonic::AmxFms16,
        18 => Mnemonic::AmxVecint,
        19 => Mnemonic::AmxVecfp,
        20 => Mnemonic::AmxMatint,
        21 => Mnemonic::AmxMatfp,
        22 => Mnemonic::AmxGenlut,
        _ => return,
    };
    out.set(code);
    out.push_operand(xn(operand));
}
#[inline] fn decode_gxf(sub: u32, imm5: u32, out: &mut Instruction) {
    match sub {
        0 => {
            if imm5 == 0 { out.set(Mnemonic::Gexit); }
        }
        1 => {
            out.set(Mnemonic::Genter);
            out.push_operand(Operand::ImmUnsigned(imm5 as u64));
        }
        _ => {}
    }
}
