use crate::decode::bits::{bit, bits};
use crate::enums::{Condition, ExtendType, ShiftType};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth};
#[inline] fn reg(use_sp: bool, width: RegWidth, n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(use_sp, width, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn reg_shifted(width: RegWidth, n: u32, st: ShiftType, amt: u32) -> Operand {
    let shift = if st == ShiftType::Lsl && amt == 0 {
        None
    } else {
        Some((st, amt as u8))
    };
    Operand::Reg {
        reg: gp_register(false, width, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift,
        extend: None,
        pred: None,
    }
}
#[inline] fn width_of(sf: u32) -> RegWidth {
    if sf & 1 == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
    let op28_24 = bits(word, 24, 5);
    match op28_24 {
        0b01010 => decode_logical_shifted(word, out),
        0b01011 => {
            if bit(word, 21) == 0 {
                decode_addsub_shifted(word, out);
            } else {
                decode_addsub_extended(word, out);
            }
        }
        0b11010 => {
            let op2 = bits(word, 21, 3); // word<23:21>
            match op2 {
                0b000 => {
                    let op3 = bits(word, 10, 6);
                    if op3 == 0 {
                        decode_addsub_carry(word, out);
                    } else if (op3 & 0x1f) == 1 {
                        decode_rmif(word, out);
                    } else if (op3 & 0xf) == 2 {
                        decode_setf(word, out);
                    } else if bits(word, 13, 3) == 0b001 {
                        decode_addsub_pt(word, out);
                    }
                }
                0b010 => decode_cond_compare(word, out),
                0b100 => decode_cond_select(word, out),
                0b110 => {
                    if bit(word, 30) == 1 {
                        decode_dp_1source(word, out);
                    } else {
                        decode_dp_2source(word, out);
                    }
                }
                _ => {}
            }
        }
        0b11011 => decode_dp_3source(word, out),
        _ => {}
    }
}
#[inline] fn decode_logical_shifted(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let opc = bits(word, 29, 2);
    let shift = bits(word, 22, 2);
    let n = bit(word, 21);
    let rm = bits(word, 16, 5);
    let imm6 = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if sf == 0 && bit(imm6, 5) == 1 { return; }
    let w = width_of(sf);
    let st = ShiftType::from_bits(shift as u8);
    let code = match (sf, opc, n) {
        (0, 0b00, 0) => Mnemonic::And,
        (1, 0b00, 0) => Mnemonic::And,
        (0, 0b00, 1) => Mnemonic::Bic,
        (1, 0b00, 1) => Mnemonic::Bic,
        (0, 0b01, 0) => Mnemonic::Orr,
        (1, 0b01, 0) => Mnemonic::Orr,
        (0, 0b01, 1) => Mnemonic::Orn,
        (1, 0b01, 1) => Mnemonic::Orn,
        (0, 0b10, 0) => Mnemonic::Eor,
        (1, 0b10, 0) => Mnemonic::Eor,
        (0, 0b10, 1) => Mnemonic::Eon,
        (1, 0b10, 1) => Mnemonic::Eon,
        (0, _, 0) => Mnemonic::Ands,
        (1, _, 0) => Mnemonic::Ands,
        (0, _, _) => Mnemonic::Bics,
        (_, _, _) => Mnemonic::Bics,
    };
    out.set(code);
    let is_orr = opc == 0b01 && n == 0;
    let is_orn = opc == 0b01 && n == 1;
    let is_ands = opc == 0b11 && n == 0;
    if is_orr && rn == 31 && st == ShiftType::Lsl && imm6 == 0 {
        out.set_alias(Mnemonic::Mov);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rm));
        return;
    }
    if is_orn && rn == 31 {
        out.set_alias(Mnemonic::Mvn);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg_shifted(w, rm, st, imm6));
        return;
    }
    if is_ands && rd == 31 {
        out.set_alias(Mnemonic::Tst);
        out.push_operand(reg(false, w, rn));
        out.push_operand(reg_shifted(w, rm, st, imm6));
        return;
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg_shifted(w, rm, st, imm6));
}
#[inline] fn decode_addsub_shifted(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30); // 0 = ADD, 1 = SUB
    let s = bit(word, 29); // flag-setting
    let shift = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let imm6 = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if shift == 0b11 { return; }
    if sf == 0 && bit(imm6, 5) == 1 { return; }
    let w = width_of(sf);
    let st = ShiftType::from_bits(shift as u8);
    let code = match (sf, op, s) {
        (0, 0, 0) => Mnemonic::Add,
        (1, 0, 0) => Mnemonic::Add,
        (0, 0, 1) => Mnemonic::Adds,
        (1, 0, 1) => Mnemonic::Adds,
        (0, 1, 0) => Mnemonic::Sub,
        (1, 1, 0) => Mnemonic::Sub,
        (0, 1, 1) => Mnemonic::Subs,
        _ => Mnemonic::Subs,
    };
    out.set(code);
    let flag_setting = s == 1;
    if flag_setting && rd == 31 {
        out.set_alias(if op == 1 {
            Mnemonic::Cmp
        } else {
            Mnemonic::Cmn
        });
        out.push_operand(reg(false, w, rn));
        out.push_operand(reg_shifted(w, rm, st, imm6));
        return;
    }
    if op == 1 && rn == 31 {
        out.set_alias(if flag_setting {
            Mnemonic::Negs
        } else {
            Mnemonic::Neg
        });
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg_shifted(w, rm, st, imm6));
        return;
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg_shifted(w, rm, st, imm6));
}
#[inline] fn decode_addsub_extended(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30);
    let s = bit(word, 29);
    let option = bits(word, 13, 3);
    let imm3 = bits(word, 10, 3);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if bits(word, 22, 2) != 0 { return; }
    if imm3 > 4 { return; }
    let w = width_of(sf);
    let ext = ExtendType::from_bits(option as u8);
    let code = match (sf, op, s) {
        (0, 0, 0) => Mnemonic::Add,
        (1, 0, 0) => Mnemonic::Add,
        (0, 0, 1) => Mnemonic::Adds,
        (1, 0, 1) => Mnemonic::Adds,
        (0, 1, 0) => Mnemonic::Sub,
        (1, 1, 0) => Mnemonic::Sub,
        (0, 1, 1) => Mnemonic::Subs,
        _ => Mnemonic::Subs,
    };
    out.set(code);
    let flag_setting = s == 1;
    let is_cmp = flag_setting && rd == 31;
    let rm_w = if sf == 1 && (option & 0b11) == 0b11 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    let default_option = if sf == 1 { 0b011 } else { 0b010 };
    let sp_involved = if is_cmp {
        rn == 31
    } else {
        rd == 31 || rn == 31
    };
    let use_lsl = option == default_option && sp_involved;
    let rm_op = build_extended_rm(rm, rm_w, ext, imm3, use_lsl);
    if is_cmp {
        out.set_alias(if op == 1 {
            Mnemonic::Cmp
        } else {
            Mnemonic::Cmn
        });
        out.push_operand(reg(true, w, rn));
        out.push_operand(rm_op);
        return;
    }
    if flag_setting {
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(true, w, rn));
        out.push_operand(rm_op);
    } else {
        out.push_operand(reg(true, w, rd));
        out.push_operand(reg(true, w, rn));
        out.push_operand(rm_op);
    }
}
#[inline] fn build_extended_rm(
    rm: u32,
    rm_w: RegWidth,
    ext: ExtendType,
    imm3: u32,
    use_lsl: bool,
) -> Operand {
    let reg = gp_register(false, rm_w, (rm & 0x1f) as u8);
    if use_lsl {
        let shift = if imm3 == 0 {
            None
        } else {
            Some((ShiftType::Lsl, imm3 as u8))
        };
        Operand::Reg { reg, arr: None, lane: None, shift, extend: None, pred: None, }
    } else {
        Operand::Reg {
            reg,
            arr: None,
            lane: None,
            shift: Some((ShiftType::Lsl, imm3 as u8)),
            extend: Some(ext),
            pred: None,
        }
    }
}
#[inline] fn decode_addsub_carry(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30); // 0 = ADC, 1 = SBC
    let s = bit(word, 29);
    let opcode2 = bits(word, 10, 6);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if opcode2 != 0 { return; }
    let w = width_of(sf);
    let code = match (sf, op, s) {
        (0, 0, 0) => Mnemonic::Adc,
        (1, 0, 0) => Mnemonic::Adc,
        (0, 0, 1) => Mnemonic::Adcs,
        (1, 0, 1) => Mnemonic::Adcs,
        (0, 1, 0) => Mnemonic::Sbc,
        (1, 1, 0) => Mnemonic::Sbc,
        (0, 1, 1) => Mnemonic::Sbcs,
        _ => Mnemonic::Sbcs,
    };
    out.set(code);
    if op == 1 && rn == 31 {
        out.set_alias(if s == 1 {
            Mnemonic::Ngcs
        } else {
            Mnemonic::Ngc
        });
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rm));
        return;
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg(false, w, rm));
}
#[inline] fn decode_addsub_pt(word: u32, out: &mut Instruction) {
        let sf = bit(word, 31);
    let op = bit(word, 30);
    let s = bit(word, 29);
    if sf == 0 || s == 1 { return; }
    let rm = bits(word, 16, 5);
    let amt = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    out.set(if op == 0 { Mnemonic::Addpt } else { Mnemonic::Subpt });
    out.push_operand(reg(true, RegWidth::X64, rd));
    out.push_operand(reg(true, RegWidth::X64, rn));
    out.push_operand(reg_shifted(RegWidth::X64, rm, ShiftType::Lsl, amt));
}
#[inline] fn decode_rmif(word: u32, out: &mut Instruction) {
    if bit(word, 31) != 1 || bit(word, 30) != 0 || bit(word, 29) != 1 || bit(word, 4) != 0 { return; }
    let imm6 = bits(word, 15, 6);
    let rn = bits(word, 5, 5);
    let mask = bits(word, 0, 4);
    out.set(Mnemonic::Rmif);
    out.push_operand(reg(false, RegWidth::X64, rn));
    out.push_operand(Operand::ImmUnsigned(imm6 as u64));
    out.push_operand(Operand::ImmUnsigned(mask as u64));
}
#[inline] fn decode_setf(word: u32, out: &mut Instruction) {
    if bit(word, 31) != 0 || bit(word, 30) != 0 || bit(word, 29) != 1 { return; }
    if bits(word, 15, 6) != 0 || bit(word, 4) != 0 || bits(word, 0, 4) != 0b1101 { return; }
    let sz = bit(word, 14);
    let rn = bits(word, 5, 5);
    out.set(if sz == 0 { Mnemonic::Setf8 } else { Mnemonic::Setf16 });
    out.push_operand(reg(false, RegWidth::W32, rn));
}
#[inline] fn decode_cond_compare(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30); // 0 = CCMN, 1 = CCMP
    let s = bit(word, 29); // must be 1
    let imm_form = bit(word, 11); // 1 = immediate, 0 = register
    let o2 = bit(word, 10); // must be 0
    let o3 = bit(word, 4); // must be 0
    let rm = bits(word, 16, 5);
    let cond = bits(word, 12, 4);
    let rn = bits(word, 5, 5);
    let nzcv = bits(word, 0, 4);
    if s != 1 || o2 != 0 || o3 != 0 { return; }
    let w = width_of(sf);
    let code = match (op, imm_form, sf) {
        (0, 0, 0) => Mnemonic::Ccmn,
        (0, 0, 1) => Mnemonic::Ccmn,
        (0, 1, 0) => Mnemonic::Ccmn,
        (0, 1, 1) => Mnemonic::Ccmn,
        (1, 0, 0) => Mnemonic::Ccmp,
        (1, 0, 1) => Mnemonic::Ccmp,
        (1, 1, 0) => Mnemonic::Ccmp,
        _ => Mnemonic::Ccmp,
    };
    out.set(code);
    out.push_operand(reg(false, w, rn));
    if imm_form == 1 { out.push_operand(Operand::ImmUnsigned(rm as u64)); } else { out.push_operand(reg(false, w, rm)); }
    out.push_operand(Operand::ImmUnsigned(nzcv as u64));
    out.push_operand(Operand::Cond(Condition::from_u4(cond as u8)));
}
#[inline] fn decode_cond_select(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 30);
    let s = bit(word, 29); // must be 0
    let o1 = bit(word, 11); // must be 0
    let o2 = bit(word, 10);
    let rm = bits(word, 16, 5);
    let cond = bits(word, 12, 4);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if s != 0 || o1 != 0 { return; }
    let w = width_of(sf);
    let code = match (sf, op, o2) {
        (0, 0, 0) => Mnemonic::Csel,
        (1, 0, 0) => Mnemonic::Csel,
        (0, 0, 1) => Mnemonic::Csinc,
        (1, 0, 1) => Mnemonic::Csinc,
        (0, 1, 0) => Mnemonic::Csinv,
        (1, 1, 0) => Mnemonic::Csinv,
        (0, 1, 1) => Mnemonic::Csneg,
        _ => Mnemonic::Csneg,
    };
    out.set(code);
    let c = Condition::from_u4(cond as u8);
    let cond_ok = (cond & 0b1110) != 0b1110;
    let is_csinc = op == 0 && o2 == 1; // -> CSET / CINC
    let is_csinv = op == 1 && o2 == 0; // -> CSETM / CINV
    let is_csneg = op == 1 && o2 == 1; // -> CNEG
    if (is_csinc || is_csinv) && rm == 31 && rn == 31 && cond_ok {
        out.set_alias(if is_csinc {
            Mnemonic::Cset
        } else {
            Mnemonic::Csetm
        });
        out.push_operand(reg(false, w, rd));
        out.push_operand(Operand::Cond(c.invert()));
        return;
    }
    if (is_csinc || is_csinv || is_csneg) && rm == rn && cond_ok {
        let m = if is_csinc {
            Mnemonic::Cinc
        } else if is_csinv {
            Mnemonic::Cinv
        } else {
            Mnemonic::Cneg
        };
        out.set_alias(m);
        out.push_operand(reg(false, w, rd));
        out.push_operand(reg(false, w, rn));
        out.push_operand(Operand::Cond(c.invert()));
        return;
    }
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg(false, w, rm));
    out.push_operand(Operand::Cond(c));
}
#[inline] fn decode_dp_3source(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op54 = bits(word, 29, 2); // must be 00
    let op31 = bits(word, 21, 3);
    let o0 = bit(word, 15);
    let rm = bits(word, 16, 5);
    let ra = bits(word, 10, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if op54 != 0 { return; }
    let (code, kind) = match (sf, op31, o0) {
        (0, 0b000, 0) => (Mnemonic::Madd, Dp3Kind::MaddSub),
        (1, 0b000, 0) => (Mnemonic::Madd, Dp3Kind::MaddSub),
        (0, 0b000, 1) => (Mnemonic::Msub, Dp3Kind::MaddSub),
        (1, 0b000, 1) => (Mnemonic::Msub, Dp3Kind::MaddSub),
        (1, 0b001, 0) => (Mnemonic::Smaddl, Dp3Kind::WidenMaddSub),
        (1, 0b001, 1) => (Mnemonic::Smsubl, Dp3Kind::WidenMaddSub),
        (1, 0b011, 0) => (Mnemonic::Maddpt, Dp3Kind::PtMaddSub),
        (1, 0b011, 1) => (Mnemonic::Msubpt, Dp3Kind::PtMaddSub),
        (1, 0b010, 0) => (Mnemonic::Smulh, Dp3Kind::HighMul),
        (1, 0b101, 0) => (Mnemonic::Umaddl, Dp3Kind::WidenMaddSub),
        (1, 0b101, 1) => (Mnemonic::Umsubl, Dp3Kind::WidenMaddSub),
        (1, 0b110, 0) => (Mnemonic::Umulh, Dp3Kind::HighMul),
        _ => return,
    };
    out.set(code);
    match kind {
        Dp3Kind::HighMul => {
            out.push_operand(reg(false, RegWidth::X64, rd));
            out.push_operand(reg(false, RegWidth::X64, rn));
            out.push_operand(reg(false, RegWidth::X64, rm));
        }
        Dp3Kind::MaddSub => {
            let w = width_of(sf);
            let is_msub = o0 == 1;
            if ra == 31 {
                out.set_alias(if is_msub {
                    Mnemonic::Mneg
                } else {
                    Mnemonic::Mul
                });
                out.push_operand(reg(false, w, rd));
                out.push_operand(reg(false, w, rn));
                out.push_operand(reg(false, w, rm));
                return;
            }
            out.push_operand(reg(false, w, rd));
            out.push_operand(reg(false, w, rn));
            out.push_operand(reg(false, w, rm));
            out.push_operand(reg(false, w, ra));
        }
        Dp3Kind::WidenMaddSub => {
            let is_msub = o0 == 1;
            let is_signed = op31 == 0b001;
            if ra == 31 {
                let m = match (is_signed, is_msub) {
                    (true, false) => Mnemonic::Smull,
                    (true, true) => Mnemonic::Smnegl,
                    (false, false) => Mnemonic::Umull,
                    (false, true) => Mnemonic::Umnegl,
                };
                out.set_alias(m);
                out.push_operand(reg(false, RegWidth::X64, rd));
                out.push_operand(reg(false, RegWidth::W32, rn));
                out.push_operand(reg(false, RegWidth::W32, rm));
                return;
            }
            out.push_operand(reg(false, RegWidth::X64, rd));
            out.push_operand(reg(false, RegWidth::W32, rn));
            out.push_operand(reg(false, RegWidth::W32, rm));
            out.push_operand(reg(false, RegWidth::X64, ra));
        }
        Dp3Kind::PtMaddSub => {
            out.push_operand(reg(false, RegWidth::X64, rd));
            out.push_operand(reg(false, RegWidth::X64, rn));
            out.push_operand(reg(false, RegWidth::X64, rm));
            out.push_operand(reg(false, RegWidth::X64, ra));
        }
    }
}
#[derive(Clone, Copy)]
enum Dp3Kind {
    MaddSub,
    WidenMaddSub,
    HighMul,
    PtMaddSub,
}
#[inline] fn decode_dp_2source(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let s = bit(word, 29);
    let opcode = bits(word, 10, 6);
    let rm = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let w = width_of(sf);
    if opcode == 0b000000 {
        if sf != 1 { return; }
                out.set(if s == 1 { Mnemonic::Subps } else { Mnemonic::Subp });
        out.push_operand(reg(false, RegWidth::X64, rd));
        out.push_operand(reg(true, RegWidth::X64, rn));
        out.push_operand(reg(true, RegWidth::X64, rm));
        return;
    }
    if s != 0 { return; }
    match opcode {
        0b000010 => {
            out.set(if sf == 1 { Mnemonic::Udiv } else { Mnemonic::Udiv });
            push_rrr(out, w, rd, rn, rm);
        }
        0b000011 => {
            out.set(if sf == 1 { Mnemonic::Sdiv } else { Mnemonic::Sdiv });
            push_rrr(out, w, rd, rn, rm);
        }
        0b001000 => {
            out.set(if sf == 1 { Mnemonic::Lslv } else { Mnemonic::Lslv });
            out.set_alias(Mnemonic::Lsl);
            push_rrr(out, w, rd, rn, rm);
        }
        0b001001 => {
            out.set(if sf == 1 { Mnemonic::Lsrv } else { Mnemonic::Lsrv });
            out.set_alias(Mnemonic::Lsr);
            push_rrr(out, w, rd, rn, rm);
        }
        0b001010 => {
            out.set(if sf == 1 { Mnemonic::Asrv } else { Mnemonic::Asrv });
            out.set_alias(Mnemonic::Asr);
            push_rrr(out, w, rd, rn, rm);
        }
        0b001011 => {
            out.set(if sf == 1 { Mnemonic::Rorv } else { Mnemonic::Rorv });
            out.set_alias(Mnemonic::Ror);
            push_rrr(out, w, rd, rn, rm);
        }
        0b000100 => {
            if sf != 1  { return; }
            out.set(Mnemonic::Irg);
            out.push_operand(reg(true, RegWidth::X64, rd));
            out.push_operand(reg(true, RegWidth::X64, rn));
            if rm != 31 { out.push_operand(reg(false, RegWidth::X64, rm)); }
        }
        0b000101 => {
            if sf != 1  { return; }
            out.set(Mnemonic::Gmi);
            out.push_operand(reg(false, RegWidth::X64, rd));
            out.push_operand(reg(true, RegWidth::X64, rn));
            out.push_operand(reg(false, RegWidth::X64, rm));
        }
        0b001100 => {
            if sf != 1  { return; }
            out.set(Mnemonic::Pacga);
            out.push_operand(reg(false, RegWidth::X64, rd));
            out.push_operand(reg(false, RegWidth::X64, rn));
            out.push_operand(reg(true, RegWidth::X64, rm));
        }
        0b010000..=0b010111 => {
            decode_crc32(sf, opcode, rd, rn, rm, out);
        }
        0b011000..=0b011011 => {
                        let code = match (sf, opcode) {
                (0, 0b011000) => Mnemonic::Smax,
                (1, 0b011000) => Mnemonic::Smax,
                (0, 0b011001) => Mnemonic::Umax,
                (1, 0b011001) => Mnemonic::Umax,
                (0, 0b011010) => Mnemonic::Smin,
                (1, 0b011010) => Mnemonic::Smin,
                (0, 0b011011) => Mnemonic::Umin,
                _ => Mnemonic::Umin,
            };
            out.set(code);
            push_rrr(out, w, rd, rn, rm);
        }
        _ => {}
    }
}
#[inline] fn decode_crc32(sf: u32, opcode: u32, rd: u32, rn: u32, rm: u32, out: &mut Instruction) {
    let c = bit(opcode, 2); // 0 = CRC32, 1 = CRC32C
    let sz = opcode & 0b11; // 00/01/10/11 -> B/H/W/X
    if sz == 0b11 {
        if sf != 1 { return; }
    } else if sf != 0 { return; }
    let code = match (c, sz) {
        (0, 0b00) => Mnemonic::Crc32b,
        (0, 0b01) => Mnemonic::Crc32h,
        (0, 0b10) => Mnemonic::Crc32w,
        (0, 0b11) => Mnemonic::Crc32x,
        (_, 0b00) => Mnemonic::Crc32cb,
        (_, 0b01) => Mnemonic::Crc32ch,
        (_, 0b10) => Mnemonic::Crc32cw,
        (_, _) => Mnemonic::Crc32cx,
    };
    out.set(code);
    let rm_w = if sz == 0b11 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    out.push_operand(reg(false, RegWidth::W32, rd));
    out.push_operand(reg(false, RegWidth::W32, rn));
    out.push_operand(reg(false, rm_w, rm));
}
#[inline] fn push_rrr(out: &mut Instruction, w: RegWidth, rd: u32, rn: u32, rm: u32) {
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
    out.push_operand(reg(false, w, rm));
}
#[inline] fn decode_dp_1source(word: u32, out: &mut Instruction) {
    let sf = bit(word, 31);
    let s = bit(word, 29); // must be 0
    let opcode2 = bits(word, 16, 5);
    let opcode = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    if s != 0 { return; }
    match opcode2 {
        0b00000 => decode_dp_1source_basic(sf, opcode, rn, rd, out),
        0b00001 => decode_dp_1source_pauth(sf, opcode, rn, rd, out),
        _ => {}
    }
}
#[inline] fn decode_dp_1source_basic(
    sf: u32,
    opcode: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    let w = width_of(sf);
    let code = match (sf, opcode) {
        (0, 0b000000) => Mnemonic::Rbit,
        (1, 0b000000) => Mnemonic::Rbit,
        (0, 0b000001) => Mnemonic::Rev16,
        (1, 0b000001) => Mnemonic::Rev16,
        (0, 0b000010) => Mnemonic::Rev,
        (1, 0b000010) => Mnemonic::Rev32,
        (1, 0b000011) => Mnemonic::Rev,
        (0, 0b000100) => Mnemonic::Clz,
        (1, 0b000100) => Mnemonic::Clz,
        (0, 0b000101) => Mnemonic::Cls,
        (1, 0b000101) => Mnemonic::Cls,
        (_, 0b000110) | (_, 0b000111) | (_, 0b001000) => {
                        match (sf, opcode) {
                (0, 0b000110) => Mnemonic::Ctz,
                (1, 0b000110) => Mnemonic::Ctz,
                (0, 0b000111) => Mnemonic::Cnt,
                (1, 0b000111) => Mnemonic::Cnt,
                (0, 0b001000) => Mnemonic::Abs,
                _ => Mnemonic::Abs,
            }
        }
        _ => return,
    };
    out.set(code);
    out.push_operand(reg(false, w, rd));
    out.push_operand(reg(false, w, rn));
}
#[inline] fn decode_dp_1source_pauth(
    sf: u32,
    opcode: u32,
    rn: u32,
    rd: u32,
    out: &mut Instruction,
) {
    if sf != 1 { return; }
    if true && rd == 30 {
        let lr_code = match (opcode, rn) {
            (0b101000, 31) => Some(Mnemonic::Paciasppc),
            (0b101001, 31) => Some(Mnemonic::Pacibsppc),
            (0b100000, 31) => Some(Mnemonic::Pacnbiasppc),
            (0b100001, 31) => Some(Mnemonic::Pacnbibsppc),
            (0b100100, _) => Some(Mnemonic::Autiasppcr),
            (0b100101, _) => Some(Mnemonic::Autibsppcr),
            _ => None,
        };
        if let Some(code) = lr_code {
            out.set(code);
            if matches!(code, Mnemonic::Autiasppcr | Mnemonic::Autibsppcr) { out.push_operand(reg(false, RegWidth::X64, rn)); }
            return;
        }
    }
        let (code, z) = match opcode {
        0b000000 => (Mnemonic::Pacia, false),
        0b000001 => (Mnemonic::Pacib, false),
        0b000010 => (Mnemonic::Pacda, false),
        0b000011 => (Mnemonic::Pacdb, false),
        0b000100 => (Mnemonic::Autia, false),
        0b000101 => (Mnemonic::Autib, false),
        0b000110 => (Mnemonic::Autda, false),
        0b000111 => (Mnemonic::Autdb, false),
        0b001000 => (Mnemonic::Paciza, true),
        0b001001 => (Mnemonic::Pacizb, true),
        0b001010 => (Mnemonic::Pacdza, true),
        0b001011 => (Mnemonic::Pacdzb, true),
        0b001100 => (Mnemonic::Autiza, true),
        0b001101 => (Mnemonic::Autizb, true),
        0b001110 => (Mnemonic::Autdza, true),
        0b001111 => (Mnemonic::Autdzb, true),
        0b010000 => (Mnemonic::Xpaci, true),
        0b010001 => (Mnemonic::Xpacd, true),
        _ => return,
    };
    if z && rn != 31 { return; }
    out.set(code);
    out.push_operand(reg(false, RegWidth::X64, rd));
    if !z { out.push_operand(reg(true, RegWidth::X64, rn)); }
}
