use crate::decode::bits::{bit, bits, sign_extend};
use crate::enums::Condition;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::register::{gp_register, RegWidth};
use crate::sysop::SysToken;
use crate::sysreg::SystemReg;
macro_rules! sysop {
    ($name:literal) => {
        const { Operand::SysOp(SysToken::of($name)) }
    };
}
#[inline] fn xreg(use_sp: bool, n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(use_sp, RegWidth::X64, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn reg(use_sp: bool, w: RegWidth, n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(use_sp, w, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let op = bits(word, 29, 3); // word<31:29>
    let b25_31 = bits(word, 25, 7); // word<31:25>
    if b25_31 == 0b1101011 {
        decode_uncond_branch_reg(word, out);
        return;
    }
    if bits(word, 24, 8) == 0b1101_0100 {
        decode_exception(word, out);
        return;
    }
    if bits(word, 22, 10) == 0b11_0101_0100 {
        decode_system(word, out);
        return;
    }
    if bits(word, 22, 10) == 0b11_0101_0101 {
        decode_system_pair(word, out);
        return;
    }
    if bits(word, 22, 10) == 0b11_0101_0110 {
        decode_tchange(word, out);
        return;
    }
    if b25_31 == 0b0101010 {
        decode_cond_branch(word, out);
        return;
    }
    if bits(word, 25, 6) == 0b011010 {
        decode_compare_branch(word, ip, out);
        return;
    }
    if bits(word, 25, 6) == 0b011011 {
        decode_test_branch(word, ip, out);
        return;
    }
    if bits(word, 25, 6) == 0b111010 {
        decode_cmpbr(word, ip, out);
        return;
    }
    if bits(word, 26, 5) == 0b00101 {
        out.set(if op & 0b100 != 0 {
            Mnemonic::Bl
        } else {
            Mnemonic::B
        });
        let imm26 = bits(word, 0, 26);
        let off = sign_extend((imm26 as u64) << 2, 28);
        out.push_operand(Operand::Label(ip.wrapping_add(off as u64)));
    }
}
#[inline] fn decode_cond_branch(word: u32, out: &mut Instruction) {
    if bit(word, 24) != 0 {
        decode_ret_sppc(word, out);
        return;
    }
    let imm19 = bits(word, 5, 19);
    let off = sign_extend((imm19 as u64) << 2, 21);
    let cond = Condition::from_u4(bits(word, 0, 4) as u8);
    if bit(word, 4) != 0 { out.set(Mnemonic::Bc); } else { out.set(Mnemonic::B); }
    out.push_operand(Operand::Cond(cond));
    out.push_operand(Operand::Label(out.ip().wrapping_add(off as u64)));
}
#[inline] fn decode_ret_sppc(word: u32, out: &mut Instruction) {
        if bits(word, 22, 2) != 0 || bits(word, 0, 5) != 0b11111 { return; }
    out.set(if bit(word, 21) == 1 {
        Mnemonic::Retabsppc
    } else {
        Mnemonic::Retaasppc
    });
    push_sppc_label(word, out);
}
#[inline] fn push_sppc_label(word: u32, out: &mut Instruction) {
    let imm16 = bits(word, 5, 16);
    let off = (imm16 as u64) << 2;
    out.push_operand(Operand::Label(out.ip().wrapping_sub(off)));
}
#[inline] pub(crate) fn decode_auti_sppc(word: u32, out: &mut Instruction) {
    out.set(if bit(word, 21) == 1 {
        Mnemonic::Autibsppc
    } else {
        Mnemonic::Autiasppc
    });
    push_sppc_label(word, out);
}
#[inline] fn decode_compare_branch(word: u32, ip: u64, out: &mut Instruction) {
    let sf = bit(word, 31);
    let op = bit(word, 24); // 0 = CBZ, 1 = CBNZ
    let imm19 = bits(word, 5, 19);
    let rt = bits(word, 0, 5);
    let w = if sf == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    out.set(match (op, sf) {
        (0, 0) => Mnemonic::Cbz,
        (0, _) => Mnemonic::Cbz,
        (1, 0) => Mnemonic::Cbnz,
        (_, _) => Mnemonic::Cbnz,
    });
    out.push_operand(reg(false, w, rt));
    let off = sign_extend((imm19 as u64) << 2, 21);
    out.push_operand(Operand::Label(ip.wrapping_add(off as u64)));
}
#[inline] fn decode_test_branch(word: u32, ip: u64, out: &mut Instruction) {
    let b5 = bit(word, 31);
    let op = bit(word, 24); // 0 = TBZ, 1 = TBNZ
    let b40 = bits(word, 19, 5);
    let imm14 = bits(word, 5, 14);
    let rt = bits(word, 0, 5);
    let bitpos = (b5 << 5) | b40;
    let w = if b5 == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    out.set(if op == 1 { Mnemonic::Tbnz } else { Mnemonic::Tbz });
    out.push_operand(reg(false, w, rt));
    out.push_operand(Operand::ImmUnsigned(bitpos as u64));
    let off = sign_extend((imm14 as u64) << 2, 16);
    out.push_operand(Operand::Label(ip.wrapping_add(off as u64)));
}
#[inline] fn decode_cmpbr(word: u32, ip: u64, out: &mut Instruction) {
        let sf = bit(word, 31);
    let imm = bit(word, 24); // 0 = register form, 1 = immediate form
    let cc = bits(word, 21, 3);
    let size = bits(word, 14, 2);
    let rt = bits(word, 0, 5);
    let off = sign_extend((bits(word, 5, 9) as u64) << 2, 11);
    let label = Operand::Label(ip.wrapping_add(off as u64));
    if imm == 0 {
        let code = match (size, cc) {
            (0b00, 0b000) => Mnemonic::Cbgt,
            (0b00, 0b001) => Mnemonic::Cbge,
            (0b00, 0b010) => Mnemonic::Cbhi,
            (0b00, 0b011) => Mnemonic::Cbhs,
            (0b00, 0b110) => Mnemonic::Cbeq,
            (0b00, 0b111) => Mnemonic::Cbne,
            (0b10, 0b000) if sf == 0 => Mnemonic::Cbbgt,
            (0b10, 0b001) if sf == 0 => Mnemonic::Cbbge,
            (0b10, 0b010) if sf == 0 => Mnemonic::Cbbhi,
            (0b10, 0b011) if sf == 0 => Mnemonic::Cbbhs,
            (0b10, 0b110) if sf == 0 => Mnemonic::Cbbeq,
            (0b10, 0b111) if sf == 0 => Mnemonic::Cbbne,
            (0b11, 0b000) if sf == 0 => Mnemonic::Cbhgt,
            (0b11, 0b001) if sf == 0 => Mnemonic::Cbhge,
            (0b11, 0b010) if sf == 0 => Mnemonic::Cbhhi,
            (0b11, 0b011) if sf == 0 => Mnemonic::Cbhhs,
            (0b11, 0b110) if sf == 0 => Mnemonic::Cbheq,
            (0b11, 0b111) if sf == 0 => Mnemonic::Cbhne,
            _ => return,
        };
        let w = if size == 0b00 && sf == 1 {
            RegWidth::X64
        } else {
            RegWidth::W32
        };
        let rm = bits(word, 16, 5);
        out.set(code);
        out.push_operand(reg(false, w, rt));
        out.push_operand(reg(false, w, rm));
        out.push_operand(label);
        return;
    }
    if bit(word, 14) != 0 { return; }
    let code = match cc {
        0b000 => Mnemonic::Cbgt,
        0b001 => Mnemonic::Cblt,
        0b010 => Mnemonic::Cbhi,
        0b011 => Mnemonic::Cblo,
        0b110 => Mnemonic::Cbeq,
        0b111 => Mnemonic::Cbne,
        _ => return,
    };
    let w = if sf == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    };
    let imm6 = bits(word, 15, 6);
    out.set(code);
    out.push_operand(reg(false, w, rt));
    out.push_operand(Operand::ImmUnsigned(imm6 as u64));
    out.push_operand(label);
}
#[inline] fn decode_uncond_branch_reg(word: u32, out: &mut Instruction) {
    let opc = bits(word, 21, 4);
    let op2 = bits(word, 16, 5);
    let op3 = bits(word, 10, 6);
    let rn = bits(word, 5, 5);
    let op4 = bits(word, 0, 5);
    if op2 != 0b11111 { return; }
    let pauth = true;
    let pauthlr = true;
    match (opc, op3, op4) {
        (0b0000, 0b000000, 0b00000) => {
            out.set(Mnemonic::Br);
            out.push_operand(xreg(false, rn));
        }
        (0b0000, 0b000010, 0b11111) if pauth => {
            out.set(Mnemonic::Braaz);
            out.push_operand(xreg(false, rn));
        }
        (0b0000, 0b000011, 0b11111) if pauth => {
            out.set(Mnemonic::Brabz);
            out.push_operand(xreg(false, rn));
        }
        (0b0001, 0b000000, 0b00000) => {
            out.set(Mnemonic::Blr);
            out.push_operand(xreg(false, rn));
        }
        (0b0001, 0b000010, 0b11111) if pauth => {
            out.set(Mnemonic::Blraaz);
            out.push_operand(xreg(false, rn));
        }
        (0b0001, 0b000011, 0b11111) if pauth => {
            out.set(Mnemonic::Blrabz);
            out.push_operand(xreg(false, rn));
        }
        (0b0010, 0b000000, 0b00000) => {
            out.set(Mnemonic::Ret);
            if rn != 30 { out.push_operand(xreg(false, rn)); }
        }
        (0b0010, 0b000010, 0b11111) if pauth && rn == 0b11111 => { out.set(Mnemonic::Retaa); }
        (0b0010, 0b000011, 0b11111) if pauth && rn == 0b11111 => { out.set(Mnemonic::Retab); }
        (0b0010, 0b000010, _) if pauthlr && rn == 0b11111 && op4 != 0b11111 => {
            out.set(Mnemonic::Retaasppcr);
            out.push_operand(xreg(false, op4));
        }
        (0b0010, 0b000011, _) if pauthlr && rn == 0b11111 && op4 != 0b11111 => {
            out.set(Mnemonic::Retabsppcr);
            out.push_operand(xreg(false, op4));
        }
        (0b0100, 0b000000, 0b00000) if rn == 0b11111 => { out.set(Mnemonic::Eret); }
        (0b0100, 0b000010, 0b11111) if pauth && rn == 0b11111 => { out.set(Mnemonic::Eretaa); }
        (0b0100, 0b000011, 0b11111) if pauth && rn == 0b11111 => { out.set(Mnemonic::Eretab); }
        (0b0101, 0b000000, 0b00000) if rn == 0b11111 => { out.set(Mnemonic::Drps); }
        (0b1000, 0b000010, _) if pauth => {
            out.set(Mnemonic::Braa);
            out.push_operand(xreg(false, rn));
            out.push_operand(xreg(true, op4));
        }
        (0b1000, 0b000011, _) if pauth => {
            out.set(Mnemonic::Brab);
            out.push_operand(xreg(false, rn));
            out.push_operand(xreg(true, op4));
        }
        (0b1001, 0b000010, _) if pauth => {
            out.set(Mnemonic::Blraa);
            out.push_operand(xreg(false, rn));
            out.push_operand(xreg(true, op4));
        }
        (0b1001, 0b000011, _) if pauth => {
            out.set(Mnemonic::Blrab);
            out.push_operand(xreg(false, rn));
            out.push_operand(xreg(true, op4));
        }
        _ => {}
    }
}
#[inline] fn decode_exception(word: u32, out: &mut Instruction) {
    let opc = bits(word, 21, 3);
    let imm16 = bits(word, 5, 16);
    let op2 = bits(word, 2, 3);
    let ll = bits(word, 0, 2);
    if op2 != 0 { return; }
    let imm = Operand::ImmUnsigned(imm16 as u64);
    match (opc, ll) {
        (0b000, 0b01) => {
            out.set(Mnemonic::Svc);
            out.push_operand(imm);
        }
        (0b000, 0b10) => {
            out.set(Mnemonic::Hvc);
            out.push_operand(imm);
        }
        (0b000, 0b11) => {
            out.set(Mnemonic::Smc);
            out.push_operand(imm);
        }
        (0b001, 0b00) => {
            out.set(Mnemonic::Brk);
            out.push_operand(imm);
        }
        (0b010, 0b00) => {
            out.set(Mnemonic::Hlt);
            out.push_operand(imm);
        }
        (0b011, 0b00) if true => {
            out.set(Mnemonic::Tcancel);
            out.push_operand(imm);
        }
        (0b111, 0b00) if true => {
            if (imm16 & 0xEF80) == 0 {
                out.set(Mnemonic::Tenter);
                out.push_operand(Operand::ImmUnsigned((imm16 & 0x7f) as u64));
                if (imm16 & 0x1000) != 0 { out.push_operand(sysop!("nb")); }
            }
        }
        (0b101, 0b01) => {
            out.set(Mnemonic::Dcps1);
            push_optional_imm(out, imm16);
        }
        (0b101, 0b10) => {
            out.set(Mnemonic::Dcps2);
            push_optional_imm(out, imm16);
        }
        (0b101, 0b11) => {
            out.set(Mnemonic::Dcps3);
            push_optional_imm(out, imm16);
        }
        _ => {}
    }
}
#[inline] fn push_optional_imm(out: &mut Instruction, imm16: u32) {
    if imm16 != 0 { out.push_operand(Operand::ImmUnsigned(imm16 as u64)); }
}
#[inline] fn decode_tchange(word: u32, out: &mut Instruction) {
        if bit(word, 21) != 0 || bit(word, 16) != 0 || bits(word, 12, 4) != 0 { return; }
    let backward = bit(word, 18) == 1;
    let nb = bit(word, 17) == 1; // no-barrier modifier (trailing `, nb`).
    let rt = bits(word, 0, 5);
    match bits(word, 19, 2) {
        0b00 => {
            if bits(word, 10, 2) != 0 { return; }
            let xn = bits(word, 5, 5);
            out.set(if backward {
                Mnemonic::Tchangeb
            } else {
                Mnemonic::Tchangef
            });
            out.push_operand(xreg(false, rt));
            out.push_operand(xreg(false, xn));
        }
        0b10 => {
            let imm = bits(word, 5, 7);
            out.set(if backward {
                Mnemonic::Tchangeb
            } else {
                Mnemonic::Tchangef
            });
            out.push_operand(xreg(false, rt));
            out.push_operand(Operand::ImmUnsigned(imm as u64));
        }
        _ => return,
    }
    if nb { out.push_operand(sysop!("nb")); }
}
#[inline] fn decode_system(word: u32, out: &mut Instruction) {
    let l = bit(word, 21);
    let op0 = bits(word, 19, 2);
    let op1 = bits(word, 16, 3);
    let crn = bits(word, 12, 4);
    let crm = bits(word, 8, 4);
    let op2 = bits(word, 5, 3);
    let rt = bits(word, 0, 5);
    if l == 0 {
        match op0 {
            0b00 => {
                decode_op0_00_named(out, false, op1, crn, crm, op2, rt);
                if out.is_invalid() && op0_00_unallocated(false, op1, crn, crm, op2, rt) {
                    decode_sysreg_move(out, false, op0, op1, crn, crm, op2, rt);
                }
            }
            0b01 => {
                decode_sys(out, op1, crn, crm, op2, rt, false);
            }
            _ => {
                decode_sysreg_move(out, false, op0, op1, crn, crm, op2, rt);
            }
        }
    } else {
        match op0 {
            0b00 => {
                decode_op0_00_named(out, true, op1, crn, crm, op2, rt);
                if out.is_invalid() && op0_00_unallocated(true, op1, crn, crm, op2, rt) {
                    decode_sysreg_move(out, true, op0, op1, crn, crm, op2, rt);
                }
            }
            0b01 => {
                decode_sys(out, op1, crn, crm, op2, rt, true);
            }
            0b10 | 0b11 => {
                decode_sysreg_move(out, true, op0, op1, crn, crm, op2, rt);
            }
            _ => {}
        }
    }
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_op0_00_named(
    out: &mut Instruction,
    read: bool,
    op1: u32,
    crn: u32,
    crm: u32,
    op2: u32,
    rt: u32,
) {
    if read {
        decode_systemresult(out, op1, crn, crm, op2, rt);
        return;
    }
    if crn == 0b0100 {
        decode_msr_imm(out, op1, op2, crm, rt);
    } else if crn == 0b0010 {
        decode_hint(out, crm, op2, rt);
    } else if crn == 0b0011 {
        decode_barrier(out, crm, op2, rt);
    } else if crn == 0b0001 {
        decode_wfxt(out, crm, op2, rt);
    }
}
#[inline] fn op0_00_unallocated(read: bool, op1: u32, crn: u32, crm: u32, op2: u32, rt: u32) -> bool {
    let mut scratch = Instruction::default();
    decode_op0_00_named(&mut scratch, read, op1, crn, crm, op2, rt);
    scratch.is_invalid()
}
#[inline] fn decode_msr_imm(out: &mut Instruction, op1: u32, op2: u32, crm: u32, rt: u32) {
    if rt != 0b11111 { return; }
    if op1 == 0b011 && op2 == 0b011 {
        let is_start = (crm & 0b0001) != 0;
        let sm = (crm & 0b0010) != 0;
        let za = (crm & 0b0100) != 0;
        out.set(if is_start {
            Mnemonic::Smstart
        } else {
            Mnemonic::Smstop
        });
        match (sm, za) {
            (true, false) => out.push_operand(sysop!("sm")),
            (false, true) => out.push_operand(sysop!("za")),
            _ => {}
        }
        return;
    }
    if op1 == 0b000 {
        let code = match op2 {
            0b000 => Some(Mnemonic::Cfinv),
            0b001 => Some(Mnemonic::Xaflag),
            0b010 => Some(Mnemonic::Axflag),
            _ => None,
        };
        if let Some(c) = code {
            out.set(c);
            return;
        }
    }
    if let Some(field_op) = pstate_field_op(op1, op2, crm) {
        out.set(Mnemonic::Msr);
        out.set_alias(Mnemonic::Msr);
        out.push_operand(field_op);
        out.push_operand(Operand::ImmUnsigned(crm as u64));
        return;
    }
    out.set(Mnemonic::Msr);
    let sr = SystemReg::from_encoding(0, op1 as u8, 0b0100, crm as u8, op2 as u8);
    out.push_operand(Operand::SysReg(sr));
    out.push_operand(xreg(false, 0b11111));
}
#[inline] const fn pstate_field_op(op1: u32, op2: u32, crm: u32) -> Option<Operand> {
    let op = match (op1, op2) {
        (0b000, 0b011) => sysop!("uao"),
        (0b000, 0b101) => sysop!("spsel"),
        (0b011, 0b001) if crm <= 1 => sysop!("ssbs"),
        (0b011, 0b010) => sysop!("dit"),
        (0b011, 0b100) => sysop!("tco"),
        (0b011, 0b110) => sysop!("daifset"),
        (0b011, 0b111) => sysop!("daifclr"),
        (0b001, 0b000) => sysop!("allint"),
        _ => return None,
    };
    Some(op)
}
#[inline] fn decode_hint(out: &mut Instruction, crm: u32, op2: u32, rt: u32) {
    if rt != 0b11111 { return; }
    let sel = (crm << 3) | op2; // CRm:op2, the HINT immediate.
    let pauth = true;
    let code = match sel {
        0 => Mnemonic::Nop,
        1 => Mnemonic::Yield,
        2 => Mnemonic::Wfe,
        3 => Mnemonic::Wfi,
        4 => Mnemonic::Sev,
        5 => Mnemonic::Sevl,
        6 if true => Mnemonic::Dgh,
        7 if pauth => {
            out.set(Mnemonic::Hint);
            out.set_alias(Mnemonic::Xpaclri);
            return;
        }
        8 if pauth => return set_pauth_hint(out, Mnemonic::Pacia1716),
        10 if pauth => return set_pauth_hint(out, Mnemonic::Pacib1716),
        12 if pauth => return set_pauth_hint(out, Mnemonic::Autia1716),
        14 if pauth => return set_pauth_hint(out, Mnemonic::Autib1716),
        16 => Mnemonic::Esb,
        17 => Mnemonic::Psb, // PSB CSYNC
        18 => {
            if true {
                out.set(Mnemonic::Tsb);
                out.push_operand(sysop!("csync"));
                return;
            }
            return set_generic_hint(out, sel);
        }
        19 if true => {
            out.set(Mnemonic::Gcsb);
            out.push_operand(sysop!("dsync"));
            return;
        }
        20 => Mnemonic::Csdb,
        22 if true => Mnemonic::Clrbhb,
        24 if pauth => return set_pauth_hint(out, Mnemonic::Paciaz),
        25 if pauth => return set_pauth_hint(out, Mnemonic::Paciasp),
        26 if pauth => return set_pauth_hint(out, Mnemonic::Pacibz),
        27 if pauth => return set_pauth_hint(out, Mnemonic::Pacibsp),
        28 if pauth => return set_pauth_hint(out, Mnemonic::Autiaz),
        29 if pauth => return set_pauth_hint(out, Mnemonic::Autiasp),
        30 if pauth => return set_pauth_hint(out, Mnemonic::Autibz),
        31 if pauth => return set_pauth_hint(out, Mnemonic::Autibsp),
        39 if pauth => return set_pauth_hint(out, Mnemonic::Pacm),
        40 if true => {
            out.set(Mnemonic::Chkfeat);
            out.push_operand(xreg(false, 16));
            return;
        }
        _ if crm == 0b0110  => {
            match op2 {
                0 => {
                    out.set(Mnemonic::Stshh);
                    out.push_operand(sysop!("keep"));
                }
                1 => {
                    out.set(Mnemonic::Stshh);
                    out.push_operand(sysop!("strm"));
                }
                2 => out.set(Mnemonic::Shuh),
                3 => {
                    out.set(Mnemonic::Shuh);
                    out.push_operand(sysop!("ph"));
                }
                4 => out.set(Mnemonic::Stcph),
                _ => {
                    out.set(Mnemonic::Stshh);
                    out.push_operand(Operand::ImmUnsigned(op2 as u64));
                }
            }
            return;
        }
        _ if crm == 0b0100 && (op2 & 0b001) == 0 => {
            out.set(Mnemonic::Bti);
            let t = match op2 {
                0b010 => Some(sysop!("c")),
                0b100 => Some(sysop!("j")),
                0b110 => Some(sysop!("jc")),
                _ => None,
            };
            if let Some(op) = t { out.push_operand(op); }
            return;
        }
        _ => return set_generic_hint(out, sel),
    };
    out.set(code);
    if matches!(code, Mnemonic::Psb) { out.push_operand(sysop!("csync")); }
}
#[inline] fn set_pauth_hint(out: &mut Instruction, m: Mnemonic) {
    out.set(Mnemonic::Hint);
    out.set_alias(m);
}
#[inline] fn set_generic_hint(out: &mut Instruction, sel: u32) {
    out.set(Mnemonic::Hint);
    out.push_operand(Operand::ImmUnsigned(sel as u64));
}
#[inline] fn decode_wfxt(out: &mut Instruction, crm: u32, op2: u32, rt: u32) {
    if crm != 0  { return; }
    match op2 {
        0b000 => {
            out.set(Mnemonic::Wfet);
            out.push_operand(xreg(false, rt));
        }
        0b001 => {
            out.set(Mnemonic::Wfit);
            out.push_operand(xreg(false, rt));
        }
        _ => {}
    }
}
#[inline] fn decode_barrier(out: &mut Instruction, crm: u32, op2: u32, rt: u32) {
    if rt != 0b11111 { return; }
    match op2 {
        0b001 => {
            if (crm & 0b0011) == 0b0010  {
                out.set(Mnemonic::Dsb);
                let op = match (crm >> 2) & 0b11 {
                    0b00 => sysop!("oshnxs"),
                    0b01 => sysop!("nshnxs"),
                    0b10 => sysop!("ishnxs"),
                    _ => sysop!("synxs"),
                };
                out.push_operand(op);
            }
        }
        0b010 => {
            out.set(Mnemonic::Clrex);
            if crm != 0b1111 { out.push_operand(Operand::ImmUnsigned(crm as u64)); }
        }
        0b011 if crm == 0 => {
            if true { out.set(Mnemonic::Tcommit); }
        }
        0b100 => {
            out.set(Mnemonic::Dsb);
            if crm == 0b0000 { out.set_alias(Mnemonic::Ssbb); } else if crm == 0b0100 { out.set_alias(Mnemonic::Pssbb); } else {
                push_barrier_option(out, crm);
            }
        }
        0b101 => {
            out.set(Mnemonic::Dmb);
            push_barrier_option(out, crm);
        }
        0b110 => {
            out.set(Mnemonic::Isb);
            if crm != 0b1111 { out.push_operand(Operand::ImmUnsigned(crm as u64)); }
        }
        0b111 => { out.set(Mnemonic::Sb); }
        _ => {}
    }
}
#[inline] fn push_barrier_option(out: &mut Instruction, crm: u32) {
    let op = match crm {
        0b0001 => sysop!("oshld"),
        0b0010 => sysop!("oshst"),
        0b0011 => sysop!("osh"),
        0b0101 => sysop!("nshld"),
        0b0110 => sysop!("nshst"),
        0b0111 => sysop!("nsh"),
        0b1001 => sysop!("ishld"),
        0b1010 => sysop!("ishst"),
        0b1011 => sysop!("ish"),
        0b1101 => sysop!("ld"),
        0b1110 => sysop!("st"),
        0b1111 => sysop!("sy"),
        _ => Operand::ImmUnsigned(crm as u64),
    };
    out.push_operand(op);
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_sys(
    out: &mut Instruction,
    op1: u32,
    crn: u32,
    crm: u32,
    op2: u32,
    rt: u32,
    read: bool,
) {
    if !read && crn == 7 && crm == 3 && op1 == 3 {
        let m = match op2 {
            0b100 => Some(Mnemonic::Cfp),
            0b101 => Some(Mnemonic::Dvp),
            0b111 => Some(Mnemonic::Cpp),
            _ => None,
        };
        if let Some(m) = m {
            out.set(Mnemonic::Sys);
            out.set_alias(m);
            out.push_operand(sysop!("rctx"));
            out.push_operand(xreg(false, rt));
            return;
        }
    }
    if decode_gcs_sys(out, op1, crn, crm, op2, rt, read) { return; }
    if let Some(t) = crate::tables::sysins::lookup(read, op1, crn, crm, op2) {
        out.set(if read { Mnemonic::Sysl } else { Mnemonic::Sys });
        out.set_alias(t.mnem);
        if t.token != SysToken::EMPTY && t.kw_first { out.push_operand(Operand::SysOp(t.token)); }
        if t.needs_rt { out.push_operand(xreg(false, rt)); }
        if t.token != SysToken::EMPTY && !t.kw_first { out.push_operand(Operand::SysOp(t.token)); }
        return;
    }
    if read {
        out.set(Mnemonic::Sysl);
        out.push_operand(xreg(false, rt));
        out.push_operand(Operand::ImmUnsigned(op1 as u64));
        out.push_operand(Operand::SysOp(SysToken::cr(crn)));
        out.push_operand(Operand::SysOp(SysToken::cr(crm)));
        out.push_operand(Operand::ImmUnsigned(op2 as u64));
        return;
    }
    out.set(Mnemonic::Sys);
    out.push_operand(Operand::ImmUnsigned(op1 as u64));
    out.push_operand(Operand::SysOp(SysToken::cr(crn)));
    out.push_operand(Operand::SysOp(SysToken::cr(crm)));
    out.push_operand(Operand::ImmUnsigned(op2 as u64));
    out.push_operand(xreg(false, rt));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_gcs_sys(
    out: &mut Instruction,
    op1: u32,
    crn: u32,
    crm: u32,
    op2: u32,
    rt: u32,
    read: bool,
) -> bool {
    if crn != 7 || crm != 7  { return false; }
    let (code, takes_rt, elide): (Mnemonic, bool, bool) = match (read, op1, op2) {
        (false, 0, 4) => (Mnemonic::Gcspushx, false, false),
        (false, 0, 5) => (Mnemonic::Gcspopcx, false, false),
        (false, 0, 6) => (Mnemonic::Gcspopx, false, false),
        (false, 3, 0) => (Mnemonic::Gcspushm, true, false),
        (false, 3, 2) => (Mnemonic::Gcsss1, true, false),
        (true, 3, 1) => (Mnemonic::Gcspopm, true, true),
        (true, 3, 3) => (Mnemonic::Gcsss2, true, false),
        _ => return false,
    };
    out.set(code);
    if takes_rt && !(elide && rt == 0b11111) { out.push_operand(xreg(false, rt)); }
    true
}
#[inline] fn decode_systemresult(
    out: &mut Instruction,
    op1: u32,
    crn: u32,
    crm: u32,
    op2: u32,
    rt: u32,
) {
        if op1 != 0b011 || crn != 0b0011 || op2 != 0b011 { return; }
    match crm {
        0 => out.set(Mnemonic::Tstart),
        1 => out.set(Mnemonic::Ttest),
        _ => return,
    }
    out.push_operand(xreg(false, rt));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_sysreg_move(
    out: &mut Instruction,
    read: bool,
    op0: u32,
    op1: u32,
    crn: u32,
    crm: u32,
    op2: u32,
    rt: u32,
) {
    let sr = SystemReg::from_encoding(op0 as u8, op1 as u8, crn as u8, crm as u8, op2 as u8);
    if read {
        out.set(Mnemonic::Mrs);
        out.push_operand(xreg(false, rt));
        out.push_operand(Operand::SysReg(sr));
    } else {
        out.set(Mnemonic::Msr);
        out.push_operand(Operand::SysReg(sr));
        out.push_operand(xreg(false, rt));
    }
}
#[inline] fn decode_system_pair(word: u32, out: &mut Instruction) {
        let l = bit(word, 21);
    let op0 = bits(word, 19, 2);
    let op1 = bits(word, 16, 3);
    let crn = bits(word, 12, 4);
    let crm = bits(word, 8, 4);
    let op2 = bits(word, 5, 3);
    let rt = bits(word, 0, 5);
    if l == 0 && op0 == 0b01 {
        decode_sysp(out, op1, crn, crm, op2, rt);
        return;
    }
    if rt & 1 != 0 { return; }
    let pair = match reg_pair(rt) {
        Some(p) => p,
        None => return,
    };
    let sr = SystemReg::from_encoding(op0 as u8, op1 as u8, crn as u8, crm as u8, op2 as u8);
    if l == 1 {
        out.set(Mnemonic::Mrrs);
        out.push_operand(pair);
        out.push_operand(Operand::SysReg(sr));
    } else {
        out.set(Mnemonic::Msrr);
        out.push_operand(Operand::SysReg(sr));
        out.push_operand(pair);
    }
}
#[inline] fn decode_sysp(out: &mut Instruction, op1: u32, crn: u32, crm: u32, op2: u32, rt: u32) {
    if rt & 1 != 0 && rt != 0b11111 { return; }
    if let Some(t) = crate::tables::sysins::lookup(false, op1, crn, crm, op2) {
        if t.mnem as u16 == Mnemonic::Tlbi as u16 {
            if let Some(pair) = reg_pair_or_zz(rt) {
                out.set(Mnemonic::Sysp);
                out.set_alias(Mnemonic::Tlbip);
                out.push_operand(Operand::SysOp(t.token));
                out.push_operand(pair);
                return;
            }
            return;
        }
    }
    out.set(Mnemonic::Sysp);
    out.push_operand(Operand::ImmUnsigned(op1 as u64));
    out.push_operand(Operand::SysOp(SysToken::cr(crn)));
    out.push_operand(Operand::SysOp(SysToken::cr(crm)));
    out.push_operand(Operand::ImmUnsigned(op2 as u64));
    if rt != 0b11111 {
        if let Some(pair) = reg_pair(rt) { out.push_operand(pair); }
    }
}
#[inline] fn reg_pair(rt: u32) -> Option<Operand> {
    if rt & 1 != 0 { return None; }
    Some(Operand::RegPair {
        first: gp_register(false, RegWidth::X64, (rt & 0x1f) as u8),
        second: gp_register(false, RegWidth::X64, ((rt + 1) & 0x1f) as u8),
    })
}
#[inline] fn reg_pair_or_zz(rt: u32) -> Option<Operand> {
    if rt == 0b11111 {
        return Some(Operand::RegPair { first: gp_register(false, RegWidth::X64, 31), second: gp_register(false, RegWidth::X64, 31), });
    }
    reg_pair(rt)
}
