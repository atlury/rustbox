use crate::decode::bits::{bit, bits, sign_extend};
use crate::decode::ldst_simd;
use crate::enums::ExtendType;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{MemIndexMode, Operand};
use crate::register::{gp_register, RegWidth, Register};
use crate::sysop::SysToken;
#[inline] fn gp(use_sp: bool, w: RegWidth, n: u32) -> Operand {
    Operand::Reg {
        reg: gp_register(use_sp, w, (n & 0x1f) as u8),
        arr: None,
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn w_of(x: u32) -> RegWidth {
    if x & 1 == 1 {
        RegWidth::X64
    } else {
        RegWidth::W32
    }
}
#[inline] fn simd_op(r: Register) -> Operand {
    Operand::Reg { reg: r, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn fp_reg(size_code: u32, n: u32) -> Register {
    let n = (n & 0x1f) as usize;
    match size_code {
        0 => B[n],
        1 => H[n],
        2 => S[n],
        3 => D[n],
        _ => Q[n],
    }
}
#[rustfmt::skip]
const B: [Register; 32] = crate::register::BANK_B;
#[rustfmt::skip]
const H: [Register; 32] = crate::register::BANK_H;
#[rustfmt::skip]
const S: [Register; 32] = crate::register::BANK_S;
#[rustfmt::skip]
const D: [Register; 32] = crate::register::BANK_D;
#[rustfmt::skip]
const Q: [Register; 32] = crate::register::BANK_Q;
#[inline] fn mem_off(rn: u32, imm: i64) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm, mode: MemIndexMode::Offset, }
}
#[inline] fn mem_post(rn: u32, imm: i64) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm, mode: MemIndexMode::PostImm, }
}
#[inline] fn mem_pre(rn: u32, imm: i64) -> Operand {
    Operand::MemImm { base: gp_register(true, RegWidth::X64, (rn & 0x1f) as u8), imm, mode: MemIndexMode::PreIndex, }
}
#[inline] fn prefetch_op(rt: u32) -> Operand {
    macro_rules! sop {
        ($s:literal) => {
            const { Operand::SysOp(SysToken::of($s)) }
        };
    }
    let ty = (rt >> 3) & 3;
    let target = (rt >> 1) & 3;
    let policy = rt & 1;
    if ty == 3 || target == 3 {
        return Operand::ImmUnsigned(rt as u64);
    }
    match (ty, target, policy) {
        (0, 0, 0) => sop!("pldl1keep"),
        (0, 0, 1) => sop!("pldl1strm"),
        (0, 1, 0) => sop!("pldl2keep"),
        (0, 1, 1) => sop!("pldl2strm"),
        (0, 2, 0) => sop!("pldl3keep"),
        (0, 2, 1) => sop!("pldl3strm"),
        (1, 0, 0) => sop!("plil1keep"),
        (1, 0, 1) => sop!("plil1strm"),
        (1, 1, 0) => sop!("plil2keep"),
        (1, 1, 1) => sop!("plil2strm"),
        (1, 2, 0) => sop!("plil3keep"),
        (1, 2, 1) => sop!("plil3strm"),
        (2, 0, 0) => sop!("pstl1keep"),
        (2, 0, 1) => sop!("pstl1strm"),
        (2, 1, 0) => sop!("pstl2keep"),
        (2, 1, 1) => sop!("pstl2strm"),
        (2, 2, 0) => sop!("pstl3keep"),
        _ => sop!("pstl3strm"),
    }
}
#[inline] fn rprfop_op(imm6: u32) -> Operand {
    let imm6 = imm6 & 0x3f;
    if (imm6 & 0b111010) == 0 {
        return match (imm6 & 0b100, imm6 & 1) {
            (0, 0) => const { Operand::SysOp(SysToken::of("pldkeep")) },
            (0, _) => const { Operand::SysOp(SysToken::of("pstkeep")) },
            (_, 0) => const { Operand::SysOp(SysToken::of("pldstrm")) },
            (_, _) => const { Operand::SysOp(SysToken::of("pststrm")) },
        };
    }
    Operand::ImmUnsigned(imm6 as u64)
}
#[cfg(feature = "sve")]
#[inline] pub(crate) fn prefetch_op_sve(prfop: u32) -> Operand {
    macro_rules! sop {
        ($s:literal) => {
            const { Operand::SysOp(SysToken::of($s)) }
        };
    }
    let prfop = prfop & 0xf;
    let target = (prfop >> 1) & 3;
    if target == 3 {
        return Operand::ImmUnsigned(prfop as u64);
    }
    match prfop {
        0b0000 => sop!("pldl1keep"),
        0b0001 => sop!("pldl1strm"),
        0b0010 => sop!("pldl2keep"),
        0b0011 => sop!("pldl2strm"),
        0b0100 => sop!("pldl3keep"),
        0b0101 => sop!("pldl3strm"),
        0b1000 => sop!("pstl1keep"),
        0b1001 => sop!("pstl1strm"),
        0b1010 => sop!("pstl2keep"),
        0b1011 => sop!("pstl2strm"),
        0b1100 => sop!("pstl3keep"),
        _ => sop!("pstl3strm"),
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let b2725 = bits(word, 25, 3); // word<27:25>
    let b28 = bit(word, 28);
    if bits(word, 27, 3) == 0b011 && bits(word, 24, 2) == 0b00 {
        decode_literal(word, ip, out);
        return;
    }
    if bits(word, 24, 6) == 0b001000 {
        decode_exclusive(word, out);
        return;
    }
    if bits(word, 24, 6) == 0b001001 {
        decode_lsui(word, out);
        return;
    }
    if bit(word, 31) == 0 {
        match bits(word, 24, 6) {
            0b001100 | 0b001101 => {
                ldst_simd::decode(word, out);
                return;
            }
            _ => {}
        }
    }
    if bits(word, 30, 2) == 0b00
        && bits(word, 27, 3) == 0b011
        && bits(word, 24, 2) == 0b01
        && bit(word, 21) == 0
        && bits(word, 10, 2) == 0b01
    {
        if true {
            crate::decode::mops::decode(word, out);
        }
        return;
    }
    if bits(word, 30, 2) == 0b00
        && bits(word, 27, 3) == 0b011
        && bits(word, 24, 2) == 0b01
        && bit(word, 26) == 1
        && bits(word, 10, 2) == 0b00
        && bits(word, 21, 3) == 0b110
    {
        if true {
            crate::decode::mops::decode_setg_option(word, out);
        }
        return;
    }
    if bits(word, 24, 6) == 0b011001 {
        decode_ldst_tags_or_ldapstl(word, out);
        return;
    }
    if bits(word, 27, 3) == 0b011
        && bit(word, 26) == 1
        && bits(word, 24, 2) == 0b01
        && bit(word, 21) == 0
        && bits(word, 10, 2) == 0b10
    {
        decode_fp_ldapstl(word, out);
        return;
    }
    if bits(word, 27, 3) == 0b101 {
        decode_pair(word, out);
        return;
    }
    if bits(word, 27, 3) == 0b111 {
        if bit(word, 24) == 1 {
            decode_reg_unsigned(word, out);
            return;
        }
        if bit(word, 21) == 1 {
            match bits(word, 10, 2) {
                0b10 => decode_reg_offset(word, out),
                0b00 => decode_atomic(word, out),
                0b01 => decode_pac(word, out),
                _ => decode_pac(word, out),
            }
            return;
        } else {
            match bits(word, 10, 2) {
                0b00 => decode_reg_unscaled(word, out), // LDUR/STUR
                0b01 => decode_reg_immpost(word, out),  // post-index
                0b10 => decode_reg_unpriv(word, out),   // LDTR/STTR
                _ => decode_reg_immpre(word, out),      // pre-index (0b11)
            }
            return;
        }
    }
    let _ = (b2725, b28);
}
struct LdStForm {
    code: Mnemonic,
    is_fp: bool,
    fp_code: u32,
    gp_x: bool,
    scale: u32,
    is_prfm: bool,
}
fn classify_reg(size: u32, v: u32, opc: u32, variant: RegVariant) -> Option<LdStForm> {
    let fpf = |code: Mnemonic, fp_code: u32, scale: u32| LdStForm {
        code,
        is_fp: true,
        fp_code,
        gp_x: false,
        scale,
        is_prfm: false,
    };
    if v == 1 {
        let acc = ((opc >> 1) << 2) | size;
        if acc > 4 { return None; }
        let load = (opc & 1) == 1;
        let code = match variant {
            RegVariant::Unsigned => {
                if load {
                    [
                        Mnemonic::Ldr,
                        Mnemonic::Ldr,
                        Mnemonic::Ldr,
                        Mnemonic::Ldr,
                        Mnemonic::Ldr,
                    ][acc as usize]
                } else {
                    [
                        Mnemonic::Str,
                        Mnemonic::Str,
                        Mnemonic::Str,
                        Mnemonic::Str,
                        Mnemonic::Str,
                    ][acc as usize]
                }
            }
            RegVariant::Unscaled => {
                if load {
                    fp_unscaled_code(acc, true)
                } else {
                    fp_unscaled_code(acc, false)
                }
            }
            RegVariant::ImmPost | RegVariant::ImmPre => {
                if load {
                    fp_immidx_code(acc, true, variant)
                } else {
                    fp_immidx_code(acc, false, variant)
                }
            }
            RegVariant::RegOff => {
                match (acc, load) {
                    (0, true) | (1, true) | (2, true) => Mnemonic::Ldr,
                    (3, true) => Mnemonic::Ldr,
                    (4, true) => Mnemonic::Ldr,
                    (0, false) | (1, false) | (2, false) => Mnemonic::Str,
                    (3, false) => Mnemonic::Str,
                    (4, false) => Mnemonic::Str,
                    _ => return None,
                }
            }
        };
        return Some(fpf(code, acc, acc));
    }
    match variant {
        RegVariant::Unsigned | RegVariant::RegOff => classify_gp(size, opc, variant),
        RegVariant::Unscaled => classify_gp_unscaled(size, opc),
        RegVariant::ImmPost | RegVariant::ImmPre => classify_gp_immidx(size, opc, variant),
    }
}
#[derive(Clone, Copy, PartialEq)]
enum RegVariant {
    Unsigned,
    Unscaled,
    ImmPost,
    ImmPre,
    RegOff,
}
fn classify_gp(size: u32, opc: u32, variant: RegVariant) -> Option<LdStForm> {
    let reg = variant == RegVariant::RegOff;
    macro_rules! f {
        ($code:expr, $x:expr) => {
            Some(LdStForm {
                code: $code,
                is_fp: false,
                fp_code: 0,
                gp_x: $x,
                scale: size,
                is_prfm: false,
            })
        };
    }
    match (size, opc) {
        (0, 0b00) => f!(
            if reg {
                Mnemonic::Strb
            } else {
                Mnemonic::Strb
            },
            false
        ),
        (0, 0b01) => f!(
            if reg {
                Mnemonic::Ldrb
            } else {
                Mnemonic::Ldrb
            },
            false
        ),
        (0, 0b10) => f!(
            if reg {
                Mnemonic::Ldrsb
            } else {
                Mnemonic::Ldrsb
            },
            true
        ),
        (0, 0b11) => f!(
            if reg {
                Mnemonic::Ldrsb
            } else {
                Mnemonic::Ldrsb
            },
            false
        ),
        (1, 0b00) => f!(
            if reg {
                Mnemonic::Strh
            } else {
                Mnemonic::Strh
            },
            false
        ),
        (1, 0b01) => f!(
            if reg {
                Mnemonic::Ldrh
            } else {
                Mnemonic::Ldrh
            },
            false
        ),
        (1, 0b10) => f!(
            if reg {
                Mnemonic::Ldrsh
            } else {
                Mnemonic::Ldrsh
            },
            true
        ),
        (1, 0b11) => f!(
            if reg {
                Mnemonic::Ldrsh
            } else {
                Mnemonic::Ldrsh
            },
            false
        ),
        (2, 0b00) => f!(
            if reg {
                Mnemonic::Str
            } else {
                Mnemonic::Str
            },
            false
        ),
        (2, 0b01) => f!(
            if reg {
                Mnemonic::Ldr
            } else {
                Mnemonic::Ldr
            },
            false
        ),
        (2, 0b10) => f!(
            if reg {
                Mnemonic::Ldrsw
            } else {
                Mnemonic::Ldrsw
            },
            true
        ),
        (3, 0b00) => f!(
            if reg {
                Mnemonic::Str
            } else {
                Mnemonic::Str
            },
            true
        ),
        (3, 0b01) => f!(
            if reg {
                Mnemonic::Ldr
            } else {
                Mnemonic::Ldr
            },
            true
        ),
        (3, 0b10) => {
            Some(LdStForm {
                code: if reg {
                    Mnemonic::Prfm
                } else {
                    Mnemonic::Prfm
                },
                is_fp: false,
                fp_code: 0,
                gp_x: true,
                scale: 3,
                is_prfm: true,
            })
        }
        _ => None,
    }
}
fn classify_gp_unscaled(size: u32, opc: u32) -> Option<LdStForm> {
    macro_rules! f {
        ($code:expr, $x:expr) => {
            Some(LdStForm {
                code: $code,
                is_fp: false,
                fp_code: 0,
                gp_x: $x,
                scale: 0,
                is_prfm: false,
            })
        };
    }
    match (size, opc) {
        (0, 0b00) => f!(Mnemonic::Sturb, false),
        (0, 0b01) => f!(Mnemonic::Ldurb, false),
        (0, 0b10) => f!(Mnemonic::Ldursb, true),
        (0, 0b11) => f!(Mnemonic::Ldursb, false),
        (1, 0b00) => f!(Mnemonic::Sturh, false),
        (1, 0b01) => f!(Mnemonic::Ldurh, false),
        (1, 0b10) => f!(Mnemonic::Ldursh, true),
        (1, 0b11) => f!(Mnemonic::Ldursh, false),
        (2, 0b00) => f!(Mnemonic::Stur, false),
        (2, 0b01) => f!(Mnemonic::Ldur, false),
        (2, 0b10) => f!(Mnemonic::Ldursw, true),
        (3, 0b00) => f!(Mnemonic::Stur, true),
        (3, 0b01) => f!(Mnemonic::Ldur, true),
        (3, 0b10) => Some(LdStForm {
            code: Mnemonic::Prfum,
            is_fp: false,
            fp_code: 0,
            gp_x: true,
            scale: 0,
            is_prfm: true,
        }),
        _ => None,
    }
}
fn classify_gp_immidx(size: u32, opc: u32, variant: RegVariant) -> Option<LdStForm> {
    let pre = variant == RegVariant::ImmPre;
    macro_rules! f {
        ($post:expr, $prec:expr, $x:expr) => {
            Some(LdStForm {
                code: if pre { $prec } else { $post },
                is_fp: false,
                fp_code: 0,
                gp_x: $x,
                scale: 0,
                is_prfm: false,
            })
        };
    }
    match (size, opc) {
        (0, 0b00) => f!(Mnemonic::Strb, Mnemonic::Strb, false),
        (0, 0b01) => f!(Mnemonic::Ldrb, Mnemonic::Ldrb, false),
        (0, 0b10) => f!(Mnemonic::Ldrsb, Mnemonic::Ldrsb, true),
        (0, 0b11) => f!(Mnemonic::Ldrsb, Mnemonic::Ldrsb, false),
        (1, 0b00) => f!(Mnemonic::Strh, Mnemonic::Strh, false),
        (1, 0b01) => f!(Mnemonic::Ldrh, Mnemonic::Ldrh, false),
        (1, 0b10) => f!(Mnemonic::Ldrsh, Mnemonic::Ldrsh, true),
        (1, 0b11) => f!(Mnemonic::Ldrsh, Mnemonic::Ldrsh, false),
        (2, 0b00) => f!(Mnemonic::Str, Mnemonic::Str, false),
        (2, 0b01) => f!(Mnemonic::Ldr, Mnemonic::Ldr, false),
        (2, 0b10) => f!(Mnemonic::Ldrsw, Mnemonic::Ldrsw, true),
        (3, 0b00) => f!(Mnemonic::Str, Mnemonic::Str, true),
        (3, 0b01) => f!(Mnemonic::Ldr, Mnemonic::Ldr, true),
        _ => None,
    }
}
fn fp_unscaled_code(acc: u32, load: bool) -> Mnemonic {
    match (acc, load) {
        (0, true) => Mnemonic::Ldr,
        (1, true) => Mnemonic::Ldr,
        (2, true) => Mnemonic::Ldr,
        (3, true) => Mnemonic::Ldr,
        (4, true) => Mnemonic::Ldr,
        (0, false) => Mnemonic::Str,
        (1, false) => Mnemonic::Str,
        (2, false) => Mnemonic::Str,
        (3, false) => Mnemonic::Str,
        _ => Mnemonic::Str,
    }
}
fn fp_immidx_code(acc: u32, load: bool, _variant: RegVariant) -> Mnemonic {
    fp_unscaled_code(acc, load)
}
#[inline] fn decode_literal(word: u32, ip: u64, out: &mut Instruction) {
    let opc = bits(word, 30, 2);
    let v = bit(word, 26);
    let imm19 = bits(word, 5, 19);
    let rt = bits(word, 0, 5);
    let offset = sign_extend((imm19 as u64) << 2, 21);
    let target = ip.wrapping_add(offset as u64);
    if v == 1 {
        let (code, fp_code) = match opc {
            0b00 => (Mnemonic::Ldr, 2),
            0b01 => (Mnemonic::Ldr, 3),
            0b10 => (Mnemonic::Ldr, 4),
            _ => return,
        };
        out.set(code);
        out.push_operand(simd_op(fp_reg(fp_code, rt)));
        out.push_operand(Operand::Label(target));
        return;
    }
    match opc {
        0b00 => {
            out.set(Mnemonic::Ldr);
            out.push_operand(gp(false, RegWidth::W32, rt));
            out.push_operand(Operand::Label(target));
        }
        0b01 => {
            out.set(Mnemonic::Ldr);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(Operand::Label(target));
        }
        0b10 => {
            out.set(Mnemonic::Ldrsw);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(Operand::Label(target));
        }
        _ => {
            out.set(Mnemonic::Prfm);
            out.push_operand(prefetch_op(rt));
            out.push_operand(Operand::Label(target));
        }
    }
}
#[inline] fn decode_reg_unsigned(word: u32, out: &mut Instruction) {
    let size = bits(word, 30, 2);
    let v = bit(word, 26);
    let opc = bits(word, 22, 2);
    let imm12 = bits(word, 10, 12);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let form = match classify_reg(size, v, opc, RegVariant::Unsigned) {
        Some(f) => f,
        None => return,
    };
    let imm = (imm12 as i64) << form.scale;
    out.set(form.code);
    if form.is_fp { out.push_operand(simd_op(fp_reg(form.fp_code, rt))); } else {
        push_data_reg(out, &form, rt);
    }
    out.push_operand(mem_off(rn, imm));
}
#[inline] fn decode_reg_unscaled(word: u32, out: &mut Instruction) {
    let size = bits(word, 30, 2);
    let v = bit(word, 26);
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9);
    let form = match classify_reg(size, v, opc, RegVariant::Unscaled) {
        Some(f) => f,
        None => return,
    };
    out.set(form.code);
    if form.is_fp {
        out.set_alias(if (opc & 1) == 1 {
            Mnemonic::Ldur
        } else {
            Mnemonic::Stur
        });
        out.push_operand(simd_op(fp_reg(form.fp_code, rt)));
    } else {
        push_data_reg(out, &form, rt);
    }
    out.push_operand(mem_off(rn, imm));
}
#[inline] fn decode_reg_immpost(word: u32, out: &mut Instruction) {
    decode_reg_immidx(word, RegVariant::ImmPost, out);
}
#[inline] fn decode_reg_immpre(word: u32, out: &mut Instruction) {
    decode_reg_immidx(word, RegVariant::ImmPre, out);
}
#[inline] fn decode_reg_immidx(word: u32, variant: RegVariant, out: &mut Instruction) {
    let size = bits(word, 30, 2);
    let v = bit(word, 26);
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9);
    let form = match classify_reg(size, v, opc, variant) {
        Some(f) => f,
        None => return,
    };
    out.set(form.code);
    if form.is_fp {
        let load = (opc & 1) == 1;
        out.set_alias(if load { Mnemonic::Ldr } else { Mnemonic::Str });
        out.push_operand(simd_op(fp_reg(form.fp_code, rt)));
    } else {
        push_data_reg(out, &form, rt);
    }
    let mem = if variant == RegVariant::ImmPre {
        mem_pre(rn, imm)
    } else {
        mem_post(rn, imm)
    };
    out.push_operand(mem);
}
#[inline] fn decode_reg_unpriv(word: u32, out: &mut Instruction) {
    if bit(word, 26) != 0 {
        return; // V must be 0
    }
    let size = bits(word, 30, 2);
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9);
    macro_rules! emit {
        ($code:expr, $x:expr) => {{
            out.set($code);
            out.push_operand(gp(false, w_of($x as u32), rt));
            out.push_operand(mem_off(rn, imm));
            return;
        }};
    }
    match (size, opc) {
        (0, 0b00) => emit!(Mnemonic::Sttrb, 0),
        (0, 0b01) => emit!(Mnemonic::Ldtrb, 0),
        (0, 0b10) => emit!(Mnemonic::Ldtrsb, 1),
        (0, 0b11) => emit!(Mnemonic::Ldtrsb, 0),
        (1, 0b00) => emit!(Mnemonic::Sttrh, 0),
        (1, 0b01) => emit!(Mnemonic::Ldtrh, 0),
        (1, 0b10) => emit!(Mnemonic::Ldtrsh, 1),
        (1, 0b11) => emit!(Mnemonic::Ldtrsh, 0),
        (2, 0b00) => emit!(Mnemonic::Sttr, 0),
        (2, 0b01) => emit!(Mnemonic::Ldtr, 0),
        (2, 0b10) => emit!(Mnemonic::Ldtrsw, 1),
        (3, 0b00) => emit!(Mnemonic::Sttr, 1),
        (3, 0b01) => emit!(Mnemonic::Ldtr, 1),
        _ => {}
    }
}
#[inline] fn decode_reg_offset(word: u32, out: &mut Instruction) {
    let size = bits(word, 30, 2);
    let v = bit(word, 26);
    let opc = bits(word, 22, 2);
    let rm = bits(word, 16, 5);
    let option = bits(word, 13, 3);
    let s = bit(word, 12);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if (option & 0b010) == 0 { return; }
    if size == 0b11 && v == 0 && opc == 0b10 && (rt >> 3) == 0b11 {
                let imm6 = (((option >> 2) & 1) << 5) | ((option & 1) << 4) | (s << 3) | (rt & 0b111);
        out.set(Mnemonic::Rprfm);
        out.push_operand(rprfop_op(imm6));
        out.push_operand(gp(false, RegWidth::X64, rm));
        out.push_operand(mem_off(rn, 0));
        return;
    }
    let form = match classify_reg(size, v, opc, RegVariant::RegOff) {
        Some(f) => f,
        None => return,
    };
    out.set(form.code);
    if form.is_fp {
        let load = (opc & 1) == 1;
        out.set_alias(if load { Mnemonic::Ldr } else { Mnemonic::Str });
        out.push_operand(simd_op(fp_reg(form.fp_code, rt)));
    } else if form.is_prfm { out.push_operand(prefetch_op(rt)); } else { out.push_operand(gp(false, w_of(form.gp_x as u32), rt)); }
    out.push_operand(mem_ext(rn, rm, option, s, form.scale));
}
#[inline] fn mem_ext(rn: u32, rm: u32, option: u32, s: u32, scale: u32) -> Operand {
    let extend = ExtendType::from_bits(option as u8);
    let idx_w = matches!(extend, ExtendType::Uxtw | ExtendType::Sxtw);
    let index = gp_register(
        false,
        if idx_w { RegWidth::W32 } else { RegWidth::X64 },
        (rm & 0x1f) as u8,
    );
    let base = gp_register(true, RegWidth::X64, (rn & 0x1f) as u8);
    let amt = if s == 1 { scale as u8 } else { 0 };
    Operand::MemExt { base, index, extend, shift: pack_shift(option, s, amt), }
}
#[inline] fn pack_shift(_option: u32, s: u32, amt: u8) -> u8 {
    ((s as u8) << 7) | (amt & 0x7f)
}
#[inline] fn decode_pair(word: u32, out: &mut Instruction) {
    let opc = bits(word, 30, 2);
    let v = bit(word, 26);
    let idx = bits(word, 23, 2);
    let l = bit(word, 22);
    let imm7 = bits(word, 15, 7);
    let rt2 = bits(word, 10, 5);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if opc == 0b11 {
        if v == 0 {
            return decode_the_pair(idx, l, imm7, rt2, rn, rt, out);
        }
        return decode_the_pair_q(idx, l, imm7, rt2, rn, rt, out);
    }
    if opc == 0b01 && v == 0 && l == 0 {
                return emit_stgp(idx, imm7, rt2, rn, rt, out);
    }
    let is_np = idx == 0b00;
    let load = l == 1;
    if v == 1 {
        let (fp_code, scale) = match opc {
            0b00 => (2u32, 2u32),
            0b01 => (3u32, 3u32),
            0b10 => (4u32, 4u32),
            _ => return,
        };
        let code = match (load, fp_code) {
            (true, 2) => Mnemonic::Ldp,
            (true, 3) => Mnemonic::Ldp,
            (true, 4) => Mnemonic::Ldp,
            (false, 2) => Mnemonic::Stp,
            (false, 3) => Mnemonic::Stp,
            _ => Mnemonic::Stp,
        };
        let imm = sign_extend(imm7 as u64, 7) << scale;
        out.set(code);
        if is_np { out.set_alias(if load { Mnemonic::Ldnp } else { Mnemonic::Stnp }); }
        out.push_operand(simd_op(fp_reg(fp_code, rt)));
        out.push_operand(simd_op(fp_reg(fp_code, rt2)));
        out.push_operand(pair_mem(idx, rn, imm));
        return;
    }
    let (gp_x, scale, code) = match opc {
        0b00 => (false, 2u32, pair_code_gp(idx, l, GpPairKind::W)),
        0b01 => {
            if !load { return; }
            (true, 2u32, pair_code_gp(idx, l, GpPairKind::Sw))
        }
        0b10 => (true, 3u32, pair_code_gp(idx, l, GpPairKind::X)),
        _ => return,
    };
    let code = match code {
        Some(c) => c,
        None => return,
    };
    let imm = sign_extend(imm7 as u64, 7) << scale;
    out.set(code);
    let w = w_of(gp_x as u32);
    out.push_operand(gp(false, w, rt));
    out.push_operand(gp(false, w, rt2));
    out.push_operand(pair_mem(idx, rn, imm));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_the_pair(
    idx: u32,
    l: u32,
    imm7: u32,
    rt2: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
        let load = l == 1;
    let code = match (idx, load) {
        (0b00, true) => Mnemonic::Ldtnp,
        (0b00, false) => Mnemonic::Sttnp,
        (0b01, true) => Mnemonic::Ldtp,
        (0b01, false) => Mnemonic::Sttp,
        (0b10, true) => Mnemonic::Ldtp,
        (0b10, false) => Mnemonic::Sttp,
        (0b11, true) => Mnemonic::Ldtp,
        (0b11, false) => Mnemonic::Sttp,
        _ => return,
    };
    let imm = sign_extend(imm7 as u64, 7) << 3;
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(gp(false, RegWidth::X64, rt2));
    out.push_operand(pair_mem(idx, rn, imm));
}
#[inline] #[allow(clippy::too_many_arguments)]
fn decode_the_pair_q(
    idx: u32,
    l: u32,
    imm7: u32,
    rt2: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
        let load = l == 1;
    let code = match (idx, load) {
        (0b00, true) => Mnemonic::Ldtnp,
        (0b00, false) => Mnemonic::Sttnp,
        (0b01, true) => Mnemonic::Ldtp,
        (0b01, false) => Mnemonic::Sttp,
        (0b10, true) => Mnemonic::Ldtp,
        (0b10, false) => Mnemonic::Sttp,
        (0b11, true) => Mnemonic::Ldtp,
        (0b11, false) => Mnemonic::Sttp,
        _ => return,
    };
    let imm = sign_extend(imm7 as u64, 7) << 4;
    out.set(code);
    out.push_operand(simd_op(fp_reg(4, rt)));
    out.push_operand(simd_op(fp_reg(4, rt2)));
    out.push_operand(pair_mem(idx, rn, imm));
}
#[inline] fn pair_mem(idx: u32, rn: u32, imm: i64) -> Operand {
    match idx {
        0b01 => mem_post(rn, imm), // post-index
        0b11 => mem_pre(rn, imm),  // pre-index
        _ => mem_off(rn, imm),
    }
}
enum GpPairKind {
    W,
    X,
    Sw,
}
fn pair_code_gp(idx: u32, l: u32, kind: GpPairKind) -> Option<Mnemonic> {
    let load = l == 1;
    Some(match kind {
        GpPairKind::W => match (idx, load) {
            (0b00, true) => Mnemonic::Ldnp,
            (0b00, false) => Mnemonic::Stnp,
            (0b01, true) => Mnemonic::Ldp,
            (0b01, false) => Mnemonic::Stp,
            (0b10, true) => Mnemonic::Ldp,
            (0b10, false) => Mnemonic::Stp,
            (0b11, true) => Mnemonic::Ldp,
            (0b11, false) => Mnemonic::Stp,
            _ => return None,
        },
        GpPairKind::X => match (idx, load) {
            (0b00, true) => Mnemonic::Ldnp,
            (0b00, false) => Mnemonic::Stnp,
            (0b01, true) => Mnemonic::Ldp,
            (0b01, false) => Mnemonic::Stp,
            (0b10, true) => Mnemonic::Ldp,
            (0b10, false) => Mnemonic::Stp,
            (0b11, true) => Mnemonic::Ldp,
            (0b11, false) => Mnemonic::Stp,
            _ => return None,
        },
        GpPairKind::Sw => match idx {
            0b01 => Mnemonic::Ldpsw,
            0b10 => Mnemonic::Ldpsw,
            0b11 => Mnemonic::Ldpsw,
            _ => return None,
        },
    })
}
#[inline] fn emit_stgp(idx: u32, imm7: u32, rt2: u32, rn: u32, rt: u32, out: &mut Instruction) {
    let code = match idx {
        0b01 => Mnemonic::Stgp,
        0b10 => Mnemonic::Stgp,
        0b11 => Mnemonic::Stgp,
        _ => return,
    };
    let imm = sign_extend(imm7 as u64, 7) << 4;
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(gp(false, RegWidth::X64, rt2));
    out.push_operand(pair_mem(idx, rn, imm));
}
#[inline] fn decode_exclusive(word: u32, out: &mut Instruction) {
    let sz = bits(word, 30, 2);
    let o2 = bit(word, 23);
    let l = bit(word, 22);
    let o1 = bit(word, 21);
    let rs = bits(word, 16, 5);
    let o0 = bit(word, 15);
    let rt2 = bits(word, 10, 5);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if o2 == 0 {
        if o1 == 0 {
            decode_excl_single(sz, l, o0, rs, rn, rt, out);
        } else {
            if bit(sz, 1) == 1 {
                decode_excl_pair(sz, l, o0, rs, rt2, rn, rt, out);
            } else if rt2 == 0b11111 {
                decode_casp(sz, l, o0, rs, rn, rt, out);
            }
        }
    } else {
        if o1 == 1 {
            if rt2 == 0b11111 {
                decode_cas(sz, l, o0, rs, rn, rt, out);
            }
        } else {
            decode_ordered(sz, l, o0, rn, rt, out);
        }
    }
}
#[inline] fn decode_excl_single(sz: u32, l: u32, o0: u32, rs: u32, rn: u32, rt: u32, out: &mut Instruction) {
    let load = l == 1;
    let acquire = o0 == 1;
    let code = match (sz, load, acquire) {
        (0, true, false) => Mnemonic::Ldxrb,
        (0, true, true) => Mnemonic::Ldaxrb,
        (0, false, false) => Mnemonic::Stxrb,
        (0, false, true) => Mnemonic::Stlxrb,
        (1, true, false) => Mnemonic::Ldxrh,
        (1, true, true) => Mnemonic::Ldaxrh,
        (1, false, false) => Mnemonic::Stxrh,
        (1, false, true) => Mnemonic::Stlxrh,
        (2, true, false) => Mnemonic::Ldxr,
        (2, true, true) => Mnemonic::Ldaxr,
        (2, false, false) => Mnemonic::Stxr,
        (2, false, true) => Mnemonic::Stlxr,
        (3, true, false) => Mnemonic::Ldxr,
        (3, true, true) => Mnemonic::Ldaxr,
        (3, false, false) => Mnemonic::Stxr,
        _ => Mnemonic::Stlxr,
    };
    out.set(code);
    let rt_x = sz == 3;
    if load { out.push_operand(gp(false, w_of(rt_x as u32), rt)); } else {
        out.push_operand(gp(false, RegWidth::W32, rs));
        out.push_operand(gp(false, w_of(rt_x as u32), rt));
    }
    out.push_operand(mem_off(rn, 0));
}
#[allow(clippy::too_many_arguments)]
#[inline] fn decode_excl_pair(
    sz: u32,
    l: u32,
    o0: u32,
    rs: u32,
    rt2: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
    let load = l == 1;
    let acquire = o0 == 1;
    let x = sz == 3;
    let code = match (load, acquire, x) {
        (true, false, false) => Mnemonic::Ldxp,
        (true, false, true) => Mnemonic::Ldxp,
        (true, true, false) => Mnemonic::Ldaxp,
        (true, true, true) => Mnemonic::Ldaxp,
        (false, false, false) => Mnemonic::Stxp,
        (false, false, true) => Mnemonic::Stxp,
        (false, true, false) => Mnemonic::Stlxp,
        _ => Mnemonic::Stlxp,
    };
    out.set(code);
    let w = w_of(x as u32);
    if load {
        out.push_operand(gp(false, w, rt));
        out.push_operand(gp(false, w, rt2));
    } else {
        out.push_operand(gp(false, RegWidth::W32, rs));
        out.push_operand(gp(false, w, rt));
        out.push_operand(gp(false, w, rt2));
    }
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_ordered(sz: u32, l: u32, o0: u32, rn: u32, rt: u32, out: &mut Instruction) {
    let load = l == 1;
    let code = match (sz, load, o0) {
        (0, true, 1) => Mnemonic::Ldarb,
        (0, false, 1) => Mnemonic::Stlrb,
        (0, true, 0) => Mnemonic::Ldlarb,
        (0, false, 0) => Mnemonic::Stllrb,
        (1, true, 1) => Mnemonic::Ldarh,
        (1, false, 1) => Mnemonic::Stlrh,
        (1, true, 0) => Mnemonic::Ldlarh,
        (1, false, 0) => Mnemonic::Stllrh,
        (2, true, 1) => Mnemonic::Ldar,
        (2, false, 1) => Mnemonic::Stlr,
        (2, true, 0) => Mnemonic::Ldlar,
        (2, false, 0) => Mnemonic::Stllr,
        (3, true, 1) => Mnemonic::Ldar,
        (3, false, 1) => Mnemonic::Stlr,
        (3, true, 0) => Mnemonic::Ldlar,
        _ => Mnemonic::Stllr,
    };
    out.set(code);
    let x = sz == 3;
    out.push_operand(gp(false, w_of(x as u32), rt));
    out.push_operand(mem_off(rn, 0));
}
#[allow(clippy::too_many_arguments)]
#[inline] fn decode_cas(
    sz: u32,
    l: u32,
    o0: u32,
    rs: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
        let code = match (sz, l, o0) {
        (0, 0, 0) => Mnemonic::Casb,
        (0, 1, 0) => Mnemonic::Casab,
        (0, 0, 1) => Mnemonic::Caslb,
        (0, 1, 1) => Mnemonic::Casalb,
        (1, 0, 0) => Mnemonic::Cash,
        (1, 1, 0) => Mnemonic::Casah,
        (1, 0, 1) => Mnemonic::Caslh,
        (1, 1, 1) => Mnemonic::Casalh,
        (2, 0, 0) => Mnemonic::Cas,
        (2, 1, 0) => Mnemonic::Casa,
        (2, 0, 1) => Mnemonic::Casl,
        (2, 1, 1) => Mnemonic::Casal,
        (3, 0, 0) => Mnemonic::Cas,
        (3, 1, 0) => Mnemonic::Casa,
        (3, 0, 1) => Mnemonic::Casl,
        _ => Mnemonic::Casal,
    };
    out.set(code);
    let x = sz == 3;
    let w = w_of(x as u32);
    out.push_operand(gp(false, w, rs));
    out.push_operand(gp(false, w, rt));
    out.push_operand(mem_off(rn, 0));
}
#[allow(clippy::too_many_arguments)]
#[inline] fn decode_casp(
    sz: u32,
    l: u32,
    o0: u32,
    rs: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
        if (rs & 1) != 0 || (rt & 1) != 0 { return; }
    let x = sz == 1;
    let code = match (x, l, o0) {
        (false, 0, 0) => Mnemonic::Casp,
        (false, 1, 0) => Mnemonic::Caspa,
        (false, 0, 1) => Mnemonic::Caspl,
        (false, 1, 1) => Mnemonic::Caspal,
        (true, 0, 0) => Mnemonic::Casp,
        (true, 1, 0) => Mnemonic::Caspa,
        (true, 0, 1) => Mnemonic::Caspl,
        _ => Mnemonic::Caspal,
    };
    out.set(code);
    let w = w_of(x as u32);
    out.push_operand(gp(false, w, rs));
    out.push_operand(gp(false, w, rs + 1));
    out.push_operand(gp(false, w, rt));
    out.push_operand(gp(false, w, rt + 1));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_lsui(word: u32, out: &mut Instruction) {
        let sz = bits(word, 30, 2);
    let o2 = bit(word, 23);
    let l = bit(word, 22);
    let o1 = bit(word, 21);
    let rs = bits(word, 16, 5);
    let o0 = bit(word, 15);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if o1 != 0 { return; }
    if o2 == 0 {
        decode_lsui_excl_single(sz, l, o0, rs, rn, rt, out);
    } else {
        if bit(sz, 1) == 1 {
            decode_lsui_cas(sz, l, o0, rs, rn, rt, out);
        } else {
            decode_lsui_casp(sz, l, o0, rs, rn, rt, out);
        }
    }
}
#[inline] fn decode_lsui_excl_single(
    sz: u32,
    l: u32,
    o0: u32,
    rs: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
    let load = l == 1;
    let acquire = o0 == 1;
    let code = match (sz, load, acquire) {
        (2, true, false) => Mnemonic::Ldtxr,
        (2, true, true) => Mnemonic::Ldatxr,
        (2, false, false) => Mnemonic::Sttxr,
        (2, false, true) => Mnemonic::Stltxr,
        (3, true, false) => Mnemonic::Ldtxr,
        (3, true, true) => Mnemonic::Ldatxr,
        (3, false, false) => Mnemonic::Sttxr,
        (3, false, true) => Mnemonic::Stltxr,
        _ => return, // byte/half (sz 0/1) are not allocated for LSUI.
    };
    out.set(code);
    let rt_x = sz == 3;
    if load { out.push_operand(gp(false, w_of(rt_x as u32), rt)); } else {
        out.push_operand(gp(false, RegWidth::W32, rs));
        out.push_operand(gp(false, w_of(rt_x as u32), rt));
    }
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_lsui_cas(sz: u32, l: u32, o0: u32, rs: u32, rn: u32, rt: u32, out: &mut Instruction) {
    if sz != 3 { return; }
    let code = match (l, o0) {
        (0, 0) => Mnemonic::Cast,
        (1, 0) => Mnemonic::Casat,
        (0, 1) => Mnemonic::Caslt,
        _ => Mnemonic::Casalt,
    };
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rs));
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_lsui_casp(sz: u32, l: u32, o0: u32, rs: u32, rn: u32, rt: u32, out: &mut Instruction) {
    if sz != 1 { return; }
    if (rs & 1) != 0 || (rt & 1) != 0 { return; }
    let code = match (l, o0) {
        (0, 0) => Mnemonic::Caspt,
        (1, 0) => Mnemonic::Caspat,
        (0, 1) => Mnemonic::Casplt,
        _ => Mnemonic::Caspalt,
    };
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rs));
    out.push_operand(gp(false, RegWidth::X64, rs + 1));
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(gp(false, RegWidth::X64, rt + 1));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_atomic(word: u32, out: &mut Instruction) {
    if bit(word, 26) != 0 {
        return decode_lsfe(word, out);
    }
    let size = bits(word, 30, 2);
    let a = bit(word, 23);
    let r = bit(word, 22);
    let rs = bits(word, 16, 5);
    let o3 = bit(word, 15);
    let opc = bits(word, 12, 3);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    if o3 == 1 && opc == 0b100 && a == 1 && r == 0 && rs == 0b11111 {
        let code = match size {
            0 => Mnemonic::Ldaprb,
            1 => Mnemonic::Ldaprh,
            2 => Mnemonic::Ldapr,
            _ => Mnemonic::Ldapr,
        };
        out.set(code);
        out.push_operand(gp(false, w_of((size == 3) as u32), rt));
        out.push_operand(mem_off(rn, 0));
        return;
    }
    if size == 3 && o3 == 1 && a == 0 && r == 0 {
        let rt_ok = (rt & 1) == 0 && rt <= 22;
        match (opc, rs) {
            (0b101, 0b11111) | (0b001, 0b11111) if rt_ok => {
                                out.set(if opc == 0b101 {
                    Mnemonic::Ld64b
                } else {
                    Mnemonic::St64b
                });
                out.push_operand(gp(false, RegWidth::X64, rt));
                out.push_operand(mem_off(rn, 0));
                return;
            }
            (0b011, _) | (0b010, _) if rt_ok => {
                                out.set(if opc == 0b011 {
                    Mnemonic::St64bv
                } else {
                    Mnemonic::St64bv0
                });
                out.push_operand(gp(false, RegWidth::X64, rs));
                out.push_operand(gp(false, RegWidth::X64, rt));
                out.push_operand(mem_off(rn, 0));
                return;
            }
            _ => {}
        }
    }
    if o3 == 1 && opc != 0b000 && size <= 1 {
        let ord = ((a << 1) | r) as usize;
        let code = match (opc, size) {
            (0b001, 0) => [Mnemonic::Rcwclr, Mnemonic::Rcwclrl, Mnemonic::Rcwclra, Mnemonic::Rcwclral][ord],
            (0b010, 0) => [Mnemonic::Rcwswp, Mnemonic::Rcwswpl, Mnemonic::Rcwswpa, Mnemonic::Rcwswpal][ord],
            (0b011, 0) => [Mnemonic::Rcwset, Mnemonic::Rcwsetl, Mnemonic::Rcwseta, Mnemonic::Rcwsetal][ord],
            (0b001, _) => [
                Mnemonic::Rcwsclr,
                Mnemonic::Rcwsclrl,
                Mnemonic::Rcwsclra,
                Mnemonic::Rcwsclral,
            ][ord],
            (0b010, _) => [
                Mnemonic::Rcwsswp,
                Mnemonic::Rcwsswpl,
                Mnemonic::Rcwsswpa,
                Mnemonic::Rcwsswpal,
            ][ord],
            (0b011, _) => [
                Mnemonic::Rcwsset,
                Mnemonic::Rcwssetl,
                Mnemonic::Rcwsseta,
                Mnemonic::Rcwssetal,
            ][ord],
            _ => return, // opc 4..7 unallocated.
        };
                out.set(code);
        out.push_operand(gp(false, RegWidth::X64, rs));
        out.push_operand(gp(false, RegWidth::X64, rt));
        out.push_operand(mem_off(rn, 0));
        return;
    }
        if o3 == 1 {
        if opc != 0b000 { return; }
        return emit_swp(size, a, r, rs, rn, rt, out);
    }
    let op = match opc {
        0b000 => AtomicOp::Add,
        0b001 => AtomicOp::Clr,
        0b010 => AtomicOp::Eor,
        0b011 => AtomicOp::Set,
        0b100 => AtomicOp::Smax,
        0b101 => AtomicOp::Smin,
        0b110 => AtomicOp::Umax,
        0b111 => AtomicOp::Umin,
        _ => return,
    };
    emit_atomic_rmw(size, a, r, op, rs, rn, rt, out);
}
#[inline] fn decode_lsfe(word: u32, out: &mut Instruction) {
        let size = bits(word, 30, 2);
    let a = bit(word, 23);
    let r = bit(word, 22);
    let rs = bits(word, 16, 5);
    let o3 = bit(word, 15);
    let opc = bits(word, 12, 3);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let op_idx = match opc {
        0b000 => 0,
        0b100 => 1,
        0b101 => 2,
        0b110 => 3,
        0b111 => 4,
        _ => return,
    };
    let is_bf = size == 0;
    let sc = if size == 0 { 1 } else { size };
    if o3 == 0 {
        let ord = ((a << 1) | r) as usize;
        out.set(lsfe_ld_code(op_idx, ord, is_bf));
        out.push_operand(simd_op(fp_reg(sc, rs)));
        out.push_operand(simd_op(fp_reg(sc, rt)));
        out.push_operand(mem_off(rn, 0));
    } else {
        if rt != 0b11111 || a != 0 { return; }
        out.set(lsfe_st_code(op_idx, r, is_bf));
        out.push_operand(simd_op(fp_reg(sc, rs)));
        out.push_operand(mem_off(rn, 0));
    }
}
fn lsfe_ld_code(op_idx: usize, ord: usize, is_bf: bool) -> Mnemonic {
    use Mnemonic::*;
    #[rustfmt::skip]
    const F: [[Mnemonic; 4]; 5] = [
        [Ldfadd, Ldfaddl, Ldfadda, Ldfaddal],
        [Ldfmax, Ldfmaxl, Ldfmaxa, Ldfmaxal],
        [Ldfmin, Ldfminl, Ldfmina, Ldfminal],
        [Ldfmaxnm, Ldfmaxnml, Ldfmaxnma, Ldfmaxnmal],
        [Ldfminnm, Ldfminnml, Ldfminnma, Ldfminnmal],
    ];
    #[rustfmt::skip]
    const BF: [[Mnemonic; 4]; 5] = [
        [Ldbfadd, Ldbfaddl, Ldbfadda, Ldbfaddal],
        [Ldbfmax, Ldbfmaxl, Ldbfmaxa, Ldbfmaxal],
        [Ldbfmin, Ldbfminl, Ldbfmina, Ldbfminal],
        [Ldbfmaxnm, Ldbfmaxnml, Ldbfmaxnma, Ldbfmaxnmal],
        [Ldbfminnm, Ldbfminnml, Ldbfminnma, Ldbfminnmal],
    ];
    if is_bf {
        BF[op_idx][ord]
    } else {
        F[op_idx][ord]
    }
}
fn lsfe_st_code(op_idx: usize, r: u32, is_bf: bool) -> Mnemonic {
    use Mnemonic::*;
    #[rustfmt::skip]
    const F: [[Mnemonic; 2]; 5] = [
        [Stfadd, Stfaddl],
        [Stfmax, Stfmaxl],
        [Stfmin, Stfminl],
        [Stfmaxnm, Stfmaxnml],
        [Stfminnm, Stfminnml],
    ];
    #[rustfmt::skip]
    const BF: [[Mnemonic; 2]; 5] = [
        [Stbfadd, Stbfaddl],
        [Stbfmax, Stbfmaxl],
        [Stbfmin, Stbfminl],
        [Stbfmaxnm, Stbfmaxnml],
        [Stbfminnm, Stbfminnml],
    ];
    let i = r as usize;
    if is_bf {
        BF[op_idx][i]
    } else {
        F[op_idx][i]
    }
}
#[derive(Clone, Copy)]
enum AtomicOp {
    Add,
    Clr,
    Eor,
    Set,
    Smax,
    Smin,
    Umax,
    Umin,
}
#[allow(clippy::too_many_arguments)]
#[inline] fn emit_atomic_rmw(
    size: u32,
    a: u32,
    r: u32,
    op: AtomicOp,
    rs: u32,
    rn: u32,
    rt: u32,
    out: &mut Instruction,
) {
    let code = match atomic_code(size, a, r, op) {
        Some(c) => c,
        None => return,
    };
    out.set(code);
    let st_alias = rt == 31 && a == 0;
    let x = size == 3;
    let w = w_of(x as u32);
    if st_alias {
        out.set_alias(st_mnemonic(op, size, r));
        out.push_operand(gp(false, w, rs));
        out.push_operand(mem_off(rn, 0));
    } else {
        out.set_alias(ld_mnemonic(op, size, a, r));
        out.push_operand(gp(false, w, rs));
        out.push_operand(gp(false, w, rt));
        out.push_operand(mem_off(rn, 0));
    }
}
fn ld_mnemonic(op: AtomicOp, size: u32, a: u32, r: u32) -> Mnemonic {
    let ord = (a << 1) | r; // 0 none, 1 L, 2 A, 3 AL
    use AtomicOp::*;
    use Mnemonic as M;
    match op {
        Add => pick(
            size,
            ord,
            M::Ldadd,
            M::Ldaddl,
            M::Ldadda,
            M::Ldaddal,
            M::Ldaddb,
            M::Ldaddlb,
            M::Ldaddab,
            M::Ldaddalb,
            M::Ldaddh,
            M::Ldaddlh,
            M::Ldaddah,
            M::Ldaddalh,
        ),
        Clr => pick(
            size,
            ord,
            M::Ldclr,
            M::Ldclrl,
            M::Ldclra,
            M::Ldclral,
            M::Ldclrb,
            M::Ldclrlb,
            M::Ldclrab,
            M::Ldclralb,
            M::Ldclrh,
            M::Ldclrlh,
            M::Ldclrah,
            M::Ldclralh,
        ),
        Eor => pick(
            size,
            ord,
            M::Ldeor,
            M::Ldeorl,
            M::Ldeora,
            M::Ldeoral,
            M::Ldeorb,
            M::Ldeorlb,
            M::Ldeorab,
            M::Ldeoralb,
            M::Ldeorh,
            M::Ldeorlh,
            M::Ldeorah,
            M::Ldeoralh,
        ),
        Set => pick(
            size,
            ord,
            M::Ldset,
            M::Ldsetl,
            M::Ldseta,
            M::Ldsetal,
            M::Ldsetb,
            M::Ldsetlb,
            M::Ldsetab,
            M::Ldsetalb,
            M::Ldseth,
            M::Ldsetlh,
            M::Ldsetah,
            M::Ldsetalh,
        ),
        Smax => pick(
            size,
            ord,
            M::Ldsmax,
            M::Ldsmaxl,
            M::Ldsmaxa,
            M::Ldsmaxal,
            M::Ldsmaxb,
            M::Ldsmaxlb,
            M::Ldsmaxab,
            M::Ldsmaxalb,
            M::Ldsmaxh,
            M::Ldsmaxlh,
            M::Ldsmaxah,
            M::Ldsmaxalh,
        ),
        Smin => pick(
            size,
            ord,
            M::Ldsmin,
            M::Ldsminl,
            M::Ldsmina,
            M::Ldsminal,
            M::Ldsminb,
            M::Ldsminlb,
            M::Ldsminab,
            M::Ldsminalb,
            M::Ldsminh,
            M::Ldsminlh,
            M::Ldsminah,
            M::Ldsminalh,
        ),
        Umax => pick(
            size,
            ord,
            M::Ldumax,
            M::Ldumaxl,
            M::Ldumaxa,
            M::Ldumaxal,
            M::Ldumaxb,
            M::Ldumaxlb,
            M::Ldumaxab,
            M::Ldumaxalb,
            M::Ldumaxh,
            M::Ldumaxlh,
            M::Ldumaxah,
            M::Ldumaxalh,
        ),
        Umin => pick(
            size,
            ord,
            M::Ldumin,
            M::Lduminl,
            M::Ldumina,
            M::Lduminal,
            M::Lduminb,
            M::Lduminlb,
            M::Lduminab,
            M::Lduminalb,
            M::Lduminh,
            M::Lduminlh,
            M::Lduminah,
            M::Lduminalh,
        ),
    }
}
#[allow(clippy::too_many_arguments)]
fn pick(
    size: u32,
    ord: u32,
    base: Mnemonic,
    l: Mnemonic,
    a: Mnemonic,
    al: Mnemonic,
    b: Mnemonic,
    lb: Mnemonic,
    ab: Mnemonic,
    alb: Mnemonic,
    h: Mnemonic,
    lh: Mnemonic,
    ah: Mnemonic,
    alh: Mnemonic,
) -> Mnemonic {
    match size {
        0 => [b, lb, ab, alb][ord as usize],
        1 => [h, lh, ah, alh][ord as usize],
        _ => [base, l, a, al][ord as usize],
    }
}
fn st_mnemonic(op: AtomicOp, size: u32, r: u32) -> Mnemonic {
    use AtomicOp::*;
    use Mnemonic as M;
    match op {
        Add => pick_st(
            size,
            r,
            M::Stadd,
            M::Staddl,
            M::Staddb,
            M::Staddlb,
            M::Staddh,
            M::Staddlh,
        ),
        Clr => pick_st(
            size,
            r,
            M::Stclr,
            M::Stclrl,
            M::Stclrb,
            M::Stclrlb,
            M::Stclrh,
            M::Stclrlh,
        ),
        Eor => pick_st(
            size,
            r,
            M::Steor,
            M::Steorl,
            M::Steorb,
            M::Steorlb,
            M::Steorh,
            M::Steorlh,
        ),
        Set => pick_st(
            size,
            r,
            M::Stset,
            M::Stsetl,
            M::Stsetb,
            M::Stsetlb,
            M::Stseth,
            M::Stsetlh,
        ),
        Smax => pick_st(
            size,
            r,
            M::Stsmax,
            M::Stsmaxl,
            M::Stsmaxb,
            M::Stsmaxlb,
            M::Stsmaxh,
            M::Stsmaxlh,
        ),
        Smin => pick_st(
            size,
            r,
            M::Stsmin,
            M::Stsminl,
            M::Stsminb,
            M::Stsminlb,
            M::Stsminh,
            M::Stsminlh,
        ),
        Umax => pick_st(
            size,
            r,
            M::Stumax,
            M::Stumaxl,
            M::Stumaxb,
            M::Stumaxlb,
            M::Stumaxh,
            M::Stumaxlh,
        ),
        Umin => pick_st(
            size,
            r,
            M::Stumin,
            M::Stuminl,
            M::Stuminb,
            M::Stuminlb,
            M::Stuminh,
            M::Stuminlh,
        ),
    }
}
#[allow(clippy::too_many_arguments)]
fn pick_st(
    size: u32,
    r: u32,
    base: Mnemonic,
    l: Mnemonic,
    b: Mnemonic,
    lb: Mnemonic,
    h: Mnemonic,
    lh: Mnemonic,
) -> Mnemonic {
    match size {
        0 => [b, lb][r as usize],
        1 => [h, lh][r as usize],
        _ => [base, l][r as usize],
    }
}
fn atomic_code(size: u32, a: u32, r: u32, op: AtomicOp) -> Option<Mnemonic> {
    let ord = (a << 1) | r;
    Some(match op {
        AtomicOp::Add => match (size, ord) {
            (2, 0) => Mnemonic::Ldadd,
            (2, 1) => Mnemonic::Ldaddl,
            (2, 2) => Mnemonic::Ldadda,
            (2, 3) => Mnemonic::Ldaddal,
            (3, 0) => Mnemonic::Ldadd,
            (3, 1) => Mnemonic::Ldaddl,
            (3, 2) => Mnemonic::Ldadda,
            (3, 3) => Mnemonic::Ldaddal,
            (0, _) => Mnemonic::Ldadd,
            (1, _) => Mnemonic::Ldadd,
            _ => return None,
        },
        AtomicOp::Clr => match (size, ord) {
            (2, 0) => Mnemonic::Ldclr,
            (2, 1) => Mnemonic::Ldclrl,
            (2, 2) => Mnemonic::Ldclra,
            (2, 3) => Mnemonic::Ldclral,
            (3, 0) => Mnemonic::Ldclr,
            (3, 1) => Mnemonic::Ldclrl,
            (3, 2) => Mnemonic::Ldclra,
            (3, 3) => Mnemonic::Ldclral,
            (0, _) => Mnemonic::Ldclr,
            (1, _) => Mnemonic::Ldclr,
            _ => return None,
        },
        AtomicOp::Eor => match (size, ord) {
            (2, 0) => Mnemonic::Ldeor,
            (2, 1) => Mnemonic::Ldeorl,
            (2, 2) => Mnemonic::Ldeora,
            (2, 3) => Mnemonic::Ldeoral,
            (3, 0) => Mnemonic::Ldeor,
            (3, 1) => Mnemonic::Ldeorl,
            (3, 2) => Mnemonic::Ldeora,
            (3, 3) => Mnemonic::Ldeoral,
            (0, _) => Mnemonic::Ldeor,
            (1, _) => Mnemonic::Ldeor,
            _ => return None,
        },
        AtomicOp::Set => match (size, ord) {
            (2, 0) => Mnemonic::Ldset,
            (2, 1) => Mnemonic::Ldsetl,
            (2, 2) => Mnemonic::Ldseta,
            (2, 3) => Mnemonic::Ldsetal,
            (3, 0) => Mnemonic::Ldset,
            (3, 1) => Mnemonic::Ldsetl,
            (3, 2) => Mnemonic::Ldseta,
            (3, 3) => Mnemonic::Ldsetal,
            (0, _) => Mnemonic::Ldset,
            (1, _) => Mnemonic::Ldset,
            _ => return None,
        },
        AtomicOp::Smax => atomic_simple(
            size,
            Mnemonic::Ldsmax,
            Mnemonic::Ldsmax,
            Mnemonic::Ldsmax,
            Mnemonic::Ldsmax,
        ),
        AtomicOp::Smin => atomic_simple(
            size,
            Mnemonic::Ldsmin,
            Mnemonic::Ldsmin,
            Mnemonic::Ldsmin,
            Mnemonic::Ldsmin,
        ),
        AtomicOp::Umax => atomic_simple(
            size,
            Mnemonic::Ldumax,
            Mnemonic::Ldumax,
            Mnemonic::Ldumax,
            Mnemonic::Ldumax,
        ),
        AtomicOp::Umin => atomic_simple(
            size,
            Mnemonic::Ldumin,
            Mnemonic::Ldumin,
            Mnemonic::Ldumin,
            Mnemonic::Ldumin,
        ),
    })
}
fn atomic_simple(size: u32, c32: Mnemonic, c64: Mnemonic, cb: Mnemonic, ch: Mnemonic) -> Mnemonic {
    match size {
        0 => cb,
        1 => ch,
        3 => c64,
        _ => c32,
    }
}
#[inline] fn emit_swp(size: u32, a: u32, r: u32, rs: u32, rn: u32, rt: u32, out: &mut Instruction) {
    let ord = (a << 1) | r;
    let code = match (size, ord) {
        (2, 0) => Mnemonic::Swp,
        (2, 1) => Mnemonic::Swpl,
        (2, 2) => Mnemonic::Swpa,
        (2, 3) => Mnemonic::Swpal,
        (3, 0) => Mnemonic::Swp,
        (3, 1) => Mnemonic::Swpl,
        (3, 2) => Mnemonic::Swpa,
        (3, 3) => Mnemonic::Swpal,
        (0, 0) => Mnemonic::Swpb,
        (0, 1) => Mnemonic::Swplb,
        (0, 2) => Mnemonic::Swpab,
        (0, 3) => Mnemonic::Swpalb,
        (1, 0) => Mnemonic::Swph,
        (1, 1) => Mnemonic::Swplh,
        (1, 2) => Mnemonic::Swpah,
        _ => Mnemonic::Swpalh,
    };
    out.set(code);
    let x = size == 3;
    let w = w_of(x as u32);
    out.push_operand(gp(false, w, rs));
    out.push_operand(gp(false, w, rt));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_pac(word: u32, out: &mut Instruction) {
    if bit(word, 26) != 0 {
        return; // V must be 0
    }
        if bits(word, 30, 2) != 0b11 { return; }
    let m = bit(word, 23); // 0 = A, 1 = B
    let s = bit(word, 22); // sign bit of the 10-bit offset
    let imm9 = bits(word, 12, 9);
    let wbit = bit(word, 11);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let off10 = (s << 9) | imm9;
    let imm = sign_extend(off10 as u64, 10) << 3;
    let code = match (m, wbit) {
        (0, 0) => Mnemonic::Ldraa,
        (0, 1) => Mnemonic::Ldraa,
        (1, 0) => Mnemonic::Ldrab,
        _ => Mnemonic::Ldrab,
    };
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rt));
    if wbit == 1 { out.push_operand(mem_pre(rn, imm)); } else { out.push_operand(mem_off(rn, imm)); }
}
#[inline] fn decode_ldst_tags_or_ldapstl(word: u32, out: &mut Instruction) {
    if bit(word, 21) == 1 {
        if bits(word, 30, 2) == 0b11 {
            decode_tags(word, out);
        } else {
            decode_the_atomic(word, out);
        }
    } else if bits(word, 10, 2) == 0b00 {
        decode_ldapstl(word, out);
    } else if bits(word, 10, 2) == 0b10 {
        if bit(word, 23) == 0 {
            decode_ldiapp_stilp(word, out);
        } else {
            decode_stlr_ldapr_wb(word, out);
        }
    } else if bits(word, 10, 2) == 0b11 {
        decode_gcsstr(word, out);
    }
}
#[inline] fn decode_gcsstr(word: u32, out: &mut Instruction) {
        if bits(word, 30, 2) != 0b11
        || bits(word, 22, 2) != 0
        || bits(word, 16, 5) != 0b11111
        || bits(word, 13, 3) != 0
    { return; }
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    out.set(if bit(word, 12) == 1 {
        Mnemonic::Gcssttr
    } else {
        Mnemonic::Gcsstr
    });
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_ldapstl(word: u32, out: &mut Instruction) {
    let size = bits(word, 30, 2);
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9);
    macro_rules! emit {
        ($code:expr, $x:expr) => {{
            out.set($code);
            out.push_operand(gp(false, w_of($x as u32), rt));
            out.push_operand(mem_off(rn, imm));
            return;
        }};
    }
    match (size, opc) {
        (0, 0b00) => emit!(Mnemonic::Stlurb, 0),
        (0, 0b01) => emit!(Mnemonic::Ldapurb, 0),
        (0, 0b10) => emit!(Mnemonic::Ldapursb, 1),
        (0, 0b11) => emit!(Mnemonic::Ldapursb, 0),
        (1, 0b00) => emit!(Mnemonic::Stlurh, 0),
        (1, 0b01) => emit!(Mnemonic::Ldapurh, 0),
        (1, 0b10) => emit!(Mnemonic::Ldapursh, 1),
        (1, 0b11) => emit!(Mnemonic::Ldapursh, 0),
        (2, 0b00) => emit!(Mnemonic::Stlur, 0),
        (2, 0b01) => emit!(Mnemonic::Ldapur, 0),
        (2, 0b10) => emit!(Mnemonic::Ldapursw, 1),
        (3, 0b00) => emit!(Mnemonic::Stlur, 1),
        (3, 0b01) => emit!(Mnemonic::Ldapur, 1),
        _ => {}
    }
}
#[inline] fn decode_fp_ldapstl(word: u32, out: &mut Instruction) {
        let size = bits(word, 30, 2);
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9);
    let load = (opc & 1) == 1;
    let fp_code = match (size, opc >> 1) {
        (0b00, 0) => 0, // B
        (0b01, 0) => 1, // H
        (0b10, 0) => 2, // S
        (0b11, 0) => 3, // D
        (0b00, 1) => 4, // Q
        _ => return,    // size 01/10/11 with opc<1>==1 is unallocated.
    };
    let code = match (fp_code, load) {
        (0, true) => Mnemonic::Ldapur,
        (1, true) => Mnemonic::Ldapur,
        (2, true) => Mnemonic::Ldapur,
        (3, true) => Mnemonic::Ldapur,
        (4, true) => Mnemonic::Ldapur,
        (0, false) => Mnemonic::Stlur,
        (1, false) => Mnemonic::Stlur,
        (2, false) => Mnemonic::Stlur,
        (3, false) => Mnemonic::Stlur,
        _ => Mnemonic::Stlur,
    };
    out.set(code);
    out.push_operand(simd_op(fp_reg(fp_code, rt)));
    out.push_operand(mem_off(rn, imm));
}
#[inline] fn decode_ldiapp_stilp(word: u32, out: &mut Instruction) {
        let opc2 = bits(word, 12, 4);
    if opc2 == 0b0101 || opc2 == 0b0111 {
        decode_ldapp_stlp(word, opc2, out);
        return;
    }
    if bits(word, 13, 3) != 0 { return; }
    let sz = bits(word, 30, 2);
    let w = match sz {
        0b10 => RegWidth::W32,
        0b11 => RegWidth::X64,
        _ => return,
    };
    let load = bit(word, 22) == 1;
    let rt2 = bits(word, 16, 5);
    let offset_form = bit(word, 12) == 1;
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let rt_op = gp(false, w, rt);
    let rt2_op = gp(false, w, rt2);
    if offset_form {
        let code = if load {
            Mnemonic::Ldiapp
        } else {
            Mnemonic::Stilp
        };
        out.set(code);
        out.push_operand(rt_op);
        out.push_operand(rt2_op);
        out.push_operand(mem_off(rn, 0));
    } else {
        let bytes = if sz == 0b11 { 16 } else { 8 };
        out.set(if load {
            Mnemonic::Ldiapp
        } else {
            Mnemonic::Stilp
        });
        out.push_operand(rt_op);
        out.push_operand(rt2_op);
        if load { out.push_operand(mem_post(rn, bytes)); } else { out.push_operand(mem_pre(rn, -bytes)); }
    }
}
#[inline] fn decode_ldapp_stlp(word: u32, opc2: u32, out: &mut Instruction) {
    if bits(word, 30, 2) != 0b11 { return; }
    let load = bit(word, 22) == 1;
    let rt2 = bits(word, 16, 5);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let code = match (opc2, load) {
        (0b0101, false) => Mnemonic::Stlp,
        (0b0101, true) => Mnemonic::Ldap,
        (0b0111, true) => Mnemonic::Ldapp,
        _ => return,
    };
    out.set(code);
    out.push_operand(gp(false, RegWidth::X64, rt));
    out.push_operand(gp(false, RegWidth::X64, rt2));
    out.push_operand(mem_off(rn, 0));
}
#[inline] fn decode_stlr_ldapr_wb(word: u32, out: &mut Instruction) {
        if bits(word, 12, 9) != 0 { return; }
    let sz = bits(word, 30, 2);
    let w = match sz {
        0b10 => RegWidth::W32,
        0b11 => RegWidth::X64,
        _ => return,
    };
    let load = bit(word, 22) == 1;
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let bytes: i64 = if sz == 0b11 { 8 } else { 4 };
    if load {
        out.set(if sz == 0b11 {
            Mnemonic::Ldapr
        } else {
            Mnemonic::Ldapr
        });
        out.push_operand(gp(false, w, rt));
        out.push_operand(mem_post(rn, bytes));
    } else {
        out.set(if sz == 0b11 {
            Mnemonic::Stlr
        } else {
            Mnemonic::Stlr
        });
        out.push_operand(gp(false, w, rt));
        out.push_operand(mem_pre(rn, -bytes));
    }
}
#[inline] fn decode_the_atomic(word: u32, out: &mut Instruction) {
    let sz = bits(word, 30, 2); // 0 -> 32-bit / non-S, 1 -> 64-bit / RCWS.
    let a = bit(word, 23);
    let r = bit(word, 22);
    let rs = bits(word, 16, 5);
    let o3 = bit(word, 15);
    let opc = bits(word, 12, 3);
    let op2 = bits(word, 10, 2);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let ord = ((a << 1) | r) as usize;
    match op2 {
        0b01 => {
            if sz > 1 { return; }
                        let (codes_w, codes_x): (&[Mnemonic; 4], &[Mnemonic; 4]) = if o3 == 1 {
                if opc != 0 { return; }
                (
                    &[Mnemonic::Swpt, Mnemonic::Swptl, Mnemonic::Swpta, Mnemonic::Swptal],
                    &[Mnemonic::Swpt, Mnemonic::Swptl, Mnemonic::Swpta, Mnemonic::Swptal],
                )
            } else {
                match opc {
                    0b000 => (
                        &[
                            Mnemonic::Ldtadd,
                            Mnemonic::Ldtaddl,
                            Mnemonic::Ldtadda,
                            Mnemonic::Ldtaddal,
                        ],
                        &[
                            Mnemonic::Ldtadd,
                            Mnemonic::Ldtaddl,
                            Mnemonic::Ldtadda,
                            Mnemonic::Ldtaddal,
                        ],
                    ),
                    0b001 => (
                        &[
                            Mnemonic::Ldtclr,
                            Mnemonic::Ldtclrl,
                            Mnemonic::Ldtclra,
                            Mnemonic::Ldtclral,
                        ],
                        &[
                            Mnemonic::Ldtclr,
                            Mnemonic::Ldtclrl,
                            Mnemonic::Ldtclra,
                            Mnemonic::Ldtclral,
                        ],
                    ),
                    0b011 => (
                        &[
                            Mnemonic::Ldtset,
                            Mnemonic::Ldtsetl,
                            Mnemonic::Ldtseta,
                            Mnemonic::Ldtsetal,
                        ],
                        &[
                            Mnemonic::Ldtset,
                            Mnemonic::Ldtsetl,
                            Mnemonic::Ldtseta,
                            Mnemonic::Ldtsetal,
                        ],
                    ),
                    _ => return,
                }
            };
            let x = sz == 1;
            let code = if x { codes_x[ord] } else { codes_w[ord] };
            out.set(code);
            let w = w_of(x as u32);
            out.push_operand(gp(false, w, rs));
            out.push_operand(gp(false, w, rt));
            out.push_operand(mem_off(rn, 0));
        }
        0b10 => {
            if sz > 1 || o3 != 0 || opc != 0 { return; }
                        let code = if sz == 1 {
                [
                    Mnemonic::Rcwscas,
                    Mnemonic::Rcwscasl,
                    Mnemonic::Rcwscasa,
                    Mnemonic::Rcwscasal,
                ][ord]
            } else {
                [Mnemonic::Rcwcas, Mnemonic::Rcwcasl, Mnemonic::Rcwcasa, Mnemonic::Rcwcasal][ord]
            };
            out.set(code);
            out.push_operand(gp(false, RegWidth::X64, rs));
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(mem_off(rn, 0));
        }
        0b11 => {
            if sz > 1 || o3 != 0 || opc != 0 { return; }
                        if (rs & 1) != 0 || (rt & 1) != 0 { return; }
            let code = if sz == 1 {
                [
                    Mnemonic::Rcwscasp,
                    Mnemonic::Rcwscaspl,
                    Mnemonic::Rcwscaspa,
                    Mnemonic::Rcwscaspal,
                ][ord]
            } else {
                [
                    Mnemonic::Rcwcasp,
                    Mnemonic::Rcwcaspl,
                    Mnemonic::Rcwcaspa,
                    Mnemonic::Rcwcaspal,
                ][ord]
            };
            out.set(code);
            out.push_operand(gp(false, RegWidth::X64, rs));
            out.push_operand(gp(false, RegWidth::X64, (rs + 1) & 0x1f));
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(gp(false, RegWidth::X64, (rt + 1) & 0x1f));
            out.push_operand(mem_off(rn, 0));
        }
        _ => {
            if sz > 1 { return; }
            let resolved: Option<(Mnemonic, u8)> = if o3 == 0 {
                if sz != 0 {
                    None
                } else {
                    match opc {
                        0b001 => Some((
                            [Mnemonic::Ldclrp, Mnemonic::Ldclrpl, Mnemonic::Ldclrpa, Mnemonic::Ldclrpal][ord],
                            0u8,
                        )),
                        0b011 => Some((
                            [Mnemonic::Ldsetp, Mnemonic::Ldsetpl, Mnemonic::Ldsetpa, Mnemonic::Ldsetpal][ord],
                            0u8,
                        )),
                        _ => None,
                    }
                }
            } else {
                match opc {
                    0b000 => {
                        if sz != 0 {
                            None
                        } else {
                            Some((
                                [Mnemonic::Swpp, Mnemonic::Swppl, Mnemonic::Swppa, Mnemonic::Swppal][ord],
                                0u8,
                            ))
                        }
                    }
                    0b001 => Some((
                        if sz == 1 {
                            [
                                Mnemonic::Rcwsclrp,
                                Mnemonic::Rcwsclrpl,
                                Mnemonic::Rcwsclrpa,
                                Mnemonic::Rcwsclrpal,
                            ][ord]
                        } else {
                            [
                                Mnemonic::Rcwclrp,
                                Mnemonic::Rcwclrpl,
                                Mnemonic::Rcwclrpa,
                                Mnemonic::Rcwclrpal,
                            ][ord]
                        },
                        0u8,
                    )),
                    0b010 => Some((
                        if sz == 1 {
                            [
                                Mnemonic::Rcwsswpp,
                                Mnemonic::Rcwsswppl,
                                Mnemonic::Rcwsswppa,
                                Mnemonic::Rcwsswppal,
                            ][ord]
                        } else {
                            [
                                Mnemonic::Rcwswpp,
                                Mnemonic::Rcwswppl,
                                Mnemonic::Rcwswppa,
                                Mnemonic::Rcwswppal,
                            ][ord]
                        },
                        0u8,
                    )),
                    0b011 => Some((
                        if sz == 1 {
                            [
                                Mnemonic::Rcwssetp,
                                Mnemonic::Rcwssetpl,
                                Mnemonic::Rcwssetpa,
                                Mnemonic::Rcwssetpal,
                            ][ord]
                        } else {
                            [
                                Mnemonic::Rcwsetp,
                                Mnemonic::Rcwsetpl,
                                Mnemonic::Rcwsetpa,
                                Mnemonic::Rcwsetpal,
                            ][ord]
                        },
                        0u8,
                    )),
                    _ => None,
                }
            };
            let (code, _feat) = match resolved {
                Some(v) => v,
                None => return,
            };
                        if rs == 31 || rt == 31 { return; }
            out.set(code);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(gp(false, RegWidth::X64, rs));
            out.push_operand(mem_off(rn, 0));
        }
    }
}
#[inline] fn decode_tags(word: u32, out: &mut Instruction) {
        if bits(word, 30, 2) != 0b11 { return; }
    let opc = bits(word, 22, 2);
    let imm9 = bits(word, 12, 9);
    let op2 = bits(word, 10, 2);
    let rn = bits(word, 5, 5);
    let rt = bits(word, 0, 5);
    let imm = sign_extend(imm9 as u64, 9) << 4; // tag granule = 16 bytes
    if op2 != 0b00 {
        let codes = match opc {
            0b00 => [Mnemonic::Stg, Mnemonic::Stg, Mnemonic::Stg],
            0b01 => [Mnemonic::Stzg, Mnemonic::Stzg, Mnemonic::Stzg],
            0b10 => [Mnemonic::St2g, Mnemonic::St2g, Mnemonic::St2g],
            _ => [Mnemonic::Stz2g, Mnemonic::Stz2g, Mnemonic::Stz2g],
        };
        let (code, mem) = match op2 {
            0b01 => (codes[0], mem_post(rn, imm)),
            0b10 => (codes[1], mem_off(rn, imm)),
            _ => (codes[2], mem_pre(rn, imm)),
        };
        out.set(code);
        out.push_operand(gp(true, RegWidth::X64, rt));
        out.push_operand(mem);
        return;
    }
    match opc {
        0b00 => {
            if imm9 != 0 { return; }
            out.set(Mnemonic::Stzgm);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(mem_off(rn, 0));
        }
        0b01 => {
            out.set(Mnemonic::Ldg);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(mem_off(rn, imm));
        }
        0b10 => {
            if imm9 != 0 { return; }
            out.set(Mnemonic::Stgm);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(mem_off(rn, 0));
        }
        _ => {
            if imm9 != 0 { return; }
            out.set(Mnemonic::Ldgm);
            out.push_operand(gp(false, RegWidth::X64, rt));
            out.push_operand(mem_off(rn, 0));
        }
    }
}
#[inline] fn push_data_reg(out: &mut Instruction, form: &LdStForm, rt: u32) {
    if form.is_prfm { out.push_operand(prefetch_op(rt)); } else { out.push_operand(gp(false, w_of(form.gp_x as u32), rt)); }
}
