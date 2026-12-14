use crate::decode::bits::{bit, bits, vfp_expand_imm};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, PredQual};
use crate::register::Register;
const Z: [Register; 32] = crate::register::BANK_Z;
const P: [Register; 16] = crate::register::BANK_P;
const HR: [Register; 32] = crate::register::BANK_H;
const SR: [Register; 32] = crate::register::BANK_S;
const DR: [Register; 32] = crate::register::BANK_D;
#[inline] fn arr(size: u32) -> VA {
    match size & 3 {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        _ => VA::Sd,
    }
}
#[inline] fn zreg(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: Z[(n & 0x1f) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn zreg_idx(n: u32, a: VA, lane: u8) -> Operand {
    Operand::Reg {
        reg: Z[(n & 0x1f) as usize],
        arr: Some(a),
        lane: Some(lane),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn preg_q(n: u32, q: PredQual) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: Some(q), }
}
#[inline] fn preg(n: u32) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn preg_sz(n: u32, a: VA) -> Operand {
    Operand::Reg { reg: P[(n & 0xf) as usize], arr: Some(a), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn vreg(n: u32, a: VA) -> Operand {
    Operand::Reg {
        reg: crate::register::v_numbered((n & 0x1f) as u8),
        arr: Some(a),
        lane: None,
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn va_neon(size: u32) -> VA {
    match size & 3 {
        1 => VA::V8H,
        2 => VA::V4S,
        _ => VA::V2D,
    }
}
#[inline] fn scalar_fp(n: u32, size: u32) -> Operand {
    let n = (n & 0x1f) as usize;
    let reg = match size & 3 {
        0 => Register::B0, // byte FP reductions do not exist; placeholder, callers reject size 0
        1 => HR[n],
        2 => SR[n],
        _ => DR[n],
    };
    let reg = if size & 3 == 0 { HR[n] } else { reg };
    Operand::Reg { reg, arr: None, lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn fpimm_bits(bits: u64) -> Operand {
    Operand::FpImm(f32::from_bits(bits as u32))
}
#[inline] fn zgroup(first: u32, count: u8, a: VA) -> Operand {
    Operand::SveVecGroup {
        first: Z[(first & 0x1f) as usize],
        count,
        arr: Some(a),
        range: count == 4,
        stride: 1,
        lane: None,
    }
}
#[inline] fn decode_65_convert_cluster(
    word: u32,
    size: u32,
    out: &mut Instruction,
) -> bool {
    let opc = bits(word, 16, 5); // word<20:16>
    let var = bits(word, 10, 2); // word<11:10>
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    match opc {
        0b01000 | 0b01001 => {
            if size != 0 {
                return false; // size!=00 here is not part of this cluster.
            }
            if false {
                return true; // recognised; gated off — leave invalid.
            }
            let lt = opc == 0b01001;
            let code = match (var, lt) {
                (0b00, false) => Mnemonic::F1cvt,
                (0b01, false) => Mnemonic::F2cvt,
                (0b10, false) => Mnemonic::Bf1cvt,
                (0b11, false) => Mnemonic::Bf2cvt,
                (0b00, true) => Mnemonic::F1cvtlt,
                (0b01, true) => Mnemonic::F2cvtlt,
                (0b10, true) => Mnemonic::Bf1cvtlt,
                _ => Mnemonic::Bf2cvtlt,
            };
            out.set(code);
            out.push_operand(zreg(zd, VA::Sh));
            out.push_operand(zreg(zn, VA::Sb));
            true
        }
        0b01010 => {
            if size != 0 { return false; }
            if false { return true; }
            if zn & 1 != 0 {
                return true; // recognised opcode; odd base reserved -> invalid.
            }
            let (code, sa) = match var {
                0b00 => (Mnemonic::Fcvtn, VA::Sh),
                0b01 => (Mnemonic::Fcvtnb, VA::Ss),
                0b10 => (Mnemonic::Bfcvtn, VA::Sh),
                _ => (Mnemonic::Fcvtnt, VA::Ss),
            };
            out.set(code);
            out.push_operand(zreg(zd, VA::Sb));
            out.push_operand(zgroup(zn, 2, sa));
            true
        }
        0b01100 => {
            let (da, sa) = match size {
                0b01 => (VA::Sh, VA::Sb),
                0b10 => (VA::Ss, VA::Sh),
                0b11 => (VA::Sd, VA::Ss),
                _ => return true, // size==00 reserved (recognised opcode).
            };
            if false { return true; }
            let code = match var {
                0b00 => Mnemonic::Scvtf,
                0b01 => Mnemonic::Ucvtf,
                0b10 => Mnemonic::Scvtflt,
                _ => Mnemonic::Ucvtflt,
            };
            out.set(code);
            out.push_operand(zreg(zd, da));
            out.push_operand(zreg(zn, sa));
            true
        }
        _ => false,
    }
}
#[inline] pub fn decode(word: u32, ip: u64, out: &mut Instruction) {
    let _ = ip;
        match bits(word, 24, 8) {
        0x64 => decode_64(word, out),
        0x65 => decode_65(word, out),
        _ => {}
    }
}
#[inline] fn decode_65(word: u32, out: &mut Instruction) {
    let b21 = bit(word, 21);
    let b20 = bit(word, 20);
    let sel = bits(word, 13, 3); // word<15:13>
    if b21 == 0 {
        match sel {
            0b000 => decode_65_unpred_arith(word, out),
            0b001 => decode_65_unary_misc(word, out),
            0b010 | 0b011 => decode_65_compare(word, out),
            0b100 => decode_65_pred_binary(word, out),
            0b101 => decode_65_pred_unary(word, out),
            0b110 | 0b111 => decode_65_compare(word, out),
            _ => {}
        }
    } else {
        let _ = b20;
        decode_65_fma(word, out);
    }
}
#[inline] fn decode_65_unpred_arith(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let opc = bits(word, 10, 3); // word<12:10>
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if size == 0 {
                let code = match opc {
            0b000 => Mnemonic::Bfadd,
            0b001 => Mnemonic::Bfsub,
            0b010 => Mnemonic::Bfmul,
            _ => return,
        };
        out.set(code);
        out.push_operand(zreg(zd, VA::Sh));
        out.push_operand(zreg(zn, VA::Sh));
        out.push_operand(zreg(zm, VA::Sh));
        return;
    }
    let a = arr(size);
    let code = match opc {
        0b000 => Mnemonic::Fadd,
        0b001 => Mnemonic::Fsub,
        0b010 => Mnemonic::Fmul,
        0b011 => Mnemonic::Ftsmul,
        0b110 => Mnemonic::Frecps,
        0b111 => Mnemonic::Frsqrts,
        _ => return,
    };
    out.set(code);
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_65_unary_misc(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if bit(word, 12) == 1 && decode_65_convert_cluster(word, size, out) { return; }
    if bits(word, 16, 5) == 0b01101 && bits(word, 11, 2) == 0b10 {
                let zn = bits(word, 5, 5);
        let zd = bits(word, 0, 5);
        let (da, sa) = match size {
            0b01 => (VA::Sb, VA::Sh),
            0b10 => (VA::Sh, VA::Ss),
            0b11 => (VA::Ss, VA::Sd),
            _ => return, // size==00 reserved.
        };
        if zn & 1 != 0 {
            return; // source pair base must be even.
        }
        out.set(if bit(word, 10) == 0 {
            Mnemonic::Fcvtzsn
        } else {
            Mnemonic::Fcvtzun
        });
        out.push_operand(zreg(zd, da));
        out.push_operand(zgroup(zn, 2, sa));
        return;
    }
    if size == 0 { return; }
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let rd = bits(word, 0, 5);
    let a = arr(size);
    if bit(word, 20) == 1 && bit(word, 19) == 0 {
        let op = bits(word, 16, 3); // word<18:16>
        let b4 = bit(word, 4);
        let pd = bits(word, 0, 4);
        let code = match (op, b4) {
            (0b000, 0) => Mnemonic::Fcmge,
            (0b000, 1) => Mnemonic::Fcmgt,
            (0b001, 0) => Mnemonic::Fcmlt,
            (0b001, 1) => Mnemonic::Fcmle,
            (0b010, 0) => Mnemonic::Fcmeq,
            (0b011, 0) => Mnemonic::Fcmne,
            _ => return,
        };
        out.set(code);
        out.push_operand(preg_sz(pd, a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        out.push_operand(Operand::FpImm(0.0));
        return;
    }
    if bits(word, 10, 6) == 0b001100 {
        match opc {
            0b01110 => {
                out.set(Mnemonic::Frecpe);
                out.push_operand(zreg(rd, a));
                out.push_operand(zreg(zn, a));
                return;
            }
            0b01111 => {
                out.set(Mnemonic::Frsqrte);
                out.push_operand(zreg(rd, a));
                out.push_operand(zreg(zn, a));
                return;
            }
            _ => {}
        }
    }
    if bits(word, 19, 2) == 0b00 {
        let code = match bits(word, 16, 3) {
            0b000 => Mnemonic::Faddv,
            0b100 => Mnemonic::Fmaxnmv,
            0b101 => Mnemonic::Fminnmv,
            0b110 => Mnemonic::Fmaxv,
            0b111 => Mnemonic::Fminv,
            _ => return,
        };
        out.set(code);
        out.push_operand(scalar_fp(rd, size));
        out.push_operand(preg(pg));
        out.push_operand(zreg(zn, a));
        return;
    }
    if bits(word, 16, 5) == 0b11000 {
        out.set(Mnemonic::Fadda);
        out.push_operand(scalar_fp(rd, size));
        out.push_operand(preg(pg));
        out.push_operand(scalar_fp(rd, size));
        out.push_operand(zreg(zn, a));
    }
}
#[inline] fn decode_65_pred_binary(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    if size == 0 {
                let code = match opc {
            0b00000 => Mnemonic::Bfadd,
            0b00001 => Mnemonic::Bfsub,
            0b00010 => Mnemonic::Bfmul,
            0b00100 => Mnemonic::Bfmaxnm,
            0b00101 => Mnemonic::Bfminnm,
            0b00110 => Mnemonic::Bfmax,
            0b00111 => Mnemonic::Bfmin,
            0b01001 => Mnemonic::Bfscale,
            _ => return,
        };
        out.set(code);
        push_pred_binary(out, zdn, pg, zm, VA::Sh);
        return;
    }
    let a = arr(size);
    if bits(word, 19, 2) == 0b11 {
        if bits(word, 6, 4) != 0 { return; }
        let opc3 = bits(word, 16, 3); // word<18:16>
        let i1 = bit(word, 5);
        let (code, imm) = match opc3 {
            0b000 => (Mnemonic::Fadd, if i1 == 0 { HALF } else { ONE }),
            0b001 => (Mnemonic::Fsub, if i1 == 0 { HALF } else { ONE }),
            0b010 => (Mnemonic::Fmul, if i1 == 0 { HALF } else { TWO }),
            0b011 => (Mnemonic::Fsubr, if i1 == 0 { HALF } else { ONE }),
            0b100 => (Mnemonic::Fmaxnm, if i1 == 0 { ZERO } else { ONE }),
            0b101 => (Mnemonic::Fminnm, if i1 == 0 { ZERO } else { ONE }),
            0b110 => (Mnemonic::Fmax, if i1 == 0 { ZERO } else { ONE }),
            0b111 => (Mnemonic::Fmin, if i1 == 0 { ZERO } else { ONE }),
            _ => return,
        };
        out.set(code);
        out.push_operand(zreg(zdn, a));
        out.push_operand(preg_q(pg, PredQual::Merging));
        out.push_operand(zreg(zdn, a));
        out.push_operand(fpimm_bits(imm));
        return;
    }
    if bits(word, 19, 2) == 0b10 && bits(word, 10, 6) == 0b100000 {
        let imm3 = bits(word, 16, 3);
        out.set(Mnemonic::Ftmad);
        out.push_operand(zreg(zdn, a));
        out.push_operand(zreg(zdn, a));
        out.push_operand(zreg(zm, a));
        out.push_operand(Operand::ImmUnsigned(imm3 as u64));
        return;
    }
    let code = match opc {
        0b00000 => Mnemonic::Fadd,
        0b00001 => Mnemonic::Fsub,
        0b00010 => Mnemonic::Fmul,
        0b00011 => Mnemonic::Fsubr,
        0b00100 => Mnemonic::Fmaxnm,
        0b00101 => Mnemonic::Fminnm,
        0b00110 => Mnemonic::Fmax,
        0b00111 => Mnemonic::Fmin,
        0b01000 => Mnemonic::Fabd,
        0b01001 => Mnemonic::Fscale,
        0b01010 => Mnemonic::Fmulx,
        0b01100 => Mnemonic::Fdivr,
        0b01101 => Mnemonic::Fdiv,
        0b01110 | 0b01111 => {
                        out.set(if opc == 0b01110 {
                Mnemonic::Famax
            } else {
                Mnemonic::Famin
            });
            push_pred_binary(out, zdn, pg, zm, a);
            return;
        }
        _ => return,
    };
    out.set(code);
    push_pred_binary(out, zdn, pg, zm, a);
}
#[inline] fn push_pred_binary(out: &mut Instruction, zdn: u32, pg: u32, zm: u32, a: VA) {
    out.push_operand(zreg(zdn, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_65_pred_unary(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opc = bits(word, 16, 5); // word<20:16>
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if matches!(
        opc,
        0b00000 | 0b00001 | 0b00010 | 0b00011 | 0b00100 | 0b00110 | 0b00111 | 0b01100 | 0b01101
    ) {
        if size == 0 { return; }
        let a = arr(size);
        let code = match opc {
            0b00000 => Mnemonic::Frintn,
            0b00001 => Mnemonic::Frintp,
            0b00010 => Mnemonic::Frintm,
            0b00011 => Mnemonic::Frintz,
            0b00100 => Mnemonic::Frinta,
            0b00110 => Mnemonic::Frintx,
            0b00111 => Mnemonic::Frinti,
            0b01100 => Mnemonic::Frecpx,
            0b01101 => Mnemonic::Fsqrt,
            _ => return,
        };
        out.set(code);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Merging));
        out.push_operand(zreg(zn, a));
        return;
    }
    if size == 0 && bits(word, 19, 2) == 0b10 {
                let is64 = bit(word, 18) == 1;
        let is_x = bit(word, 16) == 1;
        let a = if bit(word, 17) == 0 { VA::Ss } else { VA::Sd };
        let code = match (is64, is_x) {
            (false, false) => Mnemonic::Frint32z,
            (false, true) => Mnemonic::Frint32x,
            (true, false) => Mnemonic::Frint64z,
            _ => Mnemonic::Frint64x,
        };
        out.set(code);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Merging));
        out.push_operand(zreg(zn, a));
        return;
    }
    decode_65_convert(word, pg, zn, zd, out);
}
#[inline] fn decode_65_convert(word: u32, pg: u32, zn: u32, zd: u32, out: &mut Instruction) {
    if bits(word, 22, 2) == 0b00 && bits(word, 19, 3) == 0b011 && bit(word, 16) == 0 {
        let sz = bits(word, 17, 2);
        if sz == 0 { return; }
        let a = arr(sz);
        out.set(Mnemonic::Flogb);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Merging));
        out.push_operand(zreg(zn, a));
        return;
    }
    let sel = bits(word, 16, 8); // word<23:16>
    macro_rules! conv {
        ($code:expr, $da:expr, $sa:expr) => {{
            out.set($code);
            out.push_operand(zreg(zd, $da));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(zn, $sa));
            return;
        }};
    }
    match sel {
        0b10_001_001 => conv!(Mnemonic::Fcvt, VA::Ss, VA::Sh), // h->s
        0b10_001_000 => conv!(Mnemonic::Fcvt, VA::Sh, VA::Ss), // s->h
        0b11_001_001 => conv!(Mnemonic::Fcvt, VA::Sd, VA::Sh), // h->d
        0b11_001_000 => conv!(Mnemonic::Fcvt, VA::Sh, VA::Sd), // d->h
        0b11_001_011 => conv!(Mnemonic::Fcvt, VA::Sd, VA::Ss), // s->d
        0b11_001_010 => conv!(Mnemonic::Fcvt, VA::Ss, VA::Sd), // d->s
        0b10_001_010 => conv!(Mnemonic::Bfcvt, VA::Sh, VA::Ss),
        0b00_001_010 => conv!(Mnemonic::Fcvtx, VA::Ss, VA::Sd),
        0b01_011_010 => conv!(Mnemonic::Fcvtzs, VA::Sh, VA::Sh), // fp16 -> h
        0b01_011_100 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Sh), // fp16 -> w
        0b01_011_110 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Sh), // fp16 -> x
        0b10_011_100 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Ss), // s -> w
        0b11_011_100 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Ss), // s -> x
        0b11_011_000 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Sd), // d -> w
        0b11_011_110 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Sd), // d -> x
        0b01_011_011 => conv!(Mnemonic::Fcvtzu, VA::Sh, VA::Sh), // fp16 -> h
        0b01_011_101 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Sh), // fp16 -> w
        0b01_011_111 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Sh), // fp16 -> x
        0b10_011_101 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Ss), // s -> w
        0b11_011_101 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Ss), // s -> x
        0b11_011_001 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Sd), // d -> w
        0b11_011_111 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Sd), // d -> x
        0b01_010_010 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Sh), // h -> fp16
        0b01_010_100 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Ss), // w -> fp16
        0b01_010_110 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Sd), // x -> fp16
        0b10_010_100 => conv!(Mnemonic::Scvtf, VA::Ss, VA::Ss), // w -> s
        0b11_010_000 => conv!(Mnemonic::Scvtf, VA::Sd, VA::Ss), // w -> d
        0b11_010_100 => conv!(Mnemonic::Scvtf, VA::Ss, VA::Sd), // x -> s
        0b11_010_110 => conv!(Mnemonic::Scvtf, VA::Sd, VA::Sd), // x -> d
        0b01_010_011 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Sh), // h -> fp16
        0b01_010_101 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Ss), // w -> fp16
        0b01_010_111 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Sd), // x -> fp16
        0b10_010_101 => conv!(Mnemonic::Ucvtf, VA::Ss, VA::Ss), // w -> s
        0b11_010_001 => conv!(Mnemonic::Ucvtf, VA::Sd, VA::Ss), // w -> d
        0b11_010_101 => conv!(Mnemonic::Ucvtf, VA::Ss, VA::Sd), // x -> s
        0b11_010_111 => conv!(Mnemonic::Ucvtf, VA::Sd, VA::Sd), // x -> d
        _ => {}
    }
}
#[inline] fn decode_65_compare(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 { return; }
    let a = arr(size);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let pd = bits(word, 0, 4);
    let sel = bits(word, 13, 3); // word<15:13>
    let b4 = bit(word, 4); // discriminator within several rows
    let zm = bits(word, 16, 5);
    let code = match (sel, b4) {
        (0b010, 0) => Mnemonic::Fcmge,
        (0b010, 1) => Mnemonic::Fcmgt,
        (0b011, 0) => Mnemonic::Fcmeq,
        (0b011, 1) => Mnemonic::Fcmne,
        (0b110, 0) => Mnemonic::Fcmuo,
        (0b110, 1) => Mnemonic::Facge,
        (0b111, 1) => Mnemonic::Facgt,
        _ => return,
    };
    out.set(code);
    out.push_operand(preg_sz(pd, a));
    out.push_operand(preg_q(pg, PredQual::Zeroing));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn decode_65_fma(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 5);
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let op = bits(word, 13, 3); // word<15:13>
    if size == 0 {
                let code = match op {
            0b000 => Mnemonic::Bfmla,
            0b001 => Mnemonic::Bfmls,
            _ => return,
        };
        out.set(code);
        push_fma_acc(out, zd, pg, zn, zm, VA::Sh);
        return;
    }
    let a = arr(size);
    match op {
        0b000 => {
            out.set(Mnemonic::Fmla);
            push_fma_acc(out, zd, pg, zn, zm, a);
        }
        0b001 => {
            out.set(Mnemonic::Fmls);
            push_fma_acc(out, zd, pg, zn, zm, a);
        }
        0b010 => {
            out.set(Mnemonic::Fnmla);
            push_fma_acc(out, zd, pg, zn, zm, a);
        }
        0b011 => {
            out.set(Mnemonic::Fnmls);
            push_fma_acc(out, zd, pg, zn, zm, a);
        }
        0b100 => {
            out.set(Mnemonic::Fmad);
            push_fma_mul(out, zd, pg, zn, zm, a);
        }
        0b101 => {
            out.set(Mnemonic::Fmsb);
            push_fma_mul(out, zd, pg, zn, zm, a);
        }
        0b110 => {
            out.set(Mnemonic::Fnmad);
            push_fma_mul(out, zd, pg, zn, zm, a);
        }
        0b111 => {
            out.set(Mnemonic::Fnmsb);
            push_fma_mul(out, zd, pg, zn, zm, a);
        }
        _ => {}
    }
}
#[inline] fn push_fma_acc(out: &mut Instruction, zda: u32, pg: u32, zn: u32, zm: u32, a: VA) {
    out.push_operand(zreg(zda, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
}
#[inline] fn push_fma_mul(out: &mut Instruction, zdn: u32, pg: u32, zm: u32, za: u32, a: VA) {
    out.push_operand(zreg(zdn, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zm, a));
    out.push_operand(zreg(za, a));
}
#[inline] fn decode_64(word: u32, out: &mut Instruction) {
    let b21 = bit(word, 21);
    let b15 = bit(word, 15);
    if b21 == 0 {
        if b15 == 0 {
            decode_64_fcmla_vec(word, out);
            return;
        }
        if true && bits(word, 19, 2) == 0b11 {
            decode_64_pred_unary_z(word, out);
            if !out.is_invalid() { return; }
        }
        if bits(word, 13, 3) == 0b100 {
            if bits(word, 17, 4) == 0b0000 {
                decode_64_fcadd(word, out);
                return;
            }
            if bits(word, 19, 2) == 0b10 {
                decode_64_pairwise(word, out);
                return;
            }
        }
        if bits(word, 13, 3) == 0b101 {
            decode_64_fp_qv_reduction(word, out);
            if out.is_invalid() {
                decode_64_narrow_convert(word, out);
            }
        }
        return;
    }
    decode_64_indexed_and_long(word, out);
}
#[inline] fn decode_64_pairwise(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 { return; }
    let a = arr(size);
    let pg = bits(word, 10, 3);
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    let code = match bits(word, 16, 3) {
        0b000 => Mnemonic::Faddp,
        0b100 => Mnemonic::Fmaxnmp,
        0b101 => Mnemonic::Fminnmp,
        0b110 => Mnemonic::Fmaxp,
        0b111 => Mnemonic::Fminp,
        _ => return,
    };
    out.set(code);
    push_pred_binary(out, zdn, pg, zm, a);
}
#[inline] fn decode_64_fp_qv_reduction(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 {
        return; // no `.b` FP form.
    }
    let code = match bits(word, 16, 5) {
        0b10000 => Mnemonic::Faddqv,
        0b10100 => Mnemonic::Fmaxnmqv,
        0b10101 => Mnemonic::Fminnmqv,
        0b10110 => Mnemonic::Fmaxqv,
        0b10111 => Mnemonic::Fminqv,
        _ => return,
    };
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let vd = bits(word, 0, 5);
    out.set(code);
    out.push_operand(vreg(vd, va_neon(size)));
    out.push_operand(preg(pg));
    out.push_operand(zreg(zn, arr(size)));
}
#[allow(clippy::unusual_byte_groupings)]
#[inline] fn decode_64_narrow_convert(word: u32, out: &mut Instruction) {
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    macro_rules! conv {
        ($code:expr, $da:expr, $sa:expr) => {{
            out.set($code);
            out.push_operand(zreg(zd, $da));
            out.push_operand(preg_q(pg, PredQual::Merging));
            out.push_operand(zreg(zn, $sa));
            return;
        }};
    }
    match bits(word, 16, 8) {
        0b10_0010_00 => conv!(Mnemonic::Fcvtnt, VA::Sh, VA::Ss), // s -> h
        0b11_0010_10 => conv!(Mnemonic::Fcvtnt, VA::Ss, VA::Sd), // d -> s
        0b10_0010_01 => conv!(Mnemonic::Fcvtlt, VA::Ss, VA::Sh), // h -> s
        0b11_0010_11 => conv!(Mnemonic::Fcvtlt, VA::Sd, VA::Ss), // s -> d
        0b00_0010_10 => conv!(Mnemonic::Fcvtxnt, VA::Ss, VA::Sd),
        0b10_0010_10 => {
                        conv!(Mnemonic::Bfcvtnt, VA::Sh, VA::Ss);
        }
        _ => {}
    }
    if bits(word, 19, 2) != 0 {
        return; // `<20:19>` must be 00 for this group (avoid over-decode).
    }
        macro_rules! convz {
        ($code:expr, $da:expr, $sa:expr) => {{
            out.set($code);
            out.push_operand(zreg(zd, $da));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(zreg(zn, $sa));
            return;
        }};
    }
    let size_opc = (bits(word, 22, 2) << 3) | bits(word, 16, 3);
    match size_opc {
        0b10_000 => convz!(Mnemonic::Fcvtnt, VA::Sh, VA::Ss), // s -> h
        0b11_010 => convz!(Mnemonic::Fcvtnt, VA::Ss, VA::Sd), // d -> s
        0b10_001 => convz!(Mnemonic::Fcvtlt, VA::Ss, VA::Sh), // h -> s
        0b11_011 => convz!(Mnemonic::Fcvtlt, VA::Sd, VA::Ss), // s -> d
        0b00_010 => convz!(Mnemonic::Fcvtxnt, VA::Ss, VA::Sd),
        0b10_010 => {
                        convz!(Mnemonic::Bfcvtnt, VA::Sh, VA::Ss);
        }
        _ => {}
    }
}
#[inline] fn decode_64_pred_unary_z(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    let opc = bits(word, 16, 3); // <18:16>
    let sel = bits(word, 13, 3); // <15:13>
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    if matches!(opc, 0b000 | 0b001 | 0b011) {
        let code = match (opc, sel) {
            (0b000, 0b100) => Mnemonic::Frintn,
            (0b000, 0b101) => Mnemonic::Frintp,
            (0b000, 0b110) => Mnemonic::Frintm,
            (0b000, 0b111) => Mnemonic::Frintz,
            (0b001, 0b100) => Mnemonic::Frinta,
            (0b001, 0b110) => Mnemonic::Frintx,
            (0b001, 0b111) => Mnemonic::Frinti,
            (0b011, 0b100) => Mnemonic::Frecpx,
            (0b011, 0b101) => Mnemonic::Fsqrt,
            _ => return,
        };
        if size == 0 {
            return; // no `.b` FP form.
        }
        let a = arr(size);
        out.set(code);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        return;
    }
    if size == 0 && bits(word, 17, 4) == 0b1110 && bit(word, 15) == 1 {
        let is64 = bit(word, 16) == 1;
        let is_x = bit(word, 13) == 1;
        let a = if bit(word, 14) == 0 { VA::Ss } else { VA::Sd };
        let code = match (is64, is_x) {
            (false, false) => Mnemonic::Frint32z,
            (false, true) => Mnemonic::Frint32x,
            (true, false) => Mnemonic::Frint64z,
            _ => Mnemonic::Frint64x,
        };
        out.set(code);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(pg, PredQual::Zeroing));
        out.push_operand(zreg(zn, a));
        return;
    }
    let full = (size << 6) | (opc << 3) | sel;
    macro_rules! conv {
        ($code:expr, $da:expr, $sa:expr) => {{
            out.set($code);
            out.push_operand(zreg(zd, $da));
            out.push_operand(preg_q(pg, PredQual::Zeroing));
            out.push_operand(zreg(zn, $sa));
            return;
        }};
    }
    match full {
        0b10_010_100 => conv!(Mnemonic::Fcvt, VA::Sh, VA::Ss),
        0b10_010_101 => conv!(Mnemonic::Fcvt, VA::Ss, VA::Sh),
        0b11_010_100 => conv!(Mnemonic::Fcvt, VA::Sh, VA::Sd),
        0b11_010_101 => conv!(Mnemonic::Fcvt, VA::Sd, VA::Sh),
        0b11_010_110 => conv!(Mnemonic::Fcvt, VA::Ss, VA::Sd),
        0b11_010_111 => conv!(Mnemonic::Fcvt, VA::Sd, VA::Ss),
        0b00_010_110 => conv!(Mnemonic::Fcvtx, VA::Ss, VA::Sd),
        0b10_010_110 => conv!(Mnemonic::Bfcvt, VA::Sh, VA::Ss),
        0b00_110_101 => conv!(Mnemonic::Flogb, VA::Sh, VA::Sh),
        0b00_110_110 => conv!(Mnemonic::Flogb, VA::Ss, VA::Ss),
        0b00_110_111 => conv!(Mnemonic::Flogb, VA::Sd, VA::Sd),
        0b01_100_110 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Sh),
        0b01_101_100 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Ss),
        0b01_101_110 => conv!(Mnemonic::Scvtf, VA::Sh, VA::Sd),
        0b10_101_100 => conv!(Mnemonic::Scvtf, VA::Ss, VA::Ss),
        0b11_100_100 => conv!(Mnemonic::Scvtf, VA::Sd, VA::Ss),
        0b11_101_100 => conv!(Mnemonic::Scvtf, VA::Ss, VA::Sd),
        0b11_101_110 => conv!(Mnemonic::Scvtf, VA::Sd, VA::Sd),
        0b01_100_111 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Sh),
        0b01_101_101 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Ss),
        0b01_101_111 => conv!(Mnemonic::Ucvtf, VA::Sh, VA::Sd),
        0b10_101_101 => conv!(Mnemonic::Ucvtf, VA::Ss, VA::Ss),
        0b11_100_101 => conv!(Mnemonic::Ucvtf, VA::Sd, VA::Ss),
        0b11_101_101 => conv!(Mnemonic::Ucvtf, VA::Ss, VA::Sd),
        0b11_101_111 => conv!(Mnemonic::Ucvtf, VA::Sd, VA::Sd),
        0b01_110_110 => conv!(Mnemonic::Fcvtzs, VA::Sh, VA::Sh),
        0b01_111_100 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Sh),
        0b01_111_110 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Sh),
        0b10_111_100 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Ss),
        0b11_111_100 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Ss),
        0b11_110_100 => conv!(Mnemonic::Fcvtzs, VA::Ss, VA::Sd),
        0b11_111_110 => conv!(Mnemonic::Fcvtzs, VA::Sd, VA::Sd),
        0b01_110_111 => conv!(Mnemonic::Fcvtzu, VA::Sh, VA::Sh),
        0b01_111_101 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Sh),
        0b01_111_111 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Sh),
        0b10_111_101 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Ss),
        0b11_111_101 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Ss),
        0b11_110_101 => conv!(Mnemonic::Fcvtzu, VA::Ss, VA::Sd),
        0b11_111_111 => conv!(Mnemonic::Fcvtzu, VA::Sd, VA::Sd),
        _ => {}
    }
}
#[inline] fn decode_64_fcadd(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 { return; }
    let a = arr(size);
    let rot = bit(word, 16); // 0 => 90, 1 => 270
    let pg = bits(word, 10, 3);
    let zm = bits(word, 5, 5);
    let zdn = bits(word, 0, 5);
    out.set(Mnemonic::Fcadd);
    out.push_operand(zreg(zdn, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zdn, a));
    out.push_operand(zreg(zm, a));
    out.push_operand(Operand::ImmUnsigned(if rot == 0 { 90 } else { 270 }));
}
#[inline] fn decode_64_fcmla_vec(word: u32, out: &mut Instruction) {
    let size = bits(word, 22, 2);
    if size == 0 { return; }
    let a = arr(size);
    let zm = bits(word, 16, 5);
    let rot = bits(word, 13, 2); // word<14:13>
    let pg = bits(word, 10, 3);
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    out.set(Mnemonic::Fcmla);
    out.push_operand(zreg(zda, a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg(zm, a));
    out.push_operand(Operand::ImmUnsigned((rot * 90) as u64));
}
#[inline] fn decode_64_indexed_and_long(word: u32, out: &mut Instruction) {
    let opc2322 = bits(word, 22, 2); // size / opc<1:0>
    let sub = bits(word, 10, 6); // word<15:10>
    if sub == 0b111001 {
        let zm = bits(word, 16, 5);
        let zn = bits(word, 5, 5);
        let zda = bits(word, 0, 5);
        match opc2322 {
            0b00 => {
                                out.set(Mnemonic::Fmmla);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg(zm, VA::Sh));
            }
            0b01 => {
                                out.set(Mnemonic::Bfmmla);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg(zm, VA::Sh));
            }
            0b10 => {
                out.set(Mnemonic::Fmmla);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Ss));
                out.push_operand(zreg(zm, VA::Ss));
            }
            0b11 => {
                out.set(Mnemonic::Fmmla);
                out.push_operand(zreg(zda, VA::Sd));
                out.push_operand(zreg(zn, VA::Sd));
                out.push_operand(zreg(zm, VA::Sd));
            }
            _ => {}
        }
        return;
    }
    if sub == 0b111000 {
        let zm = bits(word, 16, 5);
        let zn = bits(word, 5, 5);
        let zda = bits(word, 0, 5);
        let (code, _feat, da, src) = match opc2322 {
            0b00 => (Mnemonic::Fmmla, 0u8, VA::Ss, VA::Sb),
            0b01 => (Mnemonic::Fmmla, 0u8, VA::Sh, VA::Sb),
            0b10 => (Mnemonic::Fmmla, 0u8, VA::Sh, VA::Sh),
            _ => (Mnemonic::Bfmmla, 0u8, VA::Sh, VA::Sh),
        };
                out.set(code);
        out.push_operand(zreg(zda, da));
        out.push_operand(zreg(zn, src));
        out.push_operand(zreg(zm, src));
        return;
    }
    if bits(word, 11, 5) == 0b00000 {
        decode_64_fmla_indexed(word, bit(word, 10) == 1, out);
        return;
    }
    if bits(word, 10, 6) == 0b001000 {
        decode_64_fmul_indexed(word, out);
        return;
    }
    if bits(word, 12, 4) == 0b0001 {
        decode_64_fcmla_indexed(word, out);
        return;
    }
    if sub == 0b001001 {
        let zm = bits(word, 16, 5);
        let zn = bits(word, 5, 5);
        let zd = bits(word, 0, 5);
        if opc2322 == 0b00 {
                        out.set(Mnemonic::Bfclamp);
            out.push_operand(zreg(zd, VA::Sh));
            out.push_operand(zreg(zn, VA::Sh));
            out.push_operand(zreg(zm, VA::Sh));
        } else {
                        let a = arr(opc2322);
            out.set(Mnemonic::Fclamp);
            out.push_operand(zreg(zd, a));
            out.push_operand(zreg(zn, a));
            out.push_operand(zreg(zm, a));
        }
        return;
    }
    decode_64_dot_and_mlal(word, out);
}
#[inline] fn decode_64_fmla_indexed(word: u32, is_fmls: bool, out: &mut Instruction) {
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let sz = bits(word, 22, 2);
    let (a, zm, idx) = match sz {
        0b11 => {
            (VA::Sd, bits(word, 16, 4), bit(word, 20))
        }
        0b10 => {
            (VA::Ss, bits(word, 16, 3), bits(word, 19, 2))
        }
        _ => {
            (
                VA::Sh,
                bits(word, 16, 3),
                (bit(word, 22) << 2) | bits(word, 19, 2),
            )
        }
    };
    out.set(if is_fmls {
        Mnemonic::Fmls
    } else {
        Mnemonic::Fmla
    });
    out.push_operand(zreg(zda, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg_idx(zm, a, idx as u8));
}
#[inline] fn decode_64_fmul_indexed(word: u32, out: &mut Instruction) {
    let zn = bits(word, 5, 5);
    let zd = bits(word, 0, 5);
    let sz = bits(word, 22, 2);
    let (a, zm, idx) = match sz {
        0b11 => (VA::Sd, bits(word, 16, 4), bit(word, 20)),
        0b10 => (VA::Ss, bits(word, 16, 3), bits(word, 19, 2)),
        _ => (
            VA::Sh,
            bits(word, 16, 3),
            (bit(word, 22) << 2) | bits(word, 19, 2),
        ),
    };
    out.set(Mnemonic::Fmul);
    out.push_operand(zreg(zd, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg_idx(zm, a, idx as u8));
}
#[inline] fn decode_64_fcmla_indexed(word: u32, out: &mut Instruction) {
    let rot = bits(word, 10, 2); // word<11:10>
    let zn = bits(word, 5, 5);
    let zda = bits(word, 0, 5);
    let sz = bits(word, 22, 2);
    let (a, zm, idx) = match sz {
        0b10 => {
            (VA::Sh, bits(word, 16, 3), bits(word, 19, 2))
        }
        0b11 => {
            (VA::Ss, bits(word, 16, 4), bit(word, 20))
        }
        _ => return,
    };
    out.set(Mnemonic::Fcmla);
    out.push_operand(zreg(zda, a));
    out.push_operand(zreg(zn, a));
    out.push_operand(zreg_idx(zm, a, idx as u8));
    out.push_operand(Operand::ImmUnsigned((rot * 90) as u64));
}
#[inline] fn decode_64_dot_and_mlal(word: u32, out: &mut Instruction) {
    let zda = bits(word, 0, 5);
    let zn = bits(word, 5, 5);
    let sub = bits(word, 10, 6);
    if bit(word, 23) == 0 {
        let bf_code = match sub {
            0b000010 => Some(Mnemonic::Bfmla),
            0b000011 => Some(Mnemonic::Bfmls),
            0b001010 => Some(Mnemonic::Bfmul),
            _ => None,
        };
        if let Some(code) = bf_code {
                        let zm = bits(word, 16, 3);
            let idx = (bit(word, 22) << 2) | bits(word, 19, 2);
            out.set(code);
            out.push_operand(zreg(zda, VA::Sh));
            out.push_operand(zreg(zn, VA::Sh));
            out.push_operand(zreg_idx(zm, VA::Sh, idx as u8));
            return;
        }
    }
    let op1512 = bits(word, 12, 4);
    if op1512 == 0b0101 && bit(word, 22) == 0 {
                let zm = bits(word, 16, 3);
        let idx = (bits(word, 19, 2) << 2) | bits(word, 10, 2);
        let code = if bit(word, 23) == 0 {
            Mnemonic::Fmlalb
        } else {
            Mnemonic::Fmlalt
        };
        out.set(code);
        out.push_operand(zreg(zda, VA::Sh));
        out.push_operand(zreg(zn, VA::Sb));
        out.push_operand(zreg_idx(zm, VA::Sb, idx as u8));
        return;
    }
    if op1512 == 0b1100 {
                let zm = bits(word, 16, 3);
        let idx = (bits(word, 19, 2) << 2) | bits(word, 10, 2);
        let code = match bits(word, 22, 2) {
            0b00 => Mnemonic::Fmlallbb,
            0b01 => Mnemonic::Fmlallbt,
            0b10 => Mnemonic::Fmlalltb,
            _ => Mnemonic::Fmlalltt,
        };
        out.set(code);
        out.push_operand(zreg(zda, VA::Ss));
        out.push_operand(zreg(zn, VA::Sb));
        out.push_operand(zreg_idx(zm, VA::Sb, idx as u8));
        return;
    }
    if bit(word, 22) == 0 && bits(word, 14, 2) == 0b10 && bit(word, 11) == 1 && bit(word, 10) == 0 {
                let zm = bits(word, 16, 5);
        if bit(word, 23) == 1 {
            if bits(word, 13, 3) != 0b100 { return; }
            let code = if bit(word, 12) == 0 {
                Mnemonic::Fmlalb
            } else {
                Mnemonic::Fmlalt
            };
            out.set(code);
            out.push_operand(zreg(zda, VA::Sh));
            out.push_operand(zreg(zn, VA::Sb));
            out.push_operand(zreg(zm, VA::Sb));
        } else {
            if bits(word, 14, 2) != 0b10 { return; }
            let bt = (bit(word, 13) << 1) | bit(word, 12); // <13>:<12>
            let code = match bt {
                0b00 => Mnemonic::Fmlallbb,
                0b01 => Mnemonic::Fmlallbt,
                0b10 => Mnemonic::Fmlalltb,
                _ => Mnemonic::Fmlalltt,
            };
            out.set(code);
            out.push_operand(zreg(zda, VA::Ss));
            out.push_operand(zreg(zn, VA::Sb));
            out.push_operand(zreg(zm, VA::Sb));
        }
        return;
    }
    let v1514 = bits(word, 14, 2);
    if (v1514 != 0b10 && v1514 != 0b01) || bit(word, 12) != 0 { return; }
    let indexed = v1514 == 0b01;
    if bit(word, 23) == 0 {
        if bit(word, 13) != 0 { return; }
        let b22 = bit(word, 22);
        let b10 = bit(word, 10);
        if b22 == 1 && b10 == 0 {
            if bit(word, 11) != 0 { return; }
                        if indexed {
                out.set(Mnemonic::Bfdot);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg_idx(bits(word, 16, 3), VA::Sh, bits(word, 19, 2) as u8));
            } else {
                out.set(Mnemonic::Bfdot);
                out.push_operand(zreg(zda, VA::Ss));
                out.push_operand(zreg(zn, VA::Sh));
                out.push_operand(zreg(bits(word, 16, 5), VA::Sh));
            }
            return;
        }
        let (code, da, src, _feat, hb) = match (b22, b10) {
            (0, 0) => (
                if indexed {
                    Mnemonic::Fdot
                } else {
                    Mnemonic::Fdot
                },
                VA::Ss,
                VA::Sh,
                0u8,
                false,
            ),
            (0, 1) => (
                if indexed {
                    Mnemonic::Fdot
                } else {
                    Mnemonic::Fdot
                },
                VA::Sh,
                VA::Sb,
                0u8,
                true,
            ),
            _ => (
                if indexed {
                    Mnemonic::Fdot
                } else {
                    Mnemonic::Fdot
                },
                VA::Ss,
                VA::Sb,
                0u8,
                false,
            ),
        };
        let idx_zm = if indexed {
            if hb {
                Some(((bit(word, 19) << 1) | bit(word, 11), bits(word, 16, 3)))
            } else {
                if bit(word, 11) != 0 { return; }
                Some((bits(word, 19, 2), bits(word, 16, 3)))
            }
        } else {
            if bit(word, 11) != 0 { return; }
            None
        };
                out.set(code);
        out.push_operand(zreg(zda, da));
        out.push_operand(zreg(zn, src));
        match idx_zm {
            Some((idx, zm)) => out.push_operand(zreg_idx(zm, src, idx as u8)),
            None => out.push_operand(zreg(bits(word, 16, 5), src)),
        }
        return;
    }
    let bf16 = bit(word, 22) == 1;
    if bf16 && false { return; }
    let op = bit(word, 13);
    let t = bit(word, 10);
    if indexed {
        let i3l = bit(word, 11);
        let zm = bits(word, 16, 3);
        let idx = (bits(word, 19, 2) << 1) | i3l;
        let Some(code) = mlal_code(bf16, op, t, true) else { return; };
        out.set(code);
        out.push_operand(zreg(zda, VA::Ss));
        out.push_operand(zreg(zn, VA::Sh));
        out.push_operand(zreg_idx(zm, VA::Sh, idx as u8));
    } else {
        if bit(word, 11) != 0 { return; }
        let zm = bits(word, 16, 5);
        let Some(code) = mlal_code(bf16, op, t, false) else { return; };
        out.set(code);
        out.push_operand(zreg(zda, VA::Ss));
        out.push_operand(zreg(zn, VA::Sh));
        out.push_operand(zreg(zm, VA::Sh));
    }
}
#[inline] fn mlal_code(bf16: bool, op: u32, t: u32, indexed: bool) -> Option<Mnemonic> {
    Some(match (bf16, op, t, indexed) {
        (true, 0, 0, false) => Mnemonic::Bfmlalb,
        (true, 0, 1, false) => Mnemonic::Bfmlalt,
        (true, 0, 0, true) => Mnemonic::Bfmlalb,
        (true, 0, 1, true) => Mnemonic::Bfmlalt,
        (true, 1, 0, false) => Mnemonic::Bfmlslb,
        (true, 1, 1, false) => Mnemonic::Bfmlslt,
        (true, 1, 0, true) => Mnemonic::Bfmlslb,
        (true, 1, 1, true) => Mnemonic::Bfmlslt,
        (false, 0, 0, false) => Mnemonic::Fmlalb,
        (false, 0, 1, false) => Mnemonic::Fmlalt,
        (false, 1, 0, false) => Mnemonic::Fmlslb,
        (false, 1, 1, false) => Mnemonic::Fmlslt,
        (false, 0, 0, true) => Mnemonic::Fmlalb,
        (false, 0, 1, true) => Mnemonic::Fmlalt,
        (false, 1, 0, true) => Mnemonic::Fmlslb,
        (false, 1, 1, true) => Mnemonic::Fmlslt,
        _ => return None,
    })
}
#[inline] pub fn decode_fp_misc_04(word: u32, out: &mut Instruction) {
        let size = bits(word, 22, 2);
    if size == 0 { return; }
    let a = arr(size);
    let zd = bits(word, 0, 5);
    let zn = bits(word, 5, 5);
    if bit(word, 21) == 0 && bits(word, 13, 3) == 0b101 {
        let op4 = bits(word, 16, 4);
        let merging = bit(word, 20) == 1;
        let pg = bits(word, 10, 3);
        let code = match op4 {
            0b1100 => Mnemonic::Fabs,
            0b1101 => Mnemonic::Fneg,
            _ => return,
        };
        out.set(code);
        out.push_operand(zreg(zd, a));
        out.push_operand(preg_q(
            pg,
            if merging {
                PredQual::Merging
            } else {
                PredQual::Zeroing
            },
        ));
        out.push_operand(zreg(zn, a));
        return;
    }
    if bit(word, 21) == 1 && bits(word, 16, 5) == 0b00000 && bits(word, 10, 6) == 0b101110 {
        out.set(Mnemonic::Fexpa);
        out.push_operand(zreg(zd, a));
        out.push_operand(zreg(zn, a));
        return;
    }
    if bit(word, 21) == 1 && bits(word, 10, 6) == 0b101100 {
        let zm = bits(word, 16, 5);
        out.set(Mnemonic::Ftssel);
        out.push_operand(zreg(zd, a));
        out.push_operand(zreg(zn, a));
        out.push_operand(zreg(zm, a));
    }
}
#[inline] pub fn decode_fcpy_05(word: u32, out: &mut Instruction) {
        let size = bits(word, 22, 2);
    if size == 0 { return; }
    if bits(word, 20, 2) != 0b01 || bits(word, 13, 3) != 0b110 { return; }
    let a = arr(size);
    let pg = bits(word, 16, 4); // word<19:16> (governing predicate, /M)
    let imm8 = bits(word, 5, 8);
    let n = match size {
        1 => 16,
        2 => 32,
        _ => 64,
    };
    out.set(Mnemonic::Fmov);
    out.set_alias(Mnemonic::Fmov);
    out.push_operand(zreg(zd_of(word), a));
    out.push_operand(preg_q(pg, PredQual::Merging));
    out.push_operand(fpimm_for(imm8, n));
}
#[inline] pub fn decode_fdup_25(word: u32, out: &mut Instruction) {
        let size = bits(word, 22, 2);
    if size == 0 { return; }
    if bits(word, 16, 6) != 0b111001 || bits(word, 13, 3) != 0b110 { return; }
    let a = arr(size);
    let imm8 = bits(word, 5, 8);
    let n = match size {
        1 => 16,
        2 => 32,
        _ => 64,
    };
    out.set(Mnemonic::Fmov);
    out.set_alias(Mnemonic::Fmov);
    out.push_operand(zreg(zd_of(word), a));
    out.push_operand(fpimm_for(imm8, n));
}
#[inline] fn zd_of(word: u32) -> u32 {
    bits(word, 0, 5)
}
#[inline] fn fpimm_for(imm8: u32, n: u32) -> Operand {
    let raw = vfp_expand_imm(imm8, n);
    let val = match n {
        16 => f16_bits_to_f32(raw as u16),
        32 => f32::from_bits(raw as u32),
        _ => f64::from_bits(raw) as f32,
    };
    Operand::FpImm(val)
}
#[inline] fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let mant = (h & 0x3ff) as u32;
    let bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            let mut e = -1i32;
            let mut m = mant;
            loop {
                e += 1;
                m <<= 1;
                if m & 0x400 != 0 {
                    break;
                }
            }
            let exp32 = (127 - 15 - e) as u32;
            (sign << 31) | (exp32 << 23) | ((m & 0x3ff) << 13)
        }
    } else if exp == 0x1f {
        (sign << 31) | (0xff << 23) | (mant << 13)
    } else {
        let exp32 = exp + (127 - 15);
        (sign << 31) | (exp32 << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}
const ZERO: u64 = 0x0000_0000; // 0.0f
const HALF: u64 = 0x3f00_0000; // 0.5f
const ONE: u64 = 0x3f80_0000; // 1.0f
const TWO: u64 = 0x4000_0000; // 2.0f
