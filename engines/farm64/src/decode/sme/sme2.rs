use crate::decode::bits::{bit, bits};
use crate::enums::{ExtendType, VectorArrangement as VA};
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, SliceIndicator, SveMemMode};
use crate::register::{gp_register, sve_register, RegWidth, Register};
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sh {
    SingleSingle,
    SingleIdx,
    GroupSingle,
    GroupIdx,
    GroupGroup,
    GroupOnly,
    GroupIdxB,
    Tmopa,
}
pub struct Form {
    pub mask: u32,
    pub val: u32,
    pub code: Mnemonic,
    pub shape: Sh,
    pub acc: VA,
    pub src: VA,
    pub span: u8,
    pub vg: u8,
    pub ws: u32,
    pub off: u32,
    pub zn: u32,
    pub zm: u32,
    pub idx: u32,
    pub za: u32,
    pub zk: u32,
}
#[inline] pub fn pext(word: u32, mask: u32) -> u32 {
    let mut m = mask;
    let mut out = 0u32;
    let mut pos = 0u32;
    while m != 0 {
        let lsb = m & m.wrapping_neg();
        if word & lsb != 0 {
            out |= 1 << pos;
        }
        pos += 1;
        m &= m - 1;
    }
    out
}
#[inline] const fn size_code(arr: VA) -> u16 {
    match arr {
        VA::Sh => 1,
        VA::Ss => 2,
        VA::Sd => 3,
        VA::Sq => 4,
        VA::Sb => 5,
        _ => 0,
    }
}
#[inline] fn za_slice(f: &Form, word: u32) -> Operand {
    Operand::SmeZaSlice {
        arr: Some(f.acc),
        sel: gp_register(false, RegWidth::W32, (8 + pext(word, f.ws)) as u8),
        off: (pext(word, f.off) * f.span as u32) as u8,
        span: f.span,
        vg: f.vg,
        tile: 0,
        slice: SliceIndicator::None,
    }
}
#[inline] fn zsrc(n: u32, arr: VA) -> Operand {
    Operand::Reg { reg: sve_register(n as u8), arr: Some(arr), lane: None, shift: None, extend: None, pred: None, }
}
#[inline] fn zsrc_idx(n: u32, arr: VA, idx: u32) -> Operand {
    Operand::Reg {
        reg: sve_register(n as u8),
        arr: Some(arr),
        lane: Some(idx as u8),
        shift: None,
        extend: None,
        pred: None,
    }
}
#[inline] fn zgroup(first: u32, count: u8, arr: VA) -> Operand {
    Operand::SveVecGroup {
        first: sve_register(first as u8),
        count,
        arr: Some(arr),
        range: count == 4 && (first + 3) < 32,
        stride: 1,
        lane: None,
    }
}
#[inline] fn group_base(word: u32, mask: u32) -> u32 {
    let scale = 1u32 << (5 - mask.count_ones());
    pext(word, mask) * scale
}
fn build(f: &Form, word: u32, out: &mut Instruction) {
    out.set(f.code);
    if f.shape == Sh::Tmopa {
        out.push_operand(Operand::SmeTile { tile: pext(word, f.za) as u16 | (size_code(f.acc) << 4), slice: SliceIndicator::None, });
        out.push_operand(zgroup(group_base(word, f.zn), 2, f.src));
        out.push_operand(zsrc(pext(word, f.zm), f.src));
        let zkf = pext(word, f.zk);
        let zk = if zkf < 4 { 20 + zkf } else { 28 + (zkf - 4) };
        out.push_operand(Operand::Reg {
            reg: sve_register(zk as u8),
            arr: None,
            lane: Some(pext(word, f.idx) as u8),
            shift: None,
            extend: None,
            pred: None,
        });
        return;
    }
    out.push_operand(za_slice(f, word));
    match f.shape {
        Sh::SingleSingle => {
            out.push_operand(zsrc(pext(word, f.zn), f.src));
            out.push_operand(zsrc(pext(word, f.zm), f.src));
        }
        Sh::SingleIdx => {
            out.push_operand(zsrc(pext(word, f.zn), f.src));
            out.push_operand(zsrc_idx(pext(word, f.zm), f.src, pext(word, f.idx)));
        }
        Sh::GroupSingle => {
            out.push_operand(zgroup(group_base(word, f.zn), f.vg, f.src));
            out.push_operand(zsrc(pext(word, f.zm), f.src));
        }
        Sh::GroupIdx => {
            out.push_operand(zgroup(group_base(word, f.zn), f.vg, f.src));
            out.push_operand(zsrc_idx(pext(word, f.zm), f.src, pext(word, f.idx)));
        }
        Sh::GroupGroup => {
            out.push_operand(zgroup(group_base(word, f.zn), f.vg, f.src));
            out.push_operand(zgroup(group_base(word, f.zm), f.vg, f.src));
        }
        Sh::GroupOnly => { out.push_operand(zgroup(group_base(word, f.zn), f.vg, f.src)); }
        Sh::GroupIdxB => {
            out.push_operand(zgroup(group_base(word, f.zn), 2, f.src));
            out.push_operand(zsrc_idx(pext(word, f.zm), f.src, pext(word, f.idx)));
        }
        Sh::Tmopa => {}
    }
}
#[inline] fn lookup(word: u32) -> Option<&'static Form> {
    SME2_FORMS.iter().find(|f| (word & f.mask) == f.val)
}
pub fn decode_tmopa(word: u32, out: &mut Instruction) {
    if let Some(f) = lookup(word) {
        build(f, word, out);
    }
}
pub fn decode_mul(word: u32, out: &mut Instruction) {
    if decode_luti6(word, out) {
    } else if decode_narrow_shift(word, out) {
    } else if decode_narrow_shift2(word, out) {
    } else if decode_mvm_alu(word, out) {
    } else if decode_mvs_alu(word, out) {
    } else if decode_unpk(word, out) {
    } else if decode_fp_cvt(word, out) {
    } else if decode_fp_cvt2(word, out) {
    } else if decode_cvt_narrow(word, out) {
    } else if let Some(f) = lookup(word) {
        if matches!(
            f.code,
            Mnemonic::Bfadd | Mnemonic::Bfsub
        ) && false
        { return; }
        build(f, word, out);
    } else if let Some(f) = alu_lookup(word) {
        if matches!(
            f.code,
            Mnemonic::Bfmul
        ) && false
        { return; }
        build_alu(f, word, out);
    }
}
fn decode_mvs_alu(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff30_f000 != 0xc120_a000 { return false; }
    let vg: u8 = if bit(word, 11) == 0 { 2 } else { 4 };
    let (zdn, lo_reserved) = if vg == 2 {
        (bits(word, 1, 4) * 2, 0)
    } else {
        (bits(word, 2, 3) * 4, bit(word, 1))
    };
    let table = bit(word, 10);
    let sub = bits(word, 5, 5);
    let b0 = bit(word, 0);
    let size = bits(word, 22, 2);
    let zm = bits(word, 16, 4);
    enum Pol {
        Int,
        Fp,
    }
    let (code, pol): (Mnemonic, Pol) = if table == 1 {
        if sub != 0 || b0 != 0 { return false; }
        (
            if vg == 2 {
                Mnemonic::Sqdmulh
            } else {
                Mnemonic::Sqdmulh
            },
            Pol::Int,
        )
    } else {
        match sub {
            0 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Smax,
                    (0, _) => Mnemonic::Smax,
                    (_, 2) => Mnemonic::Umax,
                    (_, _) => Mnemonic::Umax,
                },
                Pol::Int,
            ),
            1 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Smin,
                    (0, _) => Mnemonic::Smin,
                    (_, 2) => Mnemonic::Umin,
                    (_, _) => Mnemonic::Umin,
                },
                Pol::Int,
            ),
            8 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Fmax,
                    (0, _) => Mnemonic::Fmax,
                    (_, 2) => Mnemonic::Fmin,
                    (_, _) => Mnemonic::Fmin,
                },
                Pol::Fp,
            ),
            9 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Fmaxnm,
                    (0, _) => Mnemonic::Fmaxnm,
                    (_, 2) => Mnemonic::Fminnm,
                    (_, _) => Mnemonic::Fminnm,
                },
                Pol::Fp,
            ),
            12 => {
                if b0 != 0 { return false; }
                (
                    if vg == 2 {
                        Mnemonic::Fscale
                    } else {
                        Mnemonic::Fscale
                    },
                    Pol::Fp,
                )
            }
            17 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Srshl,
                    (0, _) => Mnemonic::Srshl,
                    (_, 2) => Mnemonic::Urshl,
                    (_, _) => Mnemonic::Urshl,
                },
                Pol::Int,
            ),
            24 => {
                if b0 != 0 { return false; }
                (
                    if vg == 2 {
                        Mnemonic::Add
                    } else {
                        Mnemonic::Add
                    },
                    Pol::Int,
                )
            }
            _ => return false,
        }
    };
    if lo_reserved != 0 { return false; }
    let (arr, code) = match pol {
        Pol::Int => (size_to_va(size), code),
        Pol::Fp => match size {
            0 => {
                                let bf = match code {
                    Mnemonic::Fmax => Mnemonic::Bfmax,
                    Mnemonic::Fmin => Mnemonic::Bfmin,
                    Mnemonic::Fmaxnm => Mnemonic::Bfmaxnm,
                    Mnemonic::Fminnm => Mnemonic::Bfminnm,
                    Mnemonic::Fscale => Mnemonic::Bfscale,
                    _ => return false,
                };
                (VA::Sh, bf)
            }
            1 => (VA::Sh, code),
            2 => (VA::Ss, code),
            _ => (VA::Sd, code),
        },
    };
        out.set(code);
    out.push_operand(alu_group(zdn, vg, arr));
    out.push_operand(alu_group(zdn, vg, arr));
    out.push_operand(zsrc(zm, arr));
    true
}
fn decode_mvm_alu(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff20_f000 != 0xc120_b000 { return false; }
    let vg: u8 = if bit(word, 11) == 0 { 2 } else { 4 };
    let (zdn, zm, lo_reserved) = if vg == 2 {
        (bits(word, 1, 4) * 2, bits(word, 17, 4) * 2, bit(word, 16))
    } else {
        (
            bits(word, 2, 3) * 4,
            bits(word, 18, 3) * 4,
            bit(word, 1) | bits(word, 16, 2),
        )
    };
    let table = bit(word, 10);
    let sub = bits(word, 5, 5);
    let b0 = bit(word, 0);
    let size = bits(word, 22, 2);
    enum Pol {
        Int,
        Fp,
        Bf,
    }
    let (code, pol): (Mnemonic, Pol) = if table == 1 {
        if sub != 0 || b0 != 0 { return false; }
        (
            if vg == 2 {
                Mnemonic::Sqdmulh
            } else {
                Mnemonic::Sqdmulh
            },
            Pol::Int,
        )
    } else {
        match sub {
            0 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Smax,
                    (0, _) => Mnemonic::Smax,
                    (_, 2) => Mnemonic::Umax,
                    (_, _) => Mnemonic::Umax,
                },
                Pol::Int,
            ),
            1 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Smin,
                    (0, _) => Mnemonic::Smin,
                    (_, 2) => Mnemonic::Umin,
                    (_, _) => Mnemonic::Umin,
                },
                Pol::Int,
            ),
            8 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Bfmax,
                    (0, _) => Mnemonic::Bfmax,
                    (_, 2) => Mnemonic::Bfmin,
                    (_, _) => Mnemonic::Bfmin,
                },
                Pol::Bf,
            ),
            9 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Bfmaxnm,
                    (0, _) => Mnemonic::Bfmaxnm,
                    (_, 2) => Mnemonic::Bfminnm,
                    (_, _) => Mnemonic::Bfminnm,
                },
                Pol::Bf,
            ),
            10 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Famax,
                    (0, _) => Mnemonic::Famax,
                    (_, 2) => Mnemonic::Famin,
                    (_, _) => Mnemonic::Famin,
                },
                Pol::Fp,
            ),
            12 => {
                if b0 != 0 { return false; }
                (
                    if vg == 2 {
                        Mnemonic::Fscale
                    } else {
                        Mnemonic::Fscale
                    },
                    Pol::Fp,
                )
            }
            17 => (
                match (b0, vg) {
                    (0, 2) => Mnemonic::Srshl,
                    (0, _) => Mnemonic::Srshl,
                    (_, 2) => Mnemonic::Urshl,
                    (_, _) => Mnemonic::Urshl,
                },
                Pol::Int,
            ),
            _ => return false,
        }
    };
    if lo_reserved != 0 { return false; }
    let (arr, code) = match pol {
        Pol::Int => (size_to_va(size), code),
        Pol::Bf => {
            if size != 0  { return false; }
            (VA::Sh, code)
        }
        Pol::Fp => match size {
            0 => {
                                let bf = match code {
                    Mnemonic::Fscale => Mnemonic::Bfscale,
                    _ => return false,
                };
                (VA::Sh, bf)
            }
            1 => (VA::Sh, code),
            2 => (VA::Ss, code),
            _ => (VA::Sd, code),
        },
    };
        out.set(code);
    out.push_operand(alu_group(zdn, vg, arr));
    out.push_operand(alu_group(zdn, vg, arr));
    out.push_operand(alu_group(zm, vg, arr));
    true
}
fn decode_unpk(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff2f_fc00 != 0xc125_e000 { return false; }
    let (dst, src) = match bits(word, 22, 2) {
        0b01 => (VA::Sh, VA::Sb),
        0b10 => (VA::Ss, VA::Sh),
        0b11 => (VA::Sd, VA::Ss),
        _ => return false,
    };
    let unsigned = bit(word, 0) == 1;
    let code = if unsigned {
        Mnemonic::Uunpk
    } else {
        Mnemonic::Sunpk
    };
    if bit(word, 20) == 0 {
        let zd = bits(word, 1, 4) * 2;
        let zn = bits(word, 5, 5);
        out.set(code);
        out.push_operand(alu_group(zd, 2, dst));
        out.push_operand(zsrc(zn, src));
    } else {
        if bit(word, 1) != 0 || bit(word, 5) != 0 { return false; }
        let zd = bits(word, 2, 3) * 4;
        let zn = bits(word, 6, 4) * 2;
        out.set(code);
        out.push_operand(zgroup(zd, 4, dst));
        out.push_operand(zgroup(zn, 2, src));
    }
    true
}
fn decode_fp_cvt(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff3f_fc00 != 0xc120_e000 { return false; }
    let has_f16f16 = true;
    match bits(word, 22, 2) {
        sz @ (0b00 | 0b01) => {
            let interleave = bit(word, 5) == 1;
            if interleave && !has_f16f16 {
                return true; // recognised; gated off.
            }
            let zd = bits(word, 0, 5);
            let zn = bits(word, 6, 4) * 2;
            let code = match (sz, interleave) {
                (0b00, false) => Mnemonic::Fcvt,
                (0b00, true) => Mnemonic::Fcvtn,
                (0b01, false) => Mnemonic::Bfcvt,
                _ => Mnemonic::Bfcvtn,
            };
            out.set(code);
            out.push_operand(zsrc(zd, VA::Sh));
            out.push_operand(zgroup(zn, 2, VA::Ss));
            true
        }
        0b10 => {
            if !has_f16f16 { return true; }
            let zd = bits(word, 1, 4) * 2;
            let zn = bits(word, 5, 5);
            let code = if bit(word, 0) == 0 {
                Mnemonic::Fcvt
            } else {
                Mnemonic::Fcvtl
            };
            out.set(code);
            out.push_operand(zgroup(zd, 2, VA::Ss));
            out.push_operand(zsrc(zn, VA::Sh));
            true
        }
        _ => true,
    }
}
fn decode_fp_cvt2(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff00_fc00 != 0xc100_e000 { return false; }
    let op = bits(word, 16, 8); // word<23:16>
    let zd = bits(word, 0, 5);
    let has_f8f16 = true;
    match op {
        0x24 | 0x64 => {
            if bit(word, 5) != 0 { return false; }
            if !has_f8f16 { return true; }
            let zn = bits(word, 6, 4) * 2;
            out.set(if op == 0x24 {
                Mnemonic::Fcvt
            } else {
                Mnemonic::Bfcvt
            });
            out.push_operand(zsrc(zd, VA::Sb));
            out.push_operand(zgroup(zn, 2, VA::Sh));
            return true;
        }
        0x34 => {
            if bit(word, 6) != 0 { return false; }
            if !has_f8f16 { return true; }
            let zn = bits(word, 7, 3) * 4;
            out.set(if bit(word, 5) == 0 {
                Mnemonic::Fcvt
            } else {
                Mnemonic::Fcvtn
            });
            out.push_operand(zsrc(zd, VA::Sb));
            out.push_operand(zgroup(zn, 4, VA::Ss));
            return true;
        }
        _ => {}
    }
    let widen = match op {
        0x26 => Some((Mnemonic::F1cvt, Mnemonic::F1cvtl)),
        0xa6 => Some((Mnemonic::F2cvt, Mnemonic::F2cvtl)),
        0x66 => Some((Mnemonic::Bf1cvt, Mnemonic::Bf1cvtl)),
        0xe6 => Some((Mnemonic::Bf2cvt, Mnemonic::Bf2cvtl)),
        _ => None,
    };
    if let Some((cvt, cvtl)) = widen {
        if !has_f8f16 { return true; }
        let zdg = bits(word, 1, 4) * 2;
        let zn = bits(word, 5, 5);
        out.set(if bit(word, 0) == 0 { cvt } else { cvtl });
        out.push_operand(zgroup(zdg, 2, VA::Sh));
        out.push_operand(zsrc(zn, VA::Sb));
        return true;
    }
    let vg: u8 = if bit(word, 20) == 0 { 2 } else { 4 };
    let base_op = op & !0x10; // clear word<20>
    let usel = bit(word, 5);
    let code = match base_op {
        0xa8 => Mnemonic::Frintn,
        0xa9 => Mnemonic::Frintp,
        0xaa => Mnemonic::Frintm,
        0xac => Mnemonic::Frinta,
        0x22 => {
            if usel == 0 {
                Mnemonic::Scvtf
            } else {
                Mnemonic::Ucvtf
            }
        }
        0x21 => {
            if usel == 0 {
                Mnemonic::Fcvtzs
            } else {
                Mnemonic::Fcvtzu
            }
        }
        _ => return false,
    };
    if matches!(
        code,
        Mnemonic::Frintn | Mnemonic::Frintp | Mnemonic::Frintm | Mnemonic::Frinta
    ) && usel != 0
    { return false; }
    if false { return true; }
    let (zd_base, zn_base) = if vg == 2 {
        (bits(word, 1, 4) * 2, bits(word, 6, 4) * 2)
    } else {
        if bit(word, 1) != 0 || bit(word, 6) != 0 { return false; }
        (bits(word, 2, 3) * 4, bits(word, 7, 3) * 4)
    };
    if bit(word, 0) != 0 { return false; }
    out.set(code);
    out.push_operand(zgroup(zd_base, vg, VA::Ss));
    out.push_operand(zgroup(zn_base, vg, VA::Ss));
    true
}
fn decode_cvt_narrow(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff2f_fc00 != 0xc123_e000 { return false; }
    let zd = bits(word, 0, 5);
    if bit(word, 20) == 0 {
        if bit(word, 23) != 0 { return false; }
        let usel = bit(word, 5);
        let code = if bit(word, 22) == 0 {
            if usel == 0 {
                Mnemonic::Sqcvt
            } else {
                Mnemonic::Uqcvt
            }
        } else if usel == 0 {
            Mnemonic::Sqcvtu
        } else { return false; };
        let zn = bits(word, 6, 4) * 2;
        out.set(code);
        out.push_operand(zsrc(zd, VA::Sh));
        out.push_operand(zgroup(zn, 2, VA::Ss));
        return true;
    }
    let op = bits(word, 5, 2);
    let (dst, src) = if bit(word, 23) == 0 {
        (VA::Sb, VA::Ss)
    } else {
        (VA::Sh, VA::Sd)
    };
    let code = if bit(word, 22) == 0 {
        match op {
            0 => Mnemonic::Sqcvt,
            1 => Mnemonic::Uqcvt,
            2 => Mnemonic::Sqcvtn,
            _ => Mnemonic::Uqcvtn,
        }
    } else {
        match op {
            0 => Mnemonic::Sqcvtu,
            2 => Mnemonic::Sqcvtun,
            _ => return false,
        }
    };
    let zn = bits(word, 7, 3) * 4;
    out.set(code);
    out.push_operand(zsrc(zd, dst));
    out.push_operand(zgroup(zn, 4, src));
    true
}
fn decode_luti6(word: u32, out: &mut Instruction) -> bool {
    let strided = word & 0xff20_fc00 == 0xc120_fc00; // word<15:10> == 111111
    let consec = word & 0xff20_fc00 == 0xc120_f400; // word<15:10> == 111101
    if !(strided || consec) { return false; }
        if bit(word, 23) != 0 { return false; }
    let dest = if strided {
        if bits(word, 2, 2) != 0 { return false; }
        strided_group((bit(word, 4) << 4) | bits(word, 0, 2), 4, VA::Sh, 4)
    } else {
        if bits(word, 0, 2) != 0 { return false; }
        zgroup(bits(word, 0, 5), 4, VA::Sh)
    };
    let index = bit(word, 22) as u8;
    let zn = bits(word, 5, 5);
    let table = bits(word, 16, 5);
    out.set(if strided {
        Mnemonic::Luti6
    } else {
        Mnemonic::Luti6
    });
    out.push_operand(dest);
    out.push_operand(zgroup(zn, 2, VA::Sh));
    out.push_operand(Operand::SveVecGroup {
        first: sve_register(table as u8),
        count: 2,
        arr: None,
        range: false,
        stride: 1,
        lane: Some(index),
    });
    true
}
fn decode_narrow_shift(word: u32, out: &mut Instruction) -> bool {
    if word & 0xff00_f800 != 0xc100_d800 { return false; }
    let n = bit(word, 10);
    let uresult = bit(word, 6);
    let uinput = bit(word, 5);
    if uresult == 1 && uinput == 1 { return false; }
    let imm5 = bits(word, 16, 5);
    let (dst, src, shift) = match bits(word, 21, 3) {
        0b011 => (VA::Sb, VA::Ss, 32 - imm5),
        0b101 => (VA::Sh, VA::Sd, 64 - imm5),
        0b111 => (VA::Sh, VA::Sd, 32 - imm5),
        _ => return false,
    };
    let code = match (uresult, uinput, n) {
        (0, 0, 0) => Mnemonic::Sqrshr,
        (0, 1, 0) => Mnemonic::Uqrshr,
        (0, 0, 1) => Mnemonic::Sqrshrn,
        (0, 1, 1) => Mnemonic::Uqrshrn,
        (1, 0, 0) => Mnemonic::Sqrshru,
        _ /* (1, 0, 1) */ => Mnemonic::Sqrshrun,
    };
    let zd = bits(word, 0, 5);
    let zn = bits(word, 7, 3) * 4;
    out.set(code);
    out.push_operand(zsrc(zd, dst));
    out.push_operand(zgroup(zn, 4, src));
    out.push_operand(Operand::ShiftAmount(shift as u8));
    true
}
fn decode_narrow_shift2(word: u32, out: &mut Instruction) -> bool {
    if word & 0xffe0_fc00 != 0xc1e0_d400 { return false; }
    let uinput = bit(word, 5);
    let uresult = bit(word, 20);
    let code = match (uresult, uinput) {
        (0, 0) => Mnemonic::Sqrshr,
        (0, 1) => Mnemonic::Uqrshr,
        (1, 0) => Mnemonic::Sqrshru,
        _ => return false,
    };
    let shift = 16 - bits(word, 16, 4);
    let zd = bits(word, 0, 5);
    let zn = bits(word, 6, 4) * 2;
    out.set(code);
    out.push_operand(zsrc(zd, VA::Sh));
    out.push_operand(zgroup(zn, 2, VA::Ss));
    out.push_operand(Operand::ShiftAmount(shift as u8));
    true
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AluSh {
    SelGroup,
    TwoSingle,
    ZipGroup,
    GroupGroup3,
    GroupGroupSingle,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AluArr {
    Bhsd,
    Fp,
    BfH,
    Zip2,
    Zip4,
}
pub struct AluForm {
    pub mask: u32,
    pub val: u32,
    pub code: Mnemonic,
    pub shape: AluSh,
    pub arr: AluArr,
    pub vg: u8,
    pub zd: u32,
    pub pn: u32,
    pub zn: u32,
    pub zm: u32,
}
#[inline] fn alu_lookup(word: u32) -> Option<&'static AluForm> {
    SME2_ALU_FORMS.iter().find(|f| (word & f.mask) == f.val)
}
#[inline] fn size_to_va(size: u32) -> VA {
    match size & 3 {
        0 => VA::Sb,
        1 => VA::Sh,
        2 => VA::Ss,
        _ => VA::Sd,
    }
}
#[inline] pub fn alu_arrangement(f: &AluForm, word: u32) -> Option<VA> {
    let size = bits(word, 22, 2);
    match f.arr {
        AluArr::Bhsd => Some(size_to_va(size)),
        AluArr::Fp => match size {
            1 => Some(VA::Sh),
            2 => Some(VA::Ss),
            3 => Some(VA::Sd),
            _ => None,
        },
        AluArr::BfH => Some(VA::Sh),
        AluArr::Zip2 | AluArr::Zip4 => {
            let qbit = if f.arr == AluArr::Zip2 {
                bit(word, 10)
            } else {
                bit(word, 16)
            };
            if qbit == 1 {
                if size == 0 {
                    Some(VA::Sq)
                } else {
                    None
                }
            } else {
                Some(size_to_va(size))
            }
        }
    }
}
#[inline] fn alu_group(first: u32, count: u8, arr: VA) -> Operand {
    Operand::SveVecGroup {
        first: sve_register(first as u8),
        count,
        arr: Some(arr),
        range: count == 4 && (first + 3) < 32,
        stride: 1,
        lane: None,
    }
}
#[inline] fn strided_group(first: u32, count: u8, arr: VA, stride: u8) -> Operand {
    Operand::SveVecGroup { first: sve_register(first as u8), count, arr: Some(arr), range: false, stride, lane: None, }
}
#[inline] fn pn_counter(v: u32, zeroing: bool) -> Operand {
    Operand::PredCounter { reg: pn_register(v), zeroing, arr: None, index: None, }
}
#[inline] fn pn_register(v: u32) -> Register {
    match v & 7 {
        0 => Register::P8,
        1 => Register::P9,
        2 => Register::P10,
        3 => Register::P11,
        4 => Register::P12,
        5 => Register::P13,
        6 => Register::P14,
        _ => Register::P15,
    }
}
fn build_alu(f: &AluForm, word: u32, out: &mut Instruction) {
    let arr = match alu_arrangement(f, word) {
        Some(a) => a,
        None => return,
    };
    out.set(f.code);
    match f.shape {
        AluSh::SelGroup => {
            out.push_operand(alu_group(group_base(word, f.zd), f.vg, arr));
            out.push_operand(pn_counter(pext(word, f.pn), false));
            out.push_operand(alu_group(group_base(word, f.zn), f.vg, arr));
            out.push_operand(alu_group(group_base(word, f.zm), f.vg, arr));
        }
        AluSh::TwoSingle => {
            out.push_operand(alu_group(group_base(word, f.zd), f.vg, arr));
            out.push_operand(zsrc(pext(word, f.zn), arr));
            out.push_operand(zsrc(pext(word, f.zm), arr));
        }
        AluSh::ZipGroup => {
            out.push_operand(alu_group(group_base(word, f.zd), f.vg, arr));
            out.push_operand(alu_group(group_base(word, f.zn), f.vg, arr));
        }
        AluSh::GroupGroup3 => {
            out.push_operand(alu_group(group_base(word, f.zd), f.vg, arr));
            out.push_operand(alu_group(group_base(word, f.zn), f.vg, arr));
            out.push_operand(alu_group(group_base(word, f.zm), f.vg, arr));
        }
        AluSh::GroupGroupSingle => {
            out.push_operand(alu_group(group_base(word, f.zd), f.vg, arr));
            out.push_operand(alu_group(group_base(word, f.zn), f.vg, arr));
            out.push_operand(zsrc(pext(word, f.zm), arr));
        }
    }
}
use AluForm as A;
#[rustfmt::skip]
pub static SME2_ALU_FORMS: &[AluForm] = &[
    A { mask: 0xff21e021, val: 0xc1208000, code: Mnemonic::Sel, shape: AluSh::SelGroup, arr: AluArr::Bhsd, vg: 2, zd: 0x1e, pn: 0x1c00, zn: 0x3c0, zm: 0x1e0000 },
    A { mask: 0xff23e063, val: 0xc1218000, code: Mnemonic::Sel, shape: AluSh::SelGroup, arr: AluArr::Bhsd, vg: 4, zd: 0x1c, pn: 0x1c00, zn: 0x380, zm: 0x1c0000 },
    A { mask: 0xff20fc01, val: 0xc120c400, code: Mnemonic::Sclamp, shape: AluSh::TwoSingle, arr: AluArr::Bhsd, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20fc01, val: 0xc120c401, code: Mnemonic::Uclamp, shape: AluSh::TwoSingle, arr: AluArr::Bhsd, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20fc03, val: 0xc120cc00, code: Mnemonic::Sclamp, shape: AluSh::TwoSingle, arr: AluArr::Bhsd, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20fc03, val: 0xc120cc01, code: Mnemonic::Uclamp, shape: AluSh::TwoSingle, arr: AluArr::Bhsd, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xffe0fc01, val: 0xc120c000, code: Mnemonic::Bfclamp, shape: AluSh::TwoSingle, arr: AluArr::BfH, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xffe0fc03, val: 0xc120c800, code: Mnemonic::Bfclamp, shape: AluSh::TwoSingle, arr: AluArr::BfH, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20fc01, val: 0xc120c000, code: Mnemonic::Fclamp, shape: AluSh::TwoSingle, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20fc03, val: 0xc120c800, code: Mnemonic::Fclamp, shape: AluSh::TwoSingle, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20f801, val: 0xc120d000, code: Mnemonic::Zip, shape: AluSh::TwoSingle, arr: AluArr::Zip2, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff20f801, val: 0xc120d001, code: Mnemonic::Uzp, shape: AluSh::TwoSingle, arr: AluArr::Zip2, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3e0, zm: 0x1f0000 },
    A { mask: 0xff3efc63, val: 0xc136e000, code: Mnemonic::Zip, shape: AluSh::ZipGroup, arr: AluArr::Zip4, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x0 },
    A { mask: 0xff3efc63, val: 0xc136e002, code: Mnemonic::Uzp, shape: AluSh::ZipGroup, arr: AluArr::Zip4, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x0 },
    A { mask: 0xffe1fc21, val: 0xc120e400, code: Mnemonic::Bfmul, shape: AluSh::GroupGroup3, arr: AluArr::BfH, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3c0, zm: 0x1e0000 },
    A { mask: 0xffe3fc63, val: 0xc121e400, code: Mnemonic::Bfmul, shape: AluSh::GroupGroup3, arr: AluArr::BfH, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x1c0000 },
    A { mask: 0xffe1fc21, val: 0xc120e800, code: Mnemonic::Bfmul, shape: AluSh::GroupGroupSingle, arr: AluArr::BfH, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3c0, zm: 0x1e0000 },
    A { mask: 0xffe1fc63, val: 0xc121e800, code: Mnemonic::Bfmul, shape: AluSh::GroupGroupSingle, arr: AluArr::BfH, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x1e0000 },
    A { mask: 0xff21fc21, val: 0xc120e400, code: Mnemonic::Fmul, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3c0, zm: 0x1e0000 },
    A { mask: 0xff23fc63, val: 0xc121e400, code: Mnemonic::Fmul, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x1c0000 },
    A { mask: 0xff21ffe1, val: 0xc120b100, code: Mnemonic::Fmax,   shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x1e, zm: 0x1e0000 },
    A { mask: 0xff21ffe1, val: 0xc120b101, code: Mnemonic::Fmin,   shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x1e, zm: 0x1e0000 },
    A { mask: 0xff21ffe1, val: 0xc120b120, code: Mnemonic::Fmaxnm, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x1e, zm: 0x1e0000 },
    A { mask: 0xff21ffe1, val: 0xc120b121, code: Mnemonic::Fminnm, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x1e, zm: 0x1e0000 },
    A { mask: 0xff23ffe3, val: 0xc120b900, code: Mnemonic::Fmax,   shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x1c, zm: 0x1c0000 },
    A { mask: 0xff23ffe3, val: 0xc120b901, code: Mnemonic::Fmin,   shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x1c, zm: 0x1c0000 },
    A { mask: 0xff23ffe3, val: 0xc120b920, code: Mnemonic::Fmaxnm, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x1c, zm: 0x1c0000 },
    A { mask: 0xff23ffe3, val: 0xc120b921, code: Mnemonic::Fminnm, shape: AluSh::GroupGroup3, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x1c, zm: 0x1c0000 },
    A { mask: 0xff21fc21, val: 0xc120e800, code: Mnemonic::Fmul, shape: AluSh::GroupGroupSingle, arr: AluArr::Fp, vg: 2, zd: 0x1e, pn: 0x0, zn: 0x3c0, zm: 0x1e0000 },
    A { mask: 0xff21fc63, val: 0xc121e800, code: Mnemonic::Fmul, shape: AluSh::GroupGroupSingle, arr: AluArr::Fp, vg: 4, zd: 0x1c, pn: 0x0, zn: 0x380, zm: 0x1e0000 },
];
pub fn decode_mem(word: u32, out: &mut Instruction) {
    let strided = bit(word, 24) == 1;
    let is_imm = bit(word, 22) == 1;
    let is_store = bit(word, 21) == 1;
    let msz = bits(word, 13, 2);
    let count: u8 = if bit(word, 15) == 1 { 4 } else { 2 };
    let pn = bits(word, 10, 3);
    let rn = bits(word, 5, 5);
    let arr = size_to_va(msz);
    let (group, is_nt) = if strided {
        let is_nt = bit(word, 3) == 1;
        if count == 4 {
            if bit(word, 2) != 0 { return; }
            let base = (bit(word, 4) << 4) | bits(word, 0, 2);
            (strided_group(base, 4, arr, 4), is_nt)
        } else {
            let base = (bit(word, 4) << 4) | bits(word, 0, 3);
            (strided_group(base, 2, arr, 8), is_nt)
        }
    } else {
        let is_nt = bit(word, 0) == 1;
        let (zt_mask, lo_reserved) = if count == 4 {
            (0x1cu32, 0x2u32)
        } else {
            (0x1eu32, 0x0u32)
        };
        if word & lo_reserved != 0 { return; }
        (alu_group(group_base(word, zt_mask), count, arr), is_nt)
    };
    let code = match (is_store, is_nt, msz) {
        (false, false, 0) => Mnemonic::Ld1b,
        (false, false, 1) => Mnemonic::Ld1h,
        (false, false, 2) => Mnemonic::Ld1w,
        (false, false, 3) => Mnemonic::Ld1d,
        (false, true, 0) => Mnemonic::Ldnt1b,
        (false, true, 1) => Mnemonic::Ldnt1h,
        (false, true, 2) => Mnemonic::Ldnt1w,
        (false, true, 3) => Mnemonic::Ldnt1d,
        (true, false, 0) => Mnemonic::St1b,
        (true, false, 1) => Mnemonic::St1h,
        (true, false, 2) => Mnemonic::St1w,
        (true, false, 3) => Mnemonic::St1d,
        (true, true, 0) => Mnemonic::Stnt1b,
        (true, true, 1) => Mnemonic::Stnt1h,
        (true, true, 2) => Mnemonic::Stnt1w,
        _ => Mnemonic::Stnt1d,
    };
    let mem = if is_imm {
        if bit(word, 20) != 0 { return; }
        let imm4 = sign_extend4(bits(word, 16, 4));
        Operand::SveMem {
            base: gp_register(true, RegWidth::X64, rn as u8),
            offset: Register::None,
            arr: None,
            extend: ExtendType::Uxtx,
            imm: imm4 * count as i32,
            amount: 0,
            mode: SveMemMode::ScalarImmMulVl,
        }
    } else {
        let rm = bits(word, 16, 5);
        let shift = if msz == 0 { 0 } else { 0x80 | msz as u8 };
        Operand::MemExt {
            base: gp_register(true, RegWidth::X64, rn as u8),
            index: gp_register(false, RegWidth::X64, rm as u8),
            extend: ExtendType::Uxtx,
            shift,
        }
    };
    out.set(code);
    out.push_operand(group);
    out.push_operand(pn_counter(pn, !is_store));
    out.push_operand(mem);
}
#[inline] fn sign_extend4(v: u32) -> i32 {
    ((v as i32) << 28) >> 28
}
use Form as F;
#[rustfmt::skip]
pub static SME2_FORMS: &[Form] = &[
    F { mask: 0xffe19c38, val: 0xc1e01008, code: Mnemonic::Bfmla, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1101020, code: Mnemonic::Bfmla, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601c00, code: Mnemonic::Bfmla, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11008, code: Mnemonic::Bfmla, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1109020, code: Mnemonic::Bfmla, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701c00, code: Mnemonic::Bfmla, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1801010, code: Mnemonic::Bfmlal, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1200c10, code: Mnemonic::Bfmlal, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1a00810, code: Mnemonic::Bfmlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1901010, code: Mnemonic::Bfmlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200810, code: Mnemonic::Bfmlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1a10810, code: Mnemonic::Bfmlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1909010, code: Mnemonic::Bfmlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300810, code: Mnemonic::Bfmlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01018, code: Mnemonic::Bfmls, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1101030, code: Mnemonic::Bfmls, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601c08, code: Mnemonic::Bfmls, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11018, code: Mnemonic::Bfmls, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1109030, code: Mnemonic::Bfmls, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701c08, code: Mnemonic::Bfmls, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1801018, code: Mnemonic::Bfmlsl, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1200c18, code: Mnemonic::Bfmlsl, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1a00818, code: Mnemonic::Bfmlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1901018, code: Mnemonic::Bfmlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200818, code: Mnemonic::Bfmlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1a10818, code: Mnemonic::Bfmlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1909018, code: Mnemonic::Bfmlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300818, code: Mnemonic::Bfmlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe0e00e, val: 0x81600008, code: Mnemonic::Bftmopa, shape: Sh::Tmopa, acc: VA::Sh, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x1, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x81400000, code: Mnemonic::Bftmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe19c38, val: 0xc1e01800, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1d00000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601800, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11800, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701800, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01008, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1101000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201c00, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11008, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1109000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301c00, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01800, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201800, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11800, code: Mnemonic::Fmla, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508000, code: Mnemonic::Fmla, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301800, code: Mnemonic::Fmla, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01010, val: 0xc1c00000, code: Mnemonic::Fmlal, shape: Sh::SingleIdx, acc: VA::Sh, src: VA::Sb, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1300c00, code: Mnemonic::Fmlal, shape: Sh::SingleSingle, acc: VA::Sh, src: VA::Sb, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1a00820, code: Mnemonic::Fmlal, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sb, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1901030, code: Mnemonic::Fmlal, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sb, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc0c, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200804, code: Mnemonic::Fmlal, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sb, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1a10820, code: Mnemonic::Fmlal, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sb, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1909020, code: Mnemonic::Fmlal, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sb, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc0c, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300804, code: Mnemonic::Fmlal, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sb, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1801000, code: Mnemonic::Fmlal, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1200c00, code: Mnemonic::Fmlal, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1a00800, code: Mnemonic::Fmlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1901000, code: Mnemonic::Fmlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200800, code: Mnemonic::Fmlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1a10800, code: Mnemonic::Fmlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1909000, code: Mnemonic::Fmlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300800, code: Mnemonic::Fmlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1400000, code: Mnemonic::Fmlall, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300400, code: Mnemonic::Fmlall, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00020, code: Mnemonic::Fmlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1900020, code: Mnemonic::Fmlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200002, code: Mnemonic::Fmlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10020, code: Mnemonic::Fmlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108040, code: Mnemonic::Fmlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300002, code: Mnemonic::Fmlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01808, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1d00010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601808, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11808, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701808, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01018, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1101010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201c08, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11018, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1109010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301c08, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01808, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201808, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11808, code: Mnemonic::Fmls, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508010, code: Mnemonic::Fmls, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301808, code: Mnemonic::Fmls, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1801008, code: Mnemonic::Fmlsl, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1200c08, code: Mnemonic::Fmlsl, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1a00808, code: Mnemonic::Fmlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1901008, code: Mnemonic::Fmlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200808, code: Mnemonic::Fmlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1a10808, code: Mnemonic::Fmlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1909008, code: Mnemonic::Fmlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1300808, code: Mnemonic::Fmlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe0e00e, val: 0x80600008, code: Mnemonic::Ftmopa, shape: Sh::Tmopa, acc: VA::Sh, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x1, zk: 0x1c00 },
    F { mask: 0xffe0e00e, val: 0x81400008, code: Mnemonic::Ftmopa, shape: Sh::Tmopa, acc: VA::Sh, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x1, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x80600000, code: Mnemonic::Ftmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x81600000, code: Mnemonic::Ftmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x80400000, code: Mnemonic::Ftmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Ss, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xfff01018, val: 0xc1c01000, code: Mnemonic::Smlal, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1600c00, code: Mnemonic::Smlal, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1e00800, code: Mnemonic::Smlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1d01000, code: Mnemonic::Smlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600800, code: Mnemonic::Smlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1e10800, code: Mnemonic::Smlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1d09000, code: Mnemonic::Smlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1700800, code: Mnemonic::Smlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0101c, val: 0xc1800000, code: Mnemonic::Smlall, shape: Sh::SingleIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600400, code: Mnemonic::Smlall, shape: Sh::SingleSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1e00000, code: Mnemonic::Smlall, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1900000, code: Mnemonic::Smlall, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1600000, code: Mnemonic::Smlall, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1e10000, code: Mnemonic::Smlall, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1908000, code: Mnemonic::Smlall, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1700000, code: Mnemonic::Smlall, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1000000, code: Mnemonic::Smlall, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200400, code: Mnemonic::Smlall, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00000, code: Mnemonic::Smlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100000, code: Mnemonic::Smlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200000, code: Mnemonic::Smlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10000, code: Mnemonic::Smlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108000, code: Mnemonic::Smlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300000, code: Mnemonic::Smlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1c01008, code: Mnemonic::Smlsl, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1600c08, code: Mnemonic::Smlsl, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1e00808, code: Mnemonic::Smlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1d01008, code: Mnemonic::Smlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600808, code: Mnemonic::Smlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1e10808, code: Mnemonic::Smlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1d09008, code: Mnemonic::Smlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1700808, code: Mnemonic::Smlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0101c, val: 0xc1800008, code: Mnemonic::Smlsll, shape: Sh::SingleIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600408, code: Mnemonic::Smlsll, shape: Sh::SingleSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1e00008, code: Mnemonic::Smlsll, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1900008, code: Mnemonic::Smlsll, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1600008, code: Mnemonic::Smlsll, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1e10008, code: Mnemonic::Smlsll, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1908008, code: Mnemonic::Smlsll, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1700008, code: Mnemonic::Smlsll, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1000008, code: Mnemonic::Smlsll, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200408, code: Mnemonic::Smlsll, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00008, code: Mnemonic::Smlsll, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100008, code: Mnemonic::Smlsll, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200008, code: Mnemonic::Smlsll, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10008, code: Mnemonic::Smlsll, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108008, code: Mnemonic::Smlsll, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300008, code: Mnemonic::Smlsll, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe0e00c, val: 0x80408000, code: Mnemonic::Stmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x80408008, code: Mnemonic::Stmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xfff0001c, val: 0xc1000014, code: Mnemonic::Sumlall, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100030, code: Mnemonic::Sumlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200014, code: Mnemonic::Sumlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108030, code: Mnemonic::Sumlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300014, code: Mnemonic::Sumlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe0e00c, val: 0x80608000, code: Mnemonic::Sutmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xfff01018, val: 0xc1c01010, code: Mnemonic::Umlal, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1600c10, code: Mnemonic::Umlal, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1e00810, code: Mnemonic::Umlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1d01010, code: Mnemonic::Umlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600810, code: Mnemonic::Umlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1e10810, code: Mnemonic::Umlal, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1d09010, code: Mnemonic::Umlal, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1700810, code: Mnemonic::Umlal, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0101c, val: 0xc1800010, code: Mnemonic::Umlall, shape: Sh::SingleIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600410, code: Mnemonic::Umlall, shape: Sh::SingleSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1e00010, code: Mnemonic::Umlall, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1900010, code: Mnemonic::Umlall, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1600010, code: Mnemonic::Umlall, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1e10010, code: Mnemonic::Umlall, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1908010, code: Mnemonic::Umlall, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1700010, code: Mnemonic::Umlall, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1000010, code: Mnemonic::Umlall, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200410, code: Mnemonic::Umlall, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00010, code: Mnemonic::Umlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100010, code: Mnemonic::Umlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200010, code: Mnemonic::Umlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10010, code: Mnemonic::Umlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108010, code: Mnemonic::Umlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300010, code: Mnemonic::Umlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff01018, val: 0xc1c01018, code: Mnemonic::Umlsl, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1600c18, code: Mnemonic::Umlsl, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 0, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3c, val: 0xc1e00818, code: Mnemonic::Umlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1d01018, code: Mnemonic::Umlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3c0, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600818, code: Mnemonic::Umlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 2, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7c, val: 0xc1e10818, code: Mnemonic::Umlsl, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1d09018, code: Mnemonic::Umlsl, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x380, zm: 0xf0000, idx: 0xc04, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1700818, code: Mnemonic::Umlsl, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 2, vg: 4, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0101c, val: 0xc1800018, code: Mnemonic::Umlsll, shape: Sh::SingleIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x8c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1600418, code: Mnemonic::Umlsll, shape: Sh::SingleSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1e00018, code: Mnemonic::Umlsll, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1900018, code: Mnemonic::Umlsll, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1600018, code: Mnemonic::Umlsll, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1e10018, code: Mnemonic::Umlsll, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1908018, code: Mnemonic::Umlsll, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0x406, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1700018, code: Mnemonic::Umlsll, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1000018, code: Mnemonic::Umlsll, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200418, code: Mnemonic::Umlsll, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00018, code: Mnemonic::Umlsll, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100018, code: Mnemonic::Umlsll, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200018, code: Mnemonic::Umlsll, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10018, code: Mnemonic::Umlsll, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108018, code: Mnemonic::Umlsll, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300018, code: Mnemonic::Umlsll, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff0001c, val: 0xc1000004, code: Mnemonic::Usmlall, shape: Sh::SingleIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x9c00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1c, val: 0xc1200404, code: Mnemonic::Usmlall, shape: Sh::SingleSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 0, ws: 0x6000, off: 0x3, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c3e, val: 0xc1a00004, code: Mnemonic::Usmlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1100020, code: Mnemonic::Usmlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3c0, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1200004, code: Mnemonic::Usmlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 2, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c7e, val: 0xc1a10004, code: Mnemonic::Usmlall, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1108020, code: Mnemonic::Usmlall, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x380, zm: 0xf0000, idx: 0xc06, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c1e, val: 0xc1300004, code: Mnemonic::Usmlall, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 4, vg: 4, ws: 0x6000, off: 0x1, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe0e00c, val: 0x81408000, code: Mnemonic::Ustmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x81608000, code: Mnemonic::Utmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sb, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe0e00c, val: 0x81408008, code: Mnemonic::Utmopa, shape: Sh::Tmopa, acc: VA::Ss, src: VA::Sh, span: 0, vg: 0, ws: 0x0, off: 0x0, zn: 0x3c0, zm: 0x1f0000, idx: 0x30, za: 0x3, zk: 0x1c00 },
    F { mask: 0xffe19c38, val: 0xc1e01810, code: Mnemonic::Add, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e01c10, code: Mnemonic::Add, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601810, code: Mnemonic::Add, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11810, code: Mnemonic::Add, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e11c10, code: Mnemonic::Add, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701810, code: Mnemonic::Add, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01810, code: Mnemonic::Add, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a01c10, code: Mnemonic::Add, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201810, code: Mnemonic::Add, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11810, code: Mnemonic::Add, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a11c10, code: Mnemonic::Add, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301810, code: Mnemonic::Add, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01010, code: Mnemonic::Bfdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501018, code: Mnemonic::Bfdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201010, code: Mnemonic::Bfdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11010, code: Mnemonic::Bfdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509018, code: Mnemonic::Bfdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301010, code: Mnemonic::Bfdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500018, code: Mnemonic::Bfvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e01c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e11c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a41c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a51c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a01c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a11c00, code: Mnemonic::Fadd, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01020, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1d00020, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201008, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11020, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Sh, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09070, val: 0xc1109040, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301008, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Sh, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01000, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501008, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201000, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11000, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509008, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301000, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e01c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e11c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a41c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a51c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e41c00, code: Mnemonic::Bfadd, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e51c00, code: Mnemonic::Bfadd, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e41c08, code: Mnemonic::Bfsub, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e51c08, code: Mnemonic::Bfsub, shape: Sh::GroupOnly, acc: VA::Sh, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a01c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a11c08, code: Mnemonic::Fsub, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500008, code: Mnemonic::Fvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09830, val: 0xc1d00800, code: Mnemonic::Fvdotb, shape: Sh::GroupIdxB, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x408, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09830, val: 0xc1d00810, code: Mnemonic::Fvdott, shape: Sh::GroupIdxB, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x408, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01400, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1d00008, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601400, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11400, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08008, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701400, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01400, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501020, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201400, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11400, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509020, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301400, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01408, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501000, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601408, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11408, code: Mnemonic::Sdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509000, code: Mnemonic::Sdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701408, code: Mnemonic::Sdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01818, code: Mnemonic::Sub, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1e01c18, code: Mnemonic::Sub, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601818, code: Mnemonic::Sub, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11818, code: Mnemonic::Sub, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1e11c18, code: Mnemonic::Sub, shape: Sh::GroupOnly, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701818, code: Mnemonic::Sub, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sd, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01818, code: Mnemonic::Sub, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c38, val: 0xc1a01c18, code: Mnemonic::Sub, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201818, code: Mnemonic::Sub, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11818, code: Mnemonic::Sub, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffff9c78, val: 0xc1a11c18, code: Mnemonic::Sub, shape: Sh::GroupOnly, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x0, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301818, code: Mnemonic::Sub, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Ss, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501038, code: Mnemonic::Sudot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201418, code: Mnemonic::Sudot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509038, code: Mnemonic::Sudot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301418, code: Mnemonic::Sudot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508038, code: Mnemonic::Suvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08808, code: Mnemonic::Svdot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500020, code: Mnemonic::Svdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01410, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09838, val: 0xc1d00018, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601410, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11410, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08018, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701410, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01410, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501030, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201410, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11410, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509030, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301410, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1e01418, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501010, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1601418, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1e11418, code: Mnemonic::Udot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509010, code: Mnemonic::Udot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1701418, code: Mnemonic::Udot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01408, code: Mnemonic::Usdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1501028, code: Mnemonic::Usdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201408, code: Mnemonic::Usdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11408, code: Mnemonic::Usdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1509028, code: Mnemonic::Usdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301408, code: Mnemonic::Usdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508028, code: Mnemonic::Usvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09878, val: 0xc1d08818, code: Mnemonic::Uvdot, shape: Sh::GroupIdx, acc: VA::Sd, src: VA::Sh, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0x400, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500030, code: Mnemonic::Uvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sh, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xffe19c38, val: 0xc1a01030, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0x1e0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09038, val: 0xc1500038, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1201018, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xffe39c78, val: 0xc1a11030, code: Mnemonic::Fdot, shape: Sh::GroupGroup, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0x1c0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508008, code: Mnemonic::Fdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09c18, val: 0xc1301018, code: Mnemonic::Fdot, shape: Sh::GroupSingle, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x3e0, zm: 0xf0000, idx: 0x0, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09030, val: 0xc1d01020, code: Mnemonic::Fvdot, shape: Sh::GroupIdx, acc: VA::Sh, src: VA::Sb, span: 1, vg: 2, ws: 0x6000, off: 0x7, zn: 0x3c0, zm: 0xf0000, idx: 0xc08, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508020, code: Mnemonic::Svdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
    F { mask: 0xfff09078, val: 0xc1508030, code: Mnemonic::Uvdot, shape: Sh::GroupIdx, acc: VA::Ss, src: VA::Sb, span: 1, vg: 4, ws: 0x6000, off: 0x7, zn: 0x380, zm: 0xf0000, idx: 0xc00, za: 0x0, zk: 0x0 },
];
