#[inline]
pub const fn bits(word: u32, lsb: u32, width: u32) -> u32 {
    if width == 0 { return 0; }
    let mask = if width >= 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    };
    (word >> lsb) & mask
}
#[inline] pub const fn bit(word: u32, pos: u32) -> u32 {
    (word >> pos) & 1
}
#[inline] pub const fn bits64(value: u64, lsb: u32, width: u32) -> u64 {
    if width == 0 { return 0; }
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    (value >> lsb) & mask
}
#[inline] pub const fn sign_extend(value: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}
#[inline] pub const fn highest_set_bit(value: u64) -> i32 {
    if value == 0 {
        -1
    } else {
        63 - value.leading_zeros() as i32
    }
}
#[inline] pub const fn replicate(value: u64, from: u32, to: u32) -> u64 {
    if from == 0 || from > 64 || to == 0 || to > 64 || from > to { return value; }
    let unit = bits64(value, 0, from);
    let mut acc: u64 = 0;
    let mut shift = 0u32;
    while shift < to {
        acc |= unit << shift;
        shift += from;
    }
    bits64(acc, 0, to)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitMasks {
    pub wmask: u64,
    pub tmask: u64,
}
#[inline] pub fn decode_bit_masks(
    imm_n: u32,
    imms: u32,
    immr: u32,
    immediate: bool,
    m: u32,
) -> Option<BitMasks> {
    let imms = imms & 0x3f;
    let immr = immr & 0x3f;
    let imm_n = imm_n & 1;
    let concat = (imm_n << 6) | ((!imms) & 0x3f);
    let len = highest_set_bit(concat as u64);
    if len < 1 { return None; }
    let len = len as u32;
    let levels = ones(len) as u32; // len <= 6 here, fits in 6 bits.
    if immediate && (imms & levels) == levels { return None; }
    let s = (imms & levels) as u64; // UInt(imms AND levels)
    let r = (immr & levels) as u64; // UInt(immr AND levels)
    let diff = s.wrapping_sub(r); // len-bit subtraction (we mask below)
    let esize = 1u32 << len; // 1 << len, in range 2..=64.
    let d = bits64(diff, 0, len);
    let welem = ones(s as u32 + 1);
    let telem = ones(d as u32 + 1);
    let welem_ror = ror(welem, r as u32 % esize, esize);
    let wmask = replicate(welem_ror, esize, m);
    let tmask = replicate(telem, esize, m);
    Some(BitMasks { wmask, tmask })
}
#[inline] const fn ones(n: u32) -> u64 {
    if n == 0 {
        0
    } else if n >= 64 {
        u64::MAX
    } else {
        (1u64 << n) - 1
    }
}
#[inline] const fn ror(x: u64, shift: u32, width: u32) -> u64 {
    let x = bits64(x, 0, width);
    if shift == 0 { return x; }
    let lo = x >> shift;
    let hi = x << (width - shift);
    bits64(lo | hi, 0, width)
}
#[inline] pub fn move_wide_preferred(sf: u32, imm_n: u32, imms: u32, immr: u32) -> bool {
    let sf = sf & 1;
    let imm_n = imm_n & 1;
    let imms = imms & 0x3f;
    let immr = immr & 0x3f;
    let s = imms as i32; // S = UInt(imms)
    let r = immr as i32; // R = UInt(immr)
    let width: i32 = if sf == 1 { 64 } else { 32 };
    if sf == 1 && imm_n != 1 { return false; }
    if sf == 0 && !(imm_n == 0 && bit(imms, 5) == 0) { return false; }
    if s < 16 {
        return (-r).rem_euclid(16) <= (15 - s);
    }
    if s >= width - 15 {
        return r.rem_euclid(16) <= (s - (width - 15));
    }
    false
}
#[inline] pub fn adv_simd_expand_imm(op: u32, cmode: u32, imm8: u32) -> u64 {
    let op = op & 1;
    let cmode = cmode & 0xf;
    let imm8 = (imm8 & 0xff) as u64;
    let cmode_hi = (cmode >> 1) & 0x7; // cmode<3:1>
    let cmode0 = cmode & 1; // cmode<0>
    match cmode_hi {
        0b000 => replicate(imm8, 32, 64),
        0b001 => replicate(imm8 << 8, 32, 64),
        0b010 => replicate(imm8 << 16, 32, 64),
        0b011 => replicate(imm8 << 24, 32, 64),
        0b100 => replicate(imm8, 16, 64),
        0b101 => replicate(imm8 << 8, 16, 64),
        0b110 => {
            let elem = if cmode0 == 0 {
                (imm8 << 8) | 0xff
            } else {
                (imm8 << 16) | 0xffff
            };
            replicate(elem, 32, 64)
        }
        _ => {
            if cmode0 == 0 {
                if op == 0 {
                    replicate(imm8, 8, 64)
                } else {
                    let mut imm64 = 0u64;
                    let mut i = 0;
                    while i < 8 {
                        if (imm8 >> i) & 1 != 0 {
                            imm64 |= 0xffu64 << (i * 8);
                        }
                        i += 1;
                    }
                    imm64
                }
            } else if op == 0 {
                let imm32 = fp_imm32(imm8);
                replicate(imm32, 32, 64)
            } else {
                fp_imm64(imm8)
            }
        }
    }
}
#[inline] const fn fp_imm32(imm8: u64) -> u64 {
    let sign = (imm8 >> 7) & 1;
    let b6 = (imm8 >> 6) & 1;
    let not_b6 = b6 ^ 1;
    let exp = (not_b6 << 5) | (replicate(b6, 1, 5) & 0x1f);
    let frac = imm8 & 0x3f; // imm8<5:0>
    (sign << 31) | (exp << 25) | (frac << 19)
}
#[inline] const fn fp_imm64(imm8: u64) -> u64 {
    let sign = (imm8 >> 7) & 1;
    let b6 = (imm8 >> 6) & 1;
    let not_b6 = b6 ^ 1;
    let exp = (not_b6 << 8) | (replicate(b6, 1, 8) & 0xff);
    let frac = imm8 & 0x3f; // imm8<5:0>
    (sign << 63) | (exp << 54) | (frac << 48)
}
#[inline] const fn fp_imm16(imm8: u64) -> u64 {
    let sign = (imm8 >> 7) & 1;
    let b6 = (imm8 >> 6) & 1;
    let not_b6 = b6 ^ 1;
    let exp = (not_b6 << 2) | (replicate(b6, 1, 2) & 0x3); // 3-bit exponent (NOT(b6):b6:b6)
    let frac = imm8 & 0x3f; // imm8<5:0>
    (sign << 15) | (exp << 12) | (frac << 6)
}
#[inline] pub fn vfp_expand_imm(imm8: u32, n: u32) -> u64 {
    let imm8 = (imm8 & 0xff) as u64;
    match n {
        16 => fp_imm16(imm8),
        32 => fp_imm32(imm8),
        64 => fp_imm64(imm8),
        _ => 0,
    }
}
