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

// Each immediate bit selects a whole byte of the MOVI operand.
#[inline] pub fn byte_mask(imm8: u32) -> u64 {
    let mut mask = 0;
    let mut i = 0;
    while i < 8 {
        if imm8 & (1 << i) != 0 { mask |= 0xffu64 << (8 * i); }
        i += 1;
    }
    mask
}

// H, S and D encode the same values. All have four fraction bits and
// an exponent in -3..=4, so the operand fits exactly in f32.
#[inline] pub fn fp_immediate(imm8: u32) -> f32 {
    let base = if imm8 & 64 == 0 { 128 } else { 124 };
    f32::from_bits(((imm8 & 128) << 24) | (base << 23) | ((imm8 & 63) << 19))
}
