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
// Logical immediates repeat a rotated run of ones. Since the element
// width divides 64, rotating the whole repeated word gives the same bits.
#[inline] pub fn logical_mask(n: u32, imms: u32, immr: u32) -> Option<u64> {
    let len = highest_set_bit((((n & 1) << 6) | (!imms & 63)) as u64);
    if len < 1 { return None; }
    let mut width = 1u32 << len;
    let count = (imms & (width - 1)) + 1;
    if count == width { return None; }
    let mut mask = (1u64 << count) - 1;
    while width < 64 {
        mask |= mask << width;
        width *= 2;
    }
    Some(mask.rotate_right(immr))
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
