use crate::decode::bits::{bit, bits};
use crate::enums::VectorArrangement as VA;
use crate::instruction::Instruction;
use crate::mnemonic::Mnemonic;
use crate::operand::{Operand, SliceIndicator};
use crate::register::{gp_register, sve_register, RegWidth};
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
#[inline] fn za_tile_slice(arr: VA, sel: u32, tile: u32, off: u32, span: u8, vertical: bool) -> Operand {
    Operand::SmeZaSlice {
        arr: Some(arr),
        sel: gp_register(false, RegWidth::W32, (12 + sel) as u8),
        off: off as u8,
        span,
        vg: 0,
        tile: tile as u8,
        slice: if vertical {
            SliceIndicator::Vertical
        } else {
            SliceIndicator::Horizontal
        },
    }
}
#[inline] pub fn decode(word: u32, out: &mut Instruction) {
    if bits(word, 19, 3) != 0b000
        || bit(word, 18) != 1
        || bit(word, 16) != 0
        || bits(word, 11, 2) != 0
    { return; }
    let (arr, size) = match bits(word, 22, 2) {
        0b00 => (VA::Sb, 0u32),
        0b01 => (VA::Sh, 1),
        0b10 => (VA::Ss, 2),
        _ /* 0b11 */ => (VA::Sd, 3),
    };
    let to_vector = bit(word, 17) == 1;
    let vertical = bit(word, 15) == 1;
    let ws = bits(word, 13, 2);
    let span: u8 = if bit(word, 10) == 1 { 4 } else { 2 };
    let base_mask = (span as u32) - 1;
    let off_bits = (3 - size).saturating_sub(if span == 4 { 1 } else { 0 });
    let num_tiles = 1u32 << size;
    let split = |field: u32| -> Option<(u32, u32)> {
        let off_mask = if off_bits == 0 {
            0
        } else {
            (1u32 << off_bits) - 1
        };
        let off = field & off_mask;
        let tile = field >> off_bits;
        if tile >= num_tiles { return None; }
        Some((tile, off * span as u32))
    };
    if to_vector {
        if bit(word, 8) != 0 { return; }
        let zd = bits(word, 0, 5);
        if zd & base_mask != 0 { return; }
        let movaz = bit(word, 9) == 1;
        let (tile, off) = match split(bits(word, 5, 3)) {
            Some(v) => v,
            None => return,
        };
        out.set(if movaz {
            Mnemonic::Movaz
        } else {
            Mnemonic::Mov
        });
        out.push_operand(zgroup(zd, span, arr));
        out.push_operand(za_tile_slice(arr, ws, tile, off, span, vertical));
    } else {
        if bits(word, 3, 2) != 0 { return; }
        let zn = bits(word, 5, 5);
        if zn & base_mask != 0 { return; }
        let (tile, off) = match split(bits(word, 0, 3)) {
            Some(v) => v,
            None => return,
        };
        out.set(Mnemonic::Mov);
        out.push_operand(za_tile_slice(arr, ws, tile, off, span, vertical));
        out.push_operand(zgroup(zn, span, arr));
    }
}
#[inline] fn za_array_slice(arr: VA, sel: u32, off: u32, vg: u8) -> Operand {
    Operand::SmeZaSlice {
        arr: Some(arr),
        sel: gp_register(false, RegWidth::W32, (8 + sel) as u8),
        off: off as u8,
        span: 1,
        vg,
        tile: 0,
        slice: SliceIndicator::None,
    }
}
#[inline] pub fn decode_array(word: u32, out: &mut Instruction) {
    if bits(word, 22, 2) != 0 || bit(word, 15) != 0 { return; }
    let arr = VA::Sd;
    let to_vector = bit(word, 17) == 1;
    let ws = bits(word, 13, 2);
    let span: u8 = if bit(word, 10) == 1 { 4 } else { 2 };
    let base_mask = (span as u32) - 1;
    if to_vector {
        if bit(word, 8) != 0 || bit(word, 0) != 0 { return; }
        let zd = if span == 4 {
            if bit(word, 1) != 0 { return; }
            bits(word, 2, 3) << 2
        } else {
            bits(word, 1, 4) << 1
        };
        if zd & base_mask != 0 { return; }
        let off = bits(word, 5, 3);
        let movaz = bit(word, 9) == 1;
        out.set(if movaz {
            Mnemonic::Movaz
        } else {
            Mnemonic::Mov
        });
        out.push_operand(zgroup(zd, span, arr));
        out.push_operand(za_array_slice(arr, ws, off, span));
    } else {
        if bits(word, 3, 3) != 0 { return; }
        let zn = if span == 4 {
            if bit(word, 6) != 0 { return; }
            bits(word, 7, 3) << 2
        } else {
            bits(word, 6, 4) << 1
        };
        if zn & base_mask != 0 { return; }
        let off = bits(word, 0, 3);
        out.set(Mnemonic::Mov);
        out.push_operand(za_array_slice(arr, ws, off, span));
        out.push_operand(zgroup(zn, span, arr));
    }
}
