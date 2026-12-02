// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

/// Clamps raw Flex equivalence-class id into `[1, max(1, min(nclasses, 256))]`,
/// matching `RustboxCore.LexerParserGen.flexEquivClassId`.
pub fn flex_equiv_class_id(raw: usize, nclasses: usize) -> usize {
    let c = nclasses.min(256);
    if c == 0 {
        1
    } else if raw == 0 {
        1
    } else if raw <= c {
        raw
    } else {
        c
    }
}

/// Pads Flex serialized table size up to an 8-byte boundary, matching `flexTblPad8`.
pub fn flex_tbl_pad8(n: usize) -> usize {
    (n.saturating_add(7) / 8) * 8
}

/// Checks compressed Flex DFA transition slot `base + ec < tbl_len`, matching `flexNxtSlot`.
pub fn flex_nxt_slot(base: usize, ec: usize, tbl_len: usize) -> Option<usize> {
    let idx = base.checked_add(ec)?;
    (idx < tbl_len).then_some(idx)
}

/// Checks packed Bison action/goto slot `0 <= disp + sym < tbl_len`, matching `bisonPackSlot`.
pub fn bison_pack_slot(disp: isize, sym: usize, tbl_len: usize) -> Option<usize> {
    let s = disp.checked_add(isize::try_from(sym).ok()?)?;
    if s < 0 {
        return None;
    }
    let idx = s as usize;
    (idx < tbl_len).then_some(idx)
}

/// Checks GLR conflict list range `[head, head + count]`, matching `bisonConflictRange`.
pub fn bison_conflict_range(head: usize, count: usize, total: usize) -> Option<(usize, usize)> {
    let hi = head.checked_add(count)?;
    (hi <= total).then_some((head, hi))
}
