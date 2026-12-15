use crate::error::{DecodeError, Mode};
use crate::generated::ild::{
    DISP_WIDTHS, IMM_WIDTHS, LEGACY_ESCAPES, OPCODES, TABLE_INDEX, WIDTH_ENTER, WIDTH_MAP1_OP78,
    WIDTH_UNSET,
};
use crate::generated::state::State;
pub const MAX_LENGTH: usize = 15;
#[derive(Debug, Clone, Copy)]
pub struct LegacyMap {
    pub second: Option<u8>,
    pub map: u8,
    pub trailing_opcode: bool,
}
const MODRM_NONE: u16 = 0;
const MODRM_IGNORE_MOD: u16 = 2;
#[inline]
pub fn table_index(space: u8, map: u8) -> usize {
    let slot = usize::from(space & 3) << 5 | usize::from(map & 31);
    TABLE_INDEX.get(slot).map_or(0, |&index| usize::from(index))
}
fn map_exists(space: u8, map: u8) -> bool {
    map < 32 && table_index(space, map) != 0
}
pub fn decode_length(bytes: &[u8], mode: Mode) -> Result<usize, DecodeError> {
    let mut state = State::default();
    state.load(bytes, mode);
    state.head();
    if state.out_of_bytes == 0 {
        let entry = state.opcode_entry();
        state.tail(entry);
    }
    if state.out_of_bytes != 0 {
        return Err(DecodeError::TooShort);
    }
    DecodeError::from_code(state.error).map_or(Ok(state.pos), Err)
}
impl State {
    #[inline]
    pub fn size_point(&self) -> usize {
        self.size_point_in::<false>()
    }
    #[inline]
    fn size_point_in<const MODE64: bool>(&self) -> usize {
        let mode = if MODE64 { 2 } else { usize::from(self.mode) };
        ((mode * 2 + usize::from(self.osz)) * 2 + usize::from(self.asz)) * 2
            + usize::from(self.rexw)
    }
    #[inline]
    pub fn load(&mut self, bytes: &[u8], mode: Mode) {
        self.max = bytes.len().min(MAX_LENGTH);
        self.mode = match mode.bits() {
            16 => 0,
            32 => 1,
            _ => 2,
        };
        self.realmode = u8::from(mode.is_real());
        self.smode = self.mode;
        match (bytes.first_chunk::<16>(), self.buf.first_chunk_mut::<16>()) {
            (Some(head), Some(dest)) => *dest = *head,
            _ => copy_short(&mut self.buf, bytes),
        }
    }
    #[inline]
    pub fn opcode_entry(&self) -> u16 {
        OPCODES
            .get(table_index(self.vexvalid, self.map))
            .map_or(0, |table| entry(table, self.nominal_opcode))
    }
    #[expect(
        clippy::inline_always,
        reason = "callers pass constant entries to fold"
    )]
    #[inline(always)]
    pub fn tail(&mut self, entry: u16) {
        if self.mode == 2 && self.vexvalid == 0 && self.amd3dnow == 0 && self.imm_width == 0 {
            self.tail_in::<true, true>(entry);
        } else {
            self.tail_in::<false, false>(entry);
        }
    }
    #[expect(
        clippy::inline_always,
        reason = "callers pass constant entries to fold"
    )]
    #[inline(always)]
    fn tail_in<const MODE64: bool, const LEGACY: bool>(&mut self, entry: u16) {
        let buf = self.buf;
        self.tail_from::<MODE64, LEGACY>(&buf, entry);
    }
    #[expect(
        clippy::inline_always,
        reason = "callers pass constant entries to fold"
    )]
    #[inline(always)]
    fn tail_from<const MODE64: bool, const LEGACY: bool>(&mut self, buf: &[u8; 32], entry: u16) {
        self.modrm::<MODE64, LEGACY>(buf, entry & 3);
        self.sib(buf);
        self.displacement::<MODE64>(buf, entry >> 8);
        self.immediate::<MODE64, LEGACY>(buf, entry >> 2 & 63);
        if !LEGACY && self.vexvalid == 2 {
            self.late_evex();
        }
    }
    #[inline]
    fn mode64(&self) -> bool {
        self.mode == 2
    }
    #[inline]
    fn byte(&self, at: usize) -> u8 {
        byte_at(&self.buf, at)
    }
    #[cold]
    #[expect(
        clippy::inline_always,
        reason = "the fast path's state must not escape"
    )]
    #[inline(always)]
    fn too_short(&mut self) {
        self.out_of_bytes = 1;
        self.fail(if self.max >= MAX_LENGTH {
            DecodeError::TooLong
        } else {
            DecodeError::TooShort
        });
    }
    #[cold]
    fn too_short_at_end(&mut self) {
        self.pos = self.max;
        self.too_short();
    }
    #[inline]
    fn fail(&mut self, error: DecodeError) {
        self.error = error as u8;
    }
    #[inline]
    fn failed(&self) -> bool {
        self.error != 0
    }
    #[cold]
    fn bad_map(&mut self) {
        self.map = u8::MAX;
        self.fail(DecodeError::BadMap);
    }
    #[expect(
        clippy::inline_always,
        reason = "measured: the fast paths need no call or saved registers"
    )]
    #[inline(always)]
    pub fn head(&mut self) -> usize {
        let first = self.byte(0);
        match entry(&FRONT, first) {
            class @ (PLAIN | ESCAPE) if self.max >= 1 => return self.opcode_at(0, first, class),
            REX if self.mode64() && self.max >= 2 => {
                let second = self.byte(1);
                let class = entry(&FRONT, second);
                if class == PLAIN || class == ESCAPE {
                    self.set_rex(first);
                    return self.opcode_at(1, second, class);
                }
            }
            LEGACY if self.max >= 2 => {
                let second = self.byte(1);
                match entry(&FRONT, second) {
                    class @ (PLAIN | ESCAPE) => {
                        self.set_legacy(first);
                        return self.opcode_at(1, second, class);
                    }
                    REX if self.mode64() && self.max >= 3 => {
                        let third = self.byte(2);
                        let class = entry(&FRONT, third);
                        if class == PLAIN || class == ESCAPE {
                            self.set_legacy(first);
                            self.set_rex(second);
                            return self.opcode_at(2, third, class);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        self.head_general()
    }
    #[inline]
    fn set_rex(&mut self, rex: u8) {
        self.rex = 1;
        self.rexw = (rex >> 3) & 1;
        self.rexr = (rex >> 2) & 1;
        self.rexx = (rex >> 1) & 1;
        self.rexb = rex & 1;
    }
    #[inline]
    fn set_legacy(&mut self, prefix: u8) {
        match prefix {
            0x66 => {
                self.osz = 1;
                self.prefix66 = 1;
            }
            0xf2 => {
                self.ild_f2 = 1;
                self.last_f2f3 = 2;
                self.rep = 2;
            }
            _ => {
                self.ild_f3 = 1;
                self.last_f2f3 = 3;
                self.rep = 3;
            }
        }
    }
    #[inline]
    fn opcode_at(&mut self, at: usize, byte: u8, class: u8) -> usize {
        if class == PLAIN {
            self.plain_opcode(at, byte);
            return table_index(0, 0);
        }
        self.pos = at;
        self.opcode();
        table_index(0, self.map)
    }
    #[inline(never)]
    fn head_general(&mut self) -> usize {
        self.prefixes();
        if self.out_of_bytes != 0 {
            return 0;
        }
        match self.byte(self.pos) {
            0xc4 | 0xc5 | 0x8f | 0x62 => {
                self.vector();
                if self.out_of_bytes != 0 {
                    return 0;
                }
            }
            0xd5 if self.mode64() => self.rex2(),
            _ => {}
        }
        if self.vexvalid == 0 && self.rex2 == 0 && !self.failed() {
            self.opcode();
        }
        table_index(self.vexvalid, self.map)
    }
    #[inline]
    fn plain_opcode(&mut self, pos: usize, opcode: u8) {
        self.map = 0;
        self.nominal_opcode = opcode;
        self.srm = opcode & 7;
        self.pos = pos + 1;
    }
    #[cold]
    fn vector(&mut self) {
        match self.byte(self.pos) {
            0xc5 => self.vex2(),
            0xc4 => self.vex3(),
            0x8f => self.xop(),
            _ => {}
        }
        if self.out_of_bytes != 0 || self.failed() {
            return;
        }
        if self.vexvalid == 0 {
            self.evex();
            if self.out_of_bytes != 0 {
                return;
            }
        }
        if self.vexvalid != 0 {
            if self.mode64() && self.rex != 0 {
                self.fail(DecodeError::BadRexPrefix);
            } else if self.prefix66 != 0 || self.ild_f2 != 0 || self.ild_f3 != 0 {
                self.fail(DecodeError::BadLegacyPrefix);
            }
        } else if self.mode64() && self.byte(self.pos) == 0xd5 {
            self.rex2();
        }
    }
    #[inline]
    fn prefixes(&mut self) {
        let mut pos = self.pos;
        let mut rex = 0u8;
        while pos < self.max {
            let b = self.byte(pos);
            if !is_prefix(b) {
                break;
            }
            match b {
                0x66 => {
                    self.osz = 1;
                    self.prefix66 = 1;
                    rex = 0;
                }
                0x67 => {
                    self.asz = 1;
                    rex = 0;
                }
                0x2e => {
                    if !self.mode64() {
                        self.hint = 1;
                        self.ild_seg = b;
                    } else if self.hint != 2 {
                        self.hint = 1;
                    }
                    rex = 0;
                }
                0x3e => {
                    if !self.mode64() {
                        self.hint = 2;
                        self.ild_seg = b;
                    } else if !matches!(self.ild_seg, 0x64 | 0x65) {
                        self.hint = 2;
                    }
                    rex = 0;
                }
                0x26 | 0x36 => {
                    if !self.mode64() {
                        self.ild_seg = b;
                        self.hint = 0;
                    }
                    rex = 0;
                }
                0x64 | 0x65 => {
                    self.ild_seg = b;
                    self.hint = 0;
                    rex = 0;
                }
                0xf0 => {
                    self.lock = 1;
                    rex = 0;
                }
                0xf2 | 0xf3 => {
                    let kind = if b == 0xf2 { 2 } else { 3 };
                    if b == 0xf2 {
                        self.ild_f2 = 1;
                    } else {
                        self.ild_f3 = 1;
                    }
                    self.last_f2f3 = kind;
                    rex = 0;
                }
                0x40..=0x4f if self.mode64() => {
                    rex = b;
                }
                _ => break,
            }
            pos += 1;
        }
        self.pos = pos;
        if rex != 0 {
            self.rex = 1;
            self.rexw = (rex >> 3) & 1;
            self.rexr = (rex >> 2) & 1;
            self.rexx = (rex >> 1) & 1;
            self.rexb = rex & 1;
        }
        self.rep = self.last_f2f3;
        if self.ild_seg != 0 {
            self.seg_ovd = match self.ild_seg {
                0x2e => 1,
                0x3e => 2,
                0x26 => 3,
                0x64 => 4,
                0x65 => 5,
                _ => 6,
            };
        }
        if pos >= self.max {
            self.too_short();
        }
    }
    fn set_vex_prefix(&mut self, pp: u8) {
        self.vex_prefix = match pp & 3 {
            2 => 3,
            3 => 2,
            other => other,
        };
    }
    fn vex3_payload(&mut self, p1: u8, p2: u8) {
        self.rexr = !p1 >> 7 & 1;
        self.rexx = !p1 >> 6 & 1;
        self.rexb = u8::from(self.mode64()) & (!p1 >> 5 & 1);
        self.rexw = p2 >> 7;
        self.vexdest3 = p2 >> 6 & 1;
        self.vexdest210 = (p2 >> 3) & 7;
        self.vl = (p2 >> 2) & 1;
        self.set_vex_prefix(p2);
    }
    fn vex2(&mut self) {
        let mut pos = self.pos;
        if pos + 1 >= self.max {
            return self.too_short_at_end();
        }
        pos += 1;
        let payload = self.byte(pos);
        if !self.mode64() && payload >> 6 != 3 {
            return;
        }
        if pos + 1 >= self.max {
            return self.too_short_at_end();
        }
        self.rexr = !payload >> 7 & 1;
        self.vexdest3 = payload >> 6 & 1;
        self.vexdest210 = (payload >> 3) & 7;
        self.vl = (payload >> 2) & 1;
        self.set_vex_prefix(payload);
        self.map = 1;
        self.vexvalid = 1;
        self.pos = pos + 1;
        self.vector_opcode();
    }
    fn vex3(&mut self) {
        let mut pos = self.pos;
        if pos + 1 >= self.max {
            return self.too_short_at_end();
        }
        pos += 1;
        let p1 = self.byte(pos);
        if !self.mode64() && p1 >> 6 != 3 {
            return;
        }
        if pos + 2 >= self.max {
            return self.too_short_at_end();
        }
        let p2 = self.byte(pos + 1);
        self.pos = pos + 2;
        self.vex3_payload(p1, p2);
        let map = p1 & 0x1f;
        self.map = map;
        if !map_exists(1, map) {
            return self.bad_map();
        }
        self.vexvalid = 1;
        self.vector_opcode();
    }
    fn xop(&mut self) {
        let mut pos = self.pos;
        if pos + 1 >= self.max {
            return self.too_short();
        }
        if self.byte(pos + 1) & 0x38 == 0 {
            return;
        }
        pos += 1;
        if pos + 2 >= self.max {
            return self.too_short_at_end();
        }
        let p1 = self.byte(pos);
        let p2 = self.byte(pos + 1);
        self.pos = pos + 2;
        let map = p1 & 0x1f;
        self.map = map;
        if !matches!(map, 8..=10) {
            self.bad_map();
        }
        self.vex3_payload(p1, p2);
        self.vexvalid = 3;
        self.vector_opcode();
    }
    fn evex(&mut self) {
        let pos = self.pos;
        if self.byte(pos) != 0x62 {
            return;
        }
        if pos + 1 >= self.max {
            return self.too_short_at_end();
        }
        let p1 = self.byte(pos + 1);
        if !self.mode64() && p1 >> 6 != 3 {
            return;
        }
        self.vexvalid = 2;
        let map = if self.mode64() {
            self.rexb4 = p1 >> 3 & 1;
            p1 & 0x07
        } else {
            p1 & 0x0f
        };
        self.map = map;
        if map == 0 {
            self.pos = pos + 2;
            return self.bad_map();
        }
        if pos + 4 >= self.max {
            return self.too_short_at_end();
        }
        let p2 = self.byte(pos + 2);
        if self.mode64() {
            self.rexr = !p1 >> 7 & 1;
            self.rexx = !p1 >> 6 & 1;
            self.rexb = !p1 >> 5 & 1;
            self.rexr4 = !p1 >> 4 & 1;
        }
        if !map_exists(2, map) {
            self.pos = pos + 4;
            return self.bad_map();
        }
        self.rexw = p2 >> 7;
        self.vexdest3 = p2 >> 6 & 1;
        self.vexdest210 = (p2 >> 3) & 7;
        self.ubit = p2 >> 2 & 1;
        self.set_vex_prefix(p2);
        if p2 & 3 == 1 {
            self.osz = 1;
        }
        if !self.failed() {
            let p3 = self.byte(pos + 3);
            self.zeroing = p3 >> 7;
            self.llrc = (p3 >> 5) & 3;
            self.vl = self.llrc;
            self.bcrc = p3 >> 4 & 1;
            self.vexdest4 = !p3 >> 3 & 1;
            if !self.mode64() && p3 & 0x08 == 0 {
                self.fail(DecodeError::BadEvexVPrime);
            }
            self.mask = p3 & 7;
            if self.mask == 0 && self.zeroing != 0 {
                self.fail(DecodeError::BadEvexZeroingWithoutMask);
            }
            if self.mode64() {
                self.nf = p3 >> 2 & 1;
                self.nd = p3 >> 4 & 1;
                if map == 4 {
                    self.scc = p3 & 0x0f;
                }
            }
        }
        self.pos = pos + 4;
        self.vector_opcode();
    }
    #[inline]
    fn late_evex(&mut self) {
        if self.mod_ != 3 && self.mode64() {
            self.rexx4 = self.ubit ^ 1;
            self.ubit = 1;
        }
    }
    #[cold]
    fn rex2(&mut self) {
        let pos = self.pos;
        if self.byte(pos) != 0xd5 {
            return;
        }
        if self.rex != 0 {
            self.fail(DecodeError::BadRexPrefix);
        }
        if pos + 1 >= self.max {
            return self.too_short_at_end();
        }
        let payload = self.byte(pos + 1);
        self.rex2 = 1;
        self.map = payload >> 7;
        self.rexr4 = payload >> 6 & 1;
        self.rexx4 = payload >> 5 & 1;
        self.rexb4 = payload >> 4 & 1;
        self.rexw = payload >> 3 & 1;
        self.rexr = payload >> 2 & 1;
        self.rexx = payload >> 1 & 1;
        self.rexb = payload & 1;
        if pos + 2 >= self.max {
            return self.too_short_at_end();
        }
        let opcode = self.byte(pos + 2);
        self.nominal_opcode = opcode;
        self.srm = opcode & 7;
        self.pos = pos + 3;
    }
    fn vector_opcode(&mut self) {
        self.nominal_opcode = self.byte(self.pos);
        self.pos += 1;
    }
    #[inline]
    fn opcode(&mut self) {
        let mut pos = self.pos;
        let b = self.byte(pos);
        if b != 0x0f {
            self.map = 0;
            self.nominal_opcode = b;
            self.srm = b & 7;
            self.pos = pos + 1;
            return;
        }
        pos += 1;
        if pos >= self.max {
            self.pos = pos - 1;
            return self.too_short();
        }
        let b = self.byte(pos);
        for legacy in &LEGACY_ESCAPES {
            match legacy.second {
                None => {
                    self.nominal_opcode = b;
                    self.map = legacy.map;
                    self.srm = b & 7;
                    self.pos = pos + 1;
                    return;
                }
                Some(second) if second == b => {
                    self.map = legacy.map;
                    self.pos = pos + 1;
                    if legacy.trailing_opcode {
                        self.amd3dnow = 1;
                    } else if pos + 1 < self.max {
                        let opcode = self.byte(pos + 1);
                        self.nominal_opcode = opcode;
                        self.srm = opcode & 7;
                        self.pos = pos + 2;
                    } else {
                        self.too_short();
                    }
                    return;
                }
                Some(_) => {}
            }
        }
        self.bad_map();
    }
    #[inline]
    fn modrm<const MODE64: bool, const LEGACY: bool>(&mut self, buf: &[u8; 32], kind: u16) {
        if kind == MODRM_NONE {
            return;
        }
        let ignore_mod = kind == MODRM_IGNORE_MOD;
        let pos = self.pos;
        if pos >= self.max {
            return self.too_short();
        }
        let b = byte_at(buf, pos);
        self.pos = pos + 1;
        let mod_ = b >> 6;
        self.mod_ = mod_;
        self.reg = (b >> 3) & 7;
        self.rm = b & 7;
        if !LEGACY && self.llrc == 3 && (mod_ != 3 || self.bcrc == 0) && self.vexvalid == 2 {
            self.fail(DecodeError::BadEvexLength);
        }
        if ignore_mod {
            return;
        }
        let addr16 = !MODE64 && (self.mode == 0) != (self.asz != 0) && self.mode != 2;
        let layout = if addr16 {
            entry(&MODRM16, b)
        } else {
            entry(&MODRM32, b)
        };
        self.disp_width = layout & 0x7f;
        self.has_sib = layout >> 7;
    }
    #[inline]
    fn sib(&mut self, buf: &[u8; 32]) {
        if self.has_sib == 0 {
            return;
        }
        let pos = self.pos;
        if pos >= self.max {
            return self.too_short();
        }
        let b = byte_at(buf, pos);
        self.sibscale = b >> 6;
        self.sibindex = (b >> 3) & 7;
        self.sibbase = b & 7;
        self.pos = pos + 1;
        if b & 7 == 5 && self.mod_ == 0 {
            self.disp_width = 32;
        }
    }
    #[inline]
    fn width<const MODE64: bool, const POINTS: usize>(
        &self,
        table: &[[u8; POINTS]],
        rule: u16,
    ) -> u8 {
        let point = (self.size_point_in::<MODE64>() * 8 + usize::from(self.reg)) * 2
            + usize::from(self.rex2);
        table
            .get(usize::from(rule))
            .and_then(|widths| widths.get(point))
            .copied()
            .unwrap_or(WIDTH_UNSET)
    }
    #[inline]
    fn displacement<const MODE64: bool>(&mut self, buf: &[u8; 32], rule: u16) {
        if rule != 0 {
            let bits = self.width::<MODE64, _>(&DISP_WIDTHS, rule);
            if bits != WIDTH_UNSET {
                self.disp_width = bits;
            }
        }
        let bytes = usize::from(self.disp_width / 8);
        if bytes == 0 {
            return;
        }
        let pos = self.pos;
        if pos + bytes > self.max {
            return self.too_short();
        }
        self.disp = read_signed(read_at(buf, pos), bytes);
        self.pos = pos + bytes;
    }
    #[inline]
    fn immediate<const MODE64: bool, const LEGACY: bool>(&mut self, buf: &[u8; 32], rule: u16) {
        if (LEGACY || self.imm_width == 0) && rule != 0 {
            match self.width::<MODE64, _>(&IMM_WIDTHS, rule) {
                WIDTH_ENTER => {
                    self.imm_width = 16;
                    self.imm1_bytes = 1;
                }
                WIDTH_MAP1_OP78 => {
                    if self.vexvalid == 0 && (self.osz != 0 || self.ild_f2 != 0) {
                        self.imm_width = 8;
                        self.imm1_bytes = 1;
                    }
                }
                WIDTH_UNSET => {}
                bits => self.imm_width = bits,
            }
        }
        let mut pos = self.pos;
        if !LEGACY && self.amd3dnow != 0 {
            if pos >= self.max {
                return self.too_short();
            }
            self.nominal_opcode = byte_at(buf, pos);
            self.pos = pos + 1;
            return;
        }
        let bytes = usize::from(self.imm_width / 8);
        if bytes == 0 {
            return;
        }
        if pos + bytes > self.max {
            return self.too_short();
        }
        let value = read_at(buf, pos);
        self.uimm0 = if bytes >= 8 {
            value
        } else {
            value & ((1 << (8 * bytes)) - 1)
        };
        if bytes == 1 {
            self.esrc = byte_at(buf, pos) >> 4;
        }
        pos += bytes;
        self.pos = pos;
        if self.imm1_bytes != 0 {
            if pos + usize::from(self.imm1_bytes) > self.max {
                return self.too_short();
            }
            self.uimm1 = byte_at(buf, pos);
            self.pos = pos + 1;
        }
    }
}
#[inline]
fn byte_at(buf: &[u8; 32], at: usize) -> u8 {
    buf.get(at & 15).copied().unwrap_or(0)
}
#[inline]
fn read_at(buf: &[u8; 32], at: usize) -> u64 {
    let at = at & 15;
    buf.get(at..at + 8)
        .and_then(|b| b.first_chunk::<8>())
        .map_or(0, |b| u64::from_le_bytes(*b))
}
#[inline]
fn read_signed(value: u64, bytes: usize) -> i64 {
    let shift = 64 - 8 * u32::try_from(bytes.min(8)).unwrap_or(8);
    (value << shift).cast_signed() >> shift
}
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "a u8 always indexes a 256-entry table"
)]
pub fn entry<T: Copy>(table: &[T; 256], opcode: u8) -> T {
    table[usize::from(opcode)]
}
const PREFIXES: [bool; 256] = prefix_table();
#[expect(
    clippy::indexing_slicing,
    reason = "index below 256 by the loop condition"
)]
const fn prefix_table() -> [bool; 256] {
    let mut table = [false; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = matches!(byte, 0x26 | 0x2e | 0x36 | 0x3e | 0x40..=0x4f | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3);
        byte += 1;
    }
    table
}
#[inline]
fn is_prefix(byte: u8) -> bool {
    entry(&PREFIXES, byte)
}
#[cold]
#[inline(never)]
fn copy_short(buf: &mut [u8; 32], bytes: &[u8]) {
    for (dest, &byte) in buf.iter_mut().zip(bytes) {
        *dest = byte;
    }
}
const SLOW: u8 = 0;
pub const PLAIN: u8 = 1;
pub const REX: u8 = 2;
pub const ESCAPE: u8 = 3;
pub const LEGACY: u8 = 4;
#[expect(
    clippy::indexing_slicing,
    reason = "the loop stays below the table's 256 entries"
)]
pub const FRONT: [u8; 256] = {
    let mut table = [PLAIN; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = match byte {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x67 | 0xf0 | 0xc4 | 0xc5 | 0x8f | 0x62
            | 0xd5 => SLOW,
            0x66 | 0xf2 | 0xf3 => LEGACY,
            0x40..=0x4f => REX,
            0x0f => ESCAPE,
            _ => PLAIN,
        };
        byte += 1;
    }
    table
};
const MODRM16: [u8; 256] = modrm_layout(false);
const MODRM32: [u8; 256] = modrm_layout(true);
#[expect(
    clippy::indexing_slicing,
    reason = "index below 256 by the loop condition"
)]
const fn modrm_layout(wide: bool) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut byte = 0;
    while byte < 256 {
        let (mod_, rm) = (byte >> 6, byte & 7);
        table[byte] = match (wide, mod_, rm) {
            (_, 1, _) => 8,
            (false, 0, 6) | (false, 2, _) => 16,
            (true, 0, 5) | (true, 2, _) => 32,
            _ => 0,
        };
        if wide && mod_ != 3 && rm == 4 {
            table[byte] |= 0x80;
        }
        byte += 1;
    }
    table
}
