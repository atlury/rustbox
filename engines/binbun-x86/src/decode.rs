//! Table-driven x86/x86-64 instruction decoding over XED state tables.

pub mod format;
pub mod operand;

use crate::generated::form::{INSTRUCTIONS, INTEL_TEXT};
use crate::generated::state::{Fields, State};
use crate::generated::{dynamic, identify};
use crate::{DecodeError, Mode, Register, RegisterClass};

pub const FLAG_NO_SRC_DEST_MATCH: u32 = 1 << 0;
pub const FLAG_NO_REG_MATCH: u32 = 1 << 1;
pub const FLAG_GATHER: u32 = 1 << 2;
pub const FLAG_NO_RIP_REL: u32 = 1 << 3;
pub const FLAG_LOCKED: u32 = 1 << 4;
pub const FLAG_MASKOP_EVEX: u32 = 1 << 5;
pub const FLAG_PROTECTED_MODE: u32 = 1 << 6;
pub const FLAG_EXT_AVX2GATHER: u32 = 1 << 7;
pub const FLAG_ISA_SEP_OR_SMX: u32 = 1 << 8;
pub const FLAG_DEFAULT_FLAGS: u32 = 1 << 9;
pub const FLAG_ATOMIC: u32 = 1 << 10;
pub const FLAG_MPX_PREFIX_ABLE: u32 = 1 << 11;
pub const FLAG_HLE_ACQ_ABLE: u32 = 1 << 12;
pub const FLAG_HLE_REL_ABLE: u32 = 1 << 13;
pub const FLAG_REP: u32 = 1 << 14;
pub const FLAG_APX_NF: u32 = 1 << 15;
pub const FLAG_INDEX_REG_IS_POINTER: u32 = 1 << 16;
pub const FLAG_BYTEOP: u32 = 1 << 17;
pub const FLAG_MNEMONIC_MOV: u32 = 1 << 18;
pub const FLAG_MNEMONIC_XBEGIN: u32 = 1 << 19;
pub const FLAG_CATEGORY_STRINGOP: u32 = 1 << 20;
pub const FLAG_ISA_AMX: u32 = 1 << 21;

const FINALIZED: u32 =
    FLAG_NO_SRC_DEST_MATCH | FLAG_NO_REG_MATCH | FLAG_GATHER | FLAG_NO_RIP_REL;

/// Pointer-free six-byte instruction descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstructionInfo {
    pub flags: u8,
    pub operands: u16,
    pub intel_off: u16,
    pub lengths: u8,
}

const _: () = assert!(core::mem::size_of::<InstructionInfo>() == 6);

impl InstructionInfo {
    pub const fn operand_count(&self) -> u8 {
        self.lengths / 18
    }

    #[inline]
    pub fn intel(self) -> &'static str {
        let start = usize::from(self.intel_off);
        let end = start + usize::from(self.lengths % 18);
        INTEL_TEXT.get(start..end).unwrap_or("")
    }

    #[inline]
    pub const fn has(self, flag: u32) -> bool {
        (crate::generated::form::FLAGS[self.flags as usize] & flag) != 0
    }
}

/// A decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    number: u16,
    fields: Fields,
}

impl Instruction {
    pub const fn len(&self) -> usize {
        self.fields.pos
    }

    pub const fn is_empty(&self) -> bool {
        false
    }

    #[inline]
    pub(crate) fn info(&self) -> &'static InstructionInfo {
        &INSTRUCTIONS[usize::from(self.number) - 1]
    }
}

fn generic(s: &mut State) -> u16 {
    let entry = s.opcode_entry();
    s.tail(entry);
    if s.error != 0 {
        return 0;
    }
    dynamic::part1(s);
    if s.error != 0 {
        return 0;
    }
    let number = identify::identify(s);
    if number == 0 {
        return 0;
    }
    dynamic::pattern(s, number);
    if s.error != 0 {
        return 0;
    }
    dynamic::operands(s, number);
    number
}

pub fn decode(bytes: &[u8], mode: Mode) -> Result<Instruction, DecodeError> {
    let mut state = State::default();
    state.load(bytes, mode);
    state.head();
    let number = if state.out_of_bytes == 0 {
        generic(&mut state)
    } else {
        0
    };
    if let Some(error) = DecodeError::from_code(state.error) {
        return Err(error);
    }
    let info = usize::from(number)
        .checked_sub(1)
        .and_then(|index| INSTRUCTIONS.get(index))
        .ok_or(DecodeError::Invalid)?;
    if let Some(error) = finalize(&state, info) {
        return Err(error);
    }
    Ok(Instruction {
        number,
        fields: state.fields,
    })
}

#[inline]
fn needs_finalize(s: &Fields, info: &InstructionInfo) -> bool {
    s.lock != 0 || s.realmode != 0 || info.has(FINALIZED)
}

fn finalize(s: &Fields, info: &InstructionInfo) -> Option<DecodeError> {
    if !needs_finalize(s, info) {
        return None;
    }
    if s.lock != 0 && !info.has(FLAG_LOCKED) {
        return Some(DecodeError::BadLockPrefix);
    }
    let mut error = None;
    let second = if info.has(FLAG_MASKOP_EVEX) {
        s.reg3
    } else {
        s.reg1
    };
    if info.has(FLAG_NO_SRC_DEST_MATCH) && (s.reg0 == second || s.reg0 == s.reg2) {
        error = Some(DecodeError::BadRegisterMatch);
    }
    if info.has(FLAG_NO_REG_MATCH) && (s.reg0 == second || second == s.reg2 || s.reg0 == s.reg2) {
        error = Some(DecodeError::BadRegisterMatch);
    }
    if info.has(FLAG_GATHER) {
        let id = vector_number;
        if info.has(FLAG_EXT_AVX2GATHER) {
            let (index, dest, mask) = (id(s.index), id(s.reg0), id(s.reg1));
            if index == mask || index == dest || mask == dest {
                error = Some(DecodeError::GatherRegisters);
            }
        } else if info.has(FLAG_MASKOP_EVEX) && id(s.index) == id(s.reg0) {
            error = Some(DecodeError::GatherRegisters);
        }
    }
    if info.has(FLAG_NO_RIP_REL) && s.rm == 5 && s.mod_ == 0 && s.mode == 2 {
        error = Some(DecodeError::Invalid);
    }
    if s.realmode != 0
        && (s.vexvalid != 0 || info.has(FLAG_PROTECTED_MODE))
        && !info.has(FLAG_ISA_SEP_OR_SMX)
    {
        error = Some(DecodeError::InvalidMode);
    }
    error
}

fn vector_number(raw: u16) -> u16 {
    let first = match Register::from_raw(raw).map(Register::class) {
        Some(RegisterClass::Zmm) => Register::ZMM0,
        Some(RegisterClass::Ymm) => Register::YMM0,
        _ => Register::XMM0,
    };
    raw.wrapping_sub(first as u16)
}
