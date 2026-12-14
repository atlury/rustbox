//! Decoded A64 [`Instruction`].
use crate::mnemonic::Mnemonic;
use crate::operand::Operand;
use crate::{INSN_LEN, MAX_OPERANDS};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Instruction {
    pub(crate) word: u32,
    pub(crate) ip: u64,
    pub(crate) mnemonic: Mnemonic,
    pub(crate) op_count: u8,
    pub(crate) operands: [Operand; MAX_OPERANDS],
}

impl Instruction {
    #[inline]
    pub const fn mnemonic(&self) -> Mnemonic { self.mnemonic }
    #[inline]
    pub const fn op_count(&self) -> usize { self.op_count as usize }
    #[inline]
    pub fn op(&self, n: usize) -> Operand {
        if n < self.op_count as usize { self.operands[n] } else { Operand::None }
    }
    #[inline]
    pub const fn len(&self) -> usize { INSN_LEN }
    #[inline]
    pub const fn is_empty(&self) -> bool { false }
    #[inline]
    pub const fn ip(&self) -> u64 { self.ip }
    #[inline]
    pub const fn word(&self) -> u32 { self.word }
    #[inline]
    pub fn is_invalid(&self) -> bool { matches!(self.mnemonic, Mnemonic::Invalid) }

    #[inline]
    pub(crate) fn reset_invalid(&mut self, word: u32, ip: u64) {
        self.word = word;
        self.ip = ip;
        self.mnemonic = Mnemonic::Invalid;
        self.op_count = 0;
    }
    #[inline]
    pub(crate) fn set(&mut self, mnemonic: Mnemonic) {
        self.mnemonic = mnemonic;
        self.op_count = 0;
    }
    #[inline]
    pub(crate) fn set_alias(&mut self, mnemonic: Mnemonic) {
        self.mnemonic = mnemonic;
    }
    #[inline]
    pub(crate) fn push_operand(&mut self, op: Operand) {
        let i = self.op_count as usize;
        if i < MAX_OPERANDS {
            self.operands[i] = op;
            self.op_count = (i + 1) as u8;
        }
    }
}

impl Default for Instruction {
    #[inline]
    fn default() -> Self {
        Instruction {
            word: 0,
            ip: 0,
            mnemonic: Mnemonic::Invalid,
            op_count: 0,
            operands: [Operand::None; MAX_OPERANDS],
        }
    }
}
