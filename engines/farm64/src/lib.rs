#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case, clippy::result_unit_err)]

mod decode;
pub mod decoder;
pub mod enums;
pub mod format;
pub mod instruction;
pub mod mnemonic;
pub mod operand;
pub mod register;
pub mod sysop;
pub mod sysreg;
mod tables;

pub use crate::decoder::{Decoder, DecoderOptions};
pub use crate::format::{Formatter, GnuFormatter};
pub use crate::instruction::Instruction;
pub use crate::mnemonic::Mnemonic;
pub use crate::operand::Operand;
pub use crate::register::Register;
pub use crate::sysreg::SystemReg;

pub const MAX_OPERANDS: usize = 5;
pub const INSN_LEN: usize = 4;
const _: [(); 0 - !(core::mem::size_of::<Operand>() <= 16) as usize] = [];
const _: [(); 0 - !(core::mem::size_of::<Instruction>() <= 112) as usize] = [];
