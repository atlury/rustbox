//! Compact x86 and x86-64 instruction decoder and Intel-syntax formatter.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

mod decode;
mod decoder;
mod error;
mod generated;
mod ild;

pub use decode::format::Intel;
pub use decode::operand::{ElementBase, Visibility};
pub use decode::{Instruction, decode};
pub use decoder::Decoder;
pub use error::{DecodeError, Mode};
pub use generated::operand::{ElementType, OperandName, OperandWidth};
pub use generated::register::{Register, RegisterClass};
pub use ild::{MAX_LENGTH, decode_length};
