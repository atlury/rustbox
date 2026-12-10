//! AWK syntax for Kbuild programs, adapted from awk 0.1.2.
#![no_std]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

pub mod ast;
mod lexer;
mod parser;
pub use parser::parse_full;
