//! GNU sed byte regular expressions in the C locale, from sedes-sed 0.3.0.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod nfa;
pub mod parse;

mod bytes;
mod dfa;
pub mod regex;
pub mod runs;
pub mod script;
