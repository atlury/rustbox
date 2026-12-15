//! Unified RustBox regular expression, sed script, and Hopcroft scanner DFA engine.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

extern crate alloc;

pub use rustbox_primitive_core::fxhash::{FxMap, FxSet};

pub mod bytes;
pub mod compat;
mod dfa;
pub mod nfa;
pub mod parse;
pub mod regex;
pub mod runs;
pub mod scanner;
pub mod script;
