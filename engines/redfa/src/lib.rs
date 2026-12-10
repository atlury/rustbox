#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub use crate::dfa::{Dfa, State};
pub use crate::regex::Regex;
pub mod derivatives;
pub mod dfa;
pub mod regex;
#[cfg(test)]
mod tests;
