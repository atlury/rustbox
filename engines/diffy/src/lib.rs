//! Trimmed byte-slice profile of diffy 0.5.2.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

extern crate alloc;

mod apply;
mod diff;
mod patch;
mod range;
mod utils;

pub use apply::{ApplyError, apply_bytes};
pub use diff::{DiffOptions, create_patch_bytes};
pub use patch::{Hunk, HunkRange, Line, ParsePatchError, Patch};

/// Format byte paths for diff headers and the corresponding patch parser.
pub fn quote_path(name: &[u8]) -> alloc::borrow::Cow<'_, [u8]> {
    use alloc::{borrow::Cow, string::String};
    use core::fmt::Write;
    if !name
        .iter()
        .any(|&b| !b.is_ascii_graphic() || utils::byte_needs_quoting(b))
    {
        return Cow::Borrowed(name);
    }
    let mut out = String::from("\"");
    for &b in name {
        if b.is_ascii() {
            utils::fmt_escaped_byte(&mut out, b).unwrap();
        } else {
            write!(out, "\\{b:03o}").unwrap();
        }
    }
    out.push('"');
    Cow::Owned(out.into_bytes())
}
