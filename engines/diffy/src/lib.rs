//! Single-file text profile of diffy 0.5.2.
#![no_std]
#![forbid(unsafe_code)]
#![warn(clippy::std_instead_of_core)]
#![warn(clippy::std_instead_of_alloc)]
#![warn(clippy::alloc_instead_of_core)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod apply;
mod diff;
mod merge;
mod patch;
mod range;
mod utils;

pub use apply::ApplyError;
pub use apply::apply;
pub use apply::apply_bytes;
pub use diff::DiffOptions;
pub use diff::create_patch;
pub use diff::create_patch_bytes;
pub use merge::ConflictStyle;
pub use merge::IncompleteHunkStyle;
pub use merge::MergeOptions;
pub use merge::merge;
pub use merge::merge_bytes;
pub use patch::Hunk;
pub use patch::HunkRange;
pub use patch::Line;
pub use patch::ParsePatchError;
pub use patch::Patch;
pub use patch::PatchFormatter;

/// Format byte paths for diff headers and the corresponding patch parser.
pub fn quote_path(name: &[u8]) -> alloc::borrow::Cow<'_, [u8]> {
    use alloc::{borrow::Cow, string::String};
    use core::fmt::Write;
    if !name.iter().any(|&b| !b.is_ascii_graphic() || utils::byte_needs_quoting(b)) {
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
