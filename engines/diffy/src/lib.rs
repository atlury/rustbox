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
