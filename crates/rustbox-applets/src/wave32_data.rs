// SPDX-License-Identifier: GPL-3.0-or-later
// Each embedded text uses an independent bzip2 stream with 100 kB blocks.

use alloc::vec::Vec;
use crate::common::{emit_stderr, write_stdout_checked};
use rustbox_core::diag::format_error;
use rustbox_sys::Sys;
use rustbox_core::{bzip2::bzip2_decompress_to_limit, limits::ResourceBudget};

#[derive(Debug)]
pub struct Template {
    compressed: &'static [u8],
    length: usize,
}

impl Template {
    pub fn read(&self) -> Result<Vec<u8>, i32> {
        let bytes = bzip2_decompress_to_limit(
            self.compressed, &mut ResourceBudget::archive_default(), self.length,
        ).map_err(|_| 5)?;
        if bytes.len() != self.length {
            return Err(5);
        }
        Ok(bytes)
    }

    /// Writes a help page, replacing its initial usage label for applets that print argv[0].
    pub fn write_help(&self, sys: &mut dyn Sys, prog: &[u8], usage_prefix: Option<&[u8]>) -> Result<(), i32> {
        let text = self.read().map_err(|errno| {
            emit_stderr(sys, &format_error(prog, Some(errno), b"cannot read help text"));
            1
        })?;
        if let Some(body) = usage_prefix.and_then(|prefix| text.strip_prefix(prefix)) {
            let rendered = [b"Usage: ", prog, body].concat();
            write_stdout_checked(sys, prog, &rendered, 1)
        } else {
            write_stdout_checked(sys, prog, &text, 1)
        }
    }
}

macro_rules! template {
    ($($path:literal),+) => {
        Template {
            compressed: include_bytes!(concat!(env!("OUT_DIR"), "/", $($path),+, ".bz2")),
            length: include_bytes!(concat!("../assets/", $($path),+)).len(),
        }
    };
}

#[cfg(feature = "fam-storage")]
pub static FDISK_HELP: Template = template!("help/fdisk.txt");
#[cfg(feature = "fam-storage")]
pub static SFDISK_HELP: Template = template!("help/sfdisk.txt");
#[cfg(feature = "fam-storage")]
pub static FINDMNT_HELP: Template = template!("help/findmnt.txt");
#[cfg(feature = "fam-storage")]
pub static FINDMNT_COLUMNS: Template = template!("help/findmnt-columns.txt");
pub static FIND_HELP: Template = template!("help/find.txt");
pub static XARGS_HELP: Template = template!("help/xargs.txt");
pub static M4_HELP: Template = template!("help/m4.txt");
pub static FLEX_SKEL: Template = template!("flex_skel.txt");

macro_rules! bison_templates {
    ($($name:literal),+ $(,)?) => {
        &[$(($name.as_bytes(), template!("bison/", $name))),+]
    };
}

pub static BISON_DATADIR_FILES: &[(&[u8], Template)] = bison_templates![
    "m4sugar/foreach.m4",
    "m4sugar/m4sugar.m4",
    "skeletons/bison.m4",
    "skeletons/c++-skel.m4",
    "skeletons/c++.m4",
    "skeletons/c-like.m4",
    "skeletons/c-skel.m4",
    "skeletons/c.m4",
    "skeletons/glr.c",
    "skeletons/glr.cc",
    "skeletons/glr2.cc",
    "skeletons/lalr1.cc",
    "skeletons/location.cc",
    "skeletons/stack.hh",
    "skeletons/traceon.m4",
    "skeletons/variant.hh",
    "skeletons/yacc.c",
];
