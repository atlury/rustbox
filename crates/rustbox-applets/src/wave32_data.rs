// SPDX-License-Identifier: GPL-3.0-or-later
// Each generator template uses an independent bzip2 stream with 100 kB blocks.

use alloc::vec::Vec;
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
}

macro_rules! template {
    ($($path:literal),+) => {
        Template {
            compressed: include_bytes!(concat!(env!("OUT_DIR"), "/", $($path),+, ".bz2")),
            length: include_bytes!(concat!("../assets/", $($path),+)).len(),
        }
    };
}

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
