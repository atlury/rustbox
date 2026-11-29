// SPDX-License-Identifier: GPL-3.0-or-later

use rustbox_sys::Sys;

use crate::base64::{BaseVariant, run_base_variant};

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_base_variant(BaseVariant::Base32, program_name, args, sys)
}
