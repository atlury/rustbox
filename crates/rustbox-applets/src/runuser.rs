// SPDX-License-Identifier: GPL-3.0-or-later

use rustbox_sys::Sys;

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    crate::su::run_common(program_name, args, true, sys)
}
