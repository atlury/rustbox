// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
};
use rustbox_sys::Sys;

use crate::cksum::run_checksum_applet;

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Print or check BLAKE2b (512-bit) checksums.\n",
            "Legacy interface to the cksum(1) utility.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --binary\n",
            "         read in binary mode\n",
            "  -c, --check\n",
            "         read checksums from the FILEs and check them\n",
            "  -l, --length=BITS\n",
            "         digest length in bits; must not exceed the max size\n",
            "         and must be a multiple of 8 for blake2b;\n",
            "         must be 224, 256, 384, or 512 for sha2 or sha3\n",
            "      --tag\n",
            "         create a BSD-style checksum\n",
            "  -t, --text\n",
            "         read in text mode (default)\n",
            "  -z, --zero\n",
            "         end each output line with NUL, not newline,\n",
            "         and disable file name escaping\n\n",
            "The following five options are useful only when verifying checksums:\n",
            "      --ignore-missing\n",
            "         don't fail or report status for missing files\n",
            "      --quiet\n",
            "         don't print OK for each successfully verified file\n",
            "      --status\n",
            "         don't output anything, status code shows success\n",
            "      --strict\n",
            "         exit non-zero for improperly formatted checksum lines\n",
            "  -w, --warn\n",
            "         warn about improperly formatted checksum lines\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nThe sums are computed as described in RFC 7693.\n",
            "When checking, the input should be a former output of this program.\n",
            "The default mode is to print a line with: checksum, a space,\n",
            "a character indicating input mode ('*' for binary, ' ' for text\n",
            "or where binary is insignificant), and name for each FILE.\n\n",
            "There is no difference between binary mode and text mode on GNU systems.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "b2sum");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_checksum_applet(false, program_name, args, Some(help_text(program_name)), None, sys)
}
