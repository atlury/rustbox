// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::{string::String, vec::Vec};
use rustbox_sys::Sys;

use crate::common::emit_out;

#[derive(Clone, Copy)]
pub(crate) enum StorageHelp {
    Fdisk,
    Sfdisk,
    Findmnt,
    FindmntColumns,
}

impl StorageHelp {
    pub(crate) fn write(self, sys: &mut dyn Sys, prog: &[u8]) -> i32 {
        #[cfg(feature = "fam-kernel-build")]
        let page = {
            use crate::wave32_data::{FDISK_HELP, FINDMNT_COLUMNS, FINDMNT_HELP, SFDISK_HELP};
            let packed = match self {
                Self::Fdisk => &FDISK_HELP,
                Self::Sfdisk => &SFDISK_HELP,
                Self::Findmnt => &FINDMNT_HELP,
                Self::FindmntColumns => &FINDMNT_COLUMNS,
            };
            match packed.read() {
                Ok(page) => page,
                Err(errno) => {
                    let msg = rustbox_core::util_linux::format_ul_warn(
                        prog,
                        b"cannot read help text",
                        errno,
                    );
                    crate::common::emit_stderr(sys, &msg);
                    return 1;
                }
            }
        };
        #[cfg(not(feature = "fam-kernel-build"))]
        let page: &[u8] = match self {
            Self::Fdisk => include_bytes!("../assets/help/fdisk.txt"),
            Self::Sfdisk => include_bytes!("../assets/help/sfdisk.txt"),
            Self::Findmnt => include_bytes!("../assets/help/findmnt.txt"),
            Self::FindmntColumns => include_bytes!("../assets/help/findmnt-columns.txt"),
        };
        let name: &[u8] = match self {
            Self::Fdisk => b"fdisk",
            Self::Sfdisk => b"sfdisk",
            Self::Findmnt => b"findmnt",
            Self::FindmntColumns => return emit_out(sys, prog, &page),
        };
        if prog == name {
            return emit_out(sys, prog, &page);
        }
        let lossy;
        let display = match self {
            Self::Fdisk | Self::Sfdisk => {
                lossy = String::from_utf8_lossy(prog);
                lossy.as_bytes()
            }
            _ => prog,
        };
        let mut out = Vec::new();
        for line in page.split_inclusive(|&b| b == b'\n') {
            if let Some(args) = line
                .strip_prefix(b" ")
                .and_then(|s| s.strip_prefix(name))
                .filter(|s| s.starts_with(b" "))
            {
                out.push(b' ');
                out.extend_from_slice(display);
                out.extend_from_slice(args);
            } else {
                out.extend_from_slice(line);
            }
        }
        emit_out(sys, prog, &out)
    }
}
