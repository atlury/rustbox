// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acl_xattr;
pub mod ar;
pub mod archive_net_awk;
pub mod argmatch;
pub mod base32;
pub mod base64;
pub mod basenc_codec;
pub mod blkid_probe;
pub mod blkid_superblocks;
pub mod byte_io;
pub mod bzip2;
pub mod compress_streams;
pub mod dev_text_tools;
pub mod diag;
pub mod digest;
pub mod disklabel;
pub mod dns;
pub mod e2fs_magic;
pub mod echo;
pub mod elf;
pub mod expand_tabs;
pub mod expr_eval;
pub mod extfloat80;
pub mod factor;
pub mod fnmatch_glob;
pub mod getopt;
pub mod hostid;
pub mod http_client;
pub mod inet_iproute;
pub mod lexer_parser_gen;
pub mod limits;
pub mod locale;
pub mod mcel;
pub mod mode;
pub mod numfmt_scale;
pub mod passwd;
pub mod path;
pub mod posixtm;
pub mod procps_shadow;
pub mod tz_datetime;
pub mod quote;
pub mod randint;
pub mod regex_bre;
pub mod relpath;
pub mod sandbox;
pub mod scols_filter;
pub mod signal;
pub mod size;
pub mod sleep;
pub mod sum;
pub mod text_diff;
pub mod tls13;
pub mod tsort;
pub mod util_linux;
pub mod utmp;
pub mod wc_core;
pub mod yes;
pub mod zlib_cramfs;

/// Stably order indices into external records, sharing the sort across key types.
pub fn sort_indices_by_key<K: Ord>(indices: &mut [usize], key: impl Fn(usize) -> K) {
    sort_indices_by(indices, &mut |a, b| key(*a).cmp(&key(*b)));
}

/// Sort borrowed records indirectly using the same stable index sorter.
pub fn sort_indices_by(indices: &mut [usize], compare: &mut dyn FnMut(&usize, &usize) -> core::cmp::Ordering) {
    indices.sort_by(compare);
}

/// Stable-sort indices, then move each record along its permutation cycle.
pub fn sort_records_by<T>(records: &mut [T], mut compare: impl FnMut(&T, &T) -> core::cmp::Ordering) {
    if records.len() < 2 {
        return;
    }
    let mut source: alloc::vec::Vec<usize> = (0..records.len()).collect();
    sort_indices_by(&mut source, &mut |&a, &b| compare(&records[a], &records[b]));
    for start in 0..source.len() {
        let mut slot = start;
        loop {
            let next = core::mem::replace(&mut source[slot], slot);
            if next == start {
                break;
            }
            records.swap(slot, next);
            slot = next;
        }
    }
}
