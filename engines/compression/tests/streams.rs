// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::vec::Vec;
use rustbox_compression::{DeflatePool, Format::*, Options, decode, encode};
use rustbox_primitive_core::archive::{copy, exact};

#[test]
fn failure_boundaries() {
    let data: Vec<_> = (0..=250).cycle().take(32769).collect();
    for fmt in [Plain, Deflate, Gzip, Xz, Bzip2, Zstd, Lz4, Legacy] {
        let opt = Options::default();
        let run = |width, reject, bytes: &mut Vec<u8>| {
            let mut calls = 0;
            let result = encode(
                fmt,
                &opt,
                &mut |b| {
                    calls += 1;
                    if calls == reject {
                        return Err("sink".into());
                    }
                    bytes.extend_from_slice(b);
                    Ok(())
                },
                &mut |send| data.chunks(width).try_for_each(send),
            );
            (calls, result)
        };
        let mut reference = Vec::new();
        let (writes, result) = run(16383, 0, &mut reference);
        result.unwrap();
        assert!(writes > 0);
        for stop in 1..=writes {
            let mut sent = Vec::new();
            assert_eq!(
                run(16383, stop, &mut sent),
                (stop, Err("sink".into())),
                "{fmt:?}"
            );
            assert!(reference.starts_with(&sent) && sent.len() < reference.len());
        }
        if matches!(fmt, Gzip | Legacy) {
            let mut whole = Vec::new();
            run(data.len(), 0, &mut whole).1.unwrap();
            assert_eq!(whole, reference);
        }
        // The visitor returns early. Compressed formats must still validate the tail.
        let mut remaining = reference.as_slice();
        let result = decode(
            Some(fmt),
            &opt,
            &mut |buf| {
                if remaining.is_empty() {
                    return Err("source".into());
                }
                let k = remaining.len().min(buf.len()).min(7);
                buf[..k].copy_from_slice(&remaining[..k]);
                remaining = &remaining[k..];
                Ok(k)
            },
            &mut |read| {
                let mut first = [0; 3];
                exact(read, &mut first)?;
                assert_eq!(first, [0, 1, 2]);
                Ok(())
            },
        );
        assert_eq!(
            result,
            if fmt == Plain {
                Ok(())
            } else {
                Err("source".into())
            },
            "{fmt:?}"
        );
    }
}

#[test]
fn reuse_after_error() {
    let mut pool = DeflatePool::default();
    for data in [b"one".as_slice(), &[2; 32769], b"three"] {
        assert_eq!(
            pool.encode(&mut |_| Err("stop".into()), &mut |send| send(data)),
            Err("stop".into())
        );
        let mut packed = Vec::new();
        pool.encode(
            &mut |b| {
                packed.extend_from_slice(b);
                Ok(())
            },
            &mut |send| send(data),
        )
        .unwrap();
        assert!(
            pool.decode_slice(&packed[..packed.len() - 1], &mut |_| Ok(()))
                .is_err()
        );
        packed.push(0);
        assert!(pool.decode_slice(&packed, &mut |_| Ok(())).is_err());
        packed.pop();
        let mut actual = Vec::new();
        pool.decode_slice(&packed, &mut |read| {
            copy(
                read,
                &mut |b| {
                    actual.extend_from_slice(b);
                    Ok(())
                },
                None,
            )
        })
        .unwrap();
        assert_eq!(actual, data);
    }
}
