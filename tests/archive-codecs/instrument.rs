// Exercise real no_std modules with the Linux GNU sanitizer runtimes.
#![no_std]
extern crate alloc;
use alloc::{vec, vec::Vec};
use rustbox_compression::{self as codec, Format::*, Options};
use rustbox_primitive_core::archive::*;
use rustbox_sys::workers;

// Sanitizer shadow mappings exceed the ordinary applet address-space limit.
// The test process uses the ABI's existing unbounded startup path.
rustbox_generator_abi::standalone!(argv check, |_| rustbox_sys::Startup::Execute, b"archive instrumentation panic\n");

fn reader(mut data: &[u8]) -> impl FnMut(&mut [u8]) -> Result<usize> + '_ {
    move |buf| {
        let n = buf.len().min(127).min(data.len());
        buf[..n].copy_from_slice(&data[..n]);
        data = &data[n..];
        Ok(n)
    }
}

fn trial((fmt, opts): (codec::Format, Options)) -> Result {
    let data = (0..132101u32).map(|i| (i.wrapping_mul(7879) >> 6) as u8).collect::<Vec<_>>();
    let mut packed = Vec::new();
    codec::encode(
        fmt,
        &opts,
        &mut |b| {
            packed.extend_from_slice(b);
            Ok(())
        },
        &mut |w| data.chunks(1531).try_for_each(w),
    )?;
    if fmt == Gzip {
        let mut reference = Vec::new();
        codec::encode(fmt, &opts, &mut |bytes| {
            reference.extend_from_slice(bytes);
            Ok(())
        }, &mut |write| write(&data))?;
        assert_eq!(packed, reference);
    }
    if fmt == Legacy {
        packed.extend_from_within(..);
    }
    let mut plain = Vec::new();
    codec::decode(None, &opts, &mut reader(&packed), &mut |r| {
        copy(
            r,
            &mut |b| {
                plain.extend_from_slice(b);
                Ok(())
            },
            None,
        )
    })?;
    assert_eq!(plain, if fmt == Legacy { data.repeat(2) } else { data });
    Ok(())
}

fn check(_args: &[&[u8]]) -> Result {
    let mut options = Options::default();
    options.set_dictionary((0..=255).cycle().take(1024).collect())?;
    trial((Zstd, options))?;
    for arch in [codec::Branch::X86, codec::Branch::Arm64] {
        let mut options = Options::default();
        options.branch = Some(arch);
        trial((Xz, options))?;
    }
    let mut options = Options::default();
    options.level = Some(5);
    trial((Zstd, options))?;
    for fmt in [Gzip, Bzip2, Xz, Lz4, Zstd, Legacy] {
        trial((fmt, Options::default()))?
    }
    let mut fast_decode = Options::default();
    fast_decode.level = Some(12);
    fast_decode.favor_decode = true;
    trial((Legacy, fast_decode))?;
    let jobs = [Gzip, Zstd].map(|f| (f, Options::default())).into();
    for result in workers::map(jobs, trial).map_err(|_| "workers failed")? {
        result?
    }
    for n in [0, 1, 3, 4, 511, 512, 513, 16385] {
        let e = Entry {
            path: b"bytes-\xff".to_vec(),
            kind: Kind::File,
            mode: 0o600,
            uid: 0,
            gid: 0,
            link: vec![],
            device: (0, 0),
            ino: 1,
            links: 1,
            rdev: (0, 0),
            mtime: 0,
            size: n,
        };
        let data = vec![42; n as usize];
        for newc in [true, false] {
            let mut file = Vec::new();
            let mut sink = |b: &[u8]| {
                file.extend_from_slice(b);
                Ok(())
            };
            let mut count = 0;
            let mut visit = |entry: Entry, r: &mut Source| {
                assert_eq!(entry.path, e.path);
                let mut observed = vec![0; entry.size as usize];
                exact(r, &mut observed)?;
                assert_eq!(observed, data);
                count += 1;
                Ok(())
            };
            if newc {
                rustbox_cpio::write(&e, &mut reader(&data), &mut sink)?;
                rustbox_cpio::finish(&mut sink)?;
                file.extend_from_slice(&[0; 16]);
                file.extend_from_within(..);
                rustbox_cpio::read(&mut reader(&file), &mut visit)?;
            } else {
                rustbox_tar::write(rustbox_tar::Format::Gnu, &e, &mut reader(&data), &mut sink)?;
                rustbox_tar::finish(&mut sink)?;
                rustbox_tar::read(&mut reader(&file), &mut visit)?;
            }
            assert_eq!(count, if newc { 2 } else { 1 });
        }
    }
    rustbox_sys::write_fd(1, b"13 codec and 16 archive round trips passed\n")
}
