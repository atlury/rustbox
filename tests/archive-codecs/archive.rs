#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use ferrotape::{Decoder, Step};
use rustbox_sys::{stream::Reader, write_fd};

rustbox_generator_abi::standalone!(run, b"archive trial panic\n");

fn run(args: &[&[u8]]) -> Result<(), String> {
    let input = Reader::stdin();
    // Probe one legacy LZ4 block at a time. The fixture driver owns framing.
    if args == [b"block"] || args == [b"unblock"] {
        let data = rustbox_sys::primitives::read_contents(input).map_err(|_| "block read")?;
        let mut out = alloc::vec::Vec::new();
        if args == [b"block"] {
            compcol::lz4::block::encode_block(&data, &mut out);
        } else {
            compcol::lz4::block::decode_block(&data, &mut out, 8 << 20).map_err(|_| "block")?;
        }
        return write_fd(1, &out);
    }
    if args == [b"cpio"] {
        // This candidate only accepts a complete input slice.
        let data = rustbox_sys::primitives::read_contents(input).map_err(|_| "read")?;
        for file in cpio_reader::iter_files(&data) {
            write_fd(1, file.name().as_bytes())?;
            write_fd(1, &[0])?;
        }
        return Ok(());
    }
    let mut tar = Decoder::new();
    let mut discard = [0; 17];
    loop {
        match tar.step().map_err(|_| "tar")? {
            Step::Read(buf) => {
                let len = buf.len().min(17);
                let n = input.read(&mut buf[..len])?;
                tar.filled(n);
            }
            Step::Skip(count) => {
                let n = input.read(&mut discard[..count.min(17) as usize])?;
                tar.skipped(n as u64);
            }
            Step::Entry(entry) => {
                write_fd(1, entry.path())?;
                write_fd(1, &[0])?;
            }
            Step::End => return Ok(()),
        }
    }
}
