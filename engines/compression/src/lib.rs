// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{boxed::Box, format, vec::Vec};
use compcol::{
    Decoder, Encoder, Status, bzip2, gzip,
    lz4::{block, frame},
    xz,
};
use rustbox_primitive_core::archive::{Result, Sink, Source, exact, fill};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Plain,
    Deflate,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    Lz4,
    Legacy,
}
use Format::*;
pub use xz::Branch;
use zrip_core::{dict::Dictionary, push::Status as Z};
use zrip_decode::push::PushDecoder;
use zrip_encode::push::{EndOp, PushEncoder};

#[derive(Clone)]
pub struct Options {
    pub level: Option<u8>,
    pub favor_decode: bool,
    pub xz_dict: u32,
    pub branch: Option<Branch>,
    pub checksum: bool,
    dictionary: Option<alloc::sync::Arc<Dictionary>>,
}
impl Default for Options {
    fn default() -> Self {
        Self { level: None, favor_decode: false, xz_dict: 256 << 10, branch: None, checksum: true, dictionary: None }
    }
}
impl Options {
    pub fn set_dictionary(&mut self, bytes: Vec<u8>) -> Result {
        if bytes.is_empty() {
            return Err("empty dictionary".into());
        }
        let d = if bytes.starts_with(&0xec30a437u32.to_le_bytes()) {
            Dictionary::from_bytes(&bytes).map_err(|_| "invalid Zstandard dictionary")?
        } else {
            Dictionary::raw(bytes)
        };
        self.dictionary = Some(alloc::sync::Arc::new(d));
        Ok(())
    }
}

const LEGACY: [u8; 4] = 0x184c2102u32.to_le_bytes();
const BLOCK: usize = 8 << 20;
pub fn detect(bytes: &[u8]) -> Format {
    match bytes {
        [31, 139, ..] => Gzip,
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Xz,
        [b'B', b'Z', b'h', ..] => Bzip2,
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Zstd,
        [4, 0x22, 0x4d, 0x18, ..] => Lz4,
        _ if bytes.starts_with(&LEGACY) => Legacy,
        _ => Plain,
    }
}
pub fn by_name(path: &[u8]) -> Format {
    match path.rsplit(|&b| b == b'.').next().unwrap_or_default() {
        b"gz" | b"tgz" => Gzip,
        b"xz" | b"txz" => Xz,
        b"bz2" | b"tbz" | b"tbz2" => Bzip2,
        b"zst" | b"tzst" => Zstd,
        b"lz4" => Lz4,
        _ => Plain,
    }
}

type Feed<'a> = dyn FnMut(&mut Sink) -> Result + 'a;
pub fn encode(fmt: Format, opts: &Options, out: &mut Sink, feed: &mut Feed) -> Result {
    let level = opts.level;
    if fmt == Zstd {
        let lvl = i32::from(level.unwrap_or(3)).clamp(-7, 22);
        let mut enc = match opts.dictionary.as_deref() {
            Some(d) => PushEncoder::with_dict(lvl, d.clone()),
            None => PushEncoder::new(lvl),
        }
        .map_err(|e| format!("zstd: {e:?}"))?
        .with_checksum(opts.checksum);
        let mut buf = [0; 16384];
        let mut push = |mut data: &[u8], last: bool| loop {
            let p = enc
                .encode(data, &mut buf, if last { EndOp::End } else { EndOp::Continue })
                .map_err(|e| format!("zstd: {e:?}"))?;
            if p.produced != 0 {
                out(&buf[..p.produced])?;
            }
            data = &data[p.consumed..];
            match p.status {
                Z::NeedsOutput if p.consumed + p.produced > 0 => (),
                Z::NeedsInput if !last && data.is_empty() => return Ok(()),
                Z::Finished if last && data.is_empty() => return Ok(()),
                _ => return Err("Zstandard encoder stalled".into()),
            }
        };
        feed(&mut |data| push(data, false))?;
        return push(&[], true);
    }
    let mut enc: Box<dyn Encoder> = match fmt {
        Plain => return feed(out),
        Legacy => return legacy_encode(out, feed, level.unwrap_or(1), opts.favor_decode),
        Deflate => Box::new(compcol::deflate::Encoder::new()),
        Gzip => Box::new(gzip::Encoder::with_config(gzip::EncoderConfig { level: level.unwrap_or(6) })),
        Xz => {
            let mut enc = xz::Encoder::with_config(xz::EncoderConfig { level: level.unwrap_or(6) })
                .with_dict_size(opts.xz_dict);
            if let Some(arch) = opts.branch {
                enc = enc.with_bcj(arch);
            }
            Box::new(enc)
        }
        Bzip2 => Box::new(bzip2::Encoder::with_config(bzip2::EncoderConfig { level: level.unwrap_or(9) })),
        Zstd => unreachable!(),
        Lz4 => Box::new(frame::Encoder::with_config(frame::EncoderConfig {
            level: level.unwrap_or(0),
            favor_decode: opts.favor_decode,
            ..Default::default()
        })),
    };
    let mut buf = [0; 16384];
    let mut pump = |mut data: &[u8], finish: bool| loop {
        let (p, status) = if finish { enc.finish(&mut buf) } else { enc.encode(data, &mut buf) }
            .map_err(|e| format!("encode: {e:?}"))?;
        if p.written > 0 {
            out(&buf[..p.written])?
        }
        data = &data[p.consumed..];
        match status {
            Status::StreamEnd if finish => return Ok(()),
            Status::InputEmpty if !finish && data.is_empty() => return Ok(()),
            Status::OutputFull if p.written + p.consumed > 0 => (),
            _ => return Err("encoder stalled".into()),
        }
    };
    // A short pipe read must not change DEFLATE's match decisions.
    if fmt == Gzip {
        chunks(feed, 16384, &mut |b| pump(b, false))?;
    } else {
        feed(&mut |b| pump(b, false))?;
    }
    pump(&[], true)
}

fn legacy_encode(out: &mut Sink, feed: &mut Feed, level: u8, favor_decode: bool) -> Result {
    out(&LEGACY)?;
    let mut packed = Vec::new();
    chunks(feed, BLOCK, &mut |buf| {
        block::encode_block_tuned(&[], buf, &mut packed, level, favor_decode);
        out(&(packed.len() as u32).to_le_bytes())?;
        out(&packed)
    })
}

fn chunks(feed: &mut Feed, size: usize, emit: &mut Sink) -> Result {
    let mut pending = Vec::new();
    feed(&mut |mut data| {
        while !data.is_empty() {
            if pending.is_empty() && data.len() >= size {
                emit(&data[..size])?;
                data = &data[size..];
            } else {
                let n = data.len().min(size - pending.len());
                pending.extend_from_slice(&data[..n]);
                data = &data[n..];
                if pending.len() == size {
                    emit(&pending)?;
                    pending.clear();
                }
            }
        }
        Ok(())
    })?;
    if pending.is_empty() { Ok(()) } else { emit(&pending) }
}

type Consumer<'a> = dyn FnMut(&mut Source) -> Result + 'a;
fn legacy_decode(read: &mut Source, consume: &mut Consumer) -> Result {
    let mut magic = [0; 4];
    exact(read, &mut magic)?;
    if magic != LEGACY {
        return Err("invalid legacy LZ4 header".into());
    }
    let mut packed = Vec::new();
    let mut plain = Vec::new();
    let mut pos = 0;
    let mut source = |buf: &mut [u8]| {
        while pos == plain.len() {
            let mut size = [0; 4];
            if !fill(read, &mut size)? {
                return Ok(0);
            }
            if size == LEGACY { continue; }
            let size = u32::from_le_bytes(size) as usize;
            if size == 0 || size > block::compress_bound(BLOCK) {
                return Err("invalid legacy LZ4 block length".into());
            }
            packed.resize(size, 0);
            exact(read, &mut packed)?;
            block::decode_block(&packed, &mut plain, BLOCK).map_err(|_| "invalid legacy LZ4 block")?;
            if plain.is_empty() {
                return Err("empty legacy LZ4 block".into());
            }
            pos = 0;
        }
        let n = buf.len().min(plain.len() - pos);
        buf[..n].copy_from_slice(&plain[pos..pos + n]);
        pos += n;
        Ok(n)
    };
    consume(&mut source)?;
    rustbox_primitive_core::archive::copy(&mut source, &mut |_| Ok(()), None)
}

// Probe only the signature. Preserve the prefix on pipes and drain the codec
// after the archive end marker so a bad trailer cannot be reported as success.
pub fn decode(expected: Option<Format>, opts: &Options, read: &mut Source, consume: &mut Consumer) -> Result {
    decode_with(expected, opts, read, &mut |_, src| consume(src))
}

pub fn decode_with(expected: Option<Format>, opts: &Options, read: &mut Source,
                   visitor: &mut dyn FnMut(Format, &mut Source) -> Result) -> Result {
    let mut prefix = [0; 8];
    let mut input = Vec::new();
    // Zstandard and LZ4 share skippable frames. Only a data frame identifies
    // the codec. Reuse the decoder buffer even for very large metadata.
    let n = loop {
        let mut n = 0;
        while n < prefix.len() {
            let got = read(&mut prefix[n..])?;
            if got == 0 {
                break;
            }
            n += got;
        }
        if expected.is_some() || !matches!(&prefix[..n], [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..]) {
            break n;
        }
        if n != prefix.len() {
            return Err("truncated skippable frame".into());
        }
        let mut left = u32::from_le_bytes(prefix[4..].try_into().unwrap()) as usize;
        input.resize(16384, 0);
        while left != 0 {
            let count = left.min(input.len());
            exact(read, &mut input[..count])?;
            left -= count;
        }
    };
    let detected = detect(&prefix[..n]);
    if !input.is_empty() && n != 0 && !matches!(detected, Zstd | Lz4) {
        return Err("invalid frame after skippable data".into());
    }
    let mut head = &prefix[..n];
    let mut source = |dst: &mut [u8]| {
        if head.is_empty() {
            return read(dst);
        }
        let k = head.len().min(dst.len());
        dst[..k].copy_from_slice(&head[..k]);
        head = &head[k..];
        Ok(k)
    };
    let fmt = match (expected, detected) {
        (Some(Lz4), Legacy) => Legacy,
        (Some(f), _) => f,
        (None, f) => f,
    };
    let consume: &mut Consumer = &mut |src| visitor(fmt, src);
    if fmt != Plain && n == 0 {
        return Err("empty compressed input".into());
    }
    let mut comp: Option<Box<dyn Decoder>> = if fmt == Zstd {
        None
    } else {
        Some(match fmt {
            Plain => return consume(&mut source),
            Legacy => return legacy_decode(&mut source, consume),
            Deflate => Box::new(compcol::deflate::Decoder::new()),
            Gzip => Box::new(gzip::Decoder::new()),
            Xz => Box::new(xz::Decoder::new()),
            Bzip2 => Box::new(bzip2::Decoder::new()),
            Zstd => unreachable!(),
            Lz4 => Box::new(frame::Decoder::new()),
        })
    };
    let mut z = if comp.is_none() {
        Some(Box::new(match opts.dictionary.as_deref() {
            Some(d) => PushDecoder::with_dict(d.clone()),
            None => PushDecoder::new(),
        }))
    } else {
        None
    };
    input.resize(16384, 0);
    let (mut start, mut end) = (0, 0);
    let mut status = Status::InputEmpty;
    let mut eof = false;
    let mut decoded = |out: &mut [u8]| loop {
        if status == Status::StreamEnd {
            if start != end || (!eof && source(&mut input)? != 0) {
                return Err("trailing compressed bytes".into());
            }
            eof = true;
            return Ok(0);
        }
        if status == Status::InputEmpty {
            if start != end || eof {
                return Err("incomplete compressed stream".into());
            }
            start = 0;
            end = source(&mut input)?;
            eof = end == 0;
        }
        if let Some(dec) = &mut z {
            if eof {
                dec.finish().map_err(|_| "truncated Zstandard stream")?;
                status = Status::StreamEnd;
                return Ok(0);
            }
            let p = dec.decode(&input[start..end], out).map_err(|e| format!("zstd: {e:?}"))?;
            start += p.consumed;
            status = if p.status == Z::NeedsOutput || start < end {
                Status::OutputFull
            } else {
                Status::InputEmpty
            };
            if p.produced != 0 {
                return Ok(p.produced);
            }
            if status == Status::OutputFull && p.consumed == 0 {
                return Err("Zstandard decoder stalled".into());
            }
            continue;
        }
        let dec = comp.as_mut().unwrap();
        let (p, next) = if eof { dec.finish(out) } else { dec.decode(&input[start..end], out) }
            .map_err(|e| format!("decode: {e:?}"))?;
        start += p.consumed;
        status = next;
        if p.written != 0 {
            return Ok(p.written);
        }
        if next == Status::OutputFull && p.consumed == 0 {
            return Err("decoder stalled".into());
        }
    };
    consume(&mut decoded)?;
    rustbox_primitive_core::archive::copy(&mut decoded, &mut |_| Ok(()), None)
}

#[derive(Default)]
pub struct DeflatePool {
    enc: Option<Box<compcol::deflate::Encoder>>,
    dec: Option<Box<compcol::deflate::Decoder>>,
}

impl DeflatePool {
    pub fn encode(&mut self, out: &mut Sink, feed: &mut Feed) -> Result {
        let enc = match &mut self.enc {
            Some(e) => {
                e.reset();
                e
            }
            None => self.enc.insert(Box::new(compcol::deflate::Encoder::new())),
        };
        let mut buf = [0u8; 16384];
        let mut pump = |mut data: &[u8], finish: bool| loop {
            let (p, status) = if finish {
                enc.finish(&mut buf)
            } else {
                enc.encode(data, &mut buf)
            }
            .map_err(|e| format!("encode: {e:?}"))?;
            if p.written > 0 {
                out(&buf[..p.written])?;
            }
            data = &data[p.consumed..];
            match status {
                Status::StreamEnd if finish => return Ok(()),
                Status::InputEmpty if !finish && data.is_empty() => return Ok(()),
                Status::OutputFull if p.written + p.consumed > 0 => (),
                _ => return Err("encoder stalled".into()),
            }
        };
        feed(&mut |b| pump(b, false))?;
        pump(&[], true)
    }

    pub fn decode_slice(&mut self, mut data: &[u8], consume: &mut Consumer) -> Result {
        if data.is_empty() {
            return Err("empty compressed input".into());
        }
        let dec = match &mut self.dec {
            Some(d) => {
                d.reset();
                d
            }
            None => self.dec.insert(Box::new(compcol::deflate::Decoder::new())),
        };
        let mut status = Status::OutputFull;
        let mut done = false;
        let mut decoded = |out: &mut [u8]| loop {
            if done {
                return Ok(0);
            }
            if status == Status::StreamEnd {
                if !data.is_empty() {
                    return Err("trailing compressed bytes".into());
                }
                done = true;
                return Ok(0);
            }
            if status == Status::InputEmpty && data.is_empty() {
                let (p, next) = dec.finish(out).map_err(|e| format!("decode: {e:?}"))?;
                status = next;
                if p.written != 0 {
                    return Ok(p.written);
                }
                if next == Status::StreamEnd {
                    done = true;
                    return Ok(0);
                }
                return Err("incomplete compressed stream".into());
            }
            let (p, next) = dec.decode(data, out).map_err(|e| format!("decode: {e:?}"))?;
            data = &data[p.consumed..];
            status = next;
            if p.written != 0 {
                return Ok(p.written);
            }
            if next == Status::OutputFull && p.consumed == 0 {
                return Err("decoder stalled".into());
            }
        };
        consume(&mut decoded)?;
        rustbox_primitive_core::archive::copy(&mut decoded, &mut |_| Ok(()), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_repeat_matches() {
        let data = alloc::vec![0; 132_000];
        for level in [13, 19] {
            let mut out = Vec::new();
            PushEncoder::new(level).unwrap().encode_to_vec(&data, &mut out, EndOp::End).unwrap();
            assert!(out.len() < 64);
            let mut decoded = Vec::new();
            let mut decoder = PushDecoder::new();
            decoder.decode_to_vec(&out, &mut decoded).unwrap();
            decoder.finish().unwrap();
            assert_eq!(decoded, data);
        }
    }

    #[test]
    fn skippable_boundaries() {
        let frame = [0x5a, 0x2a, 0x4d, 0x18, 2, 0, 0, 0, 7, 8, 9];
        for n in 4..=frame.len() {
            let mut src = &frame[..n];
            let result = decode(None, &Options::default(), &mut |buf| {
                let k = src.len().min(buf.len());
                buf[..k].copy_from_slice(&src[..k]);
                src = &src[k..];
                Ok(k)
            }, &mut |read| {
                assert_eq!(read(&mut [0])?, 0);
                Ok(())
            });
            assert_eq!(result.is_ok(), n == 10);
        }
    }

    #[test]
    fn bytewise_roundtrip() {
        let data: Vec<_> = (0..=255).cycle().take(513).collect();
        for fmt in [Plain, Gzip, Xz, Zstd, Bzip2, Lz4, Legacy] {
            let mut bytes = Vec::new();
            encode(
                fmt,
                &Options::default(),
                &mut |b| {
                    bytes.extend_from_slice(b);
                    Ok(())
                },
                &mut |sink| data.chunks(7).try_for_each(sink),
            )
            .unwrap();
            assert_eq!(detect(&bytes), fmt);
            if matches!(fmt, Zstd | Lz4) {
                let mut wrapped = alloc::vec![0x50, 0x2a, 0x4d, 0x18, 1, 64, 0, 0];
                wrapped.resize(8 + 16385, 0xff);
                wrapped.extend([0x5f, 0x2a, 0x4d, 0x18, 0, 0, 0, 0]);
                wrapped.extend(bytes);
                bytes = wrapped;
            }
            let mut it = bytes.into_iter();
            let mut observed = Vec::new();
            decode(
                None,
                &Options::default(),
                &mut |b| match it.next() {
                    None => Ok(0),
                    Some(v) => {
                        b[0] = v;
                        Ok(1)
                    }
                },
                &mut |read| {
                    let mut buf = [0; 3];
                    loop {
                        let n = read(&mut buf)?;
                        if n == 0 {
                            break Ok(());
                        }
                        observed.extend_from_slice(&buf[..n]);
                    }
                },
            )
            .unwrap();
            assert_eq!(observed, data, "{fmt:?}");
        }
    }
}
