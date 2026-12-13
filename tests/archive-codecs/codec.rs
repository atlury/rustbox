#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{boxed::Box, string::String};
use compcol::{Decoder, Encoder, Status};
use rustbox_sys::{stream::Reader, write_fd};

rustbox_generator_abi::standalone!(run, b"codec trial panic\n");

type Step = Result<(usize, usize, Status), &'static str>;

fn pump(short: bool, mut step: impl FnMut(&[u8], &mut [u8], bool) -> Step) -> Result<(), String> {
    let reader = Reader::stdin();
    let mut input = [0; 16384];
    let mut output = [0; 16384];
    let mut end = false;
    loop {
        let len = reader.read(if short { &mut input[..17] } else { &mut input })?;
        if end {
            return if len == 0 {
                Ok(())
            } else {
                Err("trailing data".into())
            };
        }
        let mut bytes = &input[..len];
        loop {
            let out = if short {
                &mut output[..31]
            } else {
                &mut output[..]
            };
            let (used, wrote, status) = step(bytes, out, len == 0)?;
            if used > bytes.len() || wrote > out.len() {
                return Err("invalid progress".into());
            }
            if wrote > 0 {
                write_fd(1, &out[..wrote])?;
            }
            bytes = &bytes[used..];
            match status {
                Status::StreamEnd if bytes.is_empty() => {
                    if len == 0 {
                        return Ok(());
                    }
                    end = true;
                    break;
                }
                Status::InputEmpty if bytes.is_empty() && len != 0 => break,
                Status::OutputFull if used + wrote != 0 => (),
                _ => return Err("incomplete stream or stalled codec".into()),
            }
        }
    }
}

#[cfg(feature = "split")]
fn zrip_trial(encode: bool, short: bool) -> Result<(), String> {
    use zrip::push::{EndOp, Progress, PushDecoder, PushEncoder, Status as Z};
    let progress = |p: Progress| {
        (
            p.consumed,
            p.produced,
            match p.status {
                Z::NeedsInput => Status::InputEmpty,
                Z::NeedsOutput => Status::OutputFull,
                Z::Finished if encode => Status::StreamEnd,
                Z::Finished => Status::InputEmpty,
            },
        )
    };
    if encode {
        let mut enc = PushEncoder::new(3).map_err(|_| "level")?;
        pump(short, |i, o, eof| {
            enc.encode(i, o, if eof { EndOp::End } else { EndOp::Continue })
                .map(progress)
                .map_err(|_| "encode")
        })
    } else {
        let mut dec = PushDecoder::new();
        pump(short, |i, o, eof| {
            if eof {
                dec.finish().map_err(|_| "truncated")?;
                return Ok((0, 0, Status::StreamEnd));
            }
            let p = dec.decode(i, o).map_err(|_| "decode")?;
            let (used, written, status) = progress(p);
            Ok((
                used,
                written,
                if used < i.len() {
                    Status::OutputFull
                } else {
                    status
                },
            ))
        })
    }
}

fn run(args: &[&[u8]]) -> Result<(), String> {
    let [name, mode, rest @ ..] = args else {
        return Err("format and direction required".into());
    };
    let encode = match *mode {
        b"e" => true,
        b"d" => false,
        _ => return Err("direction".into()),
    };
    let short = rest == [b"short"];
    macro_rules! codec {
        ($module:ident) => {{
            use compcol::$module as m;
            if encode {
                drive_encoder(Box::new(m::Encoder::new()), short)
            } else {
                drive_decoder(Box::new(m::Decoder::new()), short)
            }
        }};
    }
    match *name {
        b"gzip" => codec!(gzip),
        #[cfg(feature = "small-xz")]
        b"xz" if encode => drive_encoder(
            Box::new(compcol::xz::Encoder::new().with_dict_size(256 << 10)),
            short,
        ),
        b"xz" => codec!(xz),
        b"bzip2" => codec!(bzip2),
        b"lz4" => {
            use compcol::lz4::frame;
            if encode {
                drive_encoder(Box::new(frame::Encoder::new()), short)
            } else {
                drive_decoder(Box::new(frame::Decoder::new()), short)
            }
        }
        #[cfg(not(feature = "split"))]
        b"zstd" => codec!(zstd),
        #[cfg(feature = "split")]
        b"zstd" => zrip_trial(encode, short),
        _ => Err("format".into()),
    }
}

fn drive_encoder(mut codec: Box<dyn Encoder>, short: bool) -> Result<(), String> {
    pump(short, |i, o, eof| {
        let (p, s) = if eof {
            codec.finish(o)
        } else {
            codec.encode(i, o)
        }
        .map_err(|_| "encode")?;
        Ok((p.consumed, p.written, s))
    })
}

fn drive_decoder(mut codec: Box<dyn Decoder>, short: bool) -> Result<(), String> {
    pump(short, |i, o, eof| {
        let (p, s) = if eof {
            codec.finish(o)
        } else {
            codec.decode(i, o)
        }
        .map_err(|_| "decode")?;
        Ok((p.consumed, p.written, s))
    })
}
