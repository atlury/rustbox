use crate::error::Error;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub consumed: usize,
    pub written: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    InputEmpty,
    OutputFull,
    StreamEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flush {
    Sync,
    Full,
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RawProgress {
    pub consumed: usize,
    pub written: usize,
    pub done: bool,
}

#[doc(hidden)]
pub trait RawEncoder {
    fn raw_encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error>;
    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error>;
    fn raw_reset(&mut self);

    fn raw_flush(&mut self, output: &mut [u8], mode: Flush) -> Result<RawProgress, Error> {
        let _ = (output, mode);
        Ok(RawProgress {
            consumed: 0,
            written: 0,
            done: true,
        })
    }
}

#[doc(hidden)]
pub trait RawDecoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error>;
    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error>;
    fn raw_reset(&mut self);

    fn raw_set_output_limit(&mut self, max_output_bytes: u64) {
        let _ = max_output_bytes;
    }

    fn raw_skip(&mut self, input: &[u8], n: usize) -> Result<RawProgress, Error> {
        let mut scratch = [0u8; 1024];
        let mut consumed = 0usize;
        let mut written = 0usize;
        let mut done = false;
        while written < n {
            let want = (n - written).min(scratch.len());
            let p = self.raw_decode(&input[consumed..], &mut scratch[..want])?;
            consumed += p.consumed;
            written += p.written;
            done = p.done;
            if done || (p.consumed == 0 && p.written == 0) {
                break;
            }
        }
        Ok(RawProgress {
            consumed,
            written,
            done,
        })
    }
}

pub trait Encoder {
    fn encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error>;

    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error>;

    fn reset(&mut self);

    fn flush(&mut self, output: &mut [u8], mode: Flush) -> Result<(Progress, Status), Error> {
        let _ = (output, mode);
        Ok((Progress::default(), Status::InputEmpty))
    }
}

pub trait Decoder {
    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error>;
    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error>;

    fn reset(&mut self);

    fn discard_output(&mut self, input: &[u8], n: usize) -> Result<(Progress, Status), Error>;

    fn set_output_limit(&mut self, max_output_bytes: u64) {
        let _ = max_output_bytes;
    }
}

impl<T: RawEncoder> Encoder for T {
    fn encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error> {
        let p = self.raw_encode(input, output)?;
        let status = if p.consumed >= input.len() {
            Status::InputEmpty
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: p.consumed,
                written: p.written,
            },
            status,
        ))
    }

    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        let p = self.raw_finish(output)?;
        let status = if p.done {
            Status::StreamEnd
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: 0,
                written: p.written,
            },
            status,
        ))
    }

    fn reset(&mut self) {
        self.raw_reset()
    }

    fn flush(&mut self, output: &mut [u8], mode: Flush) -> Result<(Progress, Status), Error> {
        let p = self.raw_flush(output, mode)?;
        let status = if p.done {
            Status::InputEmpty
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: 0,
                written: p.written,
            },
            status,
        ))
    }
}

impl<T: RawDecoder> Decoder for T {
    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error> {
        let p = self.raw_decode(input, output)?;
        let status = if p.done {
            Status::StreamEnd
        } else if p.written == output.len() && !output.is_empty() {
            Status::OutputFull
        } else if p.consumed >= input.len() {
            Status::InputEmpty
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: p.consumed,
                written: p.written,
            },
            status,
        ))
    }

    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        let p = self.raw_finish(output)?;
        let status = if p.done {
            Status::StreamEnd
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: 0,
                written: p.written,
            },
            status,
        ))
    }

    fn reset(&mut self) {
        self.raw_reset()
    }

    fn set_output_limit(&mut self, max_output_bytes: u64) {
        self.raw_set_output_limit(max_output_bytes)
    }
    fn discard_output(&mut self, input: &[u8], n: usize) -> Result<(Progress, Status), Error> {
        let p = self.raw_skip(input, n)?;
        let status = if p.done {
            Status::StreamEnd
        } else if p.written >= n {
            Status::OutputFull
        } else if p.consumed >= input.len() {
            Status::InputEmpty
        } else {
            Status::OutputFull
        };
        Ok((
            Progress {
                consumed: p.consumed,
                written: p.written,
            },
            status,
        ))
    }
}

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
impl Encoder for alloc::boxed::Box<dyn Encoder + '_> {
    fn encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).encode(input, output)
    }
    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).finish(output)
    }
    fn reset(&mut self) {
        (**self).reset()
    }
    fn flush(&mut self, output: &mut [u8], mode: Flush) -> Result<(Progress, Status), Error> {
        (**self).flush(output, mode)
    }
}

#[cfg(feature = "alloc")]
impl Decoder for alloc::boxed::Box<dyn Decoder + '_> {
    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).decode(input, output)
    }
    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).finish(output)
    }
    fn reset(&mut self) {
        (**self).reset()
    }
    fn discard_output(&mut self, input: &[u8], n: usize) -> Result<(Progress, Status), Error> {
        (**self).discard_output(input, n)
    }
    fn set_output_limit(&mut self, max_output_bytes: u64) {
        (**self).set_output_limit(max_output_bytes)
    }
}

pub trait Algorithm {
    const NAME: &'static str;

    type Encoder: Encoder;
    type Decoder: Decoder;
    type EncoderConfig: Clone + Default;
    type DecoderConfig: Clone + Default;

    fn encoder() -> Self::Encoder {
        Self::encoder_with(Self::EncoderConfig::default())
    }

    fn encoder_with(config: Self::EncoderConfig) -> Self::Encoder;

    fn decoder() -> Self::Decoder {
        Self::decoder_with(Self::DecoderConfig::default())
    }

    fn decoder_with(config: Self::DecoderConfig) -> Self::Decoder;
}

pub trait ContiguousDecoder: Decoder {
    fn decode_contiguous(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error>;

    fn finish_contiguous(
        &mut self,
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error>;
}

#[cfg(feature = "alloc")]
impl Decoder for alloc::boxed::Box<dyn ContiguousDecoder + '_> {
    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).decode(input, output)
    }
    fn finish(&mut self, output: &mut [u8]) -> Result<(Progress, Status), Error> {
        (**self).finish(output)
    }
    fn reset(&mut self) {
        (**self).reset()
    }
    fn discard_output(&mut self, input: &[u8], n: usize) -> Result<(Progress, Status), Error> {
        (**self).discard_output(input, n)
    }
    fn set_output_limit(&mut self, max_output_bytes: u64) {
        (**self).set_output_limit(max_output_bytes)
    }
}

#[cfg(feature = "alloc")]
impl ContiguousDecoder for alloc::boxed::Box<dyn ContiguousDecoder + '_> {
    fn decode_contiguous(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error> {
        (**self).decode_contiguous(input, output, filled)
    }
    fn finish_contiguous(
        &mut self,
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error> {
        (**self).finish_contiguous(output, filled)
    }
}
