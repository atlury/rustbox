#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::MaybeUninit;

use crate::frame_state::{
    AfterBlock, BLOCK_HEADER_SIZE, CHECKSUM_SIZE, FRAME_PREFIX_SIZE, FrameState,
    SKIPPABLE_HEADER_SIZE, frame_header_size, is_skippable_magic,
};
use zrip_core::block::{BlockType, parse_block_header};
use zrip_core::dict::Dictionary;
use zrip_core::error::DecompressError;
use zrip_core::frame::ZSTD_MAGIC;
pub use zrip_core::push::{Progress, Status};

#[derive(Clone, Copy)]
enum Unit {
    Magic,
    Descriptor,
    Header {
        size: usize,
    },
    SkipSize,
    Skip {
        remaining: u32,
    },
    BlockHeader,
    Raw {
        size: usize,
        last: bool,
    },
    Rle {
        size: usize,
        last: bool,
    },
    Compressed {
        size: usize,
        last: bool,
    },
    Checksum,
    Failed,
}

pub struct PushDecoder {
    frame: Box<FrameState>,
    unit: Unit,
    stage: Vec<u8>,
    output_pos: usize,
    output_end: usize,
    frame_done: bool,
    at_frame_end: bool,
    error: Option<DecompressError>,
}

impl core::fmt::Debug for PushDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PushDecoder")
            .field("pending_output", &(self.output_end - self.output_pos))
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Default for PushDecoder {
    fn default() -> Self {
        Self::new()
    }
}

trait Sink {
    fn put(&mut self, data: &[u8]) -> usize;
    fn full(&self) -> bool;
}

struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Sink for SliceSink<'_> {
    fn put(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.buf.len() - self.pos);
        self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
        self.pos += n;
        n
    }

    fn full(&self) -> bool {
        self.pos == self.buf.len()
    }
}

struct UninitSink<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    pos: usize,
}

impl Sink for UninitSink<'_> {
    fn put(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.buf.len() - self.pos);
        for (dst, &src) in self.buf[self.pos..self.pos + n].iter_mut().zip(data) {
            dst.write(src);
        }
        self.pos += n;
        n
    }

    fn full(&self) -> bool {
        self.pos == self.buf.len()
    }
}

impl Sink for Vec<u8> {
    fn put(&mut self, data: &[u8]) -> usize {
        self.extend_from_slice(data);
        data.len()
    }

    fn full(&self) -> bool {
        false
    }
}

fn fill_stage(stage: &mut Vec<u8>, input: &[u8], consumed: &mut usize, size: usize) -> bool {
    let take = (size - stage.len()).min(input.len() - *consumed);
    stage.extend_from_slice(&input[*consumed..*consumed + take]);
    *consumed += take;
    stage.len() == size
}

impl PushDecoder {
    pub fn new() -> Self {
        Self::with_limit(zrip_core::DEFAULT_DECOMPRESS_LIMIT)
    }

    pub fn with_limit(max_output: usize) -> Self {
        Self::from_state(FrameState::new(None, max_output))
    }

    pub fn with_dict(dict: Dictionary) -> Self {
        Self::with_dict_and_limit(dict, zrip_core::DEFAULT_DECOMPRESS_LIMIT)
    }

    pub fn with_dict_and_limit(dict: Dictionary, max_output: usize) -> Self {
        Self::from_state(FrameState::new(Some(dict), max_output))
    }

    fn from_state(frame: Box<FrameState>) -> Self {
        Self {
            frame,
            unit: Unit::Magic,
            stage: Vec::new(),
            output_pos: 0,
            output_end: 0,
            frame_done: false,
            at_frame_end: false,
            error: None,
        }
    }

    #[must_use]
    pub fn max_window(mut self, bytes: u64) -> Self {
        self.frame.set_max_window(bytes);
        self
    }

    pub fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress, DecompressError> {
        let mut sink = SliceSink {
            buf: output,
            pos: 0,
        };
        let (consumed, status) = self.run(input, &mut sink, true)?;
        Ok(Progress {
            consumed,
            produced: sink.pos,
            status,
        })
    }

    pub fn decode_uninit(
        &mut self,
        input: &[u8],
        output: &mut [MaybeUninit<u8>],
    ) -> Result<Progress, DecompressError> {
        let mut sink = UninitSink {
            buf: output,
            pos: 0,
        };
        let (consumed, status) = self.run(input, &mut sink, true)?;
        Ok(Progress {
            consumed,
            produced: sink.pos,
            status,
        })
    }

    pub fn decode_to_vec(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<usize, DecompressError> {
        let before = output.len();
        self.run(input, output, false)?;
        Ok(output.len() - before)
    }

    pub fn finish(&self) -> Result<(), DecompressError> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        if matches!(self.unit, Unit::Magic) && self.stage.is_empty() {
            Ok(())
        } else {
            Err(DecompressError::InputExhausted)
        }
    }

    pub fn at_frame_end(&self) -> bool {
        self.at_frame_end
    }

    pub fn has_pending_output(&self) -> bool {
        self.output_pos < self.output_end
    }

    pub fn reset(&mut self) {
        self.frame.reset();
        self.unit = Unit::Magic;
        self.stage.clear();
        self.output_pos = 0;
        self.output_end = 0;
        self.frame_done = false;
        self.at_frame_end = false;
        self.error = None;
    }

    fn run<S: Sink>(
        &mut self,
        input: &[u8],
        sink: &mut S,
        stop_at_frame_end: bool,
    ) -> Result<(usize, Status), DecompressError> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        let mut consumed = 0;
        loop {
            if self.has_pending_output() {
                self.output_pos += sink.put(&self.frame.block()[self.output_pos..self.output_end]);
                if self.has_pending_output() {
                    return Ok((consumed, Status::NeedsOutput));
                }
            }
            if self.frame_done {
                self.frame_done = false;
                self.at_frame_end = true;
                if stop_at_frame_end {
                    return Ok((consumed, Status::Finished));
                }
            }
            if matches!(self.unit, Unit::BlockHeader) && sink.full() {
                return Ok((consumed, Status::NeedsOutput));
            }
            let before = consumed;
            let stepped = self.step(input, &mut consumed);
            if consumed > before {
                self.at_frame_end = false;
            }
            match stepped {
                Ok(true) => {}
                Ok(false) => return Ok((consumed, Status::NeedsInput)),
                Err(e) => {
                    self.at_frame_end = false;
                    self.unit = Unit::Failed;
                    self.frame.discard_block();
                    self.output_pos = 0;
                    self.output_end = 0;
                    self.error = Some(e.clone());
                    return Err(e);
                }
            }
        }
    }

    fn step(&mut self, input: &[u8], consumed: &mut usize) -> Result<bool, DecompressError> {
        let avail = input.len() - *consumed;
        match self.unit {
            Unit::Magic => {
                if !fill_stage(&mut self.stage, input, consumed, 4) {
                    return Ok(false);
                }
                let magic = u32::from_le_bytes([
                    self.stage[0],
                    self.stage[1],
                    self.stage[2],
                    self.stage[3],
                ]);
                self.unit = if is_skippable_magic(magic) {
                    Unit::SkipSize
                } else if magic == ZSTD_MAGIC {
                    Unit::Descriptor
                } else {
                    return Err(DecompressError::BadMagic);
                };
            }
            Unit::Descriptor => {
                if !fill_stage(&mut self.stage, input, consumed, FRAME_PREFIX_SIZE) {
                    return Ok(false);
                }
                self.unit = Unit::Header {
                    size: frame_header_size(&self.stage),
                };
            }
            Unit::Header { size } => {
                if !fill_stage(&mut self.stage, input, consumed, size) {
                    return Ok(false);
                }
                self.frame.begin_frame(&self.stage)?;
                self.stage.clear();
                self.unit = Unit::BlockHeader;
            }
            Unit::SkipSize => {
                if !fill_stage(&mut self.stage, input, consumed, SKIPPABLE_HEADER_SIZE) {
                    return Ok(false);
                }
                let remaining = u32::from_le_bytes([
                    self.stage[4],
                    self.stage[5],
                    self.stage[6],
                    self.stage[7],
                ]);
                self.stage.clear();
                self.unit = Unit::Skip { remaining };
            }
            Unit::Skip { remaining } => {
                let n = (remaining as usize).min(avail);
                *consumed += n;
                let remaining = remaining - n as u32;
                if remaining > 0 {
                    self.unit = Unit::Skip { remaining };
                    return Ok(false);
                }
                self.unit = Unit::Magic;
                self.frame_done = true;
            }
            Unit::BlockHeader => {
                let header = if self.stage.is_empty() && avail >= BLOCK_HEADER_SIZE {
                    let h = parse_block_header(&input[*consumed..*consumed + BLOCK_HEADER_SIZE])?;
                    *consumed += BLOCK_HEADER_SIZE;
                    h
                } else {
                    if !fill_stage(&mut self.stage, input, consumed, BLOCK_HEADER_SIZE) {
                        return Ok(false);
                    }
                    let h = parse_block_header(&self.stage)?;
                    self.stage.clear();
                    h
                };
                self.frame.check_block_header(header)?;
                let size = header.block_size as usize;
                let last = header.last_block;
                self.frame.start_block(match header.block_type {
                    BlockType::Compressed => 0,
                    _ => size,
                });
                self.output_pos = 0;
                self.output_end = 0;
                self.unit = match header.block_type {
                    BlockType::Raw => Unit::Raw { size, last },
                    BlockType::Rle => Unit::Rle { size, last },
                    BlockType::Compressed => Unit::Compressed { size, last },
                };
            }
            Unit::Raw { size, last } => {
                let have = self.frame.block().len();
                let n = (size - have).min(avail);
                self.frame.extend_block(&input[*consumed..*consumed + n]);
                *consumed += n;
                if have + n < size {
                    return Ok(false);
                }
                self.end_block(last)?;
            }
            Unit::Rle { size, last } => {
                if avail == 0 {
                    return Ok(false);
                }
                let byte = input[*consumed];
                *consumed += 1;
                self.frame.rle_block(byte, size);
                self.end_block(last)?;
            }
            Unit::Compressed { size, last } => {
                if self.stage.is_empty() && avail >= size {
                    self.frame
                        .decode_compressed(&input[*consumed..*consumed + size])?;
                    *consumed += size;
                } else {
                    if !fill_stage(&mut self.stage, input, consumed, size) {
                        return Ok(false);
                    }
                    self.frame.decode_compressed(&self.stage)?;
                    self.stage.clear();
                }
                self.end_block(last)?;
            }
            Unit::Checksum => {
                if self.stage.is_empty() && avail >= CHECKSUM_SIZE {
                    self.frame
                        .verify_checksum(&input[*consumed..*consumed + CHECKSUM_SIZE])?;
                    *consumed += CHECKSUM_SIZE;
                } else {
                    if !fill_stage(&mut self.stage, input, consumed, CHECKSUM_SIZE) {
                        return Ok(false);
                    }
                    self.frame.verify_checksum(&self.stage)?;
                    self.stage.clear();
                }
                self.unit = Unit::Magic;
                self.frame_done = true;
            }
            Unit::Failed => unreachable!("errors return before stepping"),
        }
        Ok(true)
    }

    fn end_block(&mut self, last: bool) -> Result<(), DecompressError> {
        self.unit = match self.frame.end_block(last)? {
            AfterBlock::Block => Unit::BlockHeader,
            AfterBlock::Checksum => Unit::Checksum,
            AfterBlock::FrameEnd => {
                self.frame_done = true;
                Unit::Magic
            }
        };
        self.output_pos = 0;
        self.output_end = self.frame.block().len();
        Ok(())
    }
}
