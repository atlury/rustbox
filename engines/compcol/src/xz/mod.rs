#![allow(clippy::collapsible_match, clippy::collapsible_if)]

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::Error;
use crate::traits::{
    Algorithm, ContiguousDecoder, Flush, Progress, RawDecoder, RawEncoder, RawProgress, Status,
};

pub use crate::lzma2_internal::lzma2_decoder::{DEFAULT_MAX_DICT_SIZE, MAX_DICT_SIZE};
use crate::lzma2_internal::lzma2_decoder::{
    IN_REQUIRED, Lzma2Props, LzmaCore, OutputMode, effective_max_dict_size, lzma2_dict_size,
};
pub use crate::lzma2_internal::lzma2_encoder::MAX_ENCODER_DICT_SIZE;
use crate::lzma2_internal::lzma2_encoder::{
    EncoderParams, LZMA2_PROPS_BYTE, Lzma2Chunk, Lzma2StreamEncoder, dict_prop_byte,
    encoder_dict_size,
};

mod crc;
mod filters;
use crc::{Crc32, Crc64, crc32};
use filters::FilterChain;

const STREAM_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const FOOTER_MAGIC: [u8; 2] = [0x59, 0x5A];

const STREAM_FLAGS_CHECK_CRC32: u8 = 0x01;
const STREAM_FLAGS: [u8; 2] = [0x00, STREAM_FLAGS_CHECK_CRC32];

const FILTER_ID_LZMA2: u8 = 0x21;

const LZMA2_DICT_SIZE: u32 = 4 * 1024 * 1024;

const LZMA2_CHUNK_MAX: usize = 65_536;

const DRAIN_PIECE: usize = 16 * 1024;

const DECODE_STEP: usize = 64 * 1024;

use rustbox_primitive_core::digest::Sha256;

#[derive(Clone)]
enum BlockCheck {
    Unverified,
    Crc32(Crc32),
    Crc64(Crc64),
    Sha256(Box<Sha256>),
}

impl BlockCheck {
    fn new(check_id: u8) -> Self {
        match check_id {
            0x01 => Self::Crc32(Crc32::new()),
            0x04 => Self::Crc64(Crc64::new()),
            0x0A => Self::Sha256(Box::new(Sha256::new())),
            _ => Self::Unverified,
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Unverified => {}
            Self::Crc32(c) => c.update(data),
            Self::Crc64(c) => c.update(data),
            Self::Sha256(s) => s.update_mut(data),
        }
    }

    fn matches(&self, stored: &[u8]) -> bool {
        match self {
            Self::Unverified => true,
            Self::Crc32(c) => stored == c.finalize().to_le_bytes(),
            Self::Crc64(c) => stored == c.finalize().to_le_bytes(),
            Self::Sha256(s) => stored == (**s).finalize(),
        }
    }
}

const fn check_size_for(check_id: u8) -> usize {
    match check_id {
        0x00 => 0,
        0x01..=0x03 => 4,
        0x04..=0x06 => 8,
        0x07..=0x09 => 16,
        0x0A..=0x0C => 32,
        _ => 64,
    }
}

fn varint_encode(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn varint_decode(buf: &[u8], pos: &mut usize) -> Result<Option<u64>, Error> {
    let start = *pos;
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    let mut i = start;
    loop {
        if i >= buf.len() {
            return Ok(None);
        }
        let b = buf[i];
        i += 1;
        if shift >= 63 && (b as u64) >> (63 - shift.min(63)) != 0 {
            return Err(Error::Corrupt);
        }
        value |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            if b == 0 && i - start > 1 {
                return Err(Error::Corrupt);
            }
            *pos = i;
            return Ok(Some(value));
        }
        shift += 7;
        if shift > 63 {
            return Err(Error::Corrupt);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncoderConfig {
    pub level: u8,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self { level: 6 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecoderConfig {
    pub max_dict_size: u64,
}

impl DecoderConfig {
    pub const fn new() -> Self {
        Self {
            max_dict_size: DEFAULT_MAX_DICT_SIZE,
        }
    }

    pub const fn with_max_dict_size(bytes: u64) -> Self {
        Self {
            max_dict_size: bytes,
        }
    }
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Xz;

impl Algorithm for Xz {
    const NAME: &'static str = "xz";
    type Encoder = Encoder;
    type Decoder = Decoder;
    type EncoderConfig = EncoderConfig;
    type DecoderConfig = DecoderConfig;
    fn encoder_with(c: Self::EncoderConfig) -> Encoder {
        Encoder::with_config(c)
    }
    fn decoder_with(c: Self::DecoderConfig) -> Decoder {
        Decoder::with_config(c)
    }
}

fn build_stream_header() -> [u8; 12] {
    let crc = crc32(&STREAM_FLAGS).to_le_bytes();
    [
        STREAM_MAGIC[0],
        STREAM_MAGIC[1],
        STREAM_MAGIC[2],
        STREAM_MAGIC[3],
        STREAM_MAGIC[4],
        STREAM_MAGIC[5],
        STREAM_FLAGS[0],
        STREAM_FLAGS[1],
        crc[0],
        crc[1],
        crc[2],
        crc[3],
    ]
}

fn build_block_header(dict_flag: u8, bcj: Option<Branch>) -> Vec<u8> {
    let body_then_pad = {
        let total = 12usize;
        let mut h = Vec::with_capacity(total);
        h.push(0x02); // (0x02 + 1) * 4 = 12
        h.push(u8::from(bcj.is_some()));
        if let Some(arch) = bcj {
            h.extend_from_slice(&[arch as u8, 0]); // default start offset
        }
        h.push(FILTER_ID_LZMA2);
        h.push(0x01); // size of filter properties = 1 byte
        h.push(dict_flag);
        while h.len() < total - 4 {
            h.push(0x00);
        }
        h
    };
    let mut out = body_then_pad;
    let crc = crc32(&out).to_le_bytes();
    out.extend_from_slice(&crc);
    debug_assert_eq!(out.len() % 4, 0);
    out
}

fn build_stream_footer(index_size: u32) -> [u8; 12] {
    debug_assert!(index_size >= 4 && index_size.is_multiple_of(4));
    let stored_back = (index_size / 4) - 1;
    let back_le = stored_back.to_le_bytes();
    let mut body = [0u8; 6];
    body[..4].copy_from_slice(&back_le);
    body[4] = STREAM_FLAGS[0];
    body[5] = STREAM_FLAGS[1];
    let crc = crc32(&body).to_le_bytes();
    [
        crc[0],
        crc[1],
        crc[2],
        crc[3],
        body[0],
        body[1],
        body[2],
        body[3],
        body[4],
        body[5],
        FOOTER_MAGIC[0],
        FOOTER_MAGIC[1],
    ]
}

fn build_index(records: &[(u64, u64)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x00); // Index Indicator
    varint_encode(records.len() as u64, &mut body);
    for &(unpadded, uncompressed) in records {
        varint_encode(unpadded, &mut body);
        varint_encode(uncompressed, &mut body);
    }
    while body.len() % 4 != 0 {
        body.push(0x00);
    }
    let crc = crc32(&body).to_le_bytes();
    body.extend_from_slice(&crc);
    debug_assert_eq!(body.len() % 4, 0);
    body
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EncPhase {
    StreamHeader,
    BlockHeader,
    Body,
    DrainPending,
    BlockTrailer,
    Tail,
    Done,
}

#[derive(Clone, Copy, Debug)]
pub enum Branch { X86 = 4, Arm64 = 10 }

pub struct Encoder {
    branch: Option<Branch>,
    filter: Option<Box<dyn crate::Encoder>>,
    phase: EncPhase,
    pending: Vec<u8>,
    pending_idx: usize,
    stream: Option<Lzma2StreamEncoder>,
    staged_input: Vec<u8>,
    stream_finished: bool,
    check: Crc32,
    uncompressed_total: u64,
    compressed_payload_bytes: u64,
    block_header_len: u64,
    enc_params: EncoderParams,
    dict_size: u32,
}

impl Encoder {
    pub fn new() -> Self {
        Self::with_config(EncoderConfig::default())
    }

    pub fn with_config(config: EncoderConfig) -> Self {
        let header = build_stream_header();
        let mut pending = Vec::with_capacity(12);
        pending.extend_from_slice(&header);
        Self {
            branch: None,
            filter: None,
            phase: EncPhase::StreamHeader,
            pending,
            pending_idx: 0,
            stream: None,
            staged_input: Vec::new(),
            stream_finished: false,
            check: Crc32::new(),
            uncompressed_total: 0,
            compressed_payload_bytes: 0,
            block_header_len: build_block_header(dict_prop_byte(LZMA2_DICT_SIZE), None).len() as u64,
            enc_params: EncoderParams::from_level(config.level),
            dict_size: LZMA2_DICT_SIZE,
        }
    }

    #[must_use]
    pub fn with_dict_size(mut self, bytes: u32) -> Self {
        self.dict_size = encoder_dict_size(bytes);
        self.raw_reset();
        self
    }

    pub const fn dict_size(&self) -> u32 {
        self.dict_size
    }

    pub fn with_bcj(mut self, arch: Branch) -> Self {
        self.branch = Some(arch);
        self.raw_reset();
        self
    }

    fn push_chunk(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.staged_input.extend_from_slice(bytes);
            let chunks = self.stream().push(bytes);
            self.stage_chunks(chunks);
        }
    }

    fn block_header(&self) -> Vec<u8> {
        build_block_header(dict_prop_byte(self.dict_size), self.branch)
    }

    fn drain_pending(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        while self.pending_idx < self.pending.len() && *written < output.len() {
            output[*written] = self.pending[self.pending_idx];
            *written += 1;
            self.pending_idx += 1;
        }
        if self.pending_idx >= self.pending.len() {
            self.pending.clear();
            self.pending_idx = 0;
            true
        } else {
            false
        }
    }

    fn stream(&mut self) -> &mut Lzma2StreamEncoder {
        self.stream
            .get_or_insert_with(|| Lzma2StreamEncoder::new(self.dict_size, self.enc_params))
    }

    fn stage_chunks(&mut self, chunks: Vec<Lzma2Chunk>) {
        for chunk in chunks {
            let n = chunk.uncomp_len;
            debug_assert!(self.staged_input.len() >= n);
            let data: Vec<u8> = self.staged_input.drain(..n).collect();

            self.uncompressed_total += n as u64;
            match chunk.body {
                Some(ref body) => {
                    self.stage_compressed_chunk(&data, body, chunk.reset_dict, chunk.reset_state)
                }
                None => self.stage_uncompressed_chunk(&data, chunk.reset_dict),
            }
        }
    }

    fn stage_compressed_chunk(
        &mut self,
        data: &[u8],
        compressed: &[u8],
        reset_dict: bool,
        reset_state: bool,
    ) {
        debug_assert!(!data.is_empty() && data.len() <= 1 << 21);
        debug_assert!(!compressed.is_empty() && compressed.len() <= 65_536);

        let uncomp_size_minus_1 = (data.len() - 1) as u32; // 0..=2^21-1
        let uncomp_top = ((uncomp_size_minus_1 >> 16) & 0x1F) as u8;
        let base: u8 = if reset_dict {
            0xE0
        } else if reset_state {
            0xC0
        } else {
            0x80
        };
        let control: u8 = base | uncomp_top;
        let has_props = control & 0x40 != 0;

        let uncomp_mid = ((uncomp_size_minus_1 >> 8) & 0xFF) as u8;
        let uncomp_lo = (uncomp_size_minus_1 & 0xFF) as u8;
        let comp_size_minus_1 = (compressed.len() - 1) as u16;
        let comp_hi = (comp_size_minus_1 >> 8) as u8;
        let comp_lo = (comp_size_minus_1 & 0xFF) as u8;

        let header_len = 5 + has_props as usize;
        self.pending.reserve(header_len + compressed.len());
        self.pending.push(control);
        self.pending.push(uncomp_mid);
        self.pending.push(uncomp_lo);
        self.pending.push(comp_hi);
        self.pending.push(comp_lo);
        if has_props {
            self.pending.push(LZMA2_PROPS_BYTE);
        }
        self.pending.extend_from_slice(compressed);
        self.pending_idx = 0;
        self.compressed_payload_bytes += (header_len + compressed.len()) as u64;
    }

    fn stage_uncompressed_chunk(&mut self, data: &[u8], reset_dict: bool) {
        debug_assert!(!data.is_empty() && data.len() <= LZMA2_CHUNK_MAX);
        let control: u8 = if reset_dict { 0x01 } else { 0x02 };
        let size_minus_1 = (data.len() - 1) as u16;
        self.pending.reserve(3 + data.len());
        self.pending.push(control);
        self.pending.push((size_minus_1 >> 8) as u8);
        self.pending.push((size_minus_1 & 0xFF) as u8);
        self.pending.extend_from_slice(data);
        self.pending_idx = 0;
        self.compressed_payload_bytes += 3 + data.len() as u64;
    }

    fn stage_block_trailer(&mut self) {
        self.pending.push(0x00);
        self.compressed_payload_bytes += 1;

        let unpadded_no_pad = self.block_header_len + self.compressed_payload_bytes + 4;
        let pad = (4 - (unpadded_no_pad % 4) as usize) % 4;
        for _ in 0..pad {
            self.pending.push(0x00);
        }

        let check = self.check.finalize().to_le_bytes();
        self.pending.extend_from_slice(&check);

        self.pending_idx = 0;
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawEncoder for Encoder {
    fn raw_encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut consumed = 0usize;
        let mut written = 0usize;

        loop {
            let init_c = consumed;
            let init_w = written;
            let init_phase = self.phase;

            match self.phase {
                EncPhase::StreamHeader => {
                    if self.drain_pending(output, &mut written) {
                        let bh = self.block_header();
                        self.pending.extend_from_slice(&bh);
                        self.pending_idx = 0;
                        self.phase = EncPhase::BlockHeader;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::BlockHeader => {
                    if self.drain_pending(output, &mut written) {
                        self.phase = EncPhase::Body;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::Body => {
                    if self.pending_idx < self.pending.len() {
                        self.phase = EncPhase::DrainPending;
                    } else if consumed < input.len() {
                        let take = (input.len() - consumed).min(LZMA2_CHUNK_MAX);
                        let slice = &input[consumed..consumed + take];
                        if let Some(filter) = self.filter.as_mut() {
                            let mut buf = [0; 8192];
                            let (p, _) = filter.encode(slice, &mut buf)?;
                            self.check.update(&slice[..p.consumed]);
                            self.push_chunk(&buf[..p.written]);
                            consumed += p.consumed;
                        } else {
                            self.check.update(slice);
                            self.push_chunk(slice);
                            consumed += take;
                        }
                        if self.pending_idx < self.pending.len() {
                            self.phase = EncPhase::DrainPending;
                        }
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::DrainPending => {
                    if self.drain_pending(output, &mut written) {
                        self.phase = EncPhase::Body;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                _ => {
                    return Ok(RawProgress {
                        consumed,
                        written,
                        done: false,
                    });
                }
            }

            if consumed == init_c && written == init_w && self.phase == init_phase {
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: false,
                });
            }
        }
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut written = 0usize;

        loop {
            let init_w = written;
            let init_phase = self.phase;

            match self.phase {
                EncPhase::StreamHeader => {
                    if self.drain_pending(output, &mut written) {
                        let bh = self.block_header();
                        self.pending.extend_from_slice(&bh);
                        self.pending_idx = 0;
                        self.phase = EncPhase::BlockHeader;
                    } else {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::BlockHeader => {
                    if self.drain_pending(output, &mut written) {
                        self.phase = EncPhase::Body;
                    } else {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::Body => {
                    if self.pending_idx < self.pending.len() {
                        self.phase = EncPhase::DrainPending;
                    } else {
                        if let Some(mut filter) = self.filter.take() {
                            let mut buf = [0; 8192];
                            loop {
                                let (p, status) = filter.finish(&mut buf)?;
                                self.push_chunk(&buf[..p.written]);
                                if status == Status::StreamEnd { break; }
                                if p.written == 0 { return Err(Error::OutputTooSmall); }
                            }
                        }
                        if self.stream.is_some() && !self.stream_finished {
                            let chunks = self.stream().finish();
                            self.stream_finished = true;
                            self.stage_chunks(chunks);
                        }
                        if self.pending_idx < self.pending.len() {
                            self.phase = EncPhase::DrainPending;
                        } else {
                            self.stage_block_trailer();
                            self.phase = EncPhase::BlockTrailer;
                        }
                    }
                }
                EncPhase::DrainPending => {
                    if self.drain_pending(output, &mut written) {
                        self.phase = EncPhase::Body;
                    } else {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::BlockTrailer => {
                    if self.drain_pending(output, &mut written) {
                        let unpadded_size =
                            self.block_header_len + self.compressed_payload_bytes + 4;
                        let idx = build_index(&[(unpadded_size, self.uncompressed_total)]);
                        let footer = build_stream_footer(idx.len() as u32);
                        self.pending.extend_from_slice(&idx);
                        self.pending.extend_from_slice(&footer);
                        self.pending_idx = 0;
                        self.phase = EncPhase::Tail;
                    } else {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                }
                EncPhase::Tail => {
                    if self.drain_pending(output, &mut written) {
                        self.phase = EncPhase::Done;
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: true,
                        });
                    }
                    return Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: false,
                    });
                }
                EncPhase::Done => {
                    return Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: true,
                    });
                }
            }

            if written == init_w && self.phase == init_phase {
                if matches!(self.phase, EncPhase::Done) {
                    return Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: true,
                    });
                }
                return Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: false,
                });
            }
        }
    }

    fn raw_flush(&mut self, output: &mut [u8], mode: Flush) -> Result<RawProgress, Error> {
        let mut written = 0usize;
        loop {
            match self.phase {
                EncPhase::StreamHeader | EncPhase::BlockHeader => {
                    if self.stream.is_none() {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: true,
                        });
                    }
                    if !self.drain_pending(output, &mut written) {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                    if self.phase == EncPhase::StreamHeader {
                        let bh = self.block_header();
                        self.pending.extend_from_slice(&bh);
                        self.pending_idx = 0;
                        self.phase = EncPhase::BlockHeader;
                    } else {
                        self.phase = EncPhase::Body;
                    }
                }
                EncPhase::Body => {
                    if self.pending_idx < self.pending.len() {
                        self.phase = EncPhase::DrainPending;
                        continue;
                    }
                    if let Some(stream) = self.stream.as_mut() {
                        let chunks = stream.flush();
                        if mode == Flush::Full {
                            stream.reset_dict();
                        }
                        self.stage_chunks(chunks);
                    }
                    if self.pending_idx < self.pending.len() {
                        self.phase = EncPhase::DrainPending;
                    } else {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: true,
                        });
                    }
                }
                EncPhase::DrainPending => {
                    if !self.drain_pending(output, &mut written) {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                    self.phase = EncPhase::Body;
                }
                EncPhase::BlockTrailer | EncPhase::Tail | EncPhase::Done => {
                    return Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: true,
                    });
                }
            }
        }
    }

    fn raw_reset(&mut self) {
        let params = self.enc_params;
        let dict_size = self.dict_size;
        let header = build_stream_header();
        let mut pending = Vec::with_capacity(12);
        pending.extend_from_slice(&header);
        *self = Self {
            branch: self.branch,
            filter: self.branch.map(|arch| -> Box<dyn crate::Encoder> {
                match arch {
                    Branch::X86 => Box::new(crate::bcj::X86Encoder::default()),
                    Branch::Arm64 => Box::new(crate::bcj::Arm64Encoder::default()),
                }
            }),
            phase: EncPhase::StreamHeader,
            pending,
            pending_idx: 0,
            stream: None,
            staged_input: Vec::new(),
            stream_finished: false,
            check: Crc32::new(),
            uncompressed_total: 0,
            compressed_payload_bytes: 0,
            block_header_len: build_block_header(dict_prop_byte(dict_size), None).len() as u64,
            enc_params: params,
            dict_size,
        };
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DecPhase {
    StreamHeader,
    BlockOrIndex,
    BlockHeader,
    Lzma2Control,
    Lzma2Data,
    Lzma2CompHeader,
    Lzma2CompBuffer,
    Lzma2CompDrain,
    BlockPadding,
    BlockCheck,
    Index,
    StreamFooter,
    StreamPadding,
    Done,
}

pub struct Decoder {
    phase: DecPhase,
    scratch: Vec<u8>,
    scratch_want: usize,

    check_id: u8,

    block_header_size: usize,

    chunk_remaining: usize,

    block_header_size_seen: u64,
    block_compressed_seen: u64,
    block_uncompressed_seen: u64,
    block_compressed_declared: Option<u64>,
    block_uncompressed_declared: Option<u64>,

    check: BlockCheck,

    blocks: Vec<(u64, u64)>,

    index_buf: Vec<u8>,
    index_records_remaining: u64,
    index_records_total: u64,
    index_pos: usize,

    lzma2_dict_size: u32,
    lzma_core: Option<Box<LzmaCore>>,
    expecting_block_first_chunk: bool,
    lzma2_need_props: bool,
    comp_ctrl: u8,
    comp_uncomp_size: u32,
    comp_size: u32,
    comp_buf: Vec<u8>,
    comp_produced: usize,
    comp_range_ready: bool,
    comp_truncated: bool,
    last_props: u8,

    filters: Option<FilterChain>,

    stream_padding: u8,
    finishing: bool,

    max_dict_size: u64,

    mode: OutputMode,
    out_blocked: bool,

    poisoned: bool,
}

impl Decoder {
    pub fn new() -> Self {
        Self::with_config(DecoderConfig::new())
    }

    pub const fn max_dict_size(&self) -> u64 {
        self.max_dict_size
    }

    pub fn with_config(config: DecoderConfig) -> Self {
        Self {
            max_dict_size: effective_max_dict_size(config.max_dict_size),
            phase: DecPhase::StreamHeader,
            scratch: Vec::new(),
            scratch_want: 12,
            check_id: 0,
            block_header_size: 0,
            chunk_remaining: 0,
            block_header_size_seen: 0,
            block_compressed_seen: 0,
            block_uncompressed_seen: 0,
            block_compressed_declared: None,
            block_uncompressed_declared: None,
            check: BlockCheck::Unverified,
            blocks: Vec::new(),
            index_buf: Vec::new(),
            index_records_remaining: 0,
            index_records_total: 0,
            index_pos: 0,
            lzma2_dict_size: 0,
            lzma_core: None,
            expecting_block_first_chunk: false,
            lzma2_need_props: true,
            comp_ctrl: 0,
            comp_uncomp_size: 0,
            comp_size: 0,
            comp_buf: Vec::new(),
            comp_produced: 0,
            comp_range_ready: false,
            comp_truncated: false,
            last_props: 0,
            filters: None,
            stream_padding: 0,
            finishing: false,
            mode: OutputMode::default(),
            out_blocked: false,
            poisoned: false,
        }
    }

    fn direct(&self) -> bool {
        self.mode.is_contiguous() && self.filters.is_none()
    }

    fn block_dict_size(&self) -> usize {
        (self.lzma2_dict_size as usize).max(4096)
    }

    fn reset_dict_for_uncompressed(&mut self) {
        let dict_size = self.block_dict_size();
        let direct = self.direct();
        match self.lzma_core.as_mut() {
            Some(core) if core.dict_capacity() == dict_size => {
                core.reset_dict();
                if direct {
                    core.release_window();
                }
            }
            _ => {
                let props = Lzma2Props::parse(LZMA2_PROPS_BYTE).unwrap_or(Lzma2Props {
                    lc: 3,
                    lp: 0,
                    pb: 2,
                });
                self.lzma_core = Some(Box::new(LzmaCore::new(props, dict_size)));
                self.last_props = LZMA2_PROPS_BYTE;
            }
        }
    }

    fn feed_uncompressed_dict(&mut self, src: &[u8]) {
        let direct = self.direct();
        if let Some(core) = self.lzma_core.as_mut() {
            if direct {
                core.append_contiguous(src.len());
            } else {
                core.append_literals(src);
            }
        }
    }

    fn drain_filtered(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        let Some(chain) = self.filters.as_mut() else {
            return true;
        };
        let ready = chain.ready();
        let take = ready.len().min(output.len() - *written);
        output[*written..*written + take].copy_from_slice(&ready[..take]);
        self.check.update(&ready[..take]);
        chain.consume(take);
        self.block_uncompressed_seen += take as u64;
        *written += take;
        chain.ready().is_empty()
    }

    fn poison(&mut self, e: Error) -> Error {
        self.poisoned = true;
        e
    }

    fn drain_window(&mut self, output: &mut [u8], written: &mut usize) {
        let Some(core) = self.lzma_core.as_mut() else {
            return;
        };
        while core.ahead() > 0 && *written < output.len() {
            let src = core.peek_ahead((output.len() - *written).min(DRAIN_PIECE));
            let take = src.len();
            let dst = &mut output[*written..*written + take];
            dst.copy_from_slice(src);
            core.take_ahead(take);
            self.check.update(dst);
            self.block_uncompressed_seen += take as u64;
            *written += take;
        }
    }

    fn block_within_declared_sizes(&self) -> bool {
        self.block_compressed_declared
            .is_none_or(|n| self.block_compressed_seen <= n)
            && self
                .block_uncompressed_declared
                .is_none_or(|n| self.block_uncompressed_seen <= n)
    }

    fn index_take(&mut self, input: &[u8], consumed: &mut usize, n: usize) -> bool {
        let take = n.min(input.len() - *consumed);
        self.index_buf
            .extend_from_slice(&input[*consumed..*consumed + take]);
        *consumed += take;
        take > 0
    }

    fn fill_scratch(&mut self, input: &[u8], consumed: &mut usize) -> bool {
        let need = self.scratch_want.saturating_sub(self.scratch.len());
        let take = need.min(input.len() - *consumed);
        if take > 0 {
            self.scratch
                .extend_from_slice(&input[*consumed..*consumed + take]);
            *consumed += take;
        }
        self.scratch.len() >= self.scratch_want
    }

    fn parse_stream_header(&mut self) -> Result<(), Error> {
        if self.scratch[..6] != STREAM_MAGIC {
            return Err(self.poison(Error::BadHeader));
        }
        if self.scratch[6] != 0 {
            return Err(self.poison(Error::Unsupported));
        }
        let check_id = self.scratch[7];
        if check_id & 0xF0 != 0 {
            return Err(self.poison(Error::Unsupported));
        }
        self.check_id = check_id;

        let stored_crc = u32::from_le_bytes([
            self.scratch[8],
            self.scratch[9],
            self.scratch[10],
            self.scratch[11],
        ]);
        if stored_crc != crc32(&self.scratch[6..8]) {
            return Err(self.poison(Error::ChecksumMismatch));
        }
        Ok(())
    }

    fn check_size(&self) -> usize {
        check_size_for(self.check_id)
    }

    fn parse_block_header(&mut self) -> Result<(), Error> {
        let total = self.scratch.len();
        debug_assert_eq!(total, self.block_header_size);
        let stored = u32::from_le_bytes([
            self.scratch[total - 4],
            self.scratch[total - 3],
            self.scratch[total - 2],
            self.scratch[total - 1],
        ]);
        if stored != crc32(&self.scratch[..total - 4]) {
            return Err(self.poison(Error::ChecksumMismatch));
        }
        let flags = self.scratch[1];
        let num_filters = ((flags & 0x03) + 1) as usize;
        if flags & 0x3C != 0 {
            return Err(self.poison(Error::Unsupported));
        }
        let has_compressed_size = flags & 0x40 != 0;
        let has_uncompressed_size = flags & 0x80 != 0;

        let mut cur = 2usize;
        let body_end = total - 4; // before CRC

        self.block_compressed_declared = None;
        self.block_uncompressed_declared = None;
        if has_compressed_size {
            let Ok(Some(size)) = varint_decode(&self.scratch[..body_end], &mut cur) else {
                return Err(self.poison(Error::Corrupt));
            };
            let max = (i64::MAX as u64) - (total + self.check_size() + 3) as u64;
            if size == 0 || size > max {
                return Err(self.poison(Error::Corrupt));
            }
            self.block_compressed_declared = Some(size);
        }
        if has_uncompressed_size {
            let Ok(Some(size)) = varint_decode(&self.scratch[..body_end], &mut cur) else {
                return Err(self.poison(Error::Corrupt));
            };
            self.block_uncompressed_declared = Some(size);
        }
        let mut chain: [(u64, &[u8]); 3] = [(0, &[]); 3];
        let mut chain_len = 0;
        let mut lzma2_props: &[u8] = &[];
        for i in 0..num_filters {
            let Some(id) = varint_decode(&self.scratch[..body_end], &mut cur)? else {
                return Err(self.poison(Error::Corrupt));
            };
            let Some(size) = varint_decode(&self.scratch[..body_end], &mut cur)? else {
                return Err(self.poison(Error::Corrupt));
            };
            if size > (body_end - cur) as u64 {
                return Err(self.poison(Error::Corrupt));
            }
            let props = &self.scratch[cur..cur + size as usize];
            cur += size as usize;
            if i + 1 < num_filters {
                if id == FILTER_ID_LZMA2 as u64 {
                    return Err(self.poison(Error::Unsupported));
                }
                chain[chain_len] = (id, props);
                chain_len += 1;
            } else if id == FILTER_ID_LZMA2 as u64 {
                lzma2_props = props;
            } else {
                return Err(self.poison(Error::Unsupported));
            }
        }
        let filters = if chain_len > 0 {
            Some(FilterChain::new(&chain[..chain_len]))
        } else {
            None
        };
        let [dict_flag] = *lzma2_props else {
            return Err(self.poison(Error::Unsupported));
        };
        self.filters = match filters.transpose() {
            Ok(f) => f,
            Err(e) => return Err(self.poison(e)),
        };
        if dict_flag & 0xC0 != 0 {
            return Err(self.poison(Error::Unsupported));
        }
        match lzma2_dict_size(dict_flag) {
            Ok(v) => self.lzma2_dict_size = v,
            Err(e) => return Err(self.poison(e)),
        }
        if !self.direct() && self.block_dict_size() as u64 > self.max_dict_size {
            return Err(self.poison(Error::Unsupported));
        }
        while cur < body_end {
            if self.scratch[cur] != 0 {
                return Err(self.poison(Error::Corrupt));
            }
            cur += 1;
        }
        Ok(())
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    fn run(&mut self, input: &[u8], output: &mut [u8], start: usize) -> Result<RawProgress, Error> {
        self.out_blocked = false;
        let mut consumed = 0usize;
        let mut written = start;

        loop {
            let init_c = consumed;
            let init_w = written;
            let init_phase = self.phase;

            if !self.drain_filtered(output, &mut written) {
                if !self.block_within_declared_sizes() {
                    return Err(self.poison(Error::Corrupt));
                }
                self.out_blocked = true;
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: false,
                });
            }

            if !self.block_within_declared_sizes() {
                return Err(self.poison(Error::Corrupt));
            }

            match self.phase {
                DecPhase::StreamHeader => {
                    let filled = self.fill_scratch(input, &mut consumed);
                    if self.scratch.len() >= 6 && self.scratch[..6] != STREAM_MAGIC {
                        return Err(self.poison(Error::BadHeader));
                    }
                    if filled {
                        self.parse_stream_header()?;
                        self.scratch.clear();
                        self.scratch_want = 1; // peek first byte after header
                        self.phase = DecPhase::BlockOrIndex;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::BlockOrIndex => {
                    if self.fill_scratch(input, &mut consumed) {
                        let first = self.scratch[0];
                        if first == 0x00 {
                            self.index_buf.clear();
                            self.index_buf.push(0x00);
                            self.scratch.clear();
                            self.scratch_want = 1;
                            self.index_records_total = 0;
                            self.index_records_remaining = u64::MAX; // not yet known
                            self.index_pos = 1; // ready to parse NumRecords
                            self.phase = DecPhase::Index;
                        } else {
                            self.block_header_size = ((first as usize) + 1) * 4;
                            self.scratch_want = self.block_header_size;
                            self.block_header_size_seen = self.block_header_size as u64;
                            self.block_compressed_seen = 0;
                            self.block_uncompressed_seen = 0;
                            self.check = BlockCheck::new(self.check_id);
                            self.expecting_block_first_chunk = true;
                            self.lzma2_need_props = true;
                            self.phase = DecPhase::BlockHeader;
                        }
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::BlockHeader => {
                    if self.fill_scratch(input, &mut consumed) {
                        self.parse_block_header()?;
                        self.scratch.clear();
                        self.scratch_want = 1;
                        self.phase = DecPhase::Lzma2Control;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::Lzma2Control => {
                    if self.scratch.is_empty() {
                        self.scratch_want = 1;
                        if !self.fill_scratch(input, &mut consumed) {
                            return Ok(RawProgress {
                                consumed,
                                written,
                                done: false,
                            });
                        }
                    }
                    let control = self.scratch[0];
                    if control == 0x00 {
                        self.block_compressed_seen += 1;
                        self.scratch.clear();
                        if self
                            .block_compressed_declared
                            .is_some_and(|n| n != self.block_compressed_seen)
                        {
                            return Err(self.poison(Error::Corrupt));
                        }
                        let unpadded_no_pad = self.block_header_size_seen
                            + self.block_compressed_seen
                            + self.check_size() as u64;
                        let pad = (4 - (unpadded_no_pad % 4) as usize) % 4;
                        self.scratch_want = pad;
                        if let Some(chain) = self.filters.as_mut()
                            && let Err(e) = chain.finish()
                        {
                            return Err(self.poison(e));
                        }
                        self.comp_buf = Vec::new();
                        self.phase = DecPhase::BlockPadding;
                    } else if control == 0x01 || control == 0x02 {
                        if self.expecting_block_first_chunk && control != 0x01 {
                            return Err(self.poison(Error::Corrupt));
                        }
                        if control == 0x01 {
                            self.reset_dict_for_uncompressed();
                            self.lzma2_need_props = true;
                        }
                        self.expecting_block_first_chunk = false;
                        self.scratch_want = 3;
                        if !self.fill_scratch(input, &mut consumed) {
                            return Ok(RawProgress {
                                consumed,
                                written,
                                done: false,
                            });
                        }
                        self.block_compressed_seen += 3;
                        let len =
                            (((self.scratch[1] as usize) << 8) | self.scratch[2] as usize) + 1;
                        let _ = control; // chunk type is informational only
                        self.chunk_remaining = len;
                        self.scratch.clear();
                        self.scratch_want = 0;
                        self.phase = DecPhase::Lzma2Data;
                    } else if control >= 0x80 {
                        if self.expecting_block_first_chunk && control < 0xE0 {
                            return Err(self.poison(Error::Corrupt));
                        }
                        if control >= 0xC0 {
                            self.lzma2_need_props = false;
                        } else if self.lzma2_need_props {
                            return Err(self.poison(Error::Corrupt));
                        }
                        self.comp_ctrl = control;
                        let needs_props = (control & 0x40) != 0; // bit 6 set
                        self.scratch_want = if needs_props { 6 } else { 5 };
                        self.phase = DecPhase::Lzma2CompHeader;
                    } else {
                        return Err(self.poison(Error::Corrupt));
                    }
                }
                DecPhase::Lzma2CompHeader => {
                    if !self.fill_scratch(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let control = self.scratch[0];
                    let needs_props = (control & 0x40) != 0;
                    let header_len = self.scratch.len();
                    let uncomp_top = (control & 0x1F) as u32;
                    let uncomp_mid = self.scratch[1] as u32;
                    let uncomp_lo = self.scratch[2] as u32;
                    let uncomp_size = ((uncomp_top << 16) | (uncomp_mid << 8) | uncomp_lo) + 1;
                    let comp_hi = self.scratch[3] as u32;
                    let comp_lo = self.scratch[4] as u32;
                    let comp_size = ((comp_hi << 8) | comp_lo) + 1;
                    self.comp_uncomp_size = uncomp_size;
                    self.comp_size = comp_size;
                    self.block_compressed_seen += header_len as u64;
                    if self
                        .block_compressed_declared
                        .is_some_and(|n| n - n.min(self.block_compressed_seen) < comp_size as u64)
                    {
                        return Err(self.poison(Error::Corrupt));
                    }

                    let reset_bits = (control >> 5) & 0x03;
                    if reset_bits == 0b11 {
                        let props_byte = self.scratch[5];
                        let props = match Lzma2Props::parse(props_byte) {
                            Ok(p) => p,
                            Err(e) => return Err(self.poison(e)),
                        };
                        let dict_size = self.block_dict_size();
                        let direct = self.direct();
                        match self.lzma_core.as_mut() {
                            Some(core) if core.dict_capacity() == dict_size => {
                                core.reset_full(props);
                                if direct {
                                    core.release_window();
                                }
                            }
                            _ => {
                                self.lzma_core = Some(Box::new(LzmaCore::new(props, dict_size)));
                            }
                        }
                        self.last_props = props_byte;
                    } else if reset_bits == 0b10 {
                        let props_byte = self.scratch[5];
                        let props = match Lzma2Props::parse(props_byte) {
                            Ok(p) => p,
                            Err(e) => return Err(self.poison(e)),
                        };
                        if self.lzma_core.is_none() {
                            return Err(self.poison(Error::Corrupt));
                        }
                        let core_ref = self.lzma_core.as_mut().unwrap();
                        core_ref.replace_props(props);
                        core_ref.reset_state();
                        self.last_props = props_byte;
                    } else if reset_bits == 0b01 {
                        let _ = needs_props;
                        if self.lzma_core.is_none() {
                            return Err(self.poison(Error::Corrupt));
                        }
                        self.lzma_core.as_mut().unwrap().reset_state();
                    } else {
                        if self.lzma_core.is_none() {
                            return Err(self.poison(Error::Corrupt));
                        }
                    }

                    self.expecting_block_first_chunk = false;
                    self.scratch.clear();
                    self.comp_buf.clear();
                    self.comp_produced = 0;
                    self.comp_range_ready = false;
                    self.scratch_want = 0;
                    self.phase = DecPhase::Lzma2CompBuffer;
                }
                DecPhase::Lzma2CompBuffer => {
                    let need = self.comp_size as usize - self.comp_buf.len();
                    let take = need.min(input.len() - consumed);
                    if take > 0 {
                        self.comp_buf
                            .extend_from_slice(&input[consumed..consumed + take]);
                        consumed += take;
                    }
                    let complete = self.comp_buf.len() == self.comp_size as usize;
                    let cut_short = !complete && self.finishing && consumed == input.len();
                    let margin = if complete || cut_short {
                        0
                    } else {
                        IN_REQUIRED
                    };
                    if self.direct() {
                        let uncomp = self.comp_uncomp_size as usize;
                        let before = written;
                        let mut no_room = false;
                        if !self.comp_truncated {
                            let Some(core) = self.lzma_core.as_mut() else {
                                return Err(self.poison(Error::Corrupt));
                            };
                            if !self.comp_range_ready && (complete || self.comp_buf.len() >= 5) {
                                if let Err(e) = core.init_range(&self.comp_buf) {
                                    return Err(self.poison(e));
                                }
                                self.comp_range_ready = true;
                            }
                            if self.comp_range_ready {
                                let r = core.decode_contiguous(
                                    &self.comp_buf,
                                    output,
                                    &mut written,
                                    uncomp - self.comp_produced,
                                    margin,
                                );
                                let n = written - before;
                                self.comp_produced += n;
                                self.check.update(&output[before..written]);
                                self.block_uncompressed_seen += n as u64;
                                match r {
                                    Ok(()) => {
                                        no_room = self.comp_produced < uncomp
                                            && written == output.len()
                                            && core.can_continue(&self.comp_buf, margin);
                                    }
                                    Err(Error::UnexpectedEnd) if cut_short => {}
                                    Err(e) => return Err(self.poison(e)),
                                }
                            }
                            if cut_short && !no_room {
                                self.comp_truncated = true;
                            }
                        }
                        if complete && self.comp_produced == uncomp {
                            if let Some(core) = self.lzma_core.as_mut()
                                && let Err(e) = core.finish_chunk(&self.comp_buf)
                            {
                                return Err(self.poison(e));
                            }
                            self.block_compressed_seen += self.comp_size as u64;
                            self.scratch.clear();
                            self.scratch_want = 1;
                            self.phase = DecPhase::Lzma2Control;
                        } else if written == before {
                            self.out_blocked = no_room;
                            return Ok(RawProgress {
                                consumed,
                                written,
                                done: false,
                            });
                        }
                        continue;
                    }
                    let before = self.comp_produced;
                    let uncomp = self.comp_uncomp_size as usize;
                    if !self.comp_truncated {
                        let Some(core) = self.lzma_core.as_mut() else {
                            return Err(self.poison(Error::Corrupt));
                        };
                        if !self.comp_range_ready && (complete || self.comp_buf.len() >= 5) {
                            if let Err(e) = core.init_range(&self.comp_buf) {
                                return Err(self.poison(e));
                            }
                            self.comp_range_ready = true;
                        }
                        if self.comp_range_ready {
                            let unfiltered = self.filters.is_none();
                            loop {
                                let room = output.len() - written;
                                let step = if unfiltered && room > 0 {
                                    room.min(DECODE_STEP)
                                } else {
                                    usize::MAX
                                };
                                let left = uncomp - self.comp_produced;
                                let got = self.comp_produced;
                                let Some(core) = self.lzma_core.as_mut() else {
                                    return Err(self.poison(Error::Corrupt));
                                };
                                match core.decode_ahead(
                                    &self.comp_buf,
                                    left,
                                    margin,
                                    step,
                                    &mut self.comp_produced,
                                ) {
                                    Ok(()) => {}
                                    Err(Error::UnexpectedEnd) if cut_short => {}
                                    Err(e) => return Err(self.poison(e)),
                                }
                                if unfiltered {
                                    self.drain_window(output, &mut written);
                                }
                                if step >= left || self.comp_produced - got < step {
                                    break;
                                }
                            }
                        }
                        if cut_short {
                            self.comp_truncated = true;
                        }
                    }
                    if complete && self.comp_produced == uncomp {
                        if let Some(core) = self.lzma_core.as_mut()
                            && let Err(e) = core.finish_chunk(&self.comp_buf)
                        {
                            return Err(self.poison(e));
                        }
                        self.block_compressed_seen += self.comp_size as u64;
                    } else if self.comp_produced == before {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.phase = DecPhase::Lzma2CompDrain;
                }
                DecPhase::Lzma2CompDrain => {
                    let Some(core) = self.lzma_core.as_mut() else {
                        return Err(self.poison(Error::Corrupt));
                    };
                    if let Some(chain) = self.filters.as_mut() {
                        while core.ahead() > 0 {
                            let src = core.peek_ahead(usize::MAX);
                            let n = src.len();
                            if let Err(e) = chain.push(src) {
                                return Err(self.poison(e));
                            }
                            core.take_ahead(n);
                        }
                    }
                    self.drain_window(output, &mut written);
                    let Some(core) = self.lzma_core.as_ref() else {
                        return Err(self.poison(Error::Corrupt));
                    };
                    if core.ahead() > 0 {
                        self.out_blocked = true;
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    if self.comp_produced == self.comp_uncomp_size as usize
                        && self.comp_buf.len() == self.comp_size as usize
                    {
                        self.scratch.clear();
                        self.scratch_want = 1;
                        self.phase = DecPhase::Lzma2Control;
                    } else {
                        self.phase = DecPhase::Lzma2CompBuffer;
                    }
                }
                DecPhase::Lzma2Data => {
                    if self.filters.is_some() && self.chunk_remaining > 0 && consumed < input.len()
                    {
                        let take = self.chunk_remaining.min(input.len() - consumed);
                        let src = &input[consumed..consumed + take];
                        self.feed_uncompressed_dict(src);
                        if let Some(chain) = self.filters.as_mut()
                            && let Err(e) = chain.push(src)
                        {
                            return Err(self.poison(e));
                        }
                        self.block_compressed_seen += take as u64;
                        self.chunk_remaining -= take;
                        consumed += take;
                    }
                    while self.chunk_remaining > 0
                        && consumed < input.len()
                        && written < output.len()
                    {
                        let take = self
                            .chunk_remaining
                            .min(input.len() - consumed)
                            .min(output.len() - written);
                        let src = &input[consumed..consumed + take];
                        output[written..written + take].copy_from_slice(src);
                        self.check.update(src);
                        self.feed_uncompressed_dict(src);
                        self.block_compressed_seen += take as u64;
                        self.block_uncompressed_seen += take as u64;
                        self.chunk_remaining -= take;
                        consumed += take;
                        written += take;
                    }
                    if self.chunk_remaining == 0 {
                        self.scratch.clear();
                        self.scratch_want = 1;
                        self.phase = DecPhase::Lzma2Control;
                    } else {
                        self.out_blocked = consumed < input.len();
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::BlockPadding => {
                    if self
                        .block_uncompressed_declared
                        .is_some_and(|n| n != self.block_uncompressed_seen)
                    {
                        return Err(self.poison(Error::Corrupt));
                    }
                    if self.scratch_want == 0 {
                        self.scratch.clear();
                        self.scratch_want = self.check_size();
                        self.phase = DecPhase::BlockCheck;
                    } else if self.fill_scratch(input, &mut consumed) {
                        if self.scratch.iter().any(|&b| b != 0) {
                            return Err(self.poison(Error::Corrupt));
                        }
                        self.scratch.clear();
                        self.scratch_want = self.check_size();
                        self.phase = DecPhase::BlockCheck;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::BlockCheck => {
                    if self.scratch_want == 0 {
                        let unpadded_size = self.block_header_size_seen
                            + self.block_compressed_seen
                            + self.check_size() as u64;
                        self.blocks
                            .push((unpadded_size, self.block_uncompressed_seen));
                        self.filters = None;
                        self.scratch.clear();
                        self.scratch_want = 1;
                        self.phase = DecPhase::BlockOrIndex;
                    } else if self.fill_scratch(input, &mut consumed) {
                        if !self.check.matches(&self.scratch) {
                            return Err(self.poison(Error::ChecksumMismatch));
                        }
                        let unpadded_size = self.block_header_size_seen
                            + self.block_compressed_seen
                            + self.check_size() as u64;
                        self.blocks
                            .push((unpadded_size, self.block_uncompressed_seen));
                        self.filters = None;
                        self.scratch.clear();
                        self.scratch_want = 1;
                        self.phase = DecPhase::BlockOrIndex;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::Index => {

                    loop {
                        if self.index_records_remaining == u64::MAX {
                            let mut p = self.index_pos;
                            match varint_decode(&self.index_buf, &mut p) {
                                Ok(Some(n)) => {
                                    if n != self.blocks.len() as u64 {
                                        return Err(self.poison(Error::Corrupt));
                                    }
                                    self.index_records_total = n;
                                    self.index_records_remaining = n.saturating_mul(2);
                                    self.index_pos = p;
                                }
                                Ok(None) => {
                                    if !self.index_take(input, &mut consumed, 1) {
                                        break; // need more bytes
                                    }
                                }
                                Err(e) => return Err(self.poison(e)),
                            }
                        } else if self.index_records_remaining > 0 {
                            let mut p = self.index_pos;
                            match varint_decode(&self.index_buf, &mut p) {
                                Ok(Some(_v)) => {
                                    self.index_pos = p;
                                    self.index_records_remaining -= 1;
                                }
                                Ok(None) => {
                                    if !self.index_take(input, &mut consumed, 1) {
                                        break;
                                    }
                                }
                                Err(e) => return Err(self.poison(e)),
                            }
                        } else {
                            let body_len_so_far = self.index_pos;
                            let pad = (4 - (body_len_so_far % 4)) % 4;
                            let need_total = body_len_so_far + pad + 4;
                            if self.index_buf.len() < need_total {
                                let want = need_total - self.index_buf.len();
                                if !self.index_take(input, &mut consumed, want) {
                                    break;
                                }
                                continue;
                            }
                            for &b in &self.index_buf[body_len_so_far..body_len_so_far + pad] {
                                if b != 0 {
                                    return Err(self.poison(Error::Corrupt));
                                }
                            }
                            let crc_off = body_len_so_far + pad;
                            let stored = u32::from_le_bytes([
                                self.index_buf[crc_off],
                                self.index_buf[crc_off + 1],
                                self.index_buf[crc_off + 2],
                                self.index_buf[crc_off + 3],
                            ]);
                            if stored != crc32(&self.index_buf[..crc_off]) {
                                return Err(self.poison(Error::ChecksumMismatch));
                            }
                            if self.blocks.len() as u64 != self.index_records_total {
                                return Err(self.poison(Error::Corrupt));
                            }
                            let blocks_snapshot: Vec<(u64, u64)> = self.blocks.clone();
                            let mut p = 1usize;
                            let _n = match varint_decode(&self.index_buf, &mut p)? {
                                Some(n) => n,
                                None => return Err(self.poison(Error::Corrupt)),
                            };
                            for &(blk_unpadded, blk_uncompressed) in &blocks_snapshot {
                                let unpadded = match varint_decode(&self.index_buf, &mut p)? {
                                    Some(v) => v,
                                    None => return Err(self.poison(Error::Corrupt)),
                                };
                                let uncompressed = match varint_decode(&self.index_buf, &mut p)? {
                                    Some(v) => v,
                                    None => return Err(self.poison(Error::Corrupt)),
                                };
                                if unpadded != blk_unpadded || uncompressed != blk_uncompressed {
                                    return Err(self.poison(Error::TrailerMismatch));
                                }
                            }
                            let index_size = need_total as u32;
                            self.block_header_size = index_size as usize;
                            debug_assert_eq!(self.index_buf.len(), need_total);
                            self.index_buf = Vec::new();
                            self.scratch.clear();
                            self.scratch_want = 12;
                            self.phase = DecPhase::StreamFooter;
                            break;
                        }
                    }
                }
                DecPhase::StreamFooter => {
                    if self.fill_scratch(input, &mut consumed) {
                        let s = &self.scratch[..];
                        let crc_stored = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                        if crc_stored != crc32(&s[4..10]) {
                            return Err(self.poison(Error::ChecksumMismatch));
                        }
                        let back = u32::from_le_bytes([s[4], s[5], s[6], s[7]]);
                        let want_back = (self.block_header_size as u32 / 4) - 1;
                        if back != want_back {
                            return Err(self.poison(Error::TrailerMismatch));
                        }
                        if s[8] != STREAM_FLAGS[0] || s[9] != self.check_id {
                            return Err(self.poison(Error::Corrupt));
                        }
                        if s[10] != FOOTER_MAGIC[0] || s[11] != FOOTER_MAGIC[1] {
                            return Err(self.poison(Error::BadHeader));
                        }
                        self.scratch.clear();
                        self.stream_padding = 0;
                        self.phase = DecPhase::StreamPadding;
                    } else {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                }
                DecPhase::StreamPadding => {
                    if self.scratch.is_empty() {
                        while consumed < input.len() && input[consumed] == 0x00 {
                            self.stream_padding = (self.stream_padding + 1) % 4;
                            consumed += 1;
                        }
                    }
                    if consumed >= input.len() {
                        if !self.finishing {
                            return Ok(RawProgress {
                                consumed,
                                written,
                                done: false,
                            });
                        }
                        if self.stream_padding != 0 {
                            return Err(self.poison(Error::Corrupt));
                        }
                        self.scratch.clear();
                        self.lzma_core = None;
                        self.phase = DecPhase::Done;
                        continue;
                    }
                    if self.stream_padding != 0 {
                        return Err(self.poison(Error::Corrupt));
                    }
                    let mut i = consumed;
                    while self.scratch.len() < STREAM_MAGIC.len() && i < input.len() {
                        if input[i] != STREAM_MAGIC[self.scratch.len()] {
                            break;
                        }
                        self.scratch.push(input[i]);
                        i += 1;
                    }
                    if self.scratch.len() == STREAM_MAGIC.len() {
                        consumed = i;
                        self.blocks.clear();
                        self.scratch_want = 12;
                        self.phase = DecPhase::StreamHeader;
                    } else if i == input.len() {
                        consumed = i;
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    } else {
                        self.scratch.clear();
                        self.lzma_core = None;
                        self.phase = DecPhase::Done;
                        continue;
                    }
                }
                DecPhase::Done => {
                    return Ok(RawProgress {
                        consumed,
                        written,
                        done: true,
                    });
                }
            }

            if consumed == init_c && written == init_w && self.phase == init_phase {
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: false,
                });
            }
        }
    }
}

impl RawDecoder for Decoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        self.mode.enter_streaming()?;
        self.run(input, output, 0)
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        self.mode.enter_streaming()?;
        self.finishing = true;
        let empty: [u8; 0] = [];
        let p = self.run(&empty, output, 0)?;
        if matches!(self.phase, DecPhase::Done) {
            Ok(RawProgress {
                consumed: 0,
                written: p.written,
                done: true,
            })
        } else if output.is_empty() || p.written > 0 {
            Ok(RawProgress {
                consumed: 0,
                written: p.written,
                done: false,
            })
        } else {
            Err(self.poison(Error::UnexpectedEnd))
        }
    }

    fn raw_reset(&mut self) {
        *self = Self::with_config(DecoderConfig::with_max_dict_size(self.max_dict_size));
    }
}

impl ContiguousDecoder for Decoder {
    fn decode_contiguous(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        self.mode.enter_contiguous(output.len(), filled)?;
        let p = match self.run(input, output, filled) {
            Ok(p) => p,
            Err(e) => return Err(self.poison(e)),
        };
        let written = p.written - filled;
        self.mode.advance(written);
        let status = if p.done {
            Status::StreamEnd
        } else if self.out_blocked || p.consumed < input.len() {
            Status::OutputFull
        } else {
            Status::InputEmpty
        };
        Ok((
            Progress {
                consumed: p.consumed,
                written,
            },
            status,
        ))
    }

    fn finish_contiguous(
        &mut self,
        output: &mut [u8],
        filled: usize,
    ) -> Result<(Progress, Status), Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        self.mode.enter_contiguous(output.len(), filled)?;
        self.finishing = true;
        let p = match self.run(&[], output, filled) {
            Ok(p) => p,
            Err(e) => return Err(self.poison(e)),
        };
        let written = p.written - filled;
        self.mode.advance(written);
        let status = if matches!(self.phase, DecPhase::Done) {
            Status::StreamEnd
        } else if self.out_blocked || written > 0 {
            Status::OutputFull
        } else {
            return Err(self.poison(Error::UnexpectedEnd));
        };
        Ok((
            Progress {
                consumed: 0,
                written,
            },
            status,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lzma2_internal::lzma2_decoder::test_stats;
    use crate::traits::Decoder as _;
    use alloc::vec;

    /// Stream Header (no Check) + a Block Header declaring LZMA2 with the
    /// given dictionary-size flag, ready for LZMA2 chunks to be appended.
    fn stream_prefix(dict_flag: u8) -> Vec<u8> {
        let mut s = vec![0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x00];
        let c = crc32(&s[6..8]);
        s.extend_from_slice(&c.to_le_bytes());
        let mut bh = vec![0x02, 0x00, 0x21, 0x01, dict_flag, 0, 0, 0];
        let c = crc32(&bh);
        bh.extend_from_slice(&c.to_le_bytes());
        s.extend_from_slice(&bh);
        s
    }

    /// Feed all of `s`, returning the number of bytes decoded.
    fn decode_counting(s: &[u8]) -> usize {
        let mut dec = Decoder::new();
        let mut out = vec![0u8; 1 << 12];
        let (mut pos, mut total) = (0, 0);
        while pos < s.len() {
            let (p, _) = dec.decode(&s[pos..], &mut out).unwrap();
            pos += p.consumed;
            total += p.written;
            assert!(p.consumed != 0 || p.written != 0, "no progress");
        }
        total
    }

    /// Every `0x01` chunk used to drop the LZMA core and build a new one,
    /// allocating and zeroing the Block's whole declared dictionary (24 MiB
    /// here) for each 4 bytes of input.
    #[test]
    fn dict_reset_chunks_do_not_reallocate_the_dictionary() {
        let mut s = stream_prefix(25);
        for i in 0..2500u32 {
            s.extend_from_slice(&[0x01, 0x00, 0x00, i as u8]);
        }
        test_stats::reset();
        assert_eq!(decode_counting(&s), 2500);
        assert!(
            test_stats::cores_built() <= 1,
            "{}",
            test_stats::cores_built()
        );
        // 2500 bytes of output need nowhere near the declared 24 MiB.
        assert!(
            test_stats::dict_bytes() <= 1 << 16,
            "{}",
            test_stats::dict_bytes()
        );
    }

    /// The core (and its dictionary) used to be dropped at the end of every
    /// Block and rebuilt for the next one.
    #[test]
    fn core_is_kept_across_blocks() {
        let mut s = stream_prefix(25);
        s.truncate(12);
        for i in 0..200u32 {
            // Block Header, one 1-byte chunk, end marker, 3 bytes of Block
            // Padding (12 + 5 = 17), no Check.
            s.extend_from_slice(&stream_prefix(25)[12..]);
            s.extend_from_slice(&[0x01, 0x00, 0x00, i as u8, 0x00, 0, 0, 0]);
        }
        test_stats::reset();
        assert_eq!(decode_counting(&s), 200);
        assert!(
            test_stats::cores_built() <= 1,
            "{}",
            test_stats::cores_built()
        );
        assert!(
            test_stats::dict_bytes() <= 1 << 16,
            "{}",
            test_stats::dict_bytes()
        );
    }

    /// `data` as the encoder writes it, with the Block Header changed to
    /// declare the given LZMA2 dictionary-size flag.
    fn encode_declaring(data: &[u8], dict_flag: u8) -> Vec<u8> {
        use crate::traits::Encoder as _;
        let mut enc = Encoder::new();
        let mut s = vec![0u8; data.len() + 4096];
        let (p, _) = enc.encode(data, &mut s).unwrap();
        let (q, status) = enc.finish(&mut s[p.written..]).unwrap();
        assert_eq!((p.consumed, status), (data.len(), Status::StreamEnd));
        s.truncate(p.written + q.written);
        // Block Header: size, flags, LZMA2 ID, properties size, dict flag.
        assert_eq!(s[12..17], [0x02, 0x00, 0x21, 0x01, LZMA2_DICT_FLAG]);
        s[16] = dict_flag;
        let c = crc32(&s[12..20]);
        s[20..24].copy_from_slice(&c.to_le_bytes());
        s
    }

    /// Compressible data with matches near and far, and a stretch the
    /// encoder stores uncompressed.
    fn sample(len: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9u32;
        let mut noise = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    (x >> 24) as u8
                })
                .collect()
        };
        let mut v = Vec::with_capacity(len);
        let seed = noise(3000);
        let mut round = 0;
        while v.len() < len {
            v.extend_from_slice(&seed[round * 37 % 700..]);
            v.extend_from_slice(b"contiguous contiguous contiguous ");
            if round == 3 {
                v.extend_from_slice(&noise(70_000));
            }
            round += 1;
        }
        v.truncate(len);
        v
    }

    /// In contiguous mode the caller's buffer is the dictionary of a plain
    /// LZMA2 Block: none is allocated, however large the one declared and
    /// however much is decoded.
    #[test]
    fn contiguous_mode_allocates_no_dictionary() {
        let data = sample(300_000);
        // 30: a 128 MiB dictionary.
        let s = encode_declaring(&data, 30);

        // The streaming mode keeps a window as large as what it decoded.
        test_stats::reset();
        let mut dec = Decoder::new();
        let mut out = vec![0u8; data.len() + 1];
        let (p, _) = dec.decode(&s, &mut out).unwrap();
        assert!(out[..p.written] == data);
        assert!(test_stats::dict_bytes() >= data.len() as u64);

        test_stats::reset();
        let mut dec = Decoder::new();
        let mut out = vec![0u8; data.len()];
        let (p, status) = dec.decode_contiguous(&s, &mut out, 0).unwrap();
        assert_eq!((p.consumed, status), (s.len(), Status::InputEmpty));
        assert!(out[..p.written] == data);
        let end = dec.finish_contiguous(&mut out, p.written);
        assert_eq!(end, Ok((Progress::default(), Status::StreamEnd)));
        assert_eq!(test_stats::dict_bytes(), 0);
        assert_eq!(test_stats::cores_built(), 1);
    }

    /// A Block with a filter before LZMA2 is the one case where the
    /// contiguous mode needs a window — for that Block only: a plain Block
    /// after it gives the window back and allocates none.
    #[test]
    fn contiguous_mode_keeps_a_window_only_for_filtered_blocks() {
        // `printf 'abcdabcdabcd' | xz --delta=dist=4 --lzma2 --check=crc32`
        const DELTA4_XZ: [u8; 76] = [
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc1,
            0x12, 0x0c, 0x03, 0x01, 0x03, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x7f, 0x9f, 0x62, 0x18, 0xe0, 0x00, 0x0b, 0x00, 0x0a, 0x5d, 0x00, 0x30, 0x98, 0x88,
            0x98, 0x39, 0xa0, 0xa0, 0x60, 0x80, 0x00, 0x00, 0x00, 0x00, 0xb7, 0xe5, 0xb9, 0xd5,
            0x00, 0x01, 0x2a, 0x0c, 0x28, 0x35, 0x5b, 0x46, 0x90, 0x42, 0x99, 0x0d, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
        ];
        let data = sample(100_000);
        // Both Streams declare an 8 MiB dictionary (0x16), so that the
        // second reuses the first one's core.
        let plain = encode_declaring(&data, 0x16);
        let s = [&DELTA4_XZ[..], &plain[..]].concat();
        let want = [&b"abcdabcdabcd"[..], &data[..]].concat();

        test_stats::reset();
        let mut dec = Decoder::new();
        let mut out = vec![0u8; want.len()];
        let (p, status) = dec.decode_contiguous(&s, &mut out, 0).unwrap();
        assert_eq!((p.consumed, status), (s.len(), Status::InputEmpty));
        assert!(out[..p.written] == want);
        // The filtered Block's 12 bytes took one small step of window; the
        // 100 kB after it took nothing.
        assert_eq!(test_stats::cores_built(), 1);
        assert!(
            test_stats::dict_bytes() > 0 && test_stats::dict_bytes() <= 4096,
            "{}",
            test_stats::dict_bytes()
        );
        let core = dec.lzma_core.as_ref().unwrap();
        assert_eq!(core.window_allocated(), 0);
    }

    /// A Block declaring a dictionary above 128 MiB used to be decoded with
    /// a 128 MiB window — and distance bound, so that a valid match
    /// reaching further back was "corrupt". Now the declared size is the
    /// bound, and the window is a budget: over `max_dict_size` the Block is
    /// `Unsupported` as soon as its header is read; with the limit raised
    /// it decodes (the window growing with the output, not the
    /// declaration); and the contiguous mode, which has no window, decodes
    /// it under any limit.
    #[test]
    fn dictionary_size_is_a_budget_not_a_distance_clamp() {
        let data = sample(100_000);
        // 31: 192 MiB; 36: 1 GiB; 40: 4 GiB − 1.
        for (flag, size) in [(31u8, 192u64 << 20), (36, 1 << 30), (40, u32::MAX as u64)] {
            let s = encode_declaring(&data, flag);
            let mut out = vec![0u8; data.len() + 1];

            // Stream Header + Block Header are enough to refuse it.
            let mut dec = Decoder::new();
            assert_eq!(dec.decode(&s[..24], &mut out), Err(Error::Unsupported));
            let just_under = DecoderConfig::with_max_dict_size(size - 1);
            let mut dec = Decoder::with_config(just_under);
            assert_eq!(dec.decode(&s, &mut out), Err(Error::Unsupported));

            if size <= MAX_DICT_SIZE {
                test_stats::reset();
                let mut dec = Decoder::with_config(DecoderConfig::with_max_dict_size(size));
                assert_eq!(dec.max_dict_size(), size);
                let (p, _) = dec.decode(&s, &mut out).unwrap();
                assert!(out[..p.written] == data, "flag {flag}");
                // The window grew with the 100 kB decoded, no further.
                let grown = test_stats::dict_bytes();
                assert!(grown >= data.len() as u64 && grown <= 1 << 20, "{grown}");
                // The distance bound is the declared size.
                let core = dec.lzma_core.as_ref().unwrap();
                assert_eq!(core.dict_capacity() as u64, size);
                // `reset` keeps the limit.
                dec.reset();
                assert_eq!(dec.max_dict_size(), size);
                let (p, _) = dec.decode(&s, &mut out).unwrap();
                assert!(out[..p.written] == data);
            }

            // Contiguous: no window, so no limit — and the true bound.
            test_stats::reset();
            let mut dec = Decoder::new();
            let (p, status) = dec.decode_contiguous(&s, &mut out, 0).unwrap();
            assert_eq!((p.consumed, status), (s.len(), Status::InputEmpty));
            assert!(out[..p.written] == data, "flag {flag}");
            assert_eq!(test_stats::dict_bytes(), 0);
            let core = dec.lzma_core.as_ref().unwrap();
            assert_eq!(core.dict_capacity() as u64, size);
        }

        // Exactly the default limit is still accepted.
        let s = encode_declaring(&data, 30);
        let mut out = vec![0u8; data.len() + 1];
        let (p, _) = Decoder::new().decode(&s, &mut out).unwrap();
        assert!(out[..p.written] == data);
        assert_eq!(Decoder::new().max_dict_size(), DEFAULT_MAX_DICT_SIZE);
        // Limits out of range are brought into it.
        let tiny = Decoder::with_config(DecoderConfig::with_max_dict_size(0));
        assert_eq!(tiny.max_dict_size(), 4096);
        let huge = Decoder::with_config(DecoderConfig::with_max_dict_size(u64::MAX));
        assert_eq!(huge.max_dict_size(), MAX_DICT_SIZE);
    }

    /// In contiguous mode a Block with a filter before LZMA2 does keep a
    /// window, so the limit holds for it there too.
    #[test]
    fn contiguous_mode_applies_the_limit_to_filtered_blocks() {
        // `printf 'abcdabcdabcd' | xz --delta=dist=4 --lzma2 --check=crc32`
        let mut s = [
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc1,
            0x12, 0x0c, 0x03, 0x01, 0x03, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x7f, 0x9f, 0x62, 0x18, 0xe0, 0x00, 0x0b, 0x00, 0x0a, 0x5d, 0x00, 0x30, 0x98, 0x88,
            0x98, 0x39, 0xa0, 0xa0, 0x60, 0x80, 0x00, 0x00, 0x00, 0x00, 0xb7, 0xe5, 0xb9, 0xd5,
            0x00, 0x01, 0x2a, 0x0c, 0x28, 0x35, 0x5b, 0x46, 0x90, 0x42, 0x99, 0x0d, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
        ];
        // Declare a 1 GiB dictionary (36) instead of 8 MiB (0x16).
        assert_eq!(s[19..22], [0x21, 0x01, 0x16]);
        s[21] = 36;
        let c = crc32(&s[12..28]);
        s[28..32].copy_from_slice(&c.to_le_bytes());

        let mut out = [0u8; 12];
        let mut dec = Decoder::new();
        assert_eq!(
            dec.decode_contiguous(&s, &mut out, 0),
            Err(Error::Unsupported)
        );
        test_stats::reset();
        let mut dec = Decoder::with_config(DecoderConfig::with_max_dict_size(1 << 30));
        let (p, _) = dec.decode_contiguous(&s, &mut out, 0).unwrap();
        assert_eq!(&out[..p.written], b"abcdabcdabcd");
        assert!(test_stats::dict_bytes() <= 4096);
    }
}

#[cfg(test)]
const LZMA2_DICT_FLAG: u8 = 0x14;
