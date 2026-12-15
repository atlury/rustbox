use alloc::vec::Vec;

use crate::error::Error;
use crate::traits::{Algorithm, RawDecoder, RawEncoder, RawProgress};

use super::block;

const MAGIC: u32 = 0x184D_2204;

const SKIPPABLE_MAGIC: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;

fn starts_frame(b: u8) -> bool {
    b == MAGIC.to_le_bytes()[0] || b & 0xF0 == 0x50
}

const FLG_VERSION_MASK: u8 = 0b1100_0000;
const FLG_VERSION_BITS: u8 = 0b0100_0000;
const FLG_BLOCK_INDEP: u8 = 1 << 5;
const FLG_BLOCK_CHECKSUM: u8 = 1 << 4;
const FLG_CONTENT_SIZE: u8 = 1 << 3;
const FLG_CONTENT_CHECKSUM: u8 = 1 << 2;
const FLG_RESERVED: u8 = 1 << 1;
const FLG_DICT_ID: u8 = 1 << 0;

const BD_RESERVED_HIGH: u8 = 1 << 7;
const BD_RESERVED_LOW: u8 = 0b0000_1111;
const BD_BLOCK_MAX_SHIFT: u32 = 4;

const WINDOW_SIZE: usize = 64 * 1024;

const WINDOW_HIGH_WATER: usize = 2 * WINDOW_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockMaxSize {
    #[default]
    Max64KB,
    Max256KB,
    Max1MB,
    Max4MB,
}

impl BlockMaxSize {
    pub const fn bd_value(self) -> u8 {
        match self {
            BlockMaxSize::Max64KB => 4,
            BlockMaxSize::Max256KB => 5,
            BlockMaxSize::Max1MB => 6,
            BlockMaxSize::Max4MB => 7,
        }
    }

    pub const fn bytes(self) -> usize {
        match self {
            BlockMaxSize::Max64KB => 64 * 1024,
            BlockMaxSize::Max256KB => 256 * 1024,
            BlockMaxSize::Max1MB => 1024 * 1024,
            BlockMaxSize::Max4MB => 4 * 1024 * 1024,
        }
    }

    fn from_bd_value(v: u8) -> Result<Self, Error> {
        match v {
            4 => Ok(BlockMaxSize::Max64KB),
            5 => Ok(BlockMaxSize::Max256KB),
            6 => Ok(BlockMaxSize::Max1MB),
            7 => Ok(BlockMaxSize::Max4MB),
            _ => Err(Error::Unsupported),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct LZ4Frame;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    pub block_max_size: BlockMaxSize,
    pub block_independence: bool,
    pub block_checksum: bool,
    pub content_checksum: bool,
    pub level: u8,
    pub favor_decode: bool,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self {
            block_max_size: BlockMaxSize::Max64KB,
            block_independence: false,
            block_checksum: false,
            content_checksum: true,
            level: 0,
            favor_decode: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecoderConfig {
    pub multi_frame: bool,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self { multi_frame: true }
    }
}

impl DecoderConfig {
    pub fn with_multi_frame(mut self, multi_frame: bool) -> Self {
        self.multi_frame = multi_frame;
        self
    }
}

impl Algorithm for LZ4Frame {
    const NAME: &'static str = "lz4-frame";
    type Encoder = Encoder;
    type Decoder = Decoder;
    type EncoderConfig = EncoderConfig;
    type DecoderConfig = DecoderConfig;

    fn encoder_with(c: EncoderConfig) -> Encoder {
        Encoder::with_config(c)
    }
    fn decoder_with(c: DecoderConfig) -> Decoder {
        Decoder::with_config(c)
    }
}

#[derive(Clone, Copy)]
struct XxHash32 {
    total_len: u64,
    v1: u32,
    v2: u32,
    v3: u32,
    v4: u32,
    buf: [u8; 16],
    buf_len: u8,
    primed: bool,
}

const XXH_PRIME32_1: u32 = 0x9E37_79B1;
const XXH_PRIME32_2: u32 = 0x85EB_CA77;
const XXH_PRIME32_3: u32 = 0xC2B2_AE3D;
const XXH_PRIME32_4: u32 = 0x27D4_EB2F;
const XXH_PRIME32_5: u32 = 0x1656_67B1;

impl XxHash32 {
    fn new() -> Self {
        Self {
            total_len: 0,
            v1: 0,
            v2: 0,
            v3: 0,
            v4: 0,
            buf: [0; 16],
            buf_len: 0,
            primed: false,
        }
    }

    #[inline]
    fn round(acc: u32, lane: u32) -> u32 {
        acc.wrapping_add(lane.wrapping_mul(XXH_PRIME32_2))
            .rotate_left(13)
            .wrapping_mul(XXH_PRIME32_1)
    }

    fn prime(&mut self) {
        if !self.primed {
            self.v1 = XXH_PRIME32_1.wrapping_add(XXH_PRIME32_2);
            self.v2 = XXH_PRIME32_2;
            self.v3 = 0;
            self.v4 = 0u32.wrapping_sub(XXH_PRIME32_1);
            self.primed = true;
        }
    }

    fn process_stripe(&mut self, s: &[u8; 16]) {
        self.process_stripes(s);
    }

    fn process_stripes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.prime();
        let (mut v1, mut v2, mut v3, mut v4) = (self.v1, self.v2, self.v3, self.v4);
        for s in data.as_chunks::<16>().0 {
            let lane = |i: usize| u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]);
            v1 = Self::round(v1, lane(0));
            v2 = Self::round(v2, lane(4));
            v3 = Self::round(v3, lane(8));
            v4 = Self::round(v4, lane(12));
        }
        (self.v1, self.v2, self.v3, self.v4) = (v1, v2, v3, v4);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 16 - self.buf_len as usize;
            let take = data.len().min(need);
            self.buf[self.buf_len as usize..self.buf_len as usize + take]
                .copy_from_slice(&data[..take]);
            self.buf_len += take as u8;
            data = &data[take..];
            if self.buf_len < 16 {
                return;
            }
            let stripe = self.buf;
            self.process_stripe(&stripe);
            self.buf_len = 0;
        }

        let whole = data.len() & !15;
        self.process_stripes(&data[..whole]);
        data = &data[whole..];

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len() as u8;
        }
    }

    fn finish(self) -> u32 {
        let mut h: u32;
        if self.primed {
            h = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
        } else {
            h = XXH_PRIME32_5;
        }
        h = h.wrapping_add(self.total_len as u32);

        let tail = &self.buf[..self.buf_len as usize];
        let mut i = 0;
        while i + 4 <= tail.len() {
            let lane = u32::from_le_bytes([tail[i], tail[i + 1], tail[i + 2], tail[i + 3]]);
            h = h
                .wrapping_add(lane.wrapping_mul(XXH_PRIME32_3))
                .rotate_left(17)
                .wrapping_mul(XXH_PRIME32_4);
            i += 4;
        }
        while i < tail.len() {
            h = h
                .wrapping_add((tail[i] as u32).wrapping_mul(XXH_PRIME32_5))
                .rotate_left(11)
                .wrapping_mul(XXH_PRIME32_1);
            i += 1;
        }

        h ^= h >> 15;
        h = h.wrapping_mul(XXH_PRIME32_2);
        h ^= h >> 13;
        h = h.wrapping_mul(XXH_PRIME32_3);
        h ^= h >> 16;
        h
    }
}

fn xxhash32(data: &[u8]) -> u32 {
    let mut h = XxHash32::new();
    h.update(data);
    h.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncPhase {
    Header,
    Buffering,
    Flushing,
    Terminating,
    Done,
}

pub struct Encoder {
    cfg: EncoderConfig,
    block_size: usize,
    hist: Vec<u8>,
    block_start: usize,
    table: block::FastTable,
    staged: Vec<u8>,
    staged_idx: usize,
    raw_from: usize,
    raw_to: usize,
    tail: [u8; 4],
    tail_len: u8,
    phase: EncPhase,
    content_hash: XxHash32,
}

impl Encoder {
    pub fn new() -> Self {
        Self::with_config(EncoderConfig::default())
    }

    pub fn with_config(cfg: EncoderConfig) -> Self {
        let bs = cfg.block_max_size.bytes();
        let mut enc = Self {
            cfg,
            block_size: bs,
            hist: Vec::new(),
            block_start: 0,
            table: block::FastTable::new(),
            staged: Vec::with_capacity(block::compress_bound(bs) + 16),
            staged_idx: 0,
            raw_from: 0,
            raw_to: 0,
            tail: [0; 4],
            tail_len: 0,
            phase: EncPhase::Header,
            content_hash: XxHash32::new(),
        };
        enc.build_header();
        enc
    }

    fn pending(&self) -> usize {
        self.hist.len() - self.block_start
    }

    fn start_next_block(&mut self) {
        if self.cfg.block_independence {
            self.hist.clear();
            self.block_start = 0;
            self.table.clear();
            return;
        }
        let len = self.hist.len();
        let cap = (4 * WINDOW_SIZE).max(WINDOW_SIZE + self.block_size);
        if len > WINDOW_SIZE && len + self.block_size > cap {
            let drop = len - WINDOW_SIZE;
            self.hist.drain(..drop);
            self.table.rebase(drop);
        }
        self.block_start = self.hist.len();
    }

    fn build_header(&mut self) {
        self.staged.clear();
        self.staged.extend_from_slice(&MAGIC.to_le_bytes());

        let mut flg = FLG_VERSION_BITS;
        if self.cfg.block_independence {
            flg |= FLG_BLOCK_INDEP;
        }
        if self.cfg.block_checksum {
            flg |= FLG_BLOCK_CHECKSUM;
        }
        if self.cfg.content_checksum {
            flg |= FLG_CONTENT_CHECKSUM;
        }
        let bd = self.cfg.block_max_size.bd_value() << BD_BLOCK_MAX_SHIFT;

        let descriptor = [flg, bd];
        let hc = (xxhash32(&descriptor) >> 8) as u8;

        self.staged.extend_from_slice(&descriptor);
        self.staged.push(hc);

        self.staged_idx = 0;
    }

    fn build_block(&mut self) {
        debug_assert!(self.pending() > 0);
        let raw_len = self.pending();

        if self.cfg.content_checksum {
            self.content_hash.update(&self.hist[self.block_start..]);
        }

        self.staged.clear();
        self.staged.extend_from_slice(&[0; 4]);
        let fits = if self.cfg.level < block::HC_LEVEL_THRESHOLD {
            block::encode_block_fast_prefix(
                &self.hist,
                self.block_start,
                &mut self.table,
                &mut self.staged,
                raw_len,
            )
        } else {
            let dict_from = self.block_start.saturating_sub(WINDOW_SIZE);
            let mut compressed = Vec::new();
            block::encode_block_tuned(
                &self.hist[dict_from..self.block_start],
                &self.hist[self.block_start..],
                &mut compressed,
                self.cfg.level,
                self.cfg.favor_decode,
            );
            self.staged.extend_from_slice(&compressed);
            self.staged.len() - 4 < raw_len
        };

        if fits {
            let payload_len = self.staged.len() - 4;
            self.staged[..4].copy_from_slice(&(payload_len as u32).to_le_bytes());
            if self.cfg.block_checksum {
                let h = xxhash32(&self.staged[4..]);
                self.staged.extend_from_slice(&h.to_le_bytes());
            }
        } else {
            self.staged.clear();
            self.staged
                .extend_from_slice(&(raw_len as u32 | 0x8000_0000).to_le_bytes());
            self.raw_from = self.block_start;
            self.raw_to = self.hist.len();
            if self.cfg.block_checksum {
                self.tail = xxhash32(&self.hist[self.block_start..]).to_le_bytes();
                self.tail_len = 4;
            }
        }
        self.staged_idx = 0;
        self.phase = EncPhase::Flushing;
    }

    fn drain_block(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        self.drain_staged(output, written);
        if !self.staged_done() {
            return false;
        }
        let n = (self.raw_to - self.raw_from).min(output.len() - *written);
        output[*written..*written + n]
            .copy_from_slice(&self.hist[self.raw_from..self.raw_from + n]);
        self.raw_from += n;
        *written += n;
        if self.raw_from < self.raw_to {
            return false;
        }
        if self.tail_len > 0 {
            self.staged.clear();
            self.staged
                .extend_from_slice(&self.tail[..self.tail_len as usize]);
            self.staged_idx = 0;
            self.tail_len = 0;
            self.drain_staged(output, written);
            if !self.staged_done() {
                return false;
            }
        }
        self.staged.clear();
        self.staged_idx = 0;
        self.raw_from = 0;
        self.raw_to = 0;
        self.start_next_block();
        true
    }

    fn build_trailer(&mut self) {
        self.staged.clear();
        self.staged.extend_from_slice(&0u32.to_le_bytes());
        if self.cfg.content_checksum {
            let h = core::mem::replace(&mut self.content_hash, XxHash32::new()).finish();
            self.staged.extend_from_slice(&h.to_le_bytes());
        }
        self.staged_idx = 0;
        self.phase = EncPhase::Terminating;
    }

    fn drain_staged(&mut self, output: &mut [u8], written: &mut usize) {
        let avail = self.staged.len() - self.staged_idx;
        let space = output.len() - *written;
        let n = avail.min(space);
        if n > 0 {
            output[*written..*written + n]
                .copy_from_slice(&self.staged[self.staged_idx..self.staged_idx + n]);
            self.staged_idx += n;
            *written += n;
        }
    }

    fn staged_done(&self) -> bool {
        self.staged_idx == self.staged.len()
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
            match self.phase {
                EncPhase::Header => {
                    self.drain_staged(output, &mut written);
                    if !self.staged_done() {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.staged.clear();
                    self.staged_idx = 0;
                    self.phase = EncPhase::Buffering;
                }
                EncPhase::Flushing => {
                    if !self.drain_block(output, &mut written) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.phase = EncPhase::Buffering;
                }
                EncPhase::Buffering => {
                    if consumed == input.len() {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let room = self.block_size - self.pending();
                    let take = (input.len() - consumed).min(room);
                    self.hist
                        .extend_from_slice(&input[consumed..consumed + take]);
                    consumed += take;
                    if self.pending() == self.block_size {
                        self.build_block();
                    }
                }
                EncPhase::Terminating | EncPhase::Done => {
                    return Ok(RawProgress {
                        consumed,
                        written,
                        done: false,
                    });
                }
            }
        }
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut written = 0usize;

        loop {
            match self.phase {
                EncPhase::Header => {
                    self.drain_staged(output, &mut written);
                    if !self.staged_done() {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                    self.staged.clear();
                    self.staged_idx = 0;
                    self.phase = EncPhase::Buffering;
                }
                EncPhase::Buffering => {
                    if self.pending() > 0 {
                        self.build_block();
                    } else {
                        self.build_trailer();
                    }
                }
                EncPhase::Flushing => {
                    if !self.drain_block(output, &mut written) {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                    self.phase = EncPhase::Buffering;
                }
                EncPhase::Terminating => {
                    self.drain_staged(output, &mut written);
                    if !self.staged_done() {
                        return Ok(RawProgress {
                            consumed: 0,
                            written,
                            done: false,
                        });
                    }
                    self.staged.clear();
                    self.staged_idx = 0;
                    self.phase = EncPhase::Done;
                }
                EncPhase::Done => {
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
        self.hist.clear();
        self.block_start = 0;
        self.table.clear();
        self.staged.clear();
        self.staged_idx = 0;
        self.raw_from = 0;
        self.raw_to = 0;
        self.tail_len = 0;
        self.content_hash = XxHash32::new();
        self.phase = EncPhase::Header;
        self.build_header();
    }
}

const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;

fn max_compressed_block(raw_max: usize) -> usize {
    block::compress_bound(raw_max).max(raw_max)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecPhase {
    Magic,
    SkippableSize,
    SkippableData,
    FlgBd,
    DescriptorTail,
    Hc,
    BlockSize,
    BlockData,
    BlockChecksum,
    Decode,
    Draining,
    ContentChecksum,
    BetweenFrames,
    Done,
}

pub struct Decoder {
    phase: DecPhase,
    accum: [u8; 12],
    accum_len: u8,
    accum_need: u8,
    flg: u8,
    bd: u8,
    desc_remaining: u8,
    descriptor: Vec<u8>,
    block_max: BlockMaxSize,
    block_independent: bool,
    block_checksum: bool,
    content_checksum: bool,
    cur_block_len: u32,
    cur_block_uncompressed: bool,
    compressed: Vec<u8>,
    hist: Vec<u8>,
    decoded_idx: usize,
    content_hash: XxHash32,
    content_size: Option<u64>,
    content_count: u64,
    multi_frame: bool,
    skip_remaining: u32,
    poisoned: bool,
}

impl Decoder {
    pub fn new() -> Self {
        Self::with_config(DecoderConfig::default())
    }

    pub fn with_config(config: DecoderConfig) -> Self {
        Self {
            multi_frame: config.multi_frame,
            skip_remaining: 0,
            phase: DecPhase::Magic,
            accum: [0; 12],
            accum_len: 0,
            accum_need: 4,
            flg: 0,
            bd: 0,
            desc_remaining: 0,
            descriptor: Vec::with_capacity(14),
            block_max: BlockMaxSize::Max64KB,
            block_independent: false,
            block_checksum: false,
            content_checksum: false,
            cur_block_len: 0,
            cur_block_uncompressed: false,
            compressed: Vec::new(),
            hist: Vec::new(),
            decoded_idx: 0,
            content_hash: XxHash32::new(),
            content_size: None,
            content_count: 0,
            poisoned: false,
        }
    }

    fn poison<T>(&mut self, e: Error) -> Result<T, Error> {
        self.poisoned = true;
        Err(e)
    }

    fn begin_frame(&mut self) {
        self.flg = 0;
        self.bd = 0;
        self.desc_remaining = 0;
        self.descriptor.clear();
        self.block_max = BlockMaxSize::Max64KB;
        self.block_independent = false;
        self.block_checksum = false;
        self.content_checksum = false;
        self.cur_block_len = 0;
        self.cur_block_uncompressed = false;
        self.compressed.clear();
        self.hist.clear();
        self.decoded_idx = 0;
        self.content_hash = XxHash32::new();
        self.content_size = None;
        self.content_count = 0;
    }

    fn end_frame(&mut self, skippable: bool) {
        if self.multi_frame {
            self.phase = DecPhase::BetweenFrames;
        } else if skippable {
            self.phase = DecPhase::Magic;
            self.accum_len = 0;
            self.accum_need = 4;
        } else {
            self.phase = DecPhase::Done;
        }
    }

    fn fill_accum(&mut self, input: &[u8], consumed: &mut usize) -> bool {
        while (self.accum_len as usize) < (self.accum_need as usize) && *consumed < input.len() {
            self.accum[self.accum_len as usize] = input[*consumed];
            self.accum_len += 1;
            *consumed += 1;
        }
        self.accum_len == self.accum_need
    }

    fn drain_decoded(&mut self, output: &mut [u8], written: &mut usize) {
        let avail = self.hist.len() - self.decoded_idx;
        let space = output.len() - *written;
        let n = avail.min(space);
        if n > 0 {
            output[*written..*written + n]
                .copy_from_slice(&self.hist[self.decoded_idx..self.decoded_idx + n]);
            self.decoded_idx += n;
            *written += n;
        }
    }

    fn drained(&self) -> bool {
        self.decoded_idx == self.hist.len()
    }

    fn start_block(&mut self) {
        if self.block_independent {
            self.hist.clear();
        } else if self.hist.len() > WINDOW_HIGH_WATER {
            let drop = self.hist.len() - WINDOW_SIZE;
            self.hist.drain(..drop);
        }
        self.decoded_idx = self.hist.len();
    }

    fn decode_payload(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.start_block();
        let before = self.hist.len();
        let raw_max = self.block_max.bytes();
        if self.cur_block_uncompressed {
            self.hist.extend_from_slice(payload);
        } else {
            block::decode_block_append(payload, &mut self.hist, raw_max)?;
        }
        let block = &self.hist[before..];
        if block.len() > raw_max {
            return Err(Error::Corrupt);
        }
        self.content_count = self.content_count.saturating_add(block.len() as u64);
        if self
            .content_size
            .is_some_and(|size| self.content_count > size)
        {
            return Err(Error::Corrupt);
        }
        if self.content_checksum {
            self.content_hash.update(block);
        }
        Ok(())
    }

    fn decode_payload_direct(
        &mut self,
        payload: &[u8],
        output: &mut [u8],
        written: usize,
    ) -> Result<Option<usize>, Error> {
        let raw_max = self.block_max.bytes();
        let room = output.len() - written;
        let need = if self.cur_block_uncompressed {
            payload.len()
        } else {
            raw_max
        };
        if !self.block_independent || room < need {
            return Ok(None);
        }
        self.start_block();
        let out = &mut output[written..];
        let len = if self.cur_block_uncompressed {
            out[..payload.len()].copy_from_slice(payload);
            payload.len()
        } else {
            block::decode_block_into(payload, out, raw_max)?
        };
        if len > raw_max {
            return Err(Error::Corrupt);
        }
        self.content_count = self.content_count.saturating_add(len as u64);
        if self
            .content_size
            .is_some_and(|size| self.content_count > size)
        {
            return Err(Error::Corrupt);
        }
        if self.content_checksum {
            self.content_hash.update(&out[..len]);
        }
        Ok(Some(len))
    }

    fn parse_flg_bd(&mut self) -> Result<(), Error> {
        let flg = self.accum[0];
        let bd = self.accum[1];
        if (flg & FLG_VERSION_MASK) != FLG_VERSION_BITS {
            return Err(Error::Unsupported);
        }
        if (flg & FLG_RESERVED) != 0 {
            return Err(Error::BadHeader);
        }
        if (bd & BD_RESERVED_HIGH) != 0 || (bd & BD_RESERVED_LOW) != 0 {
            return Err(Error::BadHeader);
        }
        let bd_val = (bd >> BD_BLOCK_MAX_SHIFT) & 0b0111;
        self.block_max = BlockMaxSize::from_bd_value(bd_val)?;
        self.block_independent = (flg & FLG_BLOCK_INDEP) != 0;
        self.block_checksum = (flg & FLG_BLOCK_CHECKSUM) != 0;
        self.content_checksum = (flg & FLG_CONTENT_CHECKSUM) != 0;
        self.flg = flg;
        self.bd = bd;

        self.descriptor.clear();
        self.descriptor.push(flg);
        self.descriptor.push(bd);

        let mut tail = 0u8;
        if (flg & FLG_CONTENT_SIZE) != 0 {
            tail += 8;
        }
        if (flg & FLG_DICT_ID) != 0 {
            tail += 4;
        }
        self.desc_remaining = tail;

        if tail > 0 {
            self.phase = DecPhase::DescriptorTail;
            self.accum_len = 0;
            self.accum_need = tail;
        } else {
            self.phase = DecPhase::Hc;
            self.accum_len = 0;
            self.accum_need = 1;
        }
        Ok(())
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawDecoder for Decoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }

        let mut consumed = 0usize;
        let mut written = 0usize;

        loop {
            match self.phase {
                DecPhase::Magic => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let m = u32::from_le_bytes([
                        self.accum[0],
                        self.accum[1],
                        self.accum[2],
                        self.accum[3],
                    ]);
                    if m == MAGIC {
                        self.begin_frame();
                        self.phase = DecPhase::FlgBd;
                        self.accum_len = 0;
                        self.accum_need = 2;
                    } else if m & SKIPPABLE_MAGIC_MASK == SKIPPABLE_MAGIC {
                        self.phase = DecPhase::SkippableSize;
                        self.accum_len = 0;
                        self.accum_need = 4;
                    } else {
                        return self.poison(Error::BadHeader);
                    }
                }
                DecPhase::SkippableSize => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.skip_remaining = u32::from_le_bytes([
                        self.accum[0],
                        self.accum[1],
                        self.accum[2],
                        self.accum[3],
                    ]);
                    self.phase = DecPhase::SkippableData;
                }
                DecPhase::SkippableData => {
                    let take = (input.len() - consumed).min(self.skip_remaining as usize);
                    consumed += take;
                    self.skip_remaining -= take as u32;
                    if self.skip_remaining != 0 {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.end_frame(true);
                }
                DecPhase::FlgBd => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    if let Err(e) = self.parse_flg_bd() {
                        return self.poison(e);
                    }
                }
                DecPhase::DescriptorTail => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.descriptor
                        .extend_from_slice(&self.accum[..self.accum_len as usize]);
                    if (self.flg & FLG_CONTENT_SIZE) != 0 {
                        let mut size = [0u8; 8];
                        size.copy_from_slice(&self.accum[..8]);
                        self.content_size = Some(u64::from_le_bytes(size));
                    }
                    self.phase = DecPhase::Hc;
                    self.accum_len = 0;
                    self.accum_need = 1;
                }
                DecPhase::Hc => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let hc = self.accum[0];
                    let expected = (xxhash32(&self.descriptor) >> 8) as u8;
                    if hc != expected {
                        return self.poison(Error::BadHeader);
                    }
                    self.descriptor.clear();
                    self.phase = DecPhase::BlockSize;
                    self.accum_len = 0;
                    self.accum_need = 4;
                }
                DecPhase::BlockSize => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let raw_word = u32::from_le_bytes([
                        self.accum[0],
                        self.accum[1],
                        self.accum[2],
                        self.accum[3],
                    ]);
                    if raw_word == 0 {
                        if self
                            .content_size
                            .is_some_and(|size| size != self.content_count)
                        {
                            return self.poison(Error::Corrupt);
                        }
                        if self.content_checksum {
                            self.phase = DecPhase::ContentChecksum;
                            self.accum_len = 0;
                            self.accum_need = 4;
                        } else {
                            self.end_frame(false);
                        }
                        continue;
                    }
                    let uncompressed = (raw_word & 0x8000_0000) != 0;
                    let len = (raw_word & 0x7FFF_FFFF) as usize;
                    let raw_max = self.block_max.bytes();
                    let bound = max_compressed_block(raw_max).min(MAX_BLOCK_BYTES);
                    if len == 0 {
                        return self.poison(Error::BadHeader);
                    }
                    if len > bound {
                        return self.poison(Error::Corrupt);
                    }
                    if uncompressed && len > raw_max {
                        return self.poison(Error::Corrupt);
                    }
                    self.cur_block_len = len as u32;
                    self.cur_block_uncompressed = uncompressed;
                    self.compressed.clear();
                    self.phase = DecPhase::BlockData;
                    self.accum_len = 0;
                }
                DecPhase::BlockData => {
                    let len = self.cur_block_len as usize;
                    if self.compressed.is_empty()
                        && !self.block_checksum
                        && input.len() - consumed >= len
                    {
                        let payload = &input[consumed..consumed + len];
                        consumed += len;
                        match self.decode_payload_direct(payload, output, written) {
                            Ok(Some(n)) => {
                                written += n;
                                self.phase = DecPhase::BlockSize;
                                self.accum_len = 0;
                                self.accum_need = 4;
                                continue;
                            }
                            Ok(None) => {}
                            Err(e) => return self.poison(e),
                        }
                        if let Err(e) = self.decode_payload(payload) {
                            return self.poison(e);
                        }
                        self.phase = DecPhase::Draining;
                        continue;
                    }
                    if self.compressed.capacity() < len {
                        self.compressed.reserve(len - self.compressed.len());
                    }
                    let need = len - self.compressed.len();
                    let avail = input.len() - consumed;
                    let take = need.min(avail);
                    if take > 0 {
                        self.compressed
                            .extend_from_slice(&input[consumed..consumed + take]);
                        consumed += take;
                    }
                    if self.compressed.len() < self.cur_block_len as usize {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    if self.block_checksum {
                        self.phase = DecPhase::BlockChecksum;
                        self.accum_len = 0;
                        self.accum_need = 4;
                    } else {
                        self.phase = DecPhase::Decode;
                    }
                }
                DecPhase::BlockChecksum => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let expected = u32::from_le_bytes([
                        self.accum[0],
                        self.accum[1],
                        self.accum[2],
                        self.accum[3],
                    ]);
                    let actual = xxhash32(&self.compressed);
                    if actual != expected {
                        return self.poison(Error::ChecksumMismatch);
                    }
                    self.phase = DecPhase::Decode;
                }
                DecPhase::Decode => {
                    let payload = core::mem::take(&mut self.compressed);
                    match self.decode_payload_direct(&payload, output, written) {
                        Ok(Some(n)) => {
                            self.compressed = payload;
                            self.compressed.clear();
                            written += n;
                            self.phase = DecPhase::BlockSize;
                            self.accum_len = 0;
                            self.accum_need = 4;
                            continue;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            self.compressed = payload;
                            self.compressed.clear();
                            return self.poison(e);
                        }
                    }
                    let r = self.decode_payload(&payload);
                    self.compressed = payload;
                    self.compressed.clear();
                    if let Err(e) = r {
                        return self.poison(e);
                    }
                    self.phase = DecPhase::Draining;
                }
                DecPhase::Draining => {
                    self.drain_decoded(output, &mut written);
                    if !self.drained() {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    self.phase = DecPhase::BlockSize;
                    self.accum_len = 0;
                    self.accum_need = 4;
                }
                DecPhase::ContentChecksum => {
                    if !self.fill_accum(input, &mut consumed) {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    let expected = u32::from_le_bytes([
                        self.accum[0],
                        self.accum[1],
                        self.accum[2],
                        self.accum[3],
                    ]);
                    let actual =
                        core::mem::replace(&mut self.content_hash, XxHash32::new()).finish();
                    if actual != expected {
                        return self.poison(Error::ChecksumMismatch);
                    }
                    self.end_frame(false);
                }
                DecPhase::BetweenFrames => {
                    if consumed >= input.len() {
                        return Ok(RawProgress {
                            consumed,
                            written,
                            done: false,
                        });
                    }
                    if starts_frame(input[consumed]) {
                        self.phase = DecPhase::Magic;
                        self.accum_len = 0;
                        self.accum_need = 4;
                    } else {
                        self.phase = DecPhase::Done;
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
        }
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        let mut written = 0usize;

        if self.phase == DecPhase::Draining {
            self.drain_decoded(output, &mut written);
            if !self.drained() {
                return Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: false,
                });
            }
            self.phase = DecPhase::BlockSize;
            self.accum_len = 0;
            self.accum_need = 4;
        }

        match self.phase {
            DecPhase::Done | DecPhase::BetweenFrames => {
                self.phase = DecPhase::Done;
                Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: true,
                })
            }
            DecPhase::Magic if self.accum_len == 0 => Ok(RawProgress {
                consumed: 0,
                written,
                done: true,
            }),
            _ => Err(Error::UnexpectedEnd),
        }
    }

    fn raw_reset(&mut self) {
        self.phase = DecPhase::Magic;
        self.accum_len = 0;
        self.accum_need = 4;
        self.skip_remaining = 0;
        self.begin_frame();
        self.poisoned = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxhash32_empty() {
        // Reference value for xxHash32("", seed=0).
        assert_eq!(xxhash32(b""), 0x02CC_5D05);
    }

    #[test]
    fn decoder_window_trim_is_amortised() {
        // Linked mode (block_independent = false is the `new()` default).
        let mut dec = Decoder::new();
        let mut model: Vec<u8> = Vec::new();
        let mut trims = 0usize;
        let mut push = |dec: &mut Decoder, model: &mut Vec<u8>, bytes: &[u8]| {
            let before = dec.hist.len();
            dec.start_block();
            let trimmed = dec.hist.len() < before;
            if trimmed {
                trims += 1;
            }
            assert!(dec.hist.len() <= WINDOW_HIGH_WATER);
            // Whatever is kept, its tail is the true last 64 KiB (sampled
            // for the 1-byte pushes to keep the test quick).
            if trimmed || bytes.len() > 1 || model.len().is_multiple_of(509) {
                let want = &model[model.len().saturating_sub(WINDOW_SIZE)..];
                let have = &dec.hist[dec.hist.len().saturating_sub(WINDOW_SIZE)..];
                assert_eq!(have, want);
            }
            dec.hist.extend_from_slice(bytes);
            dec.decoded_idx = dec.hist.len();
            model.extend_from_slice(bytes);
        };

        let first: Vec<u8> = (0..WINDOW_SIZE as u32).map(|i| (i * 13) as u8).collect();
        push(&mut dec, &mut model, &first);
        // 5 windows' worth of 1-byte blocks: the front may only be dropped
        // once per window, not once per block.
        for i in 0..5 * WINDOW_SIZE {
            push(&mut dec, &mut model, &[(i % 253) as u8]);
        }
        // Awkward sizes, and a block larger than the window.
        for len in [1usize, 65535, 2, 65535, 40000, 40000, 40000, 70000, 3] {
            let block: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();
            push(&mut dec, &mut model, &block);
        }
        assert!(trims <= 12, "window was trimmed {trims} times");
    }

    #[test]
    fn xxhash32_known_short() {
        // "abc" → 0x32D153FF (canonical xxHash test vector).
        assert_eq!(xxhash32(b"abc"), 0x32D1_53FF);
    }

    #[test]
    fn xxhash32_incremental_matches_oneshot() {
        let payload: Vec<u8> = (0..1000u32).map(|i| (i ^ 0x55) as u8).collect();
        let one = xxhash32(&payload);
        let mut h = XxHash32::new();
        // Feed in irregular chunks across the 16-byte stripe boundary.
        let mut i = 0;
        let chunks = [1usize, 3, 7, 16, 5, 31, 13, 19];
        let mut ci = 0;
        while i < payload.len() {
            let take = chunks[ci % chunks.len()].min(payload.len() - i);
            h.update(&payload[i..i + take]);
            i += take;
            ci += 1;
        }
        assert_eq!(h.finish(), one);
    }
}
