use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::bits::BitReader;
use crate::error::Error;
use crate::huffman::CanonicalDecoder;
use crate::traits::{Progress, RawDecoder, RawProgress, Status};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecoderConfig {
    pub dictionary: Vec<u8>,
    pub window_size: usize,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self {
            dictionary: Vec::new(),
            window_size: WINDOW_SIZE,
        }
    }
}

impl DecoderConfig {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_dictionary(mut self, dictionary: Vec<u8>) -> Self {
        self.dictionary = dictionary;
        self
    }

    #[must_use]
    pub fn with_window_size(mut self, window_size: usize) -> Self {
        self.window_size = window_size;
        self
    }
}

use super::inftable::{self, Alphabet, EXC, K_BAD, K_EOB, LIT, Table};
use super::tables::{CODE_LENGTH_ORDER, FIXED_DIST_LENGTHS, FIXED_LIT_LENGTHS, WINDOW_SIZE};

const LIT_TABLE: usize = 1 << 11;
const DIST_TABLE: usize = 1 << 8;

const FAST_OUT_MARGIN: usize = 3 + 258 + 16;
const FAST_IN_MARGIN: usize = 16;
const WINDOW_SLACK: usize = 32;
const DECODE_AREA_WINDOWS: usize = 2;
const AHEAD_MIN: usize = 4 * FAST_OUT_MARGIN;

struct DynamicLensWork {
    cl_dec: CanonicalDecoder<19>,
    hlit_count: u16,    // HLIT + 257; number of literal/length code lengths
    hdist_count: u8,    // HDIST + 1; number of distance code lengths
    lengths: [u8; 320], // capacity for max HLIT(286) + max HDIST(30) + slack
    pos: u16,
    prev_len: u8,
    sub: DynLenSub,
}

#[derive(Debug, Clone, Copy)]
enum DynLenSub {
    Symbol,
    RepeatPrev,
    RepeatZeroShort,
    RepeatZeroLong,
}

struct Tables {
    lit: Table<LIT_TABLE>,
    dist: Table<DIST_TABLE>,
    fixed: bool,
}

#[derive(Debug, Clone, Copy)]
enum HuffmanPhase {
    NextSymbol,
    LengthExtra { base_length: u16, extra_bits: u8 },
    DistanceSymbol { length: u16 },
    DistanceExtra {
        length: u16,
        base_dist: u16,
        extra_bits: u8,
    },
    EmittingMatch { distance: u16, remaining: u16 },
    PendingLiteral(u8),
}

enum DecState {
    BlockHeader,
    StoredAlign,
    StoredLength,
    Stored {
        remaining: u32,
    },
    DynamicHeader,
    DynamicHCLENLengths {
        hlit: u8,
        hdist: u8,
        hclen: u8,
        idx: u8,
        cl_lens: [u8; 19],
    },
    DynamicCodeLengthsData(Box<DynamicLensWork>),
    HuffmanBlock(HuffmanPhase),
    Done,
}

enum FastExit {
    Margin,
    EndOfBlock,
    Stopped(HuffmanPhase),
}

pub struct Decoder {
    bit_reader: BitReader,
    window: Box<[u8]>,
    win_cap: usize,
    area: usize,
    hist_end: usize,
    pending: usize,
    deferred: Option<Error>,
    window_size: usize,
    tables: Box<Tables>,
    state: DecState,
    last_block: bool,
    poisoned: bool,
    stop_at_block: bool,
    block_ended: bool,
    dictionary: Box<[u8]>,
}

impl Decoder {
    pub fn is_complete(&self) -> bool {
        matches!(self.state, DecState::Done) && self.pending == 0 && !self.poisoned
    }

    pub fn drain_trailing_bytes(&mut self) -> alloc::vec::Vec<u8> {
        self.bit_reader.align_to_byte();
        let mut out = alloc::vec::Vec::new();
        while self.bit_reader.bits_available() >= 8 {
            out.push(self.bit_reader.peek(8) as u8);
            self.bit_reader.drop_bits(8);
        }
        out
    }

    pub fn new() -> Self {
        Self::with_window_capacity(WINDOW_SIZE)
    }

    pub fn decode_block(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(Progress, Status), Error> {
        self.stop_at_block = true;
        let r = crate::Decoder::decode(self, input, output);
        self.stop_at_block = false;
        r
    }

    #[cfg_attr(not(any(feature = "zlib", feature = "gzip")), allow(dead_code))]
    pub(crate) fn set_stop_at_block(&mut self, stop: bool) {
        self.stop_at_block = stop;
    }

    pub fn at_block_boundary(&self) -> bool {
        matches!(self.state, DecState::BlockHeader) && self.pending == 0
    }

    pub fn in_final_block(&self) -> bool {
        self.last_block
    }

    pub fn unused_bits(&self) -> u32 {
        self.bit_reader.bits_available()
    }

    fn with_window_capacity(cap: usize) -> Self {
        let cap = cap.clamp(1, WINDOW_SIZE);
        let area = DECODE_AREA_WINDOWS * cap;
        Self {
            bit_reader: BitReader::new(),
            window: alloc::vec![0u8; cap + area + WINDOW_SLACK].into_boxed_slice(),
            win_cap: cap,
            area,
            hist_end: 0,
            pending: 0,
            deferred: None,
            window_size: 0,
            tables: Box::new(Tables {
                lit: Table::new(),
                dist: Table::new(),
                fixed: false,
            }),
            state: DecState::BlockHeader,
            last_block: false,
            poisoned: false,
            stop_at_block: false,
            block_ended: false,
            dictionary: Box::default(),
        }
    }

    pub fn with_config(config: DecoderConfig) -> Self {
        let mut d = Self::with_window_capacity(config.window_size);
        let start = config.dictionary.len().saturating_sub(d.win_cap);
        let dictionary: Box<[u8]> = config.dictionary[start..].into();
        d.load_dictionary(&dictionary);
        d.dictionary = dictionary;
        d
    }

    pub(crate) fn load_dictionary(&mut self, dict: &[u8]) {
        self.hist_end = 0;
        self.pending = 0;
        self.push_history(dict);
    }

    pub fn reset_keep_window(&mut self) {
        self.bit_reader.reset();
        self.pending = 0;
        self.deferred = None;
        self.state = DecState::BlockHeader;
        self.last_block = false;
        self.poisoned = false;
        self.block_ended = false;
    }

    fn refill(&mut self, input: &[u8], consumed: &mut usize) {
        while *consumed < input.len() && self.bit_reader.bits_available() <= 56 {
            self.bit_reader.feed(input[*consumed]);
            *consumed += 1;
        }
    }

    fn slide(&mut self, keep: usize) {
        let keep = keep.min(self.hist_end);
        self.window
            .copy_within(self.hist_end - keep..self.hist_end, 0);
        self.hist_end = keep;
    }

    fn push_history(&mut self, data: &[u8]) {
        let data = &data[data.len().saturating_sub(self.win_cap)..];
        let n = data.len();
        if self.hist_end + n > self.win_cap + self.area {
            self.slide(self.win_cap - n);
        }
        self.window[self.hist_end..self.hist_end + n].copy_from_slice(data);
        self.hist_end += n;
    }

    fn copy_match(
        &self,
        output: &mut [u8],
        written: &mut usize,
        distance: usize,
        len: usize,
    ) -> usize {
        let n = len.min(output.len() - *written);
        let mut done = 0;
        if distance > *written {
            let back = distance - *written;
            let take = back.min(n);
            let src = self.hist_end - back;
            output[*written..*written + take].copy_from_slice(&self.window[src..src + take]);
            done = take;
        }
        copy_overlapping(output, *written + done, distance, n - done);
        *written += n;
        n
    }

    fn poison(&mut self, e: Error) -> Error {
        self.poisoned = true;
        e
    }

    fn transition_after_block(&mut self) {
        if self.last_block {
            self.state = DecState::Done;
        } else {
            self.state = DecState::BlockHeader;
            self.block_ended = true;
        }
    }

    fn unfeed(&mut self, stopped: bool, consumed: &mut usize) {
        let blocked_on_output = match &self.state {
            DecState::Done | DecState::Stored { .. } => true,
            DecState::HuffmanBlock(phase) => matches!(
                phase,
                HuffmanPhase::EmittingMatch { .. } | HuffmanPhase::PendingLiteral(_)
            ),
            _ => stopped,
        };
        if blocked_on_output {
            let n = self.bit_reader.unfeed_whole_bytes() as usize;
            debug_assert!(n <= *consumed);
            *consumed -= n.min(*consumed);
        }
    }
}

fn copy_overlapping(out: &mut [u8], dst: usize, distance: usize, n: usize) {
    if n == 0 {
        return;
    }
    let src = dst - distance;
    if distance >= n {
        out.copy_within(src..src + n, dst);
    } else if distance == 1 {
        let b = out[src];
        out[dst..dst + n].fill(b);
    } else {
        let mut done = 0;
        while done < n {
            let span = (distance + done).min(n - done);
            out.copy_within(src..src + span, dst + done);
            done += span;
        }
    }
}

#[inline(always)]
fn copy_match_fast(out: &mut [u8], dst: usize, distance: usize, n: usize) {
    let mut s = dst - distance;
    let mut d = dst;
    let end = dst + n;
    if distance >= 16 {
        let chunk: [u8; 16] = out[s..s + 16].try_into().unwrap();
        out[d..d + 16].copy_from_slice(&chunk);
        let chunk: [u8; 16] = out[s + 16..s + 32].try_into().unwrap();
        out[d + 16..d + 32].copy_from_slice(&chunk);
        if n > 32 {
            s += 32;
            d += 32;
            loop {
                let chunk: [u8; 16] = out[s..s + 16].try_into().unwrap();
                out[d..d + 16].copy_from_slice(&chunk);
                s += 16;
                d += 16;
                if d >= end {
                    break;
                }
            }
        }
    } else if distance >= 8 {
        let chunk: [u8; 8] = out[s..s + 8].try_into().unwrap();
        out[d..d + 8].copy_from_slice(&chunk);
        let chunk: [u8; 8] = out[s + 8..s + 16].try_into().unwrap();
        out[d + 8..d + 16].copy_from_slice(&chunk);
        if n > 16 {
            s += 16;
            d += 16;
            loop {
                let chunk: [u8; 8] = out[s..s + 8].try_into().unwrap();
                out[d..d + 8].copy_from_slice(&chunk);
                s += 8;
                d += 8;
                if d >= end {
                    break;
                }
            }
        }
    } else if distance == 1 {
        let chunk = [out[s]; 16];
        loop {
            out[d..d + 16].copy_from_slice(&chunk);
            d += 16;
            if d >= end {
                break;
            }
        }
    } else {
        for i in 0..8 {
            out[d + i] = out[s + i];
        }
        if n > 8 {
            let period = distance * 8usize.div_ceil(distance);
            d += 8;
            s = d - period;
            loop {
                let chunk: [u8; 8] = out[s..s + 8].try_into().unwrap();
                out[d..d + 8].copy_from_slice(&chunk);
                s += 8;
                d += 8;
                if d >= end {
                    break;
                }
            }
        }
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawDecoder for Decoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut written = 0;
        if self.pending != 0 {
            written = self.pending.min(output.len());
            let from = self.hist_end - self.pending;
            output[..written].copy_from_slice(&self.window[from..from + written]);
            self.pending -= written;
            if self.pending != 0 || written == output.len() || self.poisoned {
                return Ok(self.progress(0, written));
            }
        }
        if self.poisoned {
            return Err(self.deferred.take().unwrap_or(Error::Corrupt));
        }
        let output = &mut output[written..];
        let n = output.len();
        let limit = self.win_cap + self.area;
        if n != 0 && n <= self.area && !self.stop_at_block {
            if limit - self.hist_end < n.max(AHEAD_MIN.min(self.area)) {
                self.slide(self.win_cap);
            }
            let start = self.hist_end;
            self.window_size = 0;
            let mut buf = core::mem::take(&mut self.window);
            let r = self.decode_into(input, &mut buf[..limit], start);
            self.window = buf;
            let (consumed, end) = match r {
                Ok(v) => v,
                Err((e, end)) if end > start => {
                    self.poisoned = true;
                    self.deferred = Some(e);
                    (0, end)
                }
                Err((e, _)) => return self.fail(e, written),
            };
            let got = end - start;
            let take = got.min(n);
            output[..take].copy_from_slice(&self.window[start..start + take]);
            self.hist_end = end;
            self.pending = got - take;
            return Ok(self.progress(consumed, written + take));
        }
        if n != 0 && n <= self.area && self.hist_end + n > limit {
            if self.hist_end >= 2 * self.win_cap {
                self.slide(self.win_cap);
            }
        }
        if n == 0 || self.hist_end + n > limit {
            self.window_size = self.hist_end.min(self.win_cap);
            let (consumed, w) = match self.decode_into(input, output, 0) {
                Ok(v) => v,
                Err((e, _)) => return self.fail(e, written),
            };
            self.push_history(&output[..w]);
            return Ok(self.progress(consumed, written + w));
        }
        let start = self.hist_end;
        self.window_size = 0;
        let mut buf = core::mem::take(&mut self.window);
        let r = self.decode_into(input, &mut buf[..start + n], start);
        self.window = buf;
        let (consumed, end) = match r {
            Ok(v) => v,
            Err((e, _)) => return self.fail(e, written),
        };
        let w = end - start;
        output[..w].copy_from_slice(&self.window[start..end]);
        self.hist_end = end;
        Ok(self.progress(consumed, written + w))
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let p = self.raw_decode(&[], output)?;
        let owes_output = self.pending != 0
            || matches!(
                self.state,
                DecState::HuffmanBlock(
                    HuffmanPhase::EmittingMatch { .. } | HuffmanPhase::PendingLiteral(_)
                )
            );
        if matches!(self.state, DecState::Done) || p.written > 0 || owes_output {
            return Ok(RawProgress {
                consumed: 0,
                written: p.written,
                done: p.done,
            });
        }
        Err(self.poison(Error::UnexpectedEnd))
    }

    fn raw_reset(&mut self) {
        self.bit_reader.reset();
        let dictionary = core::mem::take(&mut self.dictionary);
        self.load_dictionary(&dictionary);
        self.dictionary = dictionary;
        self.state = DecState::BlockHeader;
        self.last_block = false;
        self.poisoned = false;
        self.deferred = None;
        self.block_ended = false;
    }
}

impl Decoder {
    fn fail(&mut self, e: Error, written: usize) -> Result<RawProgress, Error> {
        if written == 0 {
            return Err(e);
        }
        self.poisoned = true;
        self.deferred = Some(e);
        Ok(self.progress(0, written))
    }

    fn progress(&self, consumed: usize, written: usize) -> RawProgress {
        RawProgress {
            done: self.is_complete(),
            consumed,
            written,
        }
    }

    fn decode_into(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        mut written: usize,
    ) -> Result<(usize, usize), (Error, usize)> {
        let mut consumed = 0usize;
        self.block_ended = false;
        let mut stopped = false;

        loop {
            if matches!(self.state, DecState::Done) {
                break;
            }

            let initial_consumed = consumed;
            let initial_written = written;
            self.refill(input, &mut consumed);

            let made_progress = match self.step(input, &mut consumed, output, &mut written) {
                Ok(p) => p,
                Err(e) => return Err((e, written)),
            };

            if self.block_ended && self.stop_at_block {
                stopped = true;
                break;
            }
            if !made_progress && consumed == initial_consumed && written == initial_written {
                break;
            }
        }
        self.unfeed(stopped, &mut consumed);
        Ok((consumed, written))
    }

    #[inline(never)]
    fn fast_huffman(
        &mut self,
        input: &[u8],
        consumed: &mut usize,
        output: &mut [u8],
        written: &mut usize,
    ) -> Result<FastExit, Error> {
        let (mut acc, mut nbits) = self.bit_reader.parts();
        let mut ip = *consumed;
        let mut op = *written;
        let lit = &self.tables.lit;
        let dist_t = &self.tables.dist;
        let history = self.window_size;
        let win_cap = self.win_cap;
        let mut exit = FastExit::Margin;
        let mut err = None;

        macro_rules! refill {
            () => {
                let w = u64::from_le_bytes(input[ip..ip + 8].try_into().unwrap());
                acc |= w << nbits;
                ip += ((63 - nbits) >> 3) as usize;
                nbits |= 56;
            };
        }
        macro_rules! consume {
            ($n:expr) => {{
                let n = $n;
                acc >>= n;
                nbits -= n;
            }};
        }

        if input.len() - ip < FAST_IN_MARGIN || output.len() - op < FAST_OUT_MARGIN {
            return Ok(exit);
        }
        if nbits < 56 {
            refill!();
        }
        let mut e = lit.lookup(acc);
        let in_end = input.len() - FAST_IN_MARGIN;
        let out_end = output.len() - FAST_OUT_MARGIN;
        while ip <= in_end && op <= out_end {
            let mut saved = acc;
            if e & LIT != 0 {
                consume!(inftable::total_len(e));
                let byte = inftable::value(e) as u8;
                saved = acc;
                e = lit.lookup(acc);
                output[op] = byte;
                op += 1;
                if e & LIT != 0 {
                    consume!(inftable::total_len(e));
                    let byte = inftable::value(e) as u8;
                    e = lit.lookup(acc);
                    output[op] = byte;
                    op += 1;
                    refill!();
                    continue;
                }
            }
            if e & EXC != 0 {
                let k = inftable::kind(e);
                if k == K_EOB {
                    consume!(inftable::total_len(e));
                    exit = FastExit::EndOfBlock;
                } else if k == K_BAD {
                    err = Some(Error::Corrupt);
                } else {
                    err = Some(Error::InvalidHuffmanTree);
                }
                break;
            }
            consume!(inftable::total_len(e));
            let length = (inftable::value(e) + inftable::extra_value(e, saved)) as usize;
            let de = dist_t.lookup(acc);
            refill!();
            if de & EXC != 0 {
                err = Some(if inftable::kind(de) == K_BAD {
                    Error::Corrupt
                } else {
                    Error::InvalidHuffmanTree
                });
                break;
            }
            saved = acc;
            consume!(inftable::total_len(de));
            let distance = (inftable::value(de) + inftable::extra_value(de, saved)) as usize;
            e = lit.lookup(acc);
            refill!();
            if distance > history + op || distance > win_cap {
                err = Some(Error::InvalidDistance);
                break;
            }
            if distance <= op {
                copy_match_fast(output, op, distance, length);
                op += length;
            } else {
                op = self.copy_from_window(output, op, distance, length);
            }
        }
        if let Some(e) = err {
            *written = op;
            return Err(self.poison(e));
        }
        self.bit_reader.set_parts(acc, nbits);
        *consumed = ip;
        *written = op;
        if let FastExit::EndOfBlock = exit {
            self.transition_after_block();
        }
        Ok(exit)
    }

    #[inline(never)]
    fn tail_huffman(
        &mut self,
        input: &[u8],
        consumed: &mut usize,
        output: &mut [u8],
        written: &mut usize,
    ) -> Result<FastExit, Error> {
        let (mut acc, mut nbits) = self.bit_reader.parts();
        let mut ip = *consumed;
        let mut op = *written;
        let mut exit = FastExit::Margin;
        let mut err = None;
        if input.len() - ip < FAST_IN_MARGIN {
            return Ok(exit);
        }
        let in_end = input.len() - FAST_IN_MARGIN;
        let lit = &self.tables.lit;
        let dist_t = &self.tables.dist;
        let history = self.window_size;
        let win_cap = self.win_cap;
        macro_rules! consume {
            ($n:expr) => {{
                let n = $n;
                acc >>= n;
                nbits -= n;
            }};
        }
        while ip <= in_end {
            if nbits < 56 {
                let w = u64::from_le_bytes(input[ip..ip + 8].try_into().unwrap());
                acc |= w << nbits;
                ip += ((63 - nbits) >> 3) as usize;
                nbits |= 56;
            }
            let e = lit.lookup(acc);
            if e & LIT != 0 {
                consume!(inftable::total_len(e));
                let byte = inftable::value(e) as u8;
                if op == output.len() {
                    exit = FastExit::Stopped(HuffmanPhase::PendingLiteral(byte));
                    break;
                }
                output[op] = byte;
                op += 1;
                continue;
            }
            if e & EXC != 0 {
                let k = inftable::kind(e);
                if k == K_EOB {
                    consume!(inftable::total_len(e));
                    exit = FastExit::EndOfBlock;
                } else if k == K_BAD {
                    err = Some(Error::Corrupt);
                } else {
                    err = Some(Error::InvalidHuffmanTree);
                }
                break;
            }
            let saved = acc;
            consume!(inftable::total_len(e));
            let length = (inftable::value(e) + inftable::extra_value(e, saved)) as usize;
            let de = dist_t.lookup(acc);
            if de & EXC != 0 {
                err = Some(if inftable::kind(de) == K_BAD {
                    Error::Corrupt
                } else {
                    Error::InvalidHuffmanTree
                });
                break;
            }
            let saved = acc;
            consume!(inftable::total_len(de));
            let distance = (inftable::value(de) + inftable::extra_value(de, saved)) as usize;
            if distance > history + op || distance > win_cap {
                err = Some(Error::InvalidDistance);
                break;
            }
            if length + 32 <= output.len() - op {
                if distance <= op {
                    copy_match_fast(output, op, distance, length);
                    op += length;
                } else {
                    op = self.copy_from_window(output, op, distance, length);
                }
                continue;
            }
            let n = self.copy_match(output, &mut op, distance, length);
            if n < length {
                exit = FastExit::Stopped(HuffmanPhase::EmittingMatch {
                    distance: distance as u16,
                    remaining: (length - n) as u16,
                });
                break;
            }
        }
        if let Some(e) = err {
            *written = op;
            return Err(self.poison(e));
        }
        self.bit_reader.set_parts(acc, nbits);
        *consumed = ip;
        *written = op;
        if let FastExit::EndOfBlock = exit {
            self.transition_after_block();
        }
        Ok(exit)
    }

    #[inline(never)]
    fn copy_from_window(
        &self,
        output: &mut [u8],
        op: usize,
        distance: usize,
        length: usize,
    ) -> usize {
        let back = distance - op;
        let src = self.hist_end - back;
        if length <= back {
            let w = &self.window;
            let end = op + length;
            let chunk: [u8; 16] = w[src..src + 16].try_into().unwrap();
            output[op..op + 16].copy_from_slice(&chunk);
            let chunk: [u8; 16] = w[src + 16..src + 32].try_into().unwrap();
            output[op + 16..op + 32].copy_from_slice(&chunk);
            if length > 32 {
                let mut s = src + 32;
                let mut d = op + 32;
                loop {
                    let chunk: [u8; 16] = w[s..s + 16].try_into().unwrap();
                    output[d..d + 16].copy_from_slice(&chunk);
                    s += 16;
                    d += 16;
                    if d >= end {
                        break;
                    }
                }
            }
            end
        } else {
            let mut w = op;
            self.copy_match(output, &mut w, distance, length);
            w
        }
    }

    fn step(
        &mut self,
        input: &[u8],
        consumed: &mut usize,
        output: &mut [u8],
        written: &mut usize,
    ) -> Result<bool, Error> {
        match core::mem::replace(&mut self.state, DecState::Done) {
            DecState::Done => {
                self.state = DecState::Done;
                Ok(false)
            }

            DecState::BlockHeader => {
                if self.bit_reader.bits_available() < 3 {
                    self.state = DecState::BlockHeader;
                    return Ok(false);
                }
                let bfinal = self.bit_reader.peek(1);
                self.bit_reader.drop_bits(1);
                let btype = self.bit_reader.peek(2) as u8;
                self.bit_reader.drop_bits(2);
                self.last_block = bfinal != 0;
                match btype {
                    0 => self.state = DecState::StoredAlign,
                    1 => {
                        if !self.tables.fixed {
                            let t = &mut *self.tables;
                            t.lit.build(&FIXED_LIT_LENGTHS, Alphabet::LitLen)?;
                            t.dist.build(&FIXED_DIST_LENGTHS, Alphabet::Dist)?;
                            t.fixed = true;
                        }
                        self.state = DecState::HuffmanBlock(HuffmanPhase::NextSymbol);
                    }
                    2 => self.state = DecState::DynamicHeader,
                    _ => return Err(self.poison(Error::InvalidBlockType)),
                }
                Ok(true)
            }

            DecState::StoredAlign => {
                self.bit_reader.align_to_byte();
                self.state = DecState::StoredLength;
                Ok(true)
            }

            DecState::StoredLength => {
                if self.bit_reader.bits_available() < 32 {
                    self.state = DecState::StoredLength;
                    return Ok(false);
                }
                let len = self.bit_reader.peek(16) as u16;
                self.bit_reader.drop_bits(16);
                let nlen = self.bit_reader.peek(16) as u16;
                self.bit_reader.drop_bits(16);
                if len != !nlen {
                    return Err(self.poison(Error::Corrupt));
                }
                self.state = DecState::Stored {
                    remaining: len as u32,
                };
                Ok(true)
            }

            DecState::Stored { mut remaining } => {
                let mut progress = false;
                while remaining > 0
                    && self.bit_reader.bits_available() >= 8
                    && *written < output.len()
                {
                    output[*written] = self.bit_reader.peek(8) as u8;
                    *written += 1;
                    self.bit_reader.drop_bits(8);
                    remaining -= 1;
                    progress = true;
                }
                let n = (remaining as usize)
                    .min(input.len() - *consumed)
                    .min(output.len() - *written);
                if n > 0 {
                    output[*written..*written + n]
                        .copy_from_slice(&input[*consumed..*consumed + n]);
                    *written += n;
                    *consumed += n;
                    remaining -= n as u32;
                    progress = true;
                }
                if remaining == 0 {
                    self.transition_after_block();
                    progress = true;
                } else {
                    self.state = DecState::Stored { remaining };
                }
                Ok(progress)
            }

            DecState::DynamicHeader => {
                if self.bit_reader.bits_available() < 14 {
                    self.state = DecState::DynamicHeader;
                    return Ok(false);
                }
                let hlit = self.bit_reader.peek(5) as u8;
                self.bit_reader.drop_bits(5);
                let hdist = self.bit_reader.peek(5) as u8;
                self.bit_reader.drop_bits(5);
                let hclen = self.bit_reader.peek(4) as u8;
                self.bit_reader.drop_bits(4);
                if hlit > 29 || hdist > 29 || hclen > 15 {
                    return Err(self.poison(Error::Corrupt));
                }
                self.state = DecState::DynamicHCLENLengths {
                    hlit,
                    hdist,
                    hclen,
                    idx: 0,
                    cl_lens: [0u8; 19],
                };
                Ok(true)
            }

            DecState::DynamicHCLENLengths {
                hlit,
                hdist,
                hclen,
                mut idx,
                mut cl_lens,
            } => {
                let total = hclen as usize + 4;
                let mut progress = false;
                while (idx as usize) < total {
                    if self.bit_reader.bits_available() < 3 {
                        break;
                    }
                    let len = self.bit_reader.peek(3) as u8;
                    self.bit_reader.drop_bits(3);
                    cl_lens[CODE_LENGTH_ORDER[idx as usize]] = len;
                    idx += 1;
                    progress = true;
                }
                if (idx as usize) < total {
                    self.state = DecState::DynamicHCLENLengths {
                        hlit,
                        hdist,
                        hclen,
                        idx,
                        cl_lens,
                    };
                    return Ok(progress);
                }
                let cl_dec =
                    CanonicalDecoder::<19>::from_lengths(&cl_lens).map_err(|e| self.poison(e))?;
                let hlit_count = hlit as u16 + 257;
                let hdist_count = hdist + 1;
                let work = DynamicLensWork {
                    cl_dec,
                    hlit_count,
                    hdist_count,
                    lengths: [0u8; 320],
                    pos: 0,
                    prev_len: 0,
                    sub: DynLenSub::Symbol,
                };
                self.state = DecState::DynamicCodeLengthsData(Box::new(work));
                Ok(true)
            }

            DecState::DynamicCodeLengthsData(mut work) => {
                let total = work.hlit_count as usize + work.hdist_count as usize;
                let mut progress = false;

                loop {
                    if (work.pos as usize) >= total {
                        break;
                    }
                    match work.sub {
                        DynLenSub::Symbol => {
                            match work.cl_dec.decode(&mut self.bit_reader) {
                                Ok(Some(sym)) => {
                                    progress = true;
                                    match sym {
                                        0..=15 => {
                                            work.lengths[work.pos as usize] = sym as u8;
                                            work.prev_len = sym as u8;
                                            work.pos += 1;
                                        }
                                        16 => work.sub = DynLenSub::RepeatPrev,
                                        17 => work.sub = DynLenSub::RepeatZeroShort,
                                        18 => work.sub = DynLenSub::RepeatZeroLong,
                                        _ => {
                                            return Err(self.poison(Error::Corrupt));
                                        }
                                    }
                                }
                                Ok(None) => break, // need more bits
                                Err(e) => {
                                    return Err(self.poison(e));
                                }
                            }
                        }
                        DynLenSub::RepeatPrev => {
                            if self.bit_reader.bits_available() < 2 {
                                break;
                            }
                            let n = self.bit_reader.peek(2) as usize + 3;
                            self.bit_reader.drop_bits(2);
                            if work.pos as usize + n > total || work.pos == 0 {
                                return Err(self.poison(Error::Corrupt));
                            }
                            let v = work.prev_len;
                            let p = work.pos as usize;
                            work.lengths[p..p + n].fill(v);
                            work.pos += n as u16;
                            work.sub = DynLenSub::Symbol;
                            progress = true;
                        }
                        DynLenSub::RepeatZeroShort => {
                            if self.bit_reader.bits_available() < 3 {
                                break;
                            }
                            let n = self.bit_reader.peek(3) as usize + 3;
                            self.bit_reader.drop_bits(3);
                            if work.pos as usize + n > total {
                                return Err(self.poison(Error::Corrupt));
                            }
                            let p = work.pos as usize;
                            work.lengths[p..p + n].fill(0);
                            work.pos += n as u16;
                            work.prev_len = 0;
                            work.sub = DynLenSub::Symbol;
                            progress = true;
                        }
                        DynLenSub::RepeatZeroLong => {
                            if self.bit_reader.bits_available() < 7 {
                                break;
                            }
                            let n = self.bit_reader.peek(7) as usize + 11;
                            self.bit_reader.drop_bits(7);
                            if work.pos as usize + n > total {
                                return Err(self.poison(Error::Corrupt));
                            }
                            let p = work.pos as usize;
                            work.lengths[p..p + n].fill(0);
                            work.pos += n as u16;
                            work.prev_len = 0;
                            work.sub = DynLenSub::Symbol;
                            progress = true;
                        }
                    }
                }

                if (work.pos as usize) < total {
                    self.state = DecState::DynamicCodeLengthsData(work);
                    return Ok(progress);
                }

                let hlit = work.hlit_count as usize;
                let hdist = work.hdist_count as usize;
                let t = &mut *self.tables;
                t.fixed = false;
                let r = t
                    .lit
                    .build(&work.lengths[..hlit], Alphabet::LitLen)
                    .and_then(|()| {
                        t.dist
                            .build(&work.lengths[hlit..hlit + hdist], Alphabet::Dist)
                    });
                r.map_err(|e| self.poison(e))?;
                self.state = DecState::HuffmanBlock(HuffmanPhase::NextSymbol);
                Ok(true)
            }

            DecState::HuffmanBlock(mut phase) => {
                let mut progress = false;
                loop {
                    match phase {
                        HuffmanPhase::NextSymbol => {
                            if input.len() - *consumed >= FAST_IN_MARGIN {
                                let before = (*consumed, *written, self.bit_reader.parts());
                                let mut exit = FastExit::Margin;
                                if output.len() - *written >= FAST_OUT_MARGIN {
                                    exit = self.fast_huffman(input, consumed, output, written)?;
                                }
                                if let FastExit::Margin = exit {
                                    exit = self.tail_huffman(input, consumed, output, written)?;
                                }
                                if before != (*consumed, *written, self.bit_reader.parts()) {
                                    progress = true;
                                }
                                match exit {
                                    FastExit::EndOfBlock => return Ok(true),
                                    FastExit::Stopped(p) => {
                                        phase = p;
                                        break;
                                    }
                                    FastExit::Margin => {}
                                }
                            }
                            let (bits, avail) = self.bit_reader.parts();
                            let e = match self.tables.lit.decode_short(bits, avail) {
                                Ok(Some(e)) => e,
                                Ok(None) => break,
                                Err(e) => return Err(self.poison(e)),
                            };
                            self.bit_reader.drop_bits(inftable::code_len(e));
                            progress = true;
                            if e & LIT != 0 {
                                let byte = inftable::value(e) as u8;
                                if *written >= output.len() {
                                    phase = HuffmanPhase::PendingLiteral(byte);
                                    break;
                                }
                                output[*written] = byte;
                                *written += 1;
                            } else if e & EXC == 0 {
                                phase = HuffmanPhase::LengthExtra {
                                    base_length: inftable::value(e) as u16,
                                    extra_bits: inftable::extra_bits(e) as u8,
                                };
                            } else if inftable::kind(e) == K_EOB {
                                self.transition_after_block();
                                return Ok(true);
                            } else {
                                return Err(self.poison(Error::Corrupt));
                            }
                        }
                        HuffmanPhase::LengthExtra {
                            base_length,
                            extra_bits,
                        } => {
                            if self.bit_reader.bits_available() < extra_bits as u32 {
                                break;
                            }
                            let extra = self.bit_reader.peek(extra_bits as u32) as u16;
                            self.bit_reader.drop_bits(extra_bits as u32);
                            let length = base_length + extra;
                            phase = HuffmanPhase::DistanceSymbol { length };
                            progress = true;
                        }
                        HuffmanPhase::DistanceSymbol { length } => {
                            let (bits, avail) = self.bit_reader.parts();
                            let e = match self.tables.dist.decode_short(bits, avail) {
                                Ok(Some(e)) => e,
                                Ok(None) => break,
                                Err(e) => return Err(self.poison(e)),
                            };
                            self.bit_reader.drop_bits(inftable::code_len(e));
                            progress = true;
                            if e & EXC != 0 {
                                return Err(self.poison(Error::Corrupt));
                            }
                            phase = HuffmanPhase::DistanceExtra {
                                length,
                                base_dist: inftable::value(e) as u16,
                                extra_bits: inftable::extra_bits(e) as u8,
                            };
                        }
                        HuffmanPhase::DistanceExtra {
                            length,
                            base_dist,
                            extra_bits,
                        } => {
                            if self.bit_reader.bits_available() < extra_bits as u32 {
                                break;
                            }
                            let extra = self.bit_reader.peek(extra_bits as u32) as u16;
                            self.bit_reader.drop_bits(extra_bits as u32);
                            let distance = base_dist + extra;
                            if distance == 0
                                || (distance as usize) > self.window_size + *written
                                || (distance as usize) > self.win_cap
                            {
                                return Err(self.poison(Error::InvalidDistance));
                            }
                            phase = HuffmanPhase::EmittingMatch {
                                distance,
                                remaining: length,
                            };
                            progress = true;
                        }
                        HuffmanPhase::EmittingMatch {
                            distance,
                            remaining,
                        } => {
                            let n = self.copy_match(
                                output,
                                written,
                                distance as usize,
                                remaining as usize,
                            );
                            if n > 0 {
                                progress = true;
                            }
                            let remaining = remaining - n as u16;
                            if remaining == 0 {
                                phase = HuffmanPhase::NextSymbol;
                            } else {
                                phase = HuffmanPhase::EmittingMatch {
                                    distance,
                                    remaining,
                                };
                                break;
                            }
                        }
                        HuffmanPhase::PendingLiteral(byte) => {
                            if *written >= output.len() {
                                break;
                            }
                            output[*written] = byte;
                            *written += 1;
                            progress = true;
                            phase = HuffmanPhase::NextSymbol;
                        }
                    }
                }
                self.state = DecState::HuffmanBlock(phase);
                Ok(progress)
            }
        }
    }
}
