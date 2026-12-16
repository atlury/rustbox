extern crate alloc;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;
use crate::traits::{RawDecoder, RawProgress};

use super::bits::BitReader;
use super::bwt::{InverseBufs, bwt_inverse_into};
use super::crc::Crc32;
use super::huffman::{DecodeTable, MAX_CODE_LEN};
use super::mtf_ops::DecodeList;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const STREAM_END_MAGIC: u64 = 0x1772_4538_5090;

const MAX_SELECTORS: usize = 18002;

const INPUT_WINDOW: usize = 64 * 1024;

const MAX_BLOCK_HEADER_BITS: usize = 8 * 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecoderConfig {
    pub multi_stream: bool,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self { multi_stream: true }
    }
}

impl DecoderConfig {
    pub fn with_multi_stream(mut self, multi_stream: bool) -> Self {
        self.multi_stream = multi_stream;
        self
    }
}

const RNUMS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Header,
    BlockOrEnd,
    Symbols,
    DrainDecoded,
    StreamCrc,
    BetweenStreams,
    Done,
}

struct BlockDecode {
    stored_crc: u32,
    randomised: bool,
    origin: u32,
    alphabet: Vec<u8>,
    selectors: Vec<u8>,
    tables: Vec<DecodeTable>,
    max_len: usize,
    l_column: Vec<u8>,
    mtf: DecodeList,
    group_idx: usize,
    symbols_in_group: usize,
    zero_run: u32,
    zero_weight: u32,
}

const GROUP_BYTES: usize = 50 * 20 / 8 + 16;

impl BlockDecode {
    #[inline(always)]
    fn symbol(&mut self, s: u16) -> Result<(), Error> {
        if s <= 1 {
            self.zero_run += (u32::from(s) + 1) * self.zero_weight;
            self.zero_weight *= 2;
            if self.l_column.len() + self.zero_run as usize > self.max_len {
                return Err(Error::Corrupt);
            }
        } else {
            if self.zero_run > 0 {
                let run = self.zero_run as usize;
                let front = self.mtf.front();
                self.l_column.resize(self.l_column.len() + run, front);
                self.zero_run = 0;
                self.zero_weight = 1;
            }
            let idx = (s - 1) as usize;
            if idx >= self.alphabet.len() || self.l_column.len() >= self.max_len {
                return Err(Error::Corrupt);
            }
            let b = self.mtf.decode(idx as u8);
            self.l_column.push(b);
        }
        Ok(())
    }

    fn decode_groups(&mut self, buf: &[u8], pos: &mut usize, eob: u16) -> Result<bool, Error> {
        let mut p = *pos;
        loop {
            if (p >> 3) + GROUP_BYTES > buf.len() {
                *pos = p;
                return Ok(false);
            }
            if self.symbols_in_group == 0 {
                if self.group_idx >= self.selectors.len() {
                    return Err(Error::Corrupt);
                }
                self.symbols_in_group = 50;
            }
            let sel = self.selectors[self.group_idx] as usize;
            let left = self.symbols_in_group;
            self.symbols_in_group = 0;
            self.group_idx += 1;
            let mut at = p >> 3;
            let mut bits = 0u64;
            let mut nb = 0u32;
            let refill = |bits: &mut u64, nb: &mut u32, at: &mut usize| {
                let w = u64::from_be_bytes(buf[*at..*at + 8].try_into().unwrap());
                *bits |= w >> *nb;
                *at += ((63 - *nb) >> 3) as usize;
                *nb |= 56;
            };
            refill(&mut bits, &mut nb, &mut at);
            bits <<= p & 7;
            nb -= (p & 7) as u32;
            for k in 1..=left {
                refill(&mut bits, &mut nb, &mut at);
                let (s, len) = self.tables[sel].decode_window((bits >> 32) as u32, 32)?;
                bits <<= len;
                nb -= len as u32;
                if s == eob {
                    if k < left {
                        self.symbols_in_group = left - k;
                        self.group_idx -= 1;
                    }
                    *pos = at * 8 - nb as usize;
                    return Ok(true);
                }
                self.symbol(s)?;
            }
            p = at * 8 - nb as usize;
        }
    }
}

struct BlockOut {
    data: Vec<u8>,
    pos: usize,
    last: u8,
    run: u8,
    repeat: u8,
    crc: Crc32,
    stored_crc: u32,
}

impl BlockOut {
    fn expand(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        let start = *written;
        let mut w = start;
        loop {
            if self.repeat > 0 {
                let n = (self.repeat as usize).min(output.len() - w);
                if n == 0 {
                    break;
                }
                output[w..w + n].fill(self.last);
                self.repeat -= n as u8;
                w += n;
                continue;
            }
            let Some(&b) = self.data.get(self.pos) else {
                break;
            };
            if self.run == 4 {
                self.pos += 1;
                self.repeat = b;
                self.run = 0;
                continue;
            }
            if w == output.len() {
                break;
            }
            let lim = (self.data.len() - self.pos).min(output.len() - w);
            let src = &self.data[self.pos..self.pos + lim];
            let (mut run, mut last) = (self.run, self.last);
            let mut k = 0;
            while k < lim {
                let b = src[k];
                k += 1;
                if run > 0 && b == last {
                    run += 1;
                    if run == 4 {
                        break;
                    }
                } else {
                    last = b;
                    run = 1;
                }
            }
            output[w..w + k].copy_from_slice(&src[..k]);
            (self.run, self.last) = (run, last);
            self.pos += k;
            w += k;
        }
        self.crc.update(&output[start..w]);
        *written = w;
        self.pos == self.data.len() && self.repeat == 0
    }
}

pub struct Decoder {
    config: DecoderConfig,

    in_buf: Vec<u8>,
    bit_pos: usize,

    out: Option<BlockOut>,

    block: Option<Box<BlockDecode>>,

    combined_crc: u32,

    level: u8,

    spare_column: Vec<u8>,
    inverse_bufs: InverseBufs,
    spare_out: Vec<u8>,

    phase: Phase,
    poisoned: bool,

    finishing: bool,
    retry_at: usize,
    output_limit: Option<u64>,
    output_produced: u64,
    #[cfg(test)]
    copied_in: usize,

}

impl Decoder {
    #[cfg(test)]
    fn buffered_out(&self) -> usize {
        self.out.as_ref().map_or(0, |o| o.data.len())
    }

    pub fn new() -> Self {
        Self::with_config(DecoderConfig::default())
    }

    pub fn with_config(config: DecoderConfig) -> Self {
        Self {
            config,
            in_buf: Vec::new(),
            bit_pos: 0,
            out: None,
            block: None,
            combined_crc: 0,
            level: 0,
            spare_column: Vec::new(),
            inverse_bufs: InverseBufs::default(),
            spare_out: Vec::new(),
            phase: Phase::Header,
            poisoned: false,
            finishing: false,
            retry_at: 0,
            output_limit: None,
            output_produced: 0,
            #[cfg(test)]
            copied_in: 0,
        }
    }

    fn poison(&mut self, e: Error) -> Error {
        self.poisoned = true;
        e
    }

    fn step(&mut self) -> Result<bool, Error> {
        let r = match self.phase {
            Phase::Header => self.try_header(),
            Phase::BlockOrEnd => self.try_block_or_end(),
            Phase::Symbols => self.decode_symbols(),
            Phase::DrainDecoded => Ok(false), // caller drains, then we advance from BlockOrEnd
            Phase::StreamCrc => self.try_stream_crc(),
            Phase::BetweenStreams => self.try_between_streams(),
            Phase::Done => Ok(false),
        };
        r.map_err(|e| self.poison(e))
    }

    fn try_header(&mut self) -> Result<bool, Error> {
        let off = self.bit_pos / 8;
        if self.in_buf.len() - off < 4 {
            return Ok(false);
        }
        if &self.in_buf[off..off + 3] != b"BZh" {
            return Err(Error::BadHeader);
        }
        let lvl = self.in_buf[off + 3];
        if !(b'1'..=b'9').contains(&lvl) {
            return Err(Error::BadHeader);
        }
        self.level = lvl - b'0';
        self.bit_pos += 32;
        self.phase = Phase::BlockOrEnd;
        Ok(true)
    }

    fn try_block_or_end(&mut self) -> Result<bool, Error> {
        let available_bits = self.in_buf.len() * 8 - self.bit_pos;
        if available_bits < 48 {
            return Ok(false);
        }
        let mut br = BitReader::new_at(&self.in_buf, self.bit_pos);
        let magic = br.read_bits_48()?;
        if magic == BLOCK_MAGIC {
            if !self.finishing && self.in_buf.len() < self.retry_at {
                return Ok(false);
            }
            match self.read_block_header(br.position()) {
                Ok((block, pos)) => {
                    self.retry_at = 0;
                    self.bit_pos = pos;
                    self.block = Some(Box::new(block));
                    self.phase = Phase::Symbols;
                    Ok(true)
                }
                Err(Error::UnexpectedEnd) => {
                    let parsed = self.in_buf.len() - self.bit_pos / 8;
                    self.retry_at = self.in_buf.len() + (parsed / 8).max(1);
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        } else if magic == STREAM_END_MAGIC {
            self.bit_pos = br.position();
            self.phase = Phase::StreamCrc;
            Ok(true)
        } else {
            Err(Error::Corrupt)
        }
    }

    fn try_stream_crc(&mut self) -> Result<bool, Error> {
        let available_bits = self.in_buf.len() * 8 - self.bit_pos;
        if available_bits < 32 {
            return Ok(false);
        }
        let mut br = BitReader::new_at(&self.in_buf, self.bit_pos);
        let expected = br.read_bits(32)?;
        if expected != self.combined_crc {
            return Err(Error::ChecksumMismatch);
        }
        self.bit_pos = br.position().next_multiple_of(8);
        self.phase = if self.config.multi_stream {
            Phase::BetweenStreams
        } else {
            Phase::Done
        };
        Ok(true)
    }

    fn try_between_streams(&mut self) -> Result<bool, Error> {
        let avail = &self.in_buf[self.bit_pos / 8..];
        let n = avail.len().min(3);
        if avail[..n] != b"BZh"[..n] {
            self.phase = Phase::Done;
            return Ok(true);
        }
        if avail.len() < 4 {
            if self.finishing {
                self.phase = Phase::Done;
                return Ok(true);
            }
            return Ok(false);
        }
        if (b'1'..=b'9').contains(&avail[3]) {
            self.combined_crc = 0;
            self.phase = Phase::Header;
        } else {
            self.phase = Phase::Done;
        }
        Ok(true)
    }

    fn read_block_header(&self, pos: usize) -> Result<(BlockDecode, usize), Error> {
        let mut br = BitReader::new_at(&self.in_buf, pos);

        let stored_crc = br.read_bits(32)?;
        let randomised = br.read_bit()? != 0;
        let origin = br.read_bits(24)?;

        let stripe_top = br.read_bits(16)?;
        let mut alphabet: Vec<u8> = Vec::with_capacity(64);
        for stripe in 0..16 {
            let stripe_used = stripe_top & (1 << (15 - stripe)) != 0;
            if !stripe_used {
                continue;
            }
            let mask = br.read_bits(16)?;
            for byte in 0..16 {
                if mask & (1 << (15 - byte)) != 0 {
                    alphabet.push(((stripe << 4) | byte) as u8);
                }
            }
        }
        if alphabet.is_empty() {
            return Err(Error::Corrupt);
        }
        let alpha_size = alphabet.len() + 2; // RUNA/RUNB merged + EOB

        let num_tables = br.read_bits(3)? as usize;
        if !(2..=6).contains(&num_tables) {
            return Err(Error::Corrupt);
        }
        let num_selectors = br.read_bits(15)? as usize;
        if num_selectors == 0 {
            return Err(Error::Corrupt);
        }

        let mut mtf_list: Vec<u8> = (0..num_tables as u8).collect();
        let mut selectors: Vec<u8> = Vec::with_capacity(num_selectors.min(MAX_SELECTORS));
        for _ in 0..num_selectors {
            let mut pos = 0;
            loop {
                if pos >= num_tables {
                    return Err(Error::Corrupt);
                }
                let bit = br.read_bit()?;
                if bit == 0 {
                    break;
                }
                pos += 1;
            }
            if selectors.len() < MAX_SELECTORS {
                let v = mtf_list.remove(pos);
                selectors.push(v);
                mtf_list.insert(0, v);
            }
        }

        let mut tables: Vec<DecodeTable> = Vec::with_capacity(num_tables);
        for _ in 0..num_tables {
            let mut cur = br.read_bits(5)? as i32;
            if !(1..=(MAX_CODE_LEN as i32)).contains(&cur) {
                return Err(Error::Corrupt);
            }
            let mut lens = vec![0u8; alpha_size];
            for symbol_len in lens.iter_mut() {
                loop {
                    let b = br.read_bit()?;
                    if b == 0 {
                        break;
                    }
                    let dir = br.read_bit()?;
                    if dir == 0 {
                        cur += 1;
                    } else {
                        cur -= 1;
                    }
                    if !(1..=(MAX_CODE_LEN as i32)).contains(&cur) {
                        return Err(Error::Corrupt);
                    }
                    if br.position() - pos > MAX_BLOCK_HEADER_BITS {
                        return Err(Error::Corrupt);
                    }
                }
                *symbol_len = cur as u8;
            }
            tables.push(DecodeTable::from_lengths(&lens)?);
        }

        let mut mtf = [0u8; 256];
        mtf[..alphabet.len()].copy_from_slice(&alphabet);
        let block = BlockDecode {
            stored_crc,
            randomised,
            origin,
            alphabet,
            selectors,
            tables,
            max_len: self.level as usize * 100_000,
            l_column: Vec::new(),
            mtf: DecodeList::new(&mtf),
            group_idx: 0,
            symbols_in_group: 0,
            zero_run: 0,
            zero_weight: 1,
        };
        Ok((block, br.position()))
    }

    fn decode_symbols(&mut self) -> Result<bool, Error> {
        let mut blk = self.block.take().expect("Symbols phase without a block");
        if blk.l_column.capacity() == 0 {
            blk.l_column = core::mem::take(&mut self.spare_column);
            blk.l_column.clear();
            blk.l_column.reserve(blk.max_len);
        }
        let start = self.bit_pos;
        let num_used = blk.alphabet.len();
        let eob = (num_used + 1) as u16;

        let mut ended = blk.decode_groups(&self.in_buf, &mut self.bit_pos, eob)?;
        if !ended {
            let mut br = BitReader::new_at(&self.in_buf, self.bit_pos);
            ended = loop {
                if blk.symbols_in_group == 0 {
                    if blk.group_idx >= blk.selectors.len() {
                        return Err(Error::Corrupt);
                    }
                    blk.symbols_in_group = 50;
                }
                let tbl = &blk.tables[blk.selectors[blk.group_idx] as usize];
                let (w, avail) = br.peek32();
                let s = match tbl.decode_window(w, avail) {
                    Ok((s, len)) => {
                        br.skip(len);
                        s
                    }
                    Err(Error::UnexpectedEnd) => {
                        self.bit_pos = br.position();
                        break false;
                    }
                    Err(e) => return Err(e),
                };
                blk.symbols_in_group -= 1;
                if blk.symbols_in_group == 0 {
                    blk.group_idx += 1;
                }
                if s == eob {
                    self.bit_pos = br.position();
                    break true;
                }
                blk.symbol(s)?;
            };
        }
        if !ended {
            let progressed = self.bit_pos != start;
            self.block = Some(blk);
            return Ok(progressed);
        }

        if blk.zero_run > 0 {
            let run = blk.zero_run as usize;
            let front = blk.mtf.front();
            blk.l_column.resize(blk.l_column.len() + run, front);
        }

        let l_column = blk.l_column;
        if blk.origin as usize >= l_column.len() {
            return Err(Error::Corrupt);
        }
        let mut bwt = core::mem::take(&mut self.spare_out);
        bwt_inverse_into(&l_column, blk.origin, &mut self.inverse_bufs, &mut bwt);
        self.spare_column = l_column;
        if blk.randomised {
            derandomise(&mut bwt);
        }
        self.out = Some(BlockOut {
            data: bwt,
            pos: 0,
            last: 0,
            run: 0,
            repeat: 0,
            crc: Crc32::new(),
            stored_crc: blk.stored_crc,
        });
        self.phase = Phase::DrainDecoded;
        Ok(true)
    }

    fn run(&mut self, output: &mut [u8], written: &mut usize) -> Result<bool, Error> {
        loop {
            self.drain(output, written)?;
            if matches!(self.phase, Phase::Done) {
                return Ok(false);
            }
            if *written == output.len() && !output.is_empty() {
                return Ok(false);
            }
            if !self.step()? {
                return Ok(self.phase != Phase::DrainDecoded);
            }
        }
    }

    fn drain(&mut self, output: &mut [u8], written: &mut usize) -> Result<(), Error> {
        let Some(out) = self.out.as_mut() else {
            return Ok(());
        };
        let before = *written;
        let done_blk = out.expand(output, written);
        let delta = (*written - before) as u64;
        self.output_produced = self.output_produced.saturating_add(delta);
        if let Some(lim) = self.output_limit
            && self.output_produced > lim
        {
            return Err(self.poison(Error::OutputLimitExceeded));
        }
        if !done_blk {
            return Ok(());
        }
        let (computed, stored) = (out.crc.value(), out.stored_crc);
        if let Some(done) = self.out.take() {
            self.spare_out = done.data;
        }
        if computed != stored {
            return Err(self.poison(Error::ChecksumMismatch));
        }
        self.combined_crc = self.combined_crc.rotate_left(1) ^ stored;
        self.phase = Phase::BlockOrEnd;
        Ok(())
    }
}

fn derandomise(block: &mut [u8]) {
    let mut to_go: u32 = 0;
    let mut t_pos = 0usize;
    for b in block.iter_mut() {
        if to_go == 0 {
            to_go = RNUMS[t_pos] as u32;
            t_pos = (t_pos + 1) % RNUMS.len();
        }
        to_go -= 1;
        if to_go == 1 {
            *b ^= 1;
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
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        let mut written = 0usize;
        let mut taken = 0usize;

        let starved = loop {
            if !self.run(output, &mut written)? {
                break false;
            }
            if taken == input.len() {
                break true;
            }
            let off = self.bit_pos / 8;
            if off >= INPUT_WINDOW {
                self.in_buf.drain(..off);
                self.bit_pos -= off * 8;
                self.retry_at = self.retry_at.saturating_sub(off);
            }
            let n = (input.len() - taken).min(INPUT_WINDOW);
            self.in_buf.extend_from_slice(&input[taken..taken + n]);
            #[cfg(test)]
            { self.copied_in += n; }
            taken += n;
        };

        let mut consumed = taken;
        if !starved {
            let frontier = self.bit_pos.div_ceil(8);
            let give_back = (self.in_buf.len() - frontier).min(consumed);
            self.in_buf.truncate(self.in_buf.len() - give_back);
            consumed -= give_back;
        }

        Ok(RawProgress {
            consumed,
            written,
            done: matches!(self.phase, Phase::Done),
        })
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        self.finishing = true;
        let p = self.raw_decode(&[], output)?;
        if p.done {
            Ok(p)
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
        self.in_buf.clear();
        self.bit_pos = 0;
        self.out = None;
        self.block = None;
        self.combined_crc = 0;
        self.level = 0;
        self.phase = Phase::Header;
        self.poisoned = false;
        self.finishing = false;
        self.retry_at = 0;
        self.output_produced = 0;
    }
}

impl Decoder {
    pub fn set_output_limit(&mut self, max_output_bytes: u64) {
        self.output_limit = Some(max_output_bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bzip2::{Encoder, EncoderConfig};
    use crate::traits::RawEncoder;

    /// Deterministic incompressible bytes.
    fn noise(n: usize) -> Vec<u8> {
        let mut x: u32 = 0x9E37_79B9;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    fn encode(plain: &[u8], level: u8) -> Vec<u8> {
        let mut enc = Encoder::with_config(EncoderConfig { level });
        let mut out = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut pos = 0;
        while pos < plain.len() {
            let p = enc.raw_encode(&plain[pos..], &mut buf).unwrap();
            out.extend_from_slice(&buf[..p.written]);
            pos += p.consumed;
        }
        loop {
            let p = enc.raw_finish(&mut buf).unwrap();
            out.extend_from_slice(&buf[..p.written]);
            if p.done {
                break;
            }
        }
        out
    }

    /// A caller that passes everything it has left on each call (as
    /// `vec::decompress_to_vec` does) must not make the decoder copy the
    /// whole remainder every time: the bytes taken into `in_buf` stay
    /// proportional to the stream, whatever follows it.
    #[test]
    fn whole_remaining_input_per_call_is_not_recopied() {
        let plain = noise(300_000);
        let stream = encode(&plain, 1); // several 100 kB blocks
        let mut input = stream.clone();
        input.resize(stream.len() + (4 << 20), 0xA5); // trailing junk

        let mut dec = Decoder::new();
        let mut buf = [0u8; 1024];
        let mut got = Vec::new();
        let mut pos = 0;
        loop {
            let p = dec.raw_decode(&input[pos..], &mut buf).unwrap();
            got.extend_from_slice(&buf[..p.written]);
            pos += p.consumed;
            assert!(dec.in_buf.len() <= 1 << 20, "in_buf {}", dec.in_buf.len());
            if p.done {
                break;
            }
            assert!(p.consumed > 0 || p.written > 0, "stalled at {pos}");
        }
        assert!(got == plain);
        assert_eq!(pos, stream.len());
        assert!(
            dec.copied_in <= 3 * stream.len(),
            "copied {} bytes for a {}-byte stream",
            dec.copied_in,
            stream.len()
        );
    }

    /// `(b"a" * 259 + b"b" * 259) * 88803` through `bzip2 -9`: every
    /// run is the longest RLE-1 can code (four bytes and a count of
    /// 255), so 146 bytes decode to 46 MB.
    const MAX_RUNS_9: [u8; 146] = [
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x05, 0x0a, 0x41, 0xfd, 0x02,
        0x0f, 0x55, 0x41, 0x00, 0xc0, 0x00, 0x30, 0x00, 0x00, 0x08, 0x20, 0x00, 0x90, 0x19, 0xa6,
        0x82, 0x6a, 0xa6, 0xd4, 0xe1, 0x50, 0x12, 0xea, 0x15, 0x01, 0x2d, 0x52, 0x80, 0x96, 0x15,
        0x01, 0x2e, 0xa8, 0x90, 0x55, 0x59, 0x24, 0x82, 0xaa, 0xc2, 0xa0, 0x25, 0x85, 0x40, 0x4b,
        0x92, 0x48, 0x2a, 0xad, 0x52, 0x80, 0x97, 0x85, 0x40, 0x4b, 0xe6, 0x28, 0x2b, 0x24, 0xca,
        0x6b, 0x27, 0xcd, 0xb1, 0x69, 0xa0, 0x40, 0x2a, 0x78, 0x20, 0x18, 0x00, 0x06, 0x00, 0x00,
        0x01, 0x04, 0x00, 0x12, 0x20, 0xa5, 0x00, 0x52, 0xa6, 0xd4, 0xe2, 0xa1, 0x49, 0x38, 0x2a,
        0x14, 0x93, 0x52, 0x85, 0x24, 0xc5, 0x42, 0x92, 0x74, 0x24, 0x80, 0x31, 0x24, 0x80, 0x31,
        0x50, 0xa4, 0x98, 0xa8, 0x52, 0x4e, 0x24, 0x90, 0x07, 0x52, 0x85, 0x24, 0xc2, 0xa1, 0x49,
        0x3c, 0x5d, 0xc9, 0x14, 0xe1, 0x42, 0x40, 0xd1, 0xe4, 0x22, 0xdc,
    ];

    /// A block of maximal runs expands 51-fold. The decoder must not
    /// hold the expansion: what it keeps per block is bounded by the
    /// block size, and the rest goes straight to the caller, whose
    /// output limit (here 1 KiB a call) is thus honoured.
    #[test]
    fn run_expansion_is_not_materialised() {
        const TOTAL: usize = 518 * 88803;
        let mut dec = Decoder::new();
        let mut buf = [0u8; 1024];
        let mut input = &MAX_RUNS_9[..];
        let mut total = 0usize;
        let mut max_held = 0usize;
        loop {
            let p = if input.is_empty() {
                dec.raw_finish(&mut buf).unwrap()
            } else {
                dec.raw_decode(input, &mut buf).unwrap()
            };
            input = &input[p.consumed..];
            max_held = max_held.max(dec.buffered_out());
            // The output is runs of 259: a, b, a, b, ...
            let mut chunk = &buf[..p.written];
            while !chunk.is_empty() {
                let in_run = total % 259;
                let n = (259 - in_run).min(chunk.len());
                let want = if (total / 259).is_multiple_of(2) {
                    b'a'
                } else {
                    b'b'
                };
                assert!(chunk[..n] == [want; 259][..n], "at {total}");
                total += n;
                chunk = &chunk[n..];
            }
            if p.done {
                break;
            }
            assert!(
                p.consumed > 0 || p.written > 0 || input.is_empty(),
                "stalled at {total}"
            );
        }
        assert_eq!(total, TOTAL);
        assert!(input.is_empty());
        // A level-9 block is at most 900 000 bytes before expansion.
        assert!(max_held <= 900_000, "held {max_held} decoded bytes");
    }

    #[test]
    fn output_limit_stops_run_bomb_early() {
        use crate::traits::Decoder as _;
        let mut dec = Decoder::new();
        dec.set_output_limit(65_536);
        let mut buf = [0u8; 4096];
        let mut input = &MAX_RUNS_9[..];
        let mut total = 0usize;
        let err = loop {
            let res = if input.is_empty() {
                dec.finish(&mut buf)
            } else {
                dec.decode(input, &mut buf)
            };
            match res {
                Ok((p, _)) => {
                    input = &input[p.consumed..];
                    total += p.written;
                    assert!(total <= 70_000);
                }
                Err(e) => break e,
            }
        };
        assert_eq!(err, Error::OutputLimitExceeded);
    }

    fn expand_all(data: &[u8], out_chunk: usize) -> (Vec<u8>, u32) {
        let mut blk = BlockOut {
            data: data.to_vec(),
            pos: 0,
            last: 0,
            run: 0,
            repeat: 0,
            crc: Crc32::new(),
            stored_crc: 0,
        };
        let mut got = Vec::new();
        let mut buf = vec![0u8; out_chunk];
        loop {
            let mut w = 0;
            let done = blk.expand(&mut buf, &mut w);
            got.extend_from_slice(&buf[..w]);
            if done {
                break;
            }
            assert_eq!(w, out_chunk, "stopped short of a full buffer");
        }
        // Done stays done, and writes nothing more.
        let mut w = 0;
        assert!(blk.expand(&mut buf, &mut w));
        assert_eq!(w, 0);
        (got, blk.crc.value())
    }

    /// The incremental RLE-1 expansion agrees with the one-shot
    /// reference for any split of the output.
    #[test]
    fn incremental_rle1_matches_one_shot() {
        use crate::bzip2::rle::rle1_inverse;

        let mut cases: Vec<Vec<u8>> = vec![
            b"a".to_vec(),
            b"abc".to_vec(),
            b"aaab".to_vec(),
            // Four equal bytes at the very end, with no count.
            b"aaaa".to_vec(),
            b"xaaaa".to_vec(),
            vec![b'a', b'a', b'a', b'a', 0],
            vec![b'a', b'a', b'a', b'a', 0, b'a'],
            vec![b'a', b'a', b'a', b'a', 255],
            // A count equal to the run's byte, then the same byte again:
            // the run starts afresh after a count.
            vec![4, 4, 4, 4, 4, 4, 4, 4, 4, 1, 4],
            vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            vec![b'a', b'a', b'a', b'a', 3, b'a', b'a', b'a', b'a', 251, b'b'],
            [b'a', b'a', b'a', b'a', 255].repeat(50),
        ];
        // Small alphabets make runs, counts and their collisions common.
        let mut x: u32 = 12345;
        for len in [1usize, 2, 5, 17, 100, 1000] {
            for alphabet in [1u32, 2, 3, 6] {
                let v: Vec<u8> = (0..len)
                    .map(|_| {
                        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                        ((x >> 16) % alphabet) as u8
                    })
                    .collect();
                cases.push(v);
            }
        }
        for data in &cases {
            let want = rle1_inverse(data);
            let mut crc = Crc32::new();
            crc.update(&want);
            for out_chunk in [1usize, 2, 3, 4, 5, 7, 254, 255, 256, 259, 4096] {
                let (got, got_crc) = expand_all(data, out_chunk);
                assert!(got == want, "{data:?} by {out_chunk}");
                assert_eq!(got_crc, crc.value(), "{data:?} by {out_chunk}");
            }
        }
    }
}
