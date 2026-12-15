extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;
use crate::traits::{Flush, RawEncoder, RawProgress};

use super::bits::BitWriter;
use super::bwt::{DEFAULT_WORK_FACTOR, bwt_forward_into};
use super::crc::Crc32;
use super::huffman::{MAX_CODE_LEN, build_canonical_codes, build_canonical_lengths};
use super::mtf::mtf_forward_into;
use super::rle::rle2_forward_into;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    pub level: u8,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self { level: 6 }
    }
}

const BLOCK_MAGIC: u64 = 0x3141_5926_5359; // "1AY&SY"
const STREAM_END_MAGIC: u64 = 0x1772_4538_5090; // "sqrt(pi)"

const MAX_SELECTORS: usize = 18002; // matches bzip2 reference

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Accepting,
    Flushed,
    Done,
}

pub struct Encoder {
    config: EncoderConfig,
    work_factor: u8,
    block: Vec<u8>,
    nblock: usize,
    block_crc: Crc32,
    in_ch: u8,
    in_len: u32,
    out: Vec<u8>,
    out_idx: usize,
    header_written: bool,
    combined_crc: u32,
    bw: Option<BitWriter>,
    phase: Phase,
    sais_ws: super::sais::Workspace,
    l_buf: Vec<u8>,
    mtf_buf: Vec<u8>,
    sym_buf: Vec<u16>,
}

impl Encoder {
    pub fn new() -> Self {
        Self::with_config(EncoderConfig::default())
    }

    pub fn with_config(mut config: EncoderConfig) -> Self {
        config.level = config.level.clamp(1, 9);
        Self {
            config,
            work_factor: DEFAULT_WORK_FACTOR,
            block: Vec::new(),
            nblock: 0,
            block_crc: Crc32::new(),
            in_ch: 0,
            in_len: 0,
            out: Vec::new(),
            out_idx: 0,
            header_written: false,
            combined_crc: 0,
            bw: None,
            phase: Phase::Accepting,
            sais_ws: super::sais::Workspace::default(),
            l_buf: Vec::new(),
            mtf_buf: Vec::new(),
            sym_buf: Vec::new(),
        }
    }

    pub fn with_work_factor(mut self, work_factor: u8) -> Self {
        self.work_factor = if work_factor == 0 {
            DEFAULT_WORK_FACTOR
        } else {
            work_factor.min(250)
        };
        self
    }

    fn block_input_cap(&self) -> usize {
        (self.config.level as usize) * 100_000 - 19
    }

    fn absorb(&mut self, input: &[u8]) -> (usize, bool) {
        let cap = self.block_input_cap();
        if self.block.len() < cap + 5 {
            self.block.resize(cap + 5, 0);
        }
        let blk = &mut self.block[..cap + 5];
        let (mut ch, mut len, mut w) = (self.in_ch, self.in_len, self.nblock);
        let mut full = false;
        let mut i = 0;
        while i < input.len() {
            let b = input[i];
            if b == ch && len.wrapping_sub(1) < 254 {
                if len < 4 {
                    blk[w] = b;
                    w += 1;
                }
                len += 1;
            } else {
                if len >= 4 {
                    blk[w] = (len - 4) as u8;
                    w += 1;
                }
                if w >= cap {
                    len = 0;
                    full = true;
                    break;
                }
                blk[w] = b;
                w += 1;
                ch = b;
                len = 1;
            }
            i += 1;
        }
        (self.in_ch, self.in_len, self.nblock) = (ch, len, w);
        (i, full)
    }

    fn flush_run(&mut self) {
        if self.in_len >= 4 {
            self.block[self.nblock] = (self.in_len - 4) as u8;
            self.nblock += 1;
        }
        self.in_len = 0;
    }

    fn ensure_header(&mut self) {
        if self.header_written {
            return;
        }
        let mut bw = BitWriter::new();
        for b in [b'B', b'Z', b'h', b'0' + self.config.level] {
            bw.write_bits(8, b as u32);
        }
        self.bw = Some(bw);
        self.header_written = true;
    }

    fn encode_block(&mut self) {
        let rle1 = &self.block[..self.nblock];
        debug_assert!(!rle1.is_empty());

        let block_crc = self.block_crc.value();
        self.block_crc = Crc32::new();

        self.combined_crc = self.combined_crc.rotate_left(1) ^ block_crc;

        let origin = bwt_forward_into(
            &self.block[..self.nblock],
            self.work_factor,
            &mut self.sais_ws,
            &mut self.l_buf,
        );
        self.nblock = 0;

        let mut present = [false; 256];
        for &b in &self.l_buf {
            present[b as usize] = true;
        }
        let mut alphabet_buf = [0u8; 256];
        let mut num_used = 0usize;
        for (b, &p) in present.iter().enumerate() {
            if p {
                alphabet_buf[num_used] = b as u8;
                num_used += 1;
            }
        }
        let alphabet = &alphabet_buf[..num_used];

        mtf_forward_into(&self.l_buf, alphabet, &mut self.mtf_buf);

        rle2_forward_into(&self.mtf_buf, &mut self.sym_buf);
        let eob_symbol: u16 = (num_used as u16) + 1;
        self.sym_buf.push(eob_symbol);

        let alpha_size = num_used + 2; // includes EOB
        let num_tables = pick_num_tables(self.sym_buf.len());
        let num_selectors_total = self.sym_buf.len().div_ceil(50);
        debug_assert!(num_selectors_total >= 1);
        debug_assert!(num_selectors_total <= MAX_SELECTORS);

        let (tables, selectors) =
            optimize_tables(&self.sym_buf, alpha_size, num_tables, num_selectors_total);

        let codes: Vec<Vec<u32>> = tables
            .iter()
            .map(|lens| build_canonical_codes(lens))
            .collect();

        let bw = self.bw.as_mut().expect("header must be written first");

        bw.write_bits_48(BLOCK_MAGIC);
        bw.write_bits(32, block_crc);
        bw.write_bit(0);
        bw.write_bits(24, origin);

        let mut stripe_used = [false; 16];
        for &b in alphabet {
            stripe_used[(b >> 4) as usize] = true;
        }
        let mut stripe_top: u16 = 0;
        for (i, &u) in stripe_used.iter().enumerate() {
            if u {
                stripe_top |= 1 << (15 - i);
            }
        }
        bw.write_bits(16, stripe_top as u32);
        for (stripe, &used) in stripe_used.iter().enumerate() {
            if !used {
                continue;
            }
            let mut mask: u16 = 0;
            for byte in 0..16 {
                let candidate = (stripe << 4) | byte;
                if present[candidate] {
                    mask |= 1 << (15 - byte);
                }
            }
            bw.write_bits(16, mask as u32);
        }

        bw.write_bits(3, num_tables as u32);
        bw.write_bits(15, num_selectors_total as u32);

        let mut mtf_list: Vec<u8> = (0..num_tables as u8).collect();
        for &sel in &selectors {
            let mut pos = 0;
            while mtf_list[pos] != sel {
                pos += 1;
            }
            for _ in 0..pos {
                bw.write_bit(1);
            }
            bw.write_bit(0);
            if pos > 0 {
                let v = mtf_list.remove(pos);
                mtf_list.insert(0, v);
            }
        }

        for table in &tables {
            let mut cur = table[0] as i32;
            bw.write_bits(5, cur as u32);
            for &l in table.iter() {
                let target = l as i32;
                while cur != target {
                    if target > cur {
                        bw.write_bit(1);
                        bw.write_bit(0);
                        cur += 1;
                    } else {
                        bw.write_bit(1);
                        bw.write_bit(1);
                        cur -= 1;
                    }
                }
                bw.write_bit(0);
            }
        }

        let packed: Vec<u32> = tables
            .iter()
            .zip(&codes)
            .flat_map(|(lens, cds)| {
                lens.iter()
                    .zip(cds)
                    .map(|(&l, &c)| (u32::from(l) << 24) | c)
            })
            .collect();
        for (&sel, group) in selectors.iter().zip(self.sym_buf.chunks(HUFF_GROUP_SIZE)) {
            bw.write_codes(&packed[sel as usize * alpha_size..][..alpha_size], group);
        }
    }

    fn drain_out(&mut self, output: &mut [u8], written: &mut usize) {
        let avail = self.out.len() - self.out_idx;
        let space = output.len() - *written;
        let n = avail.min(space);
        if n > 0 {
            output[*written..*written + n]
                .copy_from_slice(&self.out[self.out_idx..self.out_idx + n]);
            self.out_idx += n;
            *written += n;
        }
        if self.out_idx == self.out.len() {
            self.out.clear();
            self.out_idx = 0;
        }
    }

    fn flush_full_bytes(&mut self) {
        if let Some(ref mut bw) = self.bw {
            bw.take_settled(&mut self.out);
        }
    }

    fn write_footer(&mut self) {
        let bw = self.bw.as_mut().expect("header must be written first");
        bw.write_bits_48(STREAM_END_MAGIC);
        bw.write_bits(32, self.combined_crc);
        bw.align_to_byte();
        bw.take_all(&mut self.out);
        self.bw = None;
    }
}

fn pick_num_tables(n_symbols: usize) -> usize {
    if n_symbols < 200 {
        2
    } else if n_symbols < 600 {
        3
    } else if n_symbols < 1200 {
        4
    } else if n_symbols < 2400 {
        5
    } else {
        6
    }
}

const HUFF_N_ITERS: usize = 4;

const HUFF_GROUP_SIZE: usize = 50;

const ICOST_LESSER: u8 = 0;
const ICOST_GREATER: u8 = 15;

fn optimize_tables(
    symbols: &[u16],
    alpha_size: usize,
    num_tables: usize,
    num_groups: usize,
) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut global_freq = vec![0u32; alpha_size];
    for &s in symbols {
        global_freq[s as usize] += 1;
    }

    let mut tables: Vec<Vec<u8>> = (0..num_tables)
        .map(|_| vec![ICOST_GREATER; alpha_size])
        .collect();
    {
        let n_mtf = symbols.len() as i64;
        let mut n_part = num_tables as i64;
        let mut rem_f = n_mtf;
        let mut gs = 0i64;
        while n_part > 0 {
            let t_freq = rem_f / n_part;
            let mut ge = gs - 1;
            let mut a_freq = 0i64;
            while a_freq < t_freq && ge < alpha_size as i64 - 1 {
                ge += 1;
                a_freq += global_freq[ge as usize] as i64;
            }
            if ge > gs
                && n_part != num_tables as i64
                && n_part != 1
                && ((num_tables as i64 - n_part) % 2 == 1)
            {
                a_freq -= global_freq[ge as usize] as i64;
                ge -= 1;
            }

            let lens = &mut tables[(n_part - 1) as usize];
            for (v, slot) in lens.iter_mut().enumerate() {
                let vi = v as i64;
                if vi >= gs && vi <= ge {
                    *slot = ICOST_LESSER;
                } else {
                    *slot = ICOST_GREATER;
                }
            }

            n_part -= 1;
            gs = ge + 1;
            rem_f -= a_freq;
        }
    }

    let mut selectors = vec![0u8; num_groups];

    let mut freq = vec![0u32; num_tables * alpha_size];
    let mut packed = vec![[0u64; 2]; alpha_size];
    for _iter in 0..HUFF_N_ITERS {
        freq.fill(0);
        for (sym, row) in packed.iter_mut().enumerate() {
            let mut w = [0u64; 2];
            for (t, lens) in tables.iter().enumerate() {
                w[t / 4] |= u64::from(lens[sym]) << (16 * (t % 4));
            }
            *row = w;
        }

        for (sel, group) in selectors.iter_mut().zip(symbols.chunks(HUFF_GROUP_SIZE)) {
            let (mut lo, mut hi) = (0u64, 0u64);
            for &s in group {
                let [a, b] = packed[s as usize];
                lo += a;
                hi += b;
            }
            let cost = [lo, lo >> 16, lo >> 32, lo >> 48, hi, hi >> 16];
            let mut best_table = 0usize;
            let mut best_cost = u16::MAX;
            for (t, &c) in cost[..num_tables].iter().enumerate() {
                if (c as u16) < best_cost {
                    best_cost = c as u16;
                    best_table = t;
                }
            }
            *sel = best_table as u8;
            let acc = &mut freq[best_table * alpha_size..][..alpha_size];
            for &s in group {
                acc[s as usize] += 1;
            }
        }

        for (t, f) in freq.chunks_exact(alpha_size).enumerate() {
            tables[t] = build_canonical_lengths(f, MAX_CODE_LEN);
        }
    }

    (tables, selectors)
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawEncoder for Encoder {
    fn raw_encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if matches!(self.phase, Phase::Done | Phase::Flushed) {
            return Ok(RawProgress {
                consumed: 0,
                written: 0,
                done: false,
            });
        }
        self.ensure_header();

        let mut consumed = 0usize;
        let mut written = 0usize;

        self.drain_out(output, &mut written);
        if written == output.len() && !self.out.is_empty() {
            return Ok(RawProgress {
                consumed,
                written,
                done: false,
            });
        }

        while consumed < input.len() {
            let (n, full) = self.absorb(&input[consumed..]);
            self.block_crc.update(&input[consumed..consumed + n]);
            consumed += n;

            if full {
                self.encode_block();
                self.flush_full_bytes();
                self.drain_out(output, &mut written);
                if written == output.len() && !self.out.is_empty() {
                    return Ok(RawProgress {
                        consumed,
                        written,
                        done: false,
                    });
                }
            }
        }

        Ok(RawProgress {
            consumed,
            written,
            done: false,
        })
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let mut written = 0usize;
        self.ensure_header();

        self.drain_out(output, &mut written);
        if !self.out.is_empty() {
            return Ok(RawProgress {
                consumed: 0,
                written,
                done: false,
            });
        }

        if matches!(self.phase, Phase::Accepting) {
            self.flush_run();
            if self.nblock != 0 {
                self.encode_block();
                self.flush_full_bytes();
            }
            self.write_footer();
            self.phase = Phase::Flushed;
            self.drain_out(output, &mut written);
            if !self.out.is_empty() {
                return Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: false,
                });
            }
        }

        if matches!(self.phase, Phase::Flushed) {
            self.drain_out(output, &mut written);
            if self.out.is_empty() {
                self.phase = Phase::Done;
            }
        }

        Ok(RawProgress {
            consumed: 0,
            written,
            done: matches!(self.phase, Phase::Done),
        })
    }

    fn raw_flush(&mut self, output: &mut [u8], _mode: Flush) -> Result<RawProgress, Error> {
        let mut written = 0usize;
        if matches!(self.phase, Phase::Accepting) {
            self.ensure_header();
            self.flush_run();
            if self.nblock != 0 {
                self.encode_block();
            }
            self.flush_full_bytes();
        }
        self.drain_out(output, &mut written);
        Ok(RawProgress {
            consumed: 0,
            written,
            done: self.out.is_empty(),
        })
    }

    fn raw_reset(&mut self) {
        self.nblock = 0;
        self.block_crc = Crc32::new();
        self.in_len = 0;
        self.out.clear();
        self.out_idx = 0;
        self.header_written = false;
        self.combined_crc = 0;
        self.bw = None;
        self.phase = Phase::Accepting;
    }
}
