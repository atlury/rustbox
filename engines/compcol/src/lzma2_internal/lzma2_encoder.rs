use alloc::vec::Vec;

pub(crate) use crate::lzma::engine::EncoderParams;
use crate::lzma::engine::{
    BinTree, HashChain, LzmaEncCore, MAX_MATCH_LEN, encode_greedy, encode_optimal,
};

pub(crate) const LZMA2_PROPS_BYTE: u8 = crate::lzma::engine::PROPS_BYTE;

pub(crate) const MIN_ENCODER_DICT_SIZE: u32 = 4096;

pub const MAX_ENCODER_DICT_SIZE: u32 = if usize::BITS >= 64 {
    3 << 29
} else {
    128 << 20
};

pub(crate) const fn encoder_dict_size(bytes: u32) -> u32 {
    if bytes < MIN_ENCODER_DICT_SIZE {
        MIN_ENCODER_DICT_SIZE
    } else if bytes > MAX_ENCODER_DICT_SIZE {
        MAX_ENCODER_DICT_SIZE
    } else {
        bytes
    }
}

pub(crate) const fn dict_prop_byte(dict_size: u32) -> u8 {
    let mut p = 0u8;
    while p < 40 {
        let size = (2u64 | (p as u64 & 1)) << (p / 2 + 11);
        if size >= dict_size as u64 {
            return p;
        }
        p += 1;
    }
    40
}

#[cfg_attr(not(all(test, feature = "lzma2")), allow(dead_code))]
pub(crate) fn encode_lzma_chunk(input: &[u8], dict_size: u32, params: EncoderParams) -> Vec<u8> {
    if params.opt_window == 0 {
        return encode_chunk_body(input, dict_size, params, false);
    }
    let opt = encode_chunk_body(input, dict_size, params, true);
    let greedy = encode_chunk_body(input, dict_size, params, false);
    if greedy.len() < opt.len() {
        greedy
    } else {
        opt
    }
}

const WINDOW_SLOP: usize = MAX_MATCH_LEN as usize + 16;

pub(crate) struct Lzma2Chunk {
    pub uncomp_len: usize,
    pub reset_dict: bool,
    pub reset_state: bool,
    pub body: Option<Vec<u8>>,
}

const CHUNK_UNCOMP_MAX: usize = 1 << 20;

const CHUNK_COMP_CAP: usize = 58_000;

pub(crate) struct Lzma2StreamEncoder {
    core: LzmaEncCore,
    hc: Option<HashChain>,
    hc_cap_hint: usize,
    bt: BinTree,
    dict_size: u32,
    params: EncoderParams,
    win: Vec<u8>,
    win_base: u64,
    pos: u64,
    appended: u64,
    first: bool,
    need_state_reset: bool,
}

impl Lzma2StreamEncoder {
    pub fn new(dict_size: u32, params: EncoderParams) -> Self {
        let cap_hint = (dict_size as usize)
            .saturating_add(MAX_MATCH_LEN as usize)
            .saturating_add(WINDOW_SLOP + CHUNK_UNCOMP_MAX);
        let greedy = params.opt_window == 0;
        Self {
            core: LzmaEncCore::new(),
            hc: None,
            hc_cap_hint: cap_hint,
            bt: if greedy {
                BinTree::new(0, 1, 1, 0)
            } else {
                BinTree::new(dict_size, cap_hint, params.bt_depth(), params.bt_nice())
                    .thin_skips(params.bt_skip_keep())
            },
            dict_size,
            params,
            win: Vec::new(),
            win_base: 0,
            pos: 0,
            appended: 0,
            first: true,
            need_state_reset: true,
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Vec<Lzma2Chunk> {
        self.win.extend_from_slice(data);
        self.appended += data.len() as u64;
        let mut out = Vec::new();
        while self.appended - self.pos >= CHUNK_UNCOMP_MAX as u64 {
            out.push(self.encode_one_chunk(self.pos + CHUNK_UNCOMP_MAX as u64));
            self.trim_window();
        }
        out
    }

    pub fn finish(&mut self) -> Vec<Lzma2Chunk> {
        self.flush()
    }

    pub fn flush(&mut self) -> Vec<Lzma2Chunk> {
        let mut out = Vec::new();
        while self.pos < self.appended {
            let end = (self.pos + CHUNK_UNCOMP_MAX as u64).min(self.appended);
            out.push(self.encode_one_chunk(end));
            self.trim_window();
        }
        out
    }

    pub fn reset_dict(&mut self) {
        debug_assert_eq!(self.pos, self.appended, "reset_dict with input pending");
        self.win.clear();
        self.win_base = self.pos;
        self.first = true;
        self.need_state_reset = true;
        self.core.output_pos = 0;
    }

    fn encode_one_chunk(&mut self, target_end: u64) -> Lzma2Chunk {
        let reset_state = self.first || self.need_state_reset;
        let (body, actual_end) = self.encode_chunk_body(target_end, reset_state);
        let uncomp_len = (actual_end - self.pos) as usize;
        let use_compressed = !body.is_empty() && body.len() <= 65_536 && body.len() < uncomp_len;
        debug_assert!(body.len() <= 65_536);
        debug_assert!(use_compressed || uncomp_len <= 65_536);
        let chunk = Lzma2Chunk {
            uncomp_len,
            reset_dict: self.first,
            reset_state,
            body: if use_compressed { Some(body) } else { None },
        };
        self.pos = actual_end;
        self.first = false;
        self.need_state_reset = !use_compressed;
        chunk
    }

    fn encode_chunk_body(&mut self, target_end: u64, reset_state: bool) -> (Vec<u8>, u64) {
        if reset_state {
            self.core.reset_state_keep_pos();
        } else {
            self.core.reset_range_coder();
        }
        let base = self.win_base;
        let start = self.pos;
        let actual_end = if self.params.opt_window == 0 {
            let hc = self.hc.get_or_insert_with(|| {
                Self::greedy_finder(self.dict_size, self.hc_cap_hint, self.appended)
            });
            encode_greedy(
                &mut self.core,
                hc,
                &self.win,
                base,
                start,
                target_end,
                self.dict_size,
                self.params,
                CHUNK_COMP_CAP,
            )
        } else {
            encode_optimal(
                &mut self.core,
                &mut self.bt,
                &self.win,
                base,
                start,
                target_end,
                self.params,
                CHUNK_COMP_CAP,
            )
        };
        self.core.rc.flush();
        (self.core.rc.out.clone(), actual_end)
    }

    fn greedy_finder(dict_size: u32, cap_hint: usize, appended: u64) -> HashChain {
        if appended < CHUNK_UNCOMP_MAX as u64 {
            HashChain::new_sized(dict_size, cap_hint, appended as usize)
        } else {
            HashChain::new(dict_size, cap_hint)
        }
    }

    fn trim_window(&mut self) {
        let history = self.dict_size as usize + WINDOW_SLOP;
        let keep_from = self.pos.saturating_sub(history as u64);
        let droppable = keep_from.saturating_sub(self.win_base) as usize;
        if droppable >= history {
            self.win.drain(..droppable);
            self.win_base = keep_from;
        }
    }
}

#[cfg_attr(not(all(test, feature = "lzma2")), allow(dead_code))]
fn encode_chunk_body(
    input: &[u8],
    dict_size: u32,
    params: EncoderParams,
    optimal: bool,
) -> Vec<u8> {
    let mut core = LzmaEncCore::new();
    let mut hc = HashChain::new(dict_size, input.len().max(1));
    let mut bt = BinTree::new(
        dict_size,
        input.len().max(1),
        params.bt_depth(),
        params.bt_nice(),
    )
    .thin_skips(params.bt_skip_keep());

    if optimal {
        encode_optimal(
            &mut core,
            &mut bt,
            input,
            0,
            0,
            input.len() as u64,
            params,
            usize::MAX,
        );
    } else {
        encode_greedy(
            &mut core,
            &mut hc,
            input,
            0,
            0,
            input.len() as u64,
            dict_size,
            params,
            usize::MAX,
        );
    }

    core.rc.flush();
    core.rc.out
}
