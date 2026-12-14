#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Fast,
    DFast,
    Lazy,
    Optimal,
}

#[derive(Debug, Clone, Copy)]
pub struct LdmParams {
    pub hash_log: u32,
    pub bucket_size_log: u32,
    pub min_match_length: u32,
    pub hash_rate_log: u32,
}

impl LdmParams {
    pub fn default_for_window_log(window_log: u32) -> Self {
        let hash_log = 20u32.min(window_log.saturating_sub(1));
        let hash_rate_log = window_log.saturating_sub(hash_log).max(7);
        Self {
            hash_log,
            bucket_size_log: 4,
            min_match_length: 64,
            hash_rate_log,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LevelParams {
    pub strategy: Strategy,
    pub window_log: u32,
    pub hash_log: u32,
    pub chain_log: u32,
    pub search_log: u32,
    pub min_match: u32,
    pub target_length: u32,
    pub search_strength: u32,
    pub force_raw_literals: bool,
    #[cfg(feature = "ldm")]
    pub ldm_params: Option<LdmParams>,
}

impl LevelParams {
    #[must_use]
    pub fn with_window_log(mut self, window_log: u32) -> Self {
        self.window_log = window_log;
        self
    }

    #[cfg(feature = "ldm")]
    #[must_use]
    pub fn with_ldm(mut self, params: LdmParams) -> Self {
        self.ldm_params = Some(params);
        self
    }
}

pub const DEFAULT_LEVEL: i32 = 1;

pub const MIN_LEVEL: i32 = -7;

pub const MAX_LEVEL: i32 = 22;

pub fn level_params(level: i32) -> Option<LevelParams> {
    level_params_for_size(level, usize::MAX)
}

pub fn level_params_for_size(level: i32, src_len: usize) -> Option<LevelParams> {
    let mut params = level_params_inner(level)?;
    let search = short_input_search(level, src_len);
    if let Some(search) = search {
        params.min_match = search.min_match;
        params.search_strength = search.search_strength;
    }
    params.hash_log = params.hash_log.clamp(HASH_LOG_MIN, HASH_LOG_MAX);
    params.chain_log = params.chain_log.clamp(HASH_LOG_MIN, HASH_LOG_MAX);
    params.window_log = params.window_log.clamp(WINDOW_LOG_MIN, WINDOW_LOG_MAX);
    if src_len != usize::MAX {
        let src_log = src_log(src_len);
        let slack = search.map_or(0, |s| s.hash_slack);
        params.hash_log = params.hash_log.min(src_log + slack).max(HASH_LOG_MIN);
        params.chain_log = params.chain_log.min(src_log).max(HASH_LOG_MIN);
        params.window_log = params.window_log.min(src_log);
    }
    if raw_literals_limit(level).is_some_and(|max| src_len <= max) {
        params.force_raw_literals = true;
        if let Some((target_length, min_match, search_strength)) = small_input_search(level) {
            params.target_length = target_length;
            params.min_match = min_match;
            params.search_strength = search_strength;
        }
    }
    Some(params)
}

pub(crate) fn src_log(src_len: usize) -> u32 {
    (usize::BITS - src_len.saturating_sub(1).leading_zeros()).max(1)
}

pub(crate) fn level_params_with_prefix(
    level: i32,
    prefix_len: usize,
    input_len: usize,
) -> Option<LevelParams> {
    let mut params = level_params_for_size(level, prefix_len.saturating_add(input_len))?;
    if let Some(search) = short_input_search(level, input_len) {
        params.search_strength = search.search_strength;
    }
    Some(params)
}

const SMALL_INPUT_LIMIT: usize = 16 * 1024;

const SHORT_INPUT_LIMIT: usize = 256 * 1024;

#[derive(Clone, Copy, Debug)]
struct ShortSearch {
    min_match: u32,
    search_strength: u32,
    hash_slack: u32,
}

fn short_input_search(level: i32, input_len: usize) -> Option<ShortSearch> {
    let s = |min_match, search_strength| {
        Some(ShortSearch {
            min_match,
            search_strength,
            hash_slack: 0,
        })
    };
    if input_len <= SMALL_INPUT_LIMIT {
        return match level {
            1 => s(6, 4),
            2 if input_len <= 2048 => Some(ShortSearch {
                min_match: 6,
                search_strength: 4,
                hash_slack: 1,
            }),
            2 => s(5, 4),
            3 if input_len <= 1024 => s(5, 5),
            3 => s(5, 4),
            4 => s(5, 6),
            _ => None,
        };
    }
    if input_len <= SHORT_INPUT_LIMIT {
        return match level {
            2 => s(7, 5),
            3 => s(5, 4),
            4 => s(5, 6),
            _ => None,
        };
    }
    None
}

pub const HASH_LOG_MIN: u32 = 6;
pub const HASH_LOG_MAX: u32 = 30;
pub const WINDOW_LOG_MIN: u32 = 10;
pub const WINDOW_LOG_MAX: u32 = 27;
#[cfg(feature = "ldm")]
const LDM_DEFAULT_WINDOW_LOG: u32 = 27;

pub(crate) fn raw_literals_limit(level: i32) -> Option<usize> {
    if !(-6..=-1).contains(&level) {
        return None;
    }
    let rank = (-level - 1) as usize;
    let base = 2048usize << (rank / 2);
    Some(if rank % 2 == 1 { base + base / 2 } else { base })
}

fn small_input_search(level: i32) -> Option<(u32, u32, u32)> {
    Some(match level {
        -6 => (4, 5, 6),
        -5 => (3, 5, 6),
        -4 => (2, 5, 6),
        -3 | -2 => (2, 5, 7),
        -1 => (1, 5, 7),
        _ => return None,
    })
}

pub(crate) fn keeps_raw_literals(params: &LevelParams, _input_len: usize) -> bool {
    params.force_raw_literals
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockPolicy {
    pub custom_tables: bool,
    pub max_literal_entropy_fp8: u32,
    pub max_matched_literal_entropy_fp8: u32,
}

impl BlockPolicy {
    pub(crate) fn for_matches(self, block_len: usize, total_match: usize) -> Self {
        if total_match < block_len / 8 {
            return self;
        }
        Self {
            max_literal_entropy_fp8: self.max_matched_literal_entropy_fp8,
            ..self
        }
    }
}

pub(crate) fn block_policy(params: &LevelParams, input_len: usize) -> BlockPolicy {
    const DENSE: u32 = 6 * 256 + 64;
    let (max_literal_entropy_fp8, max_matched_literal_entropy_fp8) =
        if params.strategy == Strategy::Fast && params.min_match >= 5 {
            match params.target_length {
                0 | 1 => (u32::MAX, u32::MAX),
                _ if params.min_match < 8 => (DENSE, DENSE),
                2 | 3 if params.hash_log > 13 => (DENSE, 6 * 256),
                2 | 3 => (DENSE, 5 * 256 + 102),
                4 => (DENSE, 5 * 256 + 64),
                _ => (DENSE, 5 * 256 + 26),
            }
        } else {
            (u32::MAX, u32::MAX)
        };
    BlockPolicy {
        custom_tables: use_custom_sequence_tables(params, input_len),
        max_literal_entropy_fp8,
        max_matched_literal_entropy_fp8,
    }
}

fn use_custom_sequence_tables(params: &LevelParams, input_len: usize) -> bool {
    !keeps_raw_literals(params, input_len)
}

fn level_params_inner(level: i32) -> Option<LevelParams> {
    Some(match level {
        0 => return level_params_inner(DEFAULT_LEVEL),
        -8 | -7 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 13,
            chain_log: 13,
            search_log: 0,
            min_match: 8,
            target_length: 2,
            search_strength: 4,
            force_raw_literals: true,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -6 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 13,
            chain_log: 13,
            search_log: 0,
            min_match: 8,
            target_length: 5,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -5 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 13,
            chain_log: 13,
            search_log: 0,
            min_match: 8,
            target_length: 4,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -4 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 13,
            chain_log: 13,
            search_log: 0,
            min_match: 8,
            target_length: 2,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -3 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 14,
            chain_log: 14,
            search_log: 0,
            min_match: 8,
            target_length: 2,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -2 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 14,
            chain_log: 14,
            search_log: 0,
            min_match: 7,
            target_length: 2,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        -1 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 14,
            chain_log: 14,
            search_log: 0,
            min_match: 7,
            target_length: 2,
            search_strength: 5,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        1 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 19,
            hash_log: 14,
            chain_log: 14,
            search_log: 0,
            min_match: 7,
            target_length: 1,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        2 => LevelParams {
            strategy: Strategy::Fast,
            window_log: 20,
            hash_log: 15,
            chain_log: 15,
            search_log: 0,
            min_match: 7,
            target_length: 1,
            search_strength: 4,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        3 => LevelParams {
            strategy: Strategy::DFast,
            window_log: 21,
            hash_log: 17,
            chain_log: 16,
            search_log: 1,
            min_match: 5,
            target_length: 1,
            search_strength: 8,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        4 => LevelParams {
            strategy: Strategy::DFast,
            window_log: 24,
            hash_log: 18,
            chain_log: 19,
            search_log: 0,
            min_match: 5,
            target_length: 1,
            search_strength: 8,
            force_raw_literals: false,
            #[cfg(feature = "ldm")]
            ldm_params: None,
        },
        l @ 5..=12 => {
            let (window_log, hash_log, search_log, min_match, nice_match) = match l {
                5 => (21, 17, 4, 5, 32),
                6 => (21, 18, 5, 5, 48),
                7 => (21, 18, 6, 4, 64),
                8 => (22, 19, 6, 4, 96),
                9 => (22, 19, 7, 4, 128),
                10 => (22, 20, 7, 4, 160),
                11 => (22, 20, 8, 4, 192),
                _ => (23, 21, 8, 4, 256),
            };
            LevelParams {
                strategy: Strategy::Lazy,
                window_log,
                hash_log,
                chain_log: window_log,
                search_log,
                min_match,
                target_length: nice_match,
                search_strength: 8,
                force_raw_literals: false,
                #[cfg(feature = "ldm")]
                ldm_params: None,
            }
        }
        l @ 13..=22 => {
            let (window_log, hash_log, search_log, nice_match, reprice) = match l {
                13 => (22, 20, 6, 128, 0),
                14 => (22, 20, 7, 192, 0),
                15 => (22, 21, 7, 256, 1),
                16 => (23, 21, 7, 384, 1),
                17 => (23, 21, 8, 512, 1),
                18 => (23, 21, 8, 768, 1),
                19 => (23, 22, 8, 1024, 2),
                20 => (23, 22, 8, 2048, 2),
                21 => (23, 22, 9, 4096, 2),
                _ => (23, 22, 9, 65535, 2),
            };
            LevelParams {
                strategy: Strategy::Optimal,
                window_log,
                hash_log,
                chain_log: window_log,
                search_log,
                min_match: 4,
                target_length: nice_match,
                search_strength: reprice,
                force_raw_literals: false,
                #[cfg(feature = "ldm")]
                ldm_params: None,
            }
        }
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DfastSkip {
    enabled: bool,
    sparse: bool,
}

impl DfastSkip {
    #[inline]
    pub(crate) fn for_input(input_len: usize) -> Self {
        Self {
            enabled: input_len > SHORT_INPUT_LIMIT,
            sparse: false,
        }
    }

    #[inline]
    pub(crate) fn params(self, params: &LevelParams) -> LevelParams {
        let mut block_params = *params;
        if self.sparse {
            block_params.search_strength = 0;
        }
        block_params
    }

    #[inline]
    pub(crate) fn record(&mut self, input_len: usize, output_len: usize) {
        self.sparse = self.enabled && output_len.saturating_mul(5) > input_len.saturating_mul(3);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub(crate) window_log: Option<u32>,
    #[cfg_attr(not(feature = "ldm"), allow(dead_code))]
    pub(crate) ldm: bool,
    pub(crate) no_content_checksum: bool,
}

impl Options {
    #[must_use]
    pub fn window_log(mut self, log: u32) -> Self {
        self.window_log = (log != 0).then_some(log);
        self
    }

    #[cfg(feature = "ldm")]
    #[must_use]
    pub fn ldm(mut self, enable: bool) -> Self {
        self.ldm = enable;
        self
    }

    #[must_use]
    pub fn content_checksum(mut self, enabled: bool) -> Self {
        self.no_content_checksum = !enabled;
        self
    }

    pub(crate) const fn checksum(&self) -> bool {
        !self.no_content_checksum
    }
}

pub fn apply_options(params: &mut LevelParams, opts: &Options) {
    if let Some(wl) = opts.window_log {
        params.window_log = wl.clamp(WINDOW_LOG_MIN, WINDOW_LOG_MAX);
    }
    #[cfg(feature = "ldm")]
    if opts.ldm {
        if opts.window_log.is_none() {
            params.window_log = LDM_DEFAULT_WINDOW_LOG;
        }
        params.ldm_params = Some(LdmParams::default_for_window_log(params.window_log));
    }
}
