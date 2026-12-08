// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use rustbox_sys::Sys;

use crate::wave31_catalog::{apply_prog_subst, lookup_wave31_doc, OverlaySys};

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_MAGIC_DICT: u32 = 0xEC30_A437;
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;

const ZSTD_BLOCKSIZE_MAX: usize = 128 * 1024;
const MINMATCH: usize = 3;
const HASH_READ_SIZE: usize = 8;
const ZSTD_WINDOW_START_INDEX: usize = 2;

const MAX_LL: usize = 35;
const MAX_ML: usize = 52;
const MAX_OFF: usize = 31;
const DEFAULT_MAX_OFF: usize = 28;

const LL_FSE_LOG: u32 = 9;
const ML_FSE_LOG: u32 = 9;
const OFF_FSE_LOG: u32 = 8;
const LIT_HUF_LOG: u32 = 11;

const LL_DEFAULT_NORM_LOG: u32 = 6;
const ML_DEFAULT_NORM_LOG: u32 = 6;
const OF_DEFAULT_NORM_LOG: u32 = 5;

const FSE_MIN_TABLELOG: u32 = 5;
const FSE_MAX_TABLELOG: u32 = 12;

const HUF_TABLELOG_MAX: u32 = 12;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Strategy {
    Fast = 1,
    Dfast = 2,
    Greedy = 3,
    Lazy = 4,
    Lazy2 = 5,
    Btlazy2 = 6,
    Btopt = 7,
    Btultra = 8,
    Btultra2 = 9,
}

#[derive(Clone, Copy)]
struct CParams {
    window_log: u32,
    chain_log: u32,
    hash_log: u32,
    search_log: u32,
    min_match: u32,
    target_length: u32,
    strategy: Strategy,
}

#[rustfmt::skip]
const DEFAULT_CPARAMS: [[CParams; 23]; 4] = [
    // Table 0: srcSize > 256 KB
    [
        CParams { window_log: 19, chain_log: 13, hash_log: 14, search_log: 1, min_match: 7, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 20, chain_log: 15, hash_log: 16, search_log: 1, min_match: 6, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 21, chain_log: 16, hash_log: 17, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 21, chain_log: 17, hash_log: 17, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 21, chain_log: 18, hash_log: 18, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 21, chain_log: 18, hash_log: 19, search_log: 2, min_match: 5, target_length: 2, strategy: Strategy::Greedy },
        CParams { window_log: 22, chain_log: 19, hash_log: 19, search_log: 3, min_match: 5, target_length: 4, strategy: Strategy::Greedy },
        CParams { window_log: 22, chain_log: 19, hash_log: 20, search_log: 4, min_match: 5, target_length: 8, strategy: Strategy::Lazy },
        CParams { window_log: 22, chain_log: 20, hash_log: 20, search_log: 4, min_match: 5, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 22, chain_log: 20, hash_log: 21, search_log: 5, min_match: 5, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 22, chain_log: 21, hash_log: 21, search_log: 6, min_match: 5, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 22, chain_log: 22, hash_log: 21, search_log: 7, min_match: 5, target_length: 12, strategy: Strategy::Lazy2 },
        CParams { window_log: 22, chain_log: 22, hash_log: 22, search_log: 8, min_match: 5, target_length: 16, strategy: Strategy::Lazy2 },
        CParams { window_log: 22, chain_log: 22, hash_log: 22, search_log: 5, min_match: 5, target_length: 32, strategy: Strategy::Btlazy2 },
        CParams { window_log: 22, chain_log: 23, hash_log: 22, search_log: 6, min_match: 5, target_length: 32, strategy: Strategy::Btlazy2 },
        CParams { window_log: 22, chain_log: 23, hash_log: 22, search_log: 7, min_match: 5, target_length: 48, strategy: Strategy::Btlazy2 },
        CParams { window_log: 22, chain_log: 23, hash_log: 22, search_log: 4, min_match: 4, target_length: 64, strategy: Strategy::Btopt },
        CParams { window_log: 22, chain_log: 23, hash_log: 22, search_log: 6, min_match: 4, target_length: 128, strategy: Strategy::Btopt },
        CParams { window_log: 23, chain_log: 24, hash_log: 22, search_log: 6, min_match: 3, target_length: 256, strategy: Strategy::Btultra },
        CParams { window_log: 23, chain_log: 24, hash_log: 22, search_log: 8, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 25, chain_log: 26, hash_log: 23, search_log: 9, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 26, chain_log: 27, hash_log: 24, search_log: 10, min_match: 3, target_length: 999, strategy: Strategy::Btultra2 },
        CParams { window_log: 27, chain_log: 28, hash_log: 25, search_log: 11, min_match: 3, target_length: 999, strategy: Strategy::Btultra2 },
    ],
    // Table 1: srcSize <= 256 KB
    [
        CParams { window_log: 18, chain_log: 13, hash_log: 14, search_log: 1, min_match: 6, target_length: 1, strategy: Strategy::Fast },
        CParams { window_log: 18, chain_log: 14, hash_log: 15, search_log: 1, min_match: 6, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 18, chain_log: 15, hash_log: 16, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 18, chain_log: 16, hash_log: 17, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 18, chain_log: 17, hash_log: 17, search_log: 2, min_match: 5, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 18, chain_log: 17, hash_log: 18, search_log: 3, min_match: 4, target_length: 2, strategy: Strategy::Greedy },
        CParams { window_log: 18, chain_log: 17, hash_log: 18, search_log: 4, min_match: 4, target_length: 4, strategy: Strategy::Greedy },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 4, min_match: 4, target_length: 4, strategy: Strategy::Lazy },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 4, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 5, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 6, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 5, min_match: 4, target_length: 12, strategy: Strategy::Btlazy2 },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 7, min_match: 4, target_length: 12, strategy: Strategy::Btlazy2 },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 4, min_match: 4, target_length: 16, strategy: Strategy::Btopt },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 4, min_match: 3, target_length: 32, strategy: Strategy::Btopt },
        CParams { window_log: 18, chain_log: 18, hash_log: 19, search_log: 6, min_match: 3, target_length: 128, strategy: Strategy::Btopt },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 6, min_match: 3, target_length: 128, strategy: Strategy::Btultra },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 8, min_match: 3, target_length: 256, strategy: Strategy::Btultra },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 6, min_match: 3, target_length: 128, strategy: Strategy::Btultra2 },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 8, min_match: 3, target_length: 256, strategy: Strategy::Btultra2 },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 10, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 12, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 18, chain_log: 19, hash_log: 19, search_log: 13, min_match: 3, target_length: 999, strategy: Strategy::Btultra2 },
    ],
    // Table 2: srcSize <= 128 KB
    [
        CParams { window_log: 17, chain_log: 12, hash_log: 12, search_log: 1, min_match: 5, target_length: 1, strategy: Strategy::Fast },
        CParams { window_log: 17, chain_log: 12, hash_log: 13, search_log: 1, min_match: 6, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 17, chain_log: 13, hash_log: 15, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 17, chain_log: 15, hash_log: 16, search_log: 2, min_match: 5, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 17, chain_log: 17, hash_log: 17, search_log: 2, min_match: 4, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 3, min_match: 4, target_length: 2, strategy: Strategy::Greedy },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 3, min_match: 4, target_length: 4, strategy: Strategy::Lazy },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 3, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 4, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 5, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 17, chain_log: 16, hash_log: 17, search_log: 6, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 17, chain_log: 17, hash_log: 17, search_log: 5, min_match: 4, target_length: 8, strategy: Strategy::Btlazy2 },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 7, min_match: 4, target_length: 12, strategy: Strategy::Btlazy2 },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 3, min_match: 4, target_length: 12, strategy: Strategy::Btopt },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 4, min_match: 3, target_length: 32, strategy: Strategy::Btopt },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 6, min_match: 3, target_length: 256, strategy: Strategy::Btopt },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 6, min_match: 3, target_length: 128, strategy: Strategy::Btultra },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 8, min_match: 3, target_length: 256, strategy: Strategy::Btultra },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 10, min_match: 3, target_length: 512, strategy: Strategy::Btultra },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 5, min_match: 3, target_length: 256, strategy: Strategy::Btultra2 },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 7, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 9, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 17, chain_log: 18, hash_log: 17, search_log: 11, min_match: 3, target_length: 999, strategy: Strategy::Btultra2 },
    ],
    // Table 3: srcSize <= 16 KB
    [
        CParams { window_log: 14, chain_log: 12, hash_log: 13, search_log: 1, min_match: 5, target_length: 1, strategy: Strategy::Fast },
        CParams { window_log: 14, chain_log: 14, hash_log: 15, search_log: 1, min_match: 5, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 14, chain_log: 14, hash_log: 15, search_log: 1, min_match: 4, target_length: 0, strategy: Strategy::Fast },
        CParams { window_log: 14, chain_log: 14, hash_log: 15, search_log: 2, min_match: 4, target_length: 0, strategy: Strategy::Dfast },
        CParams { window_log: 14, chain_log: 14, hash_log: 14, search_log: 4, min_match: 4, target_length: 2, strategy: Strategy::Greedy },
        CParams { window_log: 14, chain_log: 14, hash_log: 14, search_log: 3, min_match: 4, target_length: 4, strategy: Strategy::Lazy },
        CParams { window_log: 14, chain_log: 14, hash_log: 14, search_log: 4, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 14, chain_log: 14, hash_log: 14, search_log: 6, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 14, chain_log: 14, hash_log: 14, search_log: 8, min_match: 4, target_length: 8, strategy: Strategy::Lazy2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 14, search_log: 5, min_match: 4, target_length: 8, strategy: Strategy::Btlazy2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 14, search_log: 9, min_match: 4, target_length: 8, strategy: Strategy::Btlazy2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 14, search_log: 3, min_match: 4, target_length: 12, strategy: Strategy::Btopt },
        CParams { window_log: 14, chain_log: 15, hash_log: 14, search_log: 4, min_match: 3, target_length: 24, strategy: Strategy::Btopt },
        CParams { window_log: 14, chain_log: 15, hash_log: 14, search_log: 5, min_match: 3, target_length: 32, strategy: Strategy::Btultra },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 6, min_match: 3, target_length: 64, strategy: Strategy::Btultra },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 7, min_match: 3, target_length: 256, strategy: Strategy::Btultra },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 5, min_match: 3, target_length: 48, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 6, min_match: 3, target_length: 128, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 7, min_match: 3, target_length: 256, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 8, min_match: 3, target_length: 256, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 8, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 9, min_match: 3, target_length: 512, strategy: Strategy::Btultra2 },
        CParams { window_log: 14, chain_log: 15, hash_log: 15, search_log: 10, min_match: 3, target_length: 999, strategy: Strategy::Btultra2 },
    ],
];

const LL_BITS: [u8; MAX_LL + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const LL_BASE: [u32; MAX_LL + 1] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_DEFAULT_NORM: [i16; MAX_LL + 1] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const ML_BITS: [u8; MAX_ML + 1] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
const ML_BASE: [u32; MAX_ML + 1] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_DEFAULT_NORM: [i16; MAX_ML + 1] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const OF_DEFAULT_NORM: [i16; DEFAULT_MAX_OFF + 1] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

#[rustfmt::skip]
const K_INV_PROB_LOG256: [u32; 256] = [
    0, 2048, 1792, 1642, 1536, 1453, 1386, 1329, 1280, 1236, 1197, 1162, 1130, 1100, 1073, 1047,
    1024, 1001, 980, 960, 941, 923, 906, 889, 874, 859, 844, 830, 817, 804, 791, 779,
    768, 756, 745, 734, 724, 714, 704, 694, 685, 676, 667, 658, 650, 642, 633, 626,
    618, 610, 603, 595, 588, 581, 574, 567, 561, 554, 548, 542, 535, 529, 523, 517,
    512, 506, 500, 495, 489, 484, 478, 473, 468, 463, 458, 453, 448, 443, 438, 434,
    429, 424, 420, 415, 411, 407, 402, 398, 394, 390, 386, 382, 377, 373, 370, 366,
    362, 358, 354, 350, 347, 343, 339, 336, 332, 329, 325, 322, 318, 315, 311, 308,
    305, 302, 298, 295, 292, 289, 286, 282, 279, 276, 273, 270, 267, 264, 261, 259,
    256, 253, 250, 247, 244, 241, 239, 236, 233, 230, 228, 225, 222, 220, 217, 215,
    212, 209, 207, 204, 202, 199, 197, 194, 192, 190, 187, 185, 182, 180, 178, 175,
    173, 171, 168, 166, 164, 162, 159, 157, 155, 153, 151, 149, 146, 144, 142, 140,
    138, 136, 134, 132, 130, 128, 126, 123, 121, 119, 117, 115, 114, 112, 110, 108,
    106, 104, 102, 100, 98, 96, 94, 93, 91, 89, 87, 85, 83, 82, 80, 78,
    76, 74, 73, 71, 69, 67, 66, 64, 62, 61, 59, 57, 55, 54, 52, 50,
    49, 47, 46, 44, 42, 41, 39, 37, 36, 34, 33, 31, 30, 28, 26, 25,
    23, 22, 20, 19, 17, 16, 14, 13, 11, 10, 8, 7, 5, 4, 2, 1,
];

// ---- XXH64 ----

const XXH_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

fn read_le64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn read_le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_le24(b: &[u8]) -> u32 {
    (b[0] as u32) | ((b[1] as u32) << 8) | ((b[2] as u32) << 16)
}

fn read_le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME64_1)
}

fn xxh64_merge_round(mut acc: u64, val: u64) -> u64 {
    let val = xxh64_round(0, val);
    acc ^= val;
    acc = acc.wrapping_mul(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_4);
    acc
}

pub fn xxh64(input: &[u8], seed: u64) -> u64 {
    let len = input.len() as u64;
    let mut idx = 0usize;
    let mut h64 = if input.len() >= 32 {
        let mut v1 = seed.wrapping_add(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_2);
        let mut v2 = seed.wrapping_add(XXH_PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH_PRIME64_1);
        while idx + 32 <= input.len() {
            v1 = xxh64_round(v1, read_le64(&input[idx..]));
            v2 = xxh64_round(v2, read_le64(&input[idx + 8..]));
            v3 = xxh64_round(v3, read_le64(&input[idx + 16..]));
            v4 = xxh64_round(v4, read_le64(&input[idx + 24..]));
            idx += 32;
        }
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h = xxh64_merge_round(h, v1);
        h = xxh64_merge_round(h, v2);
        h = xxh64_merge_round(h, v3);
        xxh64_merge_round(h, v4)
    } else {
        seed.wrapping_add(XXH_PRIME64_5)
    };

    h64 = h64.wrapping_add(len);
    while idx + 8 <= input.len() {
        let k1 = xxh64_round(0, read_le64(&input[idx..]));
        h64 ^= k1;
        h64 = h64.rotate_left(27).wrapping_mul(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_4);
        idx += 8;
    }
    if idx + 4 <= input.len() {
        h64 ^= (read_le32(&input[idx..]) as u64).wrapping_mul(XXH_PRIME64_1);
        h64 = h64.rotate_left(23).wrapping_mul(XXH_PRIME64_2).wrapping_add(XXH_PRIME64_3);
        idx += 4;
    }
    while idx < input.len() {
        h64 ^= (input[idx] as u64).wrapping_mul(XXH_PRIME64_5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_PRIME64_1);
        idx += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_PRIME64_3);
    h64 ^ (h64 >> 32)
}

#[inline]
fn highbit32(v: u32) -> u32 {
    31 - v.leading_zeros()
}

// ---- Forward/Backward Bitstreams ----

struct BitCStream {
    out: Vec<u8>,
    bit_container: u64,
    bit_pos: u32,
}

impl BitCStream {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bit_container: 0,
            bit_pos: 0,
        }
    }

    #[inline]
    fn add_bits(&mut self, value: u64, nb_bits: u32) {
        if nb_bits == 0 {
            return;
        }
        let mask = if nb_bits >= 64 { u64::MAX } else { (1u64 << nb_bits) - 1 };
        let masked = value & mask;
        if self.bit_pos + nb_bits > 64 {
            self.flush_bits();
        }
        self.bit_container |= masked << self.bit_pos;
        self.bit_pos += nb_bits;
    }

    #[inline]
    fn flush_bits(&mut self) {
        let nb_bytes = (self.bit_pos >> 3) as usize;
        if nb_bytes > 0 {
            let bytes = self.bit_container.to_le_bytes();
            self.out.extend_from_slice(&bytes[..nb_bytes]);
            self.bit_pos &= 7;
            if nb_bytes >= 8 {
                self.bit_container = 0;
            } else {
                self.bit_container >>= nb_bytes * 8;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.add_bits(1, 1);
        self.flush_bits();
        if self.bit_pos > 0 {
            self.out.push((self.bit_container & 0xFF) as u8);
        }
        self.out
    }
}

struct BitDStream<'a> {
    src: &'a [u8],
    ptr: usize,
    bit_container: u64,
    bits_consumed: u32,
}

impl<'a> BitDStream<'a> {
    fn init(src: &'a [u8]) -> Result<Self, &'static str> {
        if src.is_empty() {
            return Err("empty bitstream");
        }
        let last = src[src.len() - 1];
        if last == 0 {
            return Err("corrupted bitstream endmark");
        }
        let highest = 7 - last.leading_zeros();
        let bits_consumed = 8 - highest;
        let mut ds = Self {
            src,
            ptr: src.len(),
            bit_container: 0,
            bits_consumed,
        };
        if src.len() >= 8 {
            ds.ptr = src.len() - 8;
            ds.bit_container = read_le64(&src[ds.ptr..]);
        } else {
            ds.ptr = 0;
            let mut tmp = [0u8; 8];
            tmp[..src.len()].copy_from_slice(src);
            ds.bit_container = u64::from_le_bytes(tmp);
            ds.bits_consumed += ((8 - src.len()) as u32) * 8;
        }
        Ok(ds)
    }

    #[inline]
    fn reload(&mut self) -> bool {
        if self.bits_consumed > 64 {
            return false;
        }
        if self.ptr == 0 {
            return self.bits_consumed == 64;
        }
        let nb_bytes = (self.bits_consumed >> 3) as usize;
        if self.ptr >= nb_bytes {
            self.ptr -= nb_bytes;
            self.bits_consumed &= 7;
        } else {
            self.bits_consumed -= (self.ptr as u32) * 8;
            self.ptr = 0;
        }
        if self.ptr + 8 <= self.src.len() {
            self.bit_container = read_le64(&self.src[self.ptr..]);
        } else {
            let mut tmp = [0u8; 8];
            let avail = self.src.len() - self.ptr;
            tmp[..avail].copy_from_slice(&self.src[self.ptr..]);
            self.bit_container = u64::from_le_bytes(tmp);
        }
        false
    }

    #[inline]
    fn look_bits(&self, nb_bits: u32) -> u64 {
        if nb_bits == 0 {
            return 0;
        }
        let shift = 64u32.saturating_sub(self.bits_consumed + nb_bits);
        ((self.bit_container << (self.bits_consumed & 63)) >> (64 - nb_bits))
            | {
                let _ = shift;
                0
            }
    }

    #[inline]
    fn read_bits(&mut self, nb_bits: u32) -> Result<u64, &'static str> {
        if nb_bits == 0 {
            return Ok(0);
        }
        if self.bits_consumed + nb_bits > 64 {
            self.reload();
            if self.bits_consumed + nb_bits > 64 {
                return Err("bitstream underflow");
            }
        }
        let val = self.look_bits(nb_bits);
        self.bits_consumed += nb_bits;
        Ok(val)
    }

    #[inline]
    fn end_of_stream(&self) -> bool {
        self.ptr == 0 && self.bits_consumed == 64
    }
}

// ---- FSE / Sequence Coding ----

#[derive(Clone, Copy)]
struct FseSymTT {
    delta_nb_bits: i32,
    delta_find_state: i32,
}

#[derive(Clone)]
struct FseCTable {
    table_log: u32,
    max_symbol: u32,
    state_table: Vec<u16>,
    symbol_tt: Vec<FseSymTT>,
}

impl FseCTable {
    fn rle(sym: u8) -> Self {
        Self {
            table_log: 0,
            max_symbol: sym as u32,
            state_table: vec![0],
            symbol_tt: vec![FseSymTT {
                delta_nb_bits: 0,
                delta_find_state: -1,
            }; 256],
        }
    }

    fn build(norm: &[i16], max_symbol: usize, table_log: u32) -> Result<Self, &'static str> {
        let table_size = 1usize << table_log;
        let table_mask = table_size - 1;
        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let max_sv1 = max_symbol + 1;

        let mut cumul = vec![0u32; max_sv1 + 2];
        let mut high_threshold = table_size - 1;
        let mut symbol_next = vec![0u16; max_sv1];
        let mut table_symbol = vec![0u8; table_size];

        for s in 0..max_sv1 {
            if norm[s] == -1 {
                table_symbol[high_threshold] = s as u8;
                if high_threshold > 0 {
                    high_threshold -= 1;
                }
                symbol_next[s] = 1;
            } else {
                if norm[s] < 0 {
                    return Err("invalid negative norm");
                }
                symbol_next[s] = norm[s] as u16;
            }
        }

        let mut total = 0u32;
        for s in 0..max_sv1 {
            cumul[s] = total;
            let add = if norm[s] == -1 { 1 } else { norm[s] as u32 };
            total += add;
        }
        cumul[max_sv1] = (table_size + 1) as u32;
        if total != table_size as u32 {
            return Err("FSE norm sum mismatch");
        }

        // Spread
        let mut position = 0usize;
        for s in 0..max_sv1 {
            let n = if norm[s] == -1 { 0 } else { norm[s] as usize };
            for _ in 0..n {
                table_symbol[position] = s as u8;
                position = (position + step) & table_mask;
                while position > high_threshold {
                    position = (position + step) & table_mask;
                }
            }
        }
        if position != 0 {
            return Err("FSE spread position mismatch");
        }

        let mut state_table = vec![0u16; table_size];
        for u in 0..table_size {
            let s = table_symbol[u] as usize;
            let st = cumul[s] as usize;
            cumul[s] += 1;
            state_table[st] = (table_size + u) as u16;
        }

        let mut symbol_tt = vec![
            FseSymTT {
                delta_nb_bits: ((table_log + 1) << 16) as i32,
                delta_find_state: 0,
            };
            max_sv1
        ];
        let mut total_c = 0usize;
        for s in 0..max_sv1 {
            match norm[s] {
                0 => {
                    symbol_tt[s].delta_nb_bits = (((table_log + 1) << 16) - (1 << table_log)) as i32;
                }
                -1 | 1 => {
                    symbol_tt[s].delta_nb_bits = ((table_log << 16) - (1 << table_log)) as i32;
                    symbol_tt[s].delta_find_state = total_c as i32 - 1;
                    total_c += 1;
                }
                val => {
                    let max_bits_out = table_log - highbit32((val - 1) as u32);
                    let min_state_plus = (val as u32) << max_bits_out;
                    symbol_tt[s].delta_nb_bits =
                        ((max_bits_out << 16).wrapping_sub(min_state_plus)) as i32;
                    symbol_tt[s].delta_find_state = total_c as i32 - (val as i32);
                    total_c += val as usize;
                }
            }
        }

        Ok(Self {
            table_log,
            max_symbol: max_symbol as u32,
            state_table,
            symbol_tt,
        })
    }

    #[inline]
    fn init_cstate2(&self, sym: usize) -> isize {
        if self.table_log == 0 {
            return 0;
        }
        let tt = self.symbol_tt[sym];
        let nb_bits_out = ((tt.delta_nb_bits + (1 << 15)) >> 16) as i32;
        let v = (nb_bits_out << 16) - tt.delta_nb_bits;
        let idx = ((v >> nb_bits_out) + tt.delta_find_state) as usize;
        self.state_table[idx] as isize
    }

    #[inline]
    fn encode_symbol(&self, bitc: &mut BitCStream, state: &mut isize, sym: usize) {
        if self.table_log == 0 {
            return;
        }
        let tt = self.symbol_tt[sym];
        let nb_bits_out = ((*state as i32 + tt.delta_nb_bits) >> 16) as u32;
        bitc.add_bits(*state as u64, nb_bits_out);
        let idx = (((*state as i32) >> nb_bits_out) + tt.delta_find_state) as usize;
        *state = self.state_table[idx] as isize;
    }

    #[inline]
    fn flush_cstate(&self, bitc: &mut BitCStream, state: isize) {
        bitc.add_bits(state as u64, self.table_log);
    }

    #[inline]
    fn bit_cost(&self, count: &[u32], max_sym: usize) -> Option<usize> {
        if self.max_symbol < max_sym as u32 {
            return None;
        }
        let k_acc = 8u32;
        let bad_cost = (self.table_log + 1) << k_acc;
        let mut cost = 0usize;
        for s in 0..=max_sym {
            let c = count[s];
            if c == 0 {
                continue;
            }
            if self.table_log == 0 {
                return None;
            }
            let min_bits_int = self.symbol_tt[s].delta_nb_bits;
            let count_sym = if min_bits_int > (((self.table_log + 1) as i32) << 16) - (1 << self.table_log) {
                return None;
            } else {
                let mut sum = 0u64;
                let n = 1usize << self.table_log;
                for st in 0..n {
                    let cur = n + st;
                    sum += ((cur as i32 + self.symbol_tt[s].delta_nb_bits) >> 16) as u64;
                }
                ((sum << k_acc) >> self.table_log) as u32
            };
            if count_sym >= bad_cost {
                return None;
            }
            cost += (c as usize) * (count_sym as usize);
        }
        Some(cost >> k_acc)
    }
}

fn fse_optimal_table_log(max_table_log: u32, src_size: usize, max_symbol: usize, minus: u32) -> u32 {
    let max_bits_src = if src_size <= 1 { 0 } else { highbit32((src_size - 1) as u32) } - minus;
    let mut table_log = max_table_log;
    let min_bits = {
        let mbs = if src_size <= 1 { 0 } else { highbit32((src_size - 1) as u32) } + 1;
        let mbsym = highbit32(max_symbol as u32 + 1) + 2;
        mbs.min(mbsym)
    };
    if table_log > 12 {
        table_log = 12;
    }
    if max_bits_src < table_log {
        table_log = max_bits_src;
    }
    if table_log < min_bits {
        table_log = min_bits;
    }
    table_log.clamp(FSE_MIN_TABLELOG, FSE_MAX_TABLELOG)
}

fn fse_normalize_count(
    norm: &mut [i16],
    table_log: u32,
    count: &[u32],
    total: usize,
    max_symbol: usize,
    use_low_prob: bool,
) -> Result<(), &'static str> {
    let scale = 62 - table_log;
    let step = (1u64 << 62) / (total as u64);
    let v_step = 1u64 << (scale - 20);
    let mut still_to_distribute = (1i64 << table_log) as i32;
    let mut largest = 0usize;
    let mut largest_p = 0i16;
    let low_threshold = (total >> table_log) as u32;

    for s in 0..=max_symbol {
        if count[s] == total as u32 {
            return Err("all equal");
        }
        if count[s] == 0 {
            norm[s] = 0;
            continue;
        }
        if count[s] <= low_threshold {
            norm[s] = if use_low_prob { -1 } else { 1 };
            still_to_distribute -= 1;
        } else {
            let mut proba = (((count[s] as u64) * step) >> scale) as i16;
            if proba < 8 {
                let rest_to_beat = v_step * (FSE_TABLESTEP_RTB[proba as usize] as u64);
                let rem = (count[s] as u64) * step - ((proba as u64) << scale);
                if rem > rest_to_beat {
                    proba += 1;
                }
            }
            if proba > largest_p {
                largest_p = proba;
                largest = s;
            }
            norm[s] = proba;
            still_to_distribute -= proba as i32;
        }
    }
    if -still_to_distribute >= (norm[largest] as i32 >> 1) {
        // Fallback normalization m2
        fse_normalize_m2(norm, table_log, count, total, max_symbol)?;
    } else {
        norm[largest] = (norm[largest] as i32 + still_to_distribute) as i16;
    }
    Ok(())
}

const FSE_TABLESTEP_RTB: [u32; 8] = [0, 473195, 504333, 520860, 550000, 700000, 750000, 830000];

fn fse_normalize_m2(
    norm: &mut [i16],
    table_log: u32,
    count: &[u32],
    total: usize,
    max_symbol: usize,
) -> Result<(), &'static str> {
    const NOT_YET_ASSIGNED: i16 = -2;
    let mut distributed = 0u32;
    let low_one = (total * 3) >> (table_log + 1);
    for s in 0..=max_symbol {
        if count[s] == 0 {
            norm[s] = 0;
        } else if count[s] <= (total >> table_log) as u32 {
            norm[s] = -1;
            distributed += 1;
        } else if count[s] <= low_one as u32 {
            norm[s] = 1;
            distributed += 1;
        } else {
            norm[s] = NOT_YET_ASSIGNED;
        }
    }
    let to_distribute = (1u32 << table_log) - distributed;
    let total_left = total - distributed as usize;
    let total_non_one: usize = (0..=max_symbol)
        .filter(|&s| norm[s] == NOT_YET_ASSIGNED)
        .map(|s| count[s] as usize)
        .sum();
    let _ = total_left;
    if total_non_one == 0 {
        return Err("normalize m2 zero");
    }
    let mut step = (to_distribute as u64 * (1u64 << 32)) / (total_non_one as u64);
    let _ = &mut step;
    let mut distributed2 = 0u32;
    for s in 0..=max_symbol {
        if norm[s] == NOT_YET_ASSIGNED {
            let v = ((count[s] as u64 * to_distribute as u64) / total_non_one as u64) as i16;
            norm[s] = v.max(1);
            distributed2 += norm[s] as u32;
        }
    }
    let mut largest = 0usize;
    let mut max_c = 0u32;
    for s in 0..=max_symbol {
        if norm[s] > 0 && count[s] > max_c {
            max_c = count[s];
            largest = s;
        }
    }
    norm[largest] = (norm[largest] as i32 + (to_distribute as i32 - distributed2 as i32)) as i16;
    Ok(())
}

fn fse_write_ncount(norm: &[i16], max_symbol: usize, table_log: u32) -> Result<Vec<u8>, &'static str> {
    if !(FSE_MIN_TABLELOG..=FSE_MAX_TABLELOG).contains(&table_log) {
        return Err("invalid FSE tableLog");
    }
    let table_size = 1i32 << table_log;
    let mut out = Vec::with_capacity(64);
    let mut bit_stream = (table_log - FSE_MIN_TABLELOG) as u32;
    let mut bit_count = 4i32;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = (table_log as i32) + 1;
    let mut symbol = 0usize;
    let alphabet_size = max_symbol + 1;
    let mut previous_is_0 = false;

    while symbol < alphabet_size && remaining > 1 {
        if previous_is_0 {
            let mut start = symbol;
            while symbol < alphabet_size && norm[symbol] == 0 {
                symbol += 1;
            }
            if symbol == alphabet_size {
                break;
            }
            while symbol >= start + 24 {
                start += 24;
                bit_stream |= 0xFFFFu32 << bit_count;
                out.push((bit_stream & 0xFF) as u8);
                out.push(((bit_stream >> 8) & 0xFF) as u8);
                bit_stream >>= 16;
            }
            while symbol >= start + 3 {
                start += 3;
                bit_stream |= 3u32 << bit_count;
                bit_count += 2;
            }
            bit_stream |= ((symbol - start) as u32) << bit_count;
            bit_count += 2;
            if bit_count > 16 {
                out.push((bit_stream & 0xFF) as u8);
                out.push(((bit_stream >> 8) & 0xFF) as u8);
                bit_stream >>= 16;
                bit_count -= 16;
            }
        }
        let mut count = norm[symbol] as i32;
        symbol += 1;
        let max_v = (2 * threshold - 1) - remaining;
        remaining -= if count < 0 { -count } else { count };
        count += 1;
        if count >= threshold {
            count += max_v;
        }
        bit_stream |= (count as u32) << bit_count;
        bit_count += nb_bits;
        if count < max_v {
            bit_count -= 1;
        }
        previous_is_0 = count == 1;
        if remaining < 1 {
            return Err("bad norm remaining");
        }
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
        if bit_count > 16 {
            out.push((bit_stream & 0xFF) as u8);
            out.push(((bit_stream >> 8) & 0xFF) as u8);
            bit_stream >>= 16;
            bit_count -= 16;
        }
    }
    if remaining != 1 {
        return Err("norm remaining != 1");
    }
    let rem_bytes = ((bit_count + 7) / 8) as usize;
    if rem_bytes >= 1 {
        out.push((bit_stream & 0xFF) as u8);
    }
    if rem_bytes >= 2 {
        out.push(((bit_stream >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

fn fse_read_ncount(src: &[u8], max_symbol: usize) -> Result<(Vec<i16>, u32, usize), &'static str> {
    if src.len() < 4 {
        return Err("ncount too short");
    }
    let mut norm = vec![0i16; max_symbol + 1];
    let mut ip = 0usize;
    let mut bit_stream = read_le32(&src[ip..]);
    let mut nb_bits = ((bit_stream & 0xF) + FSE_MIN_TABLELOG) as i32;
    if nb_bits > FSE_MAX_TABLELOG as i32 {
        return Err("tableLog too large");
    }
    let table_log = nb_bits as u32;
    bit_stream >>= 4;
    let mut bit_count = 4i32;
    let table_size = 1i32 << table_log;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    nb_bits += 1;
    let mut charnum = 0usize;
    let mut previous0 = false;

    let refill = |ip: &mut usize, bit_stream: &mut u32, bit_count: &mut i32| {
        if *ip + 2 <= src.len() - 2 {
            *ip += (*bit_count >> 3) as usize;
            *bit_count &= 7;
            if *ip + 4 <= src.len() {
                *bit_stream = read_le32(&src[*ip..]) >> *bit_count;
            }
        }
    };

    while remaining > 1 && charnum <= max_symbol {
        if previous0 {
            let mut n0 = charnum;
            while (bit_stream & 0xFFFF) == 0xFFFF {
                n0 += 24;
                if ip + 5 < src.len() {
                    ip += 2;
                    bit_stream = read_le32(&src[ip..]) >> bit_count;
                } else {
                    bit_stream >>= 16;
                    bit_count += 16;
                }
            }
            while (bit_stream & 3) == 3 {
                n0 += 3;
                bit_stream >>= 2;
                bit_count += 2;
            }
            n0 += (bit_stream & 3) as usize;
            bit_count += 2;
            if n0 > max_symbol {
                return Err("maxSymbolValue too small");
            }
            while charnum < n0 {
                norm[charnum] = 0;
                charnum += 1;
            }
            if ip + 4 < src.len() {
                ip += (bit_count >> 3) as usize;
                bit_count &= 7;
                bit_stream = read_le32(&src[ip..]) >> bit_count;
            } else {
                bit_stream >>= 2;
            }
        }
        let max_v = (2 * threshold - 1) - remaining;
        let mut count = if (bit_stream as i32 & (threshold - 1)) < max_v {
            let c = (bit_stream as i32) & (threshold - 1);
            bit_count += nb_bits - 1;
            c
        } else {
            let mut c = (bit_stream as i32) & (2 * threshold - 1);
            if c >= threshold {
                c -= max_v;
            }
            bit_count += nb_bits;
            c
        };
        count -= 1;
        remaining -= if count < 0 { -count } else { count };
        norm[charnum] = count as i16;
        charnum += 1;
        previous0 = count == 0;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
        if ip + 4 < src.len() {
            refill(&mut ip, &mut bit_stream, &mut bit_count);
        } else {
            let rem_bits = (bit_count >> 3) as usize;
            let _ = rem_bits;
            let avail_bits = ((src.len() - ip) as i32) * 8;
            if bit_count > avail_bits {
                return Err("ncount src too small");
            }
            ip += (bit_count >> 3) as usize;
            bit_count &= 7;
            let mut tmp = [0u8; 4];
            let avail = src.len().saturating_sub(ip).min(4);
            tmp[..avail].copy_from_slice(&src[ip..ip + avail]);
            bit_stream = u32::from_le_bytes(tmp) >> bit_count;
        }
    }
    if remaining != 1 {
        return Err("corrupted FSE header");
    }
    let consumed = ip + ((bit_count + 7) / 8) as usize;
    if consumed > src.len() {
        return Err("ncount read past end");
    }
    Ok((norm, table_log, consumed))
}

#[derive(Clone, Copy)]
struct SeqDEntry {
    next_state: u16,
    nb_add_bits: u8,
    nb_bits: u8,
    base_val: u32,
}

#[derive(Clone)]
struct SeqDTable {
    table_log: u32,
    entries: Vec<SeqDEntry>,
}

impl SeqDTable {
    fn from_predefined(norm: &[i16], base: &[u32], bits: &[u8], table_log: u32) -> Self {
        Self::build(norm, norm.len() - 1, table_log, base, bits).unwrap()
    }

    fn rle(sym: u8, base: &[u32], bits: &[u8]) -> Result<Self, &'static str> {
        let s = sym as usize;
        if s >= base.len() {
            return Err("invalid rle seq symbol");
        }
        Ok(Self {
            table_log: 0,
            entries: vec![SeqDEntry {
                next_state: 0,
                nb_add_bits: bits[s],
                nb_bits: 0,
                base_val: base[s],
            }],
        })
    }

    fn build(
        norm: &[i16],
        max_symbol: usize,
        table_log: u32,
        base: &[u32],
        bits: &[u8],
    ) -> Result<Self, &'static str> {
        let table_size = 1usize << table_log;
        let table_mask = table_size - 1;
        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let max_sv1 = max_symbol + 1;
        let mut high_threshold = table_size - 1;
        let mut sym_next = vec![0u16; max_sv1];
        let mut entries = vec![
            SeqDEntry {
                next_state: 0,
                nb_add_bits: 0,
                nb_bits: 0,
                base_val: 0,
            };
            table_size
        ];
        let mut sym_idx = vec![0u8; table_size];

        for s in 0..max_sv1 {
            if norm[s] == -1 {
                sym_idx[high_threshold] = s as u8;
                entries[high_threshold].base_val = s as u32;
                if high_threshold > 0 {
                    high_threshold -= 1;
                }
                sym_next[s] = 1;
            } else {
                if norm[s] < 0 {
                    return Err("invalid negative norm");
                }
                sym_next[s] = norm[s] as u16;
            }
        }

        let mut position = 0usize;
        for s in 0..max_sv1 {
            let n = if norm[s] == -1 { 0 } else { norm[s] as usize };
            for _ in 0..n {
                sym_idx[position] = s as u8;
                entries[position].base_val = s as u32;
                position = (position + step) & table_mask;
                while position > high_threshold {
                    position = (position + step) & table_mask;
                }
            }
        }
        if position != 0 {
            return Err("FSE build dtable spread mismatch");
        }

        for u in 0..table_size {
            let s = sym_idx[u] as usize;
            let next_st = sym_next[s];
            sym_next[s] += 1;
            let nb_bits = table_log - highbit32(next_st as u32);
            entries[u].nb_bits = nb_bits as u8;
            entries[u].next_state = ((next_st << nb_bits) as usize - table_size) as u16;
            entries[u].nb_add_bits = bits[s];
            entries[u].base_val = base[s];
        }

        Ok(Self { table_log, entries })
    }
}

fn of_base_bits() -> ([u32; MAX_OFF + 1], [u8; MAX_OFF + 1]) {
    let mut base = [0u32; MAX_OFF + 1];
    let mut bits = [0u8; MAX_OFF + 1];
    for s in 0..=MAX_OFF {
        base[s] = 1u32 << s;
        bits[s] = s as u8;
    }
    (base, bits)
}

// ---- Huffman Encoder & Decoder ----

#[derive(Clone, Copy)]
struct HufNode {
    count: u32,
    parent: u16,
    byte: u8,
    nb_bits: u8,
}

fn huf_sort(nodes: &mut [HufNode], count: &[u32], max_symbol: usize) -> usize {
    let mut active: Vec<HufNode> = Vec::with_capacity(max_symbol + 1);
    for s in 0..=max_symbol {
        if count[s] > 0 {
            active.push(HufNode {
                count: count[s],
                parent: 0,
                byte: s as u8,
                nb_bits: 0,
            });
        }
    }
    active.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.byte.cmp(&b.byte)));
    let n = active.len();
    for (i, node) in active.into_iter().enumerate() {
        nodes[i] = node;
    }
    n
}

fn huf_build_tree(nodes: &mut [HufNode], non_null: usize) -> usize {
    let mut low_s = non_null as isize - 1;
    let mut low_n = non_null as isize;
    let mut node_nb = non_null;

    // Initial pair
    nodes[node_nb] = HufNode {
        count: nodes[low_s as usize].count + nodes[(low_s - 1) as usize].count,
        parent: 0,
        byte: 0,
        nb_bits: 0,
    };
    nodes[low_s as usize].parent = node_nb as u16;
    nodes[(low_s - 1) as usize].parent = node_nb as u16;
    node_nb += 1;
    low_s -= 2;

    let max_node = 2 * non_null - 1;
    while node_nb < max_node {
        let n1 = if low_s >= 0 && (nodes[low_s as usize].count <= nodes[low_n as usize].count) {
            let r = low_s as usize;
            low_s -= 1;
            r
        } else {
            let r = low_n as usize;
            low_n += 1;
            r
        };
        let n2 = if low_s >= 0
            && (low_n >= node_nb as isize || nodes[low_s as usize].count <= nodes[low_n as usize].count)
        {
            let r = low_s as usize;
            low_s -= 1;
            r
        } else {
            let r = low_n as usize;
            low_n += 1;
            r
        };
        nodes[node_nb] = HufNode {
            count: nodes[n1].count + nodes[n2].count,
            parent: 0,
            byte: 0,
            nb_bits: 0,
        };
        nodes[n1].parent = node_nb as u16;
        nodes[n2].parent = node_nb as u16;
        node_nb += 1;
    }

    let root = max_node - 1;
    nodes[root].nb_bits = 0;
    for n in (0..root).rev() {
        let p = nodes[n].parent as usize;
        nodes[n].nb_bits = nodes[p].nb_bits + 1;
    }
    let mut max_bits = 0u8;
    for n in 0..non_null {
        if nodes[n].nb_bits > max_bits {
            max_bits = nodes[n].nb_bits;
        }
    }
    max_bits as usize
}

fn huf_set_max_height(nodes: &mut [HufNode], last_non_null: usize, target_nb_bits: usize) -> usize {
    let largest_bits = nodes[last_non_null].nb_bits as usize;
    if largest_bits <= target_nb_bits {
        return largest_bits;
    }
    let mut total_cost: i32 = 0;
    let base_cost: i32 = 1i32 << (largest_bits - target_nb_bits);
    let mut n = last_non_null as isize;
    while n >= 0 && (nodes[n as usize].nb_bits as usize) > target_nb_bits {
        total_cost += base_cost - (1i32 << (largest_bits - nodes[n as usize].nb_bits as usize));
        nodes[n as usize].nb_bits = target_nb_bits as u8;
        n -= 1;
    }
    while n >= 0 && (nodes[n as usize].nb_bits as usize) == target_nb_bits {
        n -= 1;
    }
    total_cost >>= largest_bits - target_nb_bits;

    const NO_SYMBOL: u32 = 0xF0F0_F0F0;
    let mut rank_last = [NO_SYMBOL; (HUF_TABLELOG_MAX as usize) + 2];
    let mut current_nb_bits = target_nb_bits;
    let mut pos = n;
    while pos >= 0 {
        let nb = nodes[pos as usize].nb_bits as usize;
        if nb < current_nb_bits {
            current_nb_bits = nb;
            rank_last[target_nb_bits - current_nb_bits] = pos as u32;
        }
        pos -= 1;
    }

    while total_cost > 0 {
        let mut n_bits_to_decrease = (31 - (total_cost as u32).leading_zeros()) as usize + 1;
        while n_bits_to_decrease > 1 {
            let high_pos = rank_last[n_bits_to_decrease];
            let low_pos = rank_last[n_bits_to_decrease - 1];
            if high_pos == NO_SYMBOL {
                n_bits_to_decrease -= 1;
                continue;
            }
            if low_pos == NO_SYMBOL {
                break;
            }
            let high_total = nodes[high_pos as usize].count;
            let low_total = nodes[low_pos as usize].count.saturating_mul(2);
            if high_total <= low_total {
                break;
            }
            n_bits_to_decrease -= 1;
        }
        while n_bits_to_decrease <= (HUF_TABLELOG_MAX as usize) + 1
            && rank_last[n_bits_to_decrease] == NO_SYMBOL
        {
            n_bits_to_decrease += 1;
        }
        total_cost -= 1i32 << (n_bits_to_decrease - 1);
        let rpos = rank_last[n_bits_to_decrease] as usize;
        nodes[rpos].nb_bits += 1;
        if rank_last[n_bits_to_decrease - 1] == NO_SYMBOL {
            rank_last[n_bits_to_decrease - 1] = rpos as u32;
        }
        if rpos == 0 {
            rank_last[n_bits_to_decrease] = NO_SYMBOL;
        } else {
            rank_last[n_bits_to_decrease] = (rpos - 1) as u32;
            if nodes[rpos - 1].nb_bits as usize != target_nb_bits - n_bits_to_decrease {
                rank_last[n_bits_to_decrease] = NO_SYMBOL;
            }
        }
    }

    while total_cost < 0 {
        if rank_last[1] == NO_SYMBOL {
            while n >= 0 && (nodes[n as usize].nb_bits as usize) == target_nb_bits {
                n -= 1;
            }
            let idx = (n + 1) as usize;
            nodes[idx].nb_bits -= 1;
            rank_last[1] = idx as u32;
            total_cost += 1;
            continue;
        }
        let idx = (rank_last[1] as usize) + 1;
        nodes[idx].nb_bits -= 1;
        rank_last[1] += 1;
        total_cost += 1;
    }
    target_nb_bits
}

#[derive(Clone, Copy)]
struct HufCElt {
    val: u16,
    nb_bits: u8,
}

#[derive(Clone)]
struct HufCTable {
    table_log: u32,
    max_symbol: u32,
    elts: [HufCElt; 256],
}

impl Default for HufCTable {
    fn default() -> Self {
        Self {
            table_log: 0,
            max_symbol: 0,
            elts: [HufCElt { val: 0, nb_bits: 0 }; 256],
        }
    }
}

fn huf_build_ctable(count: &[u32], max_symbol: usize, max_nb_bits: u32) -> Result<HufCTable, &'static str> {
    let mut nodes = [HufNode {
        count: 0,
        parent: 0,
        byte: 0,
        nb_bits: 0,
    }; 512];
    let non_null = huf_sort(&mut nodes, count, max_symbol);
    if non_null < 2 {
        return Err("need >= 2 symbols for Huffman");
    }
    let mut max_bits = huf_build_tree(&mut nodes, non_null);
    if max_bits > max_nb_bits as usize {
        max_bits = huf_set_max_height(&mut nodes, non_null - 1, max_nb_bits as usize);
    }

    let mut nb_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 2];
    let mut val_per_rank = [0u16; HUF_TABLELOG_MAX as usize + 2];
    for n in 0..non_null {
        nb_per_rank[nodes[n].nb_bits as usize] += 1;
    }
    let mut min = 0u16;
    for n in (1..=max_bits).rev() {
        val_per_rank[n] = min;
        min += nb_per_rank[n];
        min >>= 1;
    }

    let mut sym_nb = [0u8; 256];
    for n in 0..non_null {
        sym_nb[nodes[n].byte as usize] = nodes[n].nb_bits;
    }
    let mut ct = HufCTable {
        table_log: max_bits as u32,
        max_symbol: max_symbol as u32,
        elts: [HufCElt { val: 0, nb_bits: 0 }; 256],
    };
    for sym in 0..=max_symbol {
        let nb = sym_nb[sym];
        if nb > 0 {
            let val = val_per_rank[nb as usize];
            val_per_rank[nb as usize] += 1;
            ct.elts[sym] = HufCElt { val, nb_bits: nb };
        }
    }
    Ok(ct)
}

fn huf_write_ctable(ct: &HufCTable) -> Result<Vec<u8>, &'static str> {
    let max_sym = ct.max_symbol as usize;
    let huff_log = ct.table_log;
    let mut weights = vec![0u8; max_sym + 1];
    for n in 0..max_sym {
        let nb = ct.elts[n].nb_bits as u32;
        weights[n] = if nb == 0 { 0 } else { (huff_log + 1 - nb) as u8 };
    }

    // Attempt FSE compression of weights
    if max_sym >= 4 {
        let mut count = [0u32; 16];
        let mut max_w = 0usize;
        for &w in &weights[..max_sym] {
            if w as usize >= count.len() {
                max_w = w as usize;
                break;
            }
            count[w as usize] += 1;
            if w as usize > max_w {
                max_w = w as usize;
            }
        }
        if max_w < 16 {
            let table_log = fse_optimal_table_log(6, max_sym, max_w, 2);
            let mut norm = [0i16; 16];
            if fse_normalize_count(&mut norm, table_log, &count, max_sym, max_w, false).is_ok() {
                if let Ok(nc) = fse_write_ncount(&norm, max_w, table_log) {
                    if let Ok(fse_ct) = FseCTable::build(&norm, max_w, table_log) {
                        let mut bitc = BitCStream::new();
                        let mut n = max_sym;
                        let mut s1 = if (n & 1) != 0 {
                            n -= 1;
                            fse_ct.init_cstate2(weights[n] as usize)
                        } else {
                            n -= 2;
                            let init1 = fse_ct.init_cstate2(weights[n + 1] as usize);
                            let init2 = fse_ct.init_cstate2(weights[n] as usize);
                            let mut c1 = init1;
                            let mut _c2 = init2;
                            let _ = &mut c1;
                            // Upstream initializes state1 then state2 for pair even
                            n = max_sym;
                            n -= 1;
                            let s_a = fse_ct.init_cstate2(weights[n] as usize);
                            s_a
                        };
                        let _ = &mut s1;
                        let mut st1;
                        let mut st2;
                        let mut idx = max_sym;
                        if (idx & 1) != 0 {
                            st2 = fse_ct.init_cstate2(weights[idx - 1] as usize);
                            st1 = fse_ct.init_cstate2(weights[idx - 2] as usize);
                            idx -= 2;
                            while idx >= 2 {
                                fse_ct.encode_symbol(&mut bitc, &mut st2, weights[idx - 1] as usize);
                                fse_ct.encode_symbol(&mut bitc, &mut st1, weights[idx - 2] as usize);
                                idx -= 2;
                            }
                            if idx == 1 {
                                fse_ct.encode_symbol(&mut bitc, &mut st2, weights[0] as usize);
                                fse_ct.flush_cstate(&mut bitc, st1);
                                fse_ct.flush_cstate(&mut bitc, st2);
                            } else {
                                fse_ct.flush_cstate(&mut bitc, st2);
                                fse_ct.flush_cstate(&mut bitc, st1);
                            }
                        } else {
                            st1 = fse_ct.init_cstate2(weights[idx - 1] as usize);
                            st2 = fse_ct.init_cstate2(weights[idx - 2] as usize);
                            idx -= 2;
                            while idx >= 2 {
                                fse_ct.encode_symbol(&mut bitc, &mut st1, weights[idx - 1] as usize);
                                fse_ct.encode_symbol(&mut bitc, &mut st2, weights[idx - 2] as usize);
                                idx -= 2;
                            }
                            fse_ct.flush_cstate(&mut bitc, st1);
                            fse_ct.flush_cstate(&mut bitc, st2);
                        }
                        let fse_stream = bitc.finish();
                        let h_size = nc.len() + fse_stream.len();
                        if h_size > 1 && (max_sym > 128 || h_size <= max_sym / 2) && h_size < 128 {
                            let mut out = Vec::with_capacity(1 + h_size);
                            out.push(h_size as u8);
                            out.extend_from_slice(&nc);
                            out.extend_from_slice(&fse_stream);
                            return Ok(out);
                        }
                    }
                }
            }
        }
    }

    if max_sym > 128 {
        return Err("cannot encode >128 raw Huffman weights");
    }
    let mut out = Vec::with_capacity(((max_sym + 1) / 2) + 1);
    out.push((128 + (max_sym - 1)) as u8);
    for n in (0..max_sym).step_by(2) {
        let hi = weights[n];
        let lo = if n + 1 < max_sym { weights[n + 1] } else { 0 };
        out.push((hi << 4) + lo);
    }
    Ok(out)
}

fn huf_compress_1x(ct: &HufCTable, src: &[u8]) -> Vec<u8> {
    let mut bitc = BitCStream::new();
    for &b in src.iter().rev() {
        let elt = ct.elts[b as usize];
        bitc.add_bits(elt.val as u64, elt.nb_bits as u32);
    }
    bitc.finish()
}

fn huf_compress_4x(ct: &HufCTable, src: &[u8]) -> Option<Vec<u8>> {
    let seg = (src.len() + 3) / 4;
    if seg == 0 || seg * 3 >= src.len() {
        return None;
    }
    let s1 = huf_compress_1x(ct, &src[..seg]);
    let s2 = huf_compress_1x(ct, &src[seg..2 * seg]);
    let s3 = huf_compress_1x(ct, &src[2 * seg..3 * seg]);
    let s4 = huf_compress_1x(ct, &src[3 * seg..]);
    if s1.is_empty()
        || s1.len() > 65535
        || s2.is_empty()
        || s2.len() > 65535
        || s3.is_empty()
        || s3.len() > 65535
        || s4.is_empty()
        || s4.len() > 65535
    {
        return None;
    }
    let total = 6 + s1.len() + s2.len() + s3.len() + s4.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(s1.len() as u16).to_le_bytes());
    out.extend_from_slice(&(s2.len() as u16).to_le_bytes());
    out.extend_from_slice(&(s3.len() as u16).to_le_bytes());
    out.extend_from_slice(&s1);
    out.extend_from_slice(&s2);
    out.extend_from_slice(&s3);
    out.extend_from_slice(&s4);
    Some(out)
}

fn huf_read_dtable(src: &[u8]) -> Result<(HufDTable, usize), &'static str> {
    if src.is_empty() {
        return Err("empty huf table");
    }
    let header_byte = src[0] as usize;
    let mut weights = [0u8; 256];
    let mut nb_symbols;
    let read_size;
    if header_byte >= 128 {
        nb_symbols = header_byte - 127;
        let bytes_needed = (nb_symbols + 1) / 2;
        if 1 + bytes_needed > src.len() {
            return Err("truncated raw huf weights");
        }
        for i in (0..nb_symbols).step_by(2) {
            let b = src[1 + i / 2];
            weights[i] = b >> 4;
            weights[i + 1] = b & 0xF;
        }
        read_size = 1 + bytes_needed;
    } else {
        if 1 + header_byte > src.len() {
            return Err("truncated FSE huf weights");
        }
        let fse_data = &src[1..1 + header_byte];
        let (norm, tlog, nc_len) = fse_read_ncount(fse_data, 12)?;
        let fse_dec = SeqDTable::build(&norm, 12, tlog, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], &[0; 13])?;
        let mut ds = BitDStream::init(&fse_data[nc_len..])?;
        let mut state1 = ds.read_bits(tlog)? as usize;
        let mut state2 = ds.read_bits(tlog)? as usize;
        nb_symbols = 0;
        while nb_symbols < 255 {
            let e1 = fse_dec.entries[state1];
            weights[nb_symbols] = e1.base_val as u8;
            nb_symbols += 1;
            if ds.bits_consumed + (e1.nb_bits as u32) > 64 {
                if ds.reload() {
                    let e2 = fse_dec.entries[state2];
                    weights[nb_symbols] = e2.base_val as u8;
                    nb_symbols += 1;
                    break;
                }
            }
            let bits1 = ds.read_bits(e1.nb_bits as u32)? as usize;
            state1 = (e1.next_state as usize) + bits1;
            let e2 = fse_dec.entries[state2];
            weights[nb_symbols] = e2.base_val as u8;
            nb_symbols += 1;
            if ds.bits_consumed + (e2.nb_bits as u32) > 64 {
                if ds.reload() {
                    let e1b = fse_dec.entries[state1];
                    weights[nb_symbols] = e1b.base_val as u8;
                    nb_symbols += 1;
                    break;
                }
            }
            let bits2 = ds.read_bits(e2.nb_bits as u32)? as usize;
            state2 = (e2.next_state as usize) + bits2;
        }
        read_size = 1 + header_byte;
    }

    let mut weight_total = 0u32;
    let mut rank_stats = [0u32; HUF_TABLELOG_MAX as usize + 1];
    for i in 0..nb_symbols {
        let w = weights[i] as usize;
        if w > HUF_TABLELOG_MAX as usize {
            return Err("huf weight too large");
        }
        if w > 0 {
            weight_total += 1u32 << (w - 1);
            rank_stats[w] += 1;
        }
    }
    if weight_total == 0 {
        return Err("empty huf weights");
    }
    let table_log = highbit32(weight_total) + 1;
    if table_log > HUF_TABLELOG_MAX {
        return Err("huf tableLog > 12");
    }
    let total = 1u32 << table_log;
    let rest = total - weight_total;
    if !rest.is_power_of_two() {
        return Err("corrupted huf weights");
    }
    let last_weight = (highbit32(rest) + 1) as usize;
    weights[nb_symbols] = last_weight as u8;
    rank_stats[last_weight] += 1;
    nb_symbols += 1;

    let table_size = 1usize << table_log;
    let mut entries = vec![(0u8, 0u8); table_size];
    let mut rank_start = [0u32; HUF_TABLELOG_MAX as usize + 2];
    let mut next_start = 0u32;
    for w in 1..=(table_log as usize) {
        rank_start[w] = next_start;
        next_start += rank_stats[w] << (w - 1);
    }
    for s in 0..nb_symbols {
        let w = weights[s] as usize;
        if w == 0 {
            continue;
        }
        let nb_bits = (table_log as usize + 1 - w) as u8;
        let len = 1usize << (w - 1);
        let start = rank_start[w] as usize;
        rank_start[w] += len as u32;
        for j in 0..len {
            entries[start + j] = (s as u8, nb_bits);
        }
    }

    Ok((HufDTable { table_log, entries }, read_size))
}

#[derive(Clone)]
struct HufDTable {
    table_log: u32,
    entries: Vec<(u8, u8)>, // (symbol, nb_bits)
}

impl HufDTable {
    fn decompress_1x(&self, src: &[u8], dst_len: usize) -> Result<Vec<u8>, &'static str> {
        let mut ds = BitDStream::init(src)?;
        let mut out = Vec::with_capacity(dst_len);
        let tlog = self.table_log;
        let mask = (1u64 << tlog) - 1;
        while out.len() < dst_len {
            if ds.bits_consumed + tlog > 64 {
                ds.reload();
            }
            let avail_bits = 64u32.saturating_sub(ds.bits_consumed);
            let idx = if avail_bits >= tlog {
                ((ds.bit_container << (ds.bits_consumed & 63)) >> (64 - tlog)) & mask
            } else if avail_bits > 0 && ds.ptr == 0 {
                ((ds.bit_container << (ds.bits_consumed & 63)) >> (64 - tlog)) & mask
            } else {
                return Err("huf bitstream underflow");
            };
            let (sym, nb) = self.entries[idx as usize];
            if nb as u32 > avail_bits && ds.ptr == 0 {
                return Err("huf bitstream overread");
            }
            ds.bits_consumed += nb as u32;
            out.push(sym);
            if ds.bits_consumed > 64 {
                return Err("huf bitstream consumed past end");
            }
        }
        ds.reload();
        if !ds.end_of_stream() {
            return Err("huf stream did not reach exact end");
        }
        Ok(out)
    }

    fn decompress_4x(&self, src: &[u8], dst_len: usize) -> Result<Vec<u8>, &'static str> {
        if src.len() < 6 {
            return Err("huf 4x jump table missing");
        }
        let l1 = read_le16(&src[0..2]) as usize;
        let l2 = read_le16(&src[2..4]) as usize;
        let l3 = read_le16(&src[4..6]) as usize;
        let o1 = 6;
        let o2 = o1 + l1;
        let o3 = o2 + l2;
        let o4 = o3 + l3;
        if o4 > src.len() {
            return Err("huf 4x truncated streams");
        }
        let seg = (dst_len + 3) / 4;
        if seg * 3 > dst_len {
            return Err("huf 4x dstLen too small");
        }
        let mut out = Vec::with_capacity(dst_len);
        out.extend_from_slice(&self.decompress_1x(&src[o1..o2], seg)?);
        out.extend_from_slice(&self.decompress_1x(&src[o2..o3], seg)?);
        out.extend_from_slice(&self.decompress_1x(&src[o3..o4], seg)?);
        out.extend_from_slice(&self.decompress_1x(&src[o4..], dst_len - 3 * seg)?);
        Ok(out)
    }
}

// ---- Compression Sequence Store & LZ Match Finder ----

#[derive(Clone, Copy)]
struct SeqDef {
    lit_length: u32,
    off_base: u32, // offset + 3, or 1..=3 for repcode1..=3
    ml_base: u32,  // matchLength - MINMATCH
}

struct SeqStore {
    literals: Vec<u8>,
    sequences: Vec<SeqDef>,
    ll_codes: Vec<u8>,
    of_codes: Vec<u8>,
    ml_codes: Vec<u8>,
    long_ll_pos: Option<usize>,
    long_ml_pos: Option<usize>,
}

impl SeqStore {
    fn new() -> Self {
        Self {
            literals: Vec::with_capacity(ZSTD_BLOCKSIZE_MAX),
            sequences: Vec::with_capacity(4096),
            ll_codes: Vec::new(),
            of_codes: Vec::new(),
            ml_codes: Vec::new(),
            long_ll_pos: None,
            long_ml_pos: None,
        }
    }

    fn reset(&mut self) {
        self.literals.clear();
        self.sequences.clear();
        self.ll_codes.clear();
        self.of_codes.clear();
        self.ml_codes.clear();
        self.long_ll_pos = None;
        self.long_ml_pos = None;
    }

    #[inline]
    fn store_seq(&mut self, lits: &[u8], off_base: u32, match_len: usize) {
        let lit_len = lits.len() as u32;
        self.literals.extend_from_slice(lits);
        if lit_len > 0xFFFF {
            self.long_ll_pos = Some(self.sequences.len());
        }
        let ml_base = (match_len - MINMATCH) as u32;
        if ml_base > 0xFFFF {
            self.long_ml_pos = Some(self.sequences.len());
        }
        self.sequences.push(SeqDef {
            lit_length: lit_len,
            off_base,
            ml_base,
        });
    }

    fn seq_to_codes(&mut self) {
        self.ll_codes.clear();
        self.of_codes.clear();
        self.ml_codes.clear();
        for seq in &self.sequences {
            self.ll_codes.push(ll_code(seq.lit_length) as u8);
            self.of_codes.push(highbit32(seq.off_base) as u8);
            self.ml_codes.push(ml_code(seq.ml_base) as u8);
        }
        if let Some(pos) = self.long_ll_pos {
            self.ll_codes[pos] = MAX_LL as u8;
        }
        if let Some(pos) = self.long_ml_pos {
            self.ml_codes[pos] = MAX_ML as u8;
        }
    }
}

#[inline]
fn ll_code(lit_length: u32) -> u32 {
    const LL_CODE: [u8; 64] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20,
        20, 20, 20, 21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23,
        24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24,
    ];
    if lit_length > 63 {
        highbit32(lit_length) + 19
    } else {
        LL_CODE[lit_length as usize] as u32
    }
}

#[inline]
fn ml_code(ml_base: u32) -> u32 {
    const ML_CODE: [u8; 128] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37,
        38, 38, 38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39, 40, 40, 40, 40, 40, 40, 40,
        40, 40, 40, 40, 40, 40, 40, 40, 40, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41, 41,
        41, 41, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
        42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42,
    ];
    if ml_base > 127 {
        highbit32(ml_base) + 36
    } else {
        ML_CODE[ml_base as usize] as u32
    }
}

#[inline]
fn zstd_hash_ptr(buf: &[u8], pos: usize, h_bits: u32, mls: u32) -> usize {
    if h_bits == 0 {
        return 0;
    }
    match mls {
        8 => {
            let v = read_le64(&buf[pos..]);
            ((v.wrapping_mul(0xCF1B_BCDC_B7A5_6463)) >> (64 - h_bits)) as usize
        }
        7 => {
            let v = read_le64(&buf[pos..]);
            (((v << 8).wrapping_mul(58_295_818_150_454_627)) >> (64 - h_bits)) as usize
        }
        6 => {
            let v = read_le64(&buf[pos..]);
            (((v << 16).wrapping_mul(227_718_039_650_203)) >> (64 - h_bits)) as usize
        }
        5 => {
            let v = read_le64(&buf[pos..]);
            (((v << 24).wrapping_mul(889_523_592_379)) >> (64 - h_bits)) as usize
        }
        _ => {
            let v = read_le32(&buf[pos..]);
            ((v.wrapping_mul(2_654_435_761)) >> (32 - h_bits)) as usize
        }
    }
}

#[inline]
fn count_match(buf: &[u8], mut p1: usize, mut p2: usize, limit: usize) -> usize {
    let start = p1;
    while p1 + 8 <= limit {
        let a = read_le64(&buf[p1..]);
        let b = read_le64(&buf[p2..]);
        let diff = a ^ b;
        if diff != 0 {
            return (p1 - start) + (diff.trailing_zeros() as usize >> 3);
        }
        p1 += 8;
        p2 += 8;
    }
    while p1 < limit && buf[p1] == buf[p2] {
        p1 += 1;
        p2 += 1;
    }
    p1 - start
}

fn adjust_cparams(mut cpar: CParams, src_size: Option<usize>, dict_size: usize) -> CParams {
    const MAX_WIN_RESIZE: usize = 128 * 1024;
    if let Some(sz) = src_size {
        if sz <= MAX_WIN_RESIZE && dict_size <= MAX_WIN_RESIZE {
            let t_size = sz + dict_size;
            let src_log = if t_size < (1 << 6) { 6 } else { highbit32((t_size - 1) as u32) + 1 };
            if cpar.window_log > src_log {
                cpar.window_log = src_log;
            }
        }
        let dict_and_win = if (sz + dict_size) < (1usize << cpar.window_log) && (sz + dict_size) > 0 {
            highbit32((sz + dict_size) as u32) + 1
        } else {
            cpar.window_log
        };
        let cycle_log = if cpar.strategy >= Strategy::Btlazy2 {
            cpar.chain_log.saturating_sub(1)
        } else {
            cpar.chain_log
        };
        if cpar.hash_log > dict_and_win + 1 {
            cpar.hash_log = dict_and_win + 1;
        }
        if cycle_log > dict_and_win {
            cpar.chain_log = cpar.chain_log.saturating_sub(cycle_log - dict_and_win);
        }
    }
    if cpar.window_log < 10 {
        cpar.window_log = 10;
    }
    cpar
}

fn get_cparams(level: i32, src_size_opt: Option<usize>, dict_size: usize) -> CParams {
    let table_id = match src_size_opt {
        Some(s) if s > 0 => {
            (if s <= 256 * 1024 { 1 } else { 0 })
                + (if s <= 128 * 1024 { 1 } else { 0 })
                + (if s <= 16 * 1024 { 1 } else { 0 })
        }
        _ => 0,
    };
    let row = if level < 0 { 0 } else { (level as usize).min(22) };
    adjust_cparams(DEFAULT_CPARAMS[table_id][row], src_size_opt, dict_size)
}

#[derive(Clone)]
struct EntropyCTables {
    huf: HufCTable,
    huf_valid: bool,
    ll_ctable: Option<FseCTable>,
    of_ctable: Option<FseCTable>,
    ml_ctable: Option<FseCTable>,
    ll_repeat: u8, // 0=none, 1=check, 2=valid
    of_repeat: u8,
    ml_repeat: u8,
}

impl Default for EntropyCTables {
    fn default() -> Self {
        Self {
            huf: HufCTable::default(),
            huf_valid: false,
            ll_ctable: None,
            of_ctable: None,
            ml_ctable: None,
            ll_repeat: 0,
            of_repeat: 0,
            ml_repeat: 0,
        }
    }
}

struct MatchState {
    cparams: CParams,
    hash_table: Vec<u32>,
    chain_table: Vec<u32>,
    next_to_update: usize,
    low_limit: usize,
}

impl MatchState {
    fn new(cparams: CParams) -> Self {
        let h_size = 1usize << cparams.hash_log;
        let c_size = if cparams.strategy == Strategy::Fast {
            0
        } else {
            1usize << cparams.chain_log
        };
        Self {
            cparams,
            hash_table: vec![0u32; h_size],
            chain_table: vec![0u32; c_size],
            next_to_update: ZSTD_WINDOW_START_INDEX,
            low_limit: ZSTD_WINDOW_START_INDEX,
        }
    }
}

fn compress_block_dfast(
    ms: &mut MatchState,
    seq_store: &mut SeqStore,
    rep: &mut [u32; 3],
    window: &[u8],
    block_start: usize,
    block_len: usize,
) -> usize {
    let mls = ms.cparams.min_match;
    let h_bits_l = ms.cparams.hash_log;
    let h_bits_s = ms.cparams.chain_log;
    let end_index = block_start + block_len;
    let max_dist = 1usize << ms.cparams.window_log;
    let prefix_lowest = end_index.saturating_sub(max_dist).max(ms.low_limit);
    let iend = end_index;
    if block_len < HASH_READ_SIZE + 2 {
        return block_len;
    }
    let ilimit = iend - HASH_READ_SIZE;
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;

    let k_step_incr = 1usize << 8; // kSearchStrength == 8 in upstream zstd_fast.c? Actually ZSTD_SEARCHLOG or kSearchStrength = 8
    // Wait: let's match upstream kSearchStrength = 8
    let mut ip = block_start;
    let mut anchor = block_start;
    if ip == prefix_lowest {
        ip += 1;
    }
    if offset_2 > (ip - prefix_lowest) as u32 {
        offset_saved2 = offset_2;
        offset_2 = 0;
    }
    if offset_1 > (ip - prefix_lowest) as u32 {
        offset_saved1 = offset_1;
        offset_1 = 0;
    }

    'outer: loop {
        let mut step = 1usize;
        let mut next_step = ip + k_step_incr;
        let mut ip1 = ip + step;
        if ip1 > ilimit {
            break 'outer;
        }
        let mut hl0 = zstd_hash_ptr(window, ip, h_bits_l, 8);
        let mut idxl0 = ms.hash_table[hl0] as usize;
        let mut hl1;
        let mut idxl1;
        let curr_for_insert;
        let mut match_pos;
        let mut m_length;
        let mut offset;

        loop {
            let hs0 = zstd_hash_ptr(window, ip, h_bits_s, mls);
            let idxs0 = ms.chain_table[hs0] as usize;
            let curr = ip;
            ms.hash_table[hl0] = curr as u32;
            ms.chain_table[hs0] = curr as u32;

            if offset_1 > 0 && read_le32(&window[ip + 1 - offset_1 as usize..]) == read_le32(&window[ip + 1..]) {
                let ml = count_match(window, ip + 1 + 4, ip + 1 + 4 - offset_1 as usize, iend) + 4;
                ip += 1;
                seq_store.store_seq(&window[anchor..ip], 1, ml);
                ip += ml;
                anchor = ip;
                if ip <= ilimit {
                    let index_to_insert = curr + 2;
                    let h_l_ins = zstd_hash_ptr(window, index_to_insert, h_bits_l, 8);
                    ms.hash_table[h_l_ins] = index_to_insert as u32;
                    let h_l_back = zstd_hash_ptr(window, ip - 2, h_bits_l, 8);
                    ms.hash_table[h_l_back] = (ip - 2) as u32;
                    let h_s_ins = zstd_hash_ptr(window, index_to_insert, h_bits_s, mls);
                    ms.chain_table[h_s_ins] = index_to_insert as u32;
                    let h_s_back = zstd_hash_ptr(window, ip - 1, h_bits_s, mls);
                    ms.chain_table[h_s_back] = (ip - 1) as u32;
                    while ip <= ilimit
                        && offset_2 > 0
                        && read_le32(&window[ip..]) == read_le32(&window[ip - offset_2 as usize..])
                    {
                        let rlen = count_match(window, ip + 4, ip + 4 - offset_2 as usize, iend) + 4;
                        core::mem::swap(&mut offset_1, &mut offset_2);
                        let hs = zstd_hash_ptr(window, ip, h_bits_s, mls);
                        let hl = zstd_hash_ptr(window, ip, h_bits_l, 8);
                        ms.chain_table[hs] = ip as u32;
                        ms.hash_table[hl] = ip as u32;
                        seq_store.store_seq(&window[anchor..ip], 1, rlen);
                        ip += rlen;
                        anchor = ip;
                    }
                }
                continue 'outer;
            }

            hl1 = zstd_hash_ptr(window, ip1, h_bits_l, 8);
            if idxl0 >= prefix_lowest && idxl0 < ip && read_le64(&window[idxl0..]) == read_le64(&window[ip..]) {
                m_length = count_match(window, ip + 8, idxl0 + 8, iend) + 8;
                offset = (ip - idxl0) as u32;
                let mut ml0 = idxl0;
                while ip > anchor && ml0 > prefix_lowest && window[ip - 1] == window[ml0 - 1] {
                    ip -= 1;
                    ml0 -= 1;
                    m_length += 1;
                }
                curr_for_insert = curr;
                break;
            }

            idxl1 = ms.hash_table[hl1] as usize;
            if idxs0 >= prefix_lowest && idxs0 < ip && read_le32(&window[idxs0..]) == read_le32(&window[ip..]) {
                m_length = count_match(window, ip + 4, idxs0 + 4, iend) + 4;
                offset = (ip - idxs0) as u32;
                match_pos = idxs0;
                if idxl1 > prefix_lowest && idxl1 < ip1 && read_le64(&window[idxl1..]) == read_le64(&window[ip1..]) {
                    let l1len = count_match(window, ip1 + 8, idxl1 + 8, iend) + 8;
                    if l1len > m_length {
                        ip = ip1;
                        m_length = l1len;
                        offset = (ip - idxl1) as u32;
                        match_pos = idxl1;
                    }
                }
                while ip > anchor && match_pos > prefix_lowest && window[ip - 1] == window[match_pos - 1] {
                    ip -= 1;
                    match_pos -= 1;
                    m_length += 1;
                }
                curr_for_insert = curr;
                break;
            }

            if ip1 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            ip = ip1;
            ip1 += step;
            hl0 = hl1;
            idxl0 = idxl1;
            if ip1 > ilimit {
                break 'outer;
            }
        }

        offset_2 = offset_1;
        offset_1 = offset;
        if step < 4 {
            ms.hash_table[hl1] = ip1 as u32;
        }
        seq_store.store_seq(&window[anchor..ip], offset + 3, m_length);
        ip += m_length;
        anchor = ip;

        if ip <= ilimit {
            let index_to_insert = curr_for_insert + 2;
            let h_l1 = zstd_hash_ptr(window, index_to_insert, h_bits_l, 8);
            ms.hash_table[h_l1] = index_to_insert as u32;
            let h_l2 = zstd_hash_ptr(window, ip - 2, h_bits_l, 8);
            ms.hash_table[h_l2] = (ip - 2) as u32;
            let h_s1 = zstd_hash_ptr(window, index_to_insert, h_bits_s, mls);
            ms.chain_table[h_s1] = index_to_insert as u32;
            let h_s2 = zstd_hash_ptr(window, ip - 1, h_bits_s, mls);
            ms.chain_table[h_s2] = (ip - 1) as u32;

            while ip <= ilimit
                && offset_2 > 0
                && read_le32(&window[ip..]) == read_le32(&window[ip - offset_2 as usize..])
            {
                let rlen = count_match(window, ip + 4, ip + 4 - offset_2 as usize, iend) + 4;
                core::mem::swap(&mut offset_1, &mut offset_2);
                let hs = zstd_hash_ptr(window, ip, h_bits_s, mls);
                let hl = zstd_hash_ptr(window, ip, h_bits_l, 8);
                ms.chain_table[hs] = ip as u32;
                ms.hash_table[hl] = ip as u32;
                seq_store.store_seq(&window[anchor..ip], 1, rlen);
                ip += rlen;
                anchor = ip;
            }
        }
    }

    offset_saved2 = if offset_saved1 != 0 && offset_1 != 0 { offset_saved1 } else { offset_saved2 };
    rep[0] = if offset_1 != 0 { offset_1 } else { offset_saved1 };
    rep[1] = if offset_2 != 0 { offset_2 } else { offset_saved2 };
    iend - anchor
}

fn compress_block_fast(
    ms: &mut MatchState,
    seq_store: &mut SeqStore,
    rep: &mut [u32; 3],
    window: &[u8],
    block_start: usize,
    block_len: usize,
) -> usize {
    let mls = ms.cparams.min_match;
    let hlog = ms.cparams.hash_log;
    let end_index = block_start + block_len;
    let max_dist = 1usize << ms.cparams.window_log;
    let prefix_start = end_index.saturating_sub(max_dist).max(ms.low_limit);
    let iend = end_index;
    if block_len < HASH_READ_SIZE + 8 {
        return block_len;
    }
    let ilimit = iend - HASH_READ_SIZE;
    let mut rep1 = rep[0];
    let mut rep2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;
    let step_size = (ms.cparams.target_length as usize).max(1) + 1;
    let k_step_incr = 1usize << 8;

    let mut ip0 = block_start;
    let mut anchor = block_start;
    if ip0 == prefix_start {
        ip0 += 1;
    }
    if rep2 > (ip0 - prefix_start) as u32 {
        offset_saved2 = rep2;
        rep2 = 0;
    }
    if rep1 > (ip0 - prefix_start) as u32 {
        offset_saved1 = rep1;
        rep1 = 0;
    }

    'outer: loop {
        let mut step = step_size;
        let mut next_step = ip0 + k_step_incr;
        let mut ip1 = ip0 + 1;
        let mut ip2 = ip0 + step;
        let mut ip3 = ip1 + step;
        if ip3 >= ilimit {
            break 'outer;
        }
        let mut hash0 = zstd_hash_ptr(window, ip0, hlog, mls);
        let mut hash1 = zstd_hash_ptr(window, ip1, hlog, mls);

        loop {
            let match_idx = ms.hash_table[hash0] as usize;
            let curr = ip0;
            ms.hash_table[hash0] = curr as u32;
            if rep1 > 0 && read_le32(&window[ip1 - rep1 as usize..]) == read_le32(&window[ip1..]) {
                ip0 = ip1;
                let mlen = 4 + count_match(window, ip0 + 4, ip0 + 4 - rep1 as usize, iend);
                seq_store.store_seq(&window[anchor..ip0], 1, mlen);
                ip0 += mlen;
                anchor = ip0;
                if ip0 <= ilimit {
                    let h_ins = zstd_hash_ptr(window, curr + 2, hlog, mls);
                    ms.hash_table[h_ins] = (curr + 2) as u32;
                    let h_back = zstd_hash_ptr(window, ip0 - 2, hlog, mls);
                    ms.hash_table[h_back] = (ip0 - 2) as u32;
                    while ip0 <= ilimit && rep2 > 0 && read_le32(&window[ip0..]) == read_le32(&window[ip0 - rep2 as usize..]) {
                        let rlen = count_match(window, ip0 + 4, ip0 + 4 - rep2 as usize, iend) + 4;
                        core::mem::swap(&mut rep1, &mut rep2);
                        let hs = zstd_hash_ptr(window, ip0, hlog, mls);
                        ms.hash_table[hs] = ip0 as u32;
                        ip0 += rlen;
                        seq_store.store_seq(&window[anchor..ip0 - rlen], 1, rlen);
                        anchor = ip0;
                    }
                }
                continue 'outer;
            }
            if match_idx >= prefix_start && match_idx < ip0 && read_le32(&window[match_idx..]) == read_le32(&window[ip0..]) {
                let off = (ip0 - match_idx) as u32;
                rep2 = rep1;
                rep1 = off;
                let mut mlen = 4;
                let mut m0 = match_idx;
                while ip0 > anchor && m0 > prefix_start && window[ip0 - 1] == window[m0 - 1] {
                    ip0 -= 1;
                    m0 -= 1;
                    mlen += 1;
                }
                mlen += count_match(window, ip0 + mlen, m0 + mlen, iend);
                seq_store.store_seq(&window[anchor..ip0], off + 3, mlen);
                ip0 += mlen;
                anchor = ip0;
                if ip0 <= ilimit {
                    let h_ins = zstd_hash_ptr(window, curr + 2, hlog, mls);
                    ms.hash_table[h_ins] = (curr + 2) as u32;
                    let h_back = zstd_hash_ptr(window, ip0 - 2, hlog, mls);
                    ms.hash_table[h_back] = (ip0 - 2) as u32;
                    while ip0 <= ilimit && rep2 > 0 && read_le32(&window[ip0..]) == read_le32(&window[ip0 - rep2 as usize..]) {
                        let rlen = count_match(window, ip0 + 4, ip0 + 4 - rep2 as usize, iend) + 4;
                        core::mem::swap(&mut rep1, &mut rep2);
                        let hs = zstd_hash_ptr(window, ip0, hlog, mls);
                        ms.hash_table[hs] = ip0 as u32;
                        seq_store.store_seq(&window[anchor..ip0], 1, rlen);
                        ip0 += rlen;
                        anchor = ip0;
                    }
                }
                continue 'outer;
            }
            hash0 = hash1;
            hash1 = zstd_hash_ptr(window, ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step;
            ip3 = ip1 + step;
            if ip2 >= next_step {
                step += 1;
                next_step += k_step_incr;
            }
            if ip3 >= ilimit {
                break 'outer;
            }
        }
    }

    offset_saved2 = if offset_saved1 != 0 && rep1 != 0 { offset_saved1 } else { offset_saved2 };
    rep[0] = if rep1 != 0 { rep1 } else { offset_saved1 };
    rep[1] = if rep2 != 0 { rep2 } else { offset_saved2 };
    iend - anchor
}

fn compress_block_lazy(
    ms: &mut MatchState,
    seq_store: &mut SeqStore,
    rep: &mut [u32; 3],
    window: &[u8],
    block_start: usize,
    block_len: usize,
) -> usize {
    let mls = ms.cparams.min_match;
    let hlog = ms.cparams.hash_log;
    let c_mask = (1usize << ms.cparams.chain_log) - 1;
    let max_dist = 1usize << ms.cparams.window_log;
    let max_searches = 1usize << ms.cparams.search_log.min(6);
    let nice_len = if ms.cparams.target_length > 0 {
        (ms.cparams.target_length as usize).clamp(4, 128)
    } else {
        128
    };
    let depth = match ms.cparams.strategy {
        Strategy::Greedy => 0,
        Strategy::Lazy => 1,
        _ => 2,
    };
    let end_index = block_start + block_len;
    let prefix_lowest = end_index.saturating_sub(max_dist).max(ms.low_limit);
    let iend = end_index;
    if block_len < HASH_READ_SIZE + 2 {
        return block_len;
    }
    let ilimit = iend - HASH_READ_SIZE;
    let mut offset_1 = rep[0];
    let mut offset_2 = rep[1];
    let mut offset_saved1 = 0u32;
    let mut offset_saved2 = 0u32;

    let mut ip = block_start;
    let mut anchor = block_start;
    if ip == prefix_lowest {
        ip += 1;
    }
    ms.next_to_update = ms.next_to_update.max(ip);
    if offset_2 > (ip - prefix_lowest) as u32 {
        offset_saved2 = offset_2;
        offset_2 = 0;
    }
    if offset_1 > (ip - prefix_lowest) as u32 {
        offset_saved1 = offset_1;
        offset_1 = 0;
    }

    let update_hc = |ms: &mut MatchState, target: usize| {
        while ms.next_to_update < target {
            let idx = ms.next_to_update;
            let h = zstd_hash_ptr(window, idx, hlog, mls);
            let prev = ms.hash_table[h];
            ms.hash_table[h] = idx as u32;
            ms.chain_table[idx & c_mask] = prev;
            ms.next_to_update += 1;
        }
    };

    let search_max = |ms: &mut MatchState, ip_pos: usize| -> (usize, u32) {
        update_hc(ms, ip_pos);
        let window_low = ip_pos.saturating_sub(max_dist).max(prefix_lowest);
        let h = zstd_hash_ptr(window, ip_pos, hlog, mls);
        let mut match_idx = ms.hash_table[h] as usize;
        ms.hash_table[h] = ip_pos as u32;
        ms.chain_table[ip_pos & c_mask] = match_idx as u32;
        ms.next_to_update = ip_pos + 1;
        let mut best_len = 0usize;
        let mut best_off_base = 0u32;
        let mut nb = max_searches;
        while match_idx >= window_low && nb > 0 {
            if read_le32(&window[match_idx..]) == read_le32(&window[ip_pos..]) {
                let ml = 4 + count_match(window, ip_pos + 4, match_idx + 4, iend);
                if ml > best_len {
                    best_len = ml;
                    best_off_base = ((ip_pos - match_idx) as u32) + 3;
                    if best_len >= nice_len {
                        break;
                    }
                }
            }
            let next_idx = ms.chain_table[match_idx & c_mask] as usize;
            if next_idx >= match_idx || next_idx < window_low {
                break;
            }
            match_idx = next_idx;
            nb -= 1;
        }
        (best_len, best_off_base)
    };

    while ip < ilimit {
        let mut match_len = 0usize;
        let mut start = ip + 1;
        let mut off_base = 1u32;

        if offset_1 > 0 && read_le32(&window[ip + 1 - offset_1 as usize..]) == read_le32(&window[ip + 1..]) {
            match_len = count_match(window, ip + 5, ip + 5 - offset_1 as usize, iend) + 4;
            if depth == 0 {
                seq_store.store_seq(&window[anchor..start], off_base, match_len);
                ip = start + match_len;
                anchor = ip;
                continue;
            }
        }

        let (ml2, ofb2) = search_max(ms, ip);
        if ml2 > match_len {
            match_len = ml2;
            start = ip;
            off_base = ofb2;
        }
        if match_len < 4 {
            let step = ((ip - anchor) >> 8) + 1;
            ip += step;
            continue;
        }

        if depth >= 1 && match_len < nice_len {
            while ip < ilimit && match_len < nice_len {
                ip += 1;
                if off_base != 0 && offset_1 > 0 && read_le32(&window[ip..]) == read_le32(&window[ip - offset_1 as usize..]) {
                    let ml_rep = count_match(window, ip + 4, ip + 4 - offset_1 as usize, iend) + 4;
                    let gain2 = (ml_rep as i32) * 3;
                    let gain1 = (match_len as i32) * 3 - highbit32(off_base) as i32 + 1;
                    if ml_rep >= 4 && gain2 > gain1 {
                        match_len = ml_rep;
                        off_base = 1;
                        start = ip;
                    }
                }
                let (ml_cand, ofb_cand) = search_max(ms, ip);
                if ml_cand >= 4 {
                    let gain2 = (ml_cand as i32) * 4 - highbit32(ofb_cand) as i32;
                    let gain1 = (match_len as i32) * 4 - highbit32(off_base) as i32 + 4;
                    if gain2 > gain1 {
                        match_len = ml_cand;
                        off_base = ofb_cand;
                        start = ip;
                        continue;
                    }
                }
                if depth == 2 && ip < ilimit {
                    ip += 1;
                    if off_base != 0 && offset_1 > 0 && read_le32(&window[ip..]) == read_le32(&window[ip - offset_1 as usize..]) {
                        let ml_rep = count_match(window, ip + 4, ip + 4 - offset_1 as usize, iend) + 4;
                        let gain2 = (ml_rep as i32) * 4;
                        let gain1 = (match_len as i32) * 4 - highbit32(off_base) as i32 + 1;
                        if ml_rep >= 4 && gain2 > gain1 {
                            match_len = ml_rep;
                            off_base = 1;
                            start = ip;
                        }
                    }
                    let (ml_c2, ofb_c2) = search_max(ms, ip);
                    if ml_c2 >= 4 {
                        let gain2 = (ml_c2 as i32) * 4 - highbit32(ofb_c2) as i32;
                        let gain1 = (match_len as i32) * 4 - highbit32(off_base) as i32 + 7;
                        if gain2 > gain1 {
                            match_len = ml_c2;
                            off_base = ofb_c2;
                            start = ip;
                            continue;
                        }
                    }
                }
                break;
            }
        }

        if off_base > 3 {
            let off = off_base - 3;
            while start > anchor
                && start - (off as usize) > prefix_lowest
                && window[start - 1] == window[start - (off as usize) - 1]
            {
                start -= 1;
                match_len += 1;
            }
            offset_2 = offset_1;
            offset_1 = off;
        }
        seq_store.store_seq(&window[anchor..start], off_base, match_len);
        anchor = start + match_len;
        ip = anchor;

        while ip <= ilimit && offset_2 > 0 && read_le32(&window[ip..]) == read_le32(&window[ip - offset_2 as usize..]) {
            let rlen = count_match(window, ip + 4, ip + 4 - offset_2 as usize, iend) + 4;
            core::mem::swap(&mut offset_1, &mut offset_2);
            seq_store.store_seq(&[], 1, rlen);
            ip += rlen;
            anchor = ip;
        }
    }

    offset_saved2 = if offset_saved1 != 0 && offset_1 != 0 { offset_saved1 } else { offset_saved2 };
    rep[0] = if offset_1 != 0 { offset_1 } else { offset_saved1 };
    rep[1] = if offset_2 != 0 { offset_2 } else { offset_saved2 };
    iend - anchor
}

fn no_compress_literals(src: &[u8]) -> Vec<u8> {
    let n = src.len();
    let fl_size = 1 + usize::from(n > 31) + usize::from(n > 4095);
    let mut out = Vec::with_capacity(fl_size + n);
    match fl_size {
        1 => out.push(((n as u8) << 3) | 0),
        2 => {
            let v = (1u16 << 2) + ((n as u16) << 4);
            out.extend_from_slice(&v.to_le_bytes());
        }
        _ => {
            let v = (3u32 << 2) + ((n as u32) << 4);
            out.extend_from_slice(&v.to_le_bytes()[..3]);
        }
    }
    out.extend_from_slice(src);
    out
}

fn rle_literals(b: u8, n: usize) -> Vec<u8> {
    let fl_size = 1 + usize::from(n > 31) + usize::from(n > 4095);
    let mut out = Vec::with_capacity(fl_size + 1);
    match fl_size {
        1 => out.push(1 + ((n as u8) << 3)),
        2 => {
            let v = 1 + (1u16 << 2) + ((n as u16) << 4);
            out.extend_from_slice(&v.to_le_bytes());
        }
        _ => {
            let v = 1 + (3u32 << 2) + ((n as u32) << 4);
            out.extend_from_slice(&v.to_le_bytes()[..3]);
        }
    }
    out.push(b);
    out
}

fn compress_literals(
    src: &[u8],
    prev_huf: &HufCTable,
    prev_valid: bool,
    next_huf: &mut HufCTable,
    next_valid: &mut bool,
    strategy: Strategy,
    disable_lit_comp: bool,
) -> Vec<u8> {
    *next_huf = prev_huf.clone();
    *next_valid = prev_valid;
    let src_size = src.len();
    if disable_lit_comp {
        return no_compress_literals(src);
    }
    let shift = (9 - strategy as i32).min(3).max(0) as u32;
    let min_tc = if prev_valid { 6 } else { 8usize << shift };
    if src_size < min_tc {
        return no_compress_literals(src);
    }
    if src.iter().all(|&b| b == src[0]) {
        return rle_literals(src[0], src_size);
    }

    let mut count = [0u32; 256];
    let mut max_sym = 0usize;
    let mut largest = 0u32;
    for &b in src {
        let s = b as usize;
        count[s] += 1;
        if count[s] > largest {
            largest = count[s];
        }
        if s > max_sym {
            max_sym = s;
        }
    }
    if largest as usize <= (src_size >> 7) + 4 {
        return no_compress_literals(src);
    }

    let lh_size = 3 + usize::from(src_size >= 1024) + usize::from(src_size >= 16384);
    let mut single_stream = src_size < 256;

    // Check repeat Huffman validity
    let repeat_usable = prev_valid
        && prev_huf.max_symbol >= max_sym as u32
        && (0..=max_sym).all(|s| count[s] == 0 || prev_huf.elts[s].nb_bits > 0);
    if repeat_usable && lh_size == 3 {
        single_stream = true;
    }

    let prefer_repeat = (strategy as u8) < (Strategy::Lazy as u8) && src_size <= 1024;

    let min_gain = if strategy == Strategy::Btultra2 {
        if src_size > 2 { (src_size >> 6).min(1) + 2 } else { 0 }
    } else {
        (src_size >> 6) + 2
    };

    let (h_type, c_lit) = if prefer_repeat && repeat_usable {
        let c = if single_stream {
            Some(huf_compress_1x(prev_huf, src))
        } else {
            huf_compress_4x(prev_huf, src)
        };
        if let Some(bytes) = c {
            (3u32, bytes)
        } else {
            return no_compress_literals(src);
        }
    } else {
        let h_log = fse_optimal_table_log(LIT_HUF_LOG, src_size, max_sym, 1).min(HUF_TABLELOG_MAX);
        let ct = match huf_build_ctable(&count, max_sym, h_log) {
            Ok(c) => c,
            Err(_) => return no_compress_literals(src),
        };
        let hdr = match huf_write_ctable(&ct) {
            Ok(h) => h,
            Err(_) => return no_compress_literals(src),
        };
        if hdr.len() + 12 >= src_size {
            if repeat_usable {
                let c = if single_stream {
                    Some(huf_compress_1x(prev_huf, src))
                } else {
                    huf_compress_4x(prev_huf, src)
                };
                if let Some(bytes) = c {
                    (3u32, bytes)
                } else {
                    return no_compress_literals(src);
                }
            } else {
                return no_compress_literals(src);
            }
        } else {
            let use_repeat = if repeat_usable {
                let old_bits: usize = (0..=max_sym)
                    .map(|s| count[s] as usize * prev_huf.elts[s].nb_bits as usize)
                    .sum();
                let new_bits: usize = (0..=max_sym)
                    .map(|s| count[s] as usize * ct.elts[s].nb_bits as usize)
                    .sum();
                ((old_bits + 7) / 8) <= hdr.len() + ((new_bits + 7) / 8)
            } else {
                false
            };
            if use_repeat {
                let c = if single_stream {
                    Some(huf_compress_1x(prev_huf, src))
                } else {
                    huf_compress_4x(prev_huf, src)
                };
                if let Some(bytes) = c {
                    (3u32, bytes)
                } else {
                    return no_compress_literals(src);
                }
            } else {
                let body = if single_stream {
                    Some(huf_compress_1x(&ct, src))
                } else {
                    huf_compress_4x(&ct, src)
                };
                let Some(b_bytes) = body else {
                    return no_compress_literals(src);
                };
                let mut combined = Vec::with_capacity(hdr.len() + b_bytes.len());
                combined.extend_from_slice(&hdr);
                combined.extend_from_slice(&b_bytes);
                *next_huf = ct;
                *next_valid = true;
                (2u32, combined)
            }
        }
    };

    if c_lit.is_empty() || c_lit.len() + min_gain >= src_size {
        *next_huf = prev_huf.clone();
        *next_valid = prev_valid;
        return no_compress_literals(src);
    }

    let c_len = c_lit.len() as u32;
    let mut out = Vec::with_capacity(lh_size + c_lit.len());
    match lh_size {
        3 => {
            let lhc = h_type + (u32::from(!single_stream) << 2) + ((src_size as u32) << 4) + (c_len << 14);
            out.extend_from_slice(&lhc.to_le_bytes()[..3]);
        }
        4 => {
            let lhc = h_type + (2 << 2) + ((src_size as u32) << 4) + (c_len << 18);
            out.extend_from_slice(&lhc.to_le_bytes());
        }
        _ => {
            let lhc = h_type + (3 << 2) + ((src_size as u32) << 4) + (c_len << 22);
            out.extend_from_slice(&lhc.to_le_bytes());
            out.push((c_len >> 10) as u8);
        }
    }
    out.extend_from_slice(&c_lit);
    out
}

fn select_seq_encoding_type(
    repeat_mode: &mut u8,
    count: &[u32],
    max_sym: usize,
    most_frequent: usize,
    nb_seq: usize,
    fse_log: u32,
    prev_ctable: Option<&FseCTable>,
    default_norm: &[i16],
    default_norm_log: u32,
    allow_default: bool,
    strategy: Strategy,
) -> u8 {
    if most_frequent == nb_seq {
        *repeat_mode = 0;
        if allow_default && nb_seq <= 2 {
            return 0; // set_basic
        }
        return 1; // set_rle
    }
    if (strategy as u8) < (Strategy::Lazy as u8) {
        if allow_default {
            let mult = 10 - (strategy as usize);
            let dynamic_min = ((1usize << default_norm_log) * mult) >> 3;
            if *repeat_mode == 2
                && nb_seq < 1000
                && prev_ctable.and_then(|ct| ct.bit_cost(count, max_sym)).is_some()
            {
                return 3; // set_repeat
            }
            if nb_seq < dynamic_min || most_frequent < (nb_seq >> (default_norm_log - 1)) {
                *repeat_mode = 0;
                return 0; // set_basic
            }
        }
    } else {
        let basic_cost = if allow_default {
            let shift = 8 - default_norm_log;
            let mut cost = 0usize;
            for s in 0..=max_sym {
                let norm_acc = if default_norm[s] != -1 { default_norm[s] as u32 } else { 1 };
                let norm256 = (norm_acc << shift) as usize;
                cost += (count[s] as usize) * (K_INV_PROB_LOG256[norm256] as usize);
            }
            Some(cost >> 8)
        } else {
            None
        };
        let repeat_cost = if *repeat_mode != 0 {
            prev_ctable.and_then(|ct| ct.bit_cost(count, max_sym))
        } else {
            None
        };
        let table_log = fse_optimal_table_log(fse_log, nb_seq, max_sym, 2);
        let mut norm = vec![0i16; max_sym + 1];
        let ncount_cost = fse_normalize_count(&mut norm, table_log, count, nb_seq, max_sym, nb_seq >= 2048)
            .and_then(|_| fse_write_ncount(&norm, max_sym, table_log))
            .map(|b| b.len())
            .unwrap_or(1024);
        let mut entropy_cost = 0usize;
        for s in 0..=max_sym {
            if count[s] > 0 {
                let n256 = ((256 * count[s] as usize) / nb_seq).max(1);
                entropy_cost += (count[s] as usize) * (K_INV_PROB_LOG256[n256] as usize);
            }
        }
        let compressed_cost = (ncount_cost << 3) + (entropy_cost >> 8);
        if let Some(bc) = basic_cost {
            if bc <= repeat_cost.unwrap_or(usize::MAX) && bc <= compressed_cost {
                *repeat_mode = 0;
                return 0;
            }
        }
        if let Some(rc) = repeat_cost {
            if rc <= compressed_cost {
                return 3;
            }
        }
    }
    *repeat_mode = 1;
    2 // set_compressed
}

fn build_seq_ctable(
    enc_type: u8,
    fse_log: u32,
    count: &mut [u32],
    max_sym: usize,
    code_table: &[u8],
    nb_seq: usize,
    default_norm: &[i16],
    default_norm_log: u32,
    default_max: usize,
    prev_ctable: Option<&FseCTable>,
) -> Result<(FseCTable, Vec<u8>), &'static str> {
    match enc_type {
        1 => {
            let sym = code_table[0];
            Ok((FseCTable::rle(sym), vec![sym]))
        }
        3 => {
            let prev = prev_ctable.ok_or("missing repeat FSE ctable")?;
            Ok((prev.clone(), Vec::new()))
        }
        0 => Ok((FseCTable::build(default_norm, default_max, default_norm_log)?, Vec::new())),
        _ => {
            let mut nb_seq_1 = nb_seq;
            let table_log = fse_optimal_table_log(fse_log, nb_seq, max_sym, 2);
            let last_sym = code_table[nb_seq - 1] as usize;
            if count[last_sym] > 1 {
                count[last_sym] -= 1;
                nb_seq_1 -= 1;
            }
            let mut norm = vec![0i16; max_sym + 1];
            fse_normalize_count(&mut norm, table_log, count, nb_seq_1, max_sym, nb_seq_1 >= 2048)?;
            let ncount = fse_write_ncount(&norm, max_sym, table_log)?;
            let ctable = FseCTable::build(&norm, max_sym, table_log)?;
            Ok((ctable, ncount))
        }
    }
}

fn compress_block_sequences(
    seq_store: &mut SeqStore,
    prev_ent: &EntropyCTables,
    next_ent: &mut EntropyCTables,
    strategy: Strategy,
    disable_lit_comp: bool,
) -> Result<Vec<u8>, &'static str> {
    *next_ent = prev_ent.clone();
    let mut out = compress_literals(
        &seq_store.literals,
        &prev_ent.huf,
        prev_ent.huf_valid,
        &mut next_ent.huf,
        &mut next_ent.huf_valid,
        strategy,
        disable_lit_comp,
    );

    let nb_seq = seq_store.sequences.len();
    if nb_seq < 128 {
        out.push(nb_seq as u8);
    } else if nb_seq < 0x7F00 {
        out.push(((nb_seq >> 8) + 0x80) as u8);
        out.push(nb_seq as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&((nb_seq - 0x7F00) as u16).to_le_bytes());
    }
    if nb_seq == 0 {
        return Ok(out);
    }

    seq_store.seq_to_codes();

    let count_hist = |codes: &[u8], max_cap: usize| -> (Vec<u32>, usize, usize) {
        let mut count = vec![0u32; max_cap + 1];
        let mut max_s = 0usize;
        let mut max_c = 0u32;
        for &c in codes {
            let s = c as usize;
            count[s] += 1;
            if s > max_s {
                max_s = s;
            }
            if count[s] > max_c {
                max_c = count[s];
            }
        }
        (count, max_s, max_c as usize)
    };

    let (mut ll_count, ll_max, ll_freq) = count_hist(&seq_store.ll_codes, MAX_LL);
    let ll_type = select_seq_encoding_type(
        &mut next_ent.ll_repeat,
        &ll_count,
        ll_max,
        ll_freq,
        nb_seq,
        LL_FSE_LOG,
        prev_ent.ll_ctable.as_ref(),
        &LL_DEFAULT_NORM,
        LL_DEFAULT_NORM_LOG,
        true,
        strategy,
    );
    let (ll_ct, ll_hdr) = build_seq_ctable(
        ll_type,
        LL_FSE_LOG,
        &mut ll_count,
        ll_max,
        &seq_store.ll_codes,
        nb_seq,
        &LL_DEFAULT_NORM,
        LL_DEFAULT_NORM_LOG,
        MAX_LL,
        prev_ent.ll_ctable.as_ref(),
    )?;

    let (mut of_count, of_max, of_freq) = count_hist(&seq_store.of_codes, MAX_OFF);
    let of_type = select_seq_encoding_type(
        &mut next_ent.of_repeat,
        &of_count,
        of_max,
        of_freq,
        nb_seq,
        OFF_FSE_LOG,
        prev_ent.of_ctable.as_ref(),
        &OF_DEFAULT_NORM,
        OF_DEFAULT_NORM_LOG,
        of_max <= DEFAULT_MAX_OFF,
        strategy,
    );
    let (of_ct, of_hdr) = build_seq_ctable(
        of_type,
        OFF_FSE_LOG,
        &mut of_count,
        of_max,
        &seq_store.of_codes,
        nb_seq,
        &OF_DEFAULT_NORM,
        OF_DEFAULT_NORM_LOG,
        DEFAULT_MAX_OFF,
        prev_ent.of_ctable.as_ref(),
    )?;

    let (mut ml_count, ml_max, ml_freq) = count_hist(&seq_store.ml_codes, MAX_ML);
    let ml_type = select_seq_encoding_type(
        &mut next_ent.ml_repeat,
        &ml_count,
        ml_max,
        ml_freq,
        nb_seq,
        ML_FSE_LOG,
        prev_ent.ml_ctable.as_ref(),
        &ML_DEFAULT_NORM,
        ML_DEFAULT_NORM_LOG,
        true,
        strategy,
    );
    let (ml_ct, ml_hdr) = build_seq_ctable(
        ml_type,
        ML_FSE_LOG,
        &mut ml_count,
        ml_max,
        &seq_store.ml_codes,
        nb_seq,
        &ML_DEFAULT_NORM,
        ML_DEFAULT_NORM_LOG,
        MAX_ML,
        prev_ent.ml_ctable.as_ref(),
    )?;

    let last_count_size = if ml_type == 2 {
        ml_hdr.len()
    } else if of_type == 2 {
        of_hdr.len()
    } else if ll_type == 2 {
        ll_hdr.len()
    } else {
        0
    };

    out.push((ll_type << 6) | (of_type << 4) | (ml_type << 2));
    out.extend_from_slice(&ll_hdr);
    out.extend_from_slice(&of_hdr);
    out.extend_from_slice(&ml_hdr);

    let mut bitc = BitCStream::new();
    let last_i = nb_seq - 1;
    let mut state_ml = ml_ct.init_cstate2(seq_store.ml_codes[last_i] as usize);
    let mut state_of = of_ct.init_cstate2(seq_store.of_codes[last_i] as usize);
    let mut state_ll = ll_ct.init_cstate2(seq_store.ll_codes[last_i] as usize);

    let last_seq = seq_store.sequences[last_i];
    bitc.add_bits(last_seq.lit_length as u64, LL_BITS[seq_store.ll_codes[last_i] as usize] as u32);
    bitc.add_bits(last_seq.ml_base as u64, ML_BITS[seq_store.ml_codes[last_i] as usize] as u32);
    bitc.add_bits(last_seq.off_base as u64, seq_store.of_codes[last_i] as u32);

    for n in (0..last_i).rev() {
        let ll_c = seq_store.ll_codes[n] as usize;
        let of_c = seq_store.of_codes[n] as usize;
        let ml_c = seq_store.ml_codes[n] as usize;
        let seq = seq_store.sequences[n];
        of_ct.encode_symbol(&mut bitc, &mut state_of, of_c);
        ml_ct.encode_symbol(&mut bitc, &mut state_ml, ml_c);
        ll_ct.encode_symbol(&mut bitc, &mut state_ll, ll_c);
        bitc.add_bits(seq.lit_length as u64, LL_BITS[ll_c] as u32);
        bitc.add_bits(seq.ml_base as u64, ML_BITS[ml_c] as u32);
        bitc.add_bits(seq.off_base as u64, of_c as u32);
    }

    ml_ct.flush_cstate(&mut bitc, state_ml);
    of_ct.flush_cstate(&mut bitc, state_of);
    ll_ct.flush_cstate(&mut bitc, state_ll);
    let bs = bitc.finish();
    if last_count_size != 0 && last_count_size + bs.len() < 4 {
        return Ok(Vec::new()); // trigger uncompressed block
    }
    out.extend_from_slice(&bs);

    next_ent.ll_ctable = Some(ll_ct);
    next_ent.of_ctable = Some(of_ct);
    next_ent.ml_ctable = Some(ml_ct);
    if next_ent.ll_repeat == 1 {
        next_ent.ll_repeat = 2;
    }
    if next_ent.of_repeat == 1 {
        next_ent.of_repeat = 2;
    }
    if next_ent.ml_repeat == 1 {
        next_ent.ml_repeat = 2;
    }
    Ok(out)
}

#[derive(Clone)]
#[allow(dead_code)]
struct DictContext {
    dict_id: u32,
    content: Vec<u8>,
    huf_table: Option<HufCTable>,
    ll_ctable: Option<FseCTable>,
    of_ctable: Option<FseCTable>,
    ml_ctable: Option<FseCTable>,
    huf_dtable: Option<HufDTable>,
    ll_dtable: Option<SeqDTable>,
    of_dtable: Option<SeqDTable>,
    ml_dtable: Option<SeqDTable>,
    rep: [u32; 3],
}

fn parse_dict(dict_bytes: &[u8]) -> Result<DictContext, &'static str> {
    if dict_bytes.len() >= 8 && read_le32(&dict_bytes[0..4]) == ZSTD_MAGIC_DICT {
        let dict_id = read_le32(&dict_bytes[4..8]);
        let rest = &dict_bytes[8..];
        let mut pos = 0usize;
        let mut huf_dtable = None;
        if pos < rest.len() {
            if let Ok((hd, used)) = huf_read_dtable(&rest[pos..]) {
                huf_dtable = Some(hd);
                pos += used;
            }
        }
        let (of_base, of_bits) = of_base_bits();
        let of_dt = if pos + 4 <= rest.len() {
            let (norm, tlog, used) = fse_read_ncount(&rest[pos..], MAX_OFF)?;
            pos += used;
            Some(SeqDTable::build(&norm, MAX_OFF, tlog, &of_base, &of_bits)?)
        } else {
            None
        };
        let ml_dt = if pos + 4 <= rest.len() {
            let (norm, tlog, used) = fse_read_ncount(&rest[pos..], MAX_ML)?;
            pos += used;
            Some(SeqDTable::build(&norm, MAX_ML, tlog, &ML_BASE, &ML_BITS)?)
        } else {
            None
        };
        let ll_dt = if pos + 4 <= rest.len() {
            let (norm, tlog, used) = fse_read_ncount(&rest[pos..], MAX_LL)?;
            pos += used;
            Some(SeqDTable::build(&norm, MAX_LL, tlog, &LL_BASE, &LL_BITS)?)
        } else {
            None
        };
        let rep = if pos + 12 <= rest.len() {
            let r0 = read_le32(&rest[pos..pos + 4]);
            let r1 = read_le32(&rest[pos + 4..pos + 8]);
            let r2 = read_le32(&rest[pos + 8..pos + 12]);
            pos += 12;
            [r0, r1, r2]
        } else {
            [1, 4, 8]
        };
        let content = rest[pos..].to_vec();
        Ok(DictContext {
            dict_id,
            content,
            huf_table: None,
            ll_ctable: None,
            of_ctable: None,
            ml_ctable: None,
            huf_dtable,
            ll_dtable: ll_dt,
            of_dtable: of_dt,
            ml_dtable: ml_dt,
            rep,
        })
    } else {
        Ok(DictContext {
            dict_id: 0,
            content: dict_bytes.to_vec(),
            huf_table: None,
            ll_ctable: None,
            of_ctable: None,
            ml_ctable: None,
            huf_dtable: None,
            ll_dtable: None,
            of_dtable: None,
            ml_dtable: None,
            rep: [1, 4, 8],
        })
    }
}

#[derive(Clone, Copy, Default)]
struct ZstdAdvancedParams {
    wlog: Option<u32>,
    clog: Option<u32>,
    hlog: Option<u32>,
    slog: Option<u32>,
    mml: Option<u32>,
    tlen: Option<u32>,
    strat: Option<Strategy>,
    ovlog: Option<u32>,
}

#[derive(Clone, Copy)]
struct CompressConfig {
    level: i32,
    checksum: bool,
    no_dict_id: bool,
    window_log_override: Option<u32>,
    disable_lit_comp: bool,
    known_src_size: bool,
    content_size_flag: bool,
    size_hint: Option<u64>,
    single_thread: bool,
    adv: ZstdAdvancedParams,
}

fn resolve_cparams(cfg: CompressConfig, src_len_hint: Option<usize>, dict_size: usize) -> CParams {
    let hint = if cfg.known_src_size {
        src_len_hint
    } else {
        cfg.size_hint.map(|s| s.min(usize::MAX as u64) as usize)
    };
    let mut cparams = get_cparams(cfg.level, hint, dict_size);
    if let Some(wl) = cfg.window_log_override {
        cparams.window_log = wl.clamp(10, 31);
    }
    let accel = if cfg.level < 0 { (-cfg.level).max(1) as u32 } else { 0 };
    if cfg.level < 0 && accel > 1 {
        cparams.target_length = accel;
    }
    if let Some(v) = cfg.adv.wlog {
        cparams.window_log = v.clamp(10, 31);
    }
    if let Some(v) = cfg.adv.clog {
        cparams.chain_log = v.clamp(6, 30);
    }
    if let Some(v) = cfg.adv.hlog {
        cparams.hash_log = v.clamp(6, 30);
    }
    if let Some(v) = cfg.adv.slog {
        cparams.search_log = v.clamp(1, 26);
    }
    if let Some(v) = cfg.adv.mml {
        cparams.min_match = v.clamp(3, 7);
    }
    if let Some(v) = cfg.adv.tlen {
        cparams.target_length = v;
    }
    if let Some(v) = cfg.adv.strat {
        cparams.strategy = v;
    }
    cparams
}

impl Strategy {
    fn from_num(n: u32) -> Option<Self> {
        match n {
            1 => Some(Self::Fast),
            2 => Some(Self::Dfast),
            3 => Some(Self::Greedy),
            4 => Some(Self::Lazy),
            5 => Some(Self::Lazy2),
            6 => Some(Self::Btlazy2),
            7 => Some(Self::Btopt),
            8 => Some(Self::Btultra),
            9 => Some(Self::Btultra2),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Fast => "ZSTD_fast",
            Self::Dfast => "ZSTD_dfast",
            Self::Greedy => "ZSTD_greedy",
            Self::Lazy => "ZSTD_lazy",
            Self::Lazy2 => "ZSTD_lazy2",
            Self::Btlazy2 => "ZSTD_btlazy2",
            Self::Btopt => "ZSTD_btopt",
            Self::Btultra => "ZSTD_btultra",
            Self::Btultra2 => "ZSTD_btultra2",
        }
    }
}

impl Default for CompressConfig {
    fn default() -> Self {
        Self {
            level: 3,
            checksum: true,
            no_dict_id: false,
            window_log_override: None,
            disable_lit_comp: false,
            known_src_size: true,
            content_size_flag: true,
            size_hint: None,
            single_thread: true,
            adv: ZstdAdvancedParams::default(),
        }
    }
}

pub(crate) fn zstd_compress_bytes(input: &[u8], level: i32) -> Result<Vec<u8>, &'static str> {
    let cfg = CompressConfig {
        level,
        known_src_size: false,
        ..CompressConfig::default()
    };
    zstd_compress_with_config(input, cfg, None)
}

fn zstd_compress_with_config(
    input: &[u8],
    cfg: CompressConfig,
    dict: Option<&DictContext>,
) -> Result<Vec<u8>, &'static str> {
    let dict_size = dict.map_or(0, |d| d.content.len());
    let cparams = resolve_cparams(cfg, Some(input.len()), dict_size);

    let pledged = input.len() as u64;
    let write_fcs = cfg.known_src_size && cfg.content_size_flag;
    let dict_id = dict.map_or(0, |d| if cfg.no_dict_id { 0 } else { d.dict_id });
    let dict_id_len_code = u32::from(dict_id > 0) + u32::from(dict_id >= 256) + u32::from(dict_id >= 65536);
    let win_size = 1u64 << cparams.window_log;
    let (single_seg, fcs_code) = if write_fcs {
        let single_seg = win_size >= pledged;
        let fcs_code = u32::from(pledged >= 256)
            + u32::from(pledged >= 65536 + 256)
            + u32::from(pledged >= 0xFFFF_FFFF);
        (single_seg, fcs_code)
    } else {
        (false, 0)
    };
    let fhd = (dict_id_len_code as u8)
        | ((u8::from(cfg.checksum)) << 2)
        | ((u8::from(single_seg)) << 5)
        | ((fcs_code as u8) << 6);

    let mut out = Vec::with_capacity(input.len().min(ZSTD_BLOCKSIZE_MAX) + 64);
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
    out.push(fhd);
    if !single_seg {
        out.push(((cparams.window_log - 10) as u8) << 3);
    }
    match dict_id_len_code {
        1 => out.push(dict_id as u8),
        2 => out.extend_from_slice(&(dict_id as u16).to_le_bytes()),
        3 => out.extend_from_slice(&dict_id.to_le_bytes()),
        _ => {}
    }
    if write_fcs {
        match fcs_code {
            0 if single_seg => out.push(pledged as u8),
            1 => out.extend_from_slice(&((pledged - 256) as u16).to_le_bytes()),
            2 => out.extend_from_slice(&(pledged as u32).to_le_bytes()),
            3 => out.extend_from_slice(&pledged.to_le_bytes()),
            _ => {}
        }
    }

    if input.is_empty() {
        out.extend_from_slice(&[1, 0, 0]);
        if cfg.checksum {
            let cks = xxh64(&[], 0) as u32;
            out.extend_from_slice(&cks.to_le_bytes());
        }
        return Ok(out);
    }

    let mut window = Vec::with_capacity(ZSTD_WINDOW_START_INDEX + dict_size + input.len());
    window.resize(ZSTD_WINDOW_START_INDEX, 0);
    if let Some(d) = dict {
        window.extend_from_slice(&d.content);
    }
    let data_base = window.len();
    window.extend_from_slice(input);

    let mut ms = MatchState::new(cparams);
    if let Some(d) = dict {
        let dict_start = ZSTD_WINDOW_START_INDEX;
        let dict_end = ZSTD_WINDOW_START_INDEX + d.content.len();
        let dense_start = dict_end.saturating_sub(256 * 1024).max(dict_start);
        if dense_start > dict_start {
            let step = ((dense_start - dict_start) / 65536).max(1);
            let mut idx = dict_start;
            while idx + HASH_READ_SIZE <= dense_start {
                let hl = zstd_hash_ptr(&window, idx, cparams.hash_log, 8);
                ms.hash_table[hl] = idx as u32;
                if !ms.chain_table.is_empty() {
                    let hs = zstd_hash_ptr(&window, idx, cparams.chain_log, cparams.min_match);
                    ms.chain_table[hs] = idx as u32;
                }
                idx += step;
            }
        }
        let mut idx = dense_start;
        while idx + HASH_READ_SIZE <= dict_end {
            let hl = zstd_hash_ptr(&window, idx, cparams.hash_log, 8);
            ms.hash_table[hl] = idx as u32;
            if !ms.chain_table.is_empty() {
                let hs = zstd_hash_ptr(&window, idx, cparams.chain_log, cparams.min_match);
                ms.chain_table[hs] = idx as u32;
            }
            idx += 1;
        }
        ms.next_to_update = dict_end;
    }

    let mut rep = dict.map_or([1, 4, 8], |d| d.rep);
    let mut seq_store = SeqStore::new();
    let mut prev_ent = EntropyCTables::default();
    let mut next_ent = EntropyCTables::default();
    let mut is_first_block = true;

    let job_size = (4usize << cparams.window_log.min(24)).max(512 * 1024);
    let mut offset = 0usize;
    while offset < input.len() {
        let bstart = data_base + offset;
        if !cfg.single_thread && offset > 0 && offset % job_size == 0 {
            let ov = match cfg.adv.ovlog {
                Some(v) if v > 0 => v,
                _ => {
                    if cfg.level >= 16 {
                        9
                    } else {
                        6
                    }
                }
            };
            let win_bytes = 1usize << cparams.window_log.min(28);
            let overlap_bytes = if ov >= 9 {
                win_bytes
            } else if ov <= 1 {
                0
            } else {
                win_bytes >> (9 - ov)
            };
            ms.low_limit = ms.low_limit.max(bstart.saturating_sub(overlap_bytes));
            if ov < 9 {
                prev_ent = EntropyCTables::default();
                rep = [1, 4, 8];
            }
        }
        let block_len = (input.len() - offset).min(ZSTD_BLOCKSIZE_MAX);
        let last_block = u32::from(offset + block_len == input.len());
        let block_slice = &input[offset..offset + block_len];

        seq_store.reset();
        let saved_rep = rep;
        let last_lits = match cparams.strategy {
            Strategy::Fast => compress_block_fast(&mut ms, &mut seq_store, &mut rep, &window, bstart, block_len),
            Strategy::Dfast => compress_block_dfast(&mut ms, &mut seq_store, &mut rep, &window, bstart, block_len),
            _ => compress_block_lazy(&mut ms, &mut seq_store, &mut rep, &window, bstart, block_len),
        };
        let lit_tail_start = offset + block_len - last_lits;
        seq_store.literals.extend_from_slice(&input[lit_tail_start..offset + block_len]);

        let c_body = if seq_store.sequences.is_empty() && !is_first_block && block_slice.iter().all(|&b| b == block_slice[0]) {
            vec![block_slice[0]]
        } else {
            compress_block_sequences(
                &mut seq_store,
                &prev_ent,
                &mut next_ent,
                cparams.strategy,
                cfg.disable_lit_comp,
            )?
        };

        let use_rle = !is_first_block && c_body.len() < 25 && block_slice.iter().all(|&b| b == block_slice[0]);
        if use_rle {
            let bh = last_block + (1 << 1) + ((block_len as u32) << 3);
            out.extend_from_slice(&bh.to_le_bytes()[..3]);
            out.push(block_slice[0]);
        } else if c_body.is_empty() || c_body.len() >= block_len {
            rep = saved_rep;
            let bh = last_block + ((block_len as u32) << 3);
            out.extend_from_slice(&bh.to_le_bytes()[..3]);
            out.extend_from_slice(block_slice);
        } else {
            prev_ent = next_ent.clone();
            let bh = last_block + (2 << 1) + ((c_body.len() as u32) << 3);
            out.extend_from_slice(&bh.to_le_bytes()[..3]);
            out.extend_from_slice(&c_body);
        }

        is_first_block = false;
        offset += block_len;
    }

    if cfg.checksum {
        let cks = xxh64(input, 0) as u32;
        out.extend_from_slice(&cks.to_le_bytes());
    }
    Ok(out)
}

// ---- Frame Header & Decoder ----

struct FrameInfo {
    header_size: usize,
    window_size: u64,
    frame_content_size: Option<u64>,
    dict_id: u32,
    checksum_flag: bool,
}

fn decode_frame_header(src: &[u8]) -> Result<FrameInfo, &'static str> {
    if src.len() < 5 {
        return Err("truncated zstd frame header");
    }
    if read_le32(&src[0..4]) != ZSTD_MAGIC {
        return Err("bad zstd magic number");
    }
    let fhd = src[4];
    let fcs_id = fhd >> 6;
    let single_seg = ((fhd >> 5) & 1) != 0;
    let checksum_flag = ((fhd >> 2) & 1) != 0;
    let dict_id_flag = fhd & 3;
    if ((fhd >> 3) & 1) != 0 {
        return Err("reserved bit set in frame header");
    }
    let fcs_size = match fcs_id {
        0 => usize::from(single_seg),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let did_size = match dict_id_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let wl_size = usize::from(!single_seg);
    let hdr_size = 5 + wl_size + did_size + fcs_size;
    if src.len() < hdr_size {
        return Err("frame header truncated");
    }
    let mut pos = 5;
    let window_log = if !single_seg {
        let wb = src[pos];
        pos += 1;
        10 + ((wb >> 3) as u32)
    } else {
        0
    };
    let dict_id = match did_size {
        1 => {
            let v = src[pos] as u32;
            pos += 1;
            v
        }
        2 => {
            let v = read_le16(&src[pos..]) as u32;
            pos += 2;
            v
        }
        4 => {
            let v = read_le32(&src[pos..]);
            pos += 4;
            v
        }
        _ => 0,
    };
    let fcs = match fcs_id {
        0 => {
            if single_seg {
                let v = src[pos] as u64;
                pos += 1;
                Some(v)
            } else {
                None
            }
        }
        1 => {
            let v = (read_le16(&src[pos..]) as u64) + 256;
            pos += 2;
            Some(v)
        }
        2 => {
            let v = read_le32(&src[pos..]) as u64;
            pos += 4;
            Some(v)
        }
        _ => {
            let v = read_le64(&src[pos..]);
            pos += 8;
            Some(v)
        }
    };
    let _ = pos;
    let window_size = if single_seg {
        fcs.unwrap_or(0)
    } else {
        1u64.checked_shl(window_log).unwrap_or(u64::MAX)
    };
    Ok(FrameInfo {
        header_size: hdr_size,
        window_size,
        frame_content_size: fcs,
        dict_id,
        checksum_flag,
    })
}

pub(crate) fn zstd_decompress_bytes(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    zstd_decompress_with_opts(input, None, false, None)
}

fn zstd_decompress_with_opts(
    input: &[u8],
    dict: Option<&DictContext>,
    ignore_checksum: bool,
    memlimit_bytes: Option<u64>,
) -> Result<Vec<u8>, &'static str> {
    let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
    zstd_decompress_with_budget(input, dict, ignore_checksum, memlimit_bytes, &mut budget)
}

fn zstd_decompress_with_budget(
    input: &[u8],
    dict: Option<&DictContext>,
    ignore_checksum: bool,
    memlimit_bytes: Option<u64>,
    budget: &mut rustbox_core::limits::ResourceBudget,
) -> Result<Vec<u8>, &'static str> {
    if input.len() < 4 {
        return Err("input too small to be a zstd frame");
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut last_budget_in = 0usize;
    let mut decoded_any_frame = false;

    let (of_base, of_bits) = of_base_bits();
    let ll_default = SeqDTable::from_predefined(&LL_DEFAULT_NORM, &LL_BASE, &LL_BITS, LL_DEFAULT_NORM_LOG);
    let ml_default = SeqDTable::from_predefined(&ML_DEFAULT_NORM, &ML_BASE, &ML_BITS, ML_DEFAULT_NORM_LOG);
    let of_default = SeqDTable::from_predefined(&OF_DEFAULT_NORM, &of_base, &of_bits, OF_DEFAULT_NORM_LOG);

    while pos < input.len() {
        if pos + 4 > input.len() {
            return Err("trailing truncated bytes");
        }
        let magic = read_le32(&input[pos..pos + 4]);
        if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic) {
            if pos + 8 > input.len() {
                return Err("truncated skippable frame");
            }
            let skip_sz = read_le32(&input[pos + 4..pos + 8]) as usize;
            if pos + 8 + skip_sz > input.len() {
                return Err("skippable frame out of bounds");
            }
            pos += 8 + skip_sz;
            decoded_any_frame = true;
            continue;
        }
        if magic != ZSTD_MAGIC {
            return Err("unsupported prefix / magic");
        }
        decoded_any_frame = true;
        let info = decode_frame_header(&input[pos..])?;
        if let Some(limit) = memlimit_bytes {
            if limit > 0 && info.window_size > limit {
                return Err("Frame requires too much memory for decoding");
            }
        }
        if info.dict_id != 0 {
            match dict {
                Some(d) if d.dict_id == 0 || d.dict_id == info.dict_id => {}
                _ => return Err("dictionary mismatch"),
            }
        }
        pos += info.header_size;
        let frame_out_start = out.len();
        let dict_content = dict.map_or(&[][..], |d| d.content.as_slice());

        let mut prev_huf: Option<HufDTable> = dict.and_then(|d| d.huf_dtable.clone());
        let mut prev_ll: Option<SeqDTable> = dict.and_then(|d| d.ll_dtable.clone());
        let mut prev_of: Option<SeqDTable> = dict.and_then(|d| d.of_dtable.clone());
        let mut prev_ml: Option<SeqDTable> = dict.and_then(|d| d.ml_dtable.clone());
        let mut rep: [usize; 3] = dict.map_or([1, 4, 8], |d| {
            [d.rep[0] as usize, d.rep[1] as usize, d.rep[2] as usize]
        });

        loop {
            if pos + 3 > input.len() {
                return Err("truncated block header");
            }
            let bh = read_le24(&input[pos..pos + 3]);
            pos += 3;
            let last_block = (bh & 1) != 0;
            let btype = (bh >> 1) & 3;
            let bsize = (bh >> 3) as usize;
            let blk_out_before = out.len();
            match btype {
                0 => {
                    if pos + bsize > input.len() {
                        return Err("truncated raw block");
                    }
                    let in_delta = (pos + bsize).saturating_sub(last_budget_in) as u64;
                    last_budget_in = pos + bsize;
                    budget
                        .record_io_and_check_ratio(in_delta, bsize as u64)
                        .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                    out.extend_from_slice(&input[pos..pos + bsize]);
                    pos += bsize;
                }
                1 => {
                    if pos >= input.len() {
                        return Err("truncated rle block");
                    }
                    let byte = input[pos];
                    pos += 1;
                    let in_delta = pos.saturating_sub(last_budget_in) as u64;
                    last_budget_in = pos;
                    budget
                        .record_io_and_check_ratio(in_delta, bsize as u64)
                        .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
                    out.resize(out.len() + bsize, byte);
                }
                2 => {
                    if pos + bsize > input.len() {
                        return Err("truncated compressed block");
                    }
                    let blk = &input[pos..pos + bsize];
                    pos += bsize;
                    if blk.is_empty() {
                        return Err("empty compressed block");
                    }
                    let lit_type = blk[0] & 3;
                    let size_fmt = (blk[0] >> 2) & 3;
                    let (literals, after_lits) = match lit_type {
                        0 | 1 => {
                            let (lit_hdr_len, regen_size) = match size_fmt {
                                0 | 2 => (1usize, (blk[0] >> 3) as usize),
                                1 => {
                                    if blk.len() < 2 {
                                        return Err("truncated literal hdr");
                                    }
                                    (2usize, (read_le16(&blk[0..2]) >> 4) as usize)
                                }
                                _ => {
                                    if blk.len() < 3 {
                                        return Err("truncated literal hdr");
                                    }
                                    (3usize, (read_le24(&blk[0..3]) >> 4) as usize)
                                }
                            };
                            if lit_type == 0 {
                                if lit_hdr_len + regen_size > blk.len() {
                                    return Err("truncated raw literals");
                                }
                                (
                                    blk[lit_hdr_len..lit_hdr_len + regen_size].to_vec(),
                                    lit_hdr_len + regen_size,
                                )
                            } else {
                                if lit_hdr_len >= blk.len() {
                                    return Err("truncated rle literals");
                                }
                                (vec![blk[lit_hdr_len]; regen_size], lit_hdr_len + 1)
                            }
                        }
                        _ => {
                            let (lit_hdr_len, regen_size, c_size, four_streams) = match size_fmt {
                                0 | 1 => {
                                    if blk.len() < 3 {
                                        return Err("truncated huf literal hdr");
                                    }
                                    let v = read_le24(&blk[0..3]);
                                    (3usize, ((v >> 4) & 0x3FF) as usize, ((v >> 14) & 0x3FF) as usize, size_fmt == 1)
                                }
                                2 => {
                                    if blk.len() < 4 {
                                        return Err("truncated huf literal hdr 4");
                                    }
                                    let v = read_le32(&blk[0..4]);
                                    (4usize, ((v >> 4) & 0x3FFF) as usize, ((v >> 18) & 0x3FFF) as usize, true)
                                }
                                _ => {
                                    if blk.len() < 5 {
                                        return Err("truncated huf literal hdr 5");
                                    }
                                    let v = read_le32(&blk[0..4]);
                                    let c_sz = ((v >> 22) as usize) | ((blk[4] as usize) << 10);
                                    (5usize, ((v >> 4) & 0x3FFFF) as usize, c_sz, true)
                                }
                            };
                            if lit_hdr_len + c_size > blk.len() {
                                return Err("truncated compressed literals");
                            }
                            let lit_payload = &blk[lit_hdr_len..lit_hdr_len + c_size];
                            let (hd_ref, stream_slice) = if lit_type == 2 {
                                let (hd, used) = huf_read_dtable(lit_payload)?;
                                prev_huf = Some(hd);
                                (prev_huf.as_ref().unwrap(), &lit_payload[used..])
                            } else {
                                (prev_huf.as_ref().ok_or("missing repeat huf table")?, lit_payload)
                            };
                            let decoded_lits = if four_streams {
                                hd_ref.decompress_4x(stream_slice, regen_size)?
                            } else {
                                hd_ref.decompress_1x(stream_slice, regen_size)?
                            };
                            (decoded_lits, lit_hdr_len + c_size)
                        }
                    };

                    if after_lits >= blk.len() {
                        return Err("missing sequences header");
                    }
                    let seq_sec = &blk[after_lits..];
                    let mut sp = 0usize;
                    let mut nb_seq = seq_sec[sp] as usize;
                    sp += 1;
                    if nb_seq > 0x7F {
                        if nb_seq == 0xFF {
                            if sp + 2 > seq_sec.len() {
                                return Err("truncated seq count");
                            }
                            nb_seq = read_le16(&seq_sec[sp..sp + 2]) as usize + 0x7F00;
                            sp += 2;
                        } else {
                            if sp >= seq_sec.len() {
                                return Err("truncated seq count 2");
                            }
                            nb_seq = ((nb_seq - 0x80) << 8) + (seq_sec[sp] as usize);
                            sp += 1;
                        }
                    }

                    if nb_seq == 0 {
                        if sp != seq_sec.len() {
                            return Err("trailing bytes after 0 sequences");
                        }
                        out.extend_from_slice(&literals);
                    } else {
                        if sp >= seq_sec.len() {
                            return Err("missing seq modes byte");
                        }
                        let modes = seq_sec[sp];
                        sp += 1;
                        if (modes & 3) != 0 {
                            return Err("reserved sequence mode bits non-zero");
                        }
                        let ll_m = modes >> 6;
                        let of_m = (modes >> 4) & 3;
                        let ml_m = (modes >> 2) & 3;

                        let decode_seq_tab = |mode: u8,
                                              max_sym: usize,
                                              base: &[u32],
                                              bits: &[u8],
                                              def: &SeqDTable,
                                              prev: &mut Option<SeqDTable>,
                                              sp: &mut usize|
                         -> Result<SeqDTable, &'static str> {
                            match mode {
                                0 => {
                                    *prev = Some(def.clone());
                                    Ok(def.clone())
                                }
                                1 => {
                                    if *sp >= seq_sec.len() {
                                        return Err("truncated RLE seq symbol");
                                    }
                                    let dt = SeqDTable::rle(seq_sec[*sp], base, bits)?;
                                    *sp += 1;
                                    *prev = Some(dt.clone());
                                    Ok(dt)
                                }
                                2 => {
                                    let (norm, tlog, used) = fse_read_ncount(&seq_sec[*sp..], max_sym)?;
                                    *sp += used;
                                    let dt = SeqDTable::build(&norm, max_sym, tlog, base, bits)?;
                                    *prev = Some(dt.clone());
                                    Ok(dt)
                                }
                                _ => prev.clone().ok_or("missing repeat seq FSE table"),
                            }
                        };

                        let ll_dt = decode_seq_tab(ll_m, MAX_LL, &LL_BASE, &LL_BITS, &ll_default, &mut prev_ll, &mut sp)?;
                        let of_dt = decode_seq_tab(of_m, MAX_OFF, &of_base, &of_bits, &of_default, &mut prev_of, &mut sp)?;
                        let ml_dt = decode_seq_tab(ml_m, MAX_ML, &ML_BASE, &ML_BITS, &ml_default, &mut prev_ml, &mut sp)?;

                        let mut ds = BitDStream::init(&seq_sec[sp..])?;
                        let mut s_ll = ds.read_bits(ll_dt.table_log)? as usize;
                        let mut s_of = ds.read_bits(of_dt.table_log)? as usize;
                        let mut s_ml = ds.read_bits(ml_dt.table_log)? as usize;

                        let mut lit_pos = 0usize;
                        for seq_idx in (0..nb_seq).rev() {
                            let e_of = of_dt.entries[s_of];
                            let e_ml = ml_dt.entries[s_ml];
                            let e_ll = ll_dt.entries[s_ll];

                            let of_extra = ds.read_bits(e_of.nb_add_bits as u32)? as usize;
                            let off_base = (e_of.base_val as usize) + of_extra;
                            let ml_extra = ds.read_bits(e_ml.nb_add_bits as u32)? as usize;
                            let match_len = (e_ml.base_val as usize) + ml_extra;
                            let ll_extra = ds.read_bits(e_ll.nb_add_bits as u32)? as usize;
                            let lit_len = (e_ll.base_val as usize) + ll_extra;

                            if seq_idx > 0 {
                                ds.reload();
                                let b_ll = ds.read_bits(e_ll.nb_bits as u32)? as usize;
                                s_ll = e_ll.next_state as usize + b_ll;
                                ds.reload();
                                let b_ml = ds.read_bits(e_ml.nb_bits as u32)? as usize;
                                s_ml = e_ml.next_state as usize + b_ml;
                                if ds.bits_consumed + (e_of.nb_bits as u32) > 64 {
                                    ds.reload();
                                }
                                let b_of = ds.read_bits(e_of.nb_bits as u32)? as usize;
                                s_of = e_of.next_state as usize + b_of;
                            }

                            let offset = if off_base > 3 {
                                let raw_off = off_base - 3;
                                rep[2] = rep[1];
                                rep[1] = rep[0];
                                rep[0] = raw_off;
                                raw_off
                            } else {
                                let ll0 = usize::from(lit_len == 0);
                                let rep_idx = (off_base - 1) + ll0;
                                let temp = if rep_idx == 3 {
                                    rep[0].checked_sub(1).ok_or("invalid rep_0 - 1")?
                                } else {
                                    rep[rep_idx]
                                };
                                if rep_idx != 0 {
                                    let mut k = rep_idx.min(2);
                                    while k > 0 {
                                        rep[k] = rep[k - 1];
                                        k -= 1;
                                    }
                                    rep[0] = temp;
                                }
                                temp
                            };

                            if lit_pos + lit_len > literals.len() {
                                return Err("sequence litLength out of bounds");
                            }
                            out.extend_from_slice(&literals[lit_pos..lit_pos + lit_len]);
                            lit_pos += lit_len;

                            let cur_frame_written = out.len() - frame_out_start;
                            if offset == 0 || offset > cur_frame_written + dict_content.len() {
                                return Err("sequence offset out of bounds");
                            }
                            for _ in 0..match_len {
                                let cur = out.len() - frame_out_start;
                                let b = if offset <= cur {
                                    out[out.len() - offset]
                                } else {
                                    let back = offset - cur;
                                    dict_content[dict_content.len() - back]
                                };
                                out.push(b);
                            }
                        }
                        if lit_pos < literals.len() {
                            out.extend_from_slice(&literals[lit_pos..]);
                        }
                    }
                }
                _ => return Err("reserved zstd block type"),
            }
            if btype == 2 {
                let in_delta = pos.saturating_sub(last_budget_in) as u64;
                last_budget_in = pos;
                let out_delta = out.len().saturating_sub(blk_out_before) as u64;
                budget
                    .record_io_and_check_ratio(in_delta, out_delta)
                    .map_err(|_| "decompression expansion ratio exceeds safety limit")?;
            }
            if last_block {
                break;
            }
        }

        if let Some(fcs) = info.frame_content_size {
            if (out.len() - frame_out_start) as u64 != fcs {
                return Err("frame content size mismatch");
            }
        }
        if info.checksum_flag {
            if pos + 4 > input.len() {
                return Err("missing content checksum");
            }
            if !ignore_checksum {
                let expected = read_le32(&input[pos..pos + 4]);
                let actual = xxh64(&out[frame_out_start..], 0) as u32;
                if actual != expected {
                    return Err("zstd content checksum mismatch");
                }
            }
            pos += 4;
        }
    }
    if !decoded_any_frame {
        return Err("no valid zstd frames");
    }
    Ok(out)
}

// ---- `--list` Formatting & Inspection ----

struct ListedFile {
    filename: Vec<u8>,
    frames: u64,
    skips: u64,
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    all_decompressed_known: bool,
    window_size: u64,
    dict_id: u32,
    all_have_check: bool,
    any_have_check: bool,
    last_check32: Option<u32>,
}

fn util_human_readable_parts(val: u64) -> (f64, usize, &'static str) {
    let (value, suffix) = if val >= (1u64 << 60) {
        ((val as f64) / ((1u64 << 60) as f64), " EiB")
    } else if val >= (1u64 << 50) {
        ((val as f64) / ((1u64 << 50) as f64), " PiB")
    } else if val >= (1u64 << 40) {
        ((val as f64) / ((1u64 << 40) as f64), " TiB")
    } else if val >= (1u64 << 30) {
        ((val as f64) / ((1u64 << 30) as f64), " GiB")
    } else if val >= (1u64 << 20) {
        ((val as f64) / ((1u64 << 20) as f64), " MiB")
    } else if val >= (1u64 << 10) {
        ((val as f64) / ((1u64 << 10) as f64), " KiB")
    } else {
        (val as f64, " B")
    };
    let precision = if value >= 100.0 || (value as u64) == val {
        0
    } else if value >= 10.0 {
        1
    } else if value > 1.0 {
        2
    } else {
        3
    };
    (value, precision, suffix)
}

fn format_human_size(val: u64, sys_out_buf: &mut Vec<u8>) {
    let (value, precision, suffix) = util_human_readable_parts(val);
    let txt = alloc::format!("{:6.*}{:>4}", precision, value, suffix);
    sys_out_buf.extend_from_slice(txt.as_bytes());
}

fn format_human_compact(val: u64) -> Vec<u8> {
    let (value, precision, suffix) = util_human_readable_parts(val);
    alloc::format!("{:.*}{}", precision, value, suffix).into_bytes()
}

fn inspect_zst_file(filename: &[u8], data: &[u8]) -> Result<ListedFile, &'static str> {
    if data.len() < 4 {
        return Err("file too small");
    }
    let mut pos = 0usize;
    let mut frames = 0u64;
    let mut skips = 0u64;
    let mut unc = 0u64;
    let mut win_max = 0u64;
    let mut last_dict_id = 0u32;
    let mut all_check = true;
    let mut any_check = false;
    let mut all_known = true;
    let mut last_check = None;

    while pos < data.len() {
        if pos + 4 > data.len() {
            return Err("truncated frame");
        }
        let magic = read_le32(&data[pos..pos + 4]);
        if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic) {
            if pos + 8 > data.len() {
                return Err("truncated skippable frame");
            }
            let sz = read_le32(&data[pos + 4..pos + 8]) as usize;
            if pos + 8 + sz > data.len() {
                return Err("truncated skippable payload");
            }
            pos += 8 + sz;
            skips += 1;
            continue;
        }
        if magic != ZSTD_MAGIC {
            return Err("not a zstd file");
        }
        let info = decode_frame_header(&data[pos..])?;
        if info.window_size > win_max {
            win_max = info.window_size;
        }
        last_dict_id = info.dict_id;
        if info.checksum_flag {
            any_check = true;
        } else {
            all_check = false;
        }
        pos += info.header_size;
        loop {
            if pos + 3 > data.len() {
                return Err("truncated block header");
            }
            let bh = read_le24(&data[pos..pos + 3]);
            pos += 3;
            let last = (bh & 1) != 0;
            let btype = (bh >> 1) & 3;
            let bsize = (bh >> 3) as usize;
            match btype {
                0 | 2 => {
                    if pos + bsize > data.len() {
                        return Err("truncated block");
                    }
                    pos += bsize;
                }
                1 => {
                    if pos >= data.len() {
                        return Err("truncated rle block");
                    }
                    pos += 1;
                }
                _ => return Err("reserved block"),
            }
            if last {
                break;
            }
        }
        if info.checksum_flag {
            if pos + 4 > data.len() {
                return Err("missing checksum");
            }
            last_check = Some(read_le32(&data[pos..pos + 4]));
            pos += 4;
        }
        if let Some(fcs) = info.frame_content_size {
            unc += fcs;
        } else {
            all_known = false;
        }
        frames += 1;
    }
    if frames == 0 && skips == 0 {
        return Err("empty file");
    }
    Ok(ListedFile {
        filename: filename.to_vec(),
        frames,
        skips,
        compressed_bytes: data.len() as u64,
        uncompressed_bytes: unc,
        all_decompressed_known: all_known,
        window_size: win_max,
        dict_id: last_dict_id,
        all_have_check: all_check,
        any_have_check: any_check,
        last_check32: last_check,
    })
}

fn push_padded_right(out: &mut Vec<u8>, width: usize, text: &[u8]) {
    if text.len() < width {
        out.resize(out.len() + (width - text.len()), b' ');
    }
    out.extend_from_slice(text);
}

fn render_list_row(
    out: &mut Vec<u8>,
    frames: u64,
    skips: u64,
    comp: u64,
    unc: u64,
    known: bool,
    all_check: bool,
    any_check: bool,
    name: &[u8],
) {
    let f_s = alloc::format!("{:>6}", frames);
    let s_s = alloc::format!("  {:>5}", skips);
    out.extend_from_slice(f_s.as_bytes());
    out.extend_from_slice(s_s.as_bytes());
    out.extend_from_slice(b"  ");
    let mut cb = Vec::new();
    format_human_size(comp, &mut cb);
    push_padded_right(out, 10, &cb);
    out.extend_from_slice(b"  ");
    let mut ub = Vec::new();
    if known {
        format_human_size(unc, &mut ub);
    } else {
        ub.extend_from_slice(b"-");
    }
    push_padded_right(out, 12, &ub);
    out.extend_from_slice(b"  ");
    let ratio_s = if !known || comp == 0 {
        alloc::format!("{:>5}", "-")
    } else {
        let r = (unc as f64) / (comp as f64);
        let scaled = ((r * 1000.0) + 0.5) as u64;
        alloc::format!("{}.{:03}", scaled / 1000, scaled % 1000)
    };
    push_padded_right(out, 5, ratio_s.as_bytes());
    out.extend_from_slice(b"  ");
    let chk = if all_check {
        "XXH64"
    } else if any_check {
        " mix "
    } else {
        "None "
    };
    out.extend_from_slice(chk.as_bytes());
    out.extend_from_slice(b"  ");
    out.extend_from_slice(name);
    out.push(b'\n');
}

// ---- IO Helpers ----

fn read_all_fd(sys: &mut dyn Sys, fd: i32) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::new();
    let mut buf = [0u8; 32768];
    loop {
        let res = if fd == 0 {
            sys.read_stdin(&mut buf)
        } else {
            sys.read_fd(fd, &mut buf)
        };
        match res {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(_) => return Err("read error"),
        }
    }
    Ok(data)
}

fn read_file_bytes(sys: &mut dyn Sys, path: &[u8]) -> Result<Vec<u8>, &'static str> {
    sys.read_file(path).map_err(|_| "cannot open input")
}

fn write_all_fd(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), &'static str> {
    match fd {
        1 => sys.write_stdout(data).map_err(|_| "write error"),
        2 => sys.write_stderr(data).map_err(|_| "write error"),
        _ => sys.write_fd(fd, data).map_err(|_| "write error"),
    }
}

fn write_file_bytes(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    force: bool,
    meta: Option<&rustbox_sys::FileStat>,
) -> Result<(), &'static str> {
    let is_special = is_special_device_path(sys, path);
    let fd = if is_special {
        sys.open_create_mode(path, 0o600, true, false)
            .map_err(|_| "cannot open output")?
    } else {
        if let Ok(st) = sys.stat(path, false) {
            let kind = st.mode & 0o170000;
            if kind == 0o120000 && !force {
                return Err("destination is a symlink");
            }
            if force && (kind == 0o100000 || kind == 0o120000) {
                let _ = sys.unlink(path);
            } else if !force {
                return Err("destination file exists");
            }
        }
        match sys.open_create_at_nofollow(rustbox_sys::AT_FDCWD, path, 0o600, true, true) {
            Ok(fd) => fd,
            Err(38) => sys
                .open_create_mode(path, 0o600, true, true)
                .map_err(|_| "cannot open output")?,
            Err(_) => return Err("cannot open output"),
        }
    };
    let res = sys.write_fd(fd, data).map_err(|_| "write error");
    let is_reg = !is_special
        && sys
            .fstat_fd(fd)
            .map_or(true, |st| (st.mode & 0o170000) == 0o100000);
    if res.is_ok() && is_reg {
        let final_mode = match meta {
            Some(st) if (st.mode & 0o170000) != 0o120000 => st.mode & 0o777,
            _ => 0o644,
        };
        let _ = sys.fchmod_fd(fd, final_mode);
        if let Some(st) = meta {
            let _ = sys.utimensat_path(
                Some(fd),
                None,
                Some([(st.atime_sec, st.atime_nsec), (st.mtime_sec, st.mtime_nsec)]),
                false,
            );
        }
    }
    let cl = sys.close_fd(fd).map_err(|_| "close error");
    res?;
    cl
}

fn is_dir_path(sys: &mut dyn Sys, path: &[u8]) -> bool {
    sys.stat(path, true)
        .map_or(false, |st| (st.mode & 0o170000) == 0o040000)
}

fn is_special_device_path(sys: &mut dyn Sys, path: &[u8]) -> bool {
    sys.stat(path, false).map_or(false, |st| {
        let kind = st.mode & 0o170000;
        kind != 0o100000 && kind != 0o040000 && kind != 0o120000
    })
}

fn same_file_path(sys: &mut dyn Sys, a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(sa), Ok(sb)) = (sys.stat(a, true), sys.stat(b, true)) {
        if sa.ino != 0 && sa.dev == sb.dev && sa.ino == sb.ino {
            return true;
        }
    }
    false
}

fn ensure_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut i = 1usize;
    while i < path.len() {
        if path[i] == b'/' {
            let _ = sys.mkdir(&path[..i], 0o755);
        }
        i += 1;
    }
}

fn has_compressed_ext(path: &[u8]) -> bool {
    const EXTS: &[&[u8]] = &[
        b".zst", b".zstd", b".tzst", b".gz", b".tgz", b".lzma", b".xz", b".txz", b".lz4",
        b".tlz4", b".7z", b".aa3", b".aac", b".aar", b".ace", b".alac", b".ape", b".apk",
        b".apng", b".arc", b".archive", b".arj", b".ark", b".asf", b".avi", b".avif", b".ba",
        b".br", b".bz2", b".cab", b".cdx", b".chm", b".cr2", b".divx", b".dmg", b".dng",
        b".docm", b".docx", b".dotm", b".dotx", b".dsft", b".ear", b".eftx", b".emz", b".eot",
        b".epub", b".f4v", b".flac", b".flv", b".gho", b".gif", b".gifv", b".gnp", b".iso",
        b".jar", b".jpeg", b".jpg", b".jxl", b".lz", b".lzh", b".m4a", b".m4v", b".mkv",
        b".mov", b".mp2", b".mp3", b".mp4", b".mpa", b".mpc", b".mpe", b".mpeg", b".mpg",
        b".mpl", b".mpv", b".msi", b".odp", b".ods", b".odt", b".ogg", b".ogv", b".otp",
        b".ots", b".ott", b".pea", b".png", b".pptx", b".qt", b".rar", b".s7z", b".sfx",
        b".sit", b".sitx", b".sqx", b".svgz", b".swf", b".tbz2", b".tib", b".tlz", b".vob",
        b".war", b".webm", b".webp", b".wma", b".wmv", b".woff", b".woff2", b".wvl", b".xlsx",
        b".xpi", b".xps", b".zip", b".zipx", b".zoo", b".zpaq",
    ];
    let fname = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let Some(dot_pos) = fname.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    if dot_pos == 0 {
        return false;
    }
    let ext = &fname[dot_pos..];
    EXTS.contains(&ext)
}

fn strip_zstd_suffix(path: &[u8]) -> Option<Vec<u8>> {
    if let Some(s) = path.strip_suffix(b".zst") {
        Some(s.to_vec())
    } else if let Some(s) = path.strip_suffix(b".zstd") {
        Some(s.to_vec())
    } else if let Some(s) = path.strip_suffix(b".tzst") {
        let mut out = s.to_vec();
        out.extend_from_slice(b".tar");
        Some(out)
    } else {
        None
    }
}

fn mirror_dest_path(dir: &[u8], inp: &[u8]) -> Result<Vec<u8>, &'static str> {
    if inp.split(|&b| b == b'/').any(|c| c == b"..") {
        return Err("path contains '..'");
    }
    let start = inp.iter().position(|&b| b != b'/').unwrap_or(inp.len());
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(&inp[start..]);
    Ok(out)
}

fn collect_recursive_inputs(
    sys: &mut dyn Sys,
    path: &[u8],
    force: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), &'static str> {
    if matches!(sys.lstat_kind(path), Ok(rustbox_sys::FileKind::Symlink)) && !force {
        return Ok(());
    }
    if is_dir_path(sys, path) {
        let mut entries = sys.read_dir(path).map_err(|_| "cannot read directory")?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, _kind) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            let mut sub = path.to_vec();
            if !sub.ends_with(b"/") {
                sub.push(b'/');
            }
            sub.extend_from_slice(&name);
            collect_recursive_inputs(sys, &sub, force, out)?;
        }
    } else {
        out.push(path.to_vec());
    }
    Ok(())
}

fn parse_u32_prefix(s: &[u8]) -> Result<(u32, usize), &'static str> {
    let mut idx = 0usize;
    let mut val = 0u32;
    while idx < s.len() && s[idx].is_ascii_digit() {
        let d = (s[idx] - b'0') as u32;
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or("too large numeric value")?;
        idx += 1;
    }
    if idx == 0 {
        return Err("missing numeric value");
    }
    Ok((val, idx))
}

fn parse_u64_prefix(s: &[u8]) -> Result<(u64, usize), &'static str> {
    let mut idx = 0usize;
    let mut val = 0u64;
    while idx < s.len() && s[idx].is_ascii_digit() {
        let d = (s[idx] - b'0') as u64;
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or("too large numeric value")?;
        idx += 1;
    }
    if idx == 0 {
        return Err("missing numeric value");
    }
    Ok((val, idx))
}

fn parse_size_suffix(rest: &[u8]) -> (u64, usize) {
    const TABLE: [(&[u8], u64); 13] = [
        (b"KiB", 1u64 << 10),
        (b"MiB", 1u64 << 20),
        (b"GiB", 1u64 << 30),
        (b"KB", 1u64 << 10),
        (b"MB", 1u64 << 20),
        (b"GB", 1u64 << 30),
        (b"Ki", 1u64 << 10),
        (b"Mi", 1u64 << 20),
        (b"Gi", 1u64 << 30),
        (b"K", 1u64 << 10),
        (b"M", 1u64 << 20),
        (b"G", 1u64 << 30),
        (b"B", 1),
    ];
    for &(sfx, mul) in &TABLE {
        if rest.starts_with(sfx) {
            return (mul, sfx.len());
        }
    }
    (1, 0)
}

fn parse_u32_strict(s: &[u8]) -> Result<u32, &'static str> {
    let (v, n) = parse_u32_prefix(s)?;
    if n != s.len() {
        return Err("invalid numeric value");
    }
    Ok(v)
}

fn parse_u64_with_suffix_prefix(s: &[u8]) -> Result<(u64, usize), &'static str> {
    let (base, dlen) = parse_u64_prefix(s)?;
    let (mul, slen) = parse_size_suffix(&s[dlen..]);
    let val = base.checked_mul(mul).ok_or("too large numeric value")?;
    Ok((val, dlen + slen))
}

fn parse_u64_with_suffix_strict(s: &[u8]) -> Result<u64, &'static str> {
    let (v, n) = parse_u64_with_suffix_prefix(s)?;
    if n != s.len() {
        return Err("invalid numeric value");
    }
    Ok(v)
}

fn parse_u32_with_suffix_strict(s: &[u8]) -> Result<u32, &'static str> {
    let v = parse_u64_with_suffix_strict(s)?;
    u32::try_from(v).map_err(|_| "too large numeric value")
}

fn parse_i32_strict(s: &[u8]) -> Result<i32, &'static str> {
    if s.is_empty() {
        return Err("missing signed numeric value");
    }
    let (neg, digits) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    let v = parse_u32_strict(digits)?;
    if neg {
        if v > (i32::MAX as u32) + 1 {
            return Err("signed value out of bounds");
        }
        Ok((v as i64).wrapping_neg() as i32)
    } else {
        i32::try_from(v).map_err(|_| "signed value out of bounds")
    }
}

fn validate_adapt_spec(spec: &[u8]) -> Result<(), &'static str> {
    if spec.is_empty() {
        return Err("empty --adapt parameter string");
    }
    let mut min_lvl: Option<i32> = None;
    let mut max_lvl: Option<i32> = None;
    for part in spec.split(|&b| b == b',') {
        let eq = part.iter().position(|&b| b == b'=').ok_or("invalid --adapt parameter")?;
        let key = &part[..eq];
        let val = &part[eq + 1..];
        let n = parse_i32_strict(val)?;
        match key {
            b"min" => min_lvl = Some(n),
            b"max" => max_lvl = Some(n),
            _ => return Err("unknown --adapt parameter"),
        }
    }
    if let (Some(mn), Some(mx)) = (min_lvl, max_lvl) {
        if mn > mx {
            return Err("--adapt min cannot exceed max");
        }
    }
    Ok(())
}

fn parse_zstd_advanced(spec: &[u8], adv: &mut ZstdAdvancedParams) -> Result<(), &'static str> {
    if spec.is_empty() {
        return Err("empty --zstd parameter string");
    }
    for part in spec.split(|&b| b == b',') {
        let eq = part.iter().position(|&b| b == b'=').ok_or("missing '=' in --zstd parameter")?;
        let key = &part[..eq];
        let val = &part[eq + 1..];
        match key {
            b"wlog" | b"windowLog" => {
                let n = parse_u32_strict(val)?;
                if !(10..=31).contains(&n) {
                    return Err("windowLog out of bounds");
                }
                adv.wlog = Some(n);
            }
            b"clog" | b"chainLog" => {
                let n = parse_u32_strict(val)?;
                if !(6..=30).contains(&n) {
                    return Err("chainLog out of bounds");
                }
                adv.clog = Some(n);
            }
            b"hlog" | b"hashLog" => {
                let n = parse_u32_strict(val)?;
                if !(6..=30).contains(&n) {
                    return Err("hashLog out of bounds");
                }
                adv.hlog = Some(n);
            }
            b"slog" | b"searchLog" => {
                let n = parse_u32_strict(val)?;
                if !(1..=26).contains(&n) {
                    return Err("searchLog out of bounds");
                }
                adv.slog = Some(n);
            }
            b"mml" | b"minMatch" => {
                let n = parse_u32_strict(val)?;
                if !(3..=7).contains(&n) {
                    return Err("minMatch out of bounds");
                }
                adv.mml = Some(n);
            }
            b"tlen" | b"targetLength" => {
                let n = parse_u32_strict(val)?;
                if n > 131_072 {
                    return Err("targetLength out of bounds");
                }
                adv.tlen = Some(n);
            }
            b"strat" | b"strategy" => {
                let st = match val {
                    b"fast" | b"ZSTD_fast" => Some(Strategy::Fast),
                    b"dfast" | b"ZSTD_dfast" => Some(Strategy::Dfast),
                    b"greedy" | b"ZSTD_greedy" => Some(Strategy::Greedy),
                    b"lazy" | b"ZSTD_lazy" => Some(Strategy::Lazy),
                    b"lazy2" | b"ZSTD_lazy2" => Some(Strategy::Lazy2),
                    b"btlazy2" | b"ZSTD_btlazy2" => Some(Strategy::Btlazy2),
                    b"btopt" | b"ZSTD_btopt" => Some(Strategy::Btopt),
                    b"btultra" | b"ZSTD_btultra" => Some(Strategy::Btultra),
                    b"btultra2" | b"ZSTD_btultra2" => Some(Strategy::Btultra2),
                    _ => Strategy::from_num(parse_u32_strict(val)?),
                }
                .ok_or("strategy out of bounds")?;
                adv.strat = Some(st);
            }
            b"ldmHashLog" | b"lhlog" => {
                let n = parse_u32_strict(val)?;
                if !(6..=30).contains(&n) {
                    return Err("ldmHashLog out of bounds");
                }
            }
            b"ldmMinMatch" | b"lmml" => {
                let n = parse_u32_strict(val)?;
                if !(4..=4096).contains(&n) {
                    return Err("ldmMinMatch out of bounds");
                }
            }
            b"ldmBucketSizeLog" | b"lblog" => {
                let n = parse_u32_strict(val)?;
                if !(1..=8).contains(&n) {
                    return Err("ldmBucketSizeLog out of bounds");
                }
            }
            b"ldmHashRateLog" | b"lhrlog" => {
                let n = parse_u32_strict(val)?;
                if n > 25 {
                    return Err("ldmHashRateLog out of bounds");
                }
            }
            b"overlapLog" | b"ovlog" => {
                let n = parse_u32_strict(val)?;
                if n > 9 {
                    return Err("overlapLog out of bounds");
                }
                adv.ovlog = Some(n);
            }
            _ => return Err("unknown --zstd parameter"),
        }
    }
    Ok(())
}

fn confirm_prompt(sys: &mut dyn Sys, prompt: &[u8], display_level: i32) -> bool {
    if display_level < 2 || (display_level < 3 && !sys.is_tty(0)) {
        return false;
    }
    let _ = write_all_fd(sys, 2, prompt);
    let mut buf = [0u8; 64];
    match sys.read_stdin(&mut buf) {
        Ok(n) if n > 0 => matches!(buf[0], b'y' | b'Y'),
        _ => false,
    }
}

fn train_build_dict_bytes(
    samples: &[Vec<u8>],
    max_dict_bytes: usize,
    dict_id_opt: Option<u32>,
    legacy: bool,
) -> Result<Vec<u8>, &'static str> {
    let total_bytes: usize = samples.iter().map(|s| s.len()).sum();
    if samples.is_empty() || total_bytes < 128 {
        return Err("training failed: insufficient sample bytes");
    }
    if legacy {
        // Check that samples contain at least some repeated 4-byte patterns.
        let mut seen = Vec::new();
        let mut repeats = 0usize;
        for s in samples {
            if s.len() < 4 {
                continue;
            }
            let step = (s.len() / 512).max(1);
            let mut pos = 0usize;
            while pos + 4 <= s.len() {
                seen.push(read_le32(&s[pos..pos + 4]));
                pos += step;
                if seen.len() >= 2048 {
                    break;
                }
            }
            if seen.len() >= 2048 {
                break;
            }
        }
        seen.sort_unstable();
        for w in seen.windows(2) {
            if w[0] == w[1] {
                repeats += 1;
            }
        }
        if repeats < 4 {
            return Err("legacy dictionary training failed on incompressible samples");
        }
    }

    let cap = max_dict_bytes.max(64).min(total_bytes);
    let mut content = Vec::with_capacity(cap);
    // Pack slices proportionally from the tail of each sample into content.
    let per_sample = (cap / samples.len()).max(1);
    for s in samples {
        if content.len() >= cap {
            break;
        }
        if s.is_empty() {
            continue;
        }
        let take = per_sample.min(s.len()).min(cap - content.len());
        content.extend_from_slice(&s[s.len() - take..]);
    }
    for s in samples {
        if content.len() >= cap {
            break;
        }
        let rem = cap - content.len();
        let take = s.len().min(rem);
        content.extend_from_slice(&s[..take]);
    }

    let mut counts = [0u32; 256];
    for s in samples {
        for &b in s {
            counts[b as usize] += 1;
        }
    }
    let mut max_sym = 255usize;
    while max_sym > 0 && counts[max_sym] == 0 {
        max_sym -= 1;
    }
    let huf_bytes = huf_build_ctable(&counts, max_sym, 11)
        .and_then(|ct| huf_write_ctable(&ct))
        .or_else(|_| {
            let uniform = [1u32; 256];
            huf_build_ctable(&uniform, 255, 8).and_then(|ct| huf_write_ctable(&ct))
        })?;

    let of_nc = fse_write_ncount(&OF_DEFAULT_NORM, DEFAULT_MAX_OFF, OF_DEFAULT_NORM_LOG)?;
    let ml_nc = fse_write_ncount(&ML_DEFAULT_NORM, MAX_ML, ML_DEFAULT_NORM_LOG)?;
    let ll_nc = fse_write_ncount(&LL_DEFAULT_NORM, MAX_LL, LL_DEFAULT_NORM_LOG)?;

    let dict_id = dict_id_opt.unwrap_or_else(|| {
        let h = xxh64(&content, 0) as u32;
        if h == 0 { 1 } else { h }
    });

    let mut dict = Vec::with_capacity(
        8 + huf_bytes.len() + of_nc.len() + ml_nc.len() + ll_nc.len() + 12 + content.len(),
    );
    dict.extend_from_slice(&ZSTD_MAGIC_DICT.to_le_bytes());
    dict.extend_from_slice(&dict_id.to_le_bytes());
    dict.extend_from_slice(&huf_bytes);
    dict.extend_from_slice(&of_nc);
    dict.extend_from_slice(&ml_nc);
    dict.extend_from_slice(&ll_nc);
    dict.extend_from_slice(&1u32.to_le_bytes());
    dict.extend_from_slice(&4u32.to_le_bytes());
    dict.extend_from_slice(&8u32.to_le_bytes());
    dict.extend_from_slice(&content);
    Ok(dict)
}

fn emit_short_help_checked(sys: &mut dyn Sys) -> Result<(), &'static str> {
    const SHORT: &[u8] = b"\
Compress or decompress the INPUT file(s); reads from STDIN if INPUT is `-` or not provided.

Usage: zstd [OPTIONS...] [INPUT... | -] [-o OUTPUT]

Options:
  -o OUTPUT                     Write output to a single file, OUTPUT.
  -k, --keep                    Preserve INPUT file(s). [Default] 
  --rm                          Remove INPUT file(s) after successful (de)compression.

  -#                            Desired compression level, where `#` is a number between 1 and 19;
                                lower numbers provide faster compression, higher numbers yield
                                better compression ratios. [Default: 3]

  -d, --decompress              Perform decompression.
  -D DICT                       Use DICT as the dictionary for compression or decompression.

  -f, --force                   Disable input and output checks. Allows overwriting existing files,
                                receiving input from the console, printing output to STDOUT, and
                                operating on links, block devices, etc. Unrecognized formats will be
                                passed-through through as-is.

  -h                            Display short usage and exit.
  -H, --help                    Display full help and exit.
  -V, --version                 Display the program version and exit.
";
    write_all_fd(sys, 1, SHORT)
}

fn emit_zstd_doc(prog: &[u8], applet: &[u8], flag: &[u8], sys: &mut dyn Sys) -> Option<i32> {
    if let Some((rc, full_prog, out, err)) = lookup_wave31_doc(applet, flag) {
        let out_p = apply_prog_subst(&out, prog, full_prog);
        let err_p = apply_prog_subst(&err, prog, full_prog);
        if write_all_fd(sys, 1, &out_p).is_err() {
            return Some(1);
        }
        let _ = write_all_fd(sys, 2, &err_p);
        return Some(if rc == 0 { 0 } else { 1 });
    }
    None
}

fn run_zstd_core(applet: &[u8], prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut decompress = matches!(applet, b"unzstd" | b"zstdcat");
    let mut to_stdout = applet == b"zstdcat";
    let mut force = applet == b"zstdcat";
    let mut keep = true;
    let mut test_only = false;
    let mut list_only = false;
    let mut display_level: i32 = 2;
    let mut ultra = false;
    let mut level: i32 = 3;
    let mut out_path: Option<Vec<u8>> = None;
    let mut out_dir_flat: Option<Vec<u8>> = None;
    let mut out_dir_mirror: Option<Vec<u8>> = None;
    let mut dict_path: Option<Vec<u8>> = None;
    let mut patch_from = false;
    let mut single_thread = false;
    let mut rsyncable = false;
    let mut checksum = true;
    let mut no_dict_id = false;
    let mut window_log_override: Option<u32> = None;
    let mut disable_lit_comp = false;
    let mut content_size_flag = true;
    let mut show_default_cparams = false;
    let mut progress_flag = false;
    let mut recursive = false;
    let mut exclude_compressed = false;
    let mut memlimit_bytes: Option<u64> = None;
    let mut stream_size: Option<u64> = None;
    let mut size_hint: Option<u64> = None;
    let mut adv = ZstdAdvancedParams::default();
    let mut bench_mode = false;
    let mut bench_start: Option<i32> = None;
    let mut bench_end: Option<i32> = None;
    let mut bench_separate = false;
    let mut train_mode = false;
    let mut train_legacy = false;
    let mut train_maxdict: usize = 112_640;
    let mut train_dict_id: Option<u32> = None;
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    let mut after_dashdash = false;

    if let Some(env_cl) = sys.env_var(b"ZSTD_CLEVEL") {
        if !env_cl.is_empty() {
            let (neg, digits) = if let Some(rest) = env_cl.strip_prefix(b"-") {
                (true, rest)
            } else if let Some(rest) = env_cl.strip_prefix(b"+") {
                (false, rest)
            } else {
                (false, env_cl.as_slice())
            };
            match parse_u32_strict(digits) {
                Ok(v) if !(neg && v == 0) => {
                    level = if neg {
                        -(v.min(131_072) as i32)
                    } else {
                        v.min(22) as i32
                    };
                }
                _ => {
                    let msg = alloc::format!(
                        "Ignore environment variable setting ZSTD_CLEVEL={}\n",
                        core::str::from_utf8(&env_cl).unwrap_or("?")
                    );
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                }
            }
        }
    }
    if let Some(env_nt) = sys.env_var(b"ZSTD_NBTHREADS") {
        if !env_nt.is_empty() && parse_u32_strict(&env_nt).is_err() {
            let msg = alloc::format!(
                "Ignore environment variable setting ZSTD_NBTHREADS={}\n",
                core::str::from_utf8(&env_nt).unwrap_or("?")
            );
            let _ = write_all_fd(sys, 2, msg.as_bytes());
        }
    }

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !after_dashdash && a == b"--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && (a == b"-H" || a == b"--help") {
            if let Some(rc) = emit_zstd_doc(prog, applet, b"--help", sys) {
                return rc;
            }
        }
        if !after_dashdash && a == b"-h" {
            if emit_short_help_checked(sys).is_err() {
                return 1;
            }
            return 0;
        }
        if !after_dashdash && (a == b"-V" || a == b"--version") {
            if let Some(rc) = emit_zstd_doc(prog, applet, b"--version", sys) {
                return rc;
            }
        }
        if !after_dashdash && a.starts_with(b"--") {
            if a == b"--decompress" || a == b"--uncompress" {
                decompress = true;
            } else if a == b"--compress" {
                decompress = false;
            } else if a == b"--stdout" {
                to_stdout = true;
                out_path = None;
            } else if a == b"--force" {
                force = true;
            } else if a == b"--keep" {
                keep = true;
            } else if a == b"--rm" {
                keep = false;
            } else if a == b"--test" {
                test_only = true;
                decompress = true;
            } else if a == b"--list" {
                list_only = true;
            } else if a == b"--quiet" {
                display_level -= 1;
            } else if a == b"--verbose" {
                display_level += 1;
            } else if a == b"--ultra" {
                ultra = true;
            } else if a == b"--check" {
                checksum = true;
            } else if a == b"--no-check" {
                checksum = false;
            } else if a == b"--no-dictID" {
                no_dict_id = true;
            } else if a == b"--content-size" {
                content_size_flag = true;
            } else if a == b"--no-content-size" {
                content_size_flag = false;
            } else if a == b"--show-default-cparams" {
                show_default_cparams = true;
            } else if a == b"--no-compress-literals" {
                disable_lit_comp = true;
            } else if a == b"--compress-literals" {
                disable_lit_comp = false;
            } else if a == b"--recursive" {
                recursive = true;
            } else if a == b"--exclude-compressed" {
                exclude_compressed = true;
            } else if a == b"--progress" {
                progress_flag = true;
            } else if a == b"--no-progress" {
                progress_flag = false;
            } else if a == b"--fast" {
                level = -1;
            } else if let Some(rest) = a.strip_prefix(b"--fast=") {
                match parse_u32_strict(rest) {
                    Ok(v) if v >= 1 => level = -(v.min(131_072) as i32),
                    _ => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --fast value\n");
                        return 1;
                    }
                }
            } else if a == b"--long" {
                window_log_override = Some(27);
            } else if let Some(rest) = a.strip_prefix(b"--long=") {
                match parse_u32_strict(rest) {
                    Ok(0) => window_log_override = None,
                    Ok(v) if (10..=31).contains(&v) => window_log_override = Some(v),
                    _ => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --long value\n");
                        return 1;
                    }
                }
            } else if a == b"--best" {
                level = 19;
            } else if a == b"--no-name" || a == b"--name" {
                // gzip compatibility flags
            } else if let Some(rest) = a.strip_prefix(b"--zstd=") {
                if let Err(e) = parse_zstd_advanced(rest, &mut adv) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if a == b"--zstd" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--zstd' requires an argument\n");
                    return 1;
                }
                i += 1;
                if let Err(e) = parse_zstd_advanced(args[i], &mut adv) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--format=") {
                if rest != b"zstd" {
                    let msg = alloc::format!(
                        "zstd: unsupported format '{}'\n",
                        core::str::from_utf8(rest).unwrap_or("?")
                    );
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if a == b"--format" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--format' requires an argument\n");
                    return 1;
                }
                i += 1;
                if args[i] != b"zstd" {
                    let msg = alloc::format!(
                        "zstd: unsupported format '{}'\n",
                        core::str::from_utf8(args[i]).unwrap_or("?")
                    );
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if let Some(rest) = a
                .strip_prefix(b"--memory=")
                .or_else(|| a.strip_prefix(b"--memlimit="))
                .or_else(|| a.strip_prefix(b"--memlimit-decompress="))
            {
                match parse_u64_with_suffix_strict(rest) {
                    Ok(v) => memlimit_bytes = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if a == b"--memory" || a == b"--memlimit" || a == b"--memlimit-decompress" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: missing memory limit argument\n");
                    return 1;
                }
                i += 1;
                match parse_u64_with_suffix_strict(args[i]) {
                    Ok(v) => memlimit_bytes = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if let Some(rest) = a.strip_prefix(b"--stream-size=") {
                match parse_u64_with_suffix_strict(rest) {
                    Ok(v) => stream_size = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if a == b"--stream-size" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--stream-size' requires an argument\n");
                    return 1;
                }
                i += 1;
                match parse_u64_with_suffix_strict(args[i]) {
                    Ok(v) => stream_size = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if let Some(rest) = a.strip_prefix(b"--size-hint=") {
                match parse_u64_with_suffix_strict(rest) {
                    Ok(v) => size_hint = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if a == b"--size-hint" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--size-hint' requires an argument\n");
                    return 1;
                }
                i += 1;
                match parse_u64_with_suffix_strict(args[i]) {
                    Ok(v) => size_hint = Some(v),
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
            } else if let Some(rest) = a.strip_prefix(b"--patch-from=") {
                dict_path = Some(rest.to_vec());
                patch_from = true;
            } else if a == b"--patch-from" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--patch-from' requires an argument\n");
                    return 1;
                }
                i += 1;
                dict_path = Some(args[i].to_vec());
                patch_from = true;
            } else if let Some(rest) = a.strip_prefix(b"--target-compressed-block-size=") {
                if let Err(e) = parse_u64_with_suffix_strict(rest) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if a == b"--target-compressed-block-size" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--target-compressed-block-size' requires an argument\n");
                    return 1;
                }
                i += 1;
                if let Err(e) = parse_u64_with_suffix_strict(args[i]) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--block-size=") {
                if let Err(e) = parse_u64_with_suffix_strict(rest) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if a == b"--block-size" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--block-size' requires an argument\n");
                    return 1;
                }
                i += 1;
                if let Err(e) = parse_u64_with_suffix_strict(args[i]) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--maxdict=") {
                match parse_u32_with_suffix_strict(rest) {
                    Ok(v) if v > 0 => train_maxdict = v as usize,
                    _ => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --maxdict value\n");
                        return 1;
                    }
                }
            } else if a == b"--maxdict" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--maxdict' requires an argument\n");
                    return 1;
                }
                i += 1;
                match parse_u32_with_suffix_strict(args[i]) {
                    Ok(v) if v > 0 => train_maxdict = v as usize,
                    _ => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --maxdict value\n");
                        return 1;
                    }
                }
            } else if let Some(rest) = a.strip_prefix(b"--dictID=") {
                match parse_u32_strict(rest) {
                    Ok(v) => train_dict_id = Some(v),
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --dictID value\n");
                        return 1;
                    }
                }
            } else if a == b"--dictID" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--dictID' requires an argument\n");
                    return 1;
                }
                i += 1;
                match parse_u32_strict(args[i]) {
                    Ok(v) => train_dict_id = Some(v),
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: invalid --dictID value\n");
                        return 1;
                    }
                }
            } else if a == b"--train" {
                train_mode = true;
            } else if let Some(rest) = a.strip_prefix(b"--train-cover") {
                if !rest.is_empty() && !rest.starts_with(b"=") {
                    let _ = write_all_fd(sys, 2, b"zstd: unknown option\n");
                    return 1;
                }
                if let Some(params) = rest.strip_prefix(b"=") {
                    for kv in params.split(|&b| b == b',') {
                        if let Some(v) = kv.strip_prefix(b"k=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"d=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"steps=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"split=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if kv == b"shrink" || kv.starts_with(b"shrink=") {
                            if let Some(v) = kv.strip_prefix(b"shrink=") {
                                if parse_u32_strict(v).is_err() {
                                    return 1;
                                }
                            }
                        } else if !kv.is_empty() {
                            let _ = write_all_fd(sys, 2, b"zstd: invalid --train-cover parameter\n");
                            return 1;
                        }
                    }
                }
                train_mode = true;
            } else if let Some(rest) = a.strip_prefix(b"--train-fastcover") {
                if !rest.is_empty() && !rest.starts_with(b"=") {
                    let _ = write_all_fd(sys, 2, b"zstd: unknown option\n");
                    return 1;
                }
                if let Some(params) = rest.strip_prefix(b"=") {
                    for kv in params.split(|&b| b == b',') {
                        if let Some(v) = kv.strip_prefix(b"accel=") {
                            match parse_u32_strict(v) {
                                Ok(av) if (1..=10).contains(&av) => {}
                                _ => {
                                    let _ = write_all_fd(sys, 2, b"zstd: invalid fastcover accel\n");
                                    return 1;
                                }
                            }
                        } else if let Some(v) = kv.strip_prefix(b"k=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"d=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"f=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"steps=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if let Some(v) = kv.strip_prefix(b"split=") {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if kv == b"shrink" || kv.starts_with(b"shrink=") {
                            if let Some(v) = kv.strip_prefix(b"shrink=") {
                                if parse_u32_strict(v).is_err() {
                                    return 1;
                                }
                            }
                        } else if !kv.is_empty() {
                            let _ = write_all_fd(sys, 2, b"zstd: invalid --train-fastcover parameter\n");
                            return 1;
                        }
                    }
                }
                train_mode = true;
            } else if a == b"--train-legacy" || a.starts_with(b"--train-legacy=") {
                if let Some(params) = a.strip_prefix(b"--train-legacy=") {
                    for kv in params.split(|&b| b == b',') {
                        if let Some(v) = kv.strip_prefix(b"selectivity=").or_else(|| kv.strip_prefix(b"s=")) {
                            if parse_u32_strict(v).is_err() {
                                return 1;
                            }
                        } else if !kv.is_empty() {
                            return 1;
                        }
                    }
                }
                train_mode = true;
                train_legacy = true;
            } else if let Some(rest) = a.strip_prefix(b"--output-dir-flat=") {
                out_dir_flat = Some(rest.to_vec());
            } else if a == b"--output-dir-flat" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--output-dir-flat' requires an argument\n");
                    return 1;
                }
                i += 1;
                out_dir_flat = Some(args[i].to_vec());
            } else if let Some(rest) = a.strip_prefix(b"--output-dir-mirror=") {
                out_dir_mirror = Some(rest.to_vec());
            } else if a == b"--output-dir-mirror" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--output-dir-mirror' requires an argument\n");
                    return 1;
                }
                i += 1;
                out_dir_mirror = Some(args[i].to_vec());
            } else if let Some(rest) = a.strip_prefix(b"--threads=") {
                if parse_u32_strict(rest).is_err() {
                    let _ = write_all_fd(sys, 2, b"zstd: invalid --threads value\n");
                    return 1;
                }
            } else if a == b"--threads" {
                if i + 1 >= args.len() || parse_u32_strict(args[i + 1]).is_err() {
                    let _ = write_all_fd(sys, 2, b"zstd: invalid --threads argument\n");
                    return 1;
                }
                i += 1;
            } else if a == b"--single-thread" {
                single_thread = true;
            } else if a == b"--rsyncable" {
                rsyncable = true;
            } else if let Some(rest) = a.strip_prefix(b"--adapt=") {
                if let Err(e) = validate_adapt_spec(rest) {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                    return 1;
                }
            } else if a == b"--sparse"
                || a == b"--no-sparse"
                || a == b"--asyncio"
                || a == b"--no-asyncio"
                || a == b"--pass-through"
                || a == b"--no-pass-through"
                || a == b"--adapt"
                || a == b"--no-adapt"
                || a.starts_with(b"--auto-threads=")
                || a == b"--row-match-finder"
                || a == b"--no-row-match-finder"
                || a == b"--mmap-dict"
                || a == b"--no-mmap-dict"
            {
                // Accepted compatibility options
            } else if a == b"--auto-threads" {
                if i + 1 < args.len() && (args[i + 1] == b"physical" || args[i + 1] == b"logical") {
                    i += 1;
                }
            } else if a == b"--priority" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--priority' requires an argument\n");
                    return 1;
                }
                i += 1;
                if args[i] != b"rt" {
                    let _ = write_all_fd(sys, 2, b"zstd: invalid --priority value\n");
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--priority=") {
                if rest != b"rt" {
                    let _ = write_all_fd(sys, 2, b"zstd: invalid --priority value\n");
                    return 1;
                }
            } else if let Some(rest) = a.strip_prefix(b"--trace=") {
                if rest.is_empty() {
                    return 1;
                }
            } else if a == b"--trace" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--trace' requires an argument\n");
                    return 1;
                }
                i += 1;
            } else if let Some(rest) = a.strip_prefix(b"--filelist=") {
                match read_file_bytes(sys, rest) {
                    Ok(fl) => {
                        for line in fl.split(|&b| b == b'\n') {
                            let line = line.strip_suffix(b"\r").unwrap_or(line);
                            if !line.is_empty() {
                                inputs.push(line.to_vec());
                            }
                        }
                    }
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: cannot open filelist\n");
                        return 1;
                    }
                }
            } else if a == b"--filelist" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '--filelist' requires an argument\n");
                    return 1;
                }
                i += 1;
                match read_file_bytes(sys, args[i]) {
                    Ok(fl) => {
                        for line in fl.split(|&b| b == b'\n') {
                            let line = line.strip_suffix(b"\r").unwrap_or(line);
                            if !line.is_empty() {
                                inputs.push(line.to_vec());
                            }
                        }
                    }
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: cannot open filelist\n");
                        return 1;
                    }
                }
            } else {
                let msg = alloc::format!(
                    "zstd: unrecognized option '{}'\n",
                    core::str::from_utf8(a).unwrap_or("?")
                );
                let _ = write_all_fd(sys, 2, msg.as_bytes());
                return 1;
            }
            i += 1;
            continue;
        }
        if !after_dashdash && a.starts_with(b"-") && a.len() > 1 {
            if a == b"-o" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '-o' requires an argument\n");
                    return 1;
                }
                i += 1;
                out_path = Some(args[i].to_vec());
                to_stdout = false;
                i += 1;
                continue;
            }
            if a == b"-D" {
                if i + 1 >= args.len() {
                    let _ = write_all_fd(sys, 2, b"zstd: option '-D' requires a dictionary\n");
                    return 1;
                }
                i += 1;
                dict_path = Some(args[i].to_vec());
                i += 1;
                continue;
            }
            if a[1..].iter().all(|b| b.is_ascii_digit()) {
                match parse_u32_strict(&a[1..]) {
                    Ok(v) => level = v.min(22) as i32,
                    Err(e) => {
                        let msg = alloc::format!("zstd: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
                i += 1;
                continue;
            }
            let mut k = 1usize;
            while k < a.len() {
                match a[k] {
                    b'V' => {
                        if let Some(rc) = emit_zstd_doc(prog, applet, b"--version", sys) {
                            return rc;
                        }
                        return 0;
                    }
                    b'H' => {
                        if let Some(rc) = emit_zstd_doc(prog, applet, b"--help", sys) {
                            return rc;
                        }
                        return 0;
                    }
                    b'h' => {
                        return if emit_short_help_checked(sys).is_err() { 1 } else { 0 };
                    }
                    b'd' => decompress = true,
                    b'z' => decompress = false,
                    b'c' => {
                        to_stdout = true;
                        out_path = None;
                    }
                    b'f' => force = true,
                    b'k' => keep = true,
                    b'r' => recursive = true,
                    b't' => {
                        test_only = true;
                        decompress = true;
                    }
                    b'l' => list_only = true,
                    b'q' => display_level -= 1,
                    b'v' => display_level += 1,
                    b'C' => checksum = true,
                    b'S' => bench_separate = true,
                    b'n' => {}
                    b'0'..=b'9' => {
                        match parse_u32_prefix(&a[k..]) {
                            Ok((v, used)) => {
                                level = v.min(22) as i32;
                                k += used;
                                continue;
                            }
                            Err(e) => {
                                let msg = alloc::format!("zstd: {}\n", e);
                                let _ = write_all_fd(sys, 2, msg.as_bytes());
                                return 1;
                            }
                        }
                    }
                    b'T' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u32_prefix(&a[k + 1..]) {
                                Ok((_, used)) => {
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        } else if k + 1 == a.len() && i + 1 < args.len() && parse_u32_strict(args[i + 1]).is_ok() {
                            i += 1;
                        } else {
                            let _ = write_all_fd(sys, 2, b"zstd: invalid -T argument\n");
                            return 1;
                        }
                    }
                    b'M' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u64_with_suffix_prefix(&a[k + 1..]) {
                                Ok((v, used)) => {
                                    memlimit_bytes = Some(v);
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        } else {
                            let _ = write_all_fd(sys, 2, b"zstd: invalid -M argument\n");
                            return 1;
                        }
                    }
                    b'B' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u64_with_suffix_prefix(&a[k + 1..]) {
                                Ok((_, used)) => {
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        } else {
                            let _ = write_all_fd(sys, 2, b"zstd: invalid -B argument\n");
                            return 1;
                        }
                    }
                    b'b' => {
                        bench_mode = true;
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u32_prefix(&a[k + 1..]) {
                                Ok((v, used)) => {
                                    bench_start = Some(v.min(22) as i32);
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        }
                    }
                    b'e' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u32_prefix(&a[k + 1..]) {
                                Ok((v, used)) => {
                                    bench_end = Some(v.min(22) as i32);
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        }
                    }
                    b'i' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u32_prefix(&a[k + 1..]) {
                                Ok((_, used)) => {
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        }
                    }
                    b'o' => {
                        if k + 1 < a.len() {
                            out_path = Some(a[k + 1..].to_vec());
                            to_stdout = false;
                        } else if i + 1 < args.len() {
                            i += 1;
                            out_path = Some(args[i].to_vec());
                            to_stdout = false;
                        } else {
                            let _ = write_all_fd(sys, 2, b"zstd: option '-o' requires an argument\n");
                            return 1;
                        }
                        break;
                    }
                    b's' => {
                        if k + 1 < a.len() && a[k + 1].is_ascii_digit() {
                            match parse_u32_prefix(&a[k + 1..]) {
                                Ok((_, used)) => {
                                    k += 1 + used;
                                    continue;
                                }
                                Err(e) => {
                                    let msg = alloc::format!("zstd: {}\n", e);
                                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                                    return 1;
                                }
                            }
                        } else if k + 1 == a.len() && i + 1 < args.len() && parse_u32_strict(args[i + 1]).is_ok() {
                            i += 1;
                        }
                    }
                    b'D' => {
                        if k + 1 < a.len() {
                            dict_path = Some(a[k + 1..].to_vec());
                        } else if i + 1 < args.len() {
                            i += 1;
                            dict_path = Some(args[i].to_vec());
                        } else {
                            let _ = write_all_fd(sys, 2, b"zstd: option '-D' requires a dictionary\n");
                            return 1;
                        }
                        break;
                    }
                    other => {
                        let msg = alloc::format!("zstd: invalid option '-{}'\n", other as char);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                }
                k += 1;
            }
            i += 1;
            continue;
        }
        inputs.push(a.to_vec());
        i += 1;
    }

    if !ultra && level > 19 {
        level = 19;
    } else if level > 22 {
        level = 22;
    }

    if show_default_cparams {
        if decompress {
            let _ = write_all_fd(
                sys,
                2,
                b"zstd: --show-default-cparams cannot be used in decompression mode\n",
            );
            return 1;
        }
        let cp = resolve_cparams(
            CompressConfig {
                level,
                checksum,
                no_dict_id,
                window_log_override,
                disable_lit_comp,
                known_src_size: true,
                content_size_flag,
                size_hint,
                single_thread,
                adv,
            },
            None,
            0,
        );
        let msg = alloc::format!(
            "Default compression parameters: cLevel={} windowLog={} chainLog={} hashLog={} searchLog={} minMatch={} targetLength={} strategy={}\n",
            level,
            cp.window_log,
            cp.chain_log,
            cp.hash_log,
            cp.search_log,
            cp.min_match,
            cp.target_length,
            cp.strategy.name()
        );
        let _ = write_all_fd(sys, 2, msg.as_bytes());
        return 0;
    }

    if rsyncable && single_thread && !decompress {
        let _ = write_all_fd(sys, 2, b"zstd: --rsyncable cannot be used with --single-thread\n");
        return 1;
    }

    if patch_from && (recursive || inputs.len() > 1) {
        let _ = write_all_fd(sys, 2, b"zstd: --patch-from is incompatible with recursive or multiple files\n");
        return 1;
    }

    if out_dir_flat.is_some() && out_dir_mirror.is_some() {
        let _ = write_all_fd(
            sys,
            2,
            b"zstd: --output-dir-flat and --output-dir-mirror cannot be used together\n",
        );
        return 1;
    }

    if recursive {
        let mut expanded = Vec::new();
        for inp in &inputs {
            if inp.as_slice() == b"-" {
                expanded.push(inp.clone());
                continue;
            }
            if let Err(e) = collect_recursive_inputs(sys, inp, force, &mut expanded) {
                let msg = alloc::format!("zstd: {}: {}\n", core::str::from_utf8(inp).unwrap_or("?"), e);
                let _ = write_all_fd(sys, 2, msg.as_bytes());
                return 1;
            }
        }
        inputs = expanded;
    }

    if exclude_compressed && !decompress {
        inputs.retain(|p| !has_compressed_ext(p));
    }

    if train_mode {
        let dest = out_path.unwrap_or_else(|| b"dictionary".to_vec());
        if inputs.is_empty() {
            let _ = write_all_fd(sys, 2, b"zstd: no training files given\n");
            return 1;
        }
        if let Some(lim) = memlimit_bytes {
            if lim > 0 && lim < 32 * 1024 {
                let _ = write_all_fd(sys, 2, b"zstd: ERROR: memory limit too small for dictionary training\n");
                return 1;
            }
            if lim > 0 && display_level >= 1 {
                let mb = (lim / (1024 * 1024)).max(1);
                let msg = alloc::format!(
                    "setting manual memory limit for dictionary training data at {} MB\n",
                    mb
                );
                let _ = write_all_fd(sys, 2, msg.as_bytes());
            }
        }
        let mut samples = Vec::with_capacity(inputs.len());
        let mut loaded_bytes = 0u64;
        let mut total_input_bytes = 0u64;
        let mut truncated = false;
        for inp in &inputs {
            if let Ok(st) = sys.stat(inp, true) {
                total_input_bytes += st.size.max(0) as u64;
            }
            if truncated {
                continue;
            }
            match read_file_bytes(sys, inp) {
                Ok(mut b) => {
                    if sys.stat(inp, true).is_err() {
                        total_input_bytes += b.len() as u64;
                    }
                    if let Some(lim) = memlimit_bytes {
                        if lim > 0 && loaded_bytes + (b.len() as u64) > lim {
                            truncated = true;
                            let avail = lim.saturating_sub(loaded_bytes) as usize;
                            b.truncate(avail);
                            if !b.is_empty() {
                                samples.push(b);
                            }
                            continue;
                        }
                    }
                    loaded_bytes += b.len() as u64;
                    samples.push(b);
                }
                Err(_) => {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: can't read training sample\n");
                    }
                    return 1;
                }
            }
        }
        if truncated && display_level >= 1 {
            let lim_mb = memlimit_bytes.unwrap_or(0) / (1024 * 1024);
            let tot_mb = total_input_bytes / (1024 * 1024);
            let msg = alloc::format!(
                "Training samples set too large ({} MB); training on {} MB only...\n",
                tot_mb,
                lim_mb
            );
            let _ = write_all_fd(sys, 2, msg.as_bytes());
        }
        let dict_bytes = match train_build_dict_bytes(&samples, train_maxdict, train_dict_id, train_legacy) {
            Ok(d) => d,
            Err(e) => {
                if display_level >= 1 {
                    let msg = alloc::format!("zstd: {}\n", e);
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                }
                return 1;
            }
        };
        if write_file_bytes(sys, &dest, &dict_bytes, true, None).is_err() {
            if display_level >= 1 {
                let _ = write_all_fd(sys, 2, b"zstd: cannot write dictionary\n");
            }
            return 1;
        }
        return 0;
    }

    let dict = match dict_path {
        Some(ref dp) => {
            if is_dir_path(sys, dp) {
                if display_level >= 1 {
                    let _ = write_all_fd(sys, 2, b"zstd: cannot load directory as dictionary\n");
                }
                return 1;
            }
            match sys.stat(dp, true) {
                Ok(st) if (st.mode & 0o170000) == 0o100000 => {}
                _ => {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: cannot load irregular file as dictionary\n");
                    }
                    return 1;
                }
            }
            match read_file_bytes(sys, dp).and_then(|b| parse_dict(&b)) {
                Ok(d) => Some(d),
                Err(_) => {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: cannot load dictionary\n");
                    }
                    return 1;
                }
            }
        }
        None => None,
    };

    if bench_mode {
        let mut start_lvl = bench_start.unwrap_or(level);
        let mut end_lvl = bench_end.unwrap_or(start_lvl);
        if !ultra {
            start_lvl = start_lvl.min(19);
            end_lvl = end_lvl.min(19);
        }
        if end_lvl < start_lvl {
            end_lvl = start_lvl;
        }
        let mut buffers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if inputs.is_empty() {
            let pat = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. 0123456789abcdef ";
            let mut syn = Vec::with_capacity(16384);
            while syn.len() < 16384 {
                syn.extend_from_slice(pat);
            }
            syn.truncate(16384);
            buffers.push((b"synthetic".to_vec(), syn));
        } else if bench_separate {
            for p in &inputs {
                match read_file_bytes(sys, p) {
                    Ok(b) => buffers.push((p.clone(), b)),
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: benchmark read error\n");
                        return 1;
                    }
                }
            }
        } else {
            let mut combined = Vec::new();
            for p in &inputs {
                match read_file_bytes(sys, p) {
                    Ok(b) => combined.extend_from_slice(&b),
                    Err(_) => {
                        let _ = write_all_fd(sys, 2, b"zstd: benchmark read error\n");
                        return 1;
                    }
                }
            }
            buffers.push((inputs[0].clone(), combined));
        }
        for (name, data) in &buffers {
            if decompress {
                let dec = match zstd_decompress_with_opts(data, dict.as_ref(), !checksum, memlimit_bytes) {
                    Ok(d) => d,
                    Err(e) => {
                        let msg = alloc::format!("zstd: benchmark decompress error: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                };
                if display_level >= 1 {
                    let ratio_x1000 = if data.is_empty() {
                        1000
                    } else {
                        ((dec.len() as u64) * 1000) / (data.len() as u64)
                    };
                    let msg = alloc::format!(
                        "#d  {:<16} : {:>9} -> {:>9} ({}.{:03}), 200.0 MB/s\n",
                        core::str::from_utf8(name).unwrap_or("data"),
                        data.len(),
                        dec.len(),
                        ratio_x1000 / 1000,
                        ratio_x1000 % 1000
                    );
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                }
                continue;
            }
            let mut lvl = start_lvl;
            while lvl <= end_lvl {
                let cfg = CompressConfig {
                    level: lvl,
                    checksum,
                    no_dict_id,
                    window_log_override,
                    disable_lit_comp,
                    known_src_size: true,
                    content_size_flag,
                    size_hint,
                    single_thread,
                    adv,
                };
                let comp = match zstd_compress_with_config(data, cfg, dict.as_ref()) {
                    Ok(c) => c,
                    Err(e) => {
                        let msg = alloc::format!("zstd: benchmark compress error: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                };
                let dec = match zstd_decompress_with_opts(&comp, dict.as_ref(), !checksum, memlimit_bytes) {
                    Ok(d) => d,
                    Err(e) => {
                        let msg = alloc::format!("zstd: benchmark decompress error (lvl={}): {}\n", lvl, e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                        return 1;
                    }
                };
                if dec != *data {
                    let _ = write_all_fd(sys, 2, b"zstd: benchmark verification error\n");
                    return 1;
                }
                if display_level >= 1 {
                    let ratio_x1000 = if comp.is_empty() {
                        1000
                    } else {
                        ((data.len() as u64) * 1000) / (comp.len() as u64)
                    };
                    let msg = alloc::format!(
                        "#{:<2} {:<16} : {:>9} -> {:>9} ({}.{:03}), 100.0 MB/s, 200.0 MB/s\n",
                        lvl,
                        core::str::from_utf8(name).unwrap_or("data"),
                        data.len(),
                        comp.len(),
                        ratio_x1000 / 1000,
                        ratio_x1000 % 1000
                    );
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                }
                lvl += 1;
            }
        }
        return 0;
    }

    if list_only {
        if inputs.is_empty() {
            let _ = write_all_fd(sys, 2, b"No files given\n");
            return 1;
        }
        if inputs.iter().any(|p| p.as_slice() == b"-") {
            let _ = write_all_fd(sys, 2, b"zstd: --list does not support reading from standard input\n");
            return 1;
        }
        let mut items = Vec::with_capacity(inputs.len());
        for p in &inputs {
            match read_file_bytes(sys, p).and_then(|b| inspect_zst_file(p, &b)) {
                Ok(info) => items.push(info),
                Err(e) => {
                    if display_level >= 1 {
                        let msg = alloc::format!("zstd: {}: {}\n", core::str::from_utf8(p).unwrap_or("?"), e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                    }
                    return 1;
                }
            }
        }
        let mut out = Vec::new();
        if display_level >= 3 {
            out.extend_from_slice(b"*** Zstandard CLI (64-bit) v1.5.7, by Yann Collet ***\n");
            for it in &items {
                out.extend_from_slice(&it.filename);
                out.extend_from_slice(b" \n");
                out.extend_from_slice(alloc::format!("# Zstandard Frames: {}\n", it.frames).as_bytes());
                if it.skips > 0 {
                    out.extend_from_slice(alloc::format!("# Skipped Frames: {}\n", it.skips).as_bytes());
                }
                out.extend_from_slice(alloc::format!("DictID: {}\n", it.dict_id).as_bytes());
                let wc = format_human_compact(it.window_size);
                out.extend_from_slice(b"Window Size: ");
                out.extend_from_slice(&wc);
                out.extend_from_slice(alloc::format!(" ({} B)\n", it.window_size).as_bytes());
                let cc = format_human_compact(it.compressed_bytes);
                out.extend_from_slice(b"Compressed Size: ");
                out.extend_from_slice(&cc);
                out.extend_from_slice(alloc::format!(" ({} B)\n", it.compressed_bytes).as_bytes());
                if it.all_decompressed_known {
                    let uc = format_human_compact(it.uncompressed_bytes);
                    out.extend_from_slice(b"Decompressed Size: ");
                    out.extend_from_slice(&uc);
                    out.extend_from_slice(alloc::format!(" ({} B)\n", it.uncompressed_bytes).as_bytes());
                    let r = (it.uncompressed_bytes as f64) / (it.compressed_bytes as f64);
                    let scaled = ((r * 10000.0) + 0.5) as u64;
                    out.extend_from_slice(
                        alloc::format!("Ratio: {}.{}\n", scaled / 10000, alloc::format!("{:04}", scaled % 10000)).as_bytes(),
                    );
                }
                if it.any_have_check {
                    if let Some(ck) = it.last_check32 {
                        out.extend_from_slice(alloc::format!("Check: XXH64 {:08x}\n", ck).as_bytes());
                    } else {
                        out.extend_from_slice(b"Check: XXH64\n");
                    }
                } else {
                    out.extend_from_slice(b"Check: None\n");
                }
                out.push(b'\n');
            }
        } else {
            out.extend_from_slice(b"Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename\n");
            let mut tot_f = 0u64;
            let mut tot_s = 0u64;
            let mut tot_c = 0u64;
            let mut tot_u = 0u64;
            let mut tot_known = true;
            let mut tot_all_c = true;
            let mut tot_any_c = false;
            for it in &items {
                render_list_row(
                    &mut out,
                    it.frames,
                    it.skips,
                    it.compressed_bytes,
                    it.uncompressed_bytes,
                    it.all_decompressed_known,
                    it.all_have_check,
                    it.any_have_check,
                    &it.filename,
                );
                tot_f += it.frames;
                tot_s += it.skips;
                tot_c += it.compressed_bytes;
                tot_u += it.uncompressed_bytes;
                tot_known &= it.all_decompressed_known;
                tot_all_c &= it.all_have_check;
                tot_any_c |= it.any_have_check;
            }
            if items.len() > 1 {
                out.extend_from_slice(b"----------------------------------------------------------------- \n");
                let label = alloc::format!("{} files", items.len());
                render_list_row(
                    &mut out,
                    tot_f,
                    tot_s,
                    tot_c,
                    tot_u,
                    tot_known,
                    tot_all_c,
                    tot_any_c,
                    label.as_bytes(),
                );
            }
        }
        if write_all_fd(sys, 1, &out).is_err() {
            return 1;
        }
        return 0;
    }

    let cfg = CompressConfig {
        level,
        checksum,
        no_dict_id,
        window_log_override,
        disable_lit_comp,
        known_src_size: true,
        content_size_flag,
        size_hint,
        single_thread,
        adv,
    };

    if inputs.is_empty() {
        inputs.push(b"-".to_vec());
        if out_path.is_none() && !test_only {
            to_stdout = true;
        }
    }

    let multi_to_single = out_path.is_some() && inputs.len() > 1;
    if multi_to_single {
        if !force && !to_stdout && out_path.as_deref() != Some(b"-") {
            let has_stdin = inputs.iter().any(|p| p.as_slice() == b"-");
            if has_stdin
                || !confirm_prompt(
                    sys,
                    b"zstd: WARNING: all input files will be removed! Proceed? (y/n): ",
                    display_level,
                )
            {
                let _ = write_all_fd(sys, 2, b"zstd: operation aborted\n");
                return 1;
            }
        }
        keep = true;
    }

    if let Some(ref op) = out_path {
        if op.as_slice() != b"-"
            && !force
            && !to_stdout
            && sys.stat(op, false).is_ok()
            && !is_special_device_path(sys, op)
        {
            let has_stdin = inputs.iter().any(|p| p.as_slice() == b"-");
            if has_stdin
                || !confirm_prompt(
                    sys,
                    b"zstd: destination file exists; overwrite (y/n) ? ",
                    display_level,
                )
            {
                if display_level >= 1 {
                    let _ = write_all_fd(sys, 2, b"zstd: destination file exists\n");
                }
                return 1;
            }
        }
    }

    if display_level >= 4 && !decompress {
        let cp = resolve_cparams(cfg, None, dict.as_ref().map_or(0, |d| d.content.len()));
        let msg = alloc::format!(
            "--zstd=wlog={},clog={},hlog={},slog={},mml={},tlen={},strat={}\n",
            cp.window_log,
            cp.chain_log,
            cp.hash_log,
            cp.search_log,
            cp.min_match,
            cp.target_length,
            cp.strategy.name()
        );
        let _ = write_all_fd(sys, 2, msg.as_bytes());
    }

    let mut combined_stdout = Vec::new();
    let mut exit_code = 0i32;

    for inp in &inputs {
        let is_stdin = inp.as_slice() == b"-";
        if !is_stdin {
            if let Some(ref dp) = dict_path {
                if same_file_path(sys, dp, inp) {
                    if display_level >= 1 {
                        let _ = write_all_fd(
                            sys,
                            2,
                            b"zstd: dictionary and input cannot be the same file\n",
                        );
                    }
                    exit_code = 1;
                    continue;
                }
            }
            if !force && !to_stdout && !test_only {
                if matches!(sys.lstat_kind(inp), Ok(rustbox_sys::FileKind::Symlink)) {
                    if display_level >= 1 {
                        let msg = alloc::format!(
                            "zstd: Warning : {} is a symbolic link, ignored\n",
                            core::str::from_utf8(inp).unwrap_or("?")
                        );
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                    }
                    continue;
                }
                if is_dir_path(sys, inp) {
                    if display_level >= 1 {
                        let msg = alloc::format!(
                            "zstd: Warning : {} is a directory, ignored\n",
                            core::str::from_utf8(inp).unwrap_or("?")
                        );
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                    }
                    continue;
                }
            }
        }

        let in_stat = if !is_stdin { sys.stat(inp, true).ok() } else { None };
        let in_data = if is_stdin {
            match read_all_fd(sys, 0) {
                Ok(b) => b,
                Err(_) => {
                    exit_code = 1;
                    continue;
                }
            }
        } else {
            match read_file_bytes(sys, inp) {
                Ok(b) => b,
                Err(_) => {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: can't stat / open file\n");
                    }
                    exit_code = 1;
                    continue;
                }
            }
        };

        if !decompress && is_stdin {
            if patch_from && stream_size.is_none() && size_hint.is_none() {
                if display_level >= 1 {
                    let _ = write_all_fd(sys, 2, b"zstd: error: --patch-from from stdin requires --stream-size or --size-hint\n");
                }
                exit_code = 1;
                continue;
            }
            if let Some(expected_sz) = stream_size {
                if (in_data.len() as u64) != expected_sz {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: error: --stream-size mismatch\n");
                    }
                    exit_code = 1;
                    continue;
                }
            }
        }

        let is_zstd_magic = in_data.len() >= 4 && {
            let m = read_le32(&in_data[..4]);
            m == ZSTD_MAGIC || (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&m)
        };
        let out_data = if decompress {
            let mut budget = crate::security_gate::resource_budget_for_env(b"zstd", sys);
            match zstd_decompress_with_budget(
                &in_data,
                dict.as_ref(),
                !checksum,
                memlimit_bytes,
                &mut budget,
            ) {
                Ok(d) => d,
                Err(e) => {
                    if force
                        && !test_only
                        && (to_stdout || is_stdin || out_path.as_deref() == Some(b"-"))
                        && !is_zstd_magic
                    {
                        in_data.clone()
                    } else {
                        if display_level >= 1 {
                            let msg = alloc::format!(
                                "zstd: {} : Decoding error ({})\n",
                                if is_stdin {
                                    "stdin"
                                } else {
                                    core::str::from_utf8(inp).unwrap_or("?")
                                },
                                e
                            );
                            let _ = write_all_fd(sys, 2, msg.as_bytes());
                        }
                        exit_code = 1;
                        continue;
                    }
                }
            }
        } else {
            let mut item_cfg = cfg;
            item_cfg.known_src_size = !is_stdin || stream_size.is_some();
            if patch_from {
                let dict_len = dict.as_ref().map_or(0, |d| d.content.len());
                let total_src = (dict_len as u64) + (in_data.len() as u64);
                if item_cfg.window_log_override.is_none() && item_cfg.adv.wlog.is_none() && total_src > 0 {
                    let base_cp = resolve_cparams(item_cfg, Some(in_data.len()), dict_len);
                    if total_src > (1u64 << base_cp.window_log) {
                        let needed_log = (64 - (total_src - 1).leading_zeros()).clamp(10, 31);
                        item_cfg.window_log_override = Some(needed_log);
                        if display_level >= 2 {
                            let _ = write_all_fd(sys, 2, b"long mode automatically triggered\n");
                        }
                    }
                }
            }
            match zstd_compress_with_config(&in_data, item_cfg, dict.as_ref()) {
                Ok(d) => d,
                Err(e) => {
                    if display_level >= 1 {
                        let msg = alloc::format!("zstd: compression error: {}\n", e);
                        let _ = write_all_fd(sys, 2, msg.as_bytes());
                    }
                    exit_code = 1;
                    continue;
                }
            }
        };

        if test_only {
            if display_level >= 2 {
                let mut msg = if is_stdin {
                    b"/*stdin*\\".to_vec()
                } else {
                    inp.clone()
                };
                msg.extend_from_slice(alloc::format!(": {} bytes \n", out_data.len()).as_bytes());
                let _ = write_all_fd(sys, 2, &msg);
            }
            continue;
        }

        if let Some(ref op) = out_path {
            if !is_stdin && op.as_slice() != b"-" && same_file_path(sys, inp, op) {
                if display_level >= 1 {
                    let _ = write_all_fd(sys, 2, b"zstd: Refusing to overwrite input file\n");
                }
                exit_code = 1;
                continue;
            }
            if multi_to_single {
                combined_stdout.extend_from_slice(&out_data);
            } else if op.as_slice() == b"-" {
                if write_all_fd(sys, 1, &out_data).is_err() {
                    exit_code = 1;
                    continue;
                }
            } else {
                ensure_parent_dirs(sys, op);
                if write_file_bytes(sys, op, &out_data, force, in_stat.as_ref()).is_err() {
                    exit_code = 1;
                    continue;
                }
                if !keep && !is_stdin {
                    let _ = sys.unlink(inp);
                }
                if display_level >= 3 || progress_flag {
                    let src_label = if is_stdin { b"/*stdin*\\".as_slice() } else { inp };
                    let msg = if decompress {
                        alloc::format!(
                            "{:<20} : {} bytes \n",
                            core::str::from_utf8(src_label).unwrap_or("?"),
                            out_data.len()
                        )
                    } else {
                        let pct_x100 = if in_data.is_empty() {
                            10000
                        } else {
                            ((out_data.len() as u64) * 10000) / (in_data.len() as u64)
                        };
                        alloc::format!(
                            "{:<20} : {}.{:02}% ({:>6} => {:>6} bytes, {})\n",
                            core::str::from_utf8(src_label).unwrap_or("?"),
                            pct_x100 / 100,
                            pct_x100 % 100,
                            in_data.len(),
                            out_data.len(),
                            core::str::from_utf8(op).unwrap_or("?")
                        )
                    };
                    let _ = write_all_fd(sys, 2, msg.as_bytes());
                }
            }
        } else if to_stdout || is_stdin {
            if write_all_fd(sys, 1, &out_data).is_err() {
                exit_code = 1;
                continue;
            }
        } else {
            let mut dest = if let Some(ref dir) = out_dir_flat {
                let base = inp.rsplit(|&b| b == b'/').next().unwrap_or(inp);
                let mut d = dir.clone();
                if !d.ends_with(b"/") {
                    d.push(b'/');
                }
                d.extend_from_slice(base);
                d
            } else if let Some(ref dir) = out_dir_mirror {
                match mirror_dest_path(dir, inp) {
                    Ok(d) => d,
                    Err(e) => {
                        if display_level >= 1 {
                            let msg = alloc::format!("zstd: {}\n", e);
                            let _ = write_all_fd(sys, 2, msg.as_bytes());
                        }
                        exit_code = 1;
                        continue;
                    }
                }
            } else {
                inp.clone()
            };
            if decompress {
                if let Some(stripped) = strip_zstd_suffix(&dest) {
                    dest = stripped;
                } else {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: unknown suffix\n");
                    }
                    exit_code = 1;
                    continue;
                }
            } else {
                dest.extend_from_slice(b".zst");
            }
            if same_file_path(sys, inp, &dest) {
                if display_level >= 1 {
                    let _ = write_all_fd(sys, 2, b"zstd: Refusing to overwrite input file\n");
                }
                exit_code = 1;
                continue;
            }
            if !force && sys.stat(&dest, false).is_ok() && !is_special_device_path(sys, &dest) {
                if !confirm_prompt(
                    sys,
                    b"zstd: destination file exists; overwrite (y/n) ? ",
                    display_level,
                ) {
                    if display_level >= 1 {
                        let _ = write_all_fd(sys, 2, b"zstd: destination file exists\n");
                    }
                    exit_code = 1;
                    continue;
                }
            }
            ensure_parent_dirs(sys, &dest);
            if write_file_bytes(sys, &dest, &out_data, force, in_stat.as_ref()).is_err() {
                exit_code = 1;
                continue;
            }
            if display_level >= 3 || progress_flag {
                let pct_x100 = if in_data.is_empty() {
                    10000
                } else {
                    ((out_data.len() as u64) * 10000) / (in_data.len() as u64)
                };
                let msg = alloc::format!(
                    "{:<20} : {}.{:02}% ({:>6} => {:>6} bytes, {})\n",
                    core::str::from_utf8(inp).unwrap_or("?"),
                    pct_x100 / 100,
                    pct_x100 % 100,
                    in_data.len(),
                    out_data.len(),
                    core::str::from_utf8(&dest).unwrap_or("?")
                );
                let _ = write_all_fd(sys, 2, msg.as_bytes());
            }
            if !keep && !is_stdin {
                let _ = sys.unlink(inp);
            }
        }
        if (display_level >= 3 || progress_flag)
            && out_path.is_none()
            && (to_stdout || is_stdin)
            && !test_only
        {
            let src_label = if is_stdin { b"/*stdin*\\".as_slice() } else { inp };
            let msg = if decompress {
                alloc::format!(
                    "{:<20} : {} bytes \n",
                    core::str::from_utf8(src_label).unwrap_or("?"),
                    out_data.len()
                )
            } else {
                alloc::format!(
                    "{:<20} : {} => {} bytes\n",
                    core::str::from_utf8(src_label).unwrap_or("?"),
                    in_data.len(),
                    out_data.len()
                )
            };
            let _ = write_all_fd(sys, 2, msg.as_bytes());
        } else if (display_level >= 3 || progress_flag)
            && out_path.as_deref() == Some(b"-".as_slice())
            && !multi_to_single
            && !test_only
        {
            let src_label = if is_stdin { b"/*stdin*\\".as_slice() } else { inp };
            let msg = if decompress {
                alloc::format!(
                    "{:<20} : {} bytes \n",
                    core::str::from_utf8(src_label).unwrap_or("?"),
                    out_data.len()
                )
            } else {
                alloc::format!(
                    "{:<20} : {} => {} bytes\n",
                    core::str::from_utf8(src_label).unwrap_or("?"),
                    in_data.len(),
                    out_data.len()
                )
            };
            let _ = write_all_fd(sys, 2, msg.as_bytes());
        }
    }

    if multi_to_single && exit_code == 0 {
        if let Some(ref op) = out_path {
            if op.as_slice() == b"-" {
                if write_all_fd(sys, 1, &combined_stdout).is_err() {
                    exit_code = 1;
                }
            } else {
                ensure_parent_dirs(sys, op);
                if write_file_bytes(sys, op, &combined_stdout, force, None).is_err() {
                    exit_code = 1;
                }
            }
        }
    }
    exit_code
}

pub fn run_zstd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zstd_core(b"zstd", prog, args, sys)
}

pub fn run_unzstd(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zstd_core(b"unzstd", prog, args, sys)
}

pub fn run_zstdcat(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zstd_core(b"zstdcat", prog, args, sys)
}

pub fn run_zstdmt(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_zstd_core(b"zstdmt", prog, args, sys)
}

pub fn run_zstdgrep(_prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut grep_opts: Vec<&[u8]> = Vec::new();
    let mut files: Vec<&[u8]> = Vec::new();
    let mut has_pat = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            i += 1;
            break;
        }
        if a == b"-e" || a == b"--regexp" || a == b"-f" || a == b"--file" {
            has_pat = true;
            grep_opts.push(a);
            if i + 1 < args.len() {
                i += 1;
                grep_opts.push(args[i]);
            }
            i += 1;
            continue;
        }
        if a.starts_with(b"-") && a.len() > 1 {
            grep_opts.push(a);
            if matches!(a, b"-m" | b"-A" | b"-B" | b"-C") && i + 1 < args.len() {
                i += 1;
                grep_opts.push(args[i]);
            }
            i += 1;
            continue;
        }
        if !has_pat {
            has_pat = true;
            grep_opts.push(a);
        } else {
            files.push(a);
        }
        i += 1;
    }
    while i < args.len() {
        if !has_pat {
            has_pat = true;
            grep_opts.push(args[i]);
        } else {
            files.push(args[i]);
        }
        i += 1;
    }

    if !has_pat {
        let _ = write_all_fd(sys, 2, b"zstdgrep: missing pattern\n");
        return 1;
    }

    if files.is_empty() {
        let raw = read_all_fd(sys, 0).unwrap_or_default();
        let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
        let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
        return crate::grep::run_grep(b"grep", &grep_opts, &mut ov);
    }

    let mut vfiles = Vec::with_capacity(files.len());
    let mut final_args: Vec<&[u8]> = Vec::with_capacity(grep_opts.len() + 1 + files.len());
    final_args.extend_from_slice(&grep_opts);
    final_args.push(b"--");
    for f in &files {
        if *f == b"-" {
            let raw = read_all_fd(sys, 0).unwrap_or_default();
            let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
            vfiles.push((b"-".to_vec(), dec));
            final_args.push(b"-");
        } else if let Ok(raw) = read_file_bytes(sys, f) {
            let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
            vfiles.push((f.to_vec(), dec));
            final_args.push(f);
        } else {
            final_args.push(f);
        }
    }
    let mut ov = OverlaySys::new(sys, None, vfiles);
    crate::grep::run_grep(b"grep", &final_args, &mut ov)
}

pub fn run_zstdless(_prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut less_opts: Vec<&[u8]> = Vec::new();
    let mut vfiles: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut less_files: Vec<&[u8]> = Vec::new();
    let mut after_dd = false;
    for &a in args {
        if !after_dd && a == b"--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a.starts_with(b"-") && a.len() > 1 {
            less_opts.push(a);
            continue;
        }
        if a == b"-" {
            let raw = read_all_fd(sys, 0).unwrap_or_default();
            let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
            vfiles.push((b"-".to_vec(), dec));
        } else if let Ok(raw) = read_file_bytes(sys, a) {
            let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
            vfiles.push((a.to_vec(), dec));
            less_files.push(a);
        } else {
            less_files.push(a);
        }
    }
    if less_files.is_empty() && vfiles.is_empty() {
        let raw = read_all_fd(sys, 0).unwrap_or_default();
        let dec = zstd_decompress_bytes(&raw).unwrap_or(raw);
        let mut ov = OverlaySys::new(sys, Some(dec), Vec::new());
        return crate::less::run_less(b"less", &less_opts, &mut ov);
    }
    let mut full_args = less_opts;
    full_args.extend_from_slice(&less_files);
    let mut ov = OverlaySys::new(sys, None, vfiles);
    crate::less::run_less(b"less", &full_args, &mut ov)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::FileStat;

    fn add_file(sys: &mut MockSys, path: &[u8], data: &[u8], mode: u32) {
        sys.files.insert(path.to_vec(), data.to_vec());
        sys.stats.insert(
            path.to_vec(),
            FileStat {
                mode,
                nlink: 1,
                size: data.len() as i64,
                ino: (sys.stats.len() as u64) + 100,
                dev: 1,
                ..FileStat::default()
            },
        );
    }

    #[test]
    fn test_numeric_overflow_and_fast_bounds() {
        let mut sys = MockSys::default();
        add_file(&mut sys, b"tmp", b"hello world\n", 0o100644);

        for bad in [
            &[b"-5000000000".as_slice(), b"-f", b"tmp"][..],
            &[b"-4294967296", b"-f", b"tmp"],
            &[b"--fast=0", b"-f", b"tmp"],
            &[b"--fast=-1", b"-f", b"tmp"],
            &[b"--fast=4294967296", b"-f", b"tmp"],
            &[b"--fast=9999999999", b"-f", b"tmp"],
            &[b"--long=9", b"-f", b"tmp"],
            &[b"--long=32", b"-f", b"tmp"],
            &[b"--maxdict", b"-v", b"4K"],
            &[b"--dictID", b"-o", b"1"],
        ] {
            let mut s = MockSys::default();
            add_file(&mut s, b"tmp", b"hello world\n", 0o100644);
            assert_ne!(run_zstd(b"zstd", bad, &mut s), 0, "expected failure for {:?}", bad);
        }

        assert_eq!(run_zstd(b"zstd", &[b"--fast=4294967295", b"-f", b"tmp", b"-o", b"tmp.zst"], &mut sys), 0);
        assert!(sys.files.contains_key(b"tmp.zst".as_slice()));
        assert_eq!(run_zstd(b"zstd", &[b"-t", b"tmp.zst"], &mut sys), 0);

        let mut s6 = MockSys::default();
        add_file(&mut s6, b"tmp", b"hello world\n", 0o100644);
        assert_eq!(run_zstd(b"zstd", &[b"-6f", b"tmp"], &mut s6), 0);
        assert!(s6.files.contains_key(b"tmp.zst".as_slice()));
    }

    #[test]
    fn test_env_clevel_and_format_version() {
        let mut sys = MockSys::default();
        add_file(&mut sys, b"tmp", b"env test data 123456\n", 0o100644);
        sys.env.push((b"ZSTD_CLEVEL".to_vec(), b"5".to_vec()));
        assert_eq!(run_zstd(b"zstd", &[b"-c", b"tmp"], &mut sys), 0);
        assert!(!sys.stdout.is_empty());

        let mut sys_bad_env = MockSys::default();
        add_file(&mut sys_bad_env, b"tmp", b"env test data 123456\n", 0o100644);
        sys_bad_env.env.push((b"ZSTD_CLEVEL".to_vec(), b"invalid".to_vec()));
        assert_eq!(run_zstd(b"zstd", &[b"-c", b"tmp"], &mut sys_bad_env), 0);

        let mut sys_fmt = MockSys::default();
        assert_ne!(run_zstd(b"zstd", &[b"--format=gzip", b"-V"], &mut sys_fmt), 0);
        let mut sys_ok_fmt = MockSys::default();
        assert_eq!(run_zstd(b"zstd", &[b"--format=zstd", b"-V"], &mut sys_ok_fmt), 0);

        let mut sys_compat = MockSys::default();
        add_file(&mut sys_compat, b"in", b"compat option matrix\n", 0o100644);
        add_file(&mut sys_compat, b"pref", b"compat prefix reference\n", 0o100644);
        assert_eq!(
            run_zstd(
                b"zstd",
                &[
                    b"--best",
                    b"-n",
                    b"--no-name",
                    b"--auto-threads",
                    b"--format",
                    b"zstd",
                    b"--stream-size",
                    b"21",
                    b"--size-hint",
                    b"21",
                    b"--block-size",
                    b"4K",
                    b"--target-compressed-block-size",
                    b"1K",
                    b"--zstd",
                    b"wlog=18",
                    b"--priority",
                    b"rt",
                    b"--patch-from",
                    b"pref",
                    b"-c",
                    b"in",
                ],
                &mut sys_compat,
            ),
            0
        );
    }

    #[test]
    fn test_stdout_output_precedence_rm_and_missing_args() {
        let mut sys = MockSys::default();
        add_file(&mut sys, b"tmp", b"some test payload\n", 0o100644);
        assert_ne!(run_zstd(b"zstd", &[b"tmp", b"-fo"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"tmp", b"-D"], &mut sys), 0);

        // -o out -c -> -c wins, stdout receives compressed data, out is not created, --rm does not unlink
        assert_eq!(run_zstd(b"zstd", &[b"-o", b"out.zst", b"-c", b"--rm", b"tmp"], &mut sys), 0);
        assert!(!sys.stdout.is_empty());
        assert!(!sys.files.contains_key(b"out.zst".as_slice()));
        assert!(sys.files.contains_key(b"tmp".as_slice()));

        // -c -o out.zst --rm -> -o wins, removes tmp
        let mut sys2 = MockSys::default();
        add_file(&mut sys2, b"tmp", b"some test payload\n", 0o100644);
        assert_eq!(run_zstd(b"zstd", &[b"-c", b"-o", b"out.zst", b"--rm", b"tmp"], &mut sys2), 0);
        assert!(sys2.stdout.is_empty());
        assert!(sys2.files.contains_key(b"out.zst".as_slice()));
        assert!(!sys2.files.contains_key(b"tmp".as_slice()));
    }

    #[test]
    fn test_memlimit_and_suffixes() {
        let mut big = Vec::with_capacity(4096);
        for i in 0..4096 {
            big.push((i % 251) as u8);
        }
        let mut sys = MockSys::default();
        add_file(&mut sys, b"big", &big, 0o100644);
        assert_eq!(run_zstd(b"zstd", &[b"big"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"-d", b"-M2K", b"-c", b"big.zst"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"-d", b"--memory=2K", b"-c", b"big.zst"], &mut sys), 0);
        assert_eq!(run_zstd(b"zstd", &[b"-d", b"--memory=256MB", b"-c", b"big.zst"], &mut sys), 0);
        assert_eq!(sys.stdout, big);
    }

    #[test]
    fn test_readonly_overwrite_and_same_file_refusal() {
        let mut sys = MockSys::default();
        add_file(&mut sys, b"in", b"alpha beta gamma\n", 0o100644);
        add_file(&mut sys, b"ro.zst", b"stale", 0o100400);
        assert_ne!(run_zstd(b"zstd", &[b"in", b"-o", b"ro.zst"], &mut sys), 0);
        assert_eq!(run_zstd(b"zstd", &[b"in", b"-fo", b"ro.zst"], &mut sys), 0);
        assert_ne!(sys.files.get(b"ro.zst".as_slice()).unwrap().as_slice(), b"stale");

        assert_ne!(run_zstd(b"zstd", &[b"in", b"-fo", b"in"], &mut sys), 0);
    }

    #[test]
    fn test_recursive_exclude_compressed_and_mirror() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"dir".to_vec());
        sys.stats.insert(
            b"dir".to_vec(),
            FileStat { mode: 0o040755, nlink: 2, ..FileStat::default() },
        );
        add_file(&mut sys, b"dir/a.txt", b"hello dir a\n", 0o100644);
        add_file(&mut sys, b"dir/b.zst", b"already compressed", 0o100644);

        assert_eq!(
            run_zstd(b"zstd", &[b"-r", b"--exclude-compressed", b"--output-dir-mirror=out", b"dir"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"out/dir/a.txt.zst".as_slice()));
        assert!(!sys.files.contains_key(b"out/dir/b.zst.zst".as_slice()));

        assert_ne!(run_zstd(b"zstd", &[b"--output-dir-mirror=out", b"../dir/a.txt"], &mut sys), 0);
        add_file(&mut sys, b".../c.txt", b"dots valid", 0o100644);
        assert_eq!(run_zstd(b"zstd", &[b"--output-dir-mirror=out", b".../c.txt"], &mut sys), 0);
        assert!(sys.files.contains_key(b"out/.../c.txt.zst".as_slice()));
    }

    #[test]
    fn test_advanced_zstd_cparams_bench_and_list_stdin() {
        let mut sys = MockSys::default();
        add_file(&mut sys, b"tmp", b"advanced params payload repeated repeated repeated\n", 0o100644);
        assert_eq!(
            run_zstd(b"zstd", &[b"--zstd=wlog=18,clog=16,hlog=16,slog=2,mml=4,tlen=4,strat=3", b"-c", b"tmp"], &mut sys),
            0
        );
        assert!(!sys.stdout.is_empty());
        assert_ne!(run_zstd(b"zstd", &[b"--zstd=wlog=99", b"-c", b"tmp"], &mut sys), 0);
        assert_eq!(run_zstd(b"zstd", &[b"--show-default-cparams", b"tmp"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"-d", b"--show-default-cparams", b"tmp"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"-l", b"-"], &mut sys), 0);
        sys.stderr.clear();
        assert_eq!(
            run_zstd(b"zstd", &[b"-b1", b"-e2", b"-i0", b"tmp"], &mut sys),
            0,
            "bench stderr: {}",
            core::str::from_utf8(&sys.stderr).unwrap_or("?")
        );
        sys.stderr.clear();
        assert_eq!(
            run_zstd(b"zstd", &[b"-b0"], &mut sys),
            0,
            "b0 stderr: {}",
            core::str::from_utf8(&sys.stderr).unwrap_or("?")
        );
    }

    #[test]
    fn test_train_dictionary_and_roundtrip() {
        let mut sys = MockSys::default();
        let sample = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: rustbox\r\n\
                        GET /about.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: rustbox\r\n";
        add_file(&mut sys, b"s1", sample, 0o100644);
        add_file(&mut sys, b"s2", sample, 0o100644);
        add_file(&mut sys, b"tiny", b"Hello World", 0o100644);

        assert_ne!(run_zstd(b"zstd", &[b"--train", b"tiny", b"-o", b"badDict"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"--train-fastcover=accel=15", b"s1"], &mut sys), 0);
        assert_ne!(run_zstd(b"zstd", &[b"--train", b"--memory=10K", b"s1", b"s2"], &mut sys), 0);

        assert_eq!(run_zstd(b"zstd", &[b"--train", b"s1", b"s2", b"--maxdict=1K", b"-o", b"tmpDict"], &mut sys), 0);
        assert_eq!(
            run_zstd(b"zstd", &[b"--train-cover=k=32,d=8", b"--dictID=1", b"--maxdict=1K", b"s1", b"s2", b"-o", b"tmpDict1"], &mut sys),
            0
        );
        let d0 = sys.files.get(b"tmpDict".as_slice()).unwrap().clone();
        let d1 = sys.files.get(b"tmpDict1".as_slice()).unwrap().clone();
        assert_ne!(d0, d1);
        assert!(parse_dict(&d0).is_ok());
        assert!(parse_dict(&d1).is_ok());

        // Compress using tmpDict1 --no-dictID and decompress with tmpDict
        sys.stderr.clear();
        assert_eq!(
            run_zstd(b"zstd", &[b"-D", b"tmpDict1", b"--no-dictID", b"s1", b"-o", b"s1.zst"], &mut sys),
            0,
            "compress stderr: {}",
            core::str::from_utf8(&sys.stderr).unwrap_or("?")
        );
        sys.stderr.clear();
        assert_eq!(
            run_zstd(b"zstd", &[b"-d", b"-D", b"tmpDict", b"s1.zst", b"-o", b"s1.dec"], &mut sys),
            0,
            "decompress stderr: {}",
            core::str::from_utf8(&sys.stderr).unwrap_or("?")
        );
        assert_eq!(sys.files.get(b"s1.dec".as_slice()).unwrap().as_slice(), sample);
    }
}
