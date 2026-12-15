use alloc::vec::Vec;

use crate::error::Error;

const MIN_MATCH: usize = 4;
const MAX_DISTANCE: usize = 65_535;
const LAST_LITERALS: usize = 5;
const MFLIMIT: usize = 12;

const HASH_LOG: u32 = 12;
const HASH_TABLE_SIZE: usize = 1 << HASH_LOG;

const HC_HASH_LOG: u32 = 15;
const HC_HASH_TABLE_SIZE: usize = 1 << HC_HASH_LOG;

const HASH_EMPTY: u32 = u32::MAX;

pub(crate) const HC_LEVEL_THRESHOLD: u8 = 3;

const OPT_LEVEL_THRESHOLD: u8 = 10;

#[inline]
#[allow(clippy::chunks_exact_to_as_chunks)]
fn match_forward(input: &[u8], a: usize, b: usize, a_limit: usize) -> usize {
    if a >= a_limit {
        return 0;
    }
    let cur = &input[a..a_limit];
    let old = &input[b..b + cur.len()];
    let mut len = 0usize;
    for (x, y) in cur.chunks_exact(8).zip(old.chunks_exact(8)) {
        let x = u64::from_le_bytes(x.try_into().unwrap_or([0; 8]));
        let y = u64::from_le_bytes(y.try_into().unwrap_or([0; 8]));
        let d = x ^ y;
        if d != 0 {
            return len + (d.trailing_zeros() as usize >> 3);
        }
        len += 8;
    }
    len + cur[len..]
        .iter()
        .zip(&old[len..])
        .take_while(|(x, y)| x == y)
        .count()
}

#[inline]
fn hc_hash4(bytes: [u8; 4]) -> usize {
    let v = u32::from_le_bytes(bytes);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - HC_HASH_LOG)) as usize
}

pub fn compress_bound(input_len: usize) -> usize {
    input_len + (input_len / 255) + 16
}

pub fn encode_block(input: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut table = FastTable::new();
    encode_block_fast_prefix(input, 0, &mut table, out, usize::MAX);
}

#[derive(Clone)]
pub(crate) struct FastTable {
    slots: [u32; HASH_TABLE_SIZE],
}

impl FastTable {
    pub(crate) fn new() -> Self {
        Self {
            slots: [HASH_EMPTY; HASH_TABLE_SIZE],
        }
    }

    pub(crate) fn clear(&mut self) {
        self.slots.fill(HASH_EMPTY);
    }

    pub(crate) fn rebase(&mut self, dropped: usize) {
        let d = u32::try_from(dropped).unwrap_or(u32::MAX);
        for s in &mut self.slots {
            *s = if *s == HASH_EMPTY || *s < d {
                HASH_EMPTY
            } else {
                *s - d
            };
        }
    }
}

#[inline(always)]
fn fast_hash(buf: &[u8], at: usize) -> usize {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    let v = u64::from_le_bytes(b) << 24;
    (v.wrapping_mul(889_523_592_379) >> (64 - HASH_LOG)) as usize
}

#[inline(always)]
fn read_u32(buf: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[at..at + 4]);
    u32::from_le_bytes(b)
}

pub(crate) fn encode_block_fast_prefix(
    buf: &[u8],
    start: usize,
    table: &mut FastTable,
    out: &mut Vec<u8>,
    max_out: usize,
) -> bool {
    let n = buf.len();
    if start >= n {
        return 0 < max_out;
    }
    let base = out.len();
    let close = |literals: &[u8], out: &mut Vec<u8>| {
        let l = literals.len();
        let len_bytes = if l >= 15 { (l - 15) / 255 + 1 } else { 0 };
        if out.len() - base + 1 + len_bytes + l >= max_out {
            return false;
        }
        emit_last_literals(literals, out);
        true
    };
    if n - start < MFLIMIT + 1 {
        return close(&buf[start..], out);
    }
    let table = &mut table.slots;

    let mut anchor: usize = start; // start of the current pending literal run

    let match_limit = n - MFLIMIT;
    let forward_limit = n - LAST_LITERALS;

    let mut next_ip = start;

    while next_ip <= match_limit {
        let mut ip = next_ip;
        let mut step = 1usize;
        let mut search_match_nb = 1u32 << 6; // skip-step accelerator

        let mut match_pos;
        loop {
            if ip > match_limit {
                return close(&buf[anchor..], out);
            }
            let seq = read_u32(buf, ip);
            let h = fast_hash(buf, ip);
            let candidate = table[h];
            table[h] = ip as u32;

            if candidate != HASH_EMPTY {
                let cand = candidate as usize;
                if cand < ip && ip - cand <= MAX_DISTANCE && read_u32(buf, cand) == seq {
                    match_pos = cand;
                    break;
                }
            }
            ip += step;
            step = (search_match_nb >> 6) as usize;
            search_match_nb += 1;
        }

        while ip > anchor && match_pos > 0 && buf[ip - 1] == buf[match_pos - 1] {
            ip -= 1;
            match_pos -= 1;
        }

        let match_len =
            MIN_MATCH + match_forward(buf, ip + MIN_MATCH, match_pos + MIN_MATCH, forward_limit);

        let literal_len = ip - anchor;
        let offset = (ip - match_pos) as u16;
        let match_excess = match_len - MIN_MATCH;
        emit_sequence(&buf[anchor..ip], literal_len, offset, match_excess, out);

        ip += match_len;
        anchor = ip;

        let seed = ip - 2;
        if seed + 8 <= n {
            table[fast_hash(buf, seed)] = seed as u32;
        }
        next_ip = ip;
    }

    close(&buf[anchor..], out)
}

pub fn encode_block_level(input: &[u8], out: &mut Vec<u8>, level: u8) {
    encode_block_level_dict(&[], input, out, level);
}

pub fn encode_block_level_dict(dict: &[u8], input: &[u8], out: &mut Vec<u8>, level: u8) {
    encode_block_tuned(dict, input, out, level, false)
}

pub fn encode_block_tuned(dict: &[u8], input: &[u8], out: &mut Vec<u8>, level: u8, favor_decode: bool) {
    if dict.is_empty() {
        if level < HC_LEVEL_THRESHOLD {
            encode_block(input, out);
        } else if level < OPT_LEVEL_THRESHOLD {
            encode_block_hc_dict(&[], input, out, level);
        } else {
            encode_block_optimal_dict(&[], input, out, level, favor_decode);
        }
        return;
    }
    if level < OPT_LEVEL_THRESHOLD {
        encode_block_hc_dict(dict, input, out, level);
    } else {
        encode_block_optimal_dict(dict, input, out, level, favor_decode);
    }
}

fn nb_attempts_for_level(level: u8) -> u32 {
    match level {
        0..=3 => 8,
        4 => 16,
        5 => 32,
        6 => 64,
        7 => 128,
        8 => 256,
        9 => 512,
        10 => 1024,
        11 => 2048,
        _ => 4096,
    }
}

const HC_CHAIN_SIZE: usize = 1 << 17;
const HC_CHAIN_MASK: usize = HC_CHAIN_SIZE - 1;

#[inline]
fn hc_insert(input: &[u8], p: usize, head: &mut [u32], chain: &mut [u32]) {
    let h = hc_hash4([input[p], input[p + 1], input[p + 2], input[p + 3]]);
    chain[p & HC_CHAIN_MASK] = head[h];
    head[h] = p as u32;
}

fn hc_longest_match(
    input: &[u8],
    pos: usize,
    head: &[u32],
    chain: &[u32],
    nb_attempts: u32,
    forward_limit: usize,
) -> Option<(usize, usize)> {
    let h = hc_hash4([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
    let mut cand = head[h];
    let min_pos = pos.saturating_sub(MAX_DISTANCE);

    let mut best_len = MIN_MATCH - 1;
    let mut best_pos = 0usize;
    let mut attempts = nb_attempts;

    while cand != HASH_EMPTY && attempts > 0 {
        let c = cand as usize;
        if c >= pos {
            cand = chain[c & HC_CHAIN_MASK];
            attempts -= 1;
            continue;
        }
        if c < min_pos {
            break; // chain is ordered newest->oldest; we've left the window.
        }
        if pos + best_len < forward_limit
            && input[c + best_len] == input[pos + best_len]
            && input[c] == input[pos]
        {
            let l = match_forward(input, pos, c, forward_limit);
            if l > best_len {
                best_len = l;
                best_pos = c;
                if pos + best_len >= forward_limit {
                    break; // cannot grow further
                }
            }
        }
        cand = chain[c & HC_CHAIN_MASK];
        attempts -= 1;
    }

    if best_len < MIN_MATCH {
        None
    } else {
        Some((best_pos, best_len))
    }
}

#[inline]
fn hc_resolve(
    input: &[u8],
    pos: usize,
    found: (usize, usize),
    anchor: usize,
) -> (usize, usize, usize) {
    let (mut mpos, mut mlen) = found;
    let mut spos = pos;
    while spos > anchor && mpos > 0 && input[spos - 1] == input[mpos - 1] {
        spos -= 1;
        mpos -= 1;
        mlen += 1;
    }
    (spos, mpos, mlen)
}

fn encode_block_hc_dict(dict: &[u8], input: &[u8], out: &mut Vec<u8>, level: u8) {
    out.clear();
    if input.is_empty() {
        return;
    }
    if input.len() < MFLIMIT + 1 {
        emit_last_literals(input, out);
        return;
    }

    let dict_len = dict.len();
    let buf: Vec<u8>;
    let input: &[u8] = if dict_len == 0 {
        input
    } else {
        let mut v = Vec::with_capacity(dict_len + input.len());
        v.extend_from_slice(dict);
        v.extend_from_slice(input);
        buf = v;
        &buf
    };

    let n = input.len();
    let nb_attempts = nb_attempts_for_level(level);

    let mut head = alloc::vec![HASH_EMPTY; HC_HASH_TABLE_SIZE];
    let mut chain = alloc::vec![HASH_EMPTY; n.min(HC_CHAIN_SIZE)];

    let match_limit = n - MFLIMIT; // last position a match may start at
    let hash_limit = n - MIN_MATCH - LAST_LITERALS; // last hashable position
    let forward_limit = n - LAST_LITERALS; // last 5 bytes stay literal

    let mut inserted_through: usize = 0;
    let mut anchor: usize = dict_len;
    let mut ip: usize = dict_len;

    macro_rules! insert_up_to {
        ($up_to:expr) => {{
            let up_to = $up_to;
            while inserted_through < up_to && inserted_through <= hash_limit {
                hc_insert(input, inserted_through, &mut head, &mut chain);
                inserted_through += 1;
            }
        }};
    }

    insert_up_to!(dict_len);

    while ip <= match_limit && ip <= hash_limit {
        insert_up_to!(ip + 1);

        let found = hc_longest_match(input, ip, &head, &chain, nb_attempts, forward_limit);
        let (mut cur_start, mut cur_mpos, mut cur_len) = match found {
            None => {
                ip += 1;
                continue;
            }
            Some(f) => hc_resolve(input, ip, f, anchor),
        };

        loop {
            let next = cur_start + 1;
            if next > match_limit || next > hash_limit {
                break;
            }
            insert_up_to!(next + 1);
            if let Some(f) =
                hc_longest_match(input, next, &head, &chain, nb_attempts, forward_limit)
            {
                let (ns, nmp, nl) = hc_resolve(input, next, f, anchor);
                if nl > cur_len {
                    cur_start = ns;
                    cur_mpos = nmp;
                    cur_len = nl;
                    continue;
                }
            }
            break;
        }

        let literal_len = cur_start - anchor;
        let offset = (cur_start - cur_mpos) as u16;
        let match_excess = cur_len - MIN_MATCH;
        emit_sequence(
            &input[anchor..cur_start],
            literal_len,
            offset,
            match_excess,
            out,
        );

        let match_end = cur_start + cur_len;
        insert_up_to!(match_end);

        anchor = match_end;
        ip = match_end;
    }

    emit_last_literals(&input[anchor..], out);
}

#[inline]
fn literals_price(litlen: usize) -> usize {
    let mut price = litlen;
    if litlen >= 15 {
        price += 1 + (litlen - 15) / 255;
    }
    price
}

#[inline]
fn marginal_literal_price(run: usize) -> usize {
    1 + (literals_price(run + 1) - literals_price(run) - 1)
}

#[inline]
fn sequence_overhead(mlen: usize) -> usize {
    let mut price = 1 + 2; // token + 16-bit offset
    if mlen >= ML_MASK_PLUS_MIN {
        price += 1 + (mlen - ML_MASK_PLUS_MIN) / 255;
    }
    price
}

const ML_MASK_PLUS_MIN: usize = 15 + MIN_MATCH;

const OPT_SUFFICIENT_LEN: usize = 64;
const OPT_WINDOW: usize = 16_384;

#[derive(Clone, Copy)]
struct OptStep {
    litlen: u32,
    match_pos: u32,
    match_len: u32,
}

fn encode_block_optimal_dict(dict: &[u8], input: &[u8], out: &mut Vec<u8>, level: u8, favor_decode: bool) {
    out.clear();
    if input.is_empty() {
        return;
    }
    if input.len() < MFLIMIT + 1 {
        emit_last_literals(input, out);
        return;
    }

    let dict_len = dict.len();
    let buf: Vec<u8>;
    let input: &[u8] = if dict_len == 0 {
        input
    } else {
        let mut v = Vec::with_capacity(dict_len + input.len());
        v.extend_from_slice(dict);
        v.extend_from_slice(input);
        buf = v;
        &buf
    };

    let n = input.len();
    let nb_attempts = nb_attempts_for_level(level);

    let mut head = alloc::vec![HASH_EMPTY; HC_HASH_TABLE_SIZE];
    let mut chain = alloc::vec![HASH_EMPTY; n.min(HC_CHAIN_SIZE)];

    let match_limit = n - MFLIMIT; // last position a match may start at
    let hash_limit = n - MIN_MATCH - LAST_LITERALS; // last hashable position
    let forward_limit = n - LAST_LITERALS; // last 5 bytes stay literal

    let win_cap = (forward_limit - dict_len).min(OPT_WINDOW);
    let mut price = alloc::vec![u32::MAX; win_cap + 1];
    let mut run = alloc::vec![0u32; win_cap + 1];
    let empty_step = OptStep {
        litlen: 0,
        match_pos: u32::MAX,
        match_len: 0,
    };
    let mut step = alloc::vec![empty_step; win_cap + 1];
    let mut path: Vec<OptStep> = Vec::new();

    let mut inserted_through = 0usize;
    macro_rules! insert_up_to {
        ($up_to:expr) => {{
            let up_to = $up_to;
            while inserted_through < up_to && inserted_through <= hash_limit {
                hc_insert(input, inserted_through, &mut head, &mut chain);
                inserted_through += 1;
            }
        }};
    }

    insert_up_to!(dict_len);

    let mut anchor = dict_len;
    let mut w_start = dict_len;
    while w_start < forward_limit {
        let w_end = (w_start + OPT_WINDOW).min(forward_limit);
        let w_len = w_end - w_start;
        price[..=w_len].fill(u32::MAX);
        run[..=w_len].fill(0);
        step[..=w_len].fill(empty_step);
        price[0] = 0;
        run[0] = (w_start - anchor) as u32;

        let mut off = 0usize;
        while off < w_len {
            let cur_price = price[off];
            if cur_price == u32::MAX {
                off += 1;
                continue;
            }
            let cur_run = run[off] as usize;
            let i = w_start + off;

            let lit_cost = cur_price.saturating_add(marginal_literal_price(cur_run) as u32);
            if lit_cost < price[off + 1] {
                price[off + 1] = lit_cost;
                run[off + 1] = (cur_run + 1) as u32;
                step[off + 1] = OptStep {
                    litlen: (cur_run + 1) as u32,
                    match_pos: u32::MAX,
                    match_len: 0,
                };
            }

            if i > match_limit || i > hash_limit || i + MIN_MATCH > w_end {
                off += 1;
                continue;
            }
            insert_up_to!(i + 1);
            let Some((best_pos, best_len)) =
                hc_longest_match(input, i, &head, &chain, nb_attempts, w_end)
            else {
                off += 1;
                continue;
            };

            if best_len >= OPT_SUFFICIENT_LEN {
                let end_off = off + best_len;
                let cost = cur_price
                    .saturating_add(u32::from(favor_decode))
                    .saturating_add(sequence_overhead(best_len) as u32);
                if cost < price[end_off] {
                    price[end_off] = cost;
                    run[end_off] = 0;
                    step[end_off] = OptStep {
                        litlen: cur_run as u32,
                        match_pos: best_pos as u32,
                        match_len: best_len as u32,
                    };
                }
                insert_up_to!(w_start + end_off);
                off = end_off;
                continue;
            }

            for mlen in MIN_MATCH..=best_len {
                let end_off = off + mlen;
                if end_off > w_len {
                    break;
                }
                let cost = cur_price
                    .saturating_add(u32::from(favor_decode))
                    .saturating_add(sequence_overhead(mlen) as u32);
                if cost < price[end_off] {
                    price[end_off] = cost;
                    run[end_off] = 0;
                    step[end_off] = OptStep {
                        litlen: cur_run as u32,
                        match_pos: best_pos as u32,
                        match_len: mlen as u32,
                    };
                }
            }
            off += 1;
        }

        path.clear();
        let mut pos = w_len;
        while pos > 0 {
            let s = step[pos];
            if s.match_pos == u32::MAX {
                pos -= 1;
            } else {
                path.push(s);
                pos -= s.match_len as usize;
            }
        }
        path.reverse();

        for s in &path {
            let litlen = s.litlen as usize;
            let mlen = s.match_len as usize;
            let match_start = anchor + litlen;
            let offset = (match_start - s.match_pos as usize) as u16;
            emit_sequence(
                &input[anchor..match_start],
                litlen,
                offset,
                mlen - MIN_MATCH,
                out,
            );
            anchor = match_start + mlen;
        }
        w_start = w_end;
    }
    emit_last_literals(&input[anchor..], out);
}

fn emit_sequence(
    literals: &[u8],
    literal_len: usize,
    offset: u16,
    match_excess: usize,
    out: &mut Vec<u8>,
) {
    let lit_high = if literal_len >= 15 {
        15u8
    } else {
        literal_len as u8
    };
    let match_low = if match_excess >= 15 {
        15u8
    } else {
        match_excess as u8
    };
    let token = (lit_high << 4) | match_low;
    out.push(token);

    if literal_len >= 15 {
        let mut rem = literal_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(literals);

    out.push((offset & 0xFF) as u8);
    out.push((offset >> 8) as u8);

    if match_excess >= 15 {
        let mut rem = match_excess - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
}

fn emit_last_literals(literals: &[u8], out: &mut Vec<u8>) {
    let literal_len = literals.len();
    let lit_high = if literal_len >= 15 {
        15u8
    } else {
        literal_len as u8
    };
    out.push(lit_high << 4);
    if literal_len >= 15 {
        let mut rem = literal_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(literals);
}

pub fn decode_block(input: &[u8], out: &mut Vec<u8>, raw_max: usize) -> Result<(), Error> {
    out.clear();
    decode_block_append(input, out, raw_max)
}

pub(crate) fn decode_block_append(
    input: &[u8],
    out: &mut Vec<u8>,
    raw_max: usize,
) -> Result<(), Error> {
    if input.is_empty() {
        return Ok(());
    }
    let limit = out.len().saturating_add(raw_max);
    out.reserve(
        raw_max
            .min(input.len().saturating_mul(255))
            .saturating_add(WILD),
    );
    let mut ip = 0usize;
    let n = input.len();

    loop {
        let Some(&token) = input.get(ip) else {
            return Err(Error::UnexpectedEnd);
        };
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = input.get(ip) else {
                    return Err(Error::UnexpectedEnd);
                };
                ip += 1;
                lit_len = lit_len.checked_add(b as usize).ok_or(Error::Corrupt)?;
                if b != 255 {
                    break;
                }
            }
        }

        if lit_len > 0 {
            if lit_len > n - ip {
                return Err(Error::UnexpectedEnd);
            }
            if lit_len > limit - out.len() {
                return Err(Error::Corrupt);
            }
            if lit_len <= WILD && n - ip >= WILD {
                let end = out.len() + lit_len;
                out.extend_from_slice(&load16(&input[ip..]));
                out.truncate(end);
            } else {
                out.extend_from_slice(&input[ip..ip + lit_len]);
            }
            ip += lit_len;
        }

        if ip == n {
            return Ok(());
        }
        if n - ip < 2 {
            return Err(Error::UnexpectedEnd);
        }
        let offset = (input[ip] as usize) | ((input[ip + 1] as usize) << 8);
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(Error::InvalidDistance);
        }

        let mut match_excess = (token & 0x0F) as usize;
        if match_excess == 15 {
            loop {
                let Some(&b) = input.get(ip) else {
                    return Err(Error::UnexpectedEnd);
                };
                ip += 1;
                match_excess = match_excess.checked_add(b as usize).ok_or(Error::Corrupt)?;
                if b != 255 {
                    break;
                }
            }
        }
        let match_len = MIN_MATCH + match_excess;
        if match_len > limit - out.len() {
            return Err(Error::Corrupt);
        }
        copy_match(out, offset, match_len);
    }
}

pub(crate) fn decode_block_into(
    input: &[u8],
    out: &mut [u8],
    raw_max: usize,
) -> Result<usize, Error> {
    debug_assert!(out.len() >= raw_max);
    if input.is_empty() {
        return Ok(0);
    }
    let limit = raw_max.min(out.len());
    let mut ip = 0usize;
    let mut op = 0usize;
    let n = input.len();

    loop {
        let Some(&token) = input.get(ip) else {
            return Err(Error::UnexpectedEnd);
        };
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = input.get(ip) else {
                    return Err(Error::UnexpectedEnd);
                };
                ip += 1;
                lit_len = lit_len.checked_add(b as usize).ok_or(Error::Corrupt)?;
                if b != 255 {
                    break;
                }
            }
        }

        if lit_len > 0 {
            if lit_len > n - ip {
                return Err(Error::UnexpectedEnd);
            }
            if lit_len > limit - op {
                return Err(Error::Corrupt);
            }
            if lit_len <= WILD && n - ip >= WILD && out.len() - op >= WILD {
                out[op..op + WILD].copy_from_slice(&input[ip..ip + WILD]);
            } else {
                out[op..op + lit_len].copy_from_slice(&input[ip..ip + lit_len]);
            }
            ip += lit_len;
            op += lit_len;
        }

        if ip == n {
            return Ok(op);
        }
        if n - ip < 2 {
            return Err(Error::UnexpectedEnd);
        }
        let offset = (input[ip] as usize) | ((input[ip + 1] as usize) << 8);
        ip += 2;
        if offset == 0 || offset > op {
            return Err(Error::InvalidDistance);
        }

        let mut match_excess = (token & 0x0F) as usize;
        if match_excess == 15 {
            loop {
                let Some(&b) = input.get(ip) else {
                    return Err(Error::UnexpectedEnd);
                };
                ip += 1;
                match_excess = match_excess.checked_add(b as usize).ok_or(Error::Corrupt)?;
                if b != 255 {
                    break;
                }
            }
        }
        let match_len = MIN_MATCH + match_excess;
        if match_len > limit - op {
            return Err(Error::Corrupt);
        }
        copy_match_within(out, op, offset, match_len);
        op += match_len;
    }
}

#[inline]
fn copy_match_within(out: &mut [u8], dst: usize, offset: usize, len: usize) {
    let start = dst - offset;
    if offset >= WILD && len <= 4 * WILD && out.len() - dst >= len + WILD {
        let mut i = 0;
        while i < len {
            out.copy_within(start + i..start + i + WILD, dst + i);
            i += WILD;
        }
    } else if offset >= len {
        out.copy_within(start..start + len, dst);
    } else if offset == 1 {
        let b = out[start];
        out[dst..dst + len].fill(b);
    } else if offset < WILD && out.len() - dst >= len + WILD {
        let mut p = [0u8; WILD];
        p[..offset].copy_from_slice(&out[start..dst]);
        for i in offset..WILD {
            p[i] = p[i - offset];
        }
        let step = WILD - WILD % offset;
        let mut i = 0;
        while i < len {
            out[dst + i..dst + i + WILD].copy_from_slice(&p);
            i += step;
        }
    } else {
        let end = dst + len;
        let mut pos = dst;
        while pos < end {
            let k = (end - pos).min(pos - start);
            out.copy_within(start..start + k, pos);
            pos += k;
        }
    }
}

const WILD: usize = 16;

#[inline(always)]
fn load16(s: &[u8]) -> [u8; WILD] {
    let mut v = [0u8; WILD];
    v.copy_from_slice(&s[..WILD]);
    v
}

#[inline]
pub(crate) fn copy_match(out: &mut Vec<u8>, offset: usize, len: usize) {
    let start = out.len() - offset;
    let end = out.len() + len;
    if offset >= WILD && len <= 4 * WILD {
        let mut src = start;
        while out.len() < end {
            let v = load16(&out[src..]);
            out.extend_from_slice(&v);
            src += WILD;
        }
        out.truncate(end);
    } else if offset >= len {
        out.extend_from_within(start..end - offset);
    } else if offset == 1 {
        let b = out[start];
        out.resize(end, b);
    } else if offset < WILD {
        let mut p = [0u8; WILD];
        p[..offset].copy_from_slice(&out[start..]);
        for i in offset..WILD {
            p[i] = p[i - offset];
        }
        let step = WILD - WILD % offset;
        while out.len() < end {
            let next = out.len() + step;
            out.extend_from_slice(&p);
            out.truncate(next);
        }
        out.truncate(end);
    } else {
        let mut remaining = len;
        while remaining > 0 {
            let chunk = remaining.min(out.len() - start);
            out.extend_from_within(start..start + chunk);
            remaining -= chunk;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(data: &[u8]) {
        let mut encoded = Vec::new();
        encode_block(data, &mut encoded);
        let mut decoded = Vec::new();
        decode_block(&encoded, &mut decoded, usize::MAX).expect("decode");
        assert_eq!(decoded, data);
    }

    fn round_trip_level(data: &[u8], level: u8) {
        let mut encoded = Vec::new();
        encode_block_level(data, &mut encoded, level);
        let mut decoded = Vec::new();
        decode_block(&encoded, &mut decoded, usize::MAX).expect("decode");
        assert_eq!(decoded, data, "round-trip mismatch at level {level}");
    }

    #[test]
    fn empty() {
        round_trip(&[]);
    }

    #[test]
    fn short() {
        round_trip(b"hello");
    }

    #[test]
    fn run() {
        let v = alloc::vec![b'a'; 1024];
        round_trip(&v);
    }

    #[test]
    fn repeated_text() {
        let mut v = Vec::new();
        for _ in 0..200 {
            v.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        round_trip(&v);
    }

    #[test]
    fn hc_round_trip_all_levels() {
        let mut text = Vec::new();
        for _ in 0..200 {
            text.extend_from_slice(b"the quick brown fox jumps over the lazy dog. ");
        }
        // Pseudo-random data exercises the no-match / chain-miss paths.
        let mut prng = Vec::new();
        let mut s: u32 = 0x1234_5678;
        for _ in 0..8192 {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
            prng.push((s >> 16) as u8);
        }
        for level in 0..=12u8 {
            round_trip_level(&text, level);
            round_trip_level(b"hello", level);
            round_trip_level(&[], level);
            round_trip_level(&alloc::vec![b'x'; 5000], level);
            round_trip_level(&prng, level);
        }
    }

    #[test]
    fn hc_not_worse_than_fast() {
        let mut v = Vec::new();
        for i in 0..5000u32 {
            v.extend_from_slice(&i.to_le_bytes());
            v.extend_from_slice(b"common suffix string here ");
        }
        let mut fast = Vec::new();
        encode_block(&v, &mut fast);
        let mut hc = Vec::new();
        encode_block_level(&v, &mut hc, 9);
        assert!(
            hc.len() <= fast.len(),
            "hc {} should be <= fast {}",
            hc.len(),
            fast.len()
        );
    }

    /// Walk an encoded block and assert it obeys the strict end-of-block rules
    /// the reference `lz4` decoder enforces: the last 5 bytes are literals, and
    /// no match starts within the final `MFLIMIT` (12) bytes of the block.
    ///
    /// `raw_len` is the decoded length (so we can compute output positions).
    fn assert_eob_rules(encoded: &[u8], raw_len: usize) {
        if encoded.is_empty() {
            assert_eq!(raw_len, 0);
            return;
        }
        let mut i = 0usize;
        let mut outpos = 0usize;
        let n = encoded.len();
        loop {
            let token = encoded[i];
            i += 1;
            let mut lit = (token >> 4) as usize;
            if lit == 15 {
                loop {
                    let b = encoded[i];
                    i += 1;
                    lit += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            i += lit;
            outpos += lit;
            if i == n {
                // Closing literal-only sequence: the spec requires the final
                // run be at least LAST_LITERALS bytes (unless the whole block
                // is shorter than that).
                if raw_len >= LAST_LITERALS {
                    assert!(
                        lit >= LAST_LITERALS,
                        "final literal run {lit} < {LAST_LITERALS}"
                    );
                }
                break;
            }
            // A match follows. Its start in the decoded stream is `outpos`.
            let match_start = outpos;
            assert!(
                match_start + MFLIMIT <= raw_len,
                "match starts at {match_start}, within MFLIMIT of end {raw_len}"
            );
            i += 2; // offset
            let mut ml = (token & 0x0F) as usize;
            if ml == 15 {
                loop {
                    let b = encoded[i];
                    i += 1;
                    ml += b as usize;
                    if b != 255 {
                        break;
                    }
                }
            }
            ml += MIN_MATCH;
            outpos += ml;
        }
        assert_eq!(outpos, raw_len, "decoded length mismatch");
    }

    #[test]
    fn end_of_block_rules_all_levels() {
        // Construct an input whose best parse lands a match right up against
        // the end of the block — exactly the case that previously produced a
        // block the reference decoder rejected (a match starting inside the
        // final MFLIMIT bytes).
        let mut v = Vec::new();
        for _ in 0..400 {
            v.extend_from_slice(b"alpha beta gamma delta epsilon ");
        }
        // Append a tail that repeats earlier content so a match is tempting at
        // the very end.
        v.extend_from_slice(b"alpha beta gamma delta epsilon");

        for level in 0..=12u8 {
            let mut enc = Vec::new();
            encode_block_level(&v, &mut enc, level);
            assert_eob_rules(&enc, v.len());
            // And it must still round-trip.
            let mut dec = Vec::new();
            decode_block(&enc, &mut dec, usize::MAX).expect("decode");
            assert_eq!(dec, v, "round-trip at level {level}");
        }
    }

    /// Every offset 1..=70 with lengths around the chunk sizes, behind
    /// literal runs of every length 0..=40: the decoder must match a
    /// byte-at-a-time reference.
    #[test]
    fn match_copies_match_bytewise_reference() {
        let push_len = |blk: &mut Vec<u8>, mut v: usize| {
            while v >= 255 {
                blk.push(255);
                v -= 255;
            }
            blk.push(v as u8);
        };
        let mut blk = Vec::new();
        let mut want: Vec<u8> = Vec::new();
        let mut lit = 0usize;
        for offset in 1..=70usize {
            for len in [
                4usize, 5, 7, 8, 15, 16, 17, 19, 31, 32, 33, 47, 64, 65, 100, 300,
            ] {
                let lits: Vec<u8> =
                    (0..(lit % 41).max(if want.len() < offset { offset } else { 0 }))
                        .map(|i| (i * 7 + lit) as u8)
                        .collect();
                lit += 3;
                let lt = lits.len().min(15);
                let mt = (len - MIN_MATCH).min(15);
                blk.push((lt << 4 | mt) as u8);
                if lt == 15 {
                    push_len(&mut blk, lits.len() - 15);
                }
                blk.extend_from_slice(&lits);
                want.extend_from_slice(&lits);
                blk.extend_from_slice(&(offset as u16).to_le_bytes());
                if mt == 15 {
                    push_len(&mut blk, len - MIN_MATCH - 15);
                }
                for _ in 0..len {
                    want.push(want[want.len() - offset]);
                }
            }
        }
        blk.push(0x50);
        blk.extend_from_slice(b"tail!");
        want.extend_from_slice(b"tail!");
        let mut dec = Vec::new();
        decode_block(&blk, &mut dec, usize::MAX).expect("decode");
        assert_eq!(dec, want);
    }

    #[test]
    fn large_block_optimal_window_round_trips() {
        let mut src = Vec::with_capacity(300_000);
        let mut x = 0x1234_5678u32;
        while src.len() < 300_000 {
            if (src.len() / 4096) % 3 == 0 {
                src.extend_from_slice(b"rustbox-lz4-optimal-window-pattern-");
            } else {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                src.push((x >> 20) as u8);
            }
        }
        let mut enc = Vec::new();
        encode_block_level(&src, &mut enc, 12);
        assert_eob_rules(&enc, src.len());
        let mut dec = Vec::new();
        decode_block(&enc, &mut dec, usize::MAX).expect("decode");
        assert_eq!(dec, src);
    }
}
