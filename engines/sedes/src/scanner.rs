//! Multi-rule byte-alphabet scanner DFA builder with pre-partitioned byte
//! equivalence classes and Hopcroft O(|Q| * |C| * log |Q|) DFA minimization.
//! Replaces the standalone `redfa` crate for `flex`.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};

use crate::parse::{Set, set_add, set_has};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScannerRegex {
    Null,
    Empty,
    Set(Set),
    Cat(Vec<ScannerRegex>),
    Alt(Vec<ScannerRegex>),
    Star(Box<ScannerRegex>),
}

impl ScannerRegex {
    #[inline]
    pub fn byte(b: u8) -> Self {
        let mut s = [0u64; 4];
        set_add(&mut s, b);
        Self::Set(s)
    }

    #[inline]
    pub fn set(s: Set) -> Self {
        if s == [0; 4] {
            Self::Null
        } else {
            Self::Set(s)
        }
    }

    pub fn plus(r: Self) -> Self {
        Self::cat(vec![r.clone(), Self::star(r)])
    }

    pub fn opt(r: Self) -> Self {
        Self::alt(vec![Self::Empty, r])
    }

    pub fn star(r: Self) -> Self {
        match r {
            Self::Null | Self::Empty => Self::Empty,
            Self::Star(inner) => Self::Star(inner),
            other => Self::Star(Box::new(other)),
        }
    }

    pub fn cat(parts: Vec<Self>) -> Self {
        let mut flat = Vec::with_capacity(parts.len());
        for p in parts {
            match p {
                Self::Null => return Self::Null,
                Self::Empty => {}
                Self::Cat(sub) => flat.extend(sub),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => Self::Empty,
            1 => flat.pop().unwrap(),
            _ => Self::Cat(flat),
        }
    }

    pub fn alt(parts: Vec<Self>) -> Self {
        let mut set_union = [0u64; 4];
        let mut has_set = false;
        let mut branches = Vec::new();
        let mut stack = parts;
        stack.reverse();
        while let Some(p) = stack.pop() {
            match p {
                Self::Null => {}
                Self::Set(s) => {
                    for i in 0..4 {
                        set_union[i] |= s[i];
                    }
                    has_set = true;
                }
                Self::Alt(mut sub) => {
                    sub.reverse();
                    stack.extend(sub);
                }
                other => branches.push(other),
            }
        }
        if has_set && set_union != [0; 4] {
            branches.push(Self::Set(set_union));
        }
        branches.sort();
        branches.dedup();
        match branches.len() {
            0 => Self::Null,
            1 => branches.pop().unwrap(),
            _ => Self::Alt(branches),
        }
    }

    pub fn nullable(&self) -> bool {
        match self {
            Self::Null | Self::Set(_) => false,
            Self::Empty | Self::Star(_) => true,
            Self::Cat(xs) => xs.iter().all(Self::nullable),
            Self::Alt(xs) => xs.iter().any(Self::nullable),
        }
    }

    pub fn deriv(&self, b: u8) -> Self {
        match self {
            Self::Null | Self::Empty => Self::Null,
            Self::Set(s) => {
                if set_has(s, b) {
                    Self::Empty
                } else {
                    Self::Null
                }
            }
            Self::Star(inner) => {
                let d = inner.deriv(b);
                if d == Self::Null {
                    Self::Null
                } else {
                    Self::cat(vec![d, Self::Star(inner.clone())])
                }
            }
            Self::Alt(xs) => {
                let mut out = Vec::with_capacity(xs.len());
                for x in xs {
                    let d = x.deriv(b);
                    if d != Self::Null {
                        out.push(d);
                    }
                }
                Self::alt(out)
            }
            Self::Cat(xs) => {
                let mut alts = Vec::new();
                for i in 0..xs.len() {
                    let d = xs[i].deriv(b);
                    if d != Self::Null {
                        let mut seq = Vec::with_capacity(xs.len() - i);
                        seq.push(d);
                        seq.extend_from_slice(&xs[i + 1..]);
                        alts.push(Self::cat(seq));
                    }
                    if !xs[i].nullable() {
                        break;
                    }
                }
                Self::alt(alts)
            }
        }
    }

    fn collect_sets<'a>(&'a self, out: &mut Vec<&'a Set>) {
        match self {
            Self::Null | Self::Empty => {}
            Self::Set(s) => out.push(s),
            Self::Star(x) => x.collect_sets(out),
            Self::Cat(xs) | Self::Alt(xs) => {
                for x in xs {
                    x.collect_sets(out);
                }
            }
        }
    }
}

/// One minimized scanner DFA state:
/// `accept` is the 1-based winning rule number (0 = non-accepting),
/// `trans[b]` is `0` for dead transition or `1 + next_state_index`.
pub struct ScannerState {
    pub accept: usize,
    pub trans: [u32; 256],
}

/// Build and Hopcroft-minimize a multi-rule byte scanner DFA within `state_limit` raw states.
/// State 0 is always the start state; non-start dead sink states are omitted (`trans == 0`).
pub fn build_minimized_dfa(
    rules: &[(usize, ScannerRegex)],
    state_limit: usize,
) -> Option<Vec<ScannerState>> {
    if state_limit == 0 {
        return None;
    }
    if rules.is_empty() {
        return Some(vec![ScannerState {
            accept: 0,
            trans: [0; 256],
        }]);
    }

    // 1. Pre-partition 0..=255 into disjoint byte equivalence classes across all leaf Sets.
    let mut leaf_sets = Vec::new();
    for (_, re) in rules {
        re.collect_sets(&mut leaf_sets);
    }
    leaf_sets.sort();
    leaf_sets.dedup();

    let words = leaf_sets.len().div_ceil(64);
    let mut sig_map: BTreeMap<Vec<u64>, u8> = BTreeMap::new();
    let mut byte_cls = [0u8; 256];
    let mut cls_rep: Vec<u8> = Vec::new();
    for b in 0..=255u8 {
        let mut sig = vec![0u64; words];
        for (idx, s) in leaf_sets.iter().enumerate() {
            if set_has(s, b) {
                sig[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        let cid = if let Some(&c) = sig_map.get(&sig) {
            c
        } else {
            let c = cls_rep.len() as u8;
            cls_rep.push(b);
            sig_map.insert(sig, c);
            c
        };
        byte_cls[b as usize] = cid;
    }
    let num_cls = cls_rep.len();

    // 2. Construct raw DFA over the C equivalence class representatives.
    let init: Vec<ScannerRegex> = rules.iter().map(|(_, r)| r.clone()).collect();
    let mut raw_index: BTreeMap<Vec<ScannerRegex>, u32> = BTreeMap::new();
    let mut queue: VecDeque<Vec<ScannerRegex>> = VecDeque::new();
    raw_index.insert(init.clone(), 0);
    queue.push_back(init);

    let mut raw_accept: Vec<usize> = Vec::new();
    let mut raw_dead: Vec<bool> = Vec::new();
    let mut raw_trans: Vec<Vec<u32>> = Vec::new();

    while let Some(vec_re) = queue.pop_front() {
        let acc = vec_re
            .iter()
            .position(ScannerRegex::nullable)
            .map_or(0, |i| rules[i].0);
        let is_dead = acc == 0 && vec_re.iter().all(|r| *r == ScannerRegex::Null);
        raw_accept.push(acc);
        raw_dead.push(is_dead);

        let mut row = Vec::with_capacity(num_cls);
        for &rep in &cls_rep {
            let next_vec: Vec<ScannerRegex> = if is_dead {
                vec_re.clone()
            } else {
                vec_re.iter().map(|r| r.deriv(rep)).collect()
            };
            let next_id = if let Some(&id) = raw_index.get(&next_vec) {
                id
            } else {
                if raw_index.len() >= state_limit {
                    return None;
                }
                let id = raw_index.len() as u32;
                raw_index.insert(next_vec.clone(), id);
                queue.push_back(next_vec);
                id
            };
            row.push(next_id);
        }
        raw_trans.push(row);
    }

    let n_raw = raw_trans.len();

    // 3. Hopcroft partition refinement over `0..n_raw` and `0..num_cls`.
    // Initial blocks: partition states by `accept` value so distinct rule accepts never merge.
    let mut acc_to_block: BTreeMap<usize, u32> = BTreeMap::new();
    let mut block_of = vec![0u32; n_raw];
    let mut blocks: Vec<Vec<u32>> = Vec::new();
    for s in 0..n_raw {
        let acc = raw_accept[s];
        let bid = *acc_to_block.entry(acc).or_insert_with(|| {
            let id = blocks.len() as u32;
            blocks.push(Vec::new());
            id
        });
        block_of[s] = bid;
        blocks[bid as usize].push(s as u32);
    }

    // Build flat CSR reverse transitions for cache-local Hopcroft refinement:
    // edge slot index = c * n_raw + target.
    let total_buckets = num_cls * n_raw;
    let mut rev_counts = vec![0u32; total_buckets + 1];
    for row in &raw_trans {
        for (c, &t) in row.iter().enumerate() {
            rev_counts[c * n_raw + (t as usize) + 1] += 1;
        }
    }
    for i in 0..total_buckets {
        rev_counts[i + 1] += rev_counts[i];
    }
    let rev_offs = rev_counts.clone();
    let mut rev_preds = vec![0u32; rev_offs[total_buckets] as usize];
    let mut rev_cursor = rev_counts;
    for (s, row) in raw_trans.iter().enumerate() {
        for (c, &t) in row.iter().enumerate() {
            let bkt = c * n_raw + (t as usize);
            let dst = rev_cursor[bkt] as usize;
            rev_preds[dst] = s as u32;
            rev_cursor[bkt] += 1;
        }
    }

    let mut worklist: VecDeque<(u32, usize)> = VecDeque::new();
    let mut in_work: Vec<u8> = vec![1u8; blocks.len() * num_cls];
    for b in 0..blocks.len() as u32 {
        for c in 0..num_cls {
            worklist.push_back((b, c));
        }
    }

    let mut involved_blocks: Vec<u32> = Vec::new();
    let mut split_buckets: Vec<Vec<u32>> = vec![Vec::new(); n_raw + 1];
    let mut touched_flag: Vec<bool> = vec![false; n_raw + 1];
    let mut hit_stamp: Vec<u32> = vec![0u32; n_raw];
    let mut cur_stamp: u32 = 0;
    let mut splitter_scratch: Vec<u32> = Vec::new();

    while let Some((splitter_b, c)) = worklist.pop_front() {
        in_work[(splitter_b as usize) * num_cls + c] = 0;
        involved_blocks.clear();

        // Copy splitter member IDs into reusable scratch buffer (zero heap alloc).
        splitter_scratch.clear();
        splitter_scratch.extend_from_slice(&blocks[splitter_b as usize]);
        let c_base = c * n_raw;
        for &target in &splitter_scratch {
            let bkt = c_base + (target as usize);
            let p_start = rev_offs[bkt] as usize;
            let p_end = rev_offs[bkt + 1] as usize;
            for &pred in &rev_preds[p_start..p_end] {
                let pb = block_of[pred as usize] as usize;
                if blocks[pb].len() <= 1 {
                    continue;
                }
                if !touched_flag[pb] {
                    touched_flag[pb] = true;
                    involved_blocks.push(pb as u32);
                }
                split_buckets[pb].push(pred);
            }
        }

        for &pb_u32 in &involved_blocks {
            let pb = pb_u32 as usize;
            touched_flag[pb] = false;
            let hit_count = split_buckets[pb].len();
            if hit_count == 0 || hit_count == blocks[pb].len() {
                split_buckets[pb].clear();
                continue;
            }
            // Split block `pb` into (stay, new_b) with generation-stamped O(hit_count) marking.
            cur_stamp = cur_stamp.wrapping_add(1);
            if cur_stamp == 0 {
                hit_stamp.fill(0);
                cur_stamp = 1;
            }
            for &s in &split_buckets[pb] {
                hit_stamp[s as usize] = cur_stamp;
            }
            split_buckets[pb].clear();

            let mut part_hit = Vec::with_capacity(hit_count);
            let mut part_miss = Vec::with_capacity(blocks[pb].len() - hit_count);
            for &s in &blocks[pb] {
                if hit_stamp[s as usize] == cur_stamp {
                    part_hit.push(s);
                } else {
                    part_miss.push(s);
                }
            }
            let (keep, moved) = if part_hit.len() >= part_miss.len() {
                (part_hit, part_miss)
            } else {
                (part_miss, part_hit)
            };
            let new_b = blocks.len() as u32;
            blocks[pb] = keep;
            for &s in &moved {
                block_of[s as usize] = new_b;
            }
            blocks.push(moved);
            in_work.resize(blocks.len() * num_cls, 0);
            if blocks.len() >= split_buckets.len() {
                split_buckets.push(Vec::new());
                touched_flag.push(false);
            }

            let pb_row = pb * num_cls;
            let new_row = (new_b as usize) * num_cls;
            for cc in 0..num_cls {
                if in_work[pb_row + cc] != 0 {
                    worklist.push_back((new_b, cc));
                    in_work[new_row + cc] = 1;
                } else {
                    let smaller = if blocks[pb].len() <= blocks[new_b as usize].len() {
                        pb as u32
                    } else {
                        new_b
                    };
                    worklist.push_back((smaller, cc));
                    in_work[(smaller as usize) * num_cls + cc] = 1;
                }
            }
        }
    }

    // 4. Order minimized blocks: start block (block_of[0]) MUST be state 0;
    // omit any non-start dead sink block (`accept == 0` and all transitions loop to itself).
    let start_block = block_of[0];
    let n_blocks = blocks.len();
    let mut block_is_dead = vec![false; n_blocks];
    for b in 0..n_blocks {
        let rep_s = blocks[b][0] as usize;
        if raw_accept[rep_s] == 0
            && raw_trans[rep_s]
                .iter()
                .all(|&t| block_of[t as usize] == b as u32)
        {
            block_is_dead[b] = true;
        }
    }

    // Map kept blocks to 0..M (`u32::MAX` = omitted dead sink).
    let mut block_to_out = vec![u32::MAX; n_blocks];
    let mut kept_blocks = Vec::with_capacity(n_blocks);
    block_to_out[start_block as usize] = 0;
    kept_blocks.push(start_block as usize);
    for b in 0..n_blocks {
        if b != start_block as usize && !block_is_dead[b] {
            block_to_out[b] = kept_blocks.len() as u32;
            kept_blocks.push(b);
        }
    }

    let start_also_dead = block_is_dead[start_block as usize];
    let mut out_states = Vec::with_capacity(kept_blocks.len());
    for &b in &kept_blocks {
        let rep_s = blocks[b][0] as usize;
        let accept = raw_accept[rep_s];
        let mut trans = [0u32; 256];
        if !(b == start_block as usize && start_also_dead) {
            for byte in 0..256 {
                let c = byte_cls[byte] as usize;
                let target_b = block_of[raw_trans[rep_s][c] as usize] as usize;
                if !block_is_dead[target_b] {
                    let out_idx = block_to_out[target_b];
                    if out_idx != u32::MAX {
                        trans[byte] = out_idx + 1;
                    }
                }
            }
        }
        out_states.push(ScannerState { accept, trans });
    }

    Some(out_states)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hopcroft_minimizes_redundant_branches_and_omits_sink() {
        // `(a|b)c` vs `ac|bc` must minimize to the exact same 3-state DFA (start -> after_ab -> accept_c), omitting sink!
        let a = ScannerRegex::byte(b'a');
        let b = ScannerRegex::byte(b'b');
        let c = ScannerRegex::byte(b'c');
        let r1 = ScannerRegex::alt(vec![
            ScannerRegex::cat(vec![a.clone(), c.clone()]),
            ScannerRegex::cat(vec![b.clone(), c.clone()]),
        ]);
        let dfa = build_minimized_dfa(&[(1, r1)], 1024).unwrap();
        assert_eq!(dfa.len(), 3);
        assert_eq!(dfa[0].accept, 0);
        assert_eq!(dfa[0].trans[b'a' as usize], dfa[0].trans[b'b' as usize]);
        assert_eq!(dfa[0].trans[b'z' as usize], 0);
        let mid = (dfa[0].trans[b'a' as usize] - 1) as usize;
        let fin = (dfa[mid].trans[b'c' as usize] - 1) as usize;
        assert_eq!(dfa[fin].accept, 1);
    }
}
