// SPDX-License-Identifier: GPL-3.0-or-later
//! Conflict counterexample generation ported from GNU Bison
//! (`state-item.c`, `lssi.c`, `derivation.c`, `parse-simulation.c`, `counterexample.c`, `glyphs.c`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_sys::Sys;

use crate::bison_cmd::{
    bitset_words, bs_disjoint, bs_or, bs_set, bs_test, BisonState, LrState,
};
use crate::bison_diag::{ColorMode, DiagKind, WarnCat};

const PRODUCTION_COST: i32 = 50;
const SHIFT_COST: i32 = 1;
const UNSHIFT_COST: i32 = 1;
const ASSURANCE_LIMIT: f64 = 2.0;
const DEFAULT_TIME_LIMIT: f64 = 5.0;
const CUMULATIVE_TIME_LIMIT: f64 = 120.0;

#[derive(Clone, Copy)]
struct Glyphs {
    arrow: &'static str,
    down_arrow: &'static str,
    down_arrow_width: usize,
    dot: &'static str,
    dot_width: usize,
    empty: &'static str,
    empty_width: usize,
}

impl Glyphs {
    fn detect(sys: &dyn Sys) -> Self {
        let is_utf8 = [b"LC_ALL".as_slice(), b"LC_CTYPE", b"LANG"]
            .into_iter()
            .find_map(|k| sys.env_var(k).filter(|v| !v.is_empty()))
            .is_some_and(|val| {
                let upper: Vec<u8> = val.iter().map(|b| b.to_ascii_uppercase()).collect();
                upper.windows(5).any(|w| w == b"UTF-8") || upper.windows(4).any(|w| w == b"UTF8")
            });
        if is_utf8 {
            Self {
                arrow: "\u{2192}",
                down_arrow: "\u{21b3} ",
                down_arrow_width: 2,
                dot: "\u{2022}",
                dot_width: 1,
                empty: "\u{03b5}",
                empty_width: 1,
            }
        } else {
            Self {
                arrow: "->",
                down_arrow: "`-> ",
                down_arrow_width: 4,
                dot: ".",
                dot_width: 1,
                empty: "%empty",
                empty_width: 6,
            }
        }
    }
}

fn str_width(s: &str) -> usize {
    let mut w = 0usize;
    for ch in s.chars() {
        w += if (ch as u32) < 0x20 || ch == '\x7f' {
            0
        } else if (0x1100..=0x115f).contains(&(ch as u32))
            || (0x2e80..=0xa4cf).contains(&(ch as u32))
            || (0xac00..=0xd7a3).contains(&(ch as u32))
            || (0xf900..=0xfaff).contains(&(ch as u32))
            || (0xfe10..=0xfe6f).contains(&(ch as u32))
            || (0xff01..=0xff60).contains(&(ch as u32))
            || (0xffe0..=0xffe6).contains(&(ch as u32))
            || (0x20000..=0x2fffd).contains(&(ch as u32))
        {
            2
        } else {
            1
        };
    }
    w
}

#[derive(Clone, Debug)]
struct StateItem {
    state: usize,
    item: usize, // index into ritem
    lookahead: Option<Vec<u64>>,
    trans: isize, // >= 0 target SI, -1 none, -2 disabled
    prods: Vec<usize>,
    revs: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
enum Deriv {
    Dot,
    Leaf(usize),
    Node {
        sym: usize,
        rule_num: usize,
        children: Vec<Rc<Deriv>>,
    },
}

enum ColoredDeriv {
    Dot,
    Leaf(usize),
    Node {
        sym: usize,
        rule_num: usize,
        color: usize,
        width: usize,
        children: Vec<ColoredDeriv>,
    },
}

#[derive(Clone, Debug)]
struct ParseState {
    sis: Vec<usize>,
    derivs: Vec<Rc<Deriv>>,
    depth: isize,
    root_shifts: i32,
    root_prods: i32,
}

#[derive(Clone, Debug)]
struct SearchState {
    states: [Rc<ParseState>; 2],
    complexity: i32,
}

#[derive(Clone)]
struct Counterexample {
    d1: Rc<Deriv>,
    d2: Rc<Deriv>,
    shift_reduce: bool,
    unifying: bool,
}

pub(crate) struct CexContext<'a> {
    ntok: usize,
    nsyms: usize,
    nw_syms: usize,
    ritem: &'a [i32],
    item_to_rule: Vec<usize>,
    rule_lhs: Vec<usize>,
    sym_tags: Vec<String>,
    lhs_prec: Vec<usize>,
    lhs_assoc: Vec<u8>,
    nullable: &'a [bool],
    firsts: Vec<Vec<u64>>,
    states_n: usize,
    state_item_map: Vec<usize>,
    state_items: Vec<StateItem>,
    cumulative_start_ns: i128,
    time_limit: f64,
    flat: bool,
    trace_cex: bool,
    glyphs: Glyphs,
}

fn now_secs_ns(sys: &dyn Sys) -> i128 {
    match sys
        .clock_gettime_id(1)
        .or_else(|_| sys.clock_realtime_timespec())
    {
        Ok((s, ns)) => (s as i128) * 1_000_000_000 + (ns as i128),
        Err(_) => 0,
    }
}

fn elapsed_secs(start_ns: i128, sys: &dyn Sys) -> f64 {
    let cur = now_secs_ns(sys);
    if cur <= start_ns {
        0.0
    } else {
        (cur - start_ns) as f64 / 1_000_000_000.0
    }
}

fn parse_env_f64(bytes: &[u8]) -> Option<f64> {
    let s = core::str::from_utf8(bytes).ok()?;
    s.trim().parse::<f64>().ok()
}

fn compute_state_closure_prod_items(
    ntok: usize,
    ritem: &[i32],
    rule_rhs_offsets: &[usize],
    derives: &[Vec<usize>],
    core: &[usize],
) -> Vec<usize> {
    let nnterms = derives.len();
    let mut visited_nt = vec![false; nnterms];
    let mut work = Vec::new();
    for &it in core {
        let v = ritem[it];
        if v >= 0 && (v as usize) >= ntok {
            let nt = (v as usize) - ntok;
            if !visited_nt[nt] {
                visited_nt[nt] = true;
                work.push(nt);
            }
        }
    }
    let mut prod_items = BTreeSet::new();
    while let Some(nt) = work.pop() {
        for &r in &derives[nt] {
            let off = rule_rhs_offsets[r];
            if off > 0 && ritem[off - 1] < 0 {
                prod_items.insert(off);
                let first = ritem[off];
                if first >= 0 && (first as usize) >= ntok {
                    let next_nt = (first as usize) - ntok;
                    if !visited_nt[next_nt] {
                        visited_nt[next_nt] = true;
                        work.push(next_nt);
                    }
                }
            }
        }
    }
    prod_items.into_iter().collect()
}

impl<'a> CexContext<'a> {
    pub(crate) fn new(
        st: &BisonState,
        sys: &mut dyn Sys,
        ntok: usize,
        nrules: usize,
        ritem: &'a [i32],
        rule_rhs_offsets: &[usize],
        derives: &[Vec<usize>],
        nullable: &'a [bool],
        lr_states: &[LrState],
        trace_cex: bool,
    ) -> Self {
        let init_start_sec = now_secs_ns(sys) / 1_000_000_000;
        let nsyms = st.nsyms;
        let nnterms = st.nnterms;
        let nw_tok = bitset_words(ntok);
        let nw_syms = bitset_words(nsyms);

        let mut item_to_rule = vec![0usize; ritem.len()];
        let mut cur_r = 0usize;
        for (idx, &v) in ritem.iter().enumerate() {
            item_to_rule[idx] = cur_r;
            if v < 0 {
                cur_r += 1;
            }
        }
        let rule_lhs: Vec<usize> = (0..nrules).map(|r| st.rules[r].lhs).collect();
        let sym_tags: Vec<String> = (0..nsyms)
            .map(|num| String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned())
            .collect();

        let mut lhs_prec = vec![0usize; nsyms];
        let mut lhs_assoc = vec![0u8; nsyms];
        for i in 0..nsyms {
            let cid = st.symbols[st.packed_syms[i]].content_id;
            lhs_prec[i] = st.contents[cid].prec;
            lhs_assoc[i] = match st.contents[cid].assoc {
                crate::bison_cmd::Assoc::Undef => 0,
                crate::bison_cmd::Assoc::Right => 1,
                crate::bison_cmd::Assoc::Left => 2,
                crate::bison_cmd::Assoc::Non => 3,
                crate::bison_cmd::Assoc::Precedence => 4,
            };
        }

        // FIRSTS over terminal bits 0..ntok for nonterminals `ntok..nsyms`
        let mut firsts = vec![vec![0u64; nw_tok]; nnterms];
        for r in 0..nrules {
            let off = rule_rhs_offsets[r];
            let mut idx = off;
            while ritem[idx] >= 0 {
                let s = ritem[idx] as usize;
                if s < ntok {
                    bs_set(&mut firsts[rule_lhs[r] - ntok], s);
                    break;
                }
                if !nullable[s - ntok] {
                    break;
                }
                idx += 1;
            }
        }
        loop {
            let mut changed = false;
            for r in 0..nrules {
                let lhs = rule_lhs[r] - ntok;
                let mut idx = rule_rhs_offsets[r];
                while ritem[idx] >= 0 {
                    let s = ritem[idx] as usize;
                    if s < ntok {
                        break;
                    }
                    let f = firsts[s - ntok].clone();
                    if bs_or(&mut firsts[lhs], &f) {
                        changed = true;
                    }
                    if !nullable[s - ntok] {
                        break;
                    }
                    idx += 1;
                }
            }
            if !changed {
                break;
            }
        }

        // 1. Build state_items (matching `lalr.c:507-520` + `state-item.c:139-172` contiguous `LA`)
        let states_n = lr_states.len();
        let mut flat_la: Vec<Vec<u64>> = Vec::new();
        let mut state_la_off: Vec<Option<usize>> = Vec::with_capacity(states_n);
        for s in lr_states {
            if !s.reductions.lookaheads.is_empty() {
                state_la_off.push(Some(flat_la.len()));
                flat_la.extend(s.reductions.lookaheads.iter().cloned());
            } else {
                state_la_off.push(None);
            }
        }
        let lookup_la = |s_idx: usize, idx: usize| -> Option<Vec<u64>> {
            state_la_off[s_idx].and_then(|base| flat_la.get(base + idx).cloned())
        };
        let mut state_item_map = Vec::with_capacity(states_n + 1);
        let mut state_items = Vec::new();
        for (s_idx, s) in lr_states.iter().enumerate() {
            state_item_map.push(state_items.len());
            let mut rule_search_idx = 0usize;
            for &it in &s.items {
                let r = item_to_rule[it];
                if rule_search_idx < s.reductions.rules.len()
                    && s.reductions.rules[rule_search_idx] < r
                {
                    rule_search_idx += 1;
                }
                let la = if rule_search_idx < s.reductions.rules.len()
                    && s.reductions.rules[rule_search_idx] == r
                {
                    lookup_la(s_idx, rule_search_idx)
                } else {
                    None
                };
                state_items.push(StateItem {
                    state: s_idx,
                    item: it,
                    lookahead: la,
                    trans: -1,
                    prods: Vec::new(),
                    revs: BTreeSet::new(),
                });
            }
            let prod_items =
                compute_state_closure_prod_items(ntok, ritem, rule_rhs_offsets, derives, &s.items);
            for off in prod_items {
                let la = if ritem[off] < 0 {
                    let l = lookup_la(s_idx, rule_search_idx);
                    rule_search_idx += 1;
                    l
                } else {
                    None
                };
                state_items.push(StateItem {
                    state: s_idx,
                    item: off,
                    lookahead: la,
                    trans: -1,
                    prods: Vec::new(),
                    revs: BTreeSet::new(),
                });
            }
        }
        state_item_map.push(state_items.len());
        let nsi = state_items.len();

        // 2. init_trans (excluding disabled transitions)
        for s_idx in 0..states_n {
            let mut trans_by_sym: BTreeMap<usize, usize> = BTreeMap::new();
            for tr in &lr_states[s_idx].transitions {
                if !tr.disabled {
                    trans_by_sym.insert(tr.sym, tr.target);
                }
            }
            for j in state_item_map[s_idx]..state_item_map[s_idx + 1] {
                let it = state_items[j].item;
                if ritem[it] < 0 {
                    continue;
                }
                let sym = ritem[it] as usize;
                let Some(&dst) = trans_by_sym.get(&sym) else {
                    continue;
                };
                for (k, &dst_it) in lr_states[dst].items.iter().enumerate() {
                    if dst_it == it + 1 {
                        let dst_si = state_item_map[dst] + k;
                        state_items[j].trans = dst_si as isize;
                        state_items[dst_si].revs.insert(j);
                        break;
                    }
                }
            }
        }

        // 3. init_prods
        for s_idx in 0..states_n {
            let mut closure_map: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            let start_prod = state_item_map[s_idx] + lr_states[s_idx].items.len();
            for j in start_prod..state_item_map[s_idx + 1] {
                let lhs = rule_lhs[item_to_rule[state_items[j].item]];
                closure_map.entry(lhs).or_default().push(j);
            }
            for j in state_item_map[s_idx]..state_item_map[s_idx + 1] {
                let v = ritem[state_items[j].item];
                if v < 0 || (v as usize) < ntok {
                    continue;
                }
                let sym = v as usize;
                if let Some(prods) = closure_map.get(&sym) {
                    state_items[j].prods = prods.clone();
                    for &p_si in prods {
                        state_items[p_si].revs.insert(j);
                    }
                }
            }
        }

        // 4. gen_lookaheads: propagate reduction lookaheads backward along reverse transitions
        for i in 0..nsi {
            if ritem[state_items[i].item] >= 0 {
                continue;
            }
            let Some(la) = state_items[i].lookahead.clone() else {
                continue;
            };
            let mut q = VecDeque::new();
            q.push_back(i);
            while let Some(prev) = q.pop_front() {
                state_items[prev].lookahead = Some(la.clone());
                let prev_it = state_items[prev].item;
                if prev_it > 0 && ritem[prev_it - 1] >= 0 {
                    let revs: Vec<usize> = state_items[prev].revs.iter().copied().collect();
                    for rev_si in revs {
                        q.push_front(rev_si);
                    }
                }
            }
        }

        // 5. prune_disabled_paths
        for i in (0..nsi).rev() {
            if state_items[i].trans == -1 && ritem[state_items[i].item] >= 0 {
                let mut q = VecDeque::new();
                q.push_back(i);
                while let Some(dsi) = q.pop_front() {
                    if state_items[dsi].trans == -2 {
                        continue;
                    }
                    let tr = state_items[dsi].trans;
                    if tr >= 0 && state_items[tr as usize].trans != -2 {
                        let t_u = tr as usize;
                        state_items[t_u].revs.remove(&dsi);
                        if state_items[t_u].revs.is_empty() {
                            q.push_back(t_u);
                        }
                    }
                    let prods = core::mem::take(&mut state_items[dsi].prods);
                    for p in prods {
                        if state_items[p].trans == -2 {
                            continue;
                        }
                        state_items[p].revs.remove(&dsi);
                        if state_items[p].revs.is_empty() {
                            q.push_back(p);
                        }
                    }
                    let revs = core::mem::take(&mut state_items[dsi].revs);
                    for r_si in revs {
                        if state_items[r_si].trans == -2 {
                            continue;
                        }
                        if state_items[r_si].trans == dsi as isize {
                            q.push_back(r_si);
                        } else if !state_items[r_si].prods.is_empty() {
                            state_items[r_si].prods.retain(|&p| p != dsi);
                            if state_items[r_si].prods.is_empty() {
                                q.push_back(r_si);
                            }
                        } else {
                            q.push_back(r_si);
                        }
                    }
                    state_items[dsi].trans = -2;
                }
            }
        }

        let time_limit = sys
            .env_var(b"TIME_LIMIT")
            .and_then(|v| parse_env_f64(&v))
            .unwrap_or(DEFAULT_TIME_LIMIT);
        let flat = sys.env_var(b"YYFLAT").is_some_and(|v| !v.is_empty());
        let glyphs = Glyphs::detect(sys);

        let ctx = Self {
            ntok,
            nsyms,
            nw_syms,
            ritem,
            item_to_rule,
            rule_lhs,
            sym_tags,
            lhs_prec,
            lhs_assoc,
            nullable,
            firsts,
            states_n,
            state_item_map,
            state_items,
            cumulative_start_ns: now_secs_ns(sys),
            time_limit,
            flat,
            trace_cex,
            glyphs,
        };
        if trace_cex {
            let diff_sec = (now_secs_ns(sys) / 1_000_000_000 - init_start_sec).max(0) as f64;
            let mut rep = format!("init: {diff_sec:.6}\n");
            ctx.append_state_items_report(&mut rep);
            crate::common::emit_stderr(sys, rep.as_bytes());
        }
        ctx
    }

    fn format_item_only(&self, it: usize, out: &mut String) {
        let r = self.item_to_rule[it];
        let lhs_tag = &self.sym_tags[self.rule_lhs[r]];
        out.push_str(&format!("  {r:3} {lhs_tag}:"));
        let mut s = it;
        while s > 0 && self.ritem[s - 1] >= 0 {
            s -= 1;
        }
        if self.ritem[s] < 0 {
            out.push(' ');
            out.push_str(self.glyphs.empty);
            out.push(' ');
            out.push_str(self.glyphs.dot);
            return;
        }
        let mut p = s;
        while p < it {
            out.push(' ');
            out.push_str(&self.sym_tags[self.ritem[p] as usize]);
            p += 1;
        }
        out.push(' ');
        out.push_str(self.glyphs.dot);
        while self.ritem[p] >= 0 {
            out.push(' ');
            out.push_str(&self.sym_tags[self.ritem[p] as usize]);
            p += 1;
        }
    }

    fn append_state_items_report(&self, out: &mut String) {
        out.push_str(&format!("# state items: {}\n", self.state_items.len()));
        for i in 0..self.states_n {
            out.push_str(&format!("State {i}:\n"));
            for j in self.state_item_map[i]..self.state_item_map[i + 1] {
                self.format_item_only(self.state_items[j].item, out);
                if self.si_disabled(j) {
                    out.push_str("  DISABLED\n");
                } else {
                    out.push('\n');
                    if self.state_items[j].trans >= 0 {
                        out.push_str("    -> ");
                        self.format_state_item_line(self.state_items[j].trans as usize, "", out);
                    }
                    for &p_si in &self.state_items[j].prods {
                        out.push_str("    => ");
                        self.format_state_item_line(p_si, "", out);
                    }
                    for &r_si in &self.state_items[j].revs {
                        out.push_str("    <- ");
                        self.format_state_item_line(r_si, "", out);
                    }
                }
                out.push('\n');
            }
        }
        out.push_str("FIRSTS\n");
        for i in self.ntok..self.nsyms {
            out.push_str(&format!("  {} firsts\n", self.sym_tags[i]));
            for t in 0..self.ntok {
                if bs_test(&self.firsts[i - self.ntok], t) {
                    out.push_str(&format!("    {}\n", self.sym_tags[t]));
                }
            }
        }
        out.push_str("\n\n");
    }

    #[inline]
    fn si_disabled(&self, si: usize) -> bool {
        self.state_items[si].trans == -2
    }

    #[inline]
    fn si_transition(&self, si: usize) -> bool {
        let it = self.state_items[si].item;
        it > 0 && self.ritem[it - 1] >= 0
    }

    #[inline]
    fn si_production(&self, si: usize) -> bool {
        !self.si_transition(si)
    }

    fn production_allowed(&self, si: usize, next: usize) -> bool {
        let s1 = self.rule_lhs[self.item_to_rule[self.state_items[si].item]];
        let s2 = self.rule_lhs[self.item_to_rule[self.state_items[next].item]];
        let p1 = self.lhs_prec[s1];
        let p2 = self.lhs_prec[s2];
        if p1 > p2 {
            return false;
        }
        if p1 == p2 && self.lhs_assoc[s1] == 2 {
            return false;
        }
        true
    }

    fn intersect_symbol(&self, sym: usize, syms: Option<&[u64]>) -> bool {
        let Some(bs) = syms else {
            return true;
        };
        if (sym / 64) < bs.len() && bs_test(bs, sym) {
            return true;
        }
        for nt in 0..(self.nsyms - self.ntok) {
            let bit = self.ntok + nt;
            if (bit / 64) < bs.len() && bs_test(bs, bit) && bs_test(&self.firsts[nt], sym) {
                return true;
            }
        }
        false
    }

    fn intersect(&self, ts: Option<&[u64]>, syms: Option<&[u64]>) -> bool {
        let (Some(ts_bs), Some(syms_bs)) = (ts, syms) else {
            return true;
        };
        if !bs_disjoint(ts_bs, syms_bs) {
            return true;
        }
        for nt in 0..(self.nsyms - self.ntok) {
            let bit = self.ntok + nt;
            if (bit / 64) < syms_bs.len()
                && bs_test(syms_bs, bit)
                && !bs_disjoint(ts_bs, &self.firsts[nt])
            {
                return true;
            }
        }
        false
    }

    fn compatible_sym(&self, sym1: usize, sym2: usize) -> bool {
        if sym1 == sym2 {
            return true;
        }
        if sym1 < self.ntok && sym2 >= self.ntok {
            bs_test(&self.firsts[sym2 - self.ntok], sym1)
        } else if sym1 >= self.ntok && sym2 < self.ntok {
            bs_test(&self.firsts[sym1 - self.ntok], sym2)
        } else if sym1 >= self.ntok && sym2 >= self.ntok {
            !bs_disjoint(&self.firsts[sym1 - self.ntok], &self.firsts[sym2 - self.ntok])
        } else {
            false
        }
    }

    fn eligible_state_items(&self, target: usize) -> Vec<bool> {
        let mut result = vec![false; self.state_items.len()];
        let mut queue = VecDeque::new();
        queue.push_back(target);
        while let Some(si) = queue.pop_front() {
            if result[si] {
                continue;
            }
            result[si] = true;
            for &rev in &self.state_items[si].revs {
                if !self.si_disabled(rev) {
                    queue.push_back(rev);
                }
            }
        }
        result
    }

    fn shortest_path_from_start(&self, sys: &mut dyn Sys, target: usize, next_sym: usize) -> Vec<usize> {
        let eligible = self.eligible_state_items(target);
        let mut visited: BTreeSet<(usize, Vec<u64>)> = BTreeSet::new();
        let mut parents: Vec<Option<usize>> = Vec::new();
        let mut nodes_si: Vec<usize> = Vec::new();
        let mut nodes_la: Vec<Vec<u64>> = Vec::new();
        let mut queue = VecDeque::new();

        let mut init_la = vec![0u64; self.nw_syms];
        bs_set(&mut init_la, 0);
        visited.insert((0, init_la.clone()));
        parents.push(None);
        nodes_si.push(0);
        nodes_la.push(init_la);
        queue.push_back(0usize);

        let mut found_idx: Option<usize> = None;
        while let Some(n_idx) = queue.pop_front() {
            let last = nodes_si[n_idx];
            if last == target && bs_test(&nodes_la[n_idx], next_sym) {
                found_idx = Some(n_idx);
                break;
            }
            let tr = self.state_items[last].trans;
            if tr >= 0 {
                let tr_u = tr as usize;
                if eligible[tr_u] {
                    let key = (tr_u, nodes_la[n_idx].clone());
                    if visited.insert(key) {
                        let cid = nodes_si.len();
                        parents.push(Some(n_idx));
                        nodes_si.push(tr_u);
                        nodes_la.push(nodes_la[n_idx].clone());
                        queue.push_back(cid);
                    }
                }
            }
            if !self.state_items[last].prods.is_empty() {
                let mut follow_l = vec![0u64; self.nw_syms];
                let mut pos = self.state_items[last].item + 1;
                while self.ritem[pos] >= 0 {
                    let it = self.ritem[pos] as usize;
                    if it < self.ntok {
                        bs_set(&mut follow_l, it);
                        break;
                    } else {
                        bs_or(&mut follow_l, &self.firsts[it - self.ntok]);
                        if !self.nullable[it - self.ntok] {
                            break;
                        }
                    }
                    pos += 1;
                }
                if self.ritem[pos] < 0 {
                    bs_or(&mut follow_l, &nodes_la[n_idx]);
                }
                for &next_si in &self.state_items[last].prods {
                    if !eligible[next_si] {
                        continue;
                    }
                    let key = (next_si, follow_l.clone());
                    if visited.insert(key) {
                        let cid = nodes_si.len();
                        parents.push(Some(n_idx));
                        nodes_si.push(next_si);
                        nodes_la.push(follow_l.clone());
                        queue.push_back(cid);
                    }
                }
            }
        }

        let mut res = Vec::new();
        let mut cur = found_idx;
        while let Some(idx) = cur {
            res.push(nodes_si[idx]);
            cur = parents[idx];
        }
        res.reverse();
        if self.trace_cex {
            let mut msg = String::from("REDUCE ITEM PATH:\n");
            for &si in &res {
                self.format_state_item_line(si, "", &mut msg);
            }
            crate::common::emit_stderr(sys, msg.as_bytes());
        }
        res
    }

    fn lssi_reverse_production(&self, si: usize, lookahead: Option<&[u64]>) -> Vec<usize> {
        let mut result = Vec::new();
        if self.si_transition(si) {
            return result;
        }
        for &prev_si in &self.state_items[si].revs {
            if self.si_disabled(prev_si) || !self.production_allowed(prev_si, si) {
                continue;
            }
            let prev_it = self.state_items[prev_si].item;
            if self.ritem[prev_it] < 0 {
                if !self.intersect(self.state_items[prev_si].lookahead.as_deref(), lookahead) {
                    continue;
                }
            } else if let Some(la) = lookahead {
                let mut applicable = false;
                let mut nlable = true;
                let mut pos = prev_it + 1;
                while !applicable && nlable && self.ritem[pos] >= 0 {
                    let next_sym = self.ritem[pos] as usize;
                    if next_sym < self.ntok {
                        applicable = self.intersect_symbol(next_sym, Some(la));
                        nlable = false;
                    } else {
                        applicable =
                            self.intersect(Some(&self.firsts[next_sym - self.ntok]), Some(la));
                        if !applicable {
                            nlable = self.nullable[next_sym - self.ntok];
                        }
                    }
                    pos += 1;
                }
                if !applicable && !nlable {
                    continue;
                }
            }
            result.push(prev_si);
        }
        result
    }

    fn expand_to_conflict(&self, start: usize, conflict_sym: usize) -> Vec<Rc<Deriv>> {
        let mut q = VecDeque::new();
        let mut nodes_si: Vec<usize> = vec![start];
        let mut parents: Vec<Option<usize>> = vec![None];
        q.push_back(0usize);
        let mut found = None;

        let path_contains = |parents: &[Option<usize>], nodes: &[usize], mut cur: usize, sin: usize| -> bool {
            loop {
                if nodes[cur] == sin {
                    return true;
                }
                match parents[cur] {
                    Some(p) => cur = p,
                    None => return false,
                }
            }
        };

        while let Some(node_idx) = q.pop_front() {
            let si = nodes_si[node_idx];
            let v = self.ritem[self.state_items[si].item];
            if v >= 0 && (v as usize) == conflict_sym {
                found = Some(node_idx);
                break;
            }
            if v >= 0 && (v as usize) >= self.ntok {
                let sym = v as usize;
                for &sin in &self.state_items[si].prods {
                    if path_contains(&parents, &nodes_si, node_idx, sin) {
                        continue;
                    }
                    let nid = nodes_si.len();
                    nodes_si.push(sin);
                    parents.push(Some(node_idx));
                    q.push_back(nid);
                }
                if self.nullable[sym - self.ntok] && self.state_items[si].trans >= 0 {
                    let tr = self.state_items[si].trans as usize;
                    let nid = nodes_si.len();
                    nodes_si.push(tr);
                    parents.push(Some(node_idx));
                    q.push_back(nid);
                }
            }
        }

        let Some(start_node) = found else {
            return vec![Rc::new(Deriv::Leaf(conflict_sym))];
        };
        let mut cur_opt = Some(start_node);
        let mut result: VecDeque<Rc<Deriv>> = VecDeque::new();
        result.push_back(Rc::new(Deriv::Leaf(conflict_sym)));
        while let Some(n_idx) = cur_opt {
            let si = nodes_si[n_idx];
            let pos = self.state_items[si].item;
            if self.si_production(si) {
                let mut i = pos + 1;
                while self.ritem[i] >= 0 {
                    result.push_back(Rc::new(Deriv::Leaf(self.ritem[i] as usize)));
                    i += 1;
                }
                let r = (-self.ritem[i] - 1) as usize;
                let lhs = self.rule_lhs[r];
                let deriv = Rc::new(Deriv::Node {
                    sym: lhs,
                    rule_num: r,
                    children: result.into_iter().collect(),
                });
                result = VecDeque::new();
                result.push_back(deriv);
            } else {
                let sym = self.ritem[pos - 1] as usize;
                result.push_front(Rc::new(Deriv::Leaf(sym)));
            }
            cur_opt = parents[n_idx];
        }
        let mut out: Vec<Rc<Deriv>> = result.into_iter().collect();
        if !out.is_empty() {
            out.remove(0);
        }
        out
    }

    fn complete_diverging_example(
        &self,
        conflict_sym: usize,
        path: &[usize],
        derivs_in: Option<Vec<Rc<Deriv>>>,
    ) -> Rc<Deriv> {
        let mut result: VecDeque<Rc<Deriv>> = VecDeque::new();
        let (derivs, mut lookahead_required) = match derivs_in {
            None => {
                result.push_back(Rc::new(Deriv::Dot));
                (Vec::new(), true)
            }
            Some(d) => (d, false),
        };

        let mut d_pos = derivs.len() as isize - 1;
        let mut p_idx = path.len() as isize - 1;
        while p_idx >= 0 {
            let si = path[p_idx as usize];
            let item = self.state_items[si].item;
            let pos = self.ritem[item];
            if result.len() == 1
                && pos >= 0
                && matches!(result.front().map(|d| d.as_ref()), Some(Deriv::Dot))
            {
                result.push_back(Rc::new(Deriv::Leaf(pos as usize)));
                lookahead_required = false;
            }
            let mut i = item;
            let mut nsi = si as isize;
            while self.ritem[i] >= 0 {
                if i != item {
                    let sym = self.ritem[i] as usize;
                    if !lookahead_required || sym == conflict_sym {
                        result.push_back(Rc::new(Deriv::Leaf(sym)));
                        lookahead_required = false;
                    } else if sym >= self.ntok && bs_test(&self.firsts[sym - self.ntok], conflict_sym) {
                        lookahead_required = false;
                        let next_derivs = if nsi >= 0 {
                            self.expand_to_conflict(nsi as usize, conflict_sym)
                        } else {
                            Vec::new()
                        };
                        let adv = next_derivs.len().saturating_sub(1);
                        for d in next_derivs {
                            result.push_back(d);
                        }
                        i += adv;
                    } else if sym >= self.ntok && self.nullable[sym - self.ntok] {
                        result.push_back(Rc::new(Deriv::Leaf(sym)));
                    } else {
                        result.push_back(Rc::new(Deriv::Leaf(1)));
                        lookahead_required = false;
                    }
                }
                i += 1;
                if nsi >= 0 {
                    nsi = self.state_items[nsi as usize].trans;
                }
            }
            let r = (-self.ritem[i] - 1) as usize;
            let mut j = item;
            while j > 0 && self.ritem[j - 1] >= 0 {
                j -= 1;
                if p_idx > 0 {
                    p_idx -= 1;
                }
                if d_pos >= 0 {
                    result.push_front(derivs[d_pos as usize].clone());
                    d_pos -= 1;
                } else {
                    result.push_front(Rc::new(Deriv::Leaf(self.ritem[j] as usize)));
                }
            }
            let new_deriv = Rc::new(Deriv::Node {
                sym: self.rule_lhs[r],
                rule_num: r,
                children: result.into_iter().collect(),
            });
            result = VecDeque::new();
            result.push_back(new_deriv);
            p_idx -= 1;
        }
        result.into_iter().next().unwrap_or(Rc::new(Deriv::Dot))
    }

    fn nonunifying_shift_path(
        &self,
        sys: &mut dyn Sys,
        reduce_path: &[usize],
        shift_conflict: usize,
    ) -> Vec<usize> {
        let mut result = Vec::new();
        if reduce_path.len() < 2 {
            result.push(shift_conflict);
            if self.trace_cex {
                let mut msg = String::from("SHIFT ITEM PATH:\n");
                for &si in &result {
                    self.format_state_item_line(si, "", &mut msg);
                }
                crate::common::emit_stderr(sys, msg.as_bytes());
            }
            return result;
        }
        let mut si = shift_conflict;
        let mut next_idx = reduce_path.len() - 1;
        while next_idx > 0 {
            let node_idx = next_idx - 1;
            let refsi = reduce_path[node_idx];
            let nextrefsi = reduce_path[next_idx];
            next_idx = node_idx;
            if nextrefsi == si {
                result.insert(0, refsi);
                si = refsi;
                continue;
            }
            if self.state_items[nextrefsi].item != self.state_items[refsi].item + 1
                && self.state_items[refsi].item != 0
            {
                continue;
            }
            let ref_state = self.state_items[refsi].state;
            let mut nodes_si = vec![si];
            let mut parents: Vec<Option<usize>> = vec![None];
            let mut q = VecDeque::new();
            q.push_back(0usize);
            let mut found_node = None;
            let mut found_prev_si = si;

            let bfs_contains = |parents: &[Option<usize>], nodes: &[usize], mut cur: usize, s: usize| -> bool {
                loop {
                    if nodes[cur] == s {
                        return true;
                    }
                    match parents[cur] {
                        Some(p) => cur = p,
                        None => return false,
                    }
                }
            };

            'bfs: while let Some(cur_id) = q.pop_front() {
                let search_si = nodes_si[cur_id];
                if search_si == 0 {
                    found_node = Some(cur_id);
                    break;
                }
                let is_trans = self.si_transition(search_si);
                let revs: Vec<usize> = self.state_items[search_si].revs.iter().copied().collect();
                for sin in revs {
                    if self.si_disabled(sin) {
                        continue;
                    }
                    if is_trans {
                        if self.state_items[sin].state == ref_state {
                            found_prev_si = sin;
                            found_node = Some(cur_id);
                            break 'bfs;
                        }
                    } else if !bfs_contains(&parents, &nodes_si, cur_id, sin) {
                        let nid = nodes_si.len();
                        nodes_si.push(sin);
                        parents.push(Some(cur_id));
                        q.push_back(nid);
                    }
                }
            }
            if let Some(fnode) = found_node {
                let mut seg = Vec::new();
                let mut cur = Some(fnode);
                while let Some(id) = cur {
                    seg.push(nodes_si[id]);
                    cur = parents[id];
                }
                for s in seg.into_iter().rev() {
                    result.insert(0, s);
                }
                si = found_prev_si;
            }
        }
        if self.trace_cex {
            let mut msg = String::from("SHIFT ITEM PATH:\n");
            for &si in &result {
                self.format_state_item_line(si, "", &mut msg);
            }
            crate::common::emit_stderr(sys, msg.as_bytes());
        }
        result
    }

    fn example_from_path(
        &self,
        sys: &mut dyn Sys,
        shift_reduce: bool,
        itm2: usize,
        shortest_path: &[usize],
        next_sym: usize,
    ) -> Counterexample {
        let d1 = self.complete_diverging_example(next_sym, shortest_path, None);
        let path_2 = if shift_reduce {
            self.nonunifying_shift_path(sys, shortest_path, itm2)
        } else {
            self.shortest_path_from_start(sys, itm2, next_sym)
        };
        let d2 = self.complete_diverging_example(next_sym, &path_2, None);
        if shift_reduce {
            Counterexample {
                d1: d2,
                d2: d1,
                shift_reduce: true,
                unifying: false,
            }
        } else {
            Counterexample {
                d1,
                d2,
                shift_reduce: false,
                unifying: false,
            }
        }
    }

    fn count_completed_steps(&self, sis: &[usize]) -> (i32, i32) {
        let mut prods = 0i32;
        for w in sis.windows(2) {
            if self.state_items[w[0]].state == self.state_items[w[1]].state {
                prods += 1;
            }
        }
        let shifts = (sis.len() as i32) - prods;
        (shifts, prods)
    }

    fn nullable_closure(&self, ps: &ParseState, si: usize, out: &mut Vec<ParseState>) {
        let mut cur = ps.clone();
        let mut prev_sin = si;
        let mut sin = self.state_items[si].trans;
        while sin >= 0 {
            let sin_u = sin as usize;
            let sp = self.ritem[self.state_items[prev_sin].item] as usize;
            if sp < self.ntok || !self.nullable[sp - self.ntok] {
                break;
            }
            cur.sis.push(sin_u);
            let r = self.item_to_rule[self.state_items[sin_u].item];
            cur.derivs.push(Rc::new(Deriv::Node {
                sym: sp,
                rule_num: r,
                children: Vec::new(),
            }));
            out.push(cur.clone());
            prev_sin = sin_u;
            sin = self.state_items[sin_u].trans;
        }
    }

    fn simulate_transition(&self, ps: &ParseState) -> Vec<ParseState> {
        let mut out = Vec::new();
        let si = *ps.sis.last().unwrap();
        let sym = self.ritem[self.state_items[si].item] as usize;
        let si_next = self.state_items[si].trans;
        if si_next < 0 {
            return out;
        }
        let si_next_u = si_next as usize;
        let mut next_ps = ps.clone();
        next_ps.sis.push(si_next_u);
        next_ps.derivs.push(Rc::new(Deriv::Leaf(sym)));
        out.push(next_ps.clone());
        self.nullable_closure(&next_ps, si_next_u, &mut out);
        out
    }

    fn simulate_production(&self, ps: &ParseState, compat_sym: usize) -> Vec<ParseState> {
        let mut out = Vec::new();
        let si = *ps.sis.last().unwrap();
        for &next in &self.state_items[si].prods {
            let v = self.ritem[self.state_items[next].item];
            if v < 0 || !self.compatible_sym(v as usize, compat_sym) || !self.production_allowed(si, next) {
                continue;
            }
            let mut next_ps = ps.clone();
            next_ps.sis.push(next);
            if next_ps.depth >= 0 {
                next_ps.depth += 1;
            }
            out.push(next_ps.clone());
            self.nullable_closure(&next_ps, next, &mut out);
        }
        out
    }

    fn simulate_reduction(&self, ps: &ParseState, rule_len: usize, symbol_set: Option<&[u64]>) -> Vec<ParseState> {
        let mut out = Vec::new();
        let s_size = ps.sis.len();
        let mut d_size = ps.derivs.len();
        if ps.depth >= 0 {
            d_size -= 1;
        }
        if d_size < rule_len || s_size < rule_len + 1 {
            return out;
        }
        let si_split = s_size - rule_len - 1;
        let deriv_split = d_size - rule_len;
        let si_tail = *ps.sis.last().unwrap();
        let r = self.item_to_rule[self.state_items[si_tail].item];
        let lhs = self.rule_lhs[r];

        let new_sis = ps.sis[..si_split].to_vec();
        let mut new_derivs = ps.derivs[..deriv_split].to_vec();
        let popped = ps.derivs[deriv_split..].to_vec();
        new_derivs.push(Rc::new(Deriv::Node {
            sym: lhs,
            rule_num: r,
            children: popped,
        }));
        let (rs, rp) = self.count_completed_steps(&new_sis);
        let new_depth = -1isize;

        if s_size != rule_len + 1 {
            let tail = *new_sis.last().unwrap();
            let tr = self.state_items[tail].trans;
            if tr >= 0 {
                let mut sis = new_sis;
                sis.push(tr as usize);
                let mut nr = ParseState {
                    sis,
                    derivs: new_derivs,
                    depth: new_depth,
                    root_shifts: rs,
                    root_prods: rp,
                };
                if nr.sis.len() >= 2 {
                    let n = nr.sis.len();
                    if self.state_items[nr.sis[n - 2]].state == self.state_items[nr.sis[n - 1]].state {
                        nr.root_prods += 1;
                    } else {
                        nr.root_shifts += 1;
                    }
                } else {
                    nr.root_shifts = 1;
                }
                out.push(nr);
            }
        } else {
            let head = ps.sis[0];
            let prev = self.lssi_reverse_production(head, symbol_set);
            for psis in prev {
                let tr = self.state_items[psis].trans;
                if tr < 0 {
                    continue;
                }
                let mut copy = ParseState {
                    sis: vec![psis, tr as usize],
                    derivs: new_derivs.clone(),
                    depth: new_depth,
                    root_shifts: rs,
                    root_prods: rp,
                };
                out.push(copy.clone());
                self.nullable_closure(&mut copy, tr as usize, &mut out);
            }
        }
        out
    }

    fn parser_prepend(&self, ps: &ParseState) -> Vec<ParseState> {
        let mut res = Vec::new();
        let head = ps.sis[0];
        let head_it = self.state_items[head].item;
        let is_trans = self.si_transition(head);
        let prepend_sym = if head_it > 0 {
            self.ritem[head_it - 1]
        } else {
            -1
        };
        for &sin in &self.state_items[head].revs {
            if self.si_disabled(sin) {
                continue;
            }
            let mut copy = ps.clone();
            copy.sis.insert(0, sin);
            if is_trans && prepend_sym >= 0 {
                copy.derivs.insert(0, Rc::new(Deriv::Leaf(prepend_sym as usize)));
            }
            res.push(copy);
        }
        res
    }

    fn rule_bounds(&self, it: usize) -> (usize, usize) {
        let mut s = it;
        while s > 0 && self.ritem[s - 1] >= 0 {
            s -= 1;
        }
        let mut e = it;
        while self.ritem[e] >= 0 {
            e += 1;
        }
        (s, e)
    }

    fn have_common_prefix(&self, it1: usize, it2: usize) -> bool {
        let mut i = 0usize;
        while self.ritem[it1 + i] >= 0 {
            if self.ritem[it1 + i] != self.ritem[it2 + i] {
                return false;
            }
            i += 1;
        }
        self.ritem[it2 + i] < 0
    }

    fn unifying_example(
        &self,
        sys: &mut dyn Sys,
        itm1: usize,
        itm2: usize,
        shift_reduce: bool,
        reduce_path: &[usize],
        next_sym: usize,
        scp_set: &[bool],
        rpp_set: &[bool],
    ) -> Counterexample {
        let init_ss = SearchState {
            states: [
                Rc::new(ParseState {
                    sis: vec![itm1],
                    derivs: vec![Rc::new(Deriv::Dot)],
                    depth: 0,
                    root_shifts: 1,
                    root_prods: 0,
                }),
                Rc::new(ParseState {
                    sis: vec![itm2],
                    derivs: vec![Rc::new(Deriv::Dot)],
                    depth: 0,
                    root_shifts: 1,
                    root_prods: 0,
                }),
            ],
            complexity: 0,
        };

        let mut ssb_queue: BTreeMap<i32, Vec<SearchState>> = BTreeMap::new();
        let mut visited: BTreeMap<(usize, usize, usize, usize, usize, usize), [Rc<ParseState>; 2]> =
            BTreeMap::new();

        let visit_key = |ss: &SearchState| -> (usize, usize, usize, usize, usize, usize) {
            (
                *ss.states[0].sis.first().unwrap(),
                *ss.states[0].sis.last().unwrap(),
                ss.states[0].sis.len(),
                *ss.states[1].sis.first().unwrap(),
                *ss.states[1].sis.last().unwrap(),
                ss.states[1].sis.len(),
            )
        };
        let push_ss = |ss: SearchState,
                       q: &mut BTreeMap<i32, Vec<SearchState>>,
                       vis: &mut BTreeMap<(usize, usize, usize, usize, usize, usize), [Rc<ParseState>; 2]>| {
            let k = visit_key(&ss);
            if !vis.contains_key(&k) {
                vis.insert(k, [Rc::clone(&ss.states[0]), Rc::clone(&ss.states[1])]);
                q.entry(ss.complexity).or_default().push(ss);
            }
        };
        push_ss(init_ss, &mut ssb_queue, &mut visited);

        let start_ns = now_secs_ns(sys);
        let mut assurance_printed = false;
        let mut stage3result: Option<SearchState> = None;
        let mut cex: Option<Counterexample> = None;

        'search: while let Some(&comp) = ssb_queue.keys().next() {
            let bundle = ssb_queue.remove(&comp).unwrap();
            for ss in &bundle {
                let ps1 = &ss.states[0];
                let ps2 = &ss.states[1];
                if self.trace_cex {
                    let mut trace_msg = String::new();
                    for (idx, ps) in [ps1, ps2].iter().enumerate() {
                        trace_msg.push_str(&format!(
                            "CONFLICT {} (size {} depth {} rc {})\n",
                            idx + 1,
                            ps.sis.len(),
                            ps.depth,
                            Rc::strong_count(ps)
                        ));
                        self.format_state_item_line(*ps.sis.first().unwrap(), "", &mut trace_msg);
                        self.format_state_item_line(*ps.sis.last().unwrap(), "", &mut trace_msg);
                        if let Some(d0) = ps.derivs.first() {
                            self.format_derivation(d0, "", false, false, &mut trace_msg);
                        }
                        trace_msg.push('\n');
                    }
                    trace_msg.push('\n');
                    crate::common::emit_stderr(sys, trace_msg.as_bytes());
                }
                if ps1.depth < 0 && ps2.depth < 0 {
                    let si1src = ps1.sis[0];
                    let si2src = ps2.sis[0];
                    let r1 = self.item_to_rule[self.state_items[si1src].item];
                    let r2 = self.item_to_rule[self.state_items[si2src].item];
                    if self.rule_lhs[r1] == self.rule_lhs[r2]
                        && self.have_common_prefix(
                            self.state_items[si1src].item,
                            self.state_items[si2src].item,
                        )
                    {
                        if ps1.derivs.len() == 1 && ps2.derivs.len() == 1 {
                            let d1 = ps1.derivs[0].clone();
                            let d2 = ps2.derivs[0].clone();
                            cex = Some(if shift_reduce {
                                Counterexample {
                                    d1: d2,
                                    d2: d1,
                                    shift_reduce: true,
                                    unifying: true,
                                }
                            } else {
                                Counterexample {
                                    d1,
                                    d2,
                                    shift_reduce: false,
                                    unifying: true,
                                }
                            });
                            break 'search;
                        }
                        if stage3result.is_none() {
                            stage3result = Some(ss.clone());
                        }
                    }
                }

                let time_passed = elapsed_secs(start_ns, sys);
                if !assurance_printed && time_passed > ASSURANCE_LIMIT && stage3result.is_some() {
                    crate::common::emit_stderr(
                        sys,
                        b"Productions leading up to the conflict state found.  Still finding a possible unifying counterexample...",
                    );
                    assurance_printed = true;
                }
                if time_passed > self.time_limit {
                    let msg = format!("time limit exceeded: {time_passed:.6}\n");
                    crate::common::emit_stderr(sys, msg.as_bytes());
                    break 'search;
                }

                // generate_next_states
                let si1 = *ps1.sis.last().unwrap();
                let si2 = *ps2.sis.last().unwrap();
                let it1 = self.state_items[si1].item;
                let it2 = self.state_items[si2].item;
                let si1reduce = self.ritem[it1] < 0;
                let si2reduce = self.ritem[it2] < 0;
                if !si1reduce && !si2reduce {
                    if self.ritem[it1] == self.ritem[it2] {
                        let c = ss.complexity + 2 * SHIFT_COST;
                        let t1: Vec<Rc<ParseState>> =
                            self.simulate_transition(ps1).into_iter().map(Rc::new).collect();
                        let t2: Vec<Rc<ParseState>> =
                            self.simulate_transition(ps2).into_iter().map(Rc::new).collect();
                        for tp1 in &t1 {
                            for tp2 in &t2 {
                                push_ss(
                                    SearchState {
                                        states: [Rc::clone(tp1), Rc::clone(tp2)],
                                        complexity: c,
                                    },
                                    &mut ssb_queue,
                                    &mut visited,
                                );
                            }
                        }
                    }
                    for side in 0..2 {
                        let other_si = *ss.states[1 - side].sis.last().unwrap();
                        let other_sym = self.ritem[self.state_items[other_si].item] as usize;
                        for np in self.simulate_production(&ss.states[side], other_sym) {
                            let mut next_ss = ss.clone();
                            next_ss.states[side] = Rc::new(np);
                            next_ss.complexity = ss.complexity + PRODUCTION_COST;
                            push_ss(next_ss, &mut ssb_queue, &mut visited);
                        }
                    }
                } else {
                    let (s1, e1) = self.rule_bounds(it1);
                    let len1 = e1 - s1;
                    let ready1 = si1reduce && len1 < ps1.sis.len();
                    let (s2, e2) = self.rule_bounds(it2);
                    let len2 = e2 - s2;
                    let ready2 = si2reduce && len2 < ps2.sis.len();

                    let run_red = |base: &SearchState, side: usize, rule_len: usize| -> Vec<SearchState> {
                        let ps = &base.states[side];
                        let si = *ps.sis.last().unwrap();
                        let other_si = *base.states[1 - side].sis.last().unwrap();
                        let other_v = self.ritem[self.state_items[other_si].item];
                        let sym_set_owned: Option<Vec<u64>>;
                        let sym_set_ref: Option<&[u64]>;
                        if other_v >= 0 {
                            let other_sym = other_v as usize;
                            if !self.intersect_symbol(other_sym, self.state_items[si].lookahead.as_deref()) {
                                return Vec::new();
                            }
                            let mut b = vec![0u64; self.nw_syms];
                            bs_set(&mut b, other_sym);
                            sym_set_owned = Some(b);
                            sym_set_ref = sym_set_owned.as_deref();
                        } else {
                            sym_set_ref = self.state_items[si].lookahead.as_deref();
                        }
                        let mut out = Vec::new();
                        for rps in self.simulate_reduction(ps, rule_len, sym_set_ref) {
                            let mut copy = base.clone();
                            let r_cost = SHIFT_COST * rps.root_shifts + PRODUCTION_COST * rps.root_prods;
                            copy.states[side] = Rc::new(rps);
                            copy.complexity += r_cost + PRODUCTION_COST + 2 * SHIFT_COST;
                            out.push(copy);
                        }
                        out
                    };

                    if ready1 && ready2 {
                        let mut red1_list = run_red(ss, 0, len1);
                        red1_list.push(ss.clone());
                        let last_idx = red1_list.len() - 1;
                        for (idx, red1) in red1_list.iter().enumerate() {
                            for red2 in run_red(red1, 1, len2) {
                                push_ss(red2, &mut ssb_queue, &mut visited);
                            }
                            if idx != last_idx {
                                push_ss(red1.clone(), &mut ssb_queue, &mut visited);
                            }
                        }
                    } else if ready1 {
                        for red1 in run_red(ss, 0, len1) {
                            push_ss(red1, &mut ssb_queue, &mut visited);
                        }
                    } else if ready2 {
                        for red2 in run_red(ss, 1, len2) {
                            push_ss(red2, &mut ssb_queue, &mut visited);
                        }
                    } else {
                        let guide = if ps1.depth >= 0 { rpp_set } else { scp_set };
                        let si1src = ps1.sis[0];
                        let si2src = ps2.sis[0];
                        let prod1 = self.si_production(si1src);
                        let prod2 = self.si_production(si2src);
                        if prod1 != prod2 {
                            let prod_state = if prod1 { 0 } else { 1 };
                            for ps in self.parser_prepend(&ss.states[prod_state]) {
                                let psi = ps.sis[0];
                                if !guide[self.state_items[psi].state] {
                                    continue;
                                }
                                let mut copy = ss.clone();
                                copy.states[prod_state] = Rc::new(ps);
                                copy.complexity += PRODUCTION_COST;
                                push_ss(copy, &mut ssb_queue, &mut visited);
                            }
                        } else {
                            let step_cost = if prod1 { PRODUCTION_COST * 2 } else { UNSHIFT_COST * 2 };
                            let prev1: Vec<Rc<ParseState>> =
                                self.parser_prepend(ps1).into_iter().map(Rc::new).collect();
                            let prev2: Vec<Rc<ParseState>> =
                                self.parser_prepend(ps2).into_iter().map(Rc::new).collect();
                            for p1 in &prev1 {
                                let st1 = self.state_items[p1.sis[0]].state;
                                if !guide[st1] {
                                    continue;
                                }
                                for p2 in &prev2 {
                                    let st2 = self.state_items[p2.sis[0]].state;
                                    if !guide[st2] || st1 != st2 {
                                        continue;
                                    }
                                    push_ss(
                                        SearchState {
                                            states: [Rc::clone(p1), Rc::clone(p2)],
                                            complexity: ss.complexity + step_cost,
                                        },
                                        &mut ssb_queue,
                                        &mut visited,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(c) = cex {
            return c;
        }
        if let Some(st3) = stage3result {
            let [s0, s1] = &st3.states;
            let s0_sis = &s0.sis[..s0.derivs.len().min(s0.sis.len())];
            let s1_sis = &s1.sis[..s1.derivs.len().min(s1.sis.len())];
            let d1 = self.complete_diverging_example(next_sym, s0_sis, Some(s0.derivs.clone()));
            let d2 = self.complete_diverging_example(next_sym, s1_sis, Some(s1.derivs.clone()));
            if shift_reduce {
                Counterexample {
                    d1: d2,
                    d2: d1,
                    shift_reduce: true,
                    unifying: false,
                }
            } else {
                Counterexample {
                    d1,
                    d2,
                    shift_reduce: false,
                    unifying: false,
                }
            }
        } else {
            self.example_from_path(sys, shift_reduce, itm2, reduce_path, next_sym)
        }
    }

    fn style_tag(&self, styled: bool, debug_mode: bool, open: bool, class: &str, out: &mut String) {
        if styled && debug_mode {
            out.push('<');
            if !open {
                out.push('/');
            }
            out.push_str(class);
            out.push('>');
        }
    }

    fn build_colored_deriv(&self, d: &Deriv, counter: &mut usize) -> ColoredDeriv {
        match d {
            Deriv::Dot => ColoredDeriv::Dot,
            Deriv::Leaf(sym) => ColoredDeriv::Leaf(*sym),
            Deriv::Node { sym, rule_num, children } => {
                let color = *counter;
                *counter += 1;
                let width = self.deriv_width(d);
                let ch_out = children
                    .iter()
                    .map(|ch| self.build_colored_deriv(ch, counter))
                    .collect();
                ColoredDeriv::Node {
                    sym: *sym,
                    rule_num: *rule_num,
                    color,
                    width,
                    children: ch_out,
                }
            }
        }
    }

    fn deriv_depth(&self, d: &Deriv) -> usize {
        match d {
            Deriv::Node { children, .. } => {
                let mut m = 1usize;
                for ch in children {
                    m = m.max(self.deriv_depth(ch));
                }
                m + 1
            }
            _ => 1,
        }
    }

    fn deriv_width(&self, d: &Deriv) -> usize {
        match d {
            Deriv::Node { sym, rule_num, children } => {
                let self_w = str_width(&self.sym_tags[*sym]);
                let mut ch_w = self.glyphs.down_arrow_width + format!("{rule_num}: ").len();
                if children.is_empty() {
                    ch_w += self.glyphs.empty_width;
                } else {
                    if children.len() == 1 && matches!(children[0].as_ref(), Deriv::Dot) {
                        ch_w += self.glyphs.empty_width + 1;
                    }
                    for ch in children {
                        ch_w += 1 + self.deriv_width(ch);
                    }
                    ch_w -= 1;
                }
                self_w.max(ch_w)
            }
            Deriv::Dot => self.glyphs.dot_width,
            Deriv::Leaf(sym) => str_width(&self.sym_tags[*sym]),
        }
    }

    fn fputs_if(cond: bool, out: &mut String, padding: &mut usize, s: &str) -> usize {
        let res = str_width(s);
        if cond && !s.bytes().all(|b| b.is_ascii_whitespace()) {
            for _ in 0..*padding {
                out.push(' ');
            }
            out.push_str(s);
            *padding = 0;
        } else {
            *padding += res;
        }
        res
    }

    fn print_tree_impl(
        &self,
        d: &ColoredDeriv,
        depth: usize,
        padding: &mut usize,
        styled: bool,
        debug_mode: bool,
        out: &mut String,
    ) -> usize {
        let mut res = 0usize;
        match d {
            ColoredDeriv::Node {
                sym,
                rule_num,
                color,
                width,
                children,
            } => {
                let width = *width;
                let style_name = format!("cex-{color}");
                if depth == 0 || depth == 1 {
                    self.style_tag(styled, debug_mode, true, &style_name, out);
                    self.style_tag(styled, debug_mode, true, "cex-step", out);
                }
                if depth == 0 {
                    res += Self::fputs_if(true, out, padding, &self.sym_tags[*sym]);
                } else {
                    res += Self::fputs_if(depth == 1, out, padding, self.glyphs.down_arrow);
                    let rstr = format!("{rule_num}: ");
                    res += Self::fputs_if(depth == 1, out, padding, &rstr);
                    if children.is_empty() {
                        res += Self::fputs_if(depth == 1, out, padding, self.glyphs.empty);
                    } else {
                        if children.len() == 1 && matches!(children[0], ColoredDeriv::Dot) {
                            res += Self::fputs_if(depth == 1, out, padding, self.glyphs.empty);
                            res += Self::fputs_if(depth == 1, out, padding, " ");
                        }
                        for (idx, ch) in children.iter().enumerate() {
                            if idx > 0 {
                                res += Self::fputs_if(depth == 1, out, padding, " ");
                            }
                            res += self.print_tree_impl(
                                ch,
                                depth - 1,
                                padding,
                                styled,
                                debug_mode,
                                out,
                            );
                        }
                    }
                }
                if depth == 0 || depth == 1 {
                    self.style_tag(styled, debug_mode, false, "cex-step", out);
                    self.style_tag(styled, debug_mode, false, &style_name, out);
                }
                *padding += width - res;
                width
            }
            ColoredDeriv::Dot => {
                if depth == 0 {
                    self.style_tag(styled, debug_mode, true, "cex-dot", out);
                }
                res += Self::fputs_if(depth == 0, out, padding, self.glyphs.dot);
                if depth == 0 {
                    self.style_tag(styled, debug_mode, false, "cex-dot", out);
                }
                res
            }
            ColoredDeriv::Leaf(sym) => {
                if depth == 0 {
                    self.style_tag(styled, debug_mode, true, "cex-leaf", out);
                }
                res += Self::fputs_if(depth == 0, out, padding, &self.sym_tags[*sym]);
                if depth == 0 {
                    self.style_tag(styled, debug_mode, false, "cex-leaf", out);
                }
                res
            }
        }
    }

    fn print_flat_impl(
        &self,
        d: &Deriv,
        leaves_only: bool,
        counter: &mut usize,
        mut prefix: &str,
        styled: bool,
        debug_mode: bool,
        out: &mut String,
    ) -> bool {
        match d {
            Deriv::Node { sym, children, .. } => {
                let color_id = *counter;
                *counter += 1;
                let style_name = format!("cex-{color_id}");
                self.style_tag(styled, debug_mode, true, &style_name, out);
                if !leaves_only {
                    out.push_str(prefix);
                    self.style_tag(styled, debug_mode, true, "cex-step", out);
                    out.push_str(&self.sym_tags[*sym]);
                    out.push(' ');
                    out.push_str(self.glyphs.arrow);
                    out.push_str(" [ ");
                    self.style_tag(styled, debug_mode, false, "cex-step", out);
                    prefix = "";
                }
                let mut res = false;
                for ch in children {
                    if self.print_flat_impl(ch, leaves_only, counter, prefix, styled, debug_mode, out) {
                        prefix = " ";
                        res = true;
                    } else if !leaves_only {
                        prefix = " ";
                    }
                }
                if !leaves_only {
                    self.style_tag(styled, debug_mode, true, "cex-step", out);
                    out.push_str(if res { " ]" } else { "]" });
                    self.style_tag(styled, debug_mode, false, "cex-step", out);
                }
                self.style_tag(styled, debug_mode, false, &style_name, out);
                res
            }
            Deriv::Dot => {
                out.push_str(prefix);
                self.style_tag(styled, debug_mode, true, "cex-dot", out);
                out.push_str(self.glyphs.dot);
                self.style_tag(styled, debug_mode, false, "cex-dot", out);
                true
            }
            Deriv::Leaf(sym) => {
                out.push_str(prefix);
                self.style_tag(styled, debug_mode, true, "cex-leaf", out);
                out.push_str(&self.sym_tags[*sym]);
                self.style_tag(styled, debug_mode, false, "cex-leaf", out);
                true
            }
        }
    }

    fn format_derivation(&self, d: &Deriv, prefix: &str, styled: bool, debug_mode: bool, out: &mut String) {
        if self.flat {
            out.push_str(prefix);
            let mut fc = 0usize;
            self.print_flat_impl(d, false, &mut fc, "", styled, debug_mode, out);
            out.push('\n');
        } else {
            let mut counter = 0usize;
            let colored = self.build_colored_deriv(d, &mut counter);
            out.push('\n');
            let max_d = self.deriv_depth(d);
            for depth in 0..max_d {
                let mut padding = 0usize;
                out.push_str("    ");
                out.push_str(prefix);
                self.print_tree_impl(&colored, depth, &mut padding, styled, debug_mode, out);
                out.push('\n');
            }
        }
    }

    fn format_counterexample(
        &self,
        cex: &Counterexample,
        prefix: &str,
        out_is_stderr: bool,
        color_mode: ColorMode,
        out: &mut String,
    ) {
        let styled = out_is_stderr && matches!(color_mode, ColorMode::Debug | ColorMode::Always);
        let debug_mode = color_mode == ColorMode::Debug;
        let example1_label = if cex.unifying { "Example" } else { "First example" };
        let example2_label = if cex.unifying { "Example" } else { "Second example" };
        let deriv1_label = if cex.shift_reduce {
            "Shift derivation"
        } else {
            "First reduce derivation"
        };
        let deriv2_label = if cex.shift_reduce {
            "Reduce derivation"
        } else {
            "Second reduce derivation"
        };
        let width = example1_label
            .len()
            .max(example2_label.len())
            .max(deriv1_label.len())
            .max(deriv2_label.len());

        let push_label = |label: &str, is_ex: bool, s: &mut String| {
            s.push_str("  ");
            s.push_str(prefix);
            s.push_str(label);
            if self.flat {
                for _ in 0..(width - label.len()) {
                    s.push(' ');
                }
                s.push(' ');
            } else if is_ex {
                s.push_str(": ");
            }
        };

        push_label(example1_label, true, out);
        let mut fc1 = 0usize;
        self.print_flat_impl(&cex.d1, true, &mut fc1, "", styled, debug_mode, out);
        out.push('\n');

        push_label(deriv1_label, false, out);
        self.format_derivation(&cex.d1, prefix, styled, debug_mode, out);

        if !cex.unifying || styled {
            push_label(example2_label, true, out);
            let mut fc2 = 0usize;
            self.print_flat_impl(&cex.d2, true, &mut fc2, "", styled, debug_mode, out);
            out.push('\n');
        }
        push_label(deriv2_label, false, out);
        self.format_derivation(&cex.d2, prefix, styled, debug_mode, out);

        if !out_is_stderr {
            out.push('\n');
        }
    }

    fn format_state_item_line(&self, si: usize, prefix: &str, out: &mut String) {
        out.push_str(prefix);
        self.format_item_only(self.state_items[si].item, out);
        out.push('\n');
    }

    fn generate_cex(
        &self,
        sys: &mut dyn Sys,
        itm1: usize,
        itm2: usize,
        next_sym: usize,
        shift_reduce: bool,
    ) -> Counterexample {
        let shortest_path = self.shortest_path_from_start(sys, itm1, next_sym);
        let reduce_rule = self.item_to_rule[self.state_items[itm1].item];
        let mut scp_set = vec![false; self.states_n];
        let mut rpp_set = vec![false; self.states_n];
        let mut reduce_prod_reached = false;
        for &si in &shortest_path {
            let st_num = self.state_items[si].state;
            scp_set[st_num] = true;
            if self.item_to_rule[self.state_items[si].item] == reduce_rule {
                reduce_prod_reached = true;
            }
            if reduce_prod_reached {
                rpp_set[st_num] = true;
            }
        }
        if elapsed_secs(self.cumulative_start_ns, sys) < CUMULATIVE_TIME_LIMIT {
            self.unifying_example(
                sys,
                itm1,
                itm2,
                shift_reduce,
                &shortest_path,
                next_sym,
                &scp_set,
                &rpp_set,
            )
        } else {
            self.example_from_path(sys, shift_reduce, itm2, &shortest_path, next_sym)
        }
    }

    pub(crate) fn report_state(
        &self,
        state: &LrState,
        sys: &mut dyn Sys,
        diag: Option<&mut crate::bison_diag::DiagState>,
        prefix: &str,
        out_buf: Option<&mut String>,
    ) {
        let sn = state.number;
        let reds = &state.reductions;
        let mut diag_opt = diag;
        let mut out_opt = out_buf;
        let out_is_stderr = out_opt.is_none();

        let find_si_for_rule = |r: usize| -> Option<usize> {
            (self.state_item_map[sn]..self.state_item_map[sn + 1]).find(|&i| {
                !self.si_disabled(i) && self.ritem[self.state_items[i].item] == -(r as i32) - 1
            })
        };

        for (i, &r1) in reds.rules.iter().enumerate() {
            let Some(c1) = find_si_for_rule(r1) else {
                continue;
            };
            let la_i = &reds.lookaheads[i];
            for c2 in self.state_item_map[sn]..self.state_item_map[sn + 1] {
                if self.si_disabled(c2) {
                    continue;
                }
                let conf = self.state_items[c2].item;
                if self.ritem[conf] >= 0 {
                    let tok = self.ritem[conf] as usize;
                    if bs_test(la_i, tok) {
                        let msg = format!("shift/reduce conflict on token {}", self.sym_tags[tok]);
                        if out_is_stderr {
                            if let Some(ref mut d) = diag_opt {
                                d.emit(
                                    sys,
                                    None,
                                    DiagKind::Warn(WarnCat::Counterexamples),
                                    false,
                                    false,
                                    msg.as_bytes(),
                                );
                            }
                        } else if let Some(ref mut buf) = out_opt {
                            buf.push_str(prefix);
                            buf.push_str(&msg);
                            buf.push_str(":\n");
                        }
                        if (out_is_stderr && self.trace_cex) || out_opt.is_some() {
                            let mut items_str = String::new();
                            self.format_state_item_line(c1, prefix, &mut items_str);
                            self.format_state_item_line(c2, prefix, &mut items_str);
                            if let Some(ref mut buf) = out_opt {
                                buf.push_str(&items_str);
                            } else {
                                crate::common::emit_stderr(sys, items_str.as_bytes());
                            }
                        }
                        let cex = self.generate_cex(sys, c1, c2, tok, true);
                        let mut rendered = String::new();
                        let cm = diag_opt
                            .as_ref()
                            .map(|d| d.color_mode)
                            .unwrap_or(ColorMode::Never);
                        self.format_counterexample(&cex, prefix, out_is_stderr, cm, &mut rendered);
                        if out_is_stderr {
                            crate::common::emit_stderr(sys, rendered.as_bytes());
                        } else if let Some(ref mut buf) = out_opt {
                            buf.push_str(&rendered);
                        }
                    }
                }
            }

            for j in (i + 1)..reds.rules.len() {
                let r2 = reds.rules[j];
                let la_j = &reds.lookaheads[j];
                let mut shared_toks = Vec::new();
                for t in 0..self.ntok {
                    if bs_test(la_i, t) && bs_test(la_j, t) {
                        shared_toks.push(t);
                    }
                }
                if shared_toks.is_empty() {
                    continue;
                }
                let Some(c2) = (self.state_item_map[sn]..self.state_item_map[sn + 1]).find(|&c| {
                    !self.si_disabled(c)
                        && self.item_to_rule[self.state_items[c].item] == r2
                }) else {
                    continue;
                };
                let tok_list: Vec<&str> = shared_toks
                    .iter()
                    .map(|&t| self.sym_tags[t].as_str())
                    .collect();
                let noun = if shared_toks.len() == 1 {
                    "token"
                } else {
                    "tokens"
                };
                let msg = format!("reduce/reduce conflict on {noun} {}", tok_list.join(", "));
                if out_is_stderr {
                    if let Some(ref mut d) = diag_opt {
                        d.emit(
                            sys,
                            None,
                            DiagKind::Warn(WarnCat::Counterexamples),
                            false,
                            false,
                            msg.as_bytes(),
                        );
                    }
                } else if let Some(ref mut buf) = out_opt {
                    buf.push_str(prefix);
                    buf.push_str(&msg);
                    buf.push_str(":\n");
                }
                if (out_is_stderr && self.trace_cex) || out_opt.is_some() {
                    let mut items_str = String::new();
                    self.format_state_item_line(c1, prefix, &mut items_str);
                    self.format_state_item_line(c2, prefix, &mut items_str);
                    if let Some(ref mut buf) = out_opt {
                        buf.push_str(&items_str);
                    } else {
                        crate::common::emit_stderr(sys, items_str.as_bytes());
                    }
                }
                let cex = self.generate_cex(sys, c1, c2, shared_toks[0], false);
                let mut rendered = String::new();
                let cm = diag_opt
                    .as_ref()
                    .map(|d| d.color_mode)
                    .unwrap_or(ColorMode::Never);
                self.format_counterexample(&cex, prefix, out_is_stderr, cm, &mut rendered);
                if out_is_stderr {
                    crate::common::emit_stderr(sys, rendered.as_bytes());
                } else if let Some(ref mut buf) = out_opt {
                    buf.push_str(&rendered);
                }
            }
        }
    }
}
