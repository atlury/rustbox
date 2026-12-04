// SPDX-License-Identifier: GPL-3.0-or-later
//! IELR(1) state-splitting engine ported cleanly from GNU Bison (`ielr.c`, `InadequacyList.c`, `AnnotationList.c`).

use alloc::vec;
use alloc::vec::Vec;

use crate::bison_cmd::{bitset_words, bs_or, bs_set, bs_test, relation_digraph, LrState};

const CONTRIB_NONE: isize = -1;
const CONTRIB_ERROR: isize = -2;

pub(crate) struct IelrInput<'a> {
    pub ntok: usize,
    pub ritem: &'a [i32],
    pub rule_rhs_offsets: &'a [usize],
    pub rule_lhs: &'a [usize],
    pub rule_prec: &'a [usize],
    pub rule_is_initial: &'a [bool],
    pub tok_prec: &'a [usize],
    pub tok_assoc: &'a [u8], // 0=undef, 1=right, 2=left, 3=non, 4=precedence
    pub derives: &'a [Vec<usize>],
    pub nullable: &'a [bool],
    pub lalr_goto_map: &'a [usize],
    pub lalr_goto_from: &'a [usize],
    pub lalr_goto_to: &'a [usize],
    pub lalr_goto_follows: &'a [Vec<u64>],
}

#[derive(Clone, Debug)]
struct Inadequacy {
    manifesting_state: usize,
    token: usize,
    actions: Vec<usize>, // reduction indices (< reds_num) sorted, plus optional reds_num for shift
    has_shift: bool,
    contribution_count: usize,
}

#[derive(Clone, Debug)]
struct Annotation {
    inadequacy_idx: usize,
    // None => "always", Some(bitset_over_kernel_items) => potential contribution
    contributions: Vec<Option<Vec<u64>>>,
}

struct IelrNode {
    lr0_id: usize,
    recomputed_as_successor: bool,
    lookaheads: Option<Vec<Option<Vec<u64>>>>,
    state: LrState,
}

#[inline]
fn sbs_words(bits: usize) -> usize {
    (bits + 63) / 64
}

#[inline]
fn bs_empty(bs: &[u64]) -> bool {
    bs.iter().all(|&w| w == 0)
}

#[inline]
fn bs_and(dst: &mut [u64], a: &[u64], b: &[u64]) {
    for ((d, &x), &y) in dst.iter_mut().zip(a.iter()).zip(b.iter()) {
        *d = x & y;
    }
}

#[inline]
fn bs_and_assign(dst: &mut [u64], mask: &[u64]) {
    for (d, &m) in dst.iter_mut().zip(mask.iter()) {
        *d &= m;
    }
}

fn map_goto(
    goto_map: &[usize],
    goto_from: &[usize],
    ntok: usize,
    src: usize,
    sym: usize,
) -> Option<usize> {
    if sym < ntok {
        return None;
    }
    let var = sym - ntok;
    let begin = goto_map[var];
    let end = goto_map[var + 1];
    goto_from[begin..end]
        .binary_search(&src)
        .ok()
        .map(|off| begin + off)
}

fn build_item_to_rule(ritem: &[i32]) -> Vec<usize> {
    let mut map = vec![0usize; ritem.len()];
    let mut r = 0usize;
    for (idx, &v) in ritem.iter().enumerate() {
        map[idx] = r;
        if v < 0 {
            r += 1;
        }
    }
    map
}

fn is_successor_of_initial_item(inp: &IelrInput<'_>, item_to_rule: &[usize], it: usize) -> bool {
    let r = item_to_rule[it];
    inp.rule_is_initial[r] && it == inp.rule_rhs_offsets[r] + 1
}

fn compute_ritem_sees_lookahead_set(inp: &IelrInput<'_>) -> Vec<u64> {
    let mut res = vec![0u64; sbs_words(inp.ritem.len())];
    let mut i = inp.ritem.len();
    while i > 0 {
        i -= 1;
        while inp.ritem[i] >= 0
            && (inp.ritem[i] as usize) >= inp.ntok
            && inp.nullable[(inp.ritem[i] as usize) - inp.ntok]
        {
            bs_set(&mut res, i);
            if i == 0 {
                break;
            }
            i -= 1;
        }
        if inp.ritem[i] >= 0 && (inp.ritem[i] as usize) >= inp.ntok {
            bs_set(&mut res, i);
            if i == 0 {
                break;
            }
            i -= 1;
        }
        while i > 0 && inp.ritem[i] >= 0 {
            i -= 1;
        }
    }
    res
}

fn compute_auxiliary_tables(
    inp: &IelrInput<'_>,
    states: &[LrState],
) -> (Vec<Vec<u64>>, Vec<Vec<u64>>, Vec<Vec<usize>>) {
    let nstates = states.len();
    let ngotos = inp.lalr_goto_from.len();
    let ritem_sees_la = compute_ritem_sees_lookahead_set(inp);

    let mut internal_edges = vec![Vec::<usize>::new(); ngotos];
    for i in 0..ngotos {
        let src = inp.lalr_goto_from[i];
        let lhs_var = states[inp.lalr_goto_to[i]].accessing_symbol - inp.ntok;
        for &r in &inp.derives[lhs_var] {
            let off = inp.rule_rhs_offsets[r];
            if bs_test(&ritem_sees_la, off) {
                let first_sym = inp.ritem[off] as usize;
                if let Some(source_g) =
                    map_goto(inp.lalr_goto_map, inp.lalr_goto_from, inp.ntok, src, first_sym)
                {
                    if i != source_g && !internal_edges[source_g].contains(&i) {
                        internal_edges[source_g].push(i);
                    }
                }
            }
        }
    }

    let max_nitems = states.iter().map(|s| s.items.len()).max().unwrap_or(0);
    let nw_items = sbs_words(max_nitems.max(1));
    let mut follow_kernel_items = vec![vec![0u64; nw_items]; ngotos];
    for g in 0..ngotos {
        let src = inp.lalr_goto_from[g];
        let acc_sym = states[inp.lalr_goto_to[g]].accessing_symbol;
        for (j, &it) in states[src].items.iter().enumerate() {
            if inp.ritem[it] >= 0
                && (inp.ritem[it] as usize) == acc_sym
                && bs_test(&ritem_sees_la, it)
            {
                bs_set(&mut follow_kernel_items[g], j);
            }
        }
    }
    relation_digraph(&internal_edges, &mut follow_kernel_items);

    let nw_tok = bitset_words(inp.ntok);
    let mut always_follows = vec![vec![0u64; nw_tok]; ngotos];
    let mut always_edges = internal_edges;
    for g in 0..ngotos {
        let dst = inp.lalr_goto_to[g];
        for tr in &states[dst].transitions {
            if tr.sym < inp.ntok {
                bs_set(&mut always_follows[g], tr.sym);
            } else if inp.nullable[tr.sym - inp.ntok] {
                if let Some(g2) =
                    map_goto(inp.lalr_goto_map, inp.lalr_goto_from, inp.ntok, dst, tr.sym)
                {
                    always_edges[g].push(g2);
                }
            }
        }
    }
    relation_digraph(&always_edges, &mut always_follows);

    let mut predecessors = vec![Vec::<usize>::new(); nstates];
    for (s_idx, st) in states.iter().enumerate() {
        for tr in &st.transitions {
            predecessors[tr.target].push(s_idx);
        }
    }

    (follow_kernel_items, always_follows, predecessors)
}

fn item_has_lookahead(
    inp: &IelrInput<'_>,
    states: &[LrState],
    item_to_rule: &[usize],
    predecessors: &[Vec<usize>],
    item_la_sets: &mut [Option<Vec<Option<Vec<u64>>>>],
    s: usize,
    lhs_opt: Option<usize>,
    item: usize,
    lookahead: usize,
) -> bool {
    if item_la_sets[s].is_none() {
        item_la_sets[s] = Some(vec![None; states[s].items.len()]);
    }
    if item_la_sets[s].as_ref().unwrap()[item].is_none() {
        let nw_tok = bitset_words(inp.ntok);
        let mut set = vec![0u64; nw_tok];
        let it_idx = states[s].items[item];
        if !is_successor_of_initial_item(inp, item_to_rule, it_idx) && it_idx > 0 {
            let r = item_to_rule[it_idx];
            let lhs = lhs_opt.unwrap_or(inp.rule_lhs[r]);
            if it_idx >= 2 && inp.ritem[it_idx - 2] < 0 {
                let preds = predecessors[s].clone();
                for p in preds {
                    if let Some(g) =
                        map_goto(inp.lalr_goto_map, inp.lalr_goto_from, inp.ntok, p, lhs)
                    {
                        bs_or(&mut set, &inp.lalr_goto_follows[g]);
                    }
                }
            } else {
                let preds = predecessors[s].clone();
                for p in preds {
                    if let Some(pred_item) = states[p].items.iter().position(|&pit| pit == it_idx - 1)
                    {
                        let _ = item_has_lookahead(
                            inp,
                            states,
                            item_to_rule,
                            predecessors,
                            item_la_sets,
                            p,
                            Some(lhs),
                            pred_item,
                            0,
                        );
                        if let Some(ref pla) = item_la_sets[p].as_ref().unwrap()[pred_item] {
                            bs_or(&mut set, pla);
                        }
                    }
                }
            }
        }
        item_la_sets[s].as_mut().unwrap()[item] = Some(set);
    }
    let set = item_la_sets[s].as_ref().unwrap()[item].as_ref().unwrap();
    bs_test(set, lookahead)
}

fn compute_lhs_contributions(
    inp: &IelrInput<'_>,
    states: &[LrState],
    item_to_rule: &[usize],
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    predecessors: &[Vec<usize>],
    item_la_sets: &mut [Option<Vec<Option<Vec<u64>>>>],
    s: usize,
    lhs_sym: usize,
    conflicted_token: usize,
) -> Option<Vec<u64>> {
    let g = map_goto(inp.lalr_goto_map, inp.lalr_goto_from, inp.ntok, s, lhs_sym)?;
    if bs_test(&always_follows[g], conflicted_token) {
        return None; // always contributes
    }
    let nitems = states[s].items.len();
    let mut items = vec![0u64; sbs_words(nitems.max(1))];
    for item in 0..nitems {
        if bs_test(&follow_kernel_items[g], item)
            && item_has_lookahead(
                inp,
                states,
                item_to_rule,
                predecessors,
                item_la_sets,
                s,
                None,
                item,
                conflicted_token,
            )
        {
            bs_set(&mut items, item);
        }
    }
    Some(items)
}

fn state_makes_contribution(
    ann: &Annotation,
    inad: &Inadequacy,
    ci: usize,
    lookaheads: Option<&[Option<Vec<u64>>]>,
) -> bool {
    let Some(ref contrib_items) = ann.contributions[ci] else {
        return true;
    };
    let Some(las) = lookaheads else {
        return false;
    };
    let tok = inad.token;
    for (item, la_opt) in las.iter().enumerate() {
        if bs_test(contrib_items, item) {
            if let Some(la) = la_opt {
                if bs_test(la, tok) {
                    return true;
                }
            }
        }
    }
    false
}

fn compute_dominant_contribution(
    inp: &IelrInput<'_>,
    states: &[LrState],
    ann: &Annotation,
    inad: &Inadequacy,
    lookaheads: Option<&[Option<Vec<u64>>]>,
    require_split_stable: bool,
) -> isize {
    let tok = inad.token;
    let mstate = &states[inad.manifesting_state];
    let shift_ci = if inad.has_shift {
        Some(inad.contribution_count - 1)
    } else {
        None
    };

    if let Some(ci_shift) = shift_ci {
        let shift_prec = inp.tok_prec[tok];
        if shift_prec == 0 {
            return ci_shift as isize;
        }
        let tok_assoc = inp.tok_assoc[tok];
        let mut find_stable_domination_over_shift = false;
        let mut find_stable_error_action_domination = false;
        let mut ci_rr_dominator: isize = CONTRIB_NONE;

        for (ci, &action_idx) in inad.actions.iter().enumerate() {
            if ci == ci_shift {
                continue;
            }
            let r_num = mstate.reductions.rules[action_idx];
            let reduce_prec = inp.rule_prec[r_num];
            if reduce_prec != 0
                && (reduce_prec < shift_prec || (reduce_prec == shift_prec && tok_assoc == 1))
            {
                continue;
            }
            if !state_makes_contribution(ann, inad, ci, lookaheads) {
                continue;
            }
            if reduce_prec == shift_prec && tok_assoc == 3 {
                if find_stable_domination_over_shift {
                    return CONTRIB_NONE;
                }
                if !require_split_stable || ann.contributions[ci].is_none() {
                    return CONTRIB_ERROR;
                }
                find_stable_error_action_domination = true;
            }
            if ci_rr_dominator == CONTRIB_NONE {
                ci_rr_dominator = ci as isize;
            }
            if reduce_prec != 0 {
                if find_stable_error_action_domination {
                    return CONTRIB_NONE;
                }
                if !require_split_stable {
                    return ci_rr_dominator;
                }
                if ann.contributions[ci_rr_dominator as usize].is_some() {
                    return CONTRIB_NONE;
                }
                if ann.contributions[ci].is_none() {
                    return ci_rr_dominator;
                }
                find_stable_domination_over_shift = true;
            }
        }
        if find_stable_domination_over_shift || find_stable_error_action_domination {
            return CONTRIB_NONE;
        }
        return ci_shift as isize;
    }

    for ci in 0..inad.contribution_count {
        if state_makes_contribution(ann, inad, ci, lookaheads) {
            if require_split_stable && ann.contributions[ci].is_some() {
                return CONTRIB_NONE;
            }
            return ci as isize;
        }
    }
    CONTRIB_NONE
}

fn insert_annotation(ann: Annotation, list: &mut Vec<Annotation>, nitems: usize) -> bool {
    let mut insert_pos = list.len();
    for (idx, existing) in list.iter().enumerate() {
        let cmp = if ann.inadequacy_idx < existing.inadequacy_idx {
            1
        } else if existing.inadequacy_idx < ann.inadequacy_idx {
            -1
        } else {
            let mut c = 0i32;
            for (sc, ec) in ann.contributions.iter().zip(existing.contributions.iter()) {
                match (sc, ec) {
                    (None, None) => {}
                    (None, Some(_)) => {
                        c = -1;
                        break;
                    }
                    (Some(_), None) => {
                        c = 1;
                        break;
                    }
                    (Some(sb), Some(eb)) => {
                        for item in 0..nitems {
                            let s_has = bs_test(sb, item);
                            let e_has = bs_test(eb, item);
                            if !s_has && e_has {
                                c = -1;
                                break;
                            } else if s_has && !e_has {
                                c = 1;
                                break;
                            }
                        }
                        if c != 0 {
                            break;
                        }
                    }
                }
            }
            c
        };
        if cmp == 0 {
            return false;
        }
        if cmp < 0 {
            insert_pos = idx;
            break;
        }
    }
    list.insert(insert_pos, ann);
    true
}

fn compute_predecessor_annotations(
    inp: &IelrInput<'_>,
    states: &[LrState],
    item_to_rule: &[usize],
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    predecessors: &[Vec<usize>],
    item_la_sets: &mut [Option<Vec<Option<Vec<u64>>>>],
    inadequacies: &[Inadequacy],
    annotation_lists: &mut [Vec<Annotation>],
    ann: &Annotation,
    s: usize,
) {
    let inad = &inadequacies[ann.inadequacy_idx];
    let nw_tok = bitset_words(inp.ntok);
    let preds = predecessors[s].clone();

    for p in preds {
        let p_nitems = states[p].items.len();
        let mut new_contribs: Vec<Option<Vec<u64>>> = vec![None; inad.contribution_count];
        let mut potential_contribution = false;
        let mut lookaheads: Option<Vec<Option<Vec<u64>>>> = None;

        for ci in 0..inad.contribution_count {
            if ann.contributions[ci].is_none() {
                new_contribs[ci] = None;
                continue;
            }
            let contrib_items = ann.contributions[ci].as_ref().unwrap();
            let mut p_set = vec![0u64; sbs_words(p_nitems.max(1))];
            let mut is_always = false;
            let mut p_item_cursor = 0usize;

            for s_item in 0..states[s].items.len() {
                if !bs_test(contrib_items, s_item) {
                    continue;
                }
                let s_ritem = states[s].items[s_item];
                if s_ritem >= 2 && inp.ritem[s_ritem - 2] < 0 {
                    let lhs_sym = inp.rule_lhs[item_to_rule[s_ritem]];
                    match compute_lhs_contributions(
                        inp,
                        states,
                        item_to_rule,
                        follow_kernel_items,
                        always_follows,
                        predecessors,
                        item_la_sets,
                        p,
                        lhs_sym,
                        inad.token,
                    ) {
                        None => {
                            is_always = true;
                            break;
                        }
                        Some(items) => {
                            bs_or(&mut p_set, &items);
                        }
                    }
                } else if s_ritem > 0 {
                    while p_item_cursor < p_nitems
                        && states[p].items[p_item_cursor] != s_ritem - 1
                    {
                        p_item_cursor += 1;
                    }
                    if p_item_cursor < p_nitems
                        && item_has_lookahead(
                            inp,
                            states,
                            item_to_rule,
                            predecessors,
                            item_la_sets,
                            p,
                            None,
                            p_item_cursor,
                            inad.token,
                        )
                    {
                        bs_set(&mut p_set, p_item_cursor);
                    }
                }
            }

            if is_always {
                new_contribs[ci] = None;
            } else {
                for i in 0..p_nitems {
                    if bs_test(&p_set, i) {
                        potential_contribution = true;
                        let las = lookaheads.get_or_insert_with(|| vec![None; p_nitems]);
                        let entry = las[i].get_or_insert_with(|| vec![0u64; nw_tok]);
                        bs_set(entry, inad.token);
                    }
                }
                new_contribs[ci] = Some(p_set);
            }
        }

        if potential_contribution {
            let candidate = Annotation {
                inadequacy_idx: ann.inadequacy_idx,
                contributions: new_contribs,
            };
            if compute_dominant_contribution(
                inp,
                states,
                &candidate,
                inad,
                lookaheads.as_deref(),
                true,
            ) == CONTRIB_NONE
            {
                if insert_annotation(candidate.clone(), &mut annotation_lists[p], p_nitems) {
                    compute_predecessor_annotations(
                        inp,
                        states,
                        item_to_rule,
                        follow_kernel_items,
                        always_follows,
                        predecessors,
                        item_la_sets,
                        inadequacies,
                        annotation_lists,
                        &candidate,
                        p,
                    );
                }
            }
        }
    }
}

fn compute_annotation_lists(
    inp: &IelrInput<'_>,
    states: &[LrState],
    item_to_rule: &[usize],
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    predecessors: &[Vec<usize>],
) -> (Vec<Inadequacy>, Vec<Vec<Annotation>>) {
    let nstates = states.len();
    let nw_tok = bitset_words(inp.ntok);
    let mut item_la_sets: Vec<Option<Vec<Option<Vec<u64>>>>> = vec![None; nstates];
    let mut inadequacies: Vec<Inadequacy> = Vec::new();
    let mut annotation_lists: Vec<Vec<Annotation>> = vec![Vec::new(); nstates];

    for s in 0..nstates {
        if states[s].consistent {
            continue;
        }
        let nitems = states[s].items.len();
        let all_lookaheads: Vec<Option<Vec<u64>>> = vec![Some(vec![!0u64; nw_tok]); nitems];

        let mut shift_tokens = vec![0u64; nw_tok];
        for tr in &states[s].transitions {
            if !tr.disabled && tr.sym < inp.ntok {
                bs_set(&mut shift_tokens, tr.sym);
            }
        }

        let mut conflicted_tokens = vec![0u64; nw_tok];
        let mut tokens_seen = shift_tokens.clone();
        for la in &states[s].reductions.lookaheads {
            let mut clash = vec![0u64; nw_tok];
            bs_and(&mut clash, &tokens_seen, la);
            bs_or(&mut conflicted_tokens, &clash);
            bs_or(&mut tokens_seen, la);
        }

        for conflicted_token in 0..inp.ntok {
            if !bs_test(&conflicted_tokens, conflicted_token) {
                continue;
            }
            let mut actions = Vec::new();
            for (ri, la) in states[s].reductions.lookaheads.iter().enumerate() {
                if bs_test(la, conflicted_token) {
                    actions.push(ri);
                }
            }
            let has_shift = bs_test(&shift_tokens, conflicted_token);
            let contribution_count = actions.len() + usize::from(has_shift);
            let mut contributions: Vec<Option<Vec<u64>>> = vec![None; contribution_count];
            let mut potential_contribution = false;
            let mut item_i = 0usize;

            for (ci, &rule_i) in actions.iter().enumerate() {
                let r = states[s].reductions.rules[rule_i];
                let off = inp.rule_rhs_offsets[r];
                if inp.ritem[off] >= 0 {
                    while item_i < nitems
                        && (inp.ritem[states[s].items[item_i]] >= 0
                            || (-inp.ritem[states[s].items[item_i]] - 1) as usize != r)
                    {
                        item_i += 1;
                    }
                    let mut c = vec![0u64; sbs_words(nitems.max(1))];
                    if item_i < nitems {
                        bs_set(&mut c, item_i);
                    }
                    contributions[ci] = Some(c);
                    potential_contribution = true;
                } else {
                    match compute_lhs_contributions(
                        inp,
                        states,
                        item_to_rule,
                        follow_kernel_items,
                        always_follows,
                        predecessors,
                        &mut item_la_sets,
                        s,
                        inp.rule_lhs[r],
                        conflicted_token,
                    ) {
                        None => {
                            contributions[ci] = None;
                        }
                        Some(items) => {
                            contributions[ci] = Some(items);
                            potential_contribution = true;
                        }
                    }
                }
            }

            if potential_contribution {
                let id = inadequacies.len();
                let inad = Inadequacy {
                    manifesting_state: s,
                    token: conflicted_token,
                    actions,
                    has_shift,
                    contribution_count,
                };
                let ann = Annotation {
                    inadequacy_idx: id,
                    contributions,
                };
                if compute_dominant_contribution(
                    inp,
                    states,
                    &ann,
                    &inad,
                    Some(&all_lookaheads),
                    true,
                ) == CONTRIB_NONE
                {
                    inadequacies.push(inad);
                    let inserted = insert_annotation(ann.clone(), &mut annotation_lists[s], nitems);
                    let _ = inserted;
                    compute_predecessor_annotations(
                        inp,
                        states,
                        item_to_rule,
                        follow_kernel_items,
                        always_follows,
                        predecessors,
                        &mut item_la_sets,
                        &inadequacies,
                        &mut annotation_lists,
                        &ann,
                        s,
                    );
                }
            }
        }
    }

    (inadequacies, annotation_lists)
}

fn compute_lookahead_filter(
    ntok: usize,
    annotations: &[Annotation],
    inadequacies: &[Inadequacy],
    nitems: usize,
) -> Vec<Vec<u64>> {
    let nw_tok = bitset_words(ntok);
    let mut filter = vec![vec![0u64; nw_tok]; nitems];
    for ann in annotations {
        let inad = &inadequacies[ann.inadequacy_idx];
        let tok = inad.token;
        for c_opt in &ann.contributions {
            if let Some(items_bs) = c_opt {
                for item in 0..nitems {
                    if bs_test(items_bs, item) {
                        bs_set(&mut filter[item], tok);
                    }
                }
            }
        }
    }
    filter
}

fn compute_goto_follow_set(
    inp: &IelrInput<'_>,
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    s_node: &IelrNode,
    lhs_sym: usize,
    follow_set: &mut [u64],
) {
    let Some(g) = map_goto(
        inp.lalr_goto_map,
        inp.lalr_goto_from,
        inp.ntok,
        s_node.lr0_id,
        lhs_sym,
    ) else {
        return;
    };
    follow_set.copy_from_slice(&always_follows[g]);
    if let Some(ref las) = s_node.lookaheads {
        for (item, la_opt) in las.iter().enumerate() {
            if bs_test(&follow_kernel_items[g], item) {
                if let Some(la) = la_opt {
                    bs_or(follow_set, la);
                }
            }
        }
    }
}

fn compute_lookaheads(
    inp: &IelrInput<'_>,
    item_to_rule: &[usize],
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    s_node: &IelrNode,
    t_items: &[usize],
    filter: &[Vec<u64>],
) -> Vec<Vec<u64>> {
    let nw_tok = bitset_words(inp.ntok);
    let mut lookaheads = vec![vec![0u64; nw_tok]; t_items.len()];
    let mut s_item = 0usize;

    for (t_item, &it_idx) in t_items.iter().enumerate() {
        if it_idx == 0 {
            continue;
        }
        if is_successor_of_initial_item(inp, item_to_rule, it_idx) || bs_empty(&filter[t_item]) {
            continue;
        }
        if it_idx >= 2 && inp.ritem[it_idx - 2] < 0 {
            let lhs_sym = inp.rule_lhs[item_to_rule[it_idx]];
            compute_goto_follow_set(
                inp,
                follow_kernel_items,
                always_follows,
                s_node,
                lhs_sym,
                &mut lookaheads[t_item],
            );
        } else if let Some(ref s_las) = s_node.lookaheads {
            let s_items = &s_node.state.items;
            while s_item < s_items.len() && s_items[s_item] != it_idx - 1 {
                s_item += 1;
            }
            if s_item < s_items.len() {
                if let Some(ref la) = s_las[s_item] {
                    lookaheads[t_item].copy_from_slice(la);
                }
            }
        }
        bs_and_assign(&mut lookaheads[t_item], &filter[t_item]);
    }

    lookaheads
}

fn compute_state(
    inp: &IelrInput<'_>,
    orig_lr0: &[LrState],
    item_to_rule: &[usize],
    follow_kernel_items: &[Vec<u64>],
    always_follows: &[Vec<u64>],
    inadequacies: &[Inadequacy],
    annotation_lists: &[Vec<Annotation>],
    filters: &[Vec<Vec<u64>>],
    isocores: &mut [Vec<usize>],
    nodes: &mut Vec<IelrNode>,
    target_lr0: usize,
    mut lookaheads: Vec<Vec<u64>>,
) -> usize {
    let target_anns = &annotation_lists[target_lr0];
    let cand_opts: Vec<Option<Vec<u64>>> = lookaheads
        .iter()
        .map(|v| if bs_empty(v) { None } else { Some(v.clone()) })
        .collect();
    let work1: Vec<isize> = target_anns
        .iter()
        .map(|ann| {
            compute_dominant_contribution(
                inp,
                orig_lr0,
                ann,
                &inadequacies[ann.inadequacy_idx],
                Some(&cand_opts),
                false,
            )
        })
        .collect();

    let mut chosen_opt: Option<usize> = None;
    for &iso_id in &isocores[target_lr0] {
        if !nodes[iso_id].recomputed_as_successor {
            chosen_opt = Some(iso_id);
            break;
        }
        let mut compatible = true;
        for (ai, ann) in target_anns.iter().enumerate() {
            if work1[ai] != CONTRIB_NONE {
                let ci = compute_dominant_contribution(
                    inp,
                    orig_lr0,
                    ann,
                    &inadequacies[ann.inadequacy_idx],
                    nodes[iso_id].lookaheads.as_deref(),
                    false,
                );
                if ci != CONTRIB_NONE && work1[ai] != ci {
                    compatible = false;
                    break;
                }
            }
        }
        if compatible {
            chosen_opt = Some(iso_id);
            break;
        }
    }

    let has_lookaheads = lookaheads.iter().any(|bs| !bs_empty(bs));
    let nitems = orig_lr0[target_lr0].items.len();

    if let Some(chosen_id) = chosen_opt {
        let mut new_lookaheads = false;
        if has_lookaheads {
            if nodes[chosen_id].lookaheads.is_none() {
                nodes[chosen_id].lookaheads = Some(vec![None; nitems]);
            }
            let nw_tok = bitset_words(inp.ntok);
            for i in 0..nitems {
                if !bs_empty(&lookaheads[i]) {
                    let existing = nodes[chosen_id].lookaheads.as_mut().unwrap()[i]
                        .get_or_insert_with(|| vec![0u64; nw_tok]);
                    let mut changed = false;
                    for (e, &l) in existing.iter_mut().zip(lookaheads[i].iter()) {
                        let added = l & !*e;
                        if added != 0 {
                            *e |= l;
                            changed = true;
                        }
                    }
                    if changed {
                        new_lookaheads = true;
                    }
                }
            }
        }
        let _ = &mut lookaheads;

        if !nodes[chosen_id].recomputed_as_successor {
            nodes[chosen_id].recomputed_as_successor = true;
        } else if new_lookaheads {
            let ntrans = nodes[chosen_id].state.transitions.len();
            for ti in 0..ntrans {
                let t2_id = nodes[chosen_id].state.transitions[ti].target;
                if !nodes[t2_id].recomputed_as_successor {
                    break;
                }
                let t2_lr0 = nodes[t2_id].lr0_id;
                let t2_las = compute_lookaheads(
                    inp,
                    item_to_rule,
                    follow_kernel_items,
                    always_follows,
                    &nodes[chosen_id],
                    &orig_lr0[t2_lr0].items,
                    &filters[t2_lr0],
                );
                let updated = compute_state(
                    inp,
                    orig_lr0,
                    item_to_rule,
                    follow_kernel_items,
                    always_follows,
                    inadequacies,
                    annotation_lists,
                    filters,
                    isocores,
                    nodes,
                    t2_lr0,
                    t2_las,
                );
                nodes[chosen_id].state.transitions[ti].target = updated;
            }
        }
        chosen_id
    } else {
        let new_id = nodes.len();
        let mut st_clone = orig_lr0[target_lr0].clone();
        st_clone.number = new_id;
        st_clone.reductions.lookaheads.clear();
        st_clone.errs.clear();
        st_clone.solved_conflicts.clear();
        st_clone.solved_conflicts_xml.clear();

        let node_las = if has_lookaheads {
            Some(cand_opts)
        } else {
            None
        };
        nodes.push(IelrNode {
            lr0_id: target_lr0,
            recomputed_as_successor: true,
            lookaheads: node_las,
            state: st_clone,
        });
        isocores[target_lr0].push(new_id);
        new_id
    }
}

pub(crate) fn run_ielr(inp: &IelrInput<'_>, states: &mut Vec<LrState>) {
    let orig_lr0 = states.clone();
    let n_lr0 = orig_lr0.len();
    let item_to_rule = build_item_to_rule(inp.ritem);

    let (follow_kernel_items, always_follows, predecessors) =
        compute_auxiliary_tables(inp, &orig_lr0);
    let (inadequacies, annotation_lists) = compute_annotation_lists(
        inp,
        &orig_lr0,
        &item_to_rule,
        &follow_kernel_items,
        &always_follows,
        &predecessors,
    );

    if inadequacies.is_empty() && annotation_lists.iter().all(|v| v.is_empty()) {
        return;
    }

    let filters: Vec<Vec<Vec<u64>>> = (0..n_lr0)
        .map(|s| {
            compute_lookahead_filter(
                inp.ntok,
                &annotation_lists[s],
                &inadequacies,
                orig_lr0[s].items.len(),
            )
        })
        .collect();

    let mut isocores: Vec<Vec<usize>> = (0..n_lr0).map(|i| vec![i]).collect();
    let mut nodes: Vec<IelrNode> = orig_lr0
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut sc = s.clone();
            sc.reductions.lookaheads.clear();
            IelrNode {
                lr0_id: i,
                recomputed_as_successor: false,
                lookaheads: None,
                state: sc,
            }
        })
        .collect();

    let mut s_id = 0usize;
    while s_id < nodes.len() {
        let ntrans = nodes[s_id].state.transitions.len();
        for ti in 0..ntrans {
            let cur_target = nodes[s_id].state.transitions[ti].target;
            let t_lr0 = nodes[cur_target].lr0_id;
            let las = compute_lookaheads(
                inp,
                &item_to_rule,
                &follow_kernel_items,
                &always_follows,
                &nodes[s_id],
                &orig_lr0[t_lr0].items,
                &filters[t_lr0],
            );
            let new_target = compute_state(
                inp,
                &orig_lr0,
                &item_to_rule,
                &follow_kernel_items,
                &always_follows,
                &inadequacies,
                &annotation_lists,
                &filters,
                &mut isocores,
                &mut nodes,
                t_lr0,
                las,
            );
            nodes[s_id].state.transitions[ti].target = new_target;
        }
        s_id += 1;
    }

    *states = nodes.into_iter().map(|n| n.state).collect();
}
