// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
struct Item {
    str: Vec<u8>,
    left: usize,
    right: usize,
    balance: i8,
    printed: bool,
    count: usize,
    successors: Vec<usize>,
}

const NONE: usize = usize::MAX;

#[derive(Debug)]
pub struct TsortResult {
    pub output_lines: Vec<Vec<u8>>,
    pub loop_groups: Vec<Vec<Vec<u8>>>,
    pub odd_tokens: bool,
}

fn new_item(items: &mut Vec<Item>, s: Vec<u8>) -> usize {
    let idx = items.len();
    items.push(Item {
        str: s,
        left: NONE,
        right: NONE,
        balance: 0,
        printed: false,
        count: 0,
        successors: Vec::new(),
    });
    idx
}

/// Knuth Algorithm A balanced binary tree search/insert matching `src/tsort.c::search_item`.
/// Index `0` is the sentinel root whose `right` child is the tree root.
fn search_item(items: &mut Vec<Item>, s: &[u8]) -> usize {
    if items[0].right == NONE {
        let idx = new_item(items, s.to_vec());
        items[0].right = idx;
        return idx;
    }

    let mut t = 0usize;
    let mut p = items[0].right;
    let mut s_node = p;

    loop {
        match s.cmp(&items[p].str) {
            core::cmp::Ordering::Equal => return p,
            ord => {
                let go_left = ord == core::cmp::Ordering::Less;
                let q = if go_left {
                    items[p].left
                } else {
                    items[p].right
                };
                if q == NONE {
                    let q_new = new_item(items, s.to_vec());
                    if go_left {
                        items[p].left = q_new;
                    } else {
                        items[p].right = q_new;
                    }

                    let a: i8;
                    let r: usize;
                    let mut cur: usize;
                    if s < items[s_node].str.as_slice() {
                        a = -1;
                        r = items[s_node].left;
                        cur = r;
                    } else {
                        a = 1;
                        r = items[s_node].right;
                        cur = r;
                    }

                    while cur != q_new {
                        if s < items[cur].str.as_slice() {
                            items[cur].balance = -1;
                            cur = items[cur].left;
                        } else {
                            items[cur].balance = 1;
                            cur = items[cur].right;
                        }
                    }

                    if items[s_node].balance == 0 || items[s_node].balance == -a {
                        items[s_node].balance += a;
                        return q_new;
                    }

                    let new_sub: usize;
                    if items[r].balance == a {
                        new_sub = r;
                        if a < 0 {
                            let rr = items[r].right;
                            items[s_node].left = rr;
                            items[r].right = s_node;
                        } else {
                            let rl = items[r].left;
                            items[s_node].right = rl;
                            items[r].left = s_node;
                        }
                        items[s_node].balance = 0;
                        items[r].balance = 0;
                    } else {
                        if a < 0 {
                            let p_rot = items[r].right;
                            let pl = items[p_rot].left;
                            let pr = items[p_rot].right;
                            items[r].right = pl;
                            items[p_rot].left = r;
                            items[s_node].left = pr;
                            items[p_rot].right = s_node;
                            new_sub = p_rot;
                        } else {
                            let p_rot = items[r].left;
                            let pl = items[p_rot].left;
                            let pr = items[p_rot].right;
                            items[r].left = pr;
                            items[p_rot].right = r;
                            items[s_node].right = pl;
                            items[p_rot].left = s_node;
                            new_sub = p_rot;
                        }
                        items[s_node].balance = 0;
                        items[r].balance = 0;
                        if items[new_sub].balance == a {
                            items[s_node].balance = -a;
                        } else if items[new_sub].balance == -a {
                            items[r].balance = a;
                        }
                        items[new_sub].balance = 0;
                    }

                    if s_node == items[t].right {
                        items[t].right = new_sub;
                    } else {
                        items[t].left = new_sub;
                    }
                    return q_new;
                }

                if items[q].balance != 0 {
                    t = p;
                    s_node = q;
                }
                p = q;
            }
        }
    }
}

fn collect_inorder(items: &[Item], node: usize, out: &mut Vec<usize>) {
    if node == NONE {
        return;
    }
    collect_inorder(items, items[node].left, out);
    out.push(node);
    collect_inorder(items, items[node].right, out);
}

/// Topological sort matching GNU Coreutils `src/tsort.c` ordering and cycle diagnostics.
pub fn tsort_bytes(input: &[u8]) -> TsortResult {
    let mut items = vec![Item {
        str: Vec::new(),
        left: NONE,
        right: NONE,
        balance: 0,
        printed: false,
        count: 0,
        successors: Vec::new(),
    }];

    let mut j: Option<usize> = None;
    let mut odd_tokens = false;
    let mut i = 0usize;
    while i < input.len() {
        while i < input.len() && matches!(input[i], b' ' | b'\t' | b'\n') {
            i += 1;
        }
        if i >= input.len() {
            break;
        }
        let start = i;
        while i < input.len() && !matches!(input[i], b' ' | b'\t' | b'\n') {
            i += 1;
        }
        let tok = &input[start..i];
        let k = search_item(&mut items, tok);
        if let Some(prev) = j {
            if items[prev].str != items[k].str {
                items[k].count += 1;
                // Record at head like `tsort.c::record_relation` (`p->next = j->top; j->top = p`).
                items[prev].successors.push(k);
            }
            j = None;
            odd_tokens = false;
        } else {
            j = Some(k);
            odd_tokens = true;
        }
    }

    if odd_tokens {
        return TsortResult {
            output_lines: Vec::new(),
            loop_groups: Vec::new(),
            odd_tokens: true,
        };
    }

    let mut inorder = Vec::new();
    collect_inorder(&items, items[0].right, &mut inorder);

    let mut n_strings = inorder.len();
    let mut output_lines = Vec::with_capacity(n_strings);
    let mut loop_groups = Vec::new();

    while n_strings > 0 {
        let mut queue: VecDeque<usize> = VecDeque::new();
        for &idx in &inorder {
            if items[idx].count == 0 && !items[idx].printed {
                queue.push_back(idx);
            }
        }

        while let Some(cur) = queue.pop_front() {
            output_lines.push(items[cur].str.clone());
            items[cur].printed = true;
            n_strings -= 1;

            // Iterate in reverse Vec order because C prepends new successors to `j->top`.
            let sucs = items[cur].successors.clone();
            for &suc in sucs.iter().rev() {
                items[suc].count -= 1;
                if items[suc].count == 0 {
                    queue.push_back(suc);
                }
            }
        }

        if n_strings > 0 {
            let mut cycle = Vec::new();
            let mut loop_head: Option<usize> = None;
            let mut qlink: Vec<Option<usize>> = vec![None; items.len()];

            'outer: loop {
                let mut progress_node = None;
                for &k in &inorder {
                    if items[k].count == 0 {
                        continue;
                    }
                    if loop_head.is_none() {
                        loop_head = Some(k);
                        progress_node = Some(k);
                    } else {
                        let target = loop_head.unwrap();
                        if let Some(pos) = items[k].successors.iter().rposition(|&s| s == target) {
                            if qlink[k].is_some() {
                                let mut cur_opt = loop_head;
                                while let Some(cur) = cur_opt {
                                    cycle.push(items[cur].str.clone());
                                    if cur == k {
                                        let removed = items[k].successors.remove(pos);
                                        items[removed].count -= 1;
                                        break 'outer;
                                    }
                                    cur_opt = qlink[cur];
                                }
                                break 'outer;
                            } else {
                                qlink[k] = loop_head;
                                loop_head = Some(k);
                                progress_node = Some(k);
                            }
                        }
                    }
                }
                if progress_node.is_none() || loop_head.is_none() {
                    break;
                }
            }

            if !cycle.is_empty() {
                loop_groups.push(cycle);
            } else {
                break;
            }
        }
    }

    TsortResult {
        output_lines,
        loop_groups,
        odd_tokens: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_dag_and_detects_cycles_like_gnu_tsort() {
        let res = tsort_bytes(b"a b\nb c\n");
        assert!(!res.odd_tokens);
        assert!(res.loop_groups.is_empty());
        assert_eq!(res.output_lines, vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);

        let cyc = tsort_bytes(b"a b\nb a\n");
        assert!(!cyc.odd_tokens);
        assert_eq!(cyc.output_lines, vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(cyc.loop_groups, vec![vec![b"a".to_vec(), b"b".to_vec()]]);

        let odd = tsort_bytes(b"odd\n");
        assert!(odd.odd_tokens);
    }
}
