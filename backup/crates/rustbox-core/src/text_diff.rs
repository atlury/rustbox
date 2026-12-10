// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;

/// Extract top 2 octal digits (`0..=3`) for `cmp` octal byte formatting.
#[inline]
pub fn cmp_octal_hi(b: u8) -> u8 {
    (b >> 6) & 7
}

/// Extract middle octal digit (`0..=7`) for `cmp` octal byte formatting.
#[inline]
pub fn cmp_octal_mid(b: u8) -> u8 {
    (b >> 3) & 7
}

/// Extract lowest octal digit (`0..=7`) for `cmp` octal byte formatting.
#[inline]
pub fn cmp_octal_lo(b: u8) -> u8 {
    b & 7
}

/// Reconstruct an 8-bit byte from its three base-8 digits.
#[inline]
pub fn cmp_octal_pack(hi: u8, mid: u8, lo: u8) -> u8 {
    ((hi & 3) << 6) | ((mid & 7) << 3) | (lo & 7)
}

/// Combine GNU diffutils comparison status codes (`0 < 1 < 2`).
#[inline]
pub fn diff_merge_status(a: u8, b: u8) -> u8 {
    if b <= a { a } else { b }
}

/// Fold ASCII `'A'..='Z'` to lowercase `'a'..='z'`.
#[inline]
pub fn ascii_fold_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Evaluate GNU sed `first~step` step-address predicate on 1-based line numbers.
#[inline]
pub fn sed_step_match(first: u32, step: u32, line: u32) -> bool {
    if line < first {
        false
    } else if step == 0 {
        line == first
    } else {
        (line - first) % step == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffHunk {
    pub a_start: usize,
    pub a_len: usize,
    pub b_start: usize,
    pub b_len: usize,
}

/// Split `data` into lines excluding `\n` along with whether a trailing `\n` was present.
pub fn split_lines_no_eol(data: &[u8]) -> (Vec<&[u8]>, bool) {
    if data.is_empty() {
        return (Vec::new(), false);
    }
    let has_trailing_nl = data[data.len() - 1] == b'\n';
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            lines.push(&data[start..i]);
            start = i + 1;
        }
    }
    if start < data.len() {
        lines.push(&data[start..]);
    }
    (lines, has_trailing_nl)
}

/// Compute a shortest edit script between sequences `a` and `b` using Myers O(ND).
pub fn diff_by<T, F>(a: &[T], b: &[T], mut eq: F) -> Vec<DiffOp>
where
    F: FnMut(&T, &T) -> bool,
{
    let n = a.len();
    let m = b.len();
    let mut prefix = 0usize;
    while prefix < n && prefix < m && eq(&a[prefix], &b[prefix]) {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (n - prefix)
        && suffix < (m - prefix)
        && eq(&a[n - 1 - suffix], &b[m - 1 - suffix])
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..n - suffix];
    let b_mid = &b[prefix..m - suffix];
    let nm = a_mid.len();
    let mm = b_mid.len();
    let max_d = nm + mm;

    let mut ops = Vec::with_capacity(n + m);
    for i in 0..prefix {
        ops.push(DiffOp::Equal(i, i));
    }

    if max_d > 0 {
        if nm == 0 {
            for j in 0..mm {
                ops.push(DiffOp::Insert(prefix + j));
            }
        } else if mm == 0 {
            for i in 0..nm {
                ops.push(DiffOp::Delete(prefix + i));
            }
        } else {
            let offset = max_d as isize;
            let width = 2 * max_d + 1;
            let mut v = vec![0usize; width];
            let mut trace: Vec<Vec<usize>> = Vec::new();
            let mut found_d = max_d;
            'outer: for d in 0..=max_d {
                trace.push(v.clone());
                let d_isize = d as isize;
                let mut k = -d_isize;
                while k <= d_isize {
                    let k_idx = (k + offset) as usize;
                    let mut x = if k == -d_isize
                        || (k != d_isize && v[k_idx - 1] < v[k_idx + 1])
                    {
                        v[k_idx + 1]
                    } else {
                        v[k_idx - 1] + 1
                    };
                    let mut y = (x as isize - k) as usize;
                    while x < nm && y < mm && eq(&a_mid[x], &b_mid[y]) {
                        x += 1;
                        y += 1;
                    }
                    v[k_idx] = x;
                    if x >= nm && y >= mm {
                        found_d = d;
                        break 'outer;
                    }
                    k += 2;
                }
            }

            let mut mid_ops_rev = Vec::new();
            let mut x = nm;
            let mut y = mm;
            for d in (0..=found_d).rev() {
                let prev_v = &trace[d];
                let k = x as isize - y as isize;
                let d_isize = d as isize;
                let prev_k = if k == -d_isize
                    || (k != d_isize
                        && prev_v[(k - 1 + offset) as usize] < prev_v[(k + 1 + offset) as usize])
                {
                    k + 1
                } else {
                    k - 1
                };
                let prev_x = if d == 0 {
                    0
                } else {
                    prev_v[(prev_k + offset) as usize]
                };
                let prev_y = if d == 0 {
                    0
                } else {
                    (prev_x as isize - prev_k) as usize
                };

                while x > prev_x && y > prev_y {
                    x -= 1;
                    y -= 1;
                    mid_ops_rev.push(DiffOp::Equal(prefix + x, prefix + y));
                }
                if d > 0 {
                    if x > prev_x {
                        x -= 1;
                        mid_ops_rev.push(DiffOp::Delete(prefix + x));
                    } else if y > prev_y {
                        y -= 1;
                        mid_ops_rev.push(DiffOp::Insert(prefix + y));
                    }
                }
            }
            for op in mid_ops_rev.into_iter().rev() {
                ops.push(op);
            }
        }
    }

    for k in 0..suffix {
        ops.push(DiffOp::Equal(n - suffix + k, m - suffix + k));
    }
    ops
}

/// Group consecutive non-equal `DiffOp`s into `(a_start, a_len, b_start, b_len)` change hunks.
pub fn diff_change_hunks(ops: &[DiffOp]) -> Vec<DiffHunk> {
    let mut hunks = Vec::new();
    let mut cur: Option<DiffHunk> = None;
    let mut a_pos = 0usize;
    let mut b_pos = 0usize;
    for &op in ops {
        match op {
            DiffOp::Equal(i, j) => {
                if let Some(h) = cur.take() {
                    hunks.push(h);
                }
                a_pos = i + 1;
                b_pos = j + 1;
            }
            DiffOp::Delete(i) => {
                let h = cur.get_or_insert(DiffHunk {
                    a_start: i,
                    a_len: 0,
                    b_start: b_pos,
                    b_len: 0,
                });
                h.a_len += 1;
                a_pos = i + 1;
            }
            DiffOp::Insert(j) => {
                let h = cur.get_or_insert(DiffHunk {
                    a_start: a_pos,
                    a_len: 0,
                    b_start: j,
                    b_len: 0,
                });
                h.b_len += 1;
                b_pos = j + 1;
            }
        }
    }
    if let Some(h) = cur {
        hunks.push(h);
    }
    hunks
}
