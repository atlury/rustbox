// SPDX-License-Identifier: GPL-3.0-or-later
fn diff_script_runs(
    old: &[bool],
    new: &[bool],
    ed: bool,
    mut add: impl FnMut(usize, usize, usize, usize),
) {
    // Each unchanged line in one file has a matching unchanged line in the other.
    // Splitting there pairs the deletion and insertion runs, including empty ones.
    let deletions = old.split(|changed| !*changed);
    let insertions = new.split(|changed| !*changed);
    if ed {
        // add_change prepends. ED therefore visits the earliest change first.
        let (mut i, mut j) = (0, 0);
        for (left, right) in deletions.zip(insertions) {
            if !left.is_empty() || !right.is_empty() {
                add(i, j, left.len(), right.len());
            }
            i += left.len() + 1;
            j += right.len() + 1;
        }
    } else {
        let (mut i, mut j) = (old.len(), new.len());
        for (left, right) in deletions.rev().zip(insertions.rev()) {
            i -= left.len();
            j -= right.len();
            if !left.is_empty() || !right.is_empty() {
                add(i, j, left.len(), right.len());
            }
            i = i.saturating_sub(1);
            j = j.saturating_sub(1);
        }
    }
}
