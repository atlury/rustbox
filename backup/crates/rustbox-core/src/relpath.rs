// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

/// Encode a single non-`\n` byte using GNU `cat -v` `^` / `M-` notation.
pub fn cat_show_byte(show_tabs: bool, ch: u8, out: &mut Vec<u8>) {
    if ch >= 32 {
        if ch < 127 {
            out.push(ch);
        } else if ch == 127 {
            out.extend_from_slice(b"^?");
        } else {
            out.extend_from_slice(b"M-");
            if ch >= 128 + 32 {
                if ch < 128 + 127 {
                    out.push(ch - 128);
                } else {
                    out.extend_from_slice(b"^?");
                }
            } else {
                out.push(b'^');
                out.push(ch - 128 + 64);
            }
        }
    } else if ch == b'\t' && !show_tabs {
        out.push(b'\t');
    } else {
        out.push(b'^');
        out.push(ch + 64);
    }
}

/// Test whether canonical `prefix` is a parent or match of canonical `path`.
/// Exact port of `src/realpath.c::path_prefix`.
pub fn path_prefix(prefix: &[u8], path: &[u8]) -> bool {
    if prefix.first() != Some(&b'/') || path.first() != Some(&b'/') {
        return false;
    }
    let p_rest = &prefix[1..];
    let path_rest = &path[1..];

    if p_rest.is_empty() {
        return path_rest.first() != Some(&b'/');
    }
    if p_rest == b"/" {
        return path_rest.first() == Some(&b'/');
    }

    let mut i = 0usize;
    while i < p_rest.len() && i < path_rest.len() {
        if p_rest[i] != path_rest[i] {
            return false;
        }
        i += 1;
    }
    i == p_rest.len() && (i == path_rest.len() || path_rest[i] == b'/')
}

/// Return longest common component-aligned prefix length of canonical `path1` and `path2`.
/// Exact port of `src/relpath.c::path_common_prefix`.
pub fn path_common_prefix(path1: &[u8], path2: &[u8]) -> usize {
    if path1.first() != Some(&b'/') || path2.first() != Some(&b'/') {
        return 0;
    }
    if (path1.get(1) == Some(&b'/')) != (path2.get(1) == Some(&b'/')) {
        return 0;
    }
    let mut i = 0usize;
    let mut ret = 0usize;
    while i < path1.len() && i < path2.len() {
        if path1[i] != path2[i] {
            break;
        }
        if path1[i] == b'/' {
            ret = i + 1;
        }
        i += 1;
    }
    if (i == path1.len() && i == path2.len())
        || (i == path1.len() && path2.get(i) == Some(&b'/'))
        || (i == path2.len() && path1.get(i) == Some(&b'/'))
    {
        ret = i;
    }
    ret
}

/// Compute `can_fname` relative to canonical `can_reldir`.
/// Returns `None` if no common prefix exists (e.g., distinct `/` vs `//` roots).
pub fn compute_relpath(can_fname: &[u8], can_reldir: &[u8]) -> Option<Vec<u8>> {
    let common_index = path_common_prefix(can_reldir, can_fname);
    if common_index == 0 {
        return None;
    }
    let mut relto_suffix = &can_reldir[common_index..];
    let mut fname_suffix = &can_fname[common_index..];

    if relto_suffix.first() == Some(&b'/') {
        relto_suffix = &relto_suffix[1..];
    }
    if fname_suffix.first() == Some(&b'/') {
        fname_suffix = &fname_suffix[1..];
    }

    let mut out = Vec::new();
    if !relto_suffix.is_empty() {
        out.extend_from_slice(b"..");
        for &b in relto_suffix {
            if b == b'/' {
                out.extend_from_slice(b"/..");
            }
        }
        if !fname_suffix.is_empty() {
            out.push(b'/');
            out.extend_from_slice(fname_suffix);
        }
    } else if !fname_suffix.is_empty() {
        out.extend_from_slice(fname_suffix);
    } else {
        out.push(b'.');
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_canonical_relpath_and_cat_bytes() {
        assert!(path_prefix(b"/", b"/a"));
        assert!(!path_prefix(b"/", b"//a"));
        assert!(path_prefix(b"/a/b", b"/a/b/c"));
        assert!(!path_prefix(b"/a/b", b"/a/bc"));
        assert_eq!(compute_relpath(b"/a/b/file", b"/a").as_deref(), Some(&b"b/file"[..]));
        assert_eq!(compute_relpath(b"/a", b"/a").as_deref(), Some(&b"."[..]));
        assert_eq!(compute_relpath(b"/x/y", b"/a/b").as_deref(), Some(&b"../../x/y"[..]));

        let mut v = Vec::new();
        cat_show_byte(false, 255, &mut v);
        assert_eq!(v, b"M-^?");
    }
}
