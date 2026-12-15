// SPDX-License-Identifier: GPL-3.0-or-later

/// Return the final non-slash component of `path`, matching GNU `base_name`
/// followed by `strip_trailing_slashes` on Linux (`DOUBLE_SLASH_IS_DISTINCT_ROOT == false`).
pub fn base_name(path: &[u8]) -> &[u8] {
    if path.is_empty() {
        return b"";
    }
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return b"/";
    }
    let mut start = end;
    while start > 0 && path[start - 1] != b'/' {
        start -= 1;
    }
    &path[start..end]
}

/// Perform `basename` with optional `suffix` removal.
pub fn basename_with_suffix<'a>(path: &'a [u8], suffix: Option<&[u8]>) -> &'a [u8] {
    let name = base_name(path);
    if name == b"/" {
        return name;
    }
    let Some(sfx) = suffix else {
        return name;
    };
    if sfx.is_empty() || name.len() <= sfx.len() {
        return name;
    }
    let prefix_len = name.len() - sfx.len();
    if &name[prefix_len..] == sfx {
        &name[..prefix_len]
    } else {
        name
    }
}

/// Return the directory portion of `path`, matching GNU `dir_len` + `dirname`.
pub fn dirname_bytes(path: &[u8]) -> &[u8] {
    let mut len = path.len();
    // Strip trailing slashes of the final component (preserving '/' if all slashes).
    while len > 1 && path[len - 1] == b'/' {
        len -= 1;
    }
    // Strip trailing non-slash bytes (last component).
    while len > 0 && path[len - 1] != b'/' {
        len -= 1;
    }
    // Strip trailing slashes of the directory prefix, preserving root '/'.
    while len > 1 && path[len - 1] == b'/' {
        len -= 1;
    }
    if len == 0 {
        b"."
    } else {
        &path[..len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basename_matches_gnu() {
        assert_eq!(base_name(b""), b"");
        assert_eq!(base_name(b"/"), b"/");
        assert_eq!(base_name(b"//"), b"/");
        assert_eq!(base_name(b"///"), b"/");
        assert_eq!(base_name(b"/usr/bin/sort"), b"sort");
        assert_eq!(base_name(b"a/"), b"a");
        assert_eq!(basename_with_suffix(b"a.c", Some(b".c")), b"a");
        assert_eq!(basename_with_suffix(b".c", Some(b".c")), b".c");
        assert_eq!(basename_with_suffix(b"//", Some(b"/")), b"/");
    }

    #[test]
    fn dirname_matches_gnu() {
        assert_eq!(dirname_bytes(b""), b".");
        assert_eq!(dirname_bytes(b"plain"), b".");
        assert_eq!(dirname_bytes(b"a/"), b".");
        assert_eq!(dirname_bytes(b"/"), b"/");
        assert_eq!(dirname_bytes(b"//"), b"/");
        assert_eq!(dirname_bytes(b"///"), b"/");
        assert_eq!(dirname_bytes(b"/a/"), b"/");
        assert_eq!(dirname_bytes(b"/usr/bin"), b"/usr");
        assert_eq!(dirname_bytes(b"a/b///"), b"a");
    }
}
