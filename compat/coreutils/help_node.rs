// SPDX-License-Identifier: GPL-3.0-or-later
#[inline]
fn rustbox_help_node(program: &[u8]) -> Option<&'static [u8]> {
    match program {
        b"[" => Some(b"test invocation\0"),
        b"coreutils" => Some(b"Multi-call invocation\0"),
        b"sha224sum" | b"sha256sum" | b"sha384sum" | b"sha512sum" => Some(b"sha2 utilities\0"),
        _ => None,
    }
}
