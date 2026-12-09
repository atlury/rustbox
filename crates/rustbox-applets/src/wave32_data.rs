// SPDX-License-Identifier: GPL-3.0-or-later
// Flex 2.6.4 skel.c and Bison 3.8.2 share/bison embedded as static assets.

pub static FLEX_SKEL_BYTES: &[u8] = include_bytes!("../assets/flex_skel.txt");

pub static BISON_DATADIR_FILES: &[(&[u8], &[u8])] = &[
    (b"README.md", include_bytes!("../assets/bison/README.md")),
    (b"bison-default.css", include_bytes!("../assets/bison/bison-default.css")),
    (b"m4sugar/foreach.m4", include_bytes!("../assets/bison/m4sugar/foreach.m4")),
    (b"m4sugar/m4sugar.m4", include_bytes!("../assets/bison/m4sugar/m4sugar.m4")),
    (b"skeletons/bison.m4", include_bytes!("../assets/bison/skeletons/bison.m4")),
    (b"skeletons/c++-skel.m4", include_bytes!("../assets/bison/skeletons/c++-skel.m4")),
    (b"skeletons/c++.m4", include_bytes!("../assets/bison/skeletons/c++.m4")),
    (b"skeletons/c-like.m4", include_bytes!("../assets/bison/skeletons/c-like.m4")),
    (b"skeletons/c-skel.m4", include_bytes!("../assets/bison/skeletons/c-skel.m4")),
    (b"skeletons/c.m4", include_bytes!("../assets/bison/skeletons/c.m4")),
    (b"skeletons/d-skel.m4", include_bytes!("../assets/bison/skeletons/d-skel.m4")),
    (b"skeletons/d.m4", include_bytes!("../assets/bison/skeletons/d.m4")),
    (b"skeletons/glr.c", include_bytes!("../assets/bison/skeletons/glr.c")),
    (b"skeletons/glr.cc", include_bytes!("../assets/bison/skeletons/glr.cc")),
    (b"skeletons/glr2.cc", include_bytes!("../assets/bison/skeletons/glr2.cc")),
    (b"skeletons/java-skel.m4", include_bytes!("../assets/bison/skeletons/java-skel.m4")),
    (b"skeletons/java.m4", include_bytes!("../assets/bison/skeletons/java.m4")),
    (b"skeletons/lalr1.cc", include_bytes!("../assets/bison/skeletons/lalr1.cc")),
    (b"skeletons/lalr1.d", include_bytes!("../assets/bison/skeletons/lalr1.d")),
    (b"skeletons/lalr1.java", include_bytes!("../assets/bison/skeletons/lalr1.java")),
    (b"skeletons/location.cc", include_bytes!("../assets/bison/skeletons/location.cc")),
    (b"skeletons/stack.hh", include_bytes!("../assets/bison/skeletons/stack.hh")),
    (b"skeletons/traceon.m4", include_bytes!("../assets/bison/skeletons/traceon.m4")),
    (b"skeletons/variant.hh", include_bytes!("../assets/bison/skeletons/variant.hh")),
    (b"skeletons/yacc.c", include_bytes!("../assets/bison/skeletons/yacc.c")),
    (b"xslt/bison.xsl", include_bytes!("../assets/bison/xslt/bison.xsl")),
    (b"xslt/xml2dot.xsl", include_bytes!("../assets/bison/xslt/xml2dot.xsl")),
    (b"xslt/xml2text.xsl", include_bytes!("../assets/bison/xslt/xml2text.xsl")),
    (b"xslt/xml2xhtml.xsl", include_bytes!("../assets/bison/xslt/xml2xhtml.xsl")),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_flex_and_bison_assets_intact() {
        assert_eq!(FLEX_SKEL_BYTES.split(|&b| b == b'\n').count(), 4067);
        assert_eq!(BISON_DATADIR_FILES.len(), 29);
        assert!(BISON_DATADIR_FILES.iter().all(|(n, d)| !n.is_empty() && !d.is_empty()));
    }
}
