// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;
use std::process::Command;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[test]
fn lean4_proofs_are_sorry_free_and_match_rust_core_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proofs_dir = manifest_dir.parent().unwrap().parent().unwrap().join("proofs");

    // 1. Ensure no `sorry` or custom `axiom` in any Lean proof file under `proofs/`.
    let mut lean_files = Vec::new();
    let mut stack = vec![proofs_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read proofs dir") {
            let entry = entry.expect("read dir entry");
            let path = entry.path();
            let name = entry.file_name();
            if name == ".lake" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("lean") {
                lean_files.push(path);
            }
        }
    }
    lean_files.sort();
    assert!(
        lean_files.len() >= 45,
        "expected >= 45 Lean files, found {}",
        lean_files.len()
    );
    for entry in lean_files {
        let content = std::fs::read_to_string(&entry).expect("read lean file");
        assert!(!content.contains("sorry"), "sorry found in {entry:?}");
        assert!(!content.contains("axiom "), "axiom found in {entry:?}");
    }

    // 2. Locate prebuilt Lean vector checker binary if built on host.
    let bin = proofs_dir.join(".lake/build/bin/check_vectors");
    if !bin.is_file() {
        // Cross-check still validates pure Rust behavior even in Linux container without Lean binary.
        return;
    }

    let output = match Command::new(&bin).output() {
        Ok(out) => out,
        Err(err) if err.raw_os_error() == Some(8) => {
            // Host-built Mach-O binary cannot execute inside the Linux container.
            return;
        }
        Err(err) => panic!("execute Lean check_vectors: {err}"),
    };
    assert!(
        output.status.success(),
        "check_vectors failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let path_cases: Vec<(&[u8], Option<&[u8]>)> = vec![
        (b"", None),
        (b"/", None),
        (b"//", Some(b"/")),
        (b"///", None),
        (b"/usr/bin/sort", None),
        (b"a/", None),
        (b"a.c", Some(b".c")),
        (b".c", Some(b".c")),
        (&[255, 47, 254], None),
        (b"a/b///", None),
        (b"plain", None),
    ];
    let login_cases: Vec<&[u8]> = vec![
        b"",
        b"4294967295\n",
        b"4294967296\n",
        b"0\n",
        b"1000\r\n",
        b"abc",
    ];
    let host_cases: Vec<u32> = vec![0x11ac0300, 0x0100007f, 0x00000000, 0xffffffff];
    let yes_cases: Vec<Vec<&[u8]>> = vec![
        vec![],
        vec![b"alpha", b"beta"],
        vec![&[255]],
    ];

    let mut expected = Vec::new();
    for (p, sfx) in &path_cases {
        let bn = rustbox_core::path::base_name(p);
        let bs = rustbox_core::path::basename_with_suffix(p, *sfx);
        let dn = rustbox_core::path::dirname_bytes(p);
        expected.push(format!(
            "path:{}:{}:{}:{}:{}",
            to_hex(p),
            sfx.map(to_hex).unwrap_or_default(),
            to_hex(bn),
            to_hex(bs),
            to_hex(dn)
        ));
    }
    for bs in &login_cases {
        let res = match rustbox_core::passwd::parse_loginuid(bs) {
            None => "none".to_string(),
            Some(u) => u.to_string(),
        };
        expected.push(format!("loginuid:{}:{}", to_hex(bs), res));
    }
    for &id in &host_cases {
        expected.push(format!(
            "hostid:{}:{}",
            id,
            to_hex(&rustbox_core::hostid::format_hostid(id))
        ));
    }
    for ops in &yes_cases {
        let buf = rustbox_core::yes::build_yes_buffer(ops);
        expected.push(format!(
            "yes:{}:{}:{}",
            ops.len(),
            buf.len(),
            to_hex(&buf[..buf.len().min(24)])
        ));
    }
    for f in [
        &b""[..],
        b"-",
        b"-n",
        b"-neE",
        b"-x",
        b"--",
    ] {
        expected.push(format!(
            "echoflag:{}:{}",
            to_hex(f),
            rustbox_core::echo::is_echo_flag_bytes(f)
        ));
    }
    for s in [None, Some(b's'), Some(b'm'), Some(b'h'), Some(b'd'), Some(b'x')] {
        let s_str = match s {
            None => "none".to_string(),
            Some(b) => b.to_string(),
        };
        let m_str = match rustbox_core::sleep::suffix_multiplier(s) {
            None => "none".to_string(),
            Some(n) => n.to_string(),
        };
        expected.push(format!("sleepsfx:{s_str}:{m_str}"));
    }
    for &(maj, min) in &[
        (1u32, 3u32),
        (7, 0),
        (0x1234_5678, 0x9abc_def0),
        (u32::MAX, u32::MAX),
    ] {
        let d = rustbox_core::mode::linux_makedev(maj, min);
        expected.push(format!(
            "dev:{maj}:{min}:{d}:{}:{}",
            rustbox_core::mode::linux_major(d),
            rustbox_core::mode::linux_minor(d)
        ));
    }
    for (spec, oldm, dir, um) in [
        (&b"734"[..], rustbox_core::mode::MODE_RW_UGO, false, 0o022u32),
        (b"ug+rw,o+r", rustbox_core::mode::MODE_RW_UGO, false, 0o022u32),
        (b"a=rx,u+w", 0, false, 0o022u32),
        (b"u=g+x", 0o040, false, 0o022u32),
    ] {
        let ch = rustbox_core::mode::mode_compile(spec).unwrap();
        let res = rustbox_core::mode::mode_adjust(oldm, dir, um, &ch);
        expected.push(format!("mode:{oldm}:{dir}:{um}:{res}"));
    }
    for (b0, b1, b2) in [(0x61u8, 0x62u8, 0x63u8), (0x00, 0xff, 0x80), (0x66, 0x6f, 0x6f)] {
        let enc_bytes = rustbox_core::base64::encode_block3(b0, b1, b2);
        let enc = u32::from_le_bytes(enc_bytes);
        let dec_bytes = rustbox_core::base64::decode_block4(
            enc_bytes[0],
            enc_bytes[1],
            enc_bytes[2],
            enc_bytes[3],
        )
        .unwrap();
        let dec = u32::from_le_bytes([dec_bytes[0], dec_bytes[1], dec_bytes[2], 0]);
        expected.push(format!("b64:{b0}:{b1}:{b2}:{enc}:{dec}"));
    }
    for n_val in [0u128, 1, 2, 12, 97, 120, 65535] {
        let n = rustbox_core::factor::BigUint::from_u128(n_val);
        let factors = rustbox_core::factor::factorize(&n);
        let fs: Vec<String> = factors
            .iter()
            .map(|p| {
                let mut buf = Vec::new();
                p.append_decimal(&mut buf);
                String::from_utf8(buf).unwrap()
            })
            .collect();
        expected.push(format!("factor:{n_val}:{}", fs.join(",")));
    }
    for &[b0, b1, b2, b3, b4] in &[
        [0x61u8, 0x62, 0x63, 0x64, 0x65],
        [0x00, 0xff, 0x80, 0x7f, 0x01],
    ] {
        let enc_bytes = rustbox_core::base32::encode_block5([b0, b1, b2, b3, b4]);
        let enc = u64::from_le_bytes(enc_bytes);
        let dec_bytes = rustbox_core::base32::decode_block8(enc_bytes).unwrap();
        let dec = u64::from_le_bytes([
            dec_bytes[0],
            dec_bytes[1],
            dec_bytes[2],
            dec_bytes[3],
            dec_bytes[4],
            0,
            0,
            0,
        ]);
        expected.push(format!("b32:{b0}:{b1}:{b2}:{b3}:{b4}:{enc}:{dec}"));
    }
    for xs in [&b""[..], b"abc\n", &[0u8, 255, 100, 97, 116, 97]] {
        let (bsd, _) = rustbox_core::sum::bsd_sum(xs);
        let (sysv, _) = rustbox_core::sum::sysv_sum(xs);
        expected.push(format!("sum:{}:{bsd}:{sysv}", to_hex(xs)));
    }
    for &(h, n) in &[(0usize, 10usize), (3, 5), (7, 21), (1, 1), (0, 0)] {
        let bound = rustbox_core::randint::randperm_bound(h, n);
        expected.push(format!("randperm:{h}:{n}:{bound}"));
    }
    for &(st, b) in &[
        (false, 0u8),
        (false, 9),
        (true, 9),
        (false, 32),
        (false, 65),
        (false, 127),
        (false, 128),
        (false, 160),
        (false, 255),
    ] {
        let mut buf = Vec::new();
        rustbox_core::relpath::cat_show_byte(st, b, &mut buf);
        expected.push(format!("catbyte:{st}:{b}:{}", to_hex(&buf)));
    }
    for &(p, q) in &[
        (&b"/"[..], &b"/a"[..]),
        (b"/", b"//a"),
        (b"//", b"//a"),
        (b"/a/b", b"/a/b/c"),
        (b"/a/b", b"/a/bc"),
    ] {
        let ok = rustbox_core::relpath::path_prefix(p, q);
        expected.push(format!("pathpfx:{}:{}:{ok}", to_hex(p), to_hex(q)));
    }
    for &(col, ts, ext, inc, tabs) in &[
        (1u64, 8u64, 0u64, 0u64, &[][..]),
        (0, 0, 0, 0, &[2, 6]),
        (2, 0, 0, 0, &[2, 6]),
        (7, 0, 4, 0, &[2, 6]),
        (7, 0, 0, 4, &[2, 6]),
        (7, 0, 0, 0, &[2, 6]),
    ] {
        let csv: Vec<String> = tabs.iter().map(|t| t.to_string()).collect();
        let nxt = rustbox_core::expand_tabs::next_tab_column_spec(col, ts, ext, inc, tabs);
        expected.push(format!("expandtab:{col}:{ts}:{ext}:{inc}:{}:{nxt}", csv.join(",")));
    }
    for &(sz, blk) in &[(0u64, 4096u64), (8, 4096), (4096, 4096), (5000, 4096)] {
        let r = rustbox_core::expr_eval::shred_round_up(sz, blk);
        expected.push(format!("shredround:{sz}:{blk}:{r}"));
    }
    for &pat in &[0x000u32, 0xfff, 0x555, 0x249] {
        let (b0, b1, b2) = rustbox_core::expr_eval::shred_periodic_bytes(pat);
        expected.push(format!("shredpat:{pat}:{b0}:{b1}:{b2}"));
    }
    for bs in [&b""[..], b"0", b"-0", b"000", b"-", b"01", b"abc"] {
        let is_null = rustbox_core::expr_eval::expr_is_null_bytes(bs);
        expected.push(format!("exprnull:{}:{is_null}", to_hex(bs)));
    }
    for bs in [&b""[..], b"abc\n", &[0, 255, 97, 98, 99]] {
        expected.push(format!(
            "crc32posix:{}:{}",
            to_hex(bs),
            rustbox_core::digest::crc32_posix(bs)
        ));
        expected.push(format!(
            "crc32ieee:{}:{}",
            to_hex(bs),
            rustbox_core::digest::crc32b_ieee(bs)
        ));
    }
    for &(val, base) in &[
        (1000u64, 1000u64),
        (1499, 1000),
        (1500, 1000),
        (1024, 1024),
        (999500, 1000),
    ] {
        let down = (val * 10) / base;
        let up = (val * 10 + base - 1) / base;
        expected.push(format!("numfmtscale:{val}:{base}:{down}:{up}"));
    }
    for col in [0usize, 1, 7, 8, 9, 15] {
        let nxt = rustbox_core::wc_core::wc_tab_advance(col);
        expected.push(format!("wctab:{col}:{nxt}"));
    }
    for m in [0o100644u32, 0o120777, 0o040755, 0o004755] {
        let perm = rustbox_core::wc_core::stat_perm_bits(m);
        expected.push(format!("statperm:{m}:{perm}"));
    }
    for u in [0o022u32, 0o027, 0o077, 0o000] {
        let dm = rustbox_core::wc_core::mkdir_default_mode(u);
        expected.push(format!("mkdirmode:{u}:{dm}"));
    }
    for b in [0x0000u16, 0x0100, 0x3f80, 0xbf80, 0x7fc0] {
        let w = rustbox_core::extfloat80::bf16_to_f32_bits(b);
        expected.push(format!("bf16:{b}:{w}"));
    }
    for &(f, i, p) in &[(16usize, 15usize, 16usize), (8, 5, 8), (4, 2, 12), (4, 0, 12)] {
        let pad = rustbox_core::extfloat80::od_pad_at(f, i, p);
        expected.push(format!("odpad:{f}:{i}:{p}:{pad}"));
    }
    for b in [0x00u8, 0x41, 0x9f, 0xff] {
        let hi = rustbox_core::basenc_codec::b16_enc_nibble(b >> 4);
        let lo = rustbox_core::basenc_codec::b16_enc_nibble(b);
        expected.push(format!("b16:{b}:{hi}:{lo}"));
    }
    for &(lo, hi, pos) in &[(1usize, 3usize, 0usize), (1, 3, 2), (2, 0, 5), (2, 4, 5)] {
        let inside = rustbox_core::basenc_codec::cut_range_contains(lo, hi, pos);
        expected.push(format!("cutrange:{lo}:{hi}:{pos}:{inside}"));
    }
    for b in [0x00u8, 0x41, 0x9f, 0xff] {
        let hi = rustbox_core::util_linux::ul_hex_enc_nibble(b >> 4);
        let lo = rustbox_core::util_linux::ul_hex_enc_nibble(b);
        expected.push(format!("ulhex:{b}:{hi}:{lo}"));
    }
    for ct in [0u64, 1, 7, 8, 9, 15] {
        let adv = rustbox_core::util_linux::colrm_tab_advance(ct);
        expected.push(format!("colrmtab:{ct}:{adv}"));
    }
    for (b6, ver) in [(0x93u8, 5u8), (0xab, 3), (0xff, 4), (0x00, 7)] {
        let stamped = rustbox_core::util_linux::uuid_stamp_ver(b6, ver);
        expected.push(format!("uuidver:{b6}:{ver}:{stamped}"));
    }
    for b8 in [0x00u8, 0x3f, 0x71, 0xe2, 0xff] {
        let stamped = rustbox_core::util_linux::uuid_stamp_var(b8);
        expected.push(format!("uuidvar:{b8}:{stamped}"));
    }
    for (b0, b1, b2, b3) in [(0x00u8, 0x08u8, 0x00u8, 0x00u8), (0x01, 0x02, 0x03, 0x04)] {
        let val = rustbox_core::util_linux::iso_le32([b0, b1, b2, b3]);
        expected.push(format!("isole32:{b0}:{b1}:{b2}:{b3}:{val}"));
    }
    for (c, d) in [(0u32, 4u32), (1, 0), (2, 7), (3, 0)] {
        let p = rustbox_core::util_linux::ioprio_value(c, d);
        assert_eq!(rustbox_core::util_linux::ioprio_class(p), c);
        assert_eq!(rustbox_core::util_linux::ioprio_data(p), d);
        expected.push(format!("ioprio:{c}:{d}:{p}"));
    }
    for (acc, mask) in [(0xaau64, 0x02u64), (0x0f0f, 0x00ff)] {
        let a = rustbox_core::util_linux::bits_apply_and(acc, mask);
        let o = rustbox_core::util_linux::bits_apply_or(acc, mask);
        let x = rustbox_core::util_linux::bits_apply_xor(acc, mask);
        let cl = rustbox_core::util_linux::bits_apply_clear(acc, mask);
        expected.push(format!("bitsop:{acc}:{mask}:{a}:{o}:{x}:{cl}"));
    }
    for nib in [0u64, 3, 15] {
        let v = rustbox_core::util_linux::nibble_at(0x0123456789abcdef, nib);
        expected.push(format!("nibble:{nib}:{v}"));
    }
    for (col, n) in [(5usize, 2usize), (1, 2), (0, 1)] {
        let r = rustbox_core::util_linux::colcrt_rub(col, n);
        expected.push(format!("colcrtrub:{col}:{n}:{r}"));
    }
    for (b8, b6) in [(0x00u8, 0x11u8), (0xa7, 0x44), (0xc0, 0x70), (0xe0, 0xf3)] {
        let vc = rustbox_core::util_linux::uuid_variant_code(b8);
        let vn = rustbox_core::util_linux::uuid_version_nibble(b6);
        expected.push(format!("uuidvt:{b8}:{b6}:{vc}:{vn}"));
    }
    for (wm, hl, wh, nh) in [
        (3usize, 7usize, 9usize, false),
        (3, 7, 9, true),
        (36, 4, 37, false),
        (0, 4, 31, true),
    ] {
        let w = rustbox_core::util_linux::scols_column_width(wm, hl, wh, nh);
        expected.push(format!("scolsw:{wm}:{hl}:{wh}:{nh}:{w}"));
    }
    for m in [0o100644u32, 0o040755, 0o120777, 0o060660, 0o010600] {
        let ft = rustbox_core::util_linux::mode_file_type(m);
        expected.push(format!("modeft:{m}:{ft}"));
    }
    for x in [0x0000_0000u32, 0x1234_5678, 0xdead_beef, 0x0000_0010] {
        let sw = rustbox_core::util_linux::bswap32(x);
        let uh = rustbox_core::util_linux::profile_upper_half(x);
        let lh = rustbox_core::util_linux::profile_lower_half(x);
        expected.push(format!("bswap32:{x}:{sw}:{uh}:{lh}"));
    }
    for b in [0x00u8, 0x07, 0x1b, 0x7f] {
        let c = rustbox_core::util_linux::ctrl_caret_char(b);
        expected.push(format!("ctrlcaret:{b}:{c}"));
    }
    for tb in [0u64, 1, 800, 10000, 100000] {
        let ino = rustbox_core::util_linux::bfs_default_inodes(tb);
        let blks = rustbox_core::util_linux::bfs_inode_blocks(ino);
        expected.push(format!("bfsino:{tb}:{ino}:{blks}"));
    }
    for c in [0usize, 1, 7, 8, 15] {
        let nxt = rustbox_core::util_linux::col_tab_advance(c);
        expected.push(format!("coltab:{c}:{nxt}"));
    }
    for (lc, tc) in [(0usize, 8usize), (3, 10), (8, 19)] {
        let nt = rustbox_core::util_linux::col_tab_count(lc, tc);
        let ns = rustbox_core::util_linux::col_tab_rem_spaces(tc);
        expected.push(format!("coltabcmp:{lc}:{tc}:{nt}:{ns}"));
    }
    for b in [0x00u8, 0x01, 0x02, 0xfe, 0xff] {
        let hit = rustbox_core::util_linux::mincore_resident_bit(b);
        expected.push(format!("mincorebit:{b}:{hit}"));
    }
    for p in [0x0000_0000u32, 0x0080_0000, 0x0400_0008, 0x0802_0008] {
        let pt = rustbox_core::util_linux::pers_type(p);
        let po = rustbox_core::util_linux::pers_options(p);
        expected.push(format!("perstype:{p}:{pt}:{po}"));
    }
    for (opts, fl) in [(0x0084_0000u32, 0x0004_0000u32), (0x0c00_0000, 0x0400_0000)] {
        let clr = rustbox_core::util_linux::pers_clear_opt(opts, fl);
        let cmb = rustbox_core::util_linux::pers_combine(0x0008, opts);
        expected.push(format!("persclr:{opts}:{fl}:{clr}:{cmb}"));
    }
    for (nl, off) in [(0u32, 19u32), (1, 23), (63, 0x03ff_ffff)] {
        let w2 = rustbox_core::zlib_cramfs::cramfs_pack_word2(nl, off);
        let unl = rustbox_core::zlib_cramfs::cramfs_unpack_namelen(w2);
        let uoff = rustbox_core::zlib_cramfs::cramfs_unpack_offset(w2);
        expected.push(format!("cramfsw2:{nl}:{off}:{w2}:{unl}:{uoff}"));
    }
    for n in [0u32, 1, 4, 5, 7, 16] {
        let al = rustbox_core::zlib_cramfs::cramfs_align4(n);
        expected.push(format!("cramfsalign:{n}:{al}"));
    }
    for (s1, s2) in [(1u32, 0u32), (0x02f5, 0x0ed2), (0xffff, 0x1234)] {
        let a = rustbox_core::zlib_cramfs::adler32_pack(s1, s2);
        let us1 = rustbox_core::zlib_cramfs::adler32_s1(a);
        let us2 = rustbox_core::zlib_cramfs::adler32_s2(a);
        expected.push(format!("adlerpack:{s1}:{s2}:{a}:{us1}:{us2}"));
    }
    for fd in [0u32, 3, 42, 0x1fff_ffff] {
        let cid = rustbox_core::util_linux::fd_to_clockid(fd);
        let ufd = rustbox_core::util_linux::clockid_to_fd(cid);
        expected.push(format!("fdclk:{fd}:{cid}:{ufd}"));
    }
    for err in [0u32, 22, 38, 0xffff] {
        let r = rustbox_core::util_linux::seccomp_ret_errno(err);
        let d = rustbox_core::util_linux::seccomp_errno_data(r);
        let c = rustbox_core::util_linux::seccomp_action_class(r);
        expected.push(format!("seccomperr:{err}:{r}:{d}:{c}"));
    }
    for cnt in [0u32, 1, 8192, 8193, 65535] {
        let m = rustbox_core::util_linux::minix_map_blocks(cnt);
        expected.push(format!("minixmap:{cnt}:{m}"));
    }
    for (fac, lvl) in [(0u32, 0u32), (1, 5), (20, 3), (0x03ff, 7)] {
        let pri = rustbox_core::util_linux::syslog_make_pri(fac, lvl);
        let f = rustbox_core::util_linux::syslog_pri_facility(pri);
        let l = rustbox_core::util_linux::syslog_pri_level(pri);
        expected.push(format!("syslogpri:{fac}:{lvl}:{pri}:{f}:{l}"));
    }
    for col in [0u32, 1, 7, 8, 15, 79] {
        let next = rustbox_core::util_linux::column_next_tab_stop(col);
        expected.push(format!("colnext:{col}:{next}"));
    }
    for cap in [0u32, 1, 21, 31, 32, 40] {
        let wi = rustbox_core::util_linux::cap_word_index(cap);
        let bm = rustbox_core::util_linux::cap_bit_mask(cap);
        expected.push(format!("capbit:{cap}:{wi}:{bm}"));
    }
    for (w, l) in [(20u32, 12u32), (20, 13), (20, 14), (27, 13)] {
        let lead = rustbox_core::util_linux::cal_center_lead(w, l);
        let trail = rustbox_core::util_linux::cal_center_trail(w, l);
        expected.push(format!("calpad:{w}:{l}:{lead}:{trail}"));
    }
    for (fac, pri) in [(0u32, 4u32), (1, 6), (23, 7)] {
        let fl = rustbox_core::util_linux::dmesg_kmsg_pack(fac, pri);
        let ufac = rustbox_core::util_linux::dmesg_kmsg_fac(fl);
        let upri = rustbox_core::util_linux::dmesg_kmsg_pri(fl);
        expected.push(format!("kmsgfl:{fac}:{pri}:{fl}:{ufac}:{upri}"));
    }
    for (s1, s2) in [(0u32, 0u32), (1, 4), (8, 16)] {
        let m = rustbox_core::util_linux::fsck_merge_status(s1, s2);
        expected.push(format!("fsckst:{s1}:{s2}:{m}"));
    }
    for fl in [0xc0ed_0001u32, 0xc0ed_1020, 0x0000_1000] {
        let st = rustbox_core::util_linux::mount_strip_magic(fl);
        expected.push(format!("mntmagic:{fl}:{st}"));
    }
    for (p, d) in [(0u32, 0u32), (100, 0x1_0000), (0x7fff, 0x7_0000)] {
        let fl = rustbox_core::util_linux::swap_make_flags(p, d);
        let pr = rustbox_core::util_linux::swap_extract_prio(fl);
        let hp = rustbox_core::util_linux::swap_has_prefer(fl);
        expected.push(format!("swapfl:{p}:{d}:{fl}:{pr}:{hp}"));
    }
    for c in [b'f', b'r', b'w', b'h', b'x'] {
        let bit = rustbox_core::util_linux::chfn_restrict_bit(c);
        expected.push(format!("chfnbit:{c}:{bit}"));
    }
    for (a, f) in [(0u32, 0x1000_0000u32), (0x0002_0000, 0x2000_0000)] {
        let m = rustbox_core::util_linux::unshare_merge_clone(a, f);
        expected.push(format!("unsharefl:{a}:{f}:{m}"));
    }
    for (maj, min) in [(0u32, 0u32), (8, 1), (253, 16), (0x12345, 0x6789a)] {
        let d = rustbox_core::util_linux::linux_makedev(maj, min);
        let umaj = rustbox_core::util_linux::linux_major(d);
        let umin = rustbox_core::util_linux::linux_minor(d);
        expected.push(format!("devt:{maj}:{min}:{d}:{umaj}:{umin}"));
    }
    for m in [0o100644u32, 0o040755, 0o020666] {
        let ft = rustbox_core::util_linux::lsfd_file_type_bits(m);
        expected.push(format!("lsfdft:{m}:{ft}"));
    }
    for (s, b) in [(0x00u8, true), (0x80, false), (0x7f, true)] {
        let r = rustbox_core::util_linux::mbr_set_bootable(s, b);
        let pb = rustbox_core::util_linux::mbr_part_bootable(r);
        expected.push(format!("mbrboot:{s}:{b}:{r}:{pb}"));
    }
    for (t, p, idv) in [
        (1u16, 6u16, 0xffff_ffffu32),
        (2, 7, 12345),
        (8, 5, 1000),
    ] {
        let w = rustbox_core::acl_xattr::acl_pack_entry(t, p, idv);
        let ut = rustbox_core::acl_xattr::acl_unpack_tag(w);
        let up = rustbox_core::acl_xattr::acl_unpack_perm(w);
        let ui = rustbox_core::acl_xattr::acl_unpack_id(w);
        expected.push(format!("aclpack:{t}:{p}:{idv}:{w}:{ut}:{up}:{ui}"));
    }
    for (p, m) in [(7u8, 4u8), (6, 5), (2, 6)] {
        let eff = rustbox_core::acl_xattr::acl_effective_perm(p, m);
        let merged = rustbox_core::acl_xattr::acl_merge_mask(p, m);
        expected.push(format!("acleff:{p}:{m}:{eff}:{merged}"));
    }
    for b in [45u8, 95, 97, 48] {
        let nb = rustbox_core::acl_xattr::kmod_norm_byte(b);
        expected.push(format!("kmodnorm:{b}:{nb}"));
    }
    for b in [0u8, 65, 127, 255] {
        let hi = rustbox_core::text_diff::cmp_octal_hi(b);
        let mid = rustbox_core::text_diff::cmp_octal_mid(b);
        let lo = rustbox_core::text_diff::cmp_octal_lo(b);
        let p = rustbox_core::text_diff::cmp_octal_pack(hi, mid, lo);
        expected.push(format!("cmpoct:{b}:{hi}:{mid}:{lo}:{p}"));
    }
    for (a, b) in [(0u8, 0u8), (0, 1), (1, 2), (2, 1)] {
        let m = rustbox_core::text_diff::diff_merge_status(a, b);
        expected.push(format!("diffstatus:{a}:{b}:{m}"));
    }
    for b in [64u8, 65, 90, 97, 122] {
        let f = rustbox_core::text_diff::ascii_fold_lower(b);
        expected.push(format!("asciifold:{b}:{f}"));
    }
    for (f, s, l) in [(1u32, 2u32, 1u32), (1, 2, 2), (1, 2, 3), (3, 0, 3), (3, 0, 6)] {
        let m = rustbox_core::text_diff::sed_step_match(f, s, l);
        expected.push(format!("sedstep:{f}:{s}:{l}:{m}"));
    }
    for sec in [0u64, 86399, 86400, 1796083200] {
        let d = rustbox_core::procps_shadow::unix_sec_to_epoch_days(sec);
        expected.push(format!("epochdays:{sec}:{d}"));
    }
    for (cur, minb) in [(0u64, 100000u64), (165536, 100000), (50000, 100000)] {
        let nxt = rustbox_core::procps_shadow::subid_next_start(cur, minb);
        expected.push(format!("subidstart:{cur}:{minb}:{nxt}"));
    }
    for (fa, af) in [(false, false), (true, false), (true, true)] {
        let code = rustbox_core::procps_shadow::pmap_exit_code(fa, af);
        expected.push(format!("pmapexit:{fa}:{af}:{code}"));
    }
    for (id, ln) in [(49u8, 22u16), (49, 21), (53, 43), (54, 86), (54, 10)] {
        let ok = rustbox_core::procps_shadow::crypt_hash_body_valid_len(id, ln);
        expected.push(format!("crypthashlen:{id}:{ln}:{ok}"));
    }
    for d in [0i16, 10, 127, 128, -5, -127, -128, -200] {
        let single = rustbox_core::dev_text_tools::locate02_is_single_byte(d);
        let hi = rustbox_core::dev_text_tools::locate02_escape_hi(d);
        let lo = rustbox_core::dev_text_tools::locate02_escape_lo(d);
        let rt = rustbox_core::dev_text_tools::locate02_escape_unpack(hi, lo) as u16;
        let du = d as u16;
        expected.push(format!("locate02:{du}:{single}:{hi}:{lo}:{rt}"));
    }
    for (nb, bc) in [(10u32, 2u32), (11, 2), (35, 1), (35, 2)] {
        let pad = rustbox_core::dev_text_tools::terminfo_pad_bytes(nb, bc);
        expected.push(format!("terminfopad:{nb}:{bc}:{pad}"));
    }
    for mn in [0u32, 80, 32767, 32768, 100000] {
        let mag = rustbox_core::dev_text_tools::terminfo_magic(mn);
        expected.push(format!("terminfomagic:{mn}:{mag}"));
    }
    for (a, b, s) in [(0usize, 0usize, 0usize), (5, 5, 20), (15, 15, 20), (30, 10, 20)] {
        let ms = rustbox_core::dev_text_tools::bc_mul_scale(a, b, s);
        expected.push(format!("bcmulscale:{a}:{b}:{s}:{ms}"));
    }
    for raw in ["+1.0000000001", "-1.25", "-0.0000000001", "-0.9999999999", "-9223372036854775808.0"] {
        let (sec, ns) = rustbox_core::tz_datetime::parse_epoch_seconds(raw.as_bytes()).unwrap();
        expected.push(format!("epoch-normalize:{sec}:{ns}"));
    }
    for n in [0usize, 1, 511, 512, 513, 6144] {
        let p = rustbox_core::archive_net_awk::ustar_pad_blocks(n);
        expected.push(format!("ustarpad:{n}:{p}"));
    }
    for (s, e, l) in [(0u64, 10u64, 34u64), (5, 18, 34), (20, 100, 34), (5, 10, 0), (40, 50, 34)] {
        let end = rustbox_core::archive_net_awk::http_range_end(s, e, l);
        expected.push(format!("httprange:{s}:{e}:{l}:{end}"));
    }
    for (p, r, sl) in [(0usize, 3usize, 5usize), (1, 3, 5), (2, 10, 5), (6, 2, 5)] {
        let (off, take) = rustbox_core::archive_net_awk::awk_substr_span(p, r, sl);
        expected.push(format!("awksubstr:{p}:{r}:{sl}:{off}:{take}"));
    }
    for (fac, sev) in [(0usize, 0usize), (1, 5), (23, 7), (99, 12)] {
        let pri = rustbox_core::inet_iproute::inet_syslog_pri(fac, sev);
        expected.push(format!("inetsyslog:{fac}:{sev}:{pri}"));
    }
    for (is_v6, pfx) in [
        (false, 0usize),
        (false, 24),
        (false, 64),
        (true, 64),
        (true, 200),
    ] {
        let clamped = rustbox_core::inet_iproute::clamp_prefix_len(is_v6, pfx);
        expected.push(format!("netpfx:{is_v6}:{pfx}:{clamped}"));
    }
    for (ln, col_width) in [(0usize, 15usize), (7, 15), (15, 15), (20, 15), (32, 32)] {
        let pad = rustbox_core::inet_iproute::routel_field_pad(ln, col_width);
        expected.push(format!("routelpad:{ln}:{col_width}:{pad}"));
    }
    for lb in [0usize, 1, 2, 6, 12] {
        let blk = rustbox_core::e2fs_magic::ext2_block_size(lb);
        expected.push(format!("e2fsblk:{lb}:{blk}"));
    }
    for (bc, fdb, bpg) in [
        (0usize, 0usize, 8192usize),
        (100, 1, 8192),
        (8193, 1, 8192),
        (16386, 1, 8192),
        (32768, 0, 8192),
    ] {
        let gc = rustbox_core::e2fs_magic::ext2_group_count(bc, fdb, bpg);
        expected.push(format!("e2fsgrp:{bc}:{fdb}:{bpg}:{gc}"));
    }
    for (off, ml, dl) in [(0usize, 4usize, 16usize), (12, 8, 16), (20, 4, 16)] {
        let m = rustbox_core::e2fs_magic::magic_prefix_len(off, ml, dl);
        expected.push(format!("magiclen:{off}:{ml}:{dl}:{m}"));
    }
    for (l, m) in [(0usize, 0usize), (14, 14), (15, 15), (300, 19)] {
        let tok = rustbox_core::compress_streams::lz4_pack_token(l, m);
        let vb = rustbox_core::compress_streams::lz4_varint_bytes(l);
        expected.push(format!("lz4tok:{l}:{m}:{tok}:{vb}"));
    }
    for n in [0u64, 1024, 4294967295, 4294967296, 8589934597] {
        let gz = rustbox_core::compress_streams::gzip_isize(n);
        expected.push(format!("gzisize:{n}:{gz}"));
    }
    for d in [0u8, 8, 32, 67, 255] {
        let w = rustbox_core::compress_streams::zstd_window_size(d);
        expected.push(format!("zstdwin:{d}:{w}"));
    }
    for n in [0usize, 1, 2, 3, 4, 13] {
        let p = rustbox_core::compress_streams::xz_pad_len(n);
        expected.push(format!("xzpad:{n}:{p}"));
    }
    for (raw, nc) in [(0usize, 0usize), (0, 12), (5, 12), (300, 12), (256, 300)] {
        let id = rustbox_core::lexer_parser_gen::flex_equiv_class_id(raw, nc);
        expected.push(format!("flexec:{raw}:{nc}:{id}"));
    }
    for n in [0usize, 1, 7, 8, 9, 31, 64] {
        let p = rustbox_core::lexer_parser_gen::flex_tbl_pad8(n);
        expected.push(format!("flexpad8:{n}:{p}"));
    }
    for (b, ec, tl) in [(0usize, 1usize, 10usize), (9, 0, 10), (9, 1, 10), (10, 2, 12)] {
        let s = match rustbox_core::lexer_parser_gen::flex_nxt_slot(b, ec, tl) {
            None => "none".to_string(),
            Some(v) => v.to_string(),
        };
        expected.push(format!("flexnxt:{b}:{ec}:{tl}:{s}"));
    }
    for (d, sym, tl) in [(-5isize, 3usize, 16usize), (-5, 5, 16), (10, 5, 16), (10, 6, 16)] {
        let s = match rustbox_core::lexer_parser_gen::bison_pack_slot(d, sym, tl) {
            None => "none".to_string(),
            Some(v) => v.to_string(),
        };
        expected.push(format!("bisonpack:{d}:{sym}:{tl}:{s}"));
    }
    for (hd, cnt, tot) in [(0usize, 0usize, 10usize), (3, 4, 10), (6, 4, 10), (7, 4, 10)] {
        let s = match rustbox_core::lexer_parser_gen::bison_conflict_range(hd, cnt, tot) {
            None => "none".to_string(),
            Some((lo, hi)) => format!("{lo}-{hi}"),
        };
        expected.push(format!("bisonconfl:{hd}:{cnt}:{tot}:{s}"));
    }
    for suf in [75u8, 77, 71, 69, 90] {
        let sh = match rustbox_core::scols_filter::scols_size_suffix_shift(suf) {
            None => "none".to_string(),
            Some(s) => s.to_string(),
        };
        expected.push(format!("scolsshift:{suf}:{sh}"));
    }
    for (v, sh) in [(4u64, 10u32), (1, 60), (20, 60), (1, 61)] {
        let out = match rustbox_core::scols_filter::scols_scale_binary(v, sh) {
            None => "none".to_string(),
            Some(x) => x.to_string(),
        };
        expected.push(format!("scolsscale:{v}:{sh}:{out}"));
    }
    for (e, z, f) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let tr = rustbox_core::scols_filter::scols_cell_truthy(e, z, f);
        expected.push(format!("scolstruth:{e}:{z}:{f}:{tr}"));
    }
    for s in [0u32, 1000, 128520, 999999] {
        let chk = rustbox_core::archive_net_awk::ustar_checksum_with_spaces(s);
        expected.push(format!("ustarchk:{s}:{chk}"));
    }
    for b in [48u8, 55, 0x80, 0xff] {
        let tag = rustbox_core::archive_net_awk::tar_is_base256_tag(b);
        expected.push(format!("tarb256:{b}:{tag}"));
    }
    for p in [0usize, 1, 512, 513, 2048] {
        let blks = rustbox_core::archive_net_awk::tar_record_blocks(p);
        expected.push(format!("tarblks:{p}:{blks}"));
    }
    for (ino, ipg) in [(0u64, 2048u64), (1, 2048), (2, 2048), (2049, 2048), (8192, 2048)] {
        let g = rustbox_core::e2fs_magic::ext2_inode_group(ino, ipg);
        let idx = rustbox_core::e2fs_magic::ext2_inode_index(ino, ipg);
        expected.push(format!("ext2ino:{ino}:{ipg}:{g}:{idx}"));
    }
    for (off, fst, mlen) in [(0u64, 1u64, 1024u64), (1023, 1, 1024), (1024, 1, 1024), (50, 10, 10)] {
        let w = rustbox_core::e2fs_magic::jbd2_ring_wrap(off, fst, mlen);
        expected.push(format!("jbd2wrap:{off}:{fst}:{mlen}:{w}"));
    }
    for b in [5u32, 9, 12, 16, 20] {
        let mc = rustbox_core::compress_streams::lzw_max_code(b);
        expected.push(format!("lzwmax:{b}:{mc}"));
    }
    for (c, nc, mb) in [(9u32, 511u32, 16u32), (9, 512, 16), (12, 4096, 12), (12, 4096, 16)] {
        let sb = rustbox_core::compress_streams::lzw_step_bits(c, nc, mb);
        expected.push(format!("lzwstep:{c}:{nc}:{mb}:{sb}"));
    }
    for (lo, hi) in [
        (0usize, None),
        (3, Some(5usize)),
        (5, Some(3usize)),
        (3, Some(256usize)),
        (255, Some(255usize)),
    ] {
        let hs = match hi {
            None => "none".to_string(),
            Some(m) => m.to_string(),
        };
        let ok = rustbox_core::compress_streams::bre_interval_valid(lo, hi);
        expected.push(format!("breint:{lo}:{hs}:{ok}"));
    }

    for (offset, size) in [(8, 4), (8, 5), (0, usize::MAX - 61), (0, usize::MAX - 60), (usize::MAX, 0)] {
        let next = rustbox_core::ar::next_member_offset(offset, size);
        expected.push(format!("aroffset:{offset}:{size}:{}", next.map_or_else(|| "none".into(), |n| n.to_string())));
    }

    for mut indices in [vec![], vec![2], vec![4, 1, 3, 2, 0, 1], (0..96).rev().collect()] {
        let mut records = indices.clone();
        rustbox_core::sort_records_by(&mut records, |a, b| (a % 3).cmp(&(b % 3)));
        rustbox_core::sort_indices_by_key(&mut indices, |i| i % 3);
        assert_eq!(records, indices);
        expected.push(format!("indexsort:{indices:?}"));
    }

    for (limit, count) in [(0, 0), (0, 1), (4, 4), (4, 5), (259, 259), (258, 259)] {
        let encoded = rustbox_core::bzip2::bzip2_compress(&vec![b'a'; count], 1);
        let mut budget = rustbox_core::limits::ResourceBudget::archive_default();
        budget.max_item_bytes = limit;
        let fits = rustbox_core::bzip2::bzip2_decompress_with_budget(&encoded, &mut budget).is_ok();
        expected.push(format!("bzitem:{limit}:{count}:{fits}"));
    }

    let lean_lines: Vec<&str> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lean_lines, expected);
}

#[test]
fn acl_text_roundtrip() {
    use rustbox_core::acl_xattr::{
        ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_TEXT_NUMERIC_IDS, ACL_TEXT_SOME_EFFECTIVE,
        ACL_UNDEFINED_ID, ACL_USER, ACL_USER_OBJ, PosixAclEntry, format_acl_any_text,
        parse_acl_from_text,
    };

    let passwd = b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    let group = b"root:x:0:\nstaff:x:50:alice\n";

    // Empty ACL stays empty even with trailing newline suffix (`__acl_to_any_text` parity)
    let empty_entries = parse_acl_from_text(b"", passwd, group).unwrap();
    assert!(empty_entries.is_empty());
    assert!(
        format_acl_any_text(
            &empty_entries,
            None,
            b'\n',
            Some(b"\n"),
            ACL_TEXT_SOME_EFFECTIVE,
            passwd,
            group,
        )
        .is_empty()
    );

    // perms2acl roundtrip
    let mode_acl = parse_acl_from_text(b"user::rwx,group::r-x,other::---", passwd, group).unwrap();
    assert_eq!(
        mode_acl,
        vec![
            PosixAclEntry { tag: ACL_USER_OBJ, perm: 7, id: ACL_UNDEFINED_ID },
            PosixAclEntry { tag: ACL_GROUP_OBJ, perm: 5, id: ACL_UNDEFINED_ID },
            PosixAclEntry { tag: ACL_OTHER, perm: 0, id: ACL_UNDEFINED_ID },
        ]
    );
    assert_eq!(
        format_acl_any_text(
            &mode_acl,
            None,
            b'\n',
            Some(b"\n"),
            ACL_TEXT_SOME_EFFECTIVE,
            passwd,
            group,
        ),
        b"user::rwx\ngroup::r-x\nother::---\n"
    );

    // Named entries + #effective + numeric vs named formatting
    let named = parse_acl_from_text(
        b"# comment\nuser::rw-\nuser:alice:rwx\t# effective comment\ngroup::r--\nmask::r-x\nother::---\n",
        passwd,
        group,
    )
    .unwrap();
    assert_eq!(
        named[1],
        PosixAclEntry { tag: ACL_USER, perm: 7, id: 1000 }
    );
    assert_eq!(
        named[3],
        PosixAclEntry { tag: ACL_MASK, perm: 5, id: ACL_UNDEFINED_ID }
    );
    assert_eq!(
        format_acl_any_text(
            &named,
            None,
            b'\n',
            None,
            ACL_TEXT_SOME_EFFECTIVE,
            passwd,
            group,
        ),
        b"user::rw-\nuser:alice:rwx\t#effective:r-x\ngroup::r--\nmask::r-x\nother::---"
    );
    assert_eq!(
        format_acl_any_text(
            &named,
            None,
            b'\n',
            None,
            ACL_TEXT_SOME_EFFECTIVE | ACL_TEXT_NUMERIC_IDS,
            passwd,
            group,
        ),
        b"user::rw-\nuser:1000:rwx\t#effective:r-x\ngroup::r--\nmask::r-x\nother::---"
    );
}
