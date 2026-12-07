// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use rustbox_applets::dispatch;
use rustbox_sys::mock::MockSys;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() >> 24) as u8);
        }
        out
    }

    fn fill_rand_bytes(&mut self, min: usize, span: usize) -> Vec<u8> {
        let len = min + self.next_usize(span);
        self.fill_bytes(len)
    }

    fn mutate(&mut self, base: &[u8], max_flips: usize) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return self.fill_rand_bytes(1, 64);
        }
        let flips = 1 + self.next_usize(max_flips.max(1));
        for _ in 0..flips {
            let mode = self.next_usize(4);
            let idx = self.next_usize(out.len());
            match mode {
                0 => out[idx] ^= 1u8 << self.next_usize(8),
                1 => out[idx] = (self.next_u64() & 0xff) as u8,
                2 if out.len() > 2 => {
                    let cut = 1 + self.next_usize(out.len() - 1);
                    out.truncate(cut);
                }
                _ => {
                    let extra = (self.next_u64() & 0xff) as u8;
                    out.insert(idx, extra);
                }
            }
        }
        out
    }
}

fn run_in_mock(applet: &[u8], args: &[&[u8]], stdin: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut sys = MockSys::default();
    sys.stdin = stdin.to_vec();
    let rc = dispatch(applet, applet, args, &mut sys).expect("registered applet");
    (rc, sys.stdout, sys.stderr)
}

#[test]
fn fuzz_compression_roundtrips_and_malformed_streams() {
    let mut rng = SplitMix64(0x5eed_c0de_2026_1207);

    let mut samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0],
        vec![0xff; 17],
        vec![b'A'; 4096],
        (0u8..=255).collect(),
        b"The quick brown fox jumps over the lazy dog\n".repeat(32),
    ];
    for i in 0..24 {
        let len = 1 + rng.next_usize(2048);
        let payload = if i % 2 == 0 {
            let pat = rng.fill_rand_bytes(1, 16);
            pat.into_iter().cycle().take(len).collect()
        } else {
            rng.fill_bytes(len)
        };
        samples.push(payload);
    }

    let codecs: &[(&[u8], &[&[u8]], &[u8], &[&[u8]])] = &[
        (b"gzip", &[b"-c"], b"gzip", &[b"-d", b"-c"]),
        (b"bzip2", &[b"-1", b"-c"], b"bzip2", &[b"-d", b"-c"]),
        (b"xz", &[b"-c"], b"xz", &[b"-d", b"-c"]),
        (b"zstd", &[b"-c"], b"zstd", &[b"-d", b"-c"]),
        (b"lz4", &[b"-c"], b"lz4", &[b"-d", b"-c"]),
    ];

    let mut valid_streams: Vec<(&[u8], Vec<u8>)> = Vec::new();

    for (idx, payload) in samples.iter().enumerate() {
        for &(comp, cargs, decomp, dargs) in codecs {
            let (rc_c, compressed, err_c) = run_in_mock(comp, cargs, payload);
            assert_eq!(
                rc_c,
                0,
                "compress failed for {} sample #{idx}: {}",
                String::from_utf8_lossy(comp),
                String::from_utf8_lossy(&err_c)
            );
            assert!(
                !compressed.is_empty(),
                "empty compressed output for {}",
                String::from_utf8_lossy(comp)
            );

            let (rc_d, restored, err_d) = run_in_mock(decomp, dargs, &compressed);
            assert_eq!(
                rc_d,
                0,
                "decompress failed for {} sample #{idx}: {}",
                String::from_utf8_lossy(decomp),
                String::from_utf8_lossy(&err_d)
            );
            assert_eq!(
                &restored,
                payload,
                "roundtrip mismatch for {} sample #{idx}",
                String::from_utf8_lossy(comp)
            );

            if idx < 8 {
                valid_streams.push((decomp, compressed));
            }
        }
    }

    // Mutate valid streams (header, body, trailer, truncation) and synthesize random bytes.
    for (decomp, stream) in &valid_streams {
        // Every strict prefix truncation must cleanly terminate without panicking.
        for cut in [0usize, 1, 3, 4, 8, stream.len() / 2, stream.len().saturating_sub(1)] {
            let trunc = &stream[..cut.min(stream.len())];
            let _ = run_in_mock(decomp, &[b"-d", b"-c"], trunc);
        }
        for _ in 0..30 {
            let mutated = rng.mutate(stream, 6);
            let _ = run_in_mock(decomp, &[b"-d", b"-c"], &mutated);
        }
    }

    // Pure garbage inputs against each decompressor.
    for _ in 0..120 {
        let len = rng.next_usize(512);
        let junk = rng.fill_bytes(len);
        for &(decomp, _, _, _) in codecs {
            let _ = run_in_mock(decomp, &[b"-d", b"-c"], &junk);
        }
    }
}

fn finish_tar_header(hdr: &mut [u8; 512]) {
    hdr[148..156].copy_from_slice(b"        ");
    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk = format!("{:06o}\0 ", sum & 0x3ffff);
    hdr[148..156].copy_from_slice(chk.as_bytes());
}

#[test]
fn fuzz_tar_roundtrips_and_adversarial_headers() {
    let mut rng = SplitMix64(0x7a2f_1337_beef_cafe);

    // 1. Roundtrip ustar / gnu / pax + gzip-compressed tar archives inside MockSys.
    let mut base_archives: Vec<Vec<u8>> = Vec::new();
    for fmt in [b"--format=ustar".as_slice(), b"--format=gnu", b"--format=pax"] {
        let mut sys = MockSys::default();
        sys.dirs.push(b"src_tree".to_vec());
        sys.dirs.push(b"src_tree/nested".to_vec());
        sys.dirs.push(b"out_tree".to_vec());
        sys.files.insert(b"src_tree/alpha.txt".to_vec(), b"hello tar world\n".to_vec());
        sys.files.insert(b"src_tree/empty".to_vec(), Vec::new());
        let long_path = format!("src_tree/nested/{}.bin", "x".repeat(120));
        if fmt != b"--format=ustar" {
            sys.files.insert(long_path.as_bytes().to_vec(), rng.fill_bytes(1025));
        } else {
            sys.files.insert(b"src_tree/nested/beta.bin".to_vec(), rng.fill_bytes(1025));
        }

        assert_eq!(
            dispatch(
                b"tar",
                b"tar",
                &[fmt, b"-cf", b"archive.tar", b"-C", b"src_tree", b"."],
                &mut sys,
            ),
            Some(0),
            "tar create failed: {}",
            String::from_utf8_lossy(&sys.stderr)
        );
        let tar_bytes = sys.files[b"archive.tar".as_slice()].clone();
        base_archives.push(tar_bytes);

        sys.stdout.clear();
        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-tf", b"archive.tar"], &mut sys),
            Some(0)
        );
        assert!(sys.stdout.windows(9).any(|w| w == b"alpha.txt"));

        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-xf", b"archive.tar", b"-C", b"out_tree"], &mut sys),
            Some(0)
        );
        assert_eq!(
            sys.files.get(b"out_tree/alpha.txt".as_slice()).map(Vec::as_slice),
            Some(b"hello tar world\n".as_slice())
        );
    }

    // Also test tar -czf / -tzf and tar -cjf / -tjf roundtrip.
    {
        let mut sys = MockSys::default();
        sys.files.insert(b"file.dat".to_vec(), b"tar+gzip payload".repeat(20));
        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-czf", b"out.tgz", b"file.dat"], &mut sys),
            Some(0)
        );
        sys.stdout.clear();
        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-tzf", b"out.tgz"], &mut sys),
            Some(0)
        );
        assert!(sys.stdout.windows(8).any(|w| w == b"file.dat"));

        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-cjf", b"out.tbz2", b"file.dat"], &mut sys),
            Some(0)
        );
        sys.stdout.clear();
        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-tjf", b"out.tbz2"], &mut sys),
            Some(0)
        );
        assert!(sys.stdout.windows(8).any(|w| w == b"file.dat"));
    }

    // 2. Adversarial header crafts: traversal paths, base-256 huge sizes, malformed PAX.
    let mut crafted: Vec<Vec<u8>> = Vec::new();
    for bad_name in [
        b"../../etc/passwd".as_slice(),
        b"/abs/escape/file",
        b"dir/../../../escape",
        b"normal/sub/file",
    ] {
        let mut hdr = [0u8; 512];
        hdr[..bad_name.len()].copy_from_slice(bad_name);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(b"00000000005\0");
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        finish_tar_header(&mut hdr);
        let mut arc = hdr.to_vec();
        let mut data = [0u8; 512];
        data[..5].copy_from_slice(b"hello");
        arc.extend_from_slice(&data);
        arc.extend_from_slice(&[0u8; 1024]);
        crafted.push(arc);
    }

    // Huge base-256 size & malformed PAX extended headers.
    {
        let mut hdr = [0u8; 512];
        hdr[..7].copy_from_slice(b"big.bin");
        hdr[124] = 0x80;
        hdr[125..136].copy_from_slice(&[0xff; 11]);
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        finish_tar_header(&mut hdr);
        crafted.push(hdr.to_vec());

        let mut pax = [0u8; 512];
        pax[..6].copy_from_slice(b"PaxHdr");
        pax[124..136].copy_from_slice(b"00000000020\0");
        pax[156] = b'x';
        pax[257..263].copy_from_slice(b"ustar\0");
        finish_tar_header(&mut pax);
        let mut pdata = [0u8; 512];
        pdata[..16].copy_from_slice(b"99999999 path=x\n");
        let mut arc = pax.to_vec();
        arc.extend_from_slice(&pdata);
        crafted.push(arc);
    }

    for arc in &crafted {
        let mut sys = MockSys::default();
        sys.dirs.push(b"sandbox".to_vec());
        sys.files.insert(b"bad.tar".to_vec(), arc.clone());
        let _ = dispatch(b"tar", b"tar", &[b"-tf", b"bad.tar"], &mut sys);
        let _ = dispatch(b"tar", b"tar", &[b"-xf", b"bad.tar", b"-C", b"sandbox"], &mut sys);
        // Never write outside `sandbox` into `/etc/passwd` or `/abs/...`.
        assert!(!sys.files.contains_key(b"/etc/passwd".as_slice()));
        assert!(!sys.files.contains_key(b"/abs/escape/file".as_slice()));
    }

    // 3. Mutate base archives + random tar-sized byte buffers.
    for arc in &base_archives {
        for _ in 0..80 {
            let mut mutated = rng.mutate(arc, 12);
            if mutated.len() > 16_384 {
                mutated.truncate(16_384);
            }
            let mut sys = MockSys::default();
            sys.dirs.push(b"out".to_vec());
            sys.files.insert(b"mut.tar".to_vec(), mutated);
            let _ = dispatch(b"tar", b"tar", &[b"-tf", b"mut.tar"], &mut sys);
            let _ = dispatch(b"tar", b"tar", &[b"-xf", b"mut.tar", b"-C", b"out"], &mut sys);
        }
    }
    for _ in 0..200 {
        let len = 512 + rng.next_usize(3584);
        let mut buf = rng.fill_bytes(len);
        if rng.next_usize(2) == 0 && buf.len() >= 512 {
            // Force a valid checksum on random header bytes to penetrate deeper parser paths.
            let mut hdr = [0u8; 512];
            hdr.copy_from_slice(&buf[..512]);
            finish_tar_header(&mut hdr);
            buf[..512].copy_from_slice(&hdr);
        }
        let mut sys = MockSys::default();
        sys.dirs.push(b"out".to_vec());
        sys.files.insert(b"rand.tar".to_vec(), buf);
        let _ = dispatch(b"tar", b"tar", &[b"-tf", b"rand.tar"], &mut sys);
        let _ = dispatch(b"tar", b"tar", &[b"-xf", b"rand.tar", b"-C", b"out"], &mut sys);
    }
}

#[test]
fn fuzz_e2fsprogs_corruption_and_recovery() {
    let mut rng = SplitMix64(0xe2f5_4321_9988_7766);

    // Build populated baseline ext2 and ext4 images in MockSys.
    let mut baselines: Vec<Vec<u8>> = Vec::new();
    for (mkfs, args) in [
        (b"mkfs.ext2".as_slice(), &[b"-L".as_slice(), b"fuzze2", b"/fs.img", b"1024"][..]),
        (b"mkfs.ext4", &[b"-L".as_slice(), b"fuzze4", b"/fs.img", b"2048"][..]),
    ] {
        let mut sys = MockSys::default();
        assert_eq!(dispatch(mkfs, mkfs, args, &mut sys), Some(0));
        sys.files.insert(b"/payload.bin".to_vec(), rng.fill_bytes(6144));
        assert_eq!(
            dispatch(
                b"debugfs",
                b"debugfs",
                &[
                    b"-w",
                    b"-R",
                    b"mkdir /d; write /payload.bin /d/a; symlink /d/sym target",
                    b"/fs.img",
                ],
                &mut sys,
            ),
            Some(0)
        );
        assert_eq!(
            dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-n", b"/fs.img"], &mut sys),
            Some(0)
        );
        // Verify low-level debugfs `ln` creates an uncounted link that `e2fsck -fy` repairs back to clean.
        assert_eq!(
            dispatch(b"debugfs", b"debugfs", &[b"-w", b"-R", b"ln /d/a /d/b", b"/fs.img"], &mut sys),
            Some(0)
        );
        assert_eq!(
            dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-n", b"/fs.img"], &mut sys),
            Some(4)
        );
        assert_eq!(
            dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-y", b"/fs.img"], &mut sys),
            Some(1)
        );
        assert_eq!(
            dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-n", b"/fs.img"], &mut sys),
            Some(0)
        );
        baselines.push(sys.files[b"/fs.img".as_slice()].clone());
    }

    // Targeted metadata-region corruptions + random bit flips.
    for img in &baselines {
        let super_off = 1024usize;
        let bg_off = if img.len() > 4096 { 4096 } else { 2048 };
        let regions = [
            (super_off, super_off + 256),        // superblock
            (bg_off, bg_off + 128),              // block group descriptor
            (bg_off + 4096, bg_off + 8192),      // bitmaps / inode table slice
            (img.len() / 2, img.len() / 2 + 512), // data / extent / dir area
        ];

        for i in 0..80 {
            let mut corrupt = img.clone();
            let (lo, hi) = regions[i % regions.len()];
            let flips = 1 + rng.next_usize(12);
            for _ in 0..flips {
                let off = lo + rng.next_usize((hi - lo).min(corrupt.len().saturating_sub(lo)));
                if off < corrupt.len() {
                    corrupt[off] ^= 1u8 << rng.next_usize(8);
                }
            }
            let mut sys = MockSys::default();
            sys.files.insert(b"/c.img".to_vec(), corrupt);
            let _ = dispatch(b"dumpe2fs", b"dumpe2fs", &[b"-h", b"/c.img"], &mut sys);
            let _ = dispatch(b"debugfs", b"debugfs", &[b"-R", b"ls -l /d; stat <2>", b"/c.img"], &mut sys);
            let _ = dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-n", b"/c.img"], &mut sys);
            let _ = dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-y", b"/c.img"], &mut sys);
        }
    }

    // Completely arbitrary small/truncated images fed into e2fsck/dumpe2fs/debugfs.
    for _ in 0..60 {
        let len = rng.next_usize(8192);
        let junk = rng.fill_bytes(len);
        let mut sys = MockSys::default();
        sys.files.insert(b"/j.img".to_vec(), junk);
        let _ = dispatch(b"dumpe2fs", b"dumpe2fs", &[b"/j.img"], &mut sys);
        let _ = dispatch(b"e2fsck", b"e2fsck", &[b"-f", b"-n", b"/j.img"], &mut sys);
        let _ = dispatch(b"debugfs", b"debugfs", &[b"-R", b"ls", b"/j.img"], &mut sys);
    }
}

#[test]
fn fuzz_regex_and_script_parsers_grep_sed_gawk() {
    let mut rng = SplitMix64(0x9e37_79b9_abcd_1234);

    let grep_tokens: &[&str] = &[
        "a", "z", ".", "*", "+", "?", "^", "$", "[", "]", "-", "0-9", "^a", "\\(", "\\)",
        "(", ")", "\\{", "1,3", "\\}", "{", "}", "\\1", "\\|", "|", "[[:alpha:]]", "\\",
    ];
    let sed_cmds: &[&str] = &[
        "p", "d", "q", "n", "h", "H", "g", "x", "l", "=",
        "s/a/b/g", "s/\\(.\\)/\\1/", "s/[0-9]+/X/i", "y/abc/xyz/", "1,3p",
        "1~2d", "/a/!p", "a\\text", "c\\rep", "r missing", ";", "{", "}",
    ];
    let awk_no_loop_frags: &[&str] = &[
        "{print}", "{print $1, NF, NR}", "BEGIN{x=1} END{print x}",
        "/[a-z]+/{n++; a[$1]+=n}", "{gsub(/a/, \"b\"); print}",
        "{printf \"%s:%d\\n\", $0, length($0)}", "function f(x){return x+1} {print f(NR)}",
        "{match($0, /[0-9]+/); print RSTART, RLENGTH}", "$2 ~ /foo/ && NF > 1",
        "BEGIN{FS=\":\"; OFS=\",\"}", "1; {split($0, arr, \":\")}",
    ];
    let awk_frags: &[&str] = &[
        "{print}", "{print $1, NF, NR}", "BEGIN{x=1} END{print x}",
        "/[a-z]+/{n++; a[$1]+=n}", "{gsub(/a/, \"b\"); print}",
        "{printf \"%s:%d\\n\", $0, length($0)}", "function f(x){return x+1} {print f(NR)}",
        "BEGIN{for(i=0;i<5;i++) a[i]=i; delete a[2]; for(k in a) s+=a[k]}",
        "{match($0, /[0-9]+/); print RSTART, RLENGTH}", "$2 ~ /foo/ && NF > 1",
        "BEGIN{FS=\":\"; OFS=\",\"}", "1; {split($0, arr, \":\")}",
    ];

    let sample_input = b"alpha 123 foo\nbeta:456:bar\ngamma xyz\n000 aaaa\n\xff\xfe\n";

    // 1. grep (BRE, ERE, fixed, ignore-case)
    for i in 0..400 {
        let mut pat = String::new();
        let n = 1 + rng.next_usize(10);
        for _ in 0..n {
            pat.push_str(grep_tokens[rng.next_usize(grep_tokens.len())]);
        }
        let flag: &[u8] = match i % 4 {
            0 => b"-E",
            1 => b"-F",
            2 => b"-i",
            _ => b"-G",
        };
        let _ = run_in_mock(b"grep", &[flag, b"-e", pat.as_bytes()], sample_input);
    }
    for _ in 0..200 {
        let raw_pat = rng.fill_rand_bytes(1, 24);
        let raw_in = rng.fill_rand_bytes(0, 128);
        let _ = run_in_mock(b"grep", &[b"-E", b"-e", &raw_pat], &raw_in);
        let _ = run_in_mock(b"grep", &[b"-e", &raw_pat], &raw_in);
    }

    // 2. sed structured & random scripts (avoid Turing-infinite G;D / :a...ta self-loops; test bounded loops explicitly)
    let _ = run_in_mock(b"sed", &[b"-e", b":a;s/a/b/;ta"], sample_input);
    let _ = run_in_mock(b"sed", &[b"-e", b"N;P;D"], sample_input);
    for i in 0..400 {
        let mut script = String::new();
        let n = 1 + rng.next_usize(4);
        for j in 0..n {
            if j > 0 {
                script.push(';');
            }
            script.push_str(sed_cmds[rng.next_usize(sed_cmds.len())]);
        }
        let args: &[&[u8]] = if i % 3 == 0 {
            &[b"-n", b"-e", script.as_bytes()]
        } else if i % 3 == 1 {
            &[b"-E", b"-e", script.as_bytes()]
        } else {
            &[b"-e", script.as_bytes()]
        };
        let _ = run_in_mock(b"sed", args, sample_input);
    }
    for _ in 0..200 {
        let mut raw_script = rng.fill_rand_bytes(1, 32);
        // Strip branch/D loop primitives from arbitrary random sed byte fuzzing so valid inputs terminate.
        raw_script.retain(|b| !matches!(b, b'b' | b't' | b'T' | b'D'));
        let _ = run_in_mock(b"sed", &[b"-e", &raw_script], sample_input);
    }

    // 3. gawk structured & mutated programs (mutate non-loop fragments; test explicit loop programs intact)
    for i in 0..300 {
        let base = if i < awk_frags.len() {
            awk_frags[i]
        } else {
            awk_no_loop_frags[i % awk_no_loop_frags.len()]
        };
        let prog = if i < awk_frags.len() {
            base.as_bytes().to_vec()
        } else {
            let extra = awk_no_loop_frags[rng.next_usize(awk_no_loop_frags.len())];
            if i % 2 == 0 {
                format!("{base} {extra}").into_bytes()
            } else {
                rng.mutate(base.as_bytes(), 3)
            }
        };
        let _ = run_in_mock(b"gawk", &[&prog], sample_input);
    }
    for _ in 0..150 {
        let raw_prog = rng.fill_rand_bytes(1, 32);
        if raw_prog.windows(3).any(|w| w == b"for")
            || raw_prog.windows(5).any(|w| w == b"while")
            || raw_prog.windows(2).any(|w| w == b"do")
        {
            continue;
        }
        let _ = run_in_mock(b"gawk", &[&raw_prog], sample_input);
    }
}

#[test]
fn fuzz_cpio_zip_readelf_xxd_jq_malformed_inputs() {
    let mut rng = SplitMix64(0x600a_bb1e_2026_1207);

    // 1. Valid seed artifacts: cpio (-H newc), zip, minimal ELF64, xxd dump, JSON.
    let valid_cpio = {
        let mut sys = MockSys::default();
        sys.files.insert(b"hello.txt".to_vec(), b"cpio fuzz payload\n".to_vec());
        sys.stdin = b"hello.txt\n".to_vec();
        assert_eq!(dispatch(b"cpio", b"cpio", &[b"-o", b"-H", b"newc"], &mut sys), Some(0));
        sys.stdout
    };

    let valid_zip = {
        let mut sys = MockSys::default();
        sys.files.insert(b"alpha.txt".to_vec(), b"zip fuzz payload\n".repeat(4));
        assert_eq!(dispatch(b"zip", b"zip", &[b"-q", b"arc.zip", b"alpha.txt"], &mut sys), Some(0));
        let bytes = sys.files[b"arc.zip".as_slice()].clone();
        sys.stdout.clear();
        assert_eq!(dispatch(b"unzip", b"unzip", &[b"-p", b"arc.zip"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"zip fuzz payload\n".repeat(4));
        bytes
    };

    let valid_elf = {
        let mut elf = vec![0u8; 64 + 56 + 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        elf[40..48].copy_from_slice(&(64u64 + 56).to_le_bytes()); // shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        elf[60..62].copy_from_slice(&1u16.to_le_bytes()); // shnum
        elf
    };

    let valid_xxd = {
        let (_, dump, _) = run_in_mock(b"xxd", &[], b"Hello ELF & ZIP!\n");
        let (rc, back, _) = run_in_mock(b"xxd", &[b"-r"], &dump);
        assert_eq!(rc, 0);
        assert_eq!(back, b"Hello ELF & ZIP!\n");
        dump
    };

    let valid_json = br#"{"a":1,"b":[true,false,null,"x"],"c":{"k":"v"}}"#;

    // 2. Truncate & mutate valid inputs (>= 100 adversarial cases each).
    for step in 0..100usize {
        let c_mut = if step < 10 {
            valid_cpio[..(valid_cpio.len() * step / 10)].to_vec()
        } else {
            rng.mutate(&valid_cpio, 6)
        };
        let _ = run_in_mock(b"cpio", &[b"-t"], &c_mut);
        let mut ext_sys = MockSys::default();
        ext_sys.stdin = c_mut;
        let _ = dispatch(b"cpio", b"cpio", &[b"-i", b"-d", b"--no-absolute-filenames"], &mut ext_sys);

        let z_mut = if step < 10 {
            valid_zip[..(valid_zip.len() * step / 10)].to_vec()
        } else {
            rng.mutate(&valid_zip, 6)
        };
        let mut z_sys = MockSys::default();
        z_sys.files.insert(b"bad.zip".to_vec(), z_mut.clone());
        let _ = dispatch(b"unzip", b"unzip", &[b"-l", b"bad.zip"], &mut z_sys);
        let _ = dispatch(b"unzip", b"unzip", &[b"-p", b"bad.zip"], &mut z_sys);

        let e_mut = rng.mutate(&valid_elf, 6);
        let mut e_sys = MockSys::default();
        e_sys.files.insert(b"bad.elf".to_vec(), e_mut);
        let _ = dispatch(b"readelf", b"readelf", &[b"-a", b"bad.elf"], &mut e_sys);

        let x_mut = rng.mutate(&valid_xxd, 6);
        let _ = run_in_mock(b"xxd", &[b"-r"], &x_mut);

        let j_mut = rng.mutate(valid_json, 4);
        let _ = run_in_mock(b"jq", &[b"."], &j_mut);
    }

    // 3. Pure random byte fuzzing across cpio, unzip, readelf, xxd -r, and jq.
    for _ in 0..80 {
        let len = rng.next_usize(384);
        let junk = rng.fill_bytes(len);
        let _ = run_in_mock(b"cpio", &[b"-t"], &junk);
        let _ = run_in_mock(b"xxd", &[b"-r"], &junk);
        let _ = run_in_mock(b"jq", &[b"."], &junk);

        let mut sys = MockSys::default();
        sys.files.insert(b"rand.bin".to_vec(), junk);
        let _ = dispatch(b"unzip", b"unzip", &[b"-t", b"rand.bin"], &mut sys);
        let _ = dispatch(b"readelf", b"readelf", &[b"-a", b"rand.bin"], &mut sys);
    }
}
