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
fn fuzz_partition_tables_and_superblocks_fdisk_sfdisk_blkid() {
    let mut rng = SplitMix64(0xe2f5_4321_9988_7766);

    let mut baselines: Vec<Vec<u8>> = Vec::new();
    {
        let mut sys = MockSys::default();
        sys.files.insert(b"/gpt.img".to_vec(), vec![0u8; 2 * 1024 * 1024]);
        sys.stdin = b"label: gpt
start=2048, size=1024
".to_vec();
        assert_eq!(dispatch(b"sfdisk", b"sfdisk", &[b"-q", b"/gpt.img"], &mut sys), Some(0));
        baselines.push(sys.files[b"/gpt.img".as_slice()].clone());
    }
    {
        let mut sys = MockSys::default();
        sys.files.insert(b"/dos.img".to_vec(), vec![0u8; 2 * 1024 * 1024]);
        sys.stdin = b"label: dos
start=2048, size=1024, type=83
".to_vec();
        assert_eq!(dispatch(b"sfdisk", b"sfdisk", &[b"-q", b"/dos.img"], &mut sys), Some(0));
        baselines.push(sys.files[b"/dos.img".as_slice()].clone());
    }
    {
        let mut sys = MockSys::default();
        sys.files.insert(b"/swap.img".to_vec(), vec![0u8; 256 * 1024]);
        assert_eq!(dispatch(b"mkswap", b"mkswap", &[b"-L", b"fuzzsw", b"/swap.img"], &mut sys), Some(0));
        baselines.push(sys.files[b"/swap.img".as_slice()].clone());
    }

    for img in &baselines {
        for _ in 0..60 {
            let mut corrupt = img.clone();
            let flips = 1 + rng.next_usize(16);
            for _ in 0..flips {
                let off = rng.next_usize(corrupt.len().min(32768));
                corrupt[off] ^= 1u8 << rng.next_usize(8);
            }
            let mut sys = MockSys::default();
            sys.files.insert(b"/c.img".to_vec(), corrupt);
            let _ = dispatch(b"sfdisk", b"sfdisk", &[b"-l", b"/c.img"], &mut sys);
            let _ = dispatch(b"sfdisk", b"sfdisk", &[b"-J", b"/c.img"], &mut sys);
            let _ = dispatch(b"fdisk", b"fdisk", &[b"-l", b"/c.img"], &mut sys);
            let _ = dispatch(b"blkid", b"blkid", &[b"-p", b"/c.img"], &mut sys);
            let _ = dispatch(b"wipefs", b"wipefs", &[b"-n", b"-a", b"/c.img"], &mut sys);
        }
    }

    for _ in 0..80 {
        let len = rng.next_usize(8192);
        let junk = rng.fill_bytes(len);
        let mut sys = MockSys::default();
        sys.files.insert(b"/j.img".to_vec(), junk);
        let _ = dispatch(b"sfdisk", b"sfdisk", &[b"-l", b"/j.img"], &mut sys);
        let _ = dispatch(b"fdisk", b"fdisk", &[b"-l", b"/j.img"], &mut sys);
        let _ = dispatch(b"blkid", b"blkid", &[b"-p", b"/j.img"], &mut sys);
        let _ = dispatch(b"wipefs", b"wipefs", &[b"/j.img"], &mut sys);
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
fn fuzz_cpio_readelf_hexdump_malformed_inputs() {
    let mut rng = SplitMix64(0x600a_bb1e_2026_1207);

    // 1. Valid seed artifacts: cpio (-H newc) and minimal ELF64.
    let valid_cpio = {
        let mut sys = MockSys::default();
        sys.files.insert(b"hello.txt".to_vec(), b"cpio fuzz payload\n".to_vec());
        sys.stdin = b"hello.txt\n".to_vec();
        assert_eq!(dispatch(b"cpio", b"cpio", &[b"-o", b"-H", b"newc"], &mut sys), Some(0));
        sys.stdout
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

    // 2. Truncate & mutate valid inputs (100 adversarial cases each).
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

        let e_mut = rng.mutate(&valid_elf, 6);
        let mut e_sys = MockSys::default();
        e_sys.files.insert(b"bad.elf".to_vec(), e_mut);
        let _ = dispatch(b"readelf", b"readelf", &[b"-a", b"bad.elf"], &mut e_sys);
        let _ = dispatch(b"nm", b"nm", &[b"bad.elf"], &mut e_sys);
        let _ = dispatch(b"hexdump", b"hexdump", &[b"-C", b"bad.elf"], &mut e_sys);
    }

    // 3. Pure random byte fuzzing across cpio, readelf, nm, and hexdump.
    for _ in 0..80 {
        let len = rng.next_usize(384);
        let junk = rng.fill_bytes(len);
        let _ = run_in_mock(b"cpio", &[b"-t"], &junk);
        let _ = run_in_mock(b"hexdump", &[b"-C"], &junk);

        let mut sys = MockSys::default();
        sys.files.insert(b"rand.bin".to_vec(), junk);
        let _ = dispatch(b"readelf", b"readelf", &[b"-a", b"rand.bin"], &mut sys);
        let _ = dispatch(b"nm", b"nm", &[b"rand.bin"], &mut sys);
    }
}

#[test]
fn fuzz_file_magic_and_ar_patch_diff_parsers() {
    let mut rng = SplitMix64(0xfa11_cafe_2026_1208);

    // 1. `file` magic classification on crafted headers + mutated/random binary inputs
    let magic_seeds: &[&[u8]] = &[
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03",
        b"BZh91AY&SY",
        b"\xfd7zXZ\x00",
        b"\x28\xb5\x2f\xfd",
        b"#!/bin/sh\necho hi\n",
        b"!<arch>\nhello.o/        0           0     0     100644  4         `\nABCD",
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    ];
    for seed in magic_seeds {
        for step in 0..25 {
            let data = if step == 0 {
                seed.to_vec()
            } else {
                rng.mutate(seed, 5)
            };
            let mut sys = MockSys::default();
            sys.files.insert(b"probe.bin".to_vec(), data);
            let _ = dispatch(b"file", b"file", &[b"probe.bin"], &mut sys);
        }
    }
    for _ in 0..80 {
        let len = rng.next_usize(512);
        let junk = rng.fill_bytes(len);
        let mut sys = MockSys::default();
        sys.files.insert(b"rand.bin".to_vec(), junk);
        let _ = dispatch(b"file", b"file", &[b"rand.bin"], &mut sys);
    }

    // 2. `ar` archive parser with valid/mutated/malformed headers
    let valid_ar = b"!<arch>\na.o/            0           0     0     100644  6         `\nhello\n";
    for step in 0..80 {
        let data = if step < 8 {
            valid_ar[..(valid_ar.len() * step / 8)].to_vec()
        } else {
            rng.mutate(valid_ar, 6)
        };
        let mut sys = MockSys::default();
        sys.files.insert(b"libfuzz.a".to_vec(), data);
        let _ = dispatch(b"ar", b"ar", &[b"t", b"libfuzz.a"], &mut sys);
    }

    // 3. `patch` adversarial unified/context/traversal diffs (never escape target dir!)
    let bad_patches: &[&[u8]] = &[
        b"--- ../../etc/passwd\n+++ ../../etc/passwd\n@@ -1 +1 @@\n-root\n+pwned\n",
        b"--- /abs/pwn\n+++ /abs/pwn\n@@ -0,0 +1 @@\n+evil\n",
        b"--- a.txt\n+++ a.txt\n@@ -1,99999999 +1,99999999 @@\n-x\n+y\n",
    ];
    for pbytes in bad_patches {
        let mut sys = MockSys::default();
        sys.files.insert(b"a.txt".to_vec(), b"x\n".to_vec());
        sys.stdin = pbytes.to_vec();
        let _ = dispatch(b"patch", b"patch", &[b"--dry-run"], &mut sys);
        assert!(!sys.files.contains_key(b"/etc/passwd".as_slice()));
        assert!(!sys.files.contains_key(b"/abs/pwn".as_slice()));
    }
    for _ in 0..80 {
        let junk = rng.fill_rand_bytes(1, 256);
        let mut sys = MockSys::default();
        sys.files.insert(b"a.txt".to_vec(), b"line1\nline2\n".to_vec());
        sys.stdin = junk;
        let _ = dispatch(b"patch", b"patch", &[b"--dry-run", b"a.txt"], &mut sys);
    }

    // 4. `diff` on random/binary byte pairs
    for _ in 0..50 {
        let a = rng.fill_rand_bytes(0, 192);
        let b = rng.fill_rand_bytes(0, 192);
        let mut sys = MockSys::default();
        sys.files.insert(b"f1".to_vec(), a);
        sys.files.insert(b"f2".to_vec(), b);
        let _ = dispatch(b"diff", b"diff", &[b"-u", b"f1", b"f2"], &mut sys);
    }
}

#[test]
fn fuzz_shell_bison_flex_m4_bc_parsers() {
    let mut rng = SplitMix64(0x54e1_1b15_0f1e_2026);

    // 1. `bison` grammar parser & `flex` scanner definition parser
    let bison_seed = b"%token A B\n%%\ns: A s B | /* empty */ ;\n%%\n";
    let flex_seed = b"%%\n[a-z]+ { return 1; }\n[0-9]+ { return 2; }\n%%\n";
    for step in 0..60 {
        let b_in = if step == 0 { bison_seed.to_vec() } else { rng.mutate(bison_seed, 5) };
        let mut sys = MockSys::default();
        sys.files.insert(b"g.y".to_vec(), b_in);
        let _ = dispatch(b"bison", b"bison", &[b"-o", b"g.tab.c", b"g.y"], &mut sys);

        let f_in = if step == 0 { flex_seed.to_vec() } else { rng.mutate(flex_seed, 5) };
        let mut fsys = MockSys::default();
        fsys.files.insert(b"s.l".to_vec(), f_in);
        let _ = dispatch(b"flex", b"flex", &[b"-o", b"lex.yy.c", b"s.l"], &mut fsys);
    }

    // 3. `m4` macro processor & `bc` expression parser
    let m4_seeds: &[&[u8]] = &[
        b"define(`foo', `bar')foo\n",
        b"eval(1 + 2 * 3)\n",
        b"ifelse(`a',`a',`yes',`no')\n",
        b"dnl comment\nchangequote([,])\n[quoted]\n",
    ];
    for seed in m4_seeds {
        for _ in 0..25 {
            let mut m = rng.mutate(seed, 4);
            // Avoid deliberate infinite self-recursion macros in random mutations
            if m.windows(6).any(|w| w == b"define") && m.len() > 40 {
                m.truncate(40);
            }
            let _ = run_in_mock(b"m4", &[], &m);
        }
    }
    let bc_tokens: &[&str] = &[
        "0", "1", "99", "+", "-", "*", "/", "%", "^", "(", ")", "a=", "scale=4;", "\n",
    ];
    for _ in 0..120 {
        let mut expr = String::new();
        for _ in 0..(1 + rng.next_usize(10)) {
            expr.push_str(bc_tokens[rng.next_usize(bc_tokens.len())]);
        }
        expr.push('\n');
        let _ = run_in_mock(b"bc", &[], expr.as_bytes());
    }
}

#[test]
fn fuzz_mountinfo_fstab_passwd_getopt_and_dns_network_parsers() {
    let mut rng = SplitMix64(0xd05c_1234_5678_9abc);

    // 1. `findmnt` parsing adversarial /proc/self/mountinfo and /etc/fstab
    let mountinfo_seed =
        b"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n23 22 0:21 / /proc rw - proc proc rw\n";
    for step in 0..80 {
        let mi = if step == 0 {
            mountinfo_seed.to_vec()
        } else {
            rng.mutate(mountinfo_seed, 8)
        };
        let mut sys = MockSys::default();
        sys.files.insert(b"/proc/self/mountinfo".to_vec(), mi);
        sys.files.insert(b"/etc/fstab".to_vec(), rng.fill_rand_bytes(0, 128));
        let _ = dispatch(b"findmnt", b"findmnt", &[b"-r"], &mut sys);
        let _ = dispatch(b"findmnt", b"findmnt", &[b"--fstab"], &mut sys);
    }

    // 2. `passwd` / `group` parsers (core + `id`/`whoami`)
    let passwd_seed = b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n";
    let group_seed = b"root:x:0:\nwheel:x:10:alice,bob\n";
    for _ in 0..100 {
        let pm = rng.mutate(passwd_seed, 8);
        let gm = rng.mutate(group_seed, 6);
        let _ = rustbox_core::passwd::lookup_passwd_by_uid(&pm, 1000);
        let _ = rustbox_core::passwd::lookup_passwd_by_name(&pm, b"alice");
        let _ = rustbox_core::passwd::lookup_group_by_gid(&gm, 10);
        let _ = rustbox_core::passwd::user_groups_from_etc_group(&gm, b"alice", 1000);

        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.files.insert(b"/etc/passwd".to_vec(), pm);
        sys.files.insert(b"/etc/group".to_vec(), gm);
        let _ = dispatch(b"id", b"id", &[], &mut sys);
    }

    // 3. `getopt` command-line option parser with hostile flags/bytes
    for _ in 0..150 {
        let optstring = rng.fill_rand_bytes(1, 16);
        let a1 = rng.fill_rand_bytes(0, 24);
        let a2 = rng.fill_rand_bytes(0, 24);
        let _ = run_in_mock(b"getopt", &[b"-o", &optstring, b"--", &a1, &a2], b"");
    }

    // 4. DNS wire packet, /etc/hosts, /etc/resolv.conf, and IPv4/IPv6 parsers
    let valid_dns_query = rustbox_core::dns::encode_dns_query(0x1234, b"example.com", 1).unwrap();
    for _ in 0..200 {
        let pkt = rng.mutate(&valid_dns_query, 10);
        let _ = rustbox_core::dns::decode_dns_response(&pkt, 0x1234);
        let rand_pkt = rng.fill_rand_bytes(0, 192);
        let _ = rustbox_core::dns::decode_dns_response(&rand_pkt, 0x1234);

        let host_in = rng.fill_rand_bytes(0, 96);
        let _ = rustbox_core::dns::parse_ipv4(&host_in);
        let _ = rustbox_core::dns::parse_ipv6(&host_in);
        let _ = rustbox_core::dns::lookup_etc_hosts(&host_in, b"localhost");
        let _ = rustbox_core::dns::parse_resolv_conf(&host_in);
    }

    // 5. HTTP/1.1 URL, redirect, header, chunked framing, and curl/wget response parsers
    let seed_http = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let base_url = rustbox_core::http_client::ParsedUrl::parse(b"https://cdn.kernel.org/pub/linux/").unwrap();
    for step in 0..160 {
        let u_in = rng.fill_rand_bytes(0, 96);
        let _ = rustbox_core::http_client::ParsedUrl::parse(&u_in);
        let _ = rustbox_core::http_client::resolve_redirect_url(&base_url, &u_in);
        let _ = rustbox_core::http_client::parse_and_validate_user_header(&u_in);
        let _ = rustbox_core::http_client::sanitize_remote_filename(&u_in, Some(b"index.html"));

        let wire = if step % 2 == 0 {
            rng.mutate(seed_http, 8)
        } else {
            rng.fill_rand_bytes(0, 192)
        };
        let mut sys = MockSys::default();
        sys.tcp_handler = Some(Box::new(move |_ip, _port, tx, rx| {
            if !tx.is_empty() {
                tx.clear();
                rx.extend_from_slice(&wire);
            }
        }));
        let _ = dispatch(b"curl", b"curl", &[b"-s", b"http://127.0.0.1:8080/test.bin"], &mut sys);
    }
}

#[test]
fn resource_budget_over_limit_enforcement_n78() {
    use rustbox_applets::safe_fs::safe_dir_walk_with_budget;
    use rustbox_applets::security_gate::resource_budget_for_env;
    use rustbox_core::limits::ResourceBudget;

    // 0. Manifest ceiling cannot be raised by env, only clamped strictly downward.
    {
        let mut sys = MockSys::default();
        let base = resource_budget_for_env(b"tar", &sys);
        sys.env.push((b"RUSTBOX_MAX_ENTRIES".to_vec(), b"999999999999".to_vec()));
        let tried_raise = resource_budget_for_env(b"tar", &sys);
        assert_eq!(tried_raise.max_entries, base.max_entries);
        sys.env.clear();
        sys.env.push((b"RUSTBOX_MAX_ENTRIES".to_vec(), b"3".to_vec()));
        let clamped = resource_budget_for_env(b"tar", &sys);
        assert_eq!(clamped.max_entries, 3);
    }

    // 1. tar archive over-entry and over-item-size rejection
    {
        let mut sys = MockSys::default();
        sys.dirs.push(b"src".to_vec());
        for i in 0..5 {
            let p = format!("src/f{i}.txt").into_bytes();
            sys.files.insert(p, b"0123456789abcdef0123456789".to_vec());
        }
        assert_eq!(
            dispatch(b"tar", b"tar", &[b"-cf", b"five.tar", b"src/f0.txt", b"src/f1.txt", b"src/f2.txt", b"src/f3.txt", b"src/f4.txt"], &mut sys),
            Some(0),
            "tar create failed: {}",
            String::from_utf8_lossy(&sys.stderr)
        );
        let tar_blob = sys.files[b"five.tar".as_slice()].clone();

        // Over entry count ceiling
        let mut s_ent = MockSys::default();
        s_ent.files.insert(b"five.tar".to_vec(), tar_blob.clone());
        s_ent.env.push((b"RUSTBOX_MAX_ENTRIES".to_vec(), b"3".to_vec()));
        let rc_ent = dispatch(b"tar", b"tar", &[b"-tf", b"five.tar"], &mut s_ent).unwrap();
        assert_ne!(rc_ent, 0, "tar -tf must fail when entry count exceeds budget");
        assert!(
            String::from_utf8_lossy(&s_ent.stderr).contains("maximum entry count limit"),
            "unexpected tar entry-limit stderr: {}",
            String::from_utf8_lossy(&s_ent.stderr)
        );

        // Over item size ceiling
        let mut s_sz = MockSys::default();
        s_sz.dirs.push(b"out".to_vec());
        s_sz.files.insert(b"five.tar".to_vec(), tar_blob);
        s_sz.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"10".to_vec()));
        let rc_sz = dispatch(b"tar", b"tar", &[b"-xf", b"five.tar", b"-C", b"out"], &mut s_sz).unwrap();
        assert_ne!(rc_sz, 0, "tar -xf must fail when item size exceeds budget");
        assert!(
            String::from_utf8_lossy(&s_sz.stderr).contains("maximum size limit"),
            "unexpected tar item-size stderr: {}",
            String::from_utf8_lossy(&s_sz.stderr)
        );
        assert!(!s_sz.files.contains_key(b"out/src/f0.txt".as_slice()));
    }

    // 2. cpio archive over-entry and over-item-size rejection
    {
        let mut sys = MockSys::default();
        for i in 0..5 {
            sys.files.insert(
                format!("c{i}.txt").into_bytes(),
                b"0123456789abcdef0123456789".to_vec(),
            );
        }
        sys.stdin = b"c0.txt\nc1.txt\nc2.txt\nc3.txt\nc4.txt\n".to_vec();
        assert_eq!(dispatch(b"cpio", b"cpio", &[b"-o", b"-H", b"newc"], &mut sys), Some(0));
        let cpio_blob = sys.stdout;

        let mut s_ent = MockSys::default();
        s_ent.stdin = cpio_blob.clone();
        s_ent.env.push((b"RUSTBOX_MAX_ENTRIES".to_vec(), b"3".to_vec()));
        let rc_ent = dispatch(b"cpio", b"cpio", &[b"-t"], &mut s_ent).unwrap();
        assert_ne!(rc_ent, 0, "cpio -t must fail when entry count exceeds budget");
        assert!(
            String::from_utf8_lossy(&s_ent.stderr).contains("maximum entry count limit"),
            "unexpected cpio entry-limit stderr: {}",
            String::from_utf8_lossy(&s_ent.stderr)
        );

        let mut s_sz = MockSys::default();
        s_sz.stdin = cpio_blob;
        s_sz.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"10".to_vec()));
        let rc_sz = dispatch(b"cpio", b"cpio", &[b"-i"], &mut s_sz).unwrap();
        assert_ne!(rc_sz, 0, "cpio -i must fail when item size exceeds budget");
        assert!(
            String::from_utf8_lossy(&s_sz.stderr).contains("maximum size limit"),
            "unexpected cpio item-size stderr: {}",
            String::from_utf8_lossy(&s_sz.stderr)
        );
    }

    // 3. Decompression-bomb expansion-ratio rejection across ALL 5 codecs
    {
        // 2 MiB of zeros exceeds DECOMP_RATIO_SMALL_SLACK_BYTES (1 MiB) and compresses >100x
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let codecs: &[(&[u8], &[&[u8]])] = &[
            (b"gzip", &[b"-c"]),
            (b"bzip2", &[b"-1", b"-c"]),
            (b"xz", &[b"-c"]),
            (b"zstd", &[b"-c"]),
            (b"lz4", &[b"-c"]),
        ];
        for &(codec, cargs) in codecs {
            let (rc_c, comp, err_c) = run_in_mock(codec, cargs, &zeros);
            assert_eq!(
                rc_c,
                0,
                "{} compress failed: {}",
                String::from_utf8_lossy(codec),
                String::from_utf8_lossy(&err_c)
            );
            // Clamped expansion ratio (20x) MUST reject a 2 MiB bomb stream across every codec
            let mut dsys = MockSys::default();
            dsys.stdin = comp.clone();
            dsys.env.push((b"RUSTBOX_MAX_EXPANSION_RATIO".to_vec(), b"20".to_vec()));
            let rc_d = dispatch(codec, codec, &[b"-d", b"-c"], &mut dsys).unwrap();
            assert_ne!(
                rc_d,
                0,
                "{} -d must reject decompression bomb above expansion ratio limit",
                String::from_utf8_lossy(codec)
            );
            let err_s = String::from_utf8_lossy(&dsys.stderr);
            assert!(
                err_s.contains("expansion ratio exceeds safety limit"),
                "{} -d missing ratio diagnostic, stderr={}",
                String::from_utf8_lossy(codec),
                err_s
            );
            // Also verify natural default manifest ceiling (1000x) rejects high-ratio streams
            // without any env override when input compresses >1000x (e.g., xz, bzip2, zstd).
            if (zeros.len() as u64) > (comp.len() as u64) * 1000 {
                let (rc_nat, _out_nat, err_nat) = run_in_mock(codec, &[b"-d", b"-c"], &comp);
                assert_ne!(
                    rc_nat,
                    0,
                    "{} -d natural 1000x ceiling should reject >1000x stream ({} -> {})",
                    String::from_utf8_lossy(codec),
                    comp.len(),
                    zeros.len()
                );
                assert!(
                    String::from_utf8_lossy(&err_nat).contains("expansion ratio exceeds safety limit"),
                    "{} -d natural limit stderr={}",
                    String::from_utf8_lossy(codec),
                    String::from_utf8_lossy(&err_nat)
                );
            }
        }
    }

    // 4. GPT oversized partition entry count (> MAX_PART_ENTRIES = 4096) rejected by fdisk & sfdisk
    {
        let mut sys = MockSys::default();
        sys.files.insert(b"/gpt_big.img".to_vec(), vec![0u8; 2 * 1024 * 1024]);
        sys.stdin = b"label: gpt\nstart=2048, size=1024\n".to_vec();
        assert_eq!(dispatch(b"sfdisk", b"sfdisk", &[b"-q", b"/gpt_big.img"], &mut sys), Some(0));
        let mut bad_gpt = sys.files[b"/gpt_big.img".as_slice()].clone();
        // Overwrite primary & backup GPT num_entries at LBA 1 + 80 and last LBA + 80 to 8192 (> 4096)
        let last_off = bad_gpt.len() - 512;
        bad_gpt[512 + 80..512 + 84].copy_from_slice(&8192u32.to_le_bytes());
        bad_gpt[last_off + 80..last_off + 84].copy_from_slice(&8192u32.to_le_bytes());

        let mut s_sf = MockSys::default();
        s_sf.files.insert(b"/bad.img".to_vec(), bad_gpt.clone());
        let _ = dispatch(b"sfdisk", b"sfdisk", &[b"-l", b"/bad.img"], &mut s_sf);
        assert!(
            !String::from_utf8_lossy(&s_sf.stdout).contains("Disklabel type: gpt"),
            "sfdisk -l must not accept GPT with > MAX_PART_ENTRIES"
        );

        let mut s_fd = MockSys::default();
        s_fd.files.insert(b"/bad.img".to_vec(), bad_gpt);
        let _ = dispatch(b"fdisk", b"fdisk", &[b"-l", b"/bad.img"], &mut s_fd);
        assert!(
            !String::from_utf8_lossy(&s_fd.stdout).contains("Disklabel type: gpt"),
            "fdisk -l must not accept GPT with > MAX_PART_ENTRIES"
        );
    }

    // 5. `file` JSON nesting ceiling enforced by manifest ResourceBudget
    {
        let deep_json = format!("{}1{}", "[".repeat(12), "]".repeat(12)).into_bytes();
        let mut s_ok = MockSys::default();
        s_ok.files.insert(b"nest.json".to_vec(), deep_json.clone());
        assert_eq!(dispatch(b"file", b"file", &[b"nest.json"], &mut s_ok), Some(0));
        assert!(
            String::from_utf8_lossy(&s_ok.stdout).contains("JSON"),
            "default budget should recognize 12-deep JSON, got: {}",
            String::from_utf8_lossy(&s_ok.stdout)
        );

        let mut s_lim = MockSys::default();
        s_lim.files.insert(b"nest.json".to_vec(), deep_json);
        s_lim.env.push((b"RUSTBOX_MAX_NESTING".to_vec(), b"5".to_vec()));
        assert_eq!(dispatch(b"file", b"file", &[b"nest.json"], &mut s_lim), Some(0));
        assert!(
            !String::from_utf8_lossy(&s_lim.stdout).contains("JSON"),
            "clamped max_nesting=5 must reject 12-deep JSON, got: {}",
            String::from_utf8_lossy(&s_lim.stdout)
        );
    }

    // 6. `safe_dir_walk_with_budget` enforces ResourceBudget entry ceiling
    {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/walkroot".to_vec());
        for i in 0..5 {
            sys.files.insert(format!("/walkroot/f{i}").into_bytes(), b"x".to_vec());
        }
        let mut budget = ResourceBudget::new(4096, 8, 3, 0);
        let err = safe_dir_walk_with_budget(&mut sys, b"/walkroot", &mut budget, true, &mut |_, _, _, _| Ok(()));
        assert_eq!(err, Err(13));
    }

    // 7. `curl` and `wget` enforce ResourceBudget max_item_bytes before committing output
    {
        let mut s_curl = MockSys::default();
        s_curl.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"12".to_vec()));
        s_curl.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n0123456789abcdef0123456789abcdef",
                );
            }
        }));
        let rc_c = dispatch(
            b"curl",
            b"curl",
            &[b"-s", b"-o", b"over.bin", b"http://127.0.0.1:8080/over.bin"],
            &mut s_curl,
        )
        .unwrap();
        assert_ne!(rc_c, 0);
        assert!(!s_curl.files.contains_key(b"over.bin".as_slice()));

        let mut s_wget = MockSys::default();
        s_wget.env.push((b"RUSTBOX_MAX_ITEM_BYTES".to_vec(), b"12".to_vec()));
        s_wget.tcp_handler = Some(Box::new(|_ip, _port, tx, rx| {
            if tx.windows(4).any(|w| w == b"\r\n\r\n") {
                tx.clear();
                rx.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n",
                );
            }
        }));
        let rc_w = dispatch(
            b"wget",
            b"wget",
            &[b"-q", b"-O", b"over_w.bin", b"http://127.0.0.1:8080/over_w.bin"],
            &mut s_wget,
        )
        .unwrap();
        assert_ne!(rc_w, 0);
        assert!(!s_wget.files.contains_key(b"over_w.bin".as_slice()));
    }
}
