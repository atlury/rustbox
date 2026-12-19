// Standalone comparisons for the release rustbox_primitive_core library.
use rustbox_primitive_core::{
    expr_eval::{BigInt, strintcmp}, extfloat80::*, factor::{BigUint, factorize},
    fnmatch_glob::fnmatch_noflags, locale::LocaleKind::Utf8, mcel, signal, wc_core::*,
};

// Express each input in units of the gap to the next binary64 value.
// Even the midpoint above the largest finite value uses integer arithmetic.
fn hex_midpoints() {
    const UNIT: u64 = 1 << 52;
    let mut cases = 0;
    let mut check = |raw: u64| {
        let exponent = (raw >> 52) as i32;
        let units = raw % UNIT + if exponent == 0 { 0 } else { UNIT };
        let power = exponent.max(1) - 1075;
        for (tail, up) in [("7fffffffffffffffffffffffffff", false),
                           ("8", raw & 1 != 0), ("8000000000000000000000000001", true)] {
            let next = raw + u64::from(up);
            for (sign, point, mask) in [("", '.', 0), ("-", ',', 1u64 << 63)] {
                let arg = format!("{sign}0x{units:x}{point}{tail}p{power}!");
                let parsed = parse_f80(arg.as_bytes(), point as u8).unwrap();
                assert_eq!(parsed.consumed, arg.len()-1, "{arg}");
                assert_eq!(parsed.value.to_f64().to_bits(), mask | next, "{arg}");
                assert_eq!(parsed.range_error, next == 0 || next == 2047*UNIT, "{arg}");
                cases += 1;
            }
        }
    };
    check(0);
    for bit in 0..52 {
        check(1 << bit);
        if bit > 0 { check((2 << bit)-1); }
    }
    for exponent in 1..2047 {
        for frac in [0, 1, UNIT-2, UNIT-1] {
            check(exponent*UNIT + frac);
        }
    }
    println!("{cases} hexadecimal midpoint checks passed");
}

fn numbers() {
    hex_midpoints();
    for bits in 0..=u16::MAX {
        let (exp, frac) = ((bits >> 10) & 31, bits & 1023);
        let x = f16_to_f32(bits);
        assert_eq!(x.is_sign_negative(), bits >= 32768);
        if exp == 31 {
            assert_eq!(x.is_nan(), frac != 0);
            assert_eq!(x.is_infinite(), frac == 0);
        } else {
            let mag = f32::from(frac + if exp == 0 { 0 } else { 1024 });
            assert_eq!(x.abs(), mag * 2f32.powi(i32::from(exp.max(1))-25));
        }
    }
    for exp in 0..2047 {
        for sig in [0, 1, (1 << 51) - 1, (1 << 52) - 1] {
            for sign in [0, 1u64 << 63] {
                let raw = sign | exp << 52 | sig;
                let s = dtoastr(f64::from_bits(raw), b'.');
                assert_eq!(std::str::from_utf8(&s).unwrap().parse::<f64>().unwrap().to_bits(),raw);
            }
        }
    }
    for a in -100..=100 {
        let lhs = format!("{a:05}");
        let x = BigInt::from_expr_bytes(lhs.as_bytes()).unwrap();
        for b in -100..=100 {
            let rhs = b.to_string();
            let y = BigInt::from_expr_bytes(rhs.as_bytes()).unwrap();
            let mut sum = vec![];
            x.add(&y).append_decimal(&mut sum);
            assert_eq!(sum, (a+b).to_string().as_bytes());
            assert_eq!(strintcmp(lhs.as_bytes(),rhs.as_bytes()),a.cmp(&b));
        }
    }
    for n in (1..=10000u64).chain([2047,1373653,4759123141,2152302898747,u64::MAX]) {
        let mut rem = n;
        let mut d = 2;
        let mut expected = vec![];
        while d <= rem/d {
            while rem%d == 0 { expected.push(d); rem /= d; }
            d += 1;
        }
        if rem > 1 { expected.push(rem); }
        let got = factorize(&BigUint::from_u64(n));
        assert_eq!(got.iter().map(|x| x.to_u64().unwrap()).collect::<Vec<_>>(),expected);
    }
    let big = BigUint::from_u128((1u128<<64)+1);
    assert_eq!(factorize(&big), [274177,67280421310721].map(BigUint::from_u64));
}

fn text() {
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let mut buf = [0;4];
        let s = c.encode_utf8(&mut buf).as_bytes();
        assert_eq!(mcel::decode_utf8_char(s), Some((c,s.len())));
        assert_eq!(mcel::scan_mcel(s,Utf8).len,s.len());
        for i in 1..s.len() { assert!(incomplete_utf8_tail(&s[..i])); }
    }
    let bytes = " a\u{0301} 界\t🙂\nhello\n".as_bytes();
    for i in 0..=bytes.len() {
        for j in i..=bytes.len() {
            let mut stream = WcStream::new();
            for chunk in [&bytes[..i],&bytes[i..j],&bytes[j..]] {
                stream.feed(chunk,Utf8,false,true);
            }
            let got = stream.finish(Utf8,false,true);
            assert_eq!(got,count_wc_slice(bytes,Utf8,false,true));
            assert_eq!((got.words,got.lines,got.max_line_length),(4,2,10));
        }
    }
    for n in (1..=31).chain(34..=64) {
        let name = signal::sig2str(n).unwrap();
        assert_eq!(signal::operand2sig(&name),Some(n));
    }
}

// Exhaustive small glob language. Reachable consumed lengths are the reference.
fn globs() {
    for len in 0..=5 {
        for mut n in 0..4usize.pow(len) {
            let p: Vec<_> = (0..len).map(|_| {let c = b"ab?*"[n%4]; n /= 4; c}).collect();
            for k in 1usize..64 {
                let t: Vec<_> = (0..k.ilog2()).map(|i| b"ab"[k>>i & 1]).collect();
                let mut reachable = 1usize;
                for &c in &p {
                    if c == b'*' {
                        for i in 0..t.len() { reachable |= (reachable & (1 << i)) << 1; }
                    } else {
                        let mut next = 0;
                        for (i,&b) in t.iter().enumerate() {
                            if c == b'?' || c == b { next |= (reachable & (1 << i)) << 1; }
                        }
                        reachable = next;
                    }
                }
                assert_eq!(fnmatch_noflags(&p,&t),reachable >> t.len() != 0);
            }
        }
    }
}
fn main() {
    numbers();
    text();
    globs();
    options();
    zones();
    println!("CORE_TOOLS_OK");
}

fn options() {
    use rustbox_primitive_core::{argmatch::*, diag, echo, getopt::*, locale, quote, sleep, utmp, yes};
    assert_eq!(locale::detect_locale(Some(b""),Some(b"C.UTF-8"),Some(b"C")),Utf8);
    assert!(diag::format_version("app",&["a","b","c","d"]).ends_with(b"a, b, c,\nand d.\n"));
    let mut msg = Vec::new();
    diag::append_strerror(&mut msg,2);
    assert_eq!(msg,b"No such file or directory");
    let choices: &[(&[u8],usize)] = &[(b"abc",1),(b"abd",1),(b"ae",2)];
    assert_eq!(argmatch(b"ab",choices),Ok(1));
    assert_eq!(argmatch(b"a",choices),Err(ArgMatchError::Ambiguous));
    let diagnostic = format_argmatch_error(b"app",b"key",b"a",choices,ArgMatchError::Ambiguous,Utf8);
    assert_eq!(diagnostic.split(|&c|c==b'\n').filter(|s|s.starts_with(b"  - ")).count(),2);
    let specs = [OptSpec::long_req("value",7)];
    for option in [b"--val=42".as_slice(),b"--value=42"] {
        let got = parse_getopt_long(b"app",&[b"a",option,b"--",b"--val"],&specs,GetoptMode::Permute,false,Utf8).unwrap();
        assert_eq!(got.operands,[b"a".as_slice(),b"--val"]);
        assert_eq!(got.events,[OptEvent::Option{val:7,arg:Some(b"42")}]);
    }
    for n in 0..=255u8 {
        let arg = format!("\\0{n:03o}");
        assert_eq!(echo::render_echo(&[b"-en",arg.as_bytes()],false),[n]);
    }
    assert_eq!(quote::quote_with_style(b"a\nb",quote::QuotingStyle::C,Utf8),b"\"a\\nb\"");
    assert_eq!(utmp::parse_proc_loadavg(b"2 0.5 3.141 1/20"),Some([200,50,314]));
    assert_eq!(utmp::parse_proc_loadavg(b"42949672.95 0 1"),Some([u32::MAX,0,100]));
    for bad in [b"42949672.96 0 1".as_slice(),b"1 42949673 2",b"1 2 4294967296",b"1. 2 3",b".0 2 3",b"1 2 3."] {
        assert_eq!(utmp::parse_proc_loadavg(bad),None);
    }
    for b in 0..=255u8 {
        let mut bytes = *b"1 2 3.40?";
        bytes[8] = b;
        let valid = matches!(b,b'0'..=b'9' | 9 | 10 | 12 | 13 | 32);
        assert_eq!(utmp::parse_proc_loadavg(&bytes),valid.then_some([100,200,340]),"{b}");
    }
    assert_eq!(sleep::parse_sleep_duration(b"1.5m"),Some((90,0)));
    assert_eq!(sleep::add_sleep_durations((7,987654321),(2,123456789)),(10,111111110));
    assert_eq!(sleep::add_sleep_durations((u64::MAX,999999999),(0,1)),(u64::MAX,999999999));
    for n in [1,2,3,4095,4096,4097,8191,8192,8193] {
        let row = vec![b'x';n-1];
        let got = yes::build_yes_buffer(&[&row]);
        assert_eq!(got.len(),(8192/n).max(1)*n);
        assert!(got.chunks(n).all(|c| c.last()==Some(&b'\n') && c[..n-1]==row));
    }
}

fn zones() {
    use rustbox_primitive_core::tz_datetime::TzRule;
    let types = [(3600i32, true, b"DST"), (0, false, b"STD"), (-18000, false, b"ALT")];
    let block = |times: &[i64], indices: &[u8], wide: bool| {
        let mut bytes = b"TZif".to_vec();
        bytes.resize(32, 0);
        for count in [times.len() as u32, 3, 12] {
            bytes.extend(count.to_be_bytes());
        }
        for t in times {
            bytes.extend_from_slice(&t.to_be_bytes()[if wide { 0 } else { 4 }..]);
        }
        bytes.extend(indices);
        for (i, (offset, dst, _)) in types.iter().enumerate() {
            bytes.extend(offset.to_be_bytes());
            bytes.extend([*dst as u8, (4*i) as u8]);
        }
        bytes.extend(b"DST\0STD\0ALT\0");
        bytes
    };
    let mut header = block(&[], &[], false);
    header[4] = b'2';
    let v2 = |mut data: Vec<u8>, footer: &[u8]| {
        data[4] = b'2';
        [header.as_slice(), &data, b"\n", footer, b"\n"].concat()
    };
    // Compare the binary search with a linear scan for every index assignment.
    for wide in [false, true] {
        let edge = if wide { 1i64 << 33 } else { 1i64 << 30 };
        let times = [-edge, -1, 1, edge];
        for pattern in 0..81 {
            let indices = [1, 3, 9, 27].map(|d| (pattern / d % 3) as u8);
            let data = block(&times, &indices, wide);
            let data = if wide { v2(data, b"") } else { data };
            let rule = TzRule::from_env_or_zoneinfo(b"Test", Some(&data));
            for t in times.into_iter().flat_map(|x| [x-1, x, x+1]).chain([i64::MIN, i64::MAX]) {
                let index = times.iter().zip(indices).rev().find(|(x,_)| **x <= t).map_or(0, |(_,i)| i);
                let (off, dst, name) = types[usize::from(index)];
                assert_eq!(rule.resolve_utc(t), (off, dst, name.to_vec()));
            }
        }
    }
    let data = v2(block(&[], &[], true), b"EST5EDT,M3.2.0,M11.1.0");
    let rule = TzRule::from_env_or_zoneinfo(b"Test", Some(&data));
    assert_eq!(rule.resolve_utc(946684800), (-18000, false, b"EST".to_vec()));
    assert_eq!(rule.resolve_utc(962409600), (-14400, true, b"EDT".to_vec()));

    // Walk a full Gregorian cycle from Saturday, 1600-01-01. The oracle
    // advances by calendar years without converting UTC to local years.
    let zone = |spec: &[u8]| TzRule::from_env_or_zoneinfo(spec, None);
    let early = zone(b"STD0DST,J1/-2,J160");
    let late = zone(b"STD0DST,J365/26,J160");
    let end = zone(b"STD0DST,J160,J1/0");
    let sunday = zone(b"STD0DST,M1.1.0/-167,J160");
    let numbered = zone(b"STD0DST,365/2,J160");
    let permanent = zone(b"STD0DST1,J1/0,J365/23");
    let mut jan = -11_676_096_000i64;
    let mut weekday = 6;
    for year in 1600..2000 {
        let days = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) { 366 } else { 365 };
        let first_sunday = jan + (7-weekday)%7 * 86400;
        for (rule, change, entering) in [
            (&early, jan-7200, true), (&late, jan+7200, true), (&end, jan-3600, false),
            (&sunday, first_sunday-167*3600, true), (&numbered, jan+365*86400+7200, true),
        ] {
            for t in [change-1, change, change+1] {
                let dst = (t >= change) == entering;
                assert_eq!(rule.resolve_utc_offset(t), if dst { 3600 } else { 0 }, "{year} {t}");
            }
        }
        for t in [jan-1, jan, jan+1] {
            assert_eq!(permanent.resolve_utc_offset(t), -3600);
        }
        jan += days * 86400;
        weekday = (weekday + days) % 7;
    }
    assert_eq!(jan, 946684800);
    // These instants recur on January 27 and December 4 respectively.
    assert_eq!(early.resolve_utc_offset(i64::MIN), 3600);
    assert_eq!(early.resolve_utc_offset(i64::MAX), 0);
}
