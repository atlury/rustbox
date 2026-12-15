//! Compare the installed bc with GNU bc, including Linux's real timeconstant generator.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(bin: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(bin)
        .args(args)
        .env("LC_ALL", "C")
        .env_remove("BC_LINE_LENGTH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            if let Err(e) = stdin.write_all(input) {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe);
            }
        });
        child.wait_with_output().unwrap()
    })
}

// Exercise the kernel's two generic fixed-point conversions using its own C
// expressions and the header produced by the installed calculator.
fn sanitized_header(bc: &Path, script: &Path, cc: &Path) {
    let hz = 300;
    let generated = run(
        bc,
        &["-q", script.to_str().unwrap()],
        format!("{hz}\n").as_bytes(),
    );
    assert!(generated.status.success() && generated.stderr.is_empty());
    let source = script.ancestors().nth(3).unwrap();
    let jiffies = fs::read_to_string(source.join("include/linux/jiffies.h")).unwrap();
    let mut unit = format!("#define HZ {hz}\n#define U64_C(x) x##ULL\n");
    unit.push_str(std::str::from_utf8(&generated.stdout).unwrap());
    for (func, param, name) in [("msecs", "m", "MSEC_TO_HZ"), ("usecs", "u", "USEC_TO_HZ")] {
        let start = jiffies.find(&format!("return ({name}_MUL32")).unwrap();
        let statement = jiffies[start..].split_once(';').unwrap().0;
        unit.push_str(&format!(
            "unsigned long {func}(unsigned {param}) {{ {statement}; }}\n"
        ));
    }
    unit.push_str("int main(void) { for (unsigned i=0; i<100000; ++i) if (msecs(i)!=(i*300ULL+999)/1000 || usecs(i)!=(i*300ULL+999999)/1000000) return 1; return 0; }");
    let dir = env::temp_dir().join(format!("rustbox-bc-ubsan-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let exe = dir.join("timeconst");
    let build = run(
        cc,
        &[
            "-x",
            "c",
            "-",
            "-O1",
            "-fsanitize=undefined",
            "-fno-sanitize-recover=all",
            "-o",
            exe.to_str().unwrap(),
        ],
        unit.as_bytes(),
    );
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(Command::new(&exe).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
    println!("UBSan kernel header consumer passed 200,000 conversions");
}
fn main() {
    let paths: Vec<_> = env::args_os()
        .skip(1)
        .map(|p| fs::canonicalize(p).unwrap())
        .collect();
    let [bc, gnu, script, rest @ ..] = paths.as_slice() else {
        panic!("usage: bc-test BC GNU_BC LINUX_TIMECONST_BC [AFL_SEED]");
    };
    let compare = |args: &[&str], input: &[u8]| {
        let expected = run(gnu, args, input);
        assert!(
            expected.status.success() && expected.stderr.is_empty(),
            "reference: {}",
            String::from_utf8_lossy(&expected.stderr)
        );
        let actual = run(bc, args, input);
        assert!(
            actual.status.success() && actual.stderr.is_empty(),
            "candidate: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(
            actual.stdout,
            expected.stdout,
            "{}",
            String::from_utf8_lossy(input)
        );
    };
    if let [seed] = rest {
        let bytes = fs::read(seed).unwrap();
        let mut program = String::new();
        for chunk in bytes.chunks(5).take(32) {
            let mut v = [0u8; 5];
            v[..chunk.len()].copy_from_slice(chunk);
            let a = i16::from_le_bytes([v[0], v[1]]);
            let b = u16::from(v[2]) + 1;
            let scale = v[3] % 13;
            let exponent = i16::from(v[4] % 11) - 5;
            program += &format!(
                "scale={scale}; ({a}.125/{b}.5); ({a}.125%{b}.5); ({b}.75)^{exponent}; sqrt({b})\n"
            );
        }
        compare(&["-q"], program.as_bytes());
        return;
    }
    assert!(rest.is_empty());
    if let Some(cc) = env::var_os("UBSAN_CC") {
        sanitized_header(bc, script, Path::new(&cc));
    }
    for hz in [1, 2, 24, 100, 128, 250, 300, 1000, 1024] {
        compare(
            &["-q", script.to_str().unwrap()],
            format!("{hz}\n").as_bytes(),
        );
    }
    for input in [
        "2^256+1; (2^256+1)/(2^65+7); (2^256+1)%(2^65+7)\n",
        "scale=8;sqrt(0.000);scale(sqrt(0.000));sqrt(1);scale(sqrt(1.00));sqrt(4); 1.23^3; 2.22^-3; .01^-3; (-1.125)^9; sqrt(2); 19.123 % 2.71\n",
        "ibase=16;10.A; obase=10;DEADBEEF\n",
        "obase=20;21.98\n",
        "x=0; (0 && ++x); x; (1 || ++x);x\n",
        "define f(x) {auto a; a=x+1; return(a^2)}\nf(6)\n",
        "define f(*x[],n){auto a[]; a[2]=n; x[3]=a[2]}\nf(v[],7);v[3]\n",
        "1;2\n3; if(0) quit\n4\n",
        "if(1)\n2\n3\n",
        "print \"123\";2^256\n",
        "/* a multiline comment\n */\n17*19\n",
    ] {
        compare(&[], input.as_bytes());
    }
    compare(
        &["-l"],
        b"scale=10;e(1);s(.80);l(2);c(1);j(2,3);scale=20;a(1)*4\n",
    );
    let dir = env::temp_dir().join(format!("rustbox-bc-inputs-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let first = dir.join("first.bc");
    let second = dir.join("second.bc");
    fs::write(&first, b"x=5\n").unwrap();
    fs::write(&second, b"x+=2\n").unwrap();
    compare(
        &[first.to_str().unwrap(), second.to_str().unwrap()],
        b"x*3\n",
    );
    // A program that reads one operand from the pipe leaves the rest for bc.
    fs::write(&first, b"x=read()\n").unwrap();
    let out = run(
        bc,
        &[first.to_str().unwrap(), second.to_str().unwrap()],
        b"5\nx*3\n",
    );
    assert!(out.status.success() && out.stderr.is_empty());
    assert_eq!(out.stdout, b"21\n");
    for path in [dir.join("absent"), "/dev/zero".into()] {
        let out = run(bc, &[path.to_str().unwrap()], b"");
        assert!(!out.status.success() && out.stdout.is_empty() && !out.stderr.is_empty());
    }
    fs::remove_dir_all(dir).unwrap();
    let read = run(bc, &[], b"v=read();v*3\n11+2\n");
    assert!(read.status.success() && read.stderr.is_empty());
    assert_eq!(read.stdout, b"39\n");
    let mut expressions = String::new();
    let mut seed = 197_607_u64;
    for _ in 0..512 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let a = (seed as i32) % 100_000;
        let b = ((seed >> 32) as i32) % 997;
        let d = b.unsigned_abs() + 1;
        expressions += &format!(
            "scale={}; ({a}.25*{b}.125)/{d}; ({a}.75)%{d}; ({b}.01)^3\n",
            seed % 9
        );
    }
    // Flat chains still associate left, except power. Skipped operands have no effects.
    expressions += "24/4/3;20-5-4;2+3*4-5;2^3^2\n";
    expressions += "x=0;(1 || ++x || ++x);(0 && ++x && ++x);x\n";
    expressions += &"1+".repeat(4096);
    expressions += "1\n";
    compare(&[], expressions.as_bytes());
    for (args, input) in [
        (&["--compile"][..], ""),
        (&[][..], "1 2\n"),
        (&[][..], "1.2.3\n"),
        (&[][..], "1/0\n"),
        (&[][..], "/* open\n"),
        (&[][..], "2^1000000000\n"),
    ] {
        let result = run(bc, args, input.as_bytes());
        assert!(!result.status.success() && !result.stderr.is_empty() && result.stdout.is_empty());
    }
    println!(
        "nine Linux headers, thirteen language fixtures, 512 arithmetic cases, six rejection cases and named-input checks passed"
    );
}
