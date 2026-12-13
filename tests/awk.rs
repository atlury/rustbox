//! Exercise the installed AWK, including the Linux capability boundary.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::symlink,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(exe: &Path, dir: &Path, args: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(exe)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(e) = child.stdin.take().unwrap().write_all(data) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe)
    }
    child.wait_with_output().unwrap()
}
// Let AFL++ mutate record bytes and select a bounded AWK program. Only data
// and fixed regex atoms reach the reference interpreter.
fn fuzz(candidate: &Path, reference: &Path, seed: &Path) {
    let mut bytes = Vec::new();
    fs::File::open(seed)
        .unwrap()
        .take(4096)
        .read_to_end(&mut bytes)
        .unwrap();
    let Some((&flags, input)) = bytes.split_first() else {
        return;
    };
    let re = [
        "a|ab",
        "[[:digit:]]+",
        "x*",
        "^a",
        "b$",
        "[ab]+",
        "(ab)?",
        "[[:space:]]",
    ][usize::from(flags >> 5)];
    let prog = match flags % 6 {
        0 => format!("{{print match($0,/{re}/), RSTART, RLENGTH}}"),
        1 => format!(r#"{{n=gsub(/{re}/,"<&>");print n,$0}}"#),
        2 => format!("{{print split($0,a,/{re}/); for(i=1;i<=length(a);i++)print a[i]}}"),
        3 => String::from("{print NR, NF, length($0), $1}"),
        4 => format!(r#"{{print gensub(/({re})/,"<\\1>",2,$0)}}"#),
        _ => String::from(r#"BEGIN{RS="";FS=","}{print length(RT),NF,$0}"#),
    };
    let dir = Path::new(".");
    let c = run(candidate, dir, &[&prog], input);
    let r = run(reference, dir, &[&prog], input);
    assert!(r.status.success());
    assert_eq!(
        (c.status.code(), c.stdout),
        (r.status.code(), r.stdout),
        "{prog}"
    );
}

fn kernel_scripts(candidate: &Path, reference: &Path, tmp: &Path, source: &Path) {
    let source = fs::canonicalize(source).unwrap();
    let compare = |script: &str, files: &[&str], rooted: bool| {
        let path = source.join(script);
        let mut args = vec!["-f", path.to_str().unwrap()];
        args.extend(files);
        let expected = run(reference, tmp, &args, b"");
        assert!(
            expected.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&expected.stderr)
        );
        if rooted {
            args.splice(..0, ["--build-root", "."]);
        }
        let actual = run(candidate, tmp, &args, b"");
        assert!(
            actual.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert!(
            expected.stdout == actual.stdout,
            "output mismatch: {script}"
        );
        expected.stdout
    };
    for (script, data) in [
        (
            "arch/arm64/tools/gen-cpucaps.awk",
            "arch/arm64/tools/cpucaps",
        ),
        ("arch/arm64/tools/gen-sysreg.awk", "arch/arm64/tools/sysreg"),
        (
            "arch/x86/tools/gen-insn-attr-x86.awk",
            "arch/x86/lib/x86-opcode-map.txt",
        ),
    ] {
        compare(script, &[source.join(data).to_str().unwrap()], false);
    }
    let dump = Command::new("objdump")
        .args(["-d", "/bin/true"])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(dump.status.success());
    fs::write(tmp.join("disassembly"), dump.stdout).unwrap();
    compare(
        "arch/x86/tools/objdump_reformat.awk",
        &["disassembly"],
        false,
    );
    fs::create_dir(tmp.join("drivers")).unwrap();
    for (name, contents) in [
        ("modules.builtin", "kernel/drivers/demo.ko\n"),
        (
            "drivers/.demo.o.cmd",
            "cmd=-DKBUILD_MODFILE='drivers/demo'\n",
        ),
        (
            "vmlinux.map",
            ".text           0xffffffff81000000       0x10 load address 0x0000000001000000\n                0xffffffff81000000                _text = .\n .text          0xffffffff81000000       0x10 drivers/demo.o\n                0xffffffff81000004                demo_fn\n",
        ),
        ("vmlinux.o.map", ""),
        (
            "System.map",
            "ffffffff81000000 T _text\nffffffff81000004 T demo_fn\n",
        ),
    ] {
        fs::write(tmp.join(name), contents).unwrap();
    }
    let ranges = compare(
        "scripts/generate_builtin_ranges.awk",
        &["modules.builtin", "vmlinux.map", "vmlinux.o.map"],
        true,
    );
    assert!(String::from_utf8_lossy(&ranges).contains(" demo\n"));
    fs::write(tmp.join("ranges.out"), ranges).unwrap();
    let report = compare(
        "scripts/verify_builtin_ranges.awk",
        &[
            "ranges.out",
            "System.map",
            "modules.builtin",
            "vmlinux.map",
            "vmlinux.o.map",
        ],
        true,
    );
    assert!(String::from_utf8_lossy(&report).contains("100% of total"));
    println!("all six Linux 6.12 AWK programs matched GNU awk output");
}

// GCC 15.2's opt-gather.awk groups unindented option lines, joins them with
// SUBSEP, and sorts the resulting byte strings under LC_ALL=C.
fn gcc_options(awk: &Path, dir: &Path, source: &Path) {
    let gcc = source.join("gcc");
    let options = gcc.join("common.opt");
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut fresh = true;
    for line in fs::read(&options).unwrap().split(|&b| b == b'\n') {
        let first = line.iter().position(|&b| b != b' ' && b != b'\t');
        match first {
            None => fresh = true,
            Some(i) if line[i] == b';' => fresh = true,
            Some(0) if fresh => {
                records.push(line.to_vec());
                fresh = false;
            }
            Some(0) => {
                let r = records.last_mut().unwrap();
                r.push(0x1c);
                r.extend_from_slice(line);
            }
            _ => {}
        }
    }
    records.sort();
    assert!(records.len() > 1);
    let mut expected = records.join(&b'\n');
    expected.push(b'\n');
    let out = run(
        awk,
        dir,
        &[
            "-f",
            gcc.join("opt-gather.awk").to_str().unwrap(),
            options.to_str().unwrap(),
        ],
        b"",
    );
    assert!(
        out.status.success() && out.stdout == expected,
        "GCC option table mismatch"
    );
    println!(
        "GCC option table matched {} records and {} bytes",
        records.len(),
        expected.len()
    );
}

fn main() {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|s| fs::canonicalize(s).unwrap())
        .collect();
    if let [awk, reference, seed] = args.as_slice() {
        fuzz(awk, reference, seed);
        return;
    }
    let [awk, reference] = args.as_slice() else {
        panic!("usage: awk-test RUSTBOX_AWK REFERENCE_AWK [FUZZ_SEED]")
    };
    let tmp = env::temp_dir().join(format!("rustbox-awk-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    let root = tmp.join("root");
    fs::create_dir(&root).unwrap();
    fs::write(tmp.join("a"), b"a\nb\n").unwrap();
    fs::write(tmp.join("b"), b"c\nd\n").unwrap();
    fs::write(root.join("entry"), b"in\n").unwrap();
    symlink("../a", root.join("outside")).unwrap();
    fs::write(tmp.join("prog"), b"{ print NR, FNR, $1 }").unwrap();
    // GNU awk 5.3 accepts incomplete and orphan intervals as literal text; 5.4.1 rejects both.
    // Keep the established Rustbox behavior explicit across reference versions.
    let literal = run(
        awk,
        &tmp,
        &[r#"BEGIN{print match("{2}",/{2}/),RLENGTH;print match("a{4",/a{4/),RLENGTH}"#],
        b"",
    );
    assert!(literal.status.success());
    assert_eq!(literal.stdout, b"1 3\n1 3\n");
    let mut cases = 0;
    let mut compare = |args: &[&str], input: &[u8]| {
        let r = run(reference, &tmp, args, input);
        let c = run(awk, &tmp, args, input);
        assert_eq!(
            (c.status.code(), &c.stdout),
            (r.status.code(), &r.stdout),
            "{args:?} {}",
            String::from_utf8_lossy(&c.stderr)
        );
        cases += 1;
    };
    compare(
        &[r#"/^\177ELF\002/{print "elf64"} /^\114\001/{print "pecoff"} /^\376\355\372\317/{print "macho"}"#],
        b"\x7fELF\x02\0\nL\x01\n\xfe\xed\xfa\xcf\n",
    );
    compare(
        &[r#"BEGIN{print "a"~/\056/, "."~/\056/, "x"~/\x2e/, "\001"~/\1/, "1"~/\1/, "2"~/\062/}"#],
        b"",
    );
    for prog in [
        r#"BEGIN{print match("struct s {",/s {/),RLENGTH;print match("aa",/a{2}/),RLENGTH}"#,
        r#"BEGIN{n=0; print "L" ++n, "a" !0}"#,
        r#"{ print match($0,/a|ab/),RSTART,RLENGTH; print match($0,/zzz/),RSTART,RLENGTH }"#,
        r##"{ n=gsub(/x*/,"#",$0); print n,$0 }"##,
        r#"function f(x){if(x) exit 7} BEGIN {f(1);print "wrong"} END {print "end"}"#,
        r#"function skip(){next} {if(NR==2)skip();print NR,$0}"#,
        r#"NR==1,NR==2 { print; next } { print "end",$0 }"#,
        r#"function f(x){x["a"]++;return x["a"]} BEGIN{x["a"]=5;y["a"]=7;print f(y),x["a"],y["a"]}"#,
        r#"function fill(a){a[1]="ok";a["k"]=42} BEGIN{fill(fresh);print fresh[1],fresh["k"],length(fresh)}"#,
        r#"function inner(a,b){a[1]=4;b[2]=b[1]+1} function outer(p){inner(p,p)} BEGIN{outer(x);print length(x),x[1],x[2]}"#,
        r#"function onlyscalar(a){a=7} function fill(p){p[1]=11;print x[1]} BEGIN{onlyscalar(y);print typeof(y);fill(x)}"#,
        r#"function fill(x){x[2]=5;exit 7} BEGIN{fill(x)} END{print x[2]}"#,
        r#"BEGIN{x=strtonum("0xffffffff81000000");printf "%016x %X %o %u %x\n",x,x,x,x,rshift(x,12);printf "%x %x %x\n",or(x,1),and(x,x,255),xor(x,x,7);print rshift(1,64),lshift(1,65)}"#,
        r#"BEGIN{x=strtonum("0xfffffffffffff800");printf "%x %u %x %x\n",x,x,rshift(x,1),compl(x)}"#,
        r#"BEGIN{v="ab a";print gensub(/(a)(b)?/,"[\\2\\1|\\0|\\9|\\q|\\&]", "Global", v),v}"#,
        r#"BEGIN{for(i=1;i<=4;i++)print gensub(/x*/,"_",i,"xxy");print gensub(/x*/,"_","g","xxy")}"#,
        r#"{print gensub(/(b)/,"<\\1>",1),$0,RSTART,RLENGTH}"#,
        r#"BEGIN{RS=":"} {print NR, NF, $0}"#,
        r#"BEGIN{FS=":"} {print NF,$1,$2; $2="X";print $0}"#,
        r#"{printf "%02x %6.2f %s\n", NR, 12.25, $0}"#,
    ] {
        compare(&[prog], b"ab\nb:x:\nz\n");
    }
    compare(&["-f", "prog", "a", "b"], b"");
    let paragraphs = r#"BEGIN{RS="";FS=","}{print NR,NF,length($0),length(RT),$1,$NF}"#;
    for input in [
        b"".as_slice(),
        b"\n\n",
        b"\n\na,b\nc,d\n\n\nq\n",
        b"a\n \nb\n\nx",
        b"\0\n\n\xff",
    ] {
        compare(&[paragraphs], input);
    }
    let mut boundary = vec![b'a'; 8191];
    boundary.extend_from_slice(b"\n\nb\n");
    compare(&[paragraphs], &boundary);
    compare(
        &[r#"BEGIN{RS=""}{print $0,length(RT);RS=":"}"#],
        b"x\n\n\ny:z",
    );
    compare(
        &[
            r#"BEGIN{RS="";while ((getline x < "a")>0) print x,length(RT)}"#,
            "a",
        ],
        b"",
    );
    compare(
        &["-v", "RS=:", "{ print NF; for (i=1;i<=NF;i++) print $i }"],
        b" \ta\rb\x0cc\x0bd\t  e\nf\t :",
    );
    compare(
        &[
            r#"BEGIN{getline v;print v,NR,FNR} {print $0,NR,FNR}"#,
            "a",
            "b",
        ],
        b"unused\n",
    );
    compare(&["-F:", "-v", "p=x", r#"{print p,$1,$2}"#], b"a:b\n");
    compare(&[r#"{ printf "%s:%d\n",$0,length($0) }"#], b"\xff\0\xfe\n");
    let probe = r#"BEGIN{print (getline x < "entry"),x; print (getline y < "outside"); print (getline z < "../a")}"#;
    let allowed = run(awk, &tmp, &["--build-root", "root", probe], b"");
    assert!(allowed.status.success());
    assert_eq!(allowed.stdout, b"1 in\n-1\n-1\n");
    let denied = run(awk, &tmp, &[probe], b"");
    assert!(denied.status.success());
    assert_eq!(denied.stdout, b"-1 \n-1\n-1\n");
    for prog in [
        r#"BEGIN{system("true")}"#,
        r#"BEGIN{print "x" > "created"}"#,
        r#"BEGIN{"echo x" | getline v}"#,
        r#"BEGIN{a[0]=1; print a+1}"#,
        r#"BEGIN{print 1 print 2}"#,
    ] {
        let c = run(awk, &tmp, &[prog], b"");
        assert_eq!(c.status.code(), Some(2), "{prog}");
        assert!(!c.stderr.is_empty());
    }
    assert!(!tmp.join("created").exists());
    if let Some(src) = env::var_os("LINUX_SOURCE") {
        kernel_scripts(awk, reference, &tmp, Path::new(&src));
    }
    if let Some(src) = env::var_os("GCC_SOURCE") {
        gcc_options(awk, &tmp, &fs::canonicalize(src).unwrap());
    }
    if let Some(src) = env::var_os("GAWK_SOURCE") {
        let dir = fs::canonicalize(src).unwrap().join("test");
        let fixtures = [
            "gensub",
            "gensub2",
            "gensub3",
            "gensub4",
            "gensub5",
            "paramuninitglobal",
            "rswhite",
            "rsnul1nl",
            "fsrs",
            "rsnulw",
            "leadnl",
            "onlynl",
        ];
        for name in fixtures {
            let script = format!("{name}.awk");
            let input = match fs::read(dir.join(format!("{name}.in"))) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => panic!("{e}"),
            };
            let args = ["-f", script.as_str()];
            let c = run(awk, &dir, &args, &input);
            let r = run(reference, &dir, &args, &input);
            assert!(c.status.success() && r.status.success(), "{name}");
            assert_eq!(c.stdout, r.stdout, "{name}");
            assert_eq!(c.stderr.is_empty(), r.stderr.is_empty(), "{name}");
        }
        println!("{} upstream GNU awk fixtures matched", fixtures.len());
    }
    fs::remove_dir_all(tmp).unwrap();
    println!("{cases} differential cases plus confined getline, denied I/O and diagnostics passed");
}
