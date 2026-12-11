//! Boundary fixtures for the installed resolver's shared input and expansion budget.
use super::run;
use std::{collections::BTreeMap, env, fs, io::Write, path::Path};

const MIB: usize = 1 << 20;
const DEFINE: &str = "--define-variable=k=é";

struct Metadata {
    text: String,
    charges: Vec<usize>,
    valid: bool,
}

impl Metadata {
    // A repeated reference charges its cached UTF-8 value for each append.
    // A literal suffix lets the caller adjust the expansion one byte at a time.
    fn new() -> Self {
        let mut charges: Vec<_> = [
            ("k", "é"),
            ("pc_sysrootdir", "/"),
            ("pc_top_builddir", "$(top_builddir)"),
        ]
        .map(|(k, v)| k.len() + v.len() + size_of::<(String, String)>())
        .into();
        charges.extend([1, 2, 1]); // Name, Description, Version
        Self {
            text: "Name: p\nDescription: ok\nVersion: 1\n".into(),
            charges,
            valid: true,
        }
    }

    fn expanded(total: usize) -> Self {
        let mut pc = Self::new();
        let blob = "é".repeat(512);
        let field = total - pc.cost() - blob.len();
        assert!(field >= blob.len());
        pc.text.push_str(&format!("v={blob}\nPadding: "));
        pc.text.push_str(&"${v}".repeat(field / blob.len()));
        pc.text.push_str(&"p".repeat(field % blob.len()));
        pc.text.push('\n');
        pc.charges.extend([blob.len(), field]);
        pc
    }

    fn cost(&self) -> usize {
        self.charges.iter().sum()
    }

    fn pad_to(mut self, bytes: usize) -> Self {
        assert!(bytes > self.text.len());
        self.text.push('#');
        self.text
            .extend(std::iter::repeat_n('p', bytes - self.text.len()));
        self
    }

    fn event(&self, scan: bool) -> String {
        format!(
            ".file {scan} (chunks {}) {:?} {}",
            self.text.len(),
            self.charges,
            self.valid
        )
    }
}

fn observe(
    bin: &Path,
    dir: &Path,
    args: &[&str],
    events: &[String],
    expected: Option<Vec<bool>>,
    expected_output: &[u8],
    cert: &mut fs::File,
) {
    let output = run(bin, args, dir, &[]);
    let label = format!("{args:?} {events:?}");
    assert_eq!(
        output.status.code(),
        Some(i32::from(expected.is_none())),
        "{label}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, expected_output, "{label}");
    let answer = expected.map_or_else(|| "none".into(), |accepted| format!("(some {accepted:?})"));
    writeln!(
        cert,
        "#guard (run [{}] graphLimit).map Prod.fst == {answer}",
        events.join(",")
    )
    .unwrap();
}

fn direct(
    bin: &Path,
    dir: &Path,
    inputs: &[(&str, &Metadata)],
    cache: bool,
    ok: bool,
    cert: &mut fs::File,
) {
    let mut args = vec![DEFINE, "--no-provides", "--exists"];
    if !cache {
        args.push("--no-cache");
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut events = Vec::new();
    for &(name, pc) in inputs {
        if seen.insert(name) {
            fs::write(dir.join(format!("{name}.pc")), &pc.text).unwrap();
            events.push(pc.event(false));
        } else {
            events.push(if cache {
                ".hit".into()
            } else {
                pc.event(false)
            });
        }
        args.push(name);
    }
    observe(
        bin,
        dir,
        &args,
        &events,
        ok.then(|| vec![true; inputs.len()]),
        b"",
        cert,
    );
}

// Each scan uses a fresh directory. Record its actual enumeration order.
fn scan(bin: &Path, base: &Path, inputs: &[(&Metadata, bool)], ok: bool, cert: &mut fs::File) {
    let dir = base.join("scan");
    fs::create_dir(&dir).unwrap();
    let mut names = BTreeMap::new();
    for (i, (pc, accepted)) in inputs.iter().enumerate() {
        let name = format!("p{i}");
        fs::write(dir.join(format!("{name}.pc")), &pc.text).unwrap();
        names.insert(name, (pc.event(true), *accepted));
    }
    let mut events = Vec::new();
    let mut accepted = Vec::new();
    let mut listing = String::new();
    for file in fs::read_dir(&dir).unwrap() {
        let path = file.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        let (event, keep) = &names[name];
        events.push(event.clone());
        accepted.push(*keep);
        if *keep {
            listing.push_str(name);
            listing.push('\n');
        }
    }
    observe(
        bin,
        &dir,
        &[DEFINE, "--list-package-names"],
        &events,
        ok.then_some(accepted),
        if ok { listing.as_bytes() } else { b"" },
        cert,
    );
    fs::remove_dir_all(dir).unwrap();
}

// The first sixteen named files leave an exact allowance for the last one.
// Run the actual raw fields and unused definitions through the Lean parser too.
fn raw_tail(bin: &Path, base: &Path, first: &Metadata, cert: &mut fs::File) {
    let mut nested = Metadata::new();
    nested
        .text
        .push_str("a=é\nv=${a}${a}\nk=shadowed\nunused=Z${k}\nPadding: ${v}${k}\n");
    nested.charges.extend([2, 4, 4, 2, 3]);
    let needed = nested.text.len() + nested.cost();
    writeln!(cert,"private def defs : PkgMetadata.Bindings := [(\"k\",\"é\"),(\"pc_sysrootdir\",\"/\"),(\"pc_top_builddir\",\"$(top_builddir)\")]").unwrap();
    for left in [needed - 1, needed, needed + 1] {
        let tail = Metadata::new().pad_to(MIB - Metadata::new().cost() - left);
        let mut inputs = vec![("p", first); 15];
        inputs.extend([("tail", &tail), ("nested", &nested)]);
        direct(bin, base, &inputs, false, left >= needed, cert);
        let remaining = left
            .checked_sub(needed)
            .map_or_else(|| "none".into(), |n| format!("some {n}"));
        writeln!(cert,"#guard (parseNamed {:?} defs ((\"pcfiledir\",{:?}) :: defs) {left}).map (fun (_,s) => s.left) == {remaining}",nested.text,base.to_str().unwrap()).unwrap();
    }
}

// No direct file has the requested name. Discovery must still enforce the
// local expansion limit on the only package offering that virtual name.
fn provider(bin: &Path, base: &Path, cost: usize, cert: &mut fs::File) {
    let db = base.join("provider");
    fs::create_dir(&db).unwrap();
    let offer = "virt = 1";
    let mut pc = Metadata::expanded(cost - offer.len());
    pc.text.push_str(&format!("Provides: {offer}\n"));
    pc.charges.push(offer.len());
    let file = db.join("impl.pc");
    fs::write(&file, &pc.text).unwrap();
    let result = run(bin, &[DEFINE, "--path", "virt"], &db, &[]);
    let found = cost <= MIB;
    assert_eq!(result.status.code(), Some(i32::from(!found)));
    let path = format!("{}\n", file.display());
    assert_eq!(result.stdout, if found { path.as_bytes() } else { b"" });
    writeln!(
        cert,
        "#guard (run [.miss,.miss,{}] graphLimit).map Prod.fst == some [false,false,{found}]",
        pc.event(true)
    )
    .unwrap();
    fs::remove_dir_all(db).unwrap();
}

// Upstream supplies the unbounded answer. Rustbox also applies its published
// file and scan limits. Keep fixtures isolated from the other AFL probes.
pub(super) fn fuzz(bin: &Path, oracle: &Path, base: &Path, bytes: &[u8]) {
    let mode = bytes.first().copied().unwrap_or_default();
    let target = MIB - 8 + usize::from(bytes.last().copied().unwrap_or_default() % 17);
    let virtual_name = mode & 1 != 0;
    let expansion = mode & 2 != 0;
    let offer = "virt = 1";
    let mut pc = if expansion {
        Metadata::expanded(target - offer.len())
    } else {
        Metadata::new()
    };
    pc.text.push_str(&format!("Provides: {offer}\n"));
    if !expansion {
        pc = pc.pad_to(target);
    }
    let dir = base.join("budget");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("p.pc");
    fs::write(&file, pc.text).unwrap();
    let args = [DEFINE, "--path", if virtual_name { "virt" } else { "p" }];
    let expected = format!("{}\n", file.display());
    for (tool, found) in [
        (oracle, true),
        (bin, target <= MIB || expansion && !virtual_name),
    ] {
        let result = run(tool, &args, &dir, &[]);
        assert_eq!(
            result.status.code(),
            Some(i32::from(!found)),
            "{args:?} {target}"
        );
        assert_eq!(result.stdout, if found { expected.as_bytes() } else { b"" });
    }
}

pub(super) fn certificate(bin: &Path, output: &Path) {
    let base = env::temp_dir().join(format!("rustbox-budget-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    writeln!(cert, "import PkgBudget\nopen PkgBudget\nprivate def chunks (n : Nat) := List.replicate (n / 8192) 8192 ++ (if n % 8192 == 0 then [] else [n % 8192])").unwrap();
    let small = Metadata::new();
    for bytes in [MIB - 1, MIB, MIB + 1] {
        provider(bin, &base, bytes, &mut cert);
        let input = Metadata::new().pad_to(bytes);
        direct(bin, &base, &[("p", &input)], true, bytes <= MIB, &mut cert);
        scan(
            bin,
            &base,
            &[(&input, bytes <= MIB), (&small, true)],
            true,
            &mut cert,
        );
        let expanded = Metadata::expanded(bytes);
        direct(bin, &base, &[("p", &expanded)], true, true, &mut cert);
        scan(
            bin,
            &base,
            &[(&expanded, bytes <= MIB), (&small, true)],
            true,
            &mut cert,
        );
    }
    let per_load = MIB - small.cost();
    let p = Metadata::new().pad_to(per_load);
    for bytes in [per_load - 1, per_load, per_load + 1] {
        let tail = Metadata::new().pad_to(bytes);
        let mut inputs = vec![("p", &p); 15];
        inputs.push(("tail", &tail));
        direct(bin, &base, &inputs, false, bytes <= per_load, &mut cert);
        direct(bin, &base, &inputs, true, true, &mut cert);
        inputs.push(("last", &small));
        direct(bin, &base, &inputs, false, false, &mut cert);
    }
    raw_tail(bin, &base, &p, &mut cert);
    // At exactly zero remaining bytes a malformed scan entry is terminal.
    let malformed = || {
        let mut pc = Metadata::new();
        pc.text.push_str("Bad: abc${unterminated\n");
        pc.charges.push(3);
        pc.valid = false;
        pc
    };
    let bytes = MIB - malformed().cost();
    let first = malformed().pad_to(bytes);
    for last in [bytes - 1, bytes, bytes + 1] {
        let tail = malformed().pad_to(last);
        let mut files = vec![(&first, false); 15];
        files.push((&tail, false));
        scan(bin, &base, &files, last < bytes, &mut cert);
    }
    let over = Metadata::expanded(MIB + 1);
    let mut invalid = Metadata::expanded(MIB / 2);
    invalid.text.push_str("Bad: abc${unterminated\n");
    invalid.charges.push(3);
    invalid.valid = false;
    direct(bin, &base, &[("bad", &invalid)], true, false, &mut cert);
    for (pc, below) in [(&over, 15), (&invalid, 31)] {
        for count in [below, below + 1] {
            let mut inputs = vec![(pc, false); count];
            inputs.push((&small, true));
            scan(bin, &base, &inputs, count == below, &mut cert);
        }
    }
    fs::remove_dir_all(base).unwrap();
}
