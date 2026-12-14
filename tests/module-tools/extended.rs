//! Run only in a disposable guest with the extended 6.12 fixture.
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    path::Path,
};

type Names = BTreeSet<String>;

fn name(file: &str) -> String {
    Path::new(file)
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .replace('-', "_")
}

pub fn exercise(run: impl Fn(&str, &[&str]) -> io::Result<String>) -> io::Result<()> {
    let tree = "/lib/modules/6.12.0/";
    let snapshot = || -> io::Result<Names> {
        let names = |s: &str| -> Names {
            s.lines()
                .map(|row| row.split_whitespace().next().unwrap().to_owned())
                .collect()
        };
        let loaded = names(&fs::read_to_string("/proc/modules")?);
        let listed = run("lsmod", &[])?;
        assert_eq!(names(listed.split_once('\n').unwrap().1), loaded);
        Ok(loaded)
    };
    let baseline = snapshot()?;
    let mut tested = Names::new();
    for file in fs::read_to_string(format!("{tree}modules.order"))?.lines() {
        let target = name(file);
        assert!(tested.insert(target.clone()));
        let request = match target.as_str() {
            "bridge" => "rtnl-link-bridge",
            "vfat" => "fs-vfat",
            "virtio_net" => "virtio:d00000001v00001AF4",
            _ => &target,
        };
        assert_eq!(run("modprobe", &["-R", request])?.trim(), target);
        let plan = run("modprobe", &["--show-depends", request])?;
        let mut order = Vec::new();
        let mut needed = Names::from([target.clone()]);
        for line in plan.lines().rev() {
            let path = line.strip_prefix("insmod ").unwrap();
            assert!(path.starts_with(tree));
            let module = name(path);
            assert_eq!(run("modinfo", &["-F", "name", path])?.trim(), module);
            assert!(needed.remove(&module), "unexpected {module} for {target}");
            let deps = run("modinfo", &["-F", "depends", path])?;
            needed.extend(deps.trim().split(',').filter(|d| !d.is_empty()).map(name));
            order.push(module);
        }
        assert!(
            needed.is_empty(),
            "missing providers for {target}: {needed:?}"
        );
        let mut expected = baseline.clone();
        expected.extend(order.iter().cloned());
        assert_eq!(snapshot()?, baseline, "planning changed {target}");
        run("modprobe", &[request])?;
        assert_eq!(snapshot()?, expected, "{target}");
        for module in &order {
            let entry = Path::new("/sys/module").join(module);
            assert!(entry.is_dir(), "{module}");
            if !baseline.contains(module) {
                run("rmmod", &[module])?;
                assert!(!entry.exists(), "{module}");
            }
        }
        assert_eq!(snapshot()?, baseline, "{target}");
    }
    writeln!(
        fs::OpenOptions::new().write(true).open("/dev/console")?,
        "RUSTBOX_EXTENDED_PASS {} modules",
        tested.len()
    )
}
