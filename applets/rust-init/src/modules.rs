//! Kernel modules requested by the command line, initramfs and system configuration.
use crate::prelude::*;

fn add(list: &mut Vec<String>, module: &str) {
    if !module.is_empty() && !module.starts_with('-')
        && module.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'_'|b'-'))
        && !list.iter().any(|m| m == module)
    {
        list.push(module.to_string());
    }
}

fn from_cmdline(list: &mut Vec<String>, line: &str) {
    for names in line.split_whitespace().filter_map(|s| s.strip_prefix("modules=")) {
        for name in names.split(',') {
            add(list, name);
        }
    }
}

fn feature_name(path: &str) -> &str {
    let leaf = path.rsplit('/').next().unwrap_or_default();
    let raw = [".gz", ".xz", ".zst"].iter().find_map(|s| leaf.strip_suffix(s)).unwrap_or(leaf);
    raw.strip_suffix(".ko").unwrap_or(raw)
}

// Packaged indexes can be on a read-only root. Generate missing indexes once
// before the first request in each tree, including a newly mounted modloop.
pub fn ensure_index(release: &str) {
    let dir = linux::fs::Path::new("/lib/modules").join(release);
    if !dir.is_dir() || dir.join("modules.dep").is_file() || dir.join("modules.dep.bin").is_file() {
        return;
    }
    if !linux::process::Command::new("/sbin/depmod").args(["-a", release]).status().is_ok_and(|s| s.success()) {
        crate::logging::log("  Could not generate module indexes");
    }
}

fn module_args(line: &str) -> Option<Vec<String>> {
    let line = line.split(['#', ';']).next()?.trim();
    let args = rustbox_init_core::parse_exec_argv(line).ok()?;
    args.first().is_some_and(|s| !s.is_empty() && !s.starts_with('-')).then_some(args)
}

fn load(modules: &[String]) {
    if modules.is_empty() { return; }
    if let Ok(release) = linux::fs::read_to_string("/proc/sys/kernel/osrelease") {
        ensure_index(release.trim());
    }
    for module in modules {
        let Some(args) = module_args(module) else { continue };
        if !linux::process::Command::new("/sbin/modprobe").args(args).status().is_ok_and(|s| s.success()) {
            crate::logging::log(&format!("  Could not load module: {module}"));
        }
    }
}

pub fn load_cmdline_modules() {
    let mut early = Vec::new();
    from_cmdline(&mut early, crate::boot::kernel_cmdline());
    load_feature_modules(&mut early);
    load(&early);
}

/// Read /etc/initramfs.conf, resolve features from /etc/features.d/*.modules,
/// and load all referenced kernel modules.
fn load_feature_modules(loaded: &mut Vec<String>) {
    // Read features config
    let conf = linux::fs::read_to_string("/etc/initramfs.conf").unwrap_or_default();
    let mut features: Vec<String> = Vec::new();

    for line in conf.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() { continue; }
        if let Some(val) = line.strip_prefix("features=") {
            let val = val.trim().trim_matches('"');
            for f in val.split_whitespace() {
                features.push(f.to_string());
            }
        }
    }

    if features.is_empty() { return; }

    // For each feature, read the .modules file and load listed modules
    let features_dirs = ["/etc/features.d", "/etc/mkinitfs/features.d"];

    for feature in &features {
        // Validate feature name
        if !feature.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            continue;
        }

        for fdir in &features_dirs {
            let modules_file = format!("{fdir}/{feature}.modules");
            if let Ok(text) = linux::fs::read_to_string(&modules_file) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') { continue; }
                    // Line is a module path pattern like "kernel/fs/fat"
                    add(loaded, feature_name(line));
                }
            }
        }
    }

    if !loaded.is_empty() && linux::fs::Path::new("/lib/modules").is_dir() {
        crate::logging::log(&format!("  Requested features: {}", features.join(", ")));
    }
}

pub fn load_modules(config_modules: &[String]) {
    let mut all_modules: Vec<String> = config_modules.to_vec();

    from_cmdline(&mut all_modules, crate::boot::kernel_cmdline());

    // Read /etc/modules
    if let Ok(text) = linux::fs::read_to_string("/etc/modules") {
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                all_modules.push(line.to_string());
            }
        }
    }

    // Read /etc/modules-load.d/*.conf
    if let Ok(entries) = linux::fs::read_dir("/etc/modules-load.d") {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "conf") {
                if let Ok(text) = linux::fs::read_to_string(&path) {
                    for line in text.lines() {
                        let line = line.trim();
                        if !line.is_empty() && !line.starts_with('#') && !line.starts_with(';') {
                            all_modules.push(line.to_string());
                        }
                    }
                }
            }
        }
    }

    // Auto-detect GPU modules from PCI
    detect_gpu_modules(&mut all_modules);

    load(&all_modules);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn early_names() {
        assert_eq!(module_args(" loop max_loop=8 max_part=4 # disks").unwrap(),
            ["loop", "max_loop=8", "max_part=4"]);
        assert_eq!(module_args("test name='a b'").unwrap(), ["test", "name=a b"]);
        assert!(module_args(" -r loop").is_none());
        assert!(module_args("  ; comment").is_none());
        let mut list = Vec::new();
        from_cmdline(&mut list, "modules=loop,loop,-n,foo/bar console=ttyS0 modules=ext4");
        assert_eq!(list, ["loop", "ext4"]);
        for suffix in ["", ".gz", ".xz", ".zst"] {
            assert_eq!(feature_name(&format!("kernel/fs/ext4.ko{suffix}")), "ext4");
        }
    }
}

/// Auto-detect PCI devices and load appropriate kernel modules.
/// Reads rules from /etc/gpu-modules.conf (supports vendor, vendor:device,
/// pci:addr, class: matching, and blacklist).
fn detect_gpu_modules(modules: &mut Vec<String>) {
    let Ok(entries) = linux::fs::read_dir("/sys/bus/pci/devices") else { return };

    let rules = load_pci_module_rules();
    if rules.is_empty() { return; }

    for entry in entries.flatten() {
        let pci_addr = entry.file_name().to_string_lossy().to_string();
        let vendor = linux::fs::read_to_string(entry.path().join("vendor"))
            .unwrap_or_default().trim().to_string();
        let device = linux::fs::read_to_string(entry.path().join("device"))
            .unwrap_or_default().trim().to_string();
        let class = linux::fs::read_to_string(entry.path().join("class"))
            .unwrap_or_default().trim().to_string();

        // Check blacklist first
        if rules
            .iter()
            .any(|r| r.key.strip_prefix("blacklist:") == Some(pci_addr.as_str()))
        {
            continue;
        }

        // Match in priority order: pci:ADDR > vendor:device > vendor > class:PREFIX
        let mut matched_mods: Option<&Vec<String>> = None;

        // 1. Exact PCI address match
        if matched_mods.is_none() {
            for rule in &rules {
                if rule.key.strip_prefix("pci:") == Some(pci_addr.as_str()) {
                    matched_mods = Some(&rule.modules);
                    break;
                }
            }
        }

        // 2. Vendor:device match
        if matched_mods.is_none() {
            for rule in &rules {
                if rule.key.split_once(':') == Some((vendor.as_str(), device.as_str())) {
                    matched_mods = Some(&rule.modules);
                    break;
                }
            }
        }

        // 3. Vendor/class match (0x8086/0x0300 = Intel VGA)
        if matched_mods.is_none() {
            for rule in &rules {
                if let Some((rule_vendor, rule_class)) = rule.key.split_once('/') {
                    if rule_vendor == vendor && class.starts_with(rule_class) {
                        matched_mods = Some(&rule.modules);
                        break;
                    }
                }
            }
        }

        // 4. Vendor-only match (legacy — matches all devices from vendor)
        if matched_mods.is_none() {
            for rule in &rules {
                if rule.key == vendor
                    && !rule.key.contains(':')
                    && !rule.key.contains('/')
                    && !rule.key.starts_with("class:")
                {
                    matched_mods = Some(&rule.modules);
                    break;
                }
            }
        }

        // 5. Class prefix match
        if matched_mods.is_none() {
            for rule in &rules {
                if let Some(class_prefix) = rule.key.strip_prefix("class:") {
                    if class.starts_with(class_prefix) {
                        matched_mods = Some(&rule.modules);
                        break;
                    }
                }
            }
        }

        if let Some(mods) = matched_mods {
            for m in mods {
                if !modules.contains(m) {
                    modules.push(m.clone());
                }
            }
        }
    }
}

struct PciModuleRule {
    key: String,
    modules: Vec<String>,
}

fn load_pci_module_rules() -> Vec<PciModuleRule> {
    let mut rules = Vec::new();

    if let Ok(text) = linux::fs::read_to_string("/etc/gpu-modules.conf") {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }

            // blacklist:ADDR has no =
            if line.starts_with("blacklist:") {
                rules.push(PciModuleRule {
                    key: line.to_string(),
                    modules: Vec::new(),
                });
                continue;
            }

            if let Some((key, mods)) = line.split_once('=') {
                let key = key.trim().to_string();
                let modules: Vec<String> = mods.split(',')
                    .map(|m| m.trim().to_string())
                    .filter(|m| !m.is_empty())
                    .collect();
                if !modules.is_empty() {
                    rules.push(PciModuleRule { key, modules });
                }
            }
        }
    }

    // Fallback defaults if no config
    if rules.is_empty() {
        rules.push(PciModuleRule { key: "0x8086/0x0300".into(), modules: vec!["i915".into(), "xe".into()] });
        rules.push(PciModuleRule { key: "0x10de/0x0300".into(), modules: vec!["nvidia".into()] });
        rules.push(PciModuleRule { key: "0x1002/0x0300".into(), modules: vec!["amdgpu".into()] });
    }

    rules
}
