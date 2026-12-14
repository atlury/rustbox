//! Filesystem discovery and precedence for PID 1 configuration.
use crate::prelude::*;
use linux::fs::{Path, PathBuf};
pub use rustbox_init_core::{
    Config, ServiceConfig, is_valid_service_name, parse_down_signal, promote_logger_runlevels,
    runlevel_rank,
};
use rustbox_init_core::{default_config, parse_config};

pub const SV_SERVICE_DIR: &str = "/etc/rust-init/sv";

pub fn load_config(path: &str) -> Result<Config, String> {
    let text = linux::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    Ok(parse_config(&text, |message| eprintln!("{message}")))
}

pub fn load_runtime_config(path: &str) -> Result<Config, String> {
    let package_dir = Path::new(crate::PACKAGE_SERVICE_DIR);
    let override_dir = Path::new(crate::OVERRIDE_SERVICE_DIR);
    let enabled_dir = Path::new(crate::ENABLED_DIR);
    let mut cfg = match linux::fs::read_to_string(path) {
        Ok(text) => parse_config(&text, |message| eprintln!("{message}")),
        Err(e) if e.kind() == linux::io::ErrorKind::NotFound => default_config(),
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    let enabled = load_enabled_markers(enabled_dir);
    visit_units(package_dir, override_dir, &mut |_, file| cfg.apply_units(file, &enabled))?;

    for svc in collect_script_dir_services(Path::new(SV_SERVICE_DIR))? {
        if !cfg.services.iter().any(|existing| existing.name == svc.name) {
            cfg.services.push(svc);
        }
    }
    promote_logger_runlevels(&mut cfg.services);
    Ok(cfg)
}

/// Discover zero-compilation script-directory services under `sv_dir`.
pub fn collect_script_dir_services(sv_dir: &Path) -> Result<Vec<ServiceConfig>, String> {
    let mut services = Vec::new();
    if !sv_dir.is_dir() {
        return Ok(services);
    }

    let canon_sv = linux::fs::canonicalize(sv_dir).unwrap_or_else(|_| sv_dir.to_path_buf());
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();

    let entries =
        linux::fs::read_dir(sv_dir).map_err(|e| format!("read_dir {}: {e}", sv_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = linux::fs::symlink_metadata(&path) else { continue };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else { continue };
        if name == "SYS" || name.ends_with('@') || !is_valid_service_name(&name) {
            continue;
        }
        dirs.push((name, path));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, dir) in dirs {
        let run_path = dir.join("run");
        let setup_path = dir.join("setup");
        let finish_path = dir.join("finish");

        let has_run = is_executable_file(&run_path);
        let has_setup = is_executable_file(&setup_path);
        if !has_run && !has_setup {
            continue;
        }

        let oneshot = !has_run;
        let exec = if has_run { quote_exec_path(&run_path) } else { String::new() };
        let setup_exec = has_setup.then(|| quote_exec_path(&setup_path));
        let finish_exec = is_executable_file(&finish_path).then(|| quote_exec_path(&finish_path));

        let disabled_by_default = linux::fs::symlink_metadata(dir.join("down")).is_ok();
        let down_signal = read_small_regular_file(&dir.join("down-signal"), 64)
            .and_then(|s| parse_down_signal(&s));
        let notification_fd = read_small_regular_file(&dir.join("notification-fd"), 64)
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|fd| (3..=1024).contains(fd));
        let log_service = resolve_log_symlink(&dir, &canon_sv, &name);

        services.push(ServiceConfig {
            name: name.clone(),
            runlevel: if name == "LOG" { "sysinit".into() } else { "default".into() },
            exec,
            oneshot,
            restart: if oneshot { "never".into() } else { "always".into() },
            restart_delay: 1,
            restart_max_delay: 60,
            log_service,
            service_dir: Some(dir.to_string_lossy().to_string()),
            setup_exec,
            finish_exec,
            down_signal,
            notification_fd,
            disabled_by_default,
            ..Default::default()
        });
    }
    Ok(services)
}

fn is_executable_file(path: &Path) -> bool {
    linux::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_file() && (meta.permissions().mode() & 0o111) != 0)
}

fn read_small_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = linux::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    linux::fs::File::open(path).ok()?.read_text(max_bytes as usize).ok()
}

fn quote_exec_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn resolve_log_symlink(service_dir: &Path, canon_sv: &Path, self_name: &str) -> Option<String> {
    let log_link = service_dir.join("log");
    let meta = linux::fs::symlink_metadata(&log_link).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let raw_target = linux::fs::read_link(&log_link).ok()?;
    let joined = if raw_target.is_absolute() { raw_target } else { service_dir.join(raw_target) };
    let canon_target = linux::fs::canonicalize(&joined).ok()?;
    if !canon_target.is_dir() || canon_target.parent() != Some(canon_sv) {
        return None;
    }
    let target_name = canon_target.file_name()?.to_str()?;
    if target_name == self_name || !is_valid_service_name(target_name) {
        return None;
    }
    Some(target_name.to_string())
}

pub fn visit_units(
    package: &Path,
    overrides: &Path,
    visit: &mut dyn FnMut(&'static str, Config),
) -> Result<(), String> {
    for (dir, source) in [(package, "package"), (overrides, "override")] {
        if dir.is_dir() {
            for path in sorted_toml_files(dir)? {
                visit(source, load_config(path.to_string_lossy().as_ref())?);
            }
        }
    }
    Ok(())
}

fn sorted_toml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let entries =
        linux::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("toml") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

pub fn load_enabled_markers(dir: &Path) -> Vec<String> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut names = Vec::new();
    if let Ok(entries) = linux::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    names
}
