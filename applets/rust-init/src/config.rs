//! Filesystem discovery and precedence for PID 1 configuration.
use std::path::{Path, PathBuf};
pub use rustbox_init_core::{Config, ServiceConfig, TimerEntry, is_valid_service_name,
    parse_down_signal, promote_logger_runlevels, runlevel_rank};
use rustbox_init_core::{default_config, parse_config};

pub const SV_SERVICE_DIR: &str = "/etc/rust-init/sv";

pub fn load_config(path: &str) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    Ok(parse_config(&text, |message| eprintln!("{message}")))
}

pub fn load_runtime_config(path: &str) -> Result<Config, String> {
    load_runtime_config_with_sv(
        path,
        Path::new("/etc/rust-init/package/services"),
        Path::new("/etc/rust-init/services"),
        Path::new("/etc/rust-init/enabled"),
        &[Path::new(SV_SERVICE_DIR)],
    )
}

#[cfg(test)]
fn load_runtime_config_from(
    path: &str,
    package_dir: &Path,
    override_dir: &Path,
    enabled_dir: &Path,
) -> Result<Config, String> {
    load_runtime_config_with_sv(path, package_dir, override_dir, enabled_dir, &[])
}

fn load_runtime_config_with_sv(
    path: &str,
    package_dir: &Path,
    override_dir: &Path,
    enabled_dir: &Path,
    sv_dirs: &[&Path],
) -> Result<Config, String> {
    let mut cfg = match std::fs::read_to_string(path) {
        Ok(text) => parse_config(&text, |message| eprintln!("{message}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => default_config(),
        Err(e) => return Err(format!("read {path}: {e}")),
    };
    let enabled = load_enabled_markers(enabled_dir);

    let mut service_defs = collect_service_defs(package_dir)?;
    merge_service_defs(&mut service_defs, collect_service_defs(override_dir)?);

    cfg.services = merge_named_services(cfg.services, service_defs.services, &enabled);
    cfg.timers = merge_named_timers(cfg.timers, service_defs.timers, &enabled);

    // Discover zero-compilation script service directories under `/etc/rust-init/sv/`.
    // Explicit TOML services with the same name take precedence.
    for sv_dir in sv_dirs {
        for svc in collect_script_dir_services(sv_dir)? {
            if !cfg.services.iter().any(|existing| existing.name == svc.name) {
                cfg.services.push(svc);
            }
        }
    }

    promote_logger_runlevels(&mut cfg.services);

    Ok(cfg)
}

/// Discover script-directory services under `sv_dir` (no configuration compilation step).
///
/// Each subdirectory `<sv_dir>/<name>/` may contain:
/// - `run` (executable main service)
/// - `setup` (executable setup hook run before `run`, or standalone oneshot if `run` is absent)
/// - `finish` (executable hook called as `finish <exit_code> <term_sig>` after `run` exits)
/// - `down` (marker file: register service stopped by default until manually started)
/// - `down-signal` (custom stop signal name or number, e.g. `HUP`, `INT`, `USR1`)
/// - `notification-fd` (numeric fd >= 3 for newline readiness signaling)
/// - `log` (symlink pointing to a sibling logger service directory inside `sv_dir`)
pub fn collect_script_dir_services(sv_dir: &Path) -> Result<Vec<ServiceConfig>, String> {
    let mut services = Vec::new();
    if !sv_dir.is_dir() {
        return Ok(services);
    }

    let canon_sv = std::fs::canonicalize(sv_dir).unwrap_or_else(|_| sv_dir.to_path_buf());
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();

    let entries = std::fs::read_dir(sv_dir)
        .map_err(|e| format!("read_dir {}: {e}", sv_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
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
        let exec = if has_run {
            quote_exec_path(&run_path)
        } else {
            String::new()
        };
        let setup_exec = if has_setup {
            Some(quote_exec_path(&setup_path))
        } else {
            None
        };
        let finish_exec = if is_executable_file(&finish_path) {
            Some(quote_exec_path(&finish_path))
        } else {
            None
        };

        let disabled_by_default = std::fs::symlink_metadata(dir.join("down")).is_ok();
        let down_signal = read_small_regular_file(&dir.join("down-signal"), 64)
            .and_then(|s| parse_down_signal(&s));
        let notification_fd = read_small_regular_file(&dir.join("notification-fd"), 64)
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|fd| (3..=1024).contains(fd));

        let log_service = resolve_log_symlink(&dir, &canon_sv, &name);

        services.push(ServiceConfig {
            name: name.clone(),
            runlevel: if name == "LOG" {
                "sysinit".into()
            } else {
                "default".into()
            },
            exec,
            oneshot,
            restart: if oneshot {
                "never".into()
            } else {
                "always".into()
            },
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
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file() && (meta.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

/// Read at most `max_bytes` from a non-symlink regular file (prevents blocking on
/// FIFOs or OOM on device files like `/dev/zero`).
fn read_small_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = String::new();
    file.take(max_bytes).read_to_string(&mut buf).ok()?;
    Some(buf)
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

/// Resolve `<service_dir>/log` symlink safely: target must be a sibling directory
/// inside `canon_sv` (rejecting traversal outside the service directory tree).
fn resolve_log_symlink(service_dir: &Path, canon_sv: &Path, self_name: &str) -> Option<String> {
    let log_link = service_dir.join("log");
    let meta = std::fs::symlink_metadata(&log_link).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let raw_target = std::fs::read_link(&log_link).ok()?;
    let joined = if raw_target.is_absolute() {
        raw_target
    } else {
        service_dir.join(raw_target)
    };
    let canon_target = std::fs::canonicalize(&joined).ok()?;
    if !canon_target.is_dir() || canon_target.parent() != Some(canon_sv) {
        return None;
    }
    let target_name = canon_target.file_name()?.to_str()?;
    if target_name == self_name || !is_valid_service_name(target_name) {
        return None;
    }
    Some(target_name.to_string())
}

#[derive(Default)]
struct ServiceDefs {
    services: Vec<ServiceConfig>,
    timers: Vec<TimerEntry>,
}

fn collect_service_defs(dir: &Path) -> Result<ServiceDefs, String> {
    let mut defs = ServiceDefs::default();
    if !dir.is_dir() {
        return Ok(defs);
    }

    for path in sorted_toml_files(dir)? {
        let cfg = load_config(path.to_string_lossy().as_ref())?;
        defs.services.extend(cfg.services);
        defs.timers.extend(cfg.timers);
    }
    Ok(defs)
}

fn sorted_toml_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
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

fn load_enabled_markers(dir: &Path) -> Vec<String> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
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

fn merge_service_defs(base: &mut ServiceDefs, override_defs: ServiceDefs) {
    base.services = merge_named_service_defs(base.services.clone(), override_defs.services);
    base.timers = merge_named_timer_defs(base.timers.clone(), override_defs.timers);
}

fn merge_named_services(
    inline: Vec<ServiceConfig>,
    discovered: Vec<ServiceConfig>,
    enabled: &[String],
) -> Vec<ServiceConfig> {
    let mut merged = inline;
    for svc in discovered {
        if enabled.iter().any(|name| name == &svc.name) {
            replace_or_push_service(&mut merged, svc);
        }
    }
    merged
}

fn merge_named_timers(
    inline: Vec<TimerEntry>,
    discovered: Vec<TimerEntry>,
    enabled: &[String],
) -> Vec<TimerEntry> {
    let mut merged = inline;
    for timer in discovered {
        if enabled.iter().any(|name| name == &timer.name) {
            replace_or_push_timer(&mut merged, timer);
        }
    }
    merged
}

fn merge_named_service_defs(mut base: Vec<ServiceConfig>, override_defs: Vec<ServiceConfig>) -> Vec<ServiceConfig> {
    for svc in override_defs {
        replace_or_push_service(&mut base, svc);
    }
    base
}

fn merge_named_timer_defs(mut base: Vec<TimerEntry>, override_defs: Vec<TimerEntry>) -> Vec<TimerEntry> {
    for timer in override_defs {
        replace_or_push_timer(&mut base, timer);
    }
    base
}

fn replace_or_push_service(items: &mut Vec<ServiceConfig>, svc: ServiceConfig) {
    if let Some(existing) = items.iter_mut().find(|existing| existing.name == svc.name) {
        *existing = svc;
    } else {
        items.push(svc);
    }
}

fn replace_or_push_timer(items: &mut Vec<TimerEntry>, timer: TimerEntry) {
    if let Some(existing) = items.iter_mut().find(|existing| existing.name == timer.name) {
        *existing = timer;
    } else {
        items.push(timer);
    }
}

#[cfg(test)]
mod tests {
    use super::load_runtime_config_from;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(name: &str) -> PathBuf {
        let mut root = std::env::temp_dir();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        root.push(format!("rust-init-config-{name}-{}-{}", std::process::id(), nanos));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn quoted_command_survives_both_parsers() {
        let root = temp_root("quotes");
        let path = root.join("init.toml");
        std::fs::write(&path, r#"[[service]]
name = "example"
exec = "/bin/sh -c 'echo \"one two\"' \"\""
"#).unwrap();
        let cfg = super::load_config(path.to_str().unwrap()).unwrap();
        let argv = crate::service::parse_exec_argv(&cfg.services[0].exec).unwrap();
        assert_eq!(argv, ["/bin/sh", "-c", "echo \"one two\"", ""]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_config_merges_enabled_package_and_override_services() {
        let root = temp_root("merge");
        let base = root.join("init.toml");
        let pkg = root.join("usr-lib");
        let etc = root.join("etc-services");
        let enabled = root.join("enabled");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&enabled).unwrap();

        std::fs::write(&base, r#"
[system]
hostname = "testbox"

[[service]]
name = "inline"
runlevel = "boot"
exec = "/bin/true"
"#).unwrap();

        std::fs::write(pkg.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "default"
exec = "/usr/bin/demo-default"

[[timer]]
name = "sync"
exec = "/usr/bin/sync-data"
interval = "1h"
"#).unwrap();

        std::fs::write(etc.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "default"
exec = "/usr/bin/demo-override"

[[timer]]
name = "sync"
exec = "/usr/bin/sync-override"
interval = "2h"
"#).unwrap();

        std::fs::write(enabled.join("demo"), "").unwrap();
        std::fs::write(enabled.join("sync"), "").unwrap();

        let cfg = load_runtime_config_from(
            base.to_string_lossy().as_ref(),
            &pkg,
            &etc,
            &enabled,
        ).unwrap();

        assert_eq!(cfg.hostname, "testbox");
        assert!(cfg.services.iter().any(|svc| svc.name == "inline"));
        assert!(cfg.services.iter().any(|svc| svc.name == "demo" && svc.exec == "/usr/bin/demo-override"));
        assert!(cfg.timers.iter().any(|t| t.name == "sync" && t.interval == Some(std::time::Duration::from_secs(7200))));
    }

    #[test]
    fn runtime_config_skips_unenabled_package_services() {
        let root = temp_root("disabled");
        let base = root.join("init.toml");
        let pkg = root.join("usr-lib");
        let etc = root.join("etc-services");
        let enabled = root.join("enabled");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&enabled).unwrap();

        std::fs::write(&base, "[system]\nhostname = \"box\"\n").unwrap();
        std::fs::write(pkg.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "default"
exec = "/usr/bin/demo"
"#).unwrap();

        let cfg = load_runtime_config_from(
            base.to_string_lossy().as_ref(),
            &pkg,
            &etc,
            &enabled,
        ).unwrap();

        assert!(!cfg.services.iter().any(|svc| svc.name == "demo"));
    }

    #[test]
    fn discovers_script_directories_and_log_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_root("sv-dirs");
        let sv = root.join("sv");
        let app = sv.join("webapp");
        let logger = sv.join("LOG");
        let down_svc = sv.join("optional");
        let escaped = root.join("outside");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&logger).unwrap();
        std::fs::create_dir_all(&down_svc).unwrap();
        std::fs::create_dir_all(&escaped).unwrap();

        for path in [
            app.join("setup"),
            app.join("run"),
            app.join("finish"),
            logger.join("run"),
            down_svc.join("setup"),
        ] {
            std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(app.join("down-signal"), "HUP\n").unwrap();
        std::fs::write(app.join("notification-fd"), "4\n").unwrap();
        std::os::unix::fs::symlink("../LOG", app.join("log")).unwrap();

        std::fs::write(down_svc.join("down"), "").unwrap();
        // Traversal symlink pointing outside sv_dir must be rejected.
        std::os::unix::fs::symlink("../../outside", down_svc.join("log")).unwrap();

        let cfg = super::load_runtime_config_with_sv(
            root.join("missing-init.toml").to_string_lossy().as_ref(),
            &root.join("pkg"),
            &root.join("etc"),
            &root.join("enabled"),
            &[sv.as_path()],
        )
        .unwrap();

        let web = cfg.services.iter().find(|s| s.name == "webapp").unwrap();
        assert_eq!(web.log_service.as_deref(), Some("LOG"));
        assert_eq!(web.down_signal, Some(crate::syscall::SIGHUP));
        assert_eq!(web.notification_fd, Some(4));
        assert!(web.setup_exec.is_some());
        assert!(web.finish_exec.is_some());
        assert!(!web.oneshot);
        assert!(!web.disabled_by_default);

        let log_svc = cfg.services.iter().find(|s| s.name == "LOG").unwrap();
        assert_eq!(log_svc.runlevel, "sysinit");

        let opt = cfg.services.iter().find(|s| s.name == "optional").unwrap();
        assert!(opt.oneshot);
        assert!(opt.disabled_by_default);
        assert_eq!(opt.log_service, None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn service_name_validator_rejects_dot_traversal() {
        assert!(super::is_valid_service_name("nginx-1.0_a"));
        assert!(!super::is_valid_service_name(""));
        assert!(!super::is_valid_service_name("."));
        assert!(!super::is_valid_service_name(".."));
        assert!(!super::is_valid_service_name(".hidden"));
        assert!(!super::is_valid_service_name("a..b"));
        assert!(!super::is_valid_service_name("a/b"));
    }

    #[test]
    fn down_signal_parses_names_and_numbers() {
        assert_eq!(super::parse_down_signal("1"), Some(crate::syscall::SIGHUP));
        assert_eq!(super::parse_down_signal("2"), Some(crate::syscall::SIGINT));
        assert_eq!(super::parse_down_signal("HUP"), Some(crate::syscall::SIGHUP));
        assert_eq!(super::parse_down_signal("USR1"), Some(crate::syscall::SIGUSR1));
        assert_eq!(super::parse_down_signal("SIGTERM"), Some(crate::syscall::SIGTERM));
        assert_eq!(super::parse_down_signal("99"), None);
    }

    #[test]
    fn promotes_logger_runlevel_to_earliest_producer() {
        let mut services = vec![
            super::ServiceConfig {
                name: "early".into(),
                runlevel: "sysinit".into(),
                log_service: Some("custom_log".into()),
                ..Default::default()
            },
            super::ServiceConfig {
                name: "custom_log".into(),
                runlevel: "default".into(),
                ..Default::default()
            },
        ];
        super::promote_logger_runlevels(&mut services);
        assert_eq!(services[1].runlevel, "sysinit");
    }
}
