#![no_std]
#![cfg_attr(not(test), no_main)]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

mod prelude {
    pub use alloc::{boxed::Box,string::{String,ToString},vec::Vec};
    pub use rustbox_init_abi as linux;
}
use prelude::*;

macro_rules! print { ($($arg:tt)*) => { rustbox_init_abi::io::print(1,format_args!($($arg)*)) }; }
macro_rules! println {
    () => {print!("\n")};
    ($($arg:tt)*) => {print!("{}\n",format_args!($($arg)*))};
}
macro_rules! eprintln {
    () => {eprintln!("")};
    ($($arg:tt)*) => { rustbox_init_abi::io::print(2,format_args!("{}\n",format_args!($($arg)*))) };
}

#[cfg(not(target_os = "linux"))]
compile_error!("rust-init currently supports Linux only");

mod config;
mod condition;
mod mount;
mod modules;
mod service;
mod supervisor;
mod commit;
mod console;
mod signal;
mod shutdown;
mod logging;
mod boot;
mod cgroup;
mod socket;
mod watchdog;
mod timer;
mod cron;
mod helpers;
mod dhcp;
mod tmpfiles;
mod sysusers;
mod logrotate;
mod notify;
mod setup;
mod disk;
use rustbox_init_abi as syscall;

use linux::process;
use linux::fs::Path;

const PACKAGE_SERVICE_DIR: &str = "/etc/rust-init/package/services";
const OVERRIDE_SERVICE_DIR: &str = "/etc/rust-init/services";
const ENABLED_DIR: &str = "/etc/rust-init/enabled";
const RELOAD_TRIGGER: &str = "/run/rust-init/reload";

#[cfg(not(test))]
rustbox_init_abi::init_entry!(run);
fn run(args: Vec<String>) {
    let pid = linux::process::id();

    // The CRT adapter skips argument conversion for PID 1.
    if pid == 1 {
        run_init();
    }

    if args.len() == 2 && args[1] == "--version" {
        println!("rust-init {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.first().is_some_and(|s| s.rsplit('/').next()==Some("crontab")) {
        if let Err(e)=cron::command(&args[1..]) {eprintln!("crontab: {e}");process::exit(1)}
        return;
    }
    if let Some(name @ ("logger"|"syslogd"|"klogd"|"agetty"|"getty"))=args.first().and_then(|s|s.rsplit('/').next()) {
        if let Err(e)=helpers::run(name,&args[1..]) {eprintln!("{name}: {e}");process::exit(1)}
        return;
    }
    if args.first().is_some_and(|s| s.rsplit('/').next()==Some("udhcpc")) {
        if let Err(e)=dhcp::run(&args[1..]) {eprintln!("udhcpc: {e}");process::exit(1)}
        return;
    }
    if args.len() < 2 {
        usage();
        process::exit(1);
    } else {
        if matches!(args[1].as_str(), "--help" | "-h" | "help") && args.len() == 2 {
            usage();
            return;
        }
        if let Err(error) = validate_cli_args(&args[1..]) {
            eprintln!("ERROR: {error}");
            process::exit(1);
        }
        let result = match args[1].as_str() {
            "commit" => {
                let delete_old = args.iter().any(|a| a == "-d");
                let verbose = args.iter().any(|a| a == "-v");
                commit::cmd_commit(delete_old, verbose)
            }
            "snapshot" => {
                let name = args.get(2).map(|s| s.as_str()).unwrap_or("");
                if name.is_empty() {
                    Err("usage: rust-init snapshot <name>".into())
                } else {
                    commit::cmd_snapshot(name)
                }
            }
            "rollback" => {
                let name = args.get(2).map(|s| s.as_str());
                commit::cmd_rollback(name)
            }
            "diff" => commit::cmd_diff(),
            "cond" => cmd_cond(&args[2..]),
            "start" => cmd_svc_control("start", args.get(2)),
            "stop" => cmd_svc_control("stop", args.get(2)),
            "restart" => cmd_svc_control("restart", args.get(2)),
            "enable" => cmd_enable_disable(true, args.get(2)),
            "disable" => cmd_enable_disable(false, args.get(2)),
            "services" => cmd_services(),
            "reload" => cmd_reload(),
            "ps" => cmd_ps(),
            "top" => cmd_top(),
            "setup" => setup::cmd_setup(&args[2..]),
            "install-disk" => disk::cmd_install_disk(&args[2..]),
            "status" => cmd_status(),
            "shutdown" | "poweroff" => shutdown::do_shutdown(false),
            "reboot" => if args.get(2).map(String::as_str)==Some("--tryboot") { shutdown::request_tryboot() } else { shutdown::do_shutdown(true) },
            _ => {
                usage();
                process::exit(1);
            }
        };

        if let Err(e) = result {
            eprintln!("ERROR: {e}");
            process::exit(1);
        }
    }
}

/// Validate the complete command before any disk, service or shutdown action.
/// In particular, a misspelled flag must never silently trigger an operation.
fn validate_cli_args(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let named = |name: &str| !name.is_empty() && !name.starts_with('-');
    let valid = match args.as_slice() {
        ["commit", flags @ ..] => flags.iter().all(|flag| matches!(*flag, "-d" | "-v")),
        ["snapshot" | "start" | "stop" | "restart" | "enable" | "disable", name] => named(name),
        ["rollback"] => true,
        ["rollback", name] => named(name),
        ["reboot", "--tryboot"] => true,
        ["diff" | "services" | "reload" | "ps" | "top" | "status" | "shutdown" | "poweroff" | "reboot"] => true,
        ["setup"] => true,
        ["setup", "-f", file] => named(file),
        ["install-disk", device] | ["install-disk", device, "--data"] => named(device),
        ["cond"] | ["cond", "status"] => true,
        ["cond", "set" | "clear", name] => named(name),
        _ => false,
    };
    if valid { Ok(()) } else { Err("invalid command, option, or argument count; run rust-init --help".into()) }
}

fn usage() {
    eprintln!("rust-init — minimal init system");
    eprintln!();
    eprintln!("As PID 1: automatically runs init sequence");
    eprintln!();
    eprintln!("As CLI tool:");
    eprintln!("  rust-init setup [-f file]     First-boot configuration wizard");
    eprintln!("  rust-init install-disk <dev> [--data]  Install to disk (sys/data mode)");
    eprintln!("  rust-init commit [-d] [-v]   Save overlay state to boot media");
    eprintln!("  rust-init snapshot <name>     Create named snapshot");
    eprintln!("  rust-init rollback [<name>]   Restore snapshot or wipe overlay");
    eprintln!("  rust-init diff                Show changed files in overlay");
    eprintln!("  rust-init start <name>        Start a service");
    eprintln!("  rust-init stop <name>         Stop a service");
    eprintln!("  rust-init restart <name>      Restart a service (stop + start)");
    eprintln!("  rust-init enable <name>       Enable a package/admin service");
    eprintln!("  rust-init disable <name>      Disable a package/admin service");
    eprintln!("  rust-init services            List package/admin services and enablement");
    eprintln!("  rust-init reload              Reload configuration (apply changes)");
    eprintln!("  rust-init ps                  List services with PID and state");
    eprintln!("  rust-init top                 Show services with cgroup resource usage");
    eprintln!("  rust-init cond set <name>     Assert a user-defined condition");
    eprintln!("  rust-init cond clear <name>   Deassert a user-defined condition");
    eprintln!("  rust-init cond status         Show all user-defined conditions");
    eprintln!("  rust-init status              Show boot mode, uptime, services");
    eprintln!("  rust-init shutdown            Graceful shutdown");
    eprintln!("  rust-init reboot [--tryboot]  Graceful reboot; Pi one-shot trial boot");
}

/// The main init sequence — only runs as PID 1
fn run_init() -> ! {
    syscall::set_umask(0o022);
    logging::init();
    logging::log("rust-init starting as PID 1");

    // Phase 1: Mount /proc and all essential virtual filesystems (/sys, /dev, /dev/pts,
    // /dev/shm, /tmp, /run, /sys/fs/cgroup) via mount(2) BEFORE spawning any shell or service.
    mount::mount_proc_early();
    if let Err(e) = mount::mount_virtual_fs() {
        logging::log(&format!("WARNING: mount_virtual_fs: {e}"));
    }
    // Re-probe /dev/kmsg now that devtmpfs is mounted so early boot logs reach kmsg.
    logging::init();
    syscall::ensure_stdio_fds();

    // [R4-19, H4] Create RAM runtime state directories under /run/rust-init/ (0755 root-owned
    // so non-root can read `status` and access its own `notify/<svc>`, while trigger/control
    // writes remain root-only).
    {
        let _ = linux::fs::create_dir_all("/run/rust-init");
        let _ = linux::fs::create_dir_all("/run/rust-init/log");
        #[cfg(unix)]
        {
            let _ = linux::fs::set_permissions("/run/rust-init", linux::fs::Permissions::from_mode(0o755));
            let _ = linux::fs::set_permissions("/run/rust-init/log", linux::fs::Permissions::from_mode(0o755));
        }
    }

    // Install PID 1 signal handlers + self-pipe early so SIGCHLD reaping and
    // SIGINT/SIGTERM shutdown work even during rescue mode and early boot.
    signal::setup_signal_handlers();

    // [D6] Enable verbose logging if requested via cmdline
    if boot::is_verbose() {
        logging::reconfigure("stderr", "/var/log");
        logging::log("Verbose mode enabled (noquiet/debug_init)");
    }

    // [D6] Phase 1b: Check for rescue/single-user mode (now with /proc, /sys, /dev, /dev/pts, /tmp, /run mounted!)
    boot::check_rescue_mode();

    // Phase 2: Detect boot mode (needs /proc)
    let boot_mode = boot::detect_boot_mode();
    logging::log(&format!("Boot mode: {:?}", boot_mode));

    // Phase 3b: Load early boot modules from cmdline (modules=loop,squashfs,vfat,...)
    // Must happen BEFORE mounting boot media — we need filesystem/storage drivers first
    modules::load_cmdline_modules();

    // Phase 3c: Setup condition trigger directory
    condition::setup();

    // [E1+E2+E3] Phase 3d: Set up EROFS/SquashFS overlay if needed
    if boot_mode == boot::BootMode::Erofs {
        if let Err(e) = boot::setup_erofs_overlay() {
            logging::log(&format!("Cannot start services without the requested overlay root: {e}"));
            shutdown::perform_pid1_shutdown(false);
        }
    }

    // Phase 4: Restore overlay state (diskless/erofs modes)
    // For diskless: mounts boot media, finds apkovl, extracts it, mounts modloop
    // For erofs: restores saved state tarball into overlay upper
    match boot_mode {
        boot::BootMode::Diskless => {
            if let Err(e) = boot::restore_overlay(&boot_mode) {
                logging::log(&format!("WARNING: restore_overlay: {e}"));
            }
            // [D4] Mount modloop after boot media is mounted and apkovl is restored
            boot::mount_modloop();
        }
        boot::BootMode::Erofs => {
            if let Err(e) = boot::restore_overlay(&boot_mode) {
                logging::log(&format!("WARNING: restore_overlay: {e}"));
            }
        }
        boot::BootMode::System => {}
    }

    // Phase 5: Load config
    let mut cfg = match config::load_runtime_config("/etc/init.toml") {
        Ok(c) => c,
        Err(e) => {
            logging::log(&format!("WARNING: config load failed: {e}, using defaults"));
            config::Config::default()
        }
    };

    // [D5] Inject default services if config has none (fresh boot without apkovl)
    boot::inject_default_services(&mut cfg);
    config::promote_logger_runlevels(&mut cfg.services);

    // [R5-03] Reconfigure logging from config
    logging::reconfigure(&cfg.log_target, &cfg.log_directory);

    // Phase 6: System setup (hostname, sysctl, clock)
    if let Err(e) = boot::system_setup(&cfg) {
        logging::log(&format!("WARNING: system_setup: {e}"));
    }

    // Phase 7: Load kernel modules (from config + /etc/modules + cmdline modules=)
    modules::load_modules(&cfg.modules);

    // Phase 8: Mount fstab entries (sys mode only)
    if boot_mode == boot::BootMode::System {
        if let Err(e) = mount::mount_fstab() {
            logging::log(&format!("WARNING: mount_fstab: {e}"));
        }
    }

    // Phase 7b: Create system users (sysusers.d)
    sysusers::process_sysusers();

    // Phase 7c: Create temporary files (tmpfiles.d)
    tmpfiles::process_tmpfiles();

    // Phase 7d: Setup watchdog
    watchdog::init_watchdog_dir();
    watchdog::setup_hardware_watchdog();

    // Phase 8: Schedule all services into the asynchronous DAG and immediately enter
    // the single-threaded poll(2) supervision loop so ctl.sock, readiness notifications,
    // socket activation, and signal reaping are live from millisecond 0.
    let mut sup = supervisor::Supervisor::new();
    sup.bind_control_socket();
    sup.set_auto_reload(cfg.auto_reload);
    sup.schedule_boot(&cfg.services, cfg.parallel);

    // Register timers from config
    for timer in cfg.timers {
        sup.add_timer(timer);
    }

    logging::log(&format!(
        "  Startup mode: {} (event-driven DAG)",
        if cfg.parallel { "async parallel" } else { "async sequential" }
    ));
    sup.write_status();

    // Phase 9: Event-driven supervision loop (never returns; calls reboot(2) on shutdown)
    sup.supervision_loop();
}

/// Validate a service name for use in trigger file paths
fn validate_svc_name(name: &str) -> Result<(), String> {
    if !config::is_valid_service_name(name) {
        return Err(format!("invalid service name: {name}"));
    }
    Ok(())
}

fn cmd_svc_control(action: &str, name: Option<&String>) -> Result<(), String> {
    let name = name.ok_or(format!("usage: rust-init {action} <name>"))?;
    validate_svc_name(name)?;

    match signal::send_control_request(&format!("{action} {name}")) {
        Ok(msg) => {
            if msg.is_empty() {
                println!("{action} requested for '{name}'");
            } else {
                println!("{msg}");
            }
            return Ok(());
        }
        Err(signal::ControlError::Rejected(msg)) => return Err(msg),
        Err(signal::ControlError::Unavailable(_)) => {}
    }

    match action {
        "stop" => {
            let _ = linux::fs::create_dir_all("/run/rust-init/svc-stop");
            linux::fs::write(format!("/run/rust-init/svc-stop/{name}"), "")
                .map_err(|e| format!("stop: {e}"))?;
            println!("Stop requested for '{name}'");
        }
        "start" => {
            let _ = linux::fs::create_dir_all("/run/rust-init/svc-start");
            linux::fs::write(format!("/run/rust-init/svc-start/{name}"), "")
                .map_err(|e| format!("start: {e}"))?;
            println!("Start requested for '{name}'");
        }
        "restart" => {
            let _ = linux::fs::create_dir_all("/run/rust-init/svc-restart");
            linux::fs::write(format!("/run/rust-init/svc-restart/{name}"), "")
                .map_err(|e| format!("restart: {e}"))?;
            println!("Restart requested for '{name}'");
        }
        _ => return Err(format!("unknown action: {action}")),
    }
    Ok(())
}

fn cmd_reload() -> Result<(), String> {
    match signal::send_control_request("reload") {
        Ok(msg) => {
            if msg.is_empty() {
                println!("Reload requested");
            } else {
                println!("{msg}");
            }
            Ok(())
        }
        Err(signal::ControlError::Rejected(msg)) => Err(msg),
        Err(signal::ControlError::Unavailable(_)) => {
            request_reload_at(Path::new(RELOAD_TRIGGER))?;
            println!("Reload requested");
            Ok(())
        }
    }
}

fn request_reload_at(trigger: &Path) -> Result<(), String> {
    if let Some(parent) = trigger.parent() {
        linux::fs::create_dir_all(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    linux::fs::write(trigger, "").map_err(|e| format!("reload: {e}"))
}

#[derive(Default)]
struct UnitInfo {
    service: Option<&'static str>,
    timer: Option<&'static str>,
    down: bool,
}

fn cmd_enable_disable(enable: bool, name: Option<&String>) -> Result<(), String> {
    let name = name.ok_or_else(|| {
        if enable {
            "usage: rust-init enable <name>".to_string()
        } else {
            "usage: rust-init disable <name>".to_string()
        }
    })?;
    validate_svc_name(name)?;
    let changed = set_unit_enabled_from(
        enable,
        name,
        Path::new(PACKAGE_SERVICE_DIR),
        Path::new(OVERRIDE_SERVICE_DIR),
        Path::new(ENABLED_DIR),
    )?;
    match signal::send_control_request("reload") {
        Ok(_) => {}
        Err(signal::ControlError::Rejected(msg)) => return Err(msg),
        Err(signal::ControlError::Unavailable(_)) => {
            request_reload_at(Path::new(RELOAD_TRIGGER))?;
        }
    }
    let state = if enable { "enabled" } else { "disabled" };
    if changed {
        println!(
            "{} '{}' (reload requested)",
            if enable { "Enabled" } else { "Disabled" },
            name
        );
    } else {
        println!("Already {state} '{name}' (reload requested)");
    }
    Ok(())
}

fn set_unit_enabled_from(
    enable: bool,
    name: &str,
    package_dir: &Path,
    override_dir: &Path,
    enabled_dir: &Path,
) -> Result<bool, String> {
    let inventory = collect_unit_inventory(package_dir, override_dir)?;
    if inventory.binary_search_by(|(k, _)| k.as_str().cmp(name)).is_err() {
        return Err(format!("unknown package/admin unit: {name}"));
    }

    linux::fs::create_dir_all(enabled_dir)
        .map_err(|e| format!("create {}: {e}", enabled_dir.display()))?;
    let marker = enabled_dir.join(name);
    if enable {
        if marker.exists() {
            return Ok(false);
        }
        linux::fs::write(&marker, "").map_err(|e| format!("enable {name}: {e}"))?;
        Ok(true)
    } else if marker.exists() {
        linux::fs::remove_file(&marker).map_err(|e| format!("disable {name}: {e}"))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn unit_entry(units: &mut Vec<(String, UnitInfo)>, name: String) -> &mut UnitInfo {
    match units.binary_search_by(|(k, _)| k.cmp(&name)) {
        Ok(i) => &mut units[i].1,
        Err(i) => {
            units.insert(i, (name, UnitInfo::default()));
            &mut units[i].1
        }
    }
}

fn cmd_services() -> Result<(), String> {
    let mut inventory = collect_unit_inventory(
        Path::new(PACKAGE_SERVICE_DIR),
        Path::new(OVERRIDE_SERVICE_DIR),
    )?;
    for svc in config::collect_script_dir_services(Path::new(config::SV_SERVICE_DIR))? {
        let info = unit_entry(&mut inventory, svc.name);
        if info.service.is_none() {
            info.service = Some("sv");
            info.down = svc.disabled_by_default;
        }
    }
    let enabled = config::load_enabled_markers(Path::new(ENABLED_DIR));

    println!("{:<24} {:<8} {:<10} {}", "NAME", "KIND", "SOURCE", "ENABLED");
    println!("{}", "=".repeat(56));
    for (name, info) in inventory {
        let state = if enabled.binary_search(&name).is_ok() { "yes" } else { "no" };
        for (kind, source) in [("service", info.service), ("timer", info.timer)] {
            let Some(source) = source else { continue };
            let status = match source {
                "sv" if info.down => "down",
                "sv" => "yes",
                _ => state,
            };
            println!("{name:<24} {kind:<8} {source:<10} {status}");
        }
    }
    Ok(())
}

fn collect_unit_inventory(package: &Path, overrides: &Path) -> Result<Vec<(String, UnitInfo)>, String> {
    let mut units = Vec::new();
    config::visit_units(package, overrides, &mut |source, cfg| {
        for svc in cfg.services {
            unit_entry(&mut units, svc.name).service = Some(source);
        }
        for timer in cfg.timers {
            unit_entry(&mut units, timer.name).timer = Some(source);
        }
    })?;
    Ok(units)
}

fn fetch_live_status() -> Result<String, String> {
    match signal::send_control_request("ps") {
        Ok(table) => Ok(table),
        Err(_) => linux::fs::read_to_string("/run/rust-init/status")
            .map_err(|_| "rust-init not running or no status available".into()),
    }
}

fn cmd_ps() -> Result<(), String> {
    let status = fetch_live_status()?;

    // Header
    println!("{:<20} {:<10} {:<8} {:<10} {}", "NAME", "STATE", "PID", "RUNLEVEL", "RESTARTS");
    println!("{}", "=".repeat(60));

    for line in status.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 5 {
            println!("{:<20} {:<10} {:<8} {:<10} {}",
                fields[0], fields[1], fields[2], fields[3], fields[4]);
        }
    }
    Ok(())
}

fn cmd_top() -> Result<(), String> {
    let status = fetch_live_status()?;

    println!("{:<20} {:<10} {:<8} {:>10} {:>10} {:>10}",
        "NAME", "STATE", "PID", "MEM", "MEM_LIMIT", "CPU_us");
    println!("{}", "=".repeat(78));

    for line in status.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 2 {
            continue;
        }
        let name = fields[0];

        // [R6-15] Validate name from status file before building cgroup path
        if !config::is_valid_service_name(name) {
            continue;
        }

        // Read cgroup stats
        let cg_base = format!("/sys/fs/cgroup/rust-init/{name}");
        let mem_current = linux::fs::read_to_string(format!("{cg_base}/memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let mem_max = linux::fs::read_to_string(format!("{cg_base}/memory.max"))
            .ok()
            .map(|s| s.trim().to_string());
        let cpu_usage = linux::fs::read_to_string(format!("{cg_base}/cpu.stat"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("usage_usec"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|v| v.parse::<u64>().ok())
            });

        let mem_str = mem_current.map(format_bytes).unwrap_or_else(|| "-".into());
        let limit_str = mem_max
            .as_deref()
            .filter(|s| *s != "max")
            .and_then(|s| s.parse::<u64>().ok())
            .map(format_bytes)
            .unwrap_or_else(|| "-".into());
        let cpu_str = cpu_usage.map(|u| format!("{u}")).unwrap_or_else(|| "-".into());

        let state = if fields.len() >= 2 { fields[1] } else { "?" };
        let pid = if fields.len() >= 3 { fields[2] } else { "-" };

        println!("{:<20} {:<10} {:<8} {:>10} {:>10} {:>10}",
            name, state, pid, mem_str, limit_str, cpu_str);
    }
    Ok(())
}

/// Format bytes into human-readable form
fn format_bytes(bytes: u64) -> String {
    const K: u64 = 1024;
    const M: u64 = K * 1024;
    const G: u64 = M * 1024;
    if bytes >= G {
        let tenths = ((bytes as u128 * 10 + G as u128 / 2) / G as u128) as u64;
        format!("{}.{}G", tenths / 10, tenths % 10)
    } else if bytes >= M {
        let tenths = (bytes * 10 + M / 2) / M;
        format!("{}.{}M", tenths / 10, tenths % 10)
    } else if bytes >= K {
        format!("{}K", (bytes + K / 2) / K)
    } else {
        format!("{bytes}B")
    }
}

fn cmd_cond(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    let cond_dir = "/run/rust-init/cond";

    match sub {
        "set" => {
            let name = args.get(1).ok_or("usage: rust-init cond set <name>")?;
            if !config::is_valid_service_name(name) {
                return Err(format!("invalid condition name: {name}"));
            }
            let _ = linux::fs::create_dir_all(cond_dir);
            linux::fs::write(format!("{cond_dir}/{name}"), "")
                .map_err(|e| format!("cond set: {e}"))?;
            println!("+usr/{name}");
            Ok(())
        }
        "clear" => {
            let name = args.get(1).ok_or("usage: rust-init cond clear <name>")?;
            if !config::is_valid_service_name(name) {
                return Err(format!("invalid condition name: {name}"));
            }
            let path = format!("{cond_dir}/{name}");
            if linux::fs::Path::new(&path).exists() {
                linux::fs::remove_file(&path).map_err(|e| format!("cond clear: {e}"))?;
            }
            println!("-usr/{name}");
            Ok(())
        }
        "status" => {
            let entries = linux::fs::read_dir(cond_dir);
            match entries {
                Ok(dir) => {
                    let mut any = false;
                    for entry in dir.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            println!("+usr/{name}");
                            any = true;
                        }
                    }
                    if !any {
                        println!("(no user conditions set)");
                    }
                }
                Err(_) => println!("(no user conditions set)"),
            }
            Ok(())
        }
        _ => Err(format!("unknown cond command: {sub}\nusage: rust-init cond [set|clear|status] [name]")),
    }
}

fn cmd_status() -> Result<(), String> {
    let mode = boot::detect_boot_mode();
    let uptime = linux::fs::read_to_string("/proc/uptime")
        .unwrap_or_default();
    let secs: u64 = uptime
        .split_whitespace()
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;

    let hostname = linux::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "unknown".into())
        .trim().to_string();

    println!("OS — rust-init");
    println!("  Hostname:  {hostname}");
    println!("  Boot mode: {:?}", mode);
    println!("  Uptime:    {}h {}m", hours, mins);

    // Show overlay info
    if let Ok(mounts) = linux::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            if line.contains("overlay") {
                println!("  Overlay:   {}", line.split_whitespace().nth(1).unwrap_or("?"));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::{
        config::load_enabled_markers, collect_unit_inventory, request_reload_at,
        set_unit_enabled_from,
    };
    use crate::prelude::*;
    use linux::fs::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn version_dispatch_returns() {
        super::run(vec![String::from("rust-init"),String::from("--version")]);
    }

    #[test]
    fn cli_rejects_ignored_options_before_dispatch() {
        for args in [vec!["commit", "--typo"], vec!["setup", "-f"],
            vec!["setup", "--typo"], vec!["reboot", "--help"],
            vec!["shutdown", "extra"], vec!["install-disk", "/dev/example", "--typo"],
            vec!["start", "service", "extra"], vec!["services", "--typo"],
            vec!["rollback", "--typo"], vec!["cond", "set", "ready", "extra"]] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(super::validate_cli_args(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn cli_accepts_documented_forms() {
        for args in [vec!["commit", "-d", "-v"], vec!["setup", "-f", "answers"],
            vec!["install-disk", "/dev/example", "--data"], vec!["reboot"], vec!["reboot", "--tryboot"],
            vec!["start", "service"], vec!["enable", "service"], vec!["disable", "service"],
            vec!["rollback"], vec!["rollback", "saved"], vec!["reload"],
            vec!["cond"], vec!["cond", "set", "ready"], vec!["services"]] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert!(super::validate_cli_args(&args).is_ok(), "{args:?}");
        }
    }

    pub(crate) fn temp_root(name: &str) -> PathBuf {
        let base = linux::fs::Path::new(std::env::temp_dir().as_os_str().as_encoded_bytes()).to_path_buf();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = base.join(format!("rust-init-main-{name}-{}-{}", std::process::id(), nanos));
        linux::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn inventory_prefers_override_units() {
        let root = temp_root("inventory");
        let pkg = root.join("pkg");
        let etc = root.join("etc");
        linux::fs::create_dir_all(&pkg).unwrap();
        linux::fs::create_dir_all(&etc).unwrap();

        linux::fs::write(pkg.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "boot"
exec = "/usr/bin/demo-default"
[[timer]]
name = "demo"
exec = "/usr/bin/demo-timer"
interval = "1h"
"#).unwrap();
        linux::fs::write(etc.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "boot"
exec = "/usr/bin/demo-override"
"#).unwrap();

        let units = collect_unit_inventory(&pkg, &etc).unwrap();
        assert_eq!(units.iter().find(|(n, _)| n == "demo").unwrap().1.service, Some("override"));
        assert_eq!(units.iter().find(|(n, _)| n == "demo").unwrap().1.timer, Some("package"));
        linux::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn collect_enabled_reads_marker_names() {
        let root = temp_root("enabled");
        linux::fs::write(root.join("dbus"), "").unwrap();
        linux::fs::write(root.join("seatd"), "").unwrap();

        let enabled = load_enabled_markers(&root);
        assert_eq!(enabled, vec!["dbus".to_string(), "seatd".to_string()]);
    }

    #[test]
    fn enablement_changes_are_reloadable_without_reboot() {
        let root = temp_root("enable-reload");
        let package = root.join("package");
        let overrides = root.join("overrides");
        let enabled = root.join("enabled");
        let trigger = root.join("run/reload");
        linux::fs::create_dir_all(&package).unwrap();
        linux::fs::create_dir_all(&overrides).unwrap();
        linux::fs::write(package.join("demo.toml"), r#"
[[service]]
name = "demo"
runlevel = "default"
exec = "/usr/bin/demo"
"#).unwrap();

        assert!(
            set_unit_enabled_from(true, "demo", &package, &overrides, &enabled).unwrap()
        );
        request_reload_at(&trigger).unwrap();
        assert!(enabled.join("demo").is_file());
        assert!(trigger.is_file());

        linux::fs::remove_file(&trigger).unwrap();
        assert!(
            set_unit_enabled_from(false, "demo", &package, &overrides, &enabled).unwrap()
        );
        request_reload_at(&trigger).unwrap();
        assert!(!enabled.join("demo").exists());
        assert!(trigger.is_file());
    }
}
