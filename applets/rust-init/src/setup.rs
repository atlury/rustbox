/// First-boot system configuration — equivalent of Alpine's setup-alpine.
///
/// Provides interactive and non-interactive (answer file) configuration:
///   rust-init setup               — interactive first-boot wizard
///   rust-init setup -f answer.sh  — unattended from answer file
///
/// Configures: hostname, timezone, root password, networking, SSH, LBU media, apk cache.

use std::io::{self, BufRead, Write};

/// Run the interactive setup wizard
pub fn cmd_setup(args: &[String]) -> Result<(), String> {
    // Check for answer file mode
    let answer_file = args.iter()
        .position(|a| a == "-f")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str());

    if let Some(path) = answer_file {
        return run_answer_file(path);
    }

    println!("rust-init setup — first-boot configuration");
    println!("============================================");
    println!();

    setup_hostname()?;
    setup_timezone()?;
    setup_root_password()?;
    setup_networking()?;
    setup_sshd()?;
    setup_lbu()?;
    setup_apkcache()?;
    write_init_toml()?;

    println!();
    println!("Setup complete. Run 'rust-init commit' to save configuration.");

    Ok(())
}

/// Read a line from stdin with a default value
fn ask(prompt: &str, default: &str) -> String {
    if default.is_empty() {
        print!("{}: ", prompt);
    } else {
        print!("{} [{}]: ", prompt, default);
    }
    let _ = io::stdout().flush();

    let mut input = String::new();
    if io::stdin().lock().read_line(&mut input).is_ok() {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            default.to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        default.to_string()
    }
}

fn ask_yesno(prompt: &str, default_yes: bool) -> bool {
    let suffix = if default_yes { "[Y/n]" } else { "[y/N]" };
    let answer = ask(&format!("{} {}", prompt, suffix), "");
    match answer.to_lowercase().as_str() {
        "y" | "yes" => true,
        "n" | "no" => false,
        "" => default_yes,
        _ => default_yes,
    }
}

// ─── Individual setup steps ───────────────────────────────────────────────

fn setup_hostname() -> Result<(), String> {
    let current = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "localhost".into())
        .trim().to_string();

    let hostname = ask("Hostname", &current);

    // Validate
    if !hostname.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return Err(format!("invalid hostname: {hostname}"));
    }

    std::fs::write("/etc/hostname", format!("{hostname}\n"))
        .map_err(|e| format!("write /etc/hostname: {e}"))?;

    // Update /etc/hosts
    let hosts = format!("127.0.0.1\tlocalhost\n::1\t\tlocalhost\n127.0.1.1\t{hostname}\n");
    std::fs::write("/etc/hosts", hosts)
        .map_err(|e| format!("write /etc/hosts: {e}"))?;

    println!("  Hostname set to: {hostname}");
    Ok(())
}

fn setup_timezone() -> Result<(), String> {
    let current = std::fs::read_to_string("/etc/timezone")
        .unwrap_or_else(|_| "UTC".into())
        .trim().to_string();

    let tz = ask("Timezone", &current);

    // Reject path traversal
    if tz.contains("..") || tz.contains('\0') || tz.starts_with('/') {
        return Err(format!("invalid timezone: {tz}"));
    }

    // Check if timezone data exists
    let tz_file = format!("/usr/share/zoneinfo/{tz}");
    if std::path::Path::new(&tz_file).exists() {
        let _ = std::fs::remove_file("/etc/localtime");
        std::os::unix::fs::symlink(&tz_file, "/etc/localtime")
            .map_err(|e| format!("symlink localtime: {e}"))?;
    }

    std::fs::write("/etc/timezone", format!("{tz}\n"))
        .map_err(|e| format!("write /etc/timezone: {e}"))?;

    println!("  Timezone set to: {tz}");
    Ok(())
}

fn setup_root_password() -> Result<(), String> {
    println!("Set root password (or press Enter to skip):");

    // Use passwd command if available
    if std::path::Path::new("/usr/bin/passwd").exists()
        || std::path::Path::new("/bin/passwd").exists()
    {
        let status = std::process::Command::new("passwd")
            .arg("root")
            .status();
        match status {
            Ok(s) if s.success() => println!("  Root password set."),
            _ => println!("  Password unchanged."),
        }
    } else {
        println!("  No passwd utility found. Skipping.");
    }

    Ok(())
}

fn setup_networking() -> Result<(), String> {
    println!();
    let iface = ask("Network interface", "eth0");

    let use_dhcp = ask_yesno("Use DHCP?", true);

    let _ = std::fs::create_dir_all("/etc/network");

    if use_dhcp {
        let config = format!(
            "auto lo\niface lo inet loopback\n\nauto {iface}\niface {iface} inet dhcp\n"
        );
        std::fs::write("/etc/network/interfaces", config)
            .map_err(|e| format!("write interfaces: {e}"))?;
        println!("  {iface}: DHCP");
    } else {
        let addr = ask("IP address (CIDR)", "192.168.1.100/24");
        let gateway = ask("Gateway", "192.168.1.1");
        let dns = ask("DNS server", "1.1.1.1");

        let config = format!(
            "auto lo\niface lo inet loopback\n\nauto {iface}\niface {iface} inet static\n    address {addr}\n    gateway {gateway}\n"
        );
        std::fs::write("/etc/network/interfaces", config)
            .map_err(|e| format!("write interfaces: {e}"))?;

        std::fs::write("/etc/resolv.conf", format!("nameserver {dns}\n"))
            .map_err(|e| format!("write resolv.conf: {e}"))?;

        println!("  {iface}: {addr} gw {gateway} dns {dns}");
    }

    Ok(())
}

fn setup_sshd() -> Result<(), String> {
    println!();
    if !ask_yesno("Enable SSH server?", true) {
        return Ok(());
    }

    // Check for sshd
    let sshd_exists = std::path::Path::new("/usr/sbin/sshd").exists()
        || std::path::Path::new("/usr/bin/dropbear").exists();

    if !sshd_exists {
        println!("  No SSH server installed. Install openssh or dropbear first.");
        return Ok(());
    }

    // Generate host keys if they don't exist
    if !std::path::Path::new("/etc/ssh/ssh_host_ed25519_key").exists() {
        println!("  Generating SSH host keys...");
        let _ = std::fs::create_dir_all("/etc/ssh");
        let _ = std::process::Command::new("ssh-keygen")
            .args(["-A"])
            .status();
    }

    // Ask about authorized keys
    println!("  Paste an SSH public key for root (or press Enter to skip):");
    print!("  > ");
    let _ = io::stdout().flush();

    let mut key = String::new();
    if io::stdin().lock().read_line(&mut key).is_ok() {
        let key = key.trim();
        if !key.is_empty() && (key.starts_with("ssh-") || key.starts_with("ecdsa-")) {
            let _ = std::fs::create_dir_all("/root/.ssh");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions("/root/.ssh", std::fs::Permissions::from_mode(0o700));
            }
            let _ = std::fs::OpenOptions::new()
                .create(true).append(true)
                .open("/root/.ssh/authorized_keys")
                .and_then(|mut f| writeln!(f, "{key}"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions("/root/.ssh/authorized_keys",
                    std::fs::Permissions::from_mode(0o600));
            }
            println!("  SSH key added.");
        }
    }

    println!("  SSH enabled.");
    Ok(())
}

fn setup_lbu() -> Result<(), String> {
    println!();
    println!("LBU media for persisting configuration (diskless mode):");

    // List available media
    let mut media: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/media") {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                media.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }

    if media.is_empty() {
        println!("  No media mounted under /media/. Skipping LBU setup.");
        return Ok(());
    }

    println!("  Available: {}", media.join(", "));
    let choice = ask("LBU media", media.first().map(|s| s.as_str()).unwrap_or("none"));

    if choice == "none" {
        return Ok(());
    }

    // Write to commit config section
    let media_path = format!("/media/{choice}");
    if std::path::Path::new(&media_path).is_dir() {
        println!("  LBU media: {media_path}");
        // This will be picked up by init.toml [commit] media setting
        update_init_toml_field("commit", "media", &media_path)?;
    }

    Ok(())
}

fn setup_apkcache() -> Result<(), String> {
    println!();

    // Find LBU media from init.toml or default
    let media = find_commit_media();
    if media.is_empty() {
        println!("  No LBU media configured. Skipping APK cache.");
        return Ok(());
    }

    let cache_dir = format!("{media}/cache");
    if ask_yesno(&format!("Set up APK cache at {cache_dir}?"), true) {
        let _ = std::fs::create_dir_all(&cache_dir);
        let _ = std::fs::create_dir_all("/etc/apk");
        // Remove existing symlink
        let _ = std::fs::remove_file("/etc/apk/cache");
        std::os::unix::fs::symlink(&cache_dir, "/etc/apk/cache")
            .map_err(|e| format!("symlink cache: {e}"))?;
        println!("  APK cache: /etc/apk/cache → {cache_dir}");
    }

    Ok(())
}

fn find_commit_media() -> String {
    // Try to read from init.toml
    if let Ok(cfg) = crate::config::load_config("/etc/init.toml") {
        if !cfg.commit_media.is_empty() {
            return cfg.commit_media;
        }
    }
    // Scan /media
    if let Ok(entries) = std::fs::read_dir("/media") {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                return entry.path().to_string_lossy().to_string();
            }
        }
    }
    String::new()
}

fn write_init_toml() -> Result<(), String> {
    // Only write if it doesn't exist yet
    if std::path::Path::new("/etc/init.toml").exists() {
        return Ok(());
    }

    let hostname = std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "localhost".into())
        .trim().to_string();

    let content = default_init_toml_template(&hostname);

    let _ = std::fs::create_dir_all("/etc");
    std::fs::write("/etc/init.toml", content)
        .map_err(|e| format!("write /etc/init.toml: {e}"))?;

    println!("  Generated /etc/init.toml");
    Ok(())
}

fn default_init_toml_template(hostname: &str) -> String {
    include_str!("../etc/init.toml")
        .replace("hostname = \"localhost\"", &format!("hostname = \"{hostname}\""))
}

/// Update a single field in /etc/init.toml
fn update_init_toml_field(section: &str, key: &str, value: &str) -> Result<(), String> {
    let path = "/etc/init.toml";
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();

    let mut in_section = false;
    let mut found = false;

    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let s = trimmed.trim_matches(|c| c == '[' || c == ']');
            in_section = s == section;
        }
        if in_section && trimmed.starts_with(key) && trimmed.contains('=') {
            *line = format!("{key} = \"{value}\"");
            found = true;
            break;
        }
    }

    if !found {
        // Append to section or end of file
        lines.push(format!("\n[{section}]"));
        lines.push(format!("{key} = \"{value}\""));
    }

    std::fs::write(path, lines.join("\n") + "\n")
        .map_err(|e| format!("write {path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::default_init_toml_template;

    #[test]
    fn default_template_uses_repo_init_toml_and_substitutes_hostname() {
        let rendered = default_init_toml_template("agentos");
        assert!(rendered.contains("hostname = \"agentos\""));
        assert!(rendered.contains("boot_mode = \"auto\""));
        assert!(rendered.contains("[commit]"));
    }
}

// ─── Answer file support ──────────────────────────────────────────────────

/// Run setup from an answer file (unattended mode).
/// The answer file is a simple KEY=VALUE format:
///   HOSTNAME=myhost
///   TIMEZONE=UTC
///   IFACE=eth0
///   DHCP=yes
///   IPADDR=192.168.1.100/24
///   GATEWAY=192.168.1.1
///   DNS=1.1.1.1
///   SSHD=yes
///   SSHKEY=ssh-ed25519 AAAA...
///   LBU_MEDIA=/media/mmcblk0p1
fn run_answer_file(path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read answer file {path}: {e}"))?;

    let mut vars: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        if let Some((k, v)) = line.split_once('=') {
            vars.insert(k.trim().to_uppercase(), v.trim().trim_matches('"').to_string());
        }
    }

    let get = |key: &str, default: &str| -> String {
        vars.get(key).cloned().unwrap_or_else(|| default.to_string())
    };

    println!("rust-init setup — unattended mode from {path}");

    // Hostname — validate same as interactive mode
    let hostname = get("HOSTNAME", "localhost");
    if !hostname.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return Err(format!("invalid hostname in answer file: {hostname}"));
    }
    std::fs::write("/etc/hostname", format!("{hostname}\n")).ok();
    let hosts = format!("127.0.0.1\tlocalhost\n::1\t\tlocalhost\n127.0.1.1\t{hostname}\n");
    std::fs::write("/etc/hosts", hosts).ok();
    println!("  Hostname: {hostname}");

    // Timezone — reject path traversal
    let tz = get("TIMEZONE", "UTC");
    if tz.contains("..") || tz.contains('\0') || tz.starts_with('/') {
        return Err(format!("invalid timezone in answer file: {tz}"));
    }
    let tz_file = format!("/usr/share/zoneinfo/{tz}");
    if std::path::Path::new(&tz_file).exists() {
        let _ = std::fs::remove_file("/etc/localtime");
        let _ = std::os::unix::fs::symlink(&tz_file, "/etc/localtime");
    }
    std::fs::write("/etc/timezone", format!("{tz}\n")).ok();
    println!("  Timezone: {tz}");

    // Networking — validate fields
    let iface = get("IFACE", "eth0");
    if !iface.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(format!("invalid interface name in answer file: {iface}"));
    }
    let _ = std::fs::create_dir_all("/etc/network");
    if get("DHCP", "yes") == "yes" {
        let config = format!("auto lo\niface lo inet loopback\n\nauto {iface}\niface {iface} inet dhcp\n");
        std::fs::write("/etc/network/interfaces", config).ok();
        println!("  Network: {iface} DHCP");
    } else {
        let addr = get("IPADDR", "192.168.1.100/24");
        let gw = get("GATEWAY", "192.168.1.1");
        let dns = get("DNS", "1.1.1.1");
        // Validate network values — only allow IP-safe characters
        for (name, val) in [("IPADDR", &addr), ("GATEWAY", &gw), ("DNS", &dns)] {
            if !val.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '/') {
                return Err(format!("invalid {name} in answer file: {val}"));
            }
        }
        let config = format!(
            "auto lo\niface lo inet loopback\n\nauto {iface}\niface {iface} inet static\n    address {addr}\n    gateway {gw}\n"
        );
        std::fs::write("/etc/network/interfaces", config).ok();
        std::fs::write("/etc/resolv.conf", format!("nameserver {dns}\n")).ok();
        println!("  Network: {iface} {addr} gw {gw}");
    }

    // SSH key
    if let Some(key) = vars.get("SSHKEY") {
        if !key.is_empty() {
            let _ = std::fs::create_dir_all("/root/.ssh");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions("/root/.ssh", std::fs::Permissions::from_mode(0o700));
            }
            let _ = std::fs::write("/root/.ssh/authorized_keys", format!("{key}\n"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions("/root/.ssh/authorized_keys",
                    std::fs::Permissions::from_mode(0o600));
            }
            println!("  SSH key installed");
        }
    }

    // Generate host keys
    if get("SSHD", "yes") == "yes" {
        if !std::path::Path::new("/etc/ssh/ssh_host_ed25519_key").exists() {
            let _ = std::fs::create_dir_all("/etc/ssh");
            let _ = std::process::Command::new("ssh-keygen").args(["-A"]).status();
        }
        println!("  SSH enabled");
    }

    // LBU media
    let lbu = get("LBU_MEDIA", "");
    if !lbu.is_empty() && std::path::Path::new(&lbu).is_dir() {
        update_init_toml_field("commit", "media", &lbu)?;
        println!("  LBU media: {lbu}");
    }

    // Write init.toml
    write_init_toml()?;

    println!("  Setup complete (unattended).");
    Ok(())
}
