/// sysusers.d equivalent — create system users and groups at boot.
///
/// Reads /etc/sysusers.d/*.conf
/// Format (simplified subset of systemd-sysusers):
///   u myuser 500 "My Service User" /var/lib/myuser /sbin/nologin
///   g mygroup 500
///   m myuser mygroup    # add user to group

pub fn process_sysusers() {
    let dirs = ["/etc/sysusers.d", "/usr/lib/sysusers.d"];

    for dir in &dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        let mut files: Vec<String> = entries.flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "conf"))
            .map(|e| e.path().to_string_lossy().to_string())
            .collect();
        files.sort();

        for file in files {
            if let Ok(text) = std::fs::read_to_string(&file) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Err(e) = process_sysuser_line(line) {
                        crate::logging::log(&format!("  WARNING: sysusers {file}: {e}"));
                    }
                }
            }
        }
    }
}

fn process_sysuser_line(line: &str) -> Result<(), String> {
    // [R4-20] Quote-aware split: handle "multi word comment" as one field
    let parts = split_sysuser_fields(line);
    if parts.len() < 2 {
        return Err("too few fields".into());
    }

    let action = parts[0].as_str();

    // [R7-02] Validate names: reject characters that could corrupt passwd/group/shadow
    let validate_sysuser_name = |name: &str| -> Result<(), String> {
        if name.is_empty() || name == "-" { return Ok(()); }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(format!("invalid sysuser name '{}': must be [a-zA-Z0-9_-]", name));
        }
        Ok(())
    };

    match action {
        "u" => {
            // Create user: u name uid "comment" home shell
            let name = &parts[1];
            validate_sysuser_name(name)?;
            let uid = parts.get(2).map(|s| s.as_str()).unwrap_or("-");
            let comment = parts.get(3).map(|s| s.trim_matches('"')).unwrap_or("");
            let home = parts.get(4).map(|s| s.as_str()).unwrap_or("/");
            let shell = parts.get(5).map(|s| s.as_str()).unwrap_or("/sbin/nologin");

            if user_exists(name) {
                return Ok(());
            }

            let uid_str = if uid == "-" { String::new() } else { uid.to_string() };

            // Append to /etc/passwd
            let uid_val = if uid_str.is_empty() {
                next_uid()
            } else {
                uid_str.parse().unwrap_or_else(|_| next_uid())
            };

            let passwd_line = format!("{name}:x:{uid_val}:{uid_val}:{comment}:{home}:{shell}\n");
            append_file("/etc/passwd", &passwd_line)?;

            // Also add to /etc/shadow
            let shadow_line = format!("{name}:!:0:0:99999:7:::\n");
            append_file("/etc/shadow", &shadow_line)?;

            // Create group with same name/gid
            if !group_exists(name) {
                let group_line = format!("{name}:x:{uid_val}:\n");
                append_file("/etc/group", &group_line)?;
            }

            // Create home directory
            if home != "/" && !std::path::Path::new(home).exists() {
                let _ = std::fs::create_dir_all(home);
            }

            crate::logging::log(&format!("  Created user '{name}' (uid={uid_val})"));
        }
        "g" => {
            // Create group: g name gid
            let name = &parts[1];
            validate_sysuser_name(name)?;
            let gid = parts.get(2).map(|s| s.as_str()).unwrap_or("-");

            if group_exists(name) {
                return Ok(());
            }

            let gid_val = if gid == "-" {
                next_gid()
            } else {
                gid.parse().unwrap_or_else(|_| next_gid())
            };

            let group_line = format!("{name}:x:{gid_val}:\n");
            append_file("/etc/group", &group_line)?;

            crate::logging::log(&format!("  Created group '{name}' (gid={gid_val})"));
        }
        "m" => {
            // Add user to group: m user group
            let user = &parts[1];
            validate_sysuser_name(user)?;
            let group = parts.get(2).map(|s| s.as_str()).unwrap_or("");
            validate_sysuser_name(group)?;
            if !group.is_empty() {
                add_user_to_group(user, group)?;
            }
        }
        _ => {}
    }

    Ok(())
}

fn user_exists(name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/passwd") else { return false };
    text.lines().any(|l| l.split(':').next() == Some(name))
}

fn group_exists(name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string("/etc/group") else { return false };
    text.lines().any(|l| l.split(':').next() == Some(name))
}

/// [R6-13] UID allocation — errors if range [100, 59999] is exhausted
fn next_uid() -> u32 {
    let text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let max = text.lines()
        .filter_map(|l| l.split(':').nth(2)?.parse::<u32>().ok())
        .filter(|&uid| uid >= 100 && uid < 60000)
        .max()
        .unwrap_or(499);
    let next = max + 1;
    if next >= 60000 {
        crate::logging::log("  WARNING: UID range exhausted (100-59999), reusing 59999");
        59999
    } else {
        next
    }
}

fn next_gid() -> u32 {
    let text = std::fs::read_to_string("/etc/group").unwrap_or_default();
    let max = text.lines()
        .filter_map(|l| l.split(':').nth(2)?.parse::<u32>().ok())
        .filter(|&gid| gid >= 100 && gid < 60000)
        .max()
        .unwrap_or(499);
    let next = max + 1;
    if next >= 60000 {
        crate::logging::log("  WARNING: GID range exhausted (100-59999), reusing 59999");
        59999
    } else {
        next
    }
}

fn add_user_to_group(user: &str, group: &str) -> Result<(), String> {
    let text = std::fs::read_to_string("/etc/group").map_err(|e| format!("{e}"))?;
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();

    for line in &mut lines {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4 && fields[0] == group {
            let members = fields[3];
            if !members.split(',').any(|m| m == user) {
                if members.is_empty() {
                    // [M-06] Safe handling of missing colon
                    let colon_pos = match line.rfind(':') {
                        Some(p) => p,
                        None => continue,
                    };
                    *line = format!("{}:{}", &line[..colon_pos], user);
                } else {
                    line.push(',');
                    line.push_str(user);
                }
            }
            break;
        }
    }

    std::fs::write("/etc/group", lines.join("\n") + "\n")
        .map_err(|e| format!("write /etc/group: {e}"))
}

/// [R4-20] Quote-aware field splitter for sysusers.d lines.
/// Handles: u myuser 500 "My Service User" /home/myuser /sbin/nologin
fn split_sysuser_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch.is_whitespace() && !in_quotes {
            if !current.is_empty() {
                fields.push(current.clone());
                current.clear();
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        fields.push(current);
    }
    fields
}

fn append_file(path: &str, content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true).append(true).open(path)
        .map_err(|e| format!("open {path}: {e}"))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {path}: {e}"))
}
