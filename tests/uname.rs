// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(all(
    feature = "fam-coreutils",
    any(target_os = "linux", target_os = "macos")
))]

use std::process::Command;

#[test]
fn uname_matches_the_running_kernel() {
    for options in ["", "-s", "-n", "-r", "-v", "-m", "-snrvm"] {
        let args = (!options.is_empty()).then_some(options);
        let native = Command::new("/usr/bin/uname")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(args)
            .output()
            .unwrap();
        let candidate = Command::new(env!("CARGO_BIN_EXE_rustbox"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .arg("uname")
            .args(args)
            .output()
            .unwrap();
        assert!(
            native.status.success() && candidate.status.success(),
            "{options}"
        );
        assert_eq!(candidate.stdout, native.stdout, "{options}");
        assert_eq!(candidate.stderr, native.stderr, "{options}");
    }
}
