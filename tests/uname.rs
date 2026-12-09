// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(all(
    feature = "fam-coreutils",
    any(target_os = "linux", target_os = "macos")
))]

use std::process::Command;

#[test]
fn identity_applets_match_the_running_kernel() {
    let uname_flags = ["", "-s", "-n", "-r", "-v", "-m", "-snrvm"];
    let cases = uname_flags.map(|flag| ("uname", flag, flag));
    for (applet, option, kernel_option) in cases.into_iter().chain([("arch", "", "-m")]) {
        let native = Command::new("/usr/bin/uname")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args((!kernel_option.is_empty()).then_some(kernel_option))
            .output()
            .unwrap();
        let candidate = Command::new(env!("CARGO_BIN_EXE_rustbox"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .arg(applet)
            .args((!option.is_empty()).then_some(option))
            .output()
            .unwrap();
        assert!(
            native.status.success() && candidate.status.success(),
            "{applet} {option}"
        );
        assert_eq!(candidate.stdout, native.stdout, "{applet} {option}");
        assert_eq!(candidate.stderr, native.stderr, "{applet} {option}");
    }
}
