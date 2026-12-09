// SPDX-License-Identifier: GPL-3.0-or-later
//! Central dispatch security gate (rustbox-security-plan Section 8 / Phase 2).
//!
//! Order of operations before any applet code executes:
//!   1. Resolve canonical applet and immutable generated `AppletPolicy`.
//!   2. Reject unknown, disabled, or policy-disallowed applets.
//!   3. Snapshot real/effective/saved UID/GID, capability sets, AT_SECURE, and NO_NEW_PRIVS.
//!   4. Validate requested authority against immutable policy.
//!   5. Permanently drop groups, GID, UID, ambient & capability sets, and set NO_NEW_PRIVS
//!      whenever unexpected elevation is present.
//!   6. Verify post-drop credentials and inability to regain authority (fatal exit 126 on mismatch).
//!   7. Sanitize environment according to `EnvClass` and elevation state.
//!   8. Normalize descriptor state (`close_fds_from(3)`) per `FdPolicy` and elevation state.
//!   9. Dispatch the applet function only after every mandatory control succeeds.

use alloc::vec::Vec;

use rustbox_core::limits::ResourceBudget;
use rustbox_core::sandbox::{
    LANDLOCK_FS_WRITE_MUTATE_BASE_MASK, LANDLOCK_FS_WRITE_MUTATE_MASK, SandboxProfile,
    build_seccomp_bpf,
};
use rustbox_sys::Sys;

#[cfg(not(feature = "profile-audit-all"))]
use crate::MaturityClass;
use crate::{
    AppletPolicy, ChildClass, EnvClass, ExecutionClass, LandlockClass, PrivilegeClass,
    SyscallClass,
};

const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
const ENOSYS: i32 = 38;
const SAFE_DEFAULT_PATH: &[u8] = b"/usr/sbin:/usr/bin:/sbin:/bin";

/// Cooperative recursion loop-guard environment variable (Section 9 / N83).
/// Tracks nested Rustbox invocations to break accidental fork/exec loops;
/// adversarial fork-bomb isolation is enforced by kernel `RLIMIT_NPROC` / cgroup `pids.max`.
pub const EXEC_DEPTH_ENV: &[u8] = b"RUSTBOX_EXEC_DEPTH";
/// Upper bound on cooperative Rustbox recursion depth.
pub const MAX_EXEC_DEPTH: u32 = 64;

/// Context describing how the multicall executable was invoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchContext<'a> {
    pub invoked: &'a [u8],
    pub direct_multicall: bool,
}

impl<'a> DispatchContext<'a> {
    pub fn from_invoked(invoked: &'a [u8]) -> Self {
        let direct_multicall = invoked == b"rustbox"
            || invoked == b"coreutils"
            || invoked.starts_with(b"rustbox-util-linux-small-");
        Self {
            invoked,
            direct_multicall,
        }
    }

    pub fn direct_applet(applet_name: &'a [u8]) -> Self {
        Self {
            invoked: applet_name,
            direct_multicall: false,
        }
    }
}

/// Snapshot of process credentials captured before policy enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialSnapshot {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub at_secure: bool,
    pub caps: Option<[(u32, u32, u32); 2]>,
    pub no_new_privs: Option<bool>,
}

impl CredentialSnapshot {
    pub fn capture(sys: &mut dyn Sys) -> Self {
        let (ruid, euid, suid) = match sys.getresuid_ids() {
            Ok(ids) => ids,
            Err(_) => {
                let r = sys.getuid();
                let e = sys.geteuid();
                (r, e, e)
            }
        };
        let (rgid, egid, sgid) = match sys.getresgid_ids() {
            Ok(ids) => ids,
            Err(_) => {
                let r = sys.getgid();
                let e = sys.getegid();
                (r, e, e)
            }
        };
        let at_secure = sys.is_at_secure();
        let caps = sys.capget_v3(0).ok();
        let no_new_privs = sys
            .prctl_op(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
            .ok()
            .map(|v| v != 0);
        Self {
            ruid,
            euid,
            suid,
            rgid,
            egid,
            sgid,
            at_secure,
            caps,
            no_new_privs,
        }
    }

    pub fn has_elevated_ids(&self) -> bool {
        self.ruid != self.euid
            || self.rgid != self.egid
            || self.suid != self.ruid
            || self.sgid != self.rgid
    }

    pub fn has_nonzero_caps(&self) -> bool {
        self.caps.is_some_and(|c| {
            (c[0].0 | c[0].1 | c[0].2 | c[1].0 | c[1].1 | c[1].2) != 0
        })
    }

    /// True when non-root or AT_SECURE execution carries capability bits (e.g. ambient
    /// or file capabilities even when real/effective/saved UID/GID are equal — N76).
    pub fn has_unexpected_caps(&self) -> bool {
        self.has_nonzero_caps() && (self.ruid != 0 || self.euid != 0 || self.at_secure)
    }

    pub fn is_unexpectedly_elevated(&self) -> bool {
        self.has_elevated_ids() || self.at_secure || self.has_unexpected_caps()
    }
}

/// Only explicit symlinked invocations of this tiny allowlist may retain
/// caller-granted elevation; direct multicall invocations (`rustbox APPLET`
/// or `coreutils --coreutils-prog=...`) NEVER retain elevated authority.
pub fn is_elevated_allowed_applet(applet: &[u8]) -> bool {
    matches!(applet, b"mount" | b"umount")
}

fn emit_gate_error(invoked: &[u8], errno: Option<i32>, msg: &[u8], sys: &mut dyn Sys) -> i32 {
    let diag = rustbox_core::diag::format_error(invoked, errno, msg);
    let _ = sys.write_stderr(&diag);
    126
}

/// Permanently drop supplementary groups, GID, UID, ambient & process capabilities,
/// lock `PR_SET_NO_NEW_PRIVS`, and verify every credential field after the drop.
/// Any failure or verification mismatch is fatal (exit 126).
pub fn drop_elevated_privileges_permanently(
    invoked: &[u8],
    snapshot: &CredentialSnapshot,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    // Never re-elevate a process whose real ID is 0 but effective ID was already lowered.
    let target_uid = if snapshot.ruid == 0 && snapshot.euid != 0 {
        snapshot.euid
    } else {
        snapshot.ruid
    };
    let target_gid = if snapshot.rgid == 0 && snapshot.egid != 0 {
        snapshot.egid
    } else {
        snapshot.rgid
    };

    // Step 1: Drop supplementary groups while still holding CAP_SETGID / euid == 0.
    if snapshot.euid == 0 || snapshot.has_nonzero_caps() {
        match sys.setgroups(&[]) {
            Ok(()) | Err(ENOSYS) => {}
            Err(errno) if snapshot.euid == 0 => {
                return Err(emit_gate_error(
                    invoked,
                    Some(errno),
                    b"cannot drop supplementary groups",
                    sys,
                ));
            }
            Err(_) => {}
        }
    }

    // Step 2: Permanently drop real/effective/saved GID.
    if snapshot.rgid != target_gid || snapshot.egid != target_gid || snapshot.sgid != target_gid {
        let gid_res = match sys.setresgid_ids(target_gid, target_gid, target_gid) {
            Err(ENOSYS) => sys.setgid(target_gid),
            other => other,
        };
        if let Err(errno) = gid_res {
            return Err(emit_gate_error(
                invoked,
                Some(errno),
                b"cannot drop elevated group privileges",
                sys,
            ));
        }
    }

    // Step 3: Permanently drop real/effective/saved UID.
    if snapshot.ruid != target_uid || snapshot.euid != target_uid || snapshot.suid != target_uid {
        let uid_res = match sys.setresuid_ids(target_uid, target_uid, target_uid) {
            Err(ENOSYS) => sys.setuid(target_uid),
            other => other,
        };
        if let Err(errno) = uid_res {
            return Err(emit_gate_error(
                invoked,
                Some(errno),
                b"cannot drop elevated user privileges",
                sys,
            ));
        }
    }

    // Step 4: Clear ambient capabilities (best-effort on older kernels lacking PR_CAP_AMBIENT).
    let _ = sys.prctl_op(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);

    // Step 5: Clear effective, permitted, and inheritable capability sets.
    let must_clear_caps = snapshot.at_secure || snapshot.has_nonzero_caps();
    if must_clear_caps {
        match sys.capset_v3([(0, 0, 0), (0, 0, 0)]) {
            Ok(()) | Err(ENOSYS) => {}
            Err(errno) => {
                return Err(emit_gate_error(
                    invoked,
                    Some(errno),
                    b"cannot drop elevated capabilities",
                    sys,
                ));
            }
        }
    }

    // Step 6: Set PR_SET_NO_NEW_PRIVS so privileges can never be regained via exec.
    let nnp_supported = match sys.prctl_op(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) {
        Ok(_) => true,
        Err(ENOSYS) => false,
        Err(errno) => {
            return Err(emit_gate_error(
                invoked,
                Some(errno),
                b"cannot set PR_SET_NO_NEW_PRIVS after privilege drop",
                sys,
            ));
        }
    };

    // Step 7: Mandatory post-drop credential verification (fail closed on any discrepancy).
    if sys.getuid() != target_uid
        || sys.geteuid() != target_uid
        || sys.getgid() != target_gid
        || sys.getegid() != target_gid
    {
        return Err(emit_gate_error(
            invoked,
            None,
            b"failed to verify UID/GID privilege drop before dispatch",
            sys,
        ));
    }
    if let Ok((r, e, s)) = sys.getresuid_ids() {
        if r != target_uid || e != target_uid || s != target_uid {
            return Err(emit_gate_error(
                invoked,
                None,
                b"failed to verify saved UID drop before dispatch",
                sys,
            ));
        }
    }
    if let Ok((r, e, s)) = sys.getresgid_ids() {
        if r != target_gid || e != target_gid || s != target_gid {
            return Err(emit_gate_error(
                invoked,
                None,
                b"failed to verify saved GID drop before dispatch",
                sys,
            ));
        }
    }
    if must_clear_caps {
        if let Ok(after_caps) = sys.capget_v3(0) {
            let remaining = after_caps[0].0
                | after_caps[0].1
                | after_caps[0].2
                | after_caps[1].0
                | after_caps[1].1
                | after_caps[1].2;
            if remaining != 0 {
                return Err(emit_gate_error(
                    invoked,
                    None,
                    b"failed to verify capability drop before dispatch",
                    sys,
                ));
            }
        }
    }
    if nnp_supported {
        if let Ok(val) = sys.prctl_op(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) {
            if val <= 0 {
                return Err(emit_gate_error(
                    invoked,
                    None,
                    b"failed to verify PR_GET_NO_NEW_PRIVS after privilege drop",
                    sys,
                ));
            }
        }
    }

    Ok(())
}

fn is_loader_or_runtime_inject_var(name: &[u8]) -> bool {
    name.starts_with(b"LD_")
        || matches!(
            name,
            b"GCONV_PATH"
                | b"GETCONF_DIR"
                | b"HOSTALIASES"
                | b"MALLOC_TRACE"
                | b"MALLOC_CHECK_"
                | b"BASH_ENV"
                | b"PERL5OPT"
                | b"PYTHONSTARTUP"
                | b"RUBYOPT"
                | b"NODE_OPTIONS"
                | b"JAVA_TOOL_OPTIONS"
        )
}

fn is_secure_exec_blocked_var(name: &[u8]) -> bool {
    is_loader_or_runtime_inject_var(name)
        || name.starts_with(b"PKG_CONFIG_")
        || matches!(
            name,
            b"IFS"
                | b"ENV"
                | b"SHELL"
                | b"LOCPATH"
                | b"LOCALDOMAIN"
                | b"RES_OPTIONS"
                | b"NLSPATH"
                | b"PYTHONPATH"
                | b"PERL5LIB"
                | b"PERLLIB"
                | b"CDPATH"
                | b"GLOBIGNORE"
                | b"SHELLOPTS"
                | b"BASHOPTS"
                | b"ZDOTDIR"
                | b"FPATH"
                | b"MAILPATH"
                | b"PS4"
                | b"EDITOR"
                | b"VISUAL"
                | b"PAGER"
                | b"LESSOPEN"
                | b"LESSCLOSE"
                | b"AWKPATH"
                | b"AWKLIBPATH"
                | b"TAR_OPTIONS"
                | b"SSL_CERT_FILE"
                | b"CURL_CA_BUNDLE"
                | b"BISON_PKGDATADIR"
        )
}

fn is_safe_absolute_dir(val: &[u8]) -> bool {
    if !val.starts_with(b"/") || val.contains(&0) {
        return false;
    }
    for comp in val.split(|&b| b == b'/') {
        if comp == b".." {
            return false;
        }
    }
    !val.iter().any(|&b| b < 0x20 || b == 0x7f)
}

pub fn sanitize_path_value(val: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for seg in val.split(|&b| b == b':') {
        if seg.is_empty() || !is_safe_absolute_dir(seg) {
            continue;
        }
        if !out.is_empty() {
            out.push(b':');
        }
        out.extend_from_slice(seg);
    }
    if out.is_empty() {
        SAFE_DEFAULT_PATH.to_vec()
    } else {
        out
    }
}

fn is_exact_allowlist_var(name: &[u8]) -> bool {
    name.starts_with(b"LC_")
        || matches!(
            name,
            b"PATH"
                | b"LANG"
                | b"TZ"
                | b"TERM"
                | b"USER"
                | b"LOGNAME"
                | b"HOME"
                | b"TMPDIR"
                | b"POSIXLY_CORRECT"
        )
}

/// Apply manifest `EnvClass` and AT_SECURE / root-required environment sanitization.
pub fn sanitize_environment(
    policy: &AppletPolicy,
    elevated_or_secure: bool,
    sys: &mut dyn Sys,
) {
    let strict_secure = elevated_or_secure || policy.privilege == PrivilegeClass::RootRequired;
    match policy.env {
        EnvClass::Empty => {
            sys.replace_env_vars(Vec::new());
            return;
        }
        EnvClass::Inherit if !elevated_or_secure => {
            return;
        }
        _ => {}
    }

    let current = sys.env_vars();
    let mut changed = false;
    let mut sanitized: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(current.len());

    for (k, v) in current {
        if policy.env == EnvClass::ExactAllowlist && !is_exact_allowlist_var(&k) {
            changed = true;
            continue;
        }
        if strict_secure {
            if is_secure_exec_blocked_var(&k) {
                changed = true;
                continue;
            }
            if (k == b"TMPDIR" || k == b"HOME") && !is_safe_absolute_dir(&v) {
                changed = true;
                continue;
            }
            if k == b"PATH" {
                let clean = sanitize_path_value(&v);
                if clean != v {
                    changed = true;
                }
                sanitized.push((k, clean));
                continue;
            }
        } else if is_loader_or_runtime_inject_var(&k) {
            changed = true;
            continue;
        }
        sanitized.push((k, v));
    }

    if changed {
        sys.replace_env_vars(sanitized);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn args_reference_fd(canonical: &[u8], args: &[&[u8]]) -> bool {
    if matches!(canonical, b"test" | b"[") && args.contains(&b"-t".as_slice()) {
        return true;
    }
    for &arg in args {
        if contains_subslice(arg, b"/dev/fd/")
            || contains_subslice(arg, b"/proc/self/fd/")
            || contains_subslice(arg, b"/proc/thread-self/fd/")
            || (contains_subslice(arg, b"/proc/") && contains_subslice(arg, b"/fd/"))
        {
            return true;
        }
    }
    false
}

/// Normalize inherited descriptors (`>= 3`) per `FdPolicy` and elevation state.
pub fn normalize_descriptors(
    invoked: &[u8],
    policy: &AppletPolicy,
    canonical: &[u8],
    args: &[&[u8]],
    elevated_or_secure: bool,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let should_close = elevated_or_secure
        || (policy.close_extra_fds && !args_reference_fd(canonical, args));
    if !should_close {
        return Ok(());
    }
    match sys.close_fds_from(3) {
        Ok(()) | Err(ENOSYS) => Ok(()),
        Err(errno) => Err(emit_gate_error(
            invoked,
            Some(errno),
            b"cannot close inherited file descriptors",
            sys,
        )),
    }
}

/// Enforce privilege drop, environment sanitization, and descriptor hygiene for
/// non-applet multicall control paths (`--list`, usage, `coreutils --help`).
pub fn enforce_non_applet_invocation(invoked: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    let snapshot = CredentialSnapshot::capture(sys);
    if snapshot.is_unexpectedly_elevated() {
        drop_elevated_privileges_permanently(invoked, &snapshot, sys)?;
        let current = sys.env_vars();
        let mut sanitized = Vec::with_capacity(current.len());
        let mut changed = false;
        for (k, v) in current {
            if is_secure_exec_blocked_var(&k) {
                changed = true;
                continue;
            }
            if k == b"PATH" {
                let clean = sanitize_path_value(&v);
                if clean != v {
                    changed = true;
                }
                sanitized.push((k, clean));
                continue;
            }
            sanitized.push((k, v));
        }
        if changed {
            sys.replace_env_vars(sanitized);
        }
        match sys.close_fds_from(3) {
            Ok(()) | Err(ENOSYS) => {}
            Err(errno) => {
                return Err(emit_gate_error(
                    invoked,
                    Some(errno),
                    b"cannot close inherited file descriptors",
                    sys,
                ));
            }
        }
    }
    Ok(())
}

/// Returns `true` ONLY for applets whose immutable manifest policy classifies
/// them as `InProcessRequired` (POSIX state-changing builtins) or audited
/// `InProcessSafe` intrinsics. Every `ExecSelf` applet MUST execute in a fresh process.
pub fn may_execute_in_process_from_shell(name: &[u8]) -> bool {
    crate::policy_for(name).is_some_and(|p| {
        matches!(
            p.execution,
            ExecutionClass::InProcessRequired | ExecutionClass::InProcessSafe
        )
    })
}

/// Resolve the trusted path of the running executable via `/proc/self/exe`.
pub fn trusted_self_exec_path(sys: &dyn Sys) -> Option<Vec<u8>> {
    let target = sys.readlink(b"/proc/self/exe").ok()?;
    if !target.starts_with(b"/") || target.ends_with(b" (deleted)") || target.contains(&0) {
        return None;
    }
    if sys.access_exec(&target).is_ok() {
        Some(target)
    } else {
        None
    }
}

fn parse_exec_depth(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u32 = 0;
    for &b in raw {
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

fn format_u32_ascii(mut n: u32) -> Vec<u8> {
    if n == 0 {
        return alloc::vec![b'0'];
    }
    let mut digits = Vec::new();
    while n > 0 {
        digits.push(b'0' + (n % 10) as u8);
        n /= 10;
    }
    digits.reverse();
    digits
}

/// Enforce the bounded recursion depth marker `RUSTBOX_EXEC_DEPTH` (< `MAX_EXEC_DEPTH`).
pub fn check_exec_recursion_depth(invoked: &[u8], sys: &mut dyn Sys) -> Result<u32, i32> {
    let Some(raw) = sys.env_var(EXEC_DEPTH_ENV) else {
        return Ok(0);
    };
    let Some(depth) = parse_exec_depth(&raw) else {
        return Err(emit_gate_error(
            invoked,
            None,
            b"invalid RUSTBOX_EXEC_DEPTH value",
            sys,
        ));
    };
    if depth >= MAX_EXEC_DEPTH {
        return Err(emit_gate_error(
            invoked,
            None,
            b"maximum rustbox recursion depth exceeded",
            sys,
        ));
    }
    Ok(depth)
}

/// Returns whether a child command spawned by `sh` should receive an incremented
/// `RUSTBOX_EXEC_DEPTH` marker (always if already present in env, or when
/// spawning recursive shells/multicall/wrapper commands).
pub fn should_propagate_exec_depth(
    cmd_name: &[u8],
    cmd_args: &[&[u8]],
    parent_has_depth: bool,
) -> bool {
    if parent_has_depth {
        return true;
    }
    let base = cmd_name
        .rsplit(|&b| b == b'/')
        .next()
        .unwrap_or(cmd_name);
    if base == b"env" {
        // Bare `env` prints environment without spawning a child; only track when running a command.
        return cmd_args.iter().any(|a| !a.starts_with(b"-") && !a.contains(&b'='));
    }
    matches!(
        base,
        b"sh"
            | b"rustbox"
            | b"coreutils"
            | b"exec"
            | b"xargs"
            | b"find"
            | b"make"
            | b"timeout"
            | b"nice"
            | b"nohup"
            | b"setsid"
            | b"flock"
            | b"stdbuf"
            | b"chroot"
            | b"unshare"
            | b"nsenter"
            | b"setpriv"
            | b"switch_root"
    )
}

/// Compute the next `RUSTBOX_EXEC_DEPTH` value from an optional current value.
pub fn next_exec_depth_bytes(current: Option<&[u8]>) -> Vec<u8> {
    let cur = current.and_then(parse_exec_depth).unwrap_or(0);
    format_u32_ascii(cur.saturating_add(1))
}

/// Environment variable selecting sandbox enforcement mode (`auto`, `strict`, `strict-all`).
pub const SANDBOX_MODE_ENV: &[u8] = b"RUSTBOX_SANDBOX";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxMode {
    /// Apply Landlock + Seccomp to leaf and fixed-child applets; tolerate missing
    /// kernel support (`ENOSYS`/`EOPNOTSUPP`/`EINVAL`/`EPERM`), fail closed on hard errors.
    Auto,
    /// Fail closed (exit 126) on ANY Landlock or Seccomp failure, including missing kernel support.
    Strict,
    /// Strict enforcement including unrestricted child-spawning wrappers.
    StrictAll,
    /// Disabled (permitted ONLY in test / `profile-audit-all` builds; ignored in release profiles).
    Off,
}

pub fn resolve_sandbox_mode(sys: &dyn Sys) -> SandboxMode {
    match sys.env_var(SANDBOX_MODE_ENV).as_deref() {
        Some(b"strict") | Some(b"enforce") => SandboxMode::Strict,
        Some(b"strict-all") => SandboxMode::StrictAll,
        #[cfg(any(test, feature = "profile-audit-all"))]
        Some(b"off") | Some(b"0") => SandboxMode::Off,
        _ => SandboxMode::Auto,
    }
}

/// Construct a `ResourceBudget` initialized directly from an applet's immutable
/// manifest `InputLimitsPolicy` (Section 12 / Phase 6).
pub fn resource_budget_for(policy: &AppletPolicy) -> ResourceBudget {
    ResourceBudget::new(
        policy.limits.max_item_bytes,
        policy.limits.max_nesting,
        policy.limits.max_entries,
        policy.limits.max_expansion_ratio,
    )
}

fn parse_positive_u64_ascii(raw: &[u8]) -> Option<u64> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u64 = 0;
    for &b in raw {
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    if val == 0 { None } else { Some(val) }
}

/// Construct a manifest-bound `ResourceBudget` for `applet`, optionally clamped
/// STRICTLY DOWNWARD by operator environment overrides (`RUSTBOX_MAX_ITEM_BYTES`,
/// `RUSTBOX_MAX_NESTING`, `RUSTBOX_MAX_ENTRIES`, `RUSTBOX_MAX_EXPANSION_RATIO`).
/// Environment overrides can only tighten limits; they can NEVER exceed the
/// immutable manifest ceiling (Section 12 / Phase 6 / Delta N78).
pub fn resource_budget_for_env(applet: &[u8], sys: &dyn Sys) -> ResourceBudget {
    let mut budget = crate::policy_for(applet)
        .map(resource_budget_for)
        .unwrap_or_else(ResourceBudget::archive_default);
    if let Some(v) = sys
        .env_var(b"RUSTBOX_MAX_ITEM_BYTES")
        .as_deref()
        .and_then(parse_positive_u64_ascii)
    {
        budget.max_item_bytes = budget.max_item_bytes.min(v);
    }
    if let Some(v) = sys
        .env_var(b"RUSTBOX_MAX_NESTING")
        .as_deref()
        .and_then(parse_positive_u64_ascii)
        .and_then(|n| u32::try_from(n).ok())
    {
        budget.max_nesting = budget.max_nesting.min(v);
    }
    if let Some(v) = sys
        .env_var(b"RUSTBOX_MAX_ENTRIES")
        .as_deref()
        .and_then(parse_positive_u64_ascii)
    {
        budget.max_entries = budget.max_entries.min(v);
    }
    if let Some(v) = sys
        .env_var(b"RUSTBOX_MAX_EXPANSION_RATIO")
        .as_deref()
        .and_then(parse_positive_u64_ascii)
        .and_then(|n| u32::try_from(n).ok())
    {
        budget.max_expansion_ratio = budget.max_expansion_ratio.min(v);
    }
    budget
}

fn blkid_requests_cache_write(policy: &AppletPolicy, args: &[&[u8]]) -> bool {
    if policy.canonical != "blkid" {
        return false;
    }
    args.iter().any(|a| {
        *a == b"-w"
            || *a == b"--write"
            || a.starts_with(b"-w")
            || a.starts_with(b"--write=")
            || (*a == b"-c" || a.starts_with(b"--cache-file="))
    })
}

fn awk_requests_sandbox(policy: &AppletPolicy, args: &[&[u8]]) -> bool {
    if policy.canonical != "awk" {
        return false;
    }
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" || !a.starts_with(b"-") || a == b"-" {
            break;
        }
        if a == b"--sandbox"
            || a == b"-Wsandbox"
            || (a == b"-W" && args.get(i + 1) == Some(&b"sandbox".as_slice()))
        {
            return true;
        }
        if !a.starts_with(b"--") {
            let bytes = &a[1..];
            for (k, &ch) in bytes.iter().enumerate() {
                if ch == b'S' {
                    return true;
                }
                if matches!(
                    ch,
                    b'F' | b'v' | b'f' | b'e' | b'W' | b'l' | b'o' | b'L' | b'D' | b'E'
                ) {
                    if k + 1 == bytes.len() {
                        i += 1;
                    }
                    break;
                }
            }
        } else if matches!(
            a,
            b"--field-separator" | b"--assign" | b"--file" | b"--source" | b"--load" | b"--exec"
        ) {
            i += 1;
        }
        i += 1;
    }
    false
}

/// Map an immutable manifest `AppletPolicy` (plus invocation args for `blkid -w` / `awk --sandbox`)
/// to its generated `SandboxProfile`.
pub fn sandbox_profile_for_args(policy: &AppletPolicy, args: &[&[u8]]) -> SandboxProfile {
    if matches!(policy.canonical, "less" | "more" | "stty") {
        return SandboxProfile::TerminalReader;
    }
    if awk_requests_sandbox(policy, args) {
        return SandboxProfile::FilesystemReader;
    }
    if blkid_requests_cache_write(policy, args) {
        return SandboxProfile::FilesystemWriter;
    }
    sandbox_profile_for(policy)
}

/// Map an immutable manifest `AppletPolicy` to its generated `SandboxProfile`.
pub fn sandbox_profile_for(policy: &AppletPolicy) -> SandboxProfile {
    if matches!(policy.canonical, "less" | "more" | "stty") {
        return SandboxProfile::TerminalReader;
    }
    match policy.syscall {
        SyscallClass::PureFilter => SandboxProfile::PureFilter,
        SyscallClass::FilesystemReader => SandboxProfile::FilesystemReader,
        SyscallClass::FilesystemWriter => SandboxProfile::FilesystemWriter,
        SyscallClass::BuildTool => SandboxProfile::BuildTool,
        SyscallClass::ArchiveTool => match policy.child {
            ChildClass::NoChild => SandboxProfile::ArchiveToolNoChild,
            ChildClass::FixedChildList | ChildClass::UnrestrictedReviewed => {
                SandboxProfile::ArchiveToolWithChild
            }
        },
        SyscallClass::ProcessInspector => SandboxProfile::ProcessInspector,
        SyscallClass::BlockInspector => SandboxProfile::BlockInspector,
        SyscallClass::BlockMutator => SandboxProfile::BlockMutator,
        SyscallClass::MountAdmin => SandboxProfile::MountAdmin,
        SyscallClass::NetworkClient => SandboxProfile::NetworkClient,
    }
}

fn is_degradable_sandbox_errno(errno: i32) -> bool {
    matches!(errno, 1 | 22 | 38 | 95)
}

fn landlock_mask_for(policy: &AppletPolicy, args: &[&[u8]]) -> Option<u64> {
    if awk_requests_sandbox(policy, args) {
        return Some(LANDLOCK_FS_WRITE_MUTATE_MASK);
    }
    if policy.landlock != LandlockClass::ReadOnlyInputs {
        return None;
    }
    // TTY-opening pagers/stty open /dev/tty O_RDWR; blkid -w writes cache; both remain
    // confined by their argument-filtering Seccomp-BPF profile.
    if matches!(policy.canonical, "less" | "more" | "stty") || blkid_requests_cache_write(policy, args) {
        return None;
    }
    // BlockInspector applets (`blkid`, `lsblk`, `findmnt`, `findfs`) issue read-only
    // block ioctls (guarded by Seccomp-BPF BLOCK_INSPECTOR_IOCTLS), so apply write/mutate
    // Landlock without blocking read-only block ioctls. Ordinary FilesystemReader applets
    // get full ABI-5 write/mutate + IOCTL_DEV confinement (N77)!
    if policy.syscall == SyscallClass::BlockInspector {
        Some(LANDLOCK_FS_WRITE_MUTATE_BASE_MASK)
    } else {
        Some(LANDLOCK_FS_WRITE_MUTATE_MASK)
    }
}

/// Apply effect-class Landlock and Seccomp-BPF confinement before applet execution
/// (Section 10 / Phase 4 / Delta N77).
pub fn apply_sandbox_profile(
    invoked: &[u8],
    policy: &AppletPolicy,
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mode = resolve_sandbox_mode(sys);
    if mode == SandboxMode::Off {
        return Ok(());
    }
    // Seccomp/Landlock restrictions are inherited across execve; avoid restricting
    // unrestricted child-spawning wrappers (`sh`, `make`, `env`, `unshare`, `setpriv`, etc.)
    // unless `RUSTBOX_SANDBOX=strict-all` (or `awk --sandbox` / `-S`) is explicitly requested.
    if policy.child == ChildClass::UnrestrictedReviewed
        && !awk_requests_sandbox(policy, args)
        && mode != SandboxMode::StrictAll
    {
        return Ok(());
    }

    let strict = matches!(mode, SandboxMode::Strict | SandboxMode::StrictAll);

    // 1. Apply Landlock read-only confinement (including ABI-5 IOCTL_DEV for FS readers).
    if let Some(mask) = landlock_mask_for(policy, args) {
        if let Err((detail, errno)) = sys.landlock_apply(mask, &[]) {
            if strict || !is_degradable_sandbox_errno(errno) {
                return Err(emit_gate_error(invoked, Some(errno), detail, sys));
            }
        }
    }

    // 2. Apply generated x86_64 default-deny Seccomp-BPF filter (with ioctl & openat guards).
    let profile = sandbox_profile_for_args(policy, args);
    let bpf = build_seccomp_bpf(profile);
    if let Err((detail, errno)) = sys.seccomp_apply_filter(&bpf) {
        if strict || !is_degradable_sandbox_errno(errno) {
            return Err(emit_gate_error(invoked, Some(errno), detail, sys));
        }
    }

    Ok(())
}

/// Central policy enforcement and dispatch entry point.
/// Every public dispatch path must pass through this function before any applet runs.
pub fn enforce_and_dispatch(
    ctx: &DispatchContext<'_>,
    applet_name: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Option<i32> {
    let resolved = if applet_name == b"ginstall" {
        b"install".as_slice()
    } else {
        applet_name
    };
    let applet = crate::find(resolved)?;
    Some(enforce_resolved(ctx, applet, program_name, args, sys))
}

pub(crate) fn enforce_resolved(
    ctx: &DispatchContext<'_>,
    applet: &crate::NativeApplet,
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> i32 {
    // Phase 7 release gate: non-audit profiles allow ONLY `Releasable` applets (S-01).
    #[cfg(not(feature = "profile-audit-all"))]
    if applet.policy.maturity != MaturityClass::Releasable {
        return emit_gate_error(
            ctx.invoked,
            None,
            b"applet maturity is not releasable for this profile",
            sys,
        );
    }

    if let Err(rc) = check_exec_recursion_depth(ctx.invoked, sys) {
        return rc;
    }

    let snapshot = CredentialSnapshot::capture(sys);
    let elevated = snapshot.is_unexpectedly_elevated();
    if elevated {
        let retain_elevation = !ctx.direct_multicall
            && applet.policy.privilege != PrivilegeClass::UnprivilegedOnly
            && is_elevated_allowed_applet(applet.policy.canonical.as_bytes());
        if !retain_elevation {
            if let Err(rc) = drop_elevated_privileges_permanently(ctx.invoked, &snapshot, sys) {
                return rc;
            }
        }
    }

    sanitize_environment(&applet.policy, elevated, sys);

    if let Err(rc) = normalize_descriptors(
        ctx.invoked,
        &applet.policy,
        applet.policy.canonical.as_bytes(),
        args,
        elevated,
        sys,
    ) {
        return rc;
    }

    if let Err(rc) = apply_sandbox_profile(ctx.invoked, &applet.policy, args, sys) {
        return rc;
    }

    let effective_prog = if applet.name == "util-linux-kill"
        && rustbox_core::diag::short_program_name(program_name) == b"util-linux-kill"
    {
        b"kill".as_slice()
    } else {
        program_name
    };

    (applet.run)(effective_prog, args, sys)
}

#[cfg(all(test, feature = "fam-coreutils"))]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::{MockFdState, MockSys};

    fn elevated_setuid_mock() -> MockSys {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.gid = 1000;
        sys.egid = 0;
        sys.sgid = Some(0);
        sys.groups = vec![0, 4, 27];
        sys.at_secure = Some(true);
        sys.caps = [(0x3, 0x3, 0x1), (0, 0, 0)];
        sys.open_fds.insert(
            7,
            MockFdState {
                path: b"/tmp/leaked".to_vec(),
                readable: true,
                ..MockFdState::default()
            },
        );
        sys
    }

    #[test]
    fn elevated_unprivileged_applet_drops_all_authority_and_verifies() {
        let mut sys = elevated_setuid_mock();
        sys.env = vec![
            (b"LD_PRELOAD".to_vec(), b"/tmp/evil.so".to_vec()),
            (b"IFS".to_vec(), b"/".to_vec()),
            (b"PATH".to_vec(), b".::/usr/bin:../bad:/bin".to_vec()),
            (b"TMPDIR".to_vec(), b"relative/tmp".to_vec()),
            (b"HOME".to_vec(), b"/home/user".to_vec()),
        ];
        let ctx = DispatchContext::from_invoked(b"id");
        let rc = enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys);
        assert_eq!(rc, Some(0));
        assert_eq!(sys.getresuid_ids(), Ok((1000, 1000, 1000)));
        assert_eq!(sys.getresgid_ids(), Ok((1000, 1000, 1000)));
        assert!(sys.setgroups_called);
        assert!(sys.groups.is_empty());
        assert!(sys.ambient_caps_cleared);
        assert_eq!(sys.caps, [(0, 0, 0), (0, 0, 0)]);
        assert!(sys.no_new_privs);
        assert_eq!(sys.closed_fds_from, Some(3));
        assert!(!sys.open_fds.contains_key(&7));
        assert_eq!(sys.env_var(b"LD_PRELOAD"), None);
        assert_eq!(sys.env_var(b"IFS"), None);
        assert_eq!(sys.env_var(b"TMPDIR"), None);
        assert_eq!(sys.env_var(b"PATH"), Some(b"/usr/bin:/bin".to_vec()));
        assert_eq!(sys.env_var(b"HOME"), Some(b"/home/user".to_vec()));
    }

    #[test]
    fn partial_privilege_drop_failures_are_fatal_exit_126() {
        // 1. setgroups failure as euid=0
        let mut sys = elevated_setuid_mock();
        sys.setgroups_err = Some(1);
        let ctx = DispatchContext::from_invoked(b"true");
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));
        assert!(sys.stderr.windows(b"groups".len()).any(|w| w == b"groups"));

        // 2. setresgid failure
        let mut sys = elevated_setuid_mock();
        sys.setresgid_err = Some(1);
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 3. setresgid silent no-op caught by post-drop verification
        let mut sys = elevated_setuid_mock();
        sys.setresgid_silent_noop = true;
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 4. setresuid failure
        let mut sys = elevated_setuid_mock();
        sys.setresuid_err = Some(1);
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 5. setresuid silent no-op caught by post-drop verification
        let mut sys = elevated_setuid_mock();
        sys.setresuid_silent_noop = true;
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 6. capset_v3 failure
        let mut sys = elevated_setuid_mock();
        sys.capset_err = Some(1);
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 7. capset_v3 silent no-op caught by post-drop capget_v3 verification
        let mut sys = elevated_setuid_mock();
        sys.capset_silent_noop = true;
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 8. PR_SET_NO_NEW_PRIVS failure
        let mut sys = elevated_setuid_mock();
        sys.prctl_no_new_privs_err = Some(22);
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 9. PR_SET_NO_NEW_PRIVS silent no-op caught by PR_GET_NO_NEW_PRIVS verification
        let mut sys = elevated_setuid_mock();
        sys.prctl_no_new_privs_silent_noop = true;
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));

        // 10. close_fds_from hard error is fatal
        let mut sys = elevated_setuid_mock();
        sys.close_fds_err = Some(5);
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(126));
    }

    #[test]
    fn direct_multicall_never_retains_elevation_even_for_mount() {
        let mut sys = elevated_setuid_mock();
        let ctx = DispatchContext::from_invoked(b"rustbox");
        assert!(ctx.direct_multicall);
        // Even with non-applet --list or any applet, direct multicall drops permanently.
        assert_eq!(enforce_non_applet_invocation(b"rustbox", &mut sys), Ok(()));
        assert_eq!(sys.getresuid_ids(), Ok((1000, 1000, 1000)));
        assert_eq!(sys.caps, [(0, 0, 0), (0, 0, 0)]);
        assert!(sys.no_new_privs);

        #[cfg(feature = "fam-storage")]
        {
            let mut sys = elevated_setuid_mock();
            let ctx = DispatchContext::from_invoked(b"rustbox");
            let _ = enforce_and_dispatch(&ctx, b"mount", b"mount", &[b"--version"], &mut sys);
            assert_eq!(sys.getresuid_ids(), Ok((1000, 1000, 1000)));
            assert!(sys.no_new_privs);
        }
    }

    #[test]
    fn normal_root_process_without_at_secure_is_not_dropped() {
        let mut sys = MockSys::default();
        sys.uid = 0;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.gid = 0;
        sys.egid = 0;
        sys.sgid = Some(0);
        sys.at_secure = Some(false);
        let ctx = DispatchContext::from_invoked(b"true");
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(0));
        assert_eq!(sys.getresuid_ids(), Ok((0, 0, 0)));
    }

    #[test]
    fn fd_normalization_preserves_dev_fd_and_test_tty_when_unprivileged() {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.open_fds.insert(
            63,
            MockFdState {
                path: b"/dev/fd/63".to_vec(),
                readable: true,
                ..MockFdState::default()
            },
        );
        let ctx = DispatchContext::from_invoked(b"cat");
        let _ = enforce_and_dispatch(&ctx, b"cat", b"cat", &[b"/dev/fd/63"], &mut sys);
        assert_eq!(sys.closed_fds_from, None);
        assert!(sys.open_fds.contains_key(&63));

        let mut sys2 = MockSys::default();
        sys2.uid = 1000;
        sys2.euid = 1000;
        sys2.open_fds.insert(
            3,
            MockFdState {
                path: b"/dev/tty".to_vec(),
                readable: true,
                ..MockFdState::default()
            },
        );
        let ctx2 = DispatchContext::from_invoked(b"test");
        let _ = enforce_and_dispatch(&ctx2, b"test", b"test", &[b"-t", b"3"], &mut sys2);
        assert_eq!(sys2.closed_fds_from, None);

        // Normal invocation without /dev/fd/ DOES close leaked extra fds.
        let mut sys3 = MockSys::default();
        sys3.uid = 1000;
        sys3.euid = 1000;
        sys3.open_fds.insert(
            9,
            MockFdState {
                path: b"/tmp/secret".to_vec(),
                readable: true,
                ..MockFdState::default()
            },
        );
        let ctx3 = DispatchContext::from_invoked(b"true");
        assert_eq!(enforce_and_dispatch(&ctx3, b"true", b"true", &[], &mut sys3), Some(0));
        assert_eq!(sys3.closed_fds_from, Some(3));
        assert!(!sys3.open_fds.contains_key(&9));
    }

    #[test]
    fn loader_injection_env_stripped_on_sanitized_but_printenv_inherits_unprivileged() {
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.env = vec![
            (b"LD_PRELOAD".to_vec(), b"/tmp/inject.so".to_vec()),
            (b"BASH_ENV".to_vec(), b"/tmp/pwn.sh".to_vec()),
            (b"NORMAL_VAR".to_vec(), b"ok".to_vec()),
        ];
        let ctx = DispatchContext::from_invoked(b"true");
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(0));
        assert_eq!(sys.env_var(b"LD_PRELOAD"), None);
        assert_eq!(sys.env_var(b"BASH_ENV"), None);
        assert_eq!(sys.env_var(b"NORMAL_VAR"), Some(b"ok".to_vec()));

        // Unprivileged printenv preserves caller environment.
        let mut sys2 = MockSys::default();
        sys2.uid = 1000;
        sys2.euid = 1000;
        sys2.env = vec![(b"LD_PRELOAD".to_vec(), b"kept".to_vec())];
        let ctx2 = DispatchContext::from_invoked(b"printenv");
        assert_eq!(
            enforce_and_dispatch(&ctx2, b"printenv", b"printenv", &[b"LD_PRELOAD"], &mut sys2),
            Some(0)
        );
        assert_eq!(sys2.stdout, b"kept\n");

        // Under AT_SECURE, even printenv strips dangerous variables!
        let mut sys3 = elevated_setuid_mock();
        sys3.env = vec![(b"LD_PRELOAD".to_vec(), b"stripped".to_vec())];
        let ctx3 = DispatchContext::from_invoked(b"printenv");
        assert_eq!(
            enforce_and_dispatch(&ctx3, b"printenv", b"printenv", &[b"LD_PRELOAD"], &mut sys3),
            Some(1)
        );
        assert_eq!(sys3.stdout, b"");
    }

    #[test]
    fn sanitize_path_strips_relative_empty_and_dotdot_components() {
        assert_eq!(
            sanitize_path_value(b":.:./bin:/usr/bin:/tmp/../etc:/bin"),
            b"/usr/bin:/bin"
        );
        assert_eq!(sanitize_path_value(b".::rel"), SAFE_DEFAULT_PATH);
    }

    #[test]
    fn only_audited_builtins_and_intrinsics_may_execute_in_process() {
        let mut allowed = 0usize;
        for applet in crate::NATIVE_APPLETS {
            let expected = matches!(
                applet.policy.execution,
                ExecutionClass::InProcessRequired | ExecutionClass::InProcessSafe
            );
            assert_eq!(
                may_execute_in_process_from_shell(applet.name.as_bytes()),
                expected,
                "mismatch for applet {}",
                applet.name
            );
            if expected {
                allowed += 1;
            }
        }
        // 7 audited safe intrinsics (`[`, `echo`, `false`, `printf`, `pwd`, `test`, `true`).
        assert_eq!(allowed, 7);
        for forbidden in [
            b"cat".as_slice(),
            b"sh",
            b"dd",
            b"rm",
            b"cp",
            b"tar",
            b"gzip",
            b"mount",
            b"umount",
            b"fdisk",
            b"sfdisk",
            b"swapon",
            b"sed",
            b"awk",
            b"grep",
            b"bison",
            b"flex",
            b"make",
            b"chroot",
            b"unshare",
        ] {
            assert!(
                !may_execute_in_process_from_shell(forbidden),
                "ExecSelf applet {:?} must never run in-process",
                forbidden
            );
        }
        assert!(!may_execute_in_process_from_shell(b"unknown-cmd"));
    }

    #[test]
    fn exec_recursion_depth_is_strictly_bounded() {
        let ctx = DispatchContext::from_invoked(b"true");

        let mut sys = MockSys::default();
        sys.env.push((EXEC_DEPTH_ENV.to_vec(), b"0".to_vec()));
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.env.push((EXEC_DEPTH_ENV.to_vec(), b"63".to_vec()));
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(0));

        for bad in [b"64".as_slice(), b"65", b"9999", b"-1", b"abc", b""] {
            let mut sys = MockSys::default();
            sys.env.push((EXEC_DEPTH_ENV.to_vec(), bad.to_vec()));
            assert_eq!(
                enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys),
                Some(126),
                "depth {:?} must fail closed",
                bad
            );
            assert!(!sys.stderr.is_empty());
        }

        assert_eq!(next_exec_depth_bytes(None), b"1");
        assert_eq!(next_exec_depth_bytes(Some(b"41")), b"42");
        assert!(should_propagate_exec_depth(b"sh", &[b"-c", b"true"], false));
        assert!(should_propagate_exec_depth(b"/bin/rustbox", &[b"cat"], false));
        assert!(!should_propagate_exec_depth(b"env", &[], false));
        assert!(should_propagate_exec_depth(b"env", &[b"sh"], false));
        assert!(should_propagate_exec_depth(b"cat", &[], true));
    }

    #[test]
    fn sandbox_applies_landlock_and_seccomp_per_effect_class_and_fails_closed_when_strict() {
        // 1. PureFilter applet (`true`) applies Seccomp-BPF only (no Landlock needed)
        let mut sys = MockSys::default();
        let ctx = DispatchContext::from_invoked(b"true");
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys), Some(0));
        assert_eq!(sys.seccomp_filters_applied.len(), 1);
        assert_eq!(sys.seccomp_filters_applied[0], build_seccomp_bpf(SandboxProfile::PureFilter));
        assert!(sys.landlock_rules_applied.is_empty());
        assert!(sys.no_new_privs);

        // 2. ReadOnlyInputs applet (`cat`) applies BOTH Landlock write-block AND Seccomp-BPF
        let mut sys_ro = MockSys::default();
        sys_ro.stdin = b"hello\n".to_vec();
        let ctx_cat = DispatchContext::from_invoked(b"cat");
        assert_eq!(enforce_and_dispatch(&ctx_cat, b"cat", b"cat", &[], &mut sys_ro), Some(0));
        assert_eq!(sys_ro.stdout, b"hello\n");
        assert_eq!(sys_ro.landlock_rules_applied.len(), 1);
        assert_eq!(sys_ro.landlock_rules_applied[0].0, LANDLOCK_FS_WRITE_MUTATE_MASK);
        assert!(sys_ro.landlock_rules_applied[0].1.is_empty());
        assert_eq!(sys_ro.seccomp_filters_applied.len(), 1);
        assert_eq!(
            sys_ro.seccomp_filters_applied[0],
            build_seccomp_bpf(SandboxProfile::FilesystemReader)
        );

        // 3. Unrestricted wrapper (`env`) does not poison child processes in Auto mode
        let mut sys_env = MockSys::default();
        let ctx_env = DispatchContext::from_invoked(b"env");
        assert_eq!(
            enforce_and_dispatch(&ctx_env, b"env", b"env", &[], &mut sys_env),
            Some(0)
        );
        assert!(sys_env.seccomp_filters_applied.is_empty());

        // 4. Auto mode degrades gracefully on ENOSYS (38) but fails closed on hard error (EFAULT=14)
        let mut sys_enosys = MockSys::default();
        sys_enosys.seccomp_err = Some((b"nosys", 38));
        sys_enosys.landlock_err = Some((b"nosys", 38));
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys_enosys), Some(0));

        let mut sys_hard = MockSys::default();
        sys_hard.seccomp_err = Some((b"bad fault", 14));
        assert_eq!(enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys_hard), Some(126));

        // 5. Strict mode (`RUSTBOX_SANDBOX=strict`) fails closed even on ENOSYS/EOPNOTSUPP!
        let mut sys_strict_seccomp = MockSys::default();
        sys_strict_seccomp.env.push((SANDBOX_MODE_ENV.to_vec(), b"strict".to_vec()));
        sys_strict_seccomp.seccomp_err = Some((b"seccomp unsupported", 38));
        assert_eq!(
            enforce_and_dispatch(&ctx, b"true", b"true", &[], &mut sys_strict_seccomp),
            Some(126)
        );

        let mut sys_strict_ll = MockSys::default();
        sys_strict_ll.env.push((SANDBOX_MODE_ENV.to_vec(), b"strict".to_vec()));
        sys_strict_ll.landlock_err = Some((b"landlock unsupported", 95));
        assert_eq!(
            enforce_and_dispatch(&ctx_cat, b"cat", b"cat", &[], &mut sys_strict_ll),
            Some(126)
        );
    }

    #[test]
    fn capability_only_nonroot_elevation_is_dropped_and_sanitized_n76() {
        // Non-root process with equal ruid/euid/suid and AT_SECURE=false, but ambient/inherited
        // CAP_SYS_ADMIN (bit 21) present (N76): MUST drop all caps, sanitize env, close extra fds!
        let mut sys = MockSys::default();
        sys.uid = 1000;
        sys.euid = 1000;
        sys.suid = Some(1000);
        sys.gid = 1000;
        sys.egid = 1000;
        sys.sgid = Some(1000);
        sys.at_secure = Some(false);
        sys.caps = [(1 << 21, 1 << 21, 1 << 21), (0, 0, 0)];
        sys.env = vec![
            (b"LD_PRELOAD".to_vec(), b"/tmp/inject.so".to_vec()),
            (b"IFS".to_vec(), b"/".to_vec()),
            (b"PATH".to_vec(), b".:/usr/bin".to_vec()),
        ];
        sys.open_fds.insert(
            9,
            MockFdState {
                path: b"/tmp/leaked_cap_fd".to_vec(),
                readable: true,
                ..MockFdState::default()
            },
        );

        // Even `env` (which has EnvClass::Inherit + close_extra_fds=false) MUST drop caps,
        // sanitize env, and close fds when launched with unexpected capabilities!
        let ctx_env = DispatchContext::from_invoked(b"env");
        assert_eq!(
            enforce_and_dispatch(&ctx_env, b"env", b"env", &[], &mut sys),
            Some(0)
        );
        assert!(sys.ambient_caps_cleared);
        assert_eq!(sys.caps, [(0, 0, 0), (0, 0, 0)]);
        assert!(sys.no_new_privs);
        assert_eq!(sys.closed_fds_from, Some(3));
        assert!(!sys.open_fds.contains_key(&9));
        assert_eq!(sys.env_var(b"LD_PRELOAD"), None);
        assert_eq!(sys.env_var(b"IFS"), None);
        assert_eq!(sys.env_var(b"PATH"), Some(b"/usr/bin".to_vec()));

        // Silent no-op capset on capability-only elevation MUST fail closed with exit 126!
        let mut sys_bad = MockSys::default();
        sys_bad.uid = 1000;
        sys_bad.euid = 1000;
        sys_bad.suid = Some(1000);
        sys_bad.at_secure = Some(false);
        sys_bad.caps = [(1 << 21, 1 << 21, 0), (0, 0, 0)];
        sys_bad.capset_silent_noop = true;
        let ctx_t = DispatchContext::from_invoked(b"true");
        assert_eq!(
            enforce_and_dispatch(&ctx_t, b"true", b"true", &[], &mut sys_bad),
            Some(126)
        );
    }
}
