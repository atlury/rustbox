// SPDX-License-Identifier: GPL-3.0-or-later
// AUTO-GENERATED from specs/applet-security-manifest.json by scripts/gen_security_manifest.py.
// Do not hand-edit this file.

use rustbox_sys::Sys;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivilegeClass {
    UnprivilegedOnly,
    RootOptional,
    RootRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionClass {
    InProcessRequired,
    InProcessSafe,
    ExecSelf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallClass {
    PureFilter,
    FilesystemReader,
    FilesystemWriter,
    BuildTool,
    ArchiveTool,
    ProcessInspector,
    BlockInspector,
    BlockMutator,
    MountAdmin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandlockClass {
    NonePure,
    ReadOnlyInputs,
    WriteTargets,
    ArchiveExtract,
    NonePrivilegedMount,
    NoneRawBlock,
    NoneProcessControl,
    NoneExecChildren,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildClass {
    NoChild,
    FixedChildList,
    UnrestrictedReviewed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvClass {
    Inherit,
    Sanitized,
    ExactAllowlist,
    Empty,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaturityClass {
    Experimental,
    Quarantined,
    Verified,
    Releasable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputLimitsPolicy {
    pub max_item_bytes: u64,
    pub max_nesting: u32,
    pub max_entries: u64,
    pub max_expansion_ratio: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppletPolicy {
    pub canonical: &'static str,
    pub family: &'static str,
    pub maturity: MaturityClass,
    pub privilege: PrivilegeClass,
    pub execution: ExecutionClass,
    pub syscall: SyscallClass,
    pub landlock: LandlockClass,
    pub child: ChildClass,
    pub env: EnvClass,
    pub close_extra_fds: bool,
    pub cloexec_internal: bool,
    pub limits: InputLimitsPolicy,
}

pub type NativeAppletFn = fn(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32;

pub struct NativeApplet {
    pub name: &'static str,
    pub run: NativeAppletFn,
    pub policy: AppletPolicy,
}

pub const fn active_profile_name() -> &'static str {
    #[cfg(feature = "profile-audit-all")]
    { return "audit-all"; }
    #[cfg(all(not(feature = "profile-audit-all"), feature = "profile-rustbox-target"))]
    { return "rustbox-target"; }
    #[cfg(all(not(feature = "profile-rustbox-target"), feature = "profile-kernel-builder"))]
    { return "kernel-builder"; }
    #[cfg(all(not(feature = "profile-rustbox-target"), not(feature = "profile-kernel-builder"), feature = "profile-modern-storage"))]
    { return "modern-storage"; }
    #[cfg(not(any(feature = "profile-audit-all", feature = "profile-rustbox-target", feature = "profile-kernel-builder", feature = "profile-modern-storage")))]
    { return "custom-minimal"; }
}

// Feature-gated applet and shared-helper modules (S-03: unselected families are not compiled or linked).
#[cfg(feature = "fam-acl-attr")]
pub mod acl_tools;
#[cfg(feature = "fam-acl-attr")]
pub mod attr_tools;
#[cfg(feature = "fam-coreutils")]
pub mod b2sum;
#[cfg(feature = "fam-coreutils")]
pub mod base32;
#[cfg(feature = "fam-coreutils")]
pub mod base64;
#[cfg(feature = "fam-coreutils")]
pub mod basename;
#[cfg(feature = "fam-coreutils")]
pub mod basenc;
#[cfg(feature = "fam-kernel-build")]
pub mod bc_dc;
#[cfg(feature = "fam-kernel-build")]
pub(crate) mod bison_cex;
#[cfg(feature = "fam-kernel-build")]
pub mod bison_cmd;
#[cfg(feature = "fam-kernel-build")]
pub(crate) mod bison_diag;
#[cfg(feature = "fam-kernel-build")]
pub(crate) mod bison_ielr;
#[cfg(feature = "fam-storage")]
pub mod blkdiscard;
#[cfg(feature = "fam-storage")]
pub mod blkid;
#[cfg(feature = "fam-storage")]
pub mod blockdev;
#[cfg(feature = "fam-archives")]
pub mod bzip2_cmd;
#[cfg(feature = "fam-coreutils")]
pub mod cat;
#[cfg(feature = "fam-coreutils")]
pub mod chgrp;
#[cfg(feature = "fam-coreutils")]
pub mod chmod;
#[cfg(feature = "fam-coreutils")]
pub mod chown;
#[cfg(feature = "fam-coreutils")]
pub mod chown_common;
#[cfg(feature = "fam-coreutils")]
pub mod chroot;
#[cfg(feature = "fam-namespaces-admin")]
pub mod chrt;
#[cfg(feature = "fam-coreutils")]
pub mod cksum;
#[cfg(feature = "fam-sys-util")]
pub mod column;
#[cfg(feature = "fam-coreutils")]
pub mod comm;
pub mod common;
#[cfg(feature = "fam-coreutils")]
pub mod copy_common;
#[cfg(feature = "fam-coreutils")]
pub mod cp;
#[cfg(feature = "fam-archives")]
pub mod cpio;
#[cfg(feature = "fam-coreutils")]
pub mod csplit;
#[cfg(feature = "fam-coreutils")]
pub mod cut;
#[cfg(feature = "fam-coreutils")]
pub mod date;
#[cfg(feature = "fam-coreutils")]
pub mod dd;
#[cfg(feature = "fam-coreutils")]
pub mod df;
#[cfg(feature = "fam-coreutils")]
pub mod diffutils;
#[cfg(feature = "fam-coreutils")]
pub mod dircolors;
#[cfg(feature = "fam-coreutils")]
pub(crate) mod dircolors_db;
#[cfg(feature = "fam-coreutils")]
pub mod dirname;
#[cfg(feature = "fam-namespaces-admin")]
pub mod dmesg;
#[cfg(feature = "fam-coreutils")]
pub mod du;
#[cfg(feature = "fam-coreutils")]
pub mod echo;
#[cfg(feature = "fam-coreutils")]
pub mod env;
#[cfg(feature = "fam-coreutils")]
pub mod expand;
#[cfg(feature = "fam-coreutils")]
pub mod expr;
#[cfg(feature = "fam-coreutils")]
pub mod factor;
#[cfg(feature = "fam-storage")]
pub mod fallocate;
#[cfg(feature = "fam-storage")]
pub mod fdisk;
#[cfg(feature = "fam-file-magic")]
pub mod file_cmd;
#[cfg(feature = "fam-storage")]
pub mod findfs;
#[cfg(feature = "fam-storage")]
pub mod findmnt;
#[cfg(feature = "fam-kernel-build")]
pub mod findutils;
#[cfg(feature = "fam-kernel-build")]
pub mod flex_cmd;
#[cfg(feature = "fam-sys-util")]
pub mod flock;
#[cfg(feature = "fam-coreutils")]
pub mod fmt;
#[cfg(feature = "fam-coreutils")]
pub mod fold;
#[cfg(feature = "fam-storage")]
pub mod fsfreeze;
#[cfg(feature = "fam-storage")]
pub mod fstrim;
#[cfg(feature = "fam-kernel-build")]
pub mod gawk;
#[cfg(feature = "fam-coreutils")]
pub mod grep;
#[cfg(feature = "fam-coreutils")]
pub mod groups;
#[cfg(feature = "fam-archives")]
pub mod gzip_cmd;
#[cfg(feature = "fam-coreutils")]
pub mod head;
#[cfg(feature = "fam-sys-util")]
pub mod hexdump;
#[cfg(feature = "fam-coreutils")]
pub mod hostid;
#[cfg(feature = "fam-coreutils")]
pub mod hostname;
#[cfg(feature = "fam-coreutils")]
pub mod id;
#[cfg(feature = "fam-coreutils")]
pub mod install;
#[cfg(feature = "fam-namespaces-admin")]
pub mod ionice;
#[cfg(feature = "fam-coreutils")]
pub mod join;
#[cfg(feature = "fam-coreutils")]
pub mod kill;
#[cfg(feature = "fam-pagers")]
pub mod less;
#[cfg(feature = "fam-coreutils")]
pub mod link;
#[cfg(feature = "fam-coreutils")]
pub mod ln;
#[cfg(feature = "fam-coreutils")]
pub mod logname;
#[cfg(feature = "fam-storage")]
pub mod losetup;
#[cfg(feature = "fam-coreutils")]
pub mod ls;
#[cfg(feature = "fam-storage")]
pub mod lsblk;
#[cfg(feature = "fam-namespaces-admin")]
pub mod lscpu;
#[cfg(feature = "fam-namespaces-admin")]
pub mod lsmem;
#[cfg(feature = "fam-namespaces-admin")]
pub mod lsns;
#[cfg(feature = "fam-archives")]
pub mod lz4_cmd;
#[cfg(feature = "fam-kernel-build")]
pub mod m4;
#[cfg(feature = "fam-coreutils")]
pub mod mkdir;
#[cfg(feature = "fam-coreutils")]
pub mod mkfifo;
#[cfg(feature = "fam-coreutils")]
pub mod mknod;
#[cfg(feature = "fam-storage")]
pub mod mkswap;
#[cfg(feature = "fam-coreutils")]
pub mod mktemp;
#[cfg(feature = "fam-pagers")]
pub mod more;
#[cfg(feature = "fam-storage")]
pub mod mount;
#[cfg(feature = "fam-storage")]
pub mod mountpoint;
#[cfg(feature = "fam-coreutils")]
pub mod mv;
#[cfg(feature = "fam-coreutils")]
pub mod nice;
#[cfg(feature = "fam-coreutils")]
pub mod nl;
#[cfg(feature = "fam-coreutils")]
pub mod nohup;
#[cfg(feature = "fam-coreutils")]
pub mod nproc;
#[cfg(feature = "fam-namespaces-admin")]
pub mod nsenter;
#[cfg(feature = "fam-coreutils")]
pub mod numfmt;
#[cfg(feature = "fam-coreutils")]
pub mod od;
#[cfg(feature = "fam-coreutils")]
pub mod paste;
#[cfg(feature = "fam-kernel-build")]
pub mod patch;
#[cfg(feature = "fam-coreutils")]
pub mod pathchk;
#[cfg(feature = "fam-coreutils")]
pub mod pinky;
#[cfg(feature = "fam-namespaces-admin")]
pub mod pivot_root;
#[cfg(feature = "fam-kernel-build")]
pub mod pkgconf;
#[cfg(feature = "fam-kernel-build")]
pub mod posix_bintools;
#[cfg(feature = "fam-kernel-build")]
pub mod posix_make;
#[cfg(feature = "fam-coreutils")]
pub mod posix_shell;
#[cfg(feature = "fam-coreutils")]
pub mod pr;
#[cfg(feature = "fam-coreutils")]
pub mod printenv;
#[cfg(feature = "fam-coreutils")]
pub mod printf;
#[cfg(feature = "fam-namespaces-admin")]
pub mod prlimit;
#[cfg(feature = "fam-coreutils")]
pub mod ptx;
#[cfg(feature = "fam-coreutils")]
pub mod pwd;
#[cfg(feature = "fam-kernel-build")]
pub mod readelf;
#[cfg(feature = "fam-coreutils")]
pub mod readlink;
#[cfg(feature = "fam-coreutils")]
pub mod realpath;
#[cfg(feature = "fam-sys-util")]
pub mod rev;
#[cfg(feature = "fam-coreutils")]
pub mod rm;
#[cfg(feature = "fam-coreutils")]
pub mod rmdir;
#[cfg(feature = "fam-coreutils")]
pub mod sed;
#[cfg(feature = "fam-coreutils")]
pub mod seq;
#[cfg(feature = "fam-namespaces-admin")]
pub mod setpriv;
#[cfg(feature = "fam-sys-util")]
pub mod setsid;
#[cfg(feature = "fam-storage")]
pub mod sfdisk;
#[cfg(feature = "fam-coreutils")]
pub mod shred;
#[cfg(feature = "fam-coreutils")]
pub mod shuf;
#[cfg(feature = "fam-coreutils")]
pub mod sleep;
#[cfg(feature = "fam-coreutils")]
pub mod sort;
#[cfg(feature = "fam-coreutils")]
pub mod split;
#[cfg(feature = "fam-coreutils")]
pub mod stat;
#[cfg(feature = "fam-coreutils")]
pub mod stdbuf;
#[cfg(feature = "fam-coreutils")]
pub mod stty;
#[cfg(feature = "fam-coreutils")]
pub mod sum;
#[cfg(feature = "fam-storage")]
pub mod swapoff;
#[cfg(feature = "fam-storage")]
pub mod swapon;
#[cfg(feature = "fam-namespaces-admin")]
pub mod switch_root;
#[cfg(feature = "fam-coreutils")]
pub mod sync;
#[cfg(feature = "fam-coreutils")]
pub mod tac;
#[cfg(feature = "fam-coreutils")]
pub mod tail;
#[cfg(feature = "fam-archives")]
pub mod tar;
#[cfg(feature = "fam-archives")]
pub(crate) mod tar_inc;
#[cfg(feature = "fam-namespaces-admin")]
pub mod taskset;
#[cfg(feature = "fam-coreutils")]
pub mod tee;
#[cfg(feature = "fam-coreutils")]
pub mod test_applet;
#[cfg(feature = "fam-coreutils")]
pub mod timeout;
#[cfg(feature = "fam-coreutils")]
pub mod touch;
#[cfg(feature = "fam-coreutils")]
pub mod tr;
#[cfg(feature = "fam-coreutils")]
pub mod true_false;
#[cfg(feature = "fam-coreutils")]
pub mod truncate;
#[cfg(feature = "fam-coreutils")]
pub mod tsort;
#[cfg(feature = "fam-coreutils")]
pub mod tty;
#[cfg(feature = "fam-coreutils")]
pub mod ul_getopt;
#[cfg(feature = "fam-coreutils")]
pub mod ul_kill;
#[cfg(feature = "fam-storage")]
pub mod umount;
#[cfg(feature = "fam-coreutils")]
pub mod uname_arch;
#[cfg(feature = "fam-coreutils")]
pub mod unexpand;
#[cfg(feature = "fam-coreutils")]
pub mod uniq;
#[cfg(feature = "fam-coreutils")]
pub mod unlink;
#[cfg(feature = "fam-namespaces-admin")]
pub mod unshare;
#[cfg(feature = "fam-coreutils")]
pub mod uptime;
#[cfg(feature = "fam-coreutils")]
pub mod users;
#[cfg(feature = "fam-sys-util")]
pub mod uuidgen;
#[cfg(feature = "fam-sys-util")]
pub mod uuidparse;
#[cfg(feature = "fam-kernel-build")]
pub mod wave27_catalog;
#[cfg(any(feature = "fam-archives", feature = "fam-kernel-build"))]
pub mod wave28_catalog;
#[cfg(feature = "fam-file-magic")]
pub mod wave30_catalog;
#[cfg(feature = "fam-archives")]
pub mod wave31_catalog;
#[cfg(feature = "fam-kernel-build")]
pub mod wave32_catalog;
#[cfg(feature = "fam-kernel-build")]
pub mod wave32_data;
#[cfg(feature = "fam-coreutils")]
pub mod wc;
#[cfg(feature = "fam-coreutils")]
pub mod who;
#[cfg(feature = "fam-coreutils")]
pub mod whoami;
#[cfg(feature = "fam-storage")]
pub mod wipefs;
#[cfg(feature = "fam-archives")]
pub mod xz_cmd;
#[cfg(feature = "fam-coreutils")]
pub mod yes;
#[cfg(feature = "fam-archives")]
pub mod zstd_cmd;

// Sorted registry with mandatory immutable AppletPolicy per compiled applet (S-01, S-02).
pub static NATIVE_APPLETS: &[NativeApplet] = &[
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: ".", run: posix_shell::run_dot, policy: AppletPolicy { canonical: ".", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: ":", run: posix_shell::run_colon, policy: AppletPolicy { canonical: ":", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "[", run: test_applet::run_bracket, policy: AppletPolicy { canonical: "test", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "alias", run: posix_shell::run_alias, policy: AppletPolicy { canonical: "alias", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "ar", run: posix_bintools::run_ar, policy: AppletPolicy { canonical: "ar", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "arch", run: uname_arch::run_arch, policy: AppletPolicy { canonical: "uname", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "attr", run: attr_tools::run_attr, policy: AppletPolicy { canonical: "attr", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "awk", run: gawk::run_gawk_applet, policy: AppletPolicy { canonical: "awk", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "b2sum", run: b2sum::run, policy: AppletPolicy { canonical: "b2sum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "base32", run: base32::run, policy: AppletPolicy { canonical: "base32", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "base64", run: base64::run, policy: AppletPolicy { canonical: "base64", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "basename", run: basename::run, policy: AppletPolicy { canonical: "basename", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "basenc", run: basenc::run, policy: AppletPolicy { canonical: "basenc", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "bc", run: bc_dc::run_bc_applet, policy: AppletPolicy { canonical: "bc", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "bg", run: posix_shell::run_bg, policy: AppletPolicy { canonical: "bg", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "bison", run: bison_cmd::run_bison, policy: AppletPolicy { canonical: "bison", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "blkdiscard", run: blkdiscard::run, policy: AppletPolicy { canonical: "blkdiscard", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "blkid", run: blkid::run, policy: AppletPolicy { canonical: "blkid", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "blockdev", run: blockdev::run, policy: AppletPolicy { canonical: "blockdev", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "bomtool", run: pkgconf::run_bomtool, policy: AppletPolicy { canonical: "bomtool", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "break", run: posix_shell::run_break, policy: AppletPolicy { canonical: "break", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "bunzip2", run: bzip2_cmd::run_bunzip2, policy: AppletPolicy { canonical: "bzip2", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "bzcat", run: bzip2_cmd::run_bzcat, policy: AppletPolicy { canonical: "bzip2", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "bzip2", run: bzip2_cmd::run_bzip2, policy: AppletPolicy { canonical: "bzip2", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cat", run: cat::run, policy: AppletPolicy { canonical: "cat", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cd", run: posix_shell::run_cd, policy: AppletPolicy { canonical: "cd", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "chacl", run: acl_tools::run_chacl, policy: AppletPolicy { canonical: "chacl", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "chgrp", run: chgrp::run, policy: AppletPolicy { canonical: "chgrp", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "chmod", run: chmod::run, policy: AppletPolicy { canonical: "chmod", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "chown", run: chown::run, policy: AppletPolicy { canonical: "chown", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "chroot", run: chroot::run, policy: AppletPolicy { canonical: "chroot", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "chrt", run: chrt::run, policy: AppletPolicy { canonical: "chrt", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cksum", run: cksum::run, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cmp", run: diffutils::run_cmp, policy: AppletPolicy { canonical: "cmp", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "colon", run: posix_shell::run_colon, policy: AppletPolicy { canonical: ":", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "column", run: column::run, policy: AppletPolicy { canonical: "column", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "comm", run: comm::run, policy: AppletPolicy { canonical: "comm", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "command", run: posix_shell::run_command, policy: AppletPolicy { canonical: "command", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "continue", run: posix_shell::run_continue, policy: AppletPolicy { canonical: "continue", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cp", run: cp::run, policy: AppletPolicy { canonical: "cp", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "cpio", run: cpio::run_cpio, policy: AppletPolicy { canonical: "cpio", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "csplit", run: csplit::run, policy: AppletPolicy { canonical: "csplit", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "cut", run: cut::run, policy: AppletPolicy { canonical: "cut", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "date", run: date::run, policy: AppletPolicy { canonical: "date", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "dc", run: bc_dc::run_dc_applet, policy: AppletPolicy { canonical: "dc", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "dd", run: dd::run, policy: AppletPolicy { canonical: "dd", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "df", run: df::run, policy: AppletPolicy { canonical: "df", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "diff", run: diffutils::run_diff, policy: AppletPolicy { canonical: "diff", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "diff3", run: diffutils::run_diff3, policy: AppletPolicy { canonical: "diff3", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "dir", run: ls::run_dir, policy: AppletPolicy { canonical: "ls", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "dircolors", run: dircolors::run, policy: AppletPolicy { canonical: "dircolors", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "dirname", run: dirname::run, policy: AppletPolicy { canonical: "dirname", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "dmesg", run: dmesg::run, policy: AppletPolicy { canonical: "dmesg", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "dot", run: posix_shell::run_dot, policy: AppletPolicy { canonical: ".", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "du", run: du::run, policy: AppletPolicy { canonical: "du", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "echo", run: echo::run, policy: AppletPolicy { canonical: "echo", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "egrep", run: grep::run_egrep, policy: AppletPolicy { canonical: "grep", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "env", run: env::run, policy: AppletPolicy { canonical: "env", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "eval", run: posix_shell::run_eval, policy: AppletPolicy { canonical: "eval", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "exec", run: posix_shell::run_exec, policy: AppletPolicy { canonical: "exec", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "exit", run: posix_shell::run_exit, policy: AppletPolicy { canonical: "exit", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "expand", run: expand::run, policy: AppletPolicy { canonical: "expand", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "export", run: posix_shell::run_export, policy: AppletPolicy { canonical: "export", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "expr", run: expr::run, policy: AppletPolicy { canonical: "expr", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "factor", run: factor::run, policy: AppletPolicy { canonical: "factor", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "fallocate", run: fallocate::run, policy: AppletPolicy { canonical: "fallocate", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "false", run: true_false::run_false, policy: AppletPolicy { canonical: "false", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "fc", run: posix_shell::run_fc, policy: AppletPolicy { canonical: "fc", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "fdisk", run: fdisk::run, policy: AppletPolicy { canonical: "fdisk", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "fg", run: posix_shell::run_fg, policy: AppletPolicy { canonical: "fg", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "fgrep", run: grep::run_fgrep, policy: AppletPolicy { canonical: "grep", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-file-magic")]
    NativeApplet { name: "file", run: file_cmd::run_file, policy: AppletPolicy { canonical: "file", family: "fam-file-magic", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "find", run: findutils::run_find_applet, policy: AppletPolicy { canonical: "find", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "findfs", run: findfs::run, policy: AppletPolicy { canonical: "findfs", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "findmnt", run: findmnt::run, policy: AppletPolicy { canonical: "findmnt", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "flex", run: flex_cmd::run_flex, policy: AppletPolicy { canonical: "flex", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "flex++", run: flex_cmd::run_flexpp, policy: AppletPolicy { canonical: "flex", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "flock", run: flock::run, policy: AppletPolicy { canonical: "flock", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "fmt", run: fmt::run, policy: AppletPolicy { canonical: "fmt", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "fold", run: fold::run, policy: AppletPolicy { canonical: "fold", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "fsfreeze", run: fsfreeze::run, policy: AppletPolicy { canonical: "fsfreeze", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "fstrim", run: fstrim::run, policy: AppletPolicy { canonical: "fstrim", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "gawk", run: gawk::run_gawk_applet, policy: AppletPolicy { canonical: "awk", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "gawkbug", run: gawk::run_gawkbug_applet, policy: AppletPolicy { canonical: "gawkbug", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "getfacl", run: acl_tools::run_getfacl, policy: AppletPolicy { canonical: "getfacl", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "getfattr", run: attr_tools::run_getfattr, policy: AppletPolicy { canonical: "getfattr", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "getopt", run: ul_getopt::run, policy: AppletPolicy { canonical: "getopt", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "getopts", run: posix_shell::run_getopts, policy: AppletPolicy { canonical: "getopts", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "grep", run: grep::run_grep, policy: AppletPolicy { canonical: "grep", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "groups", run: groups::run, policy: AppletPolicy { canonical: "groups", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "gunzip", run: gzip_cmd::run_gunzip, policy: AppletPolicy { canonical: "gzip", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "gzexe", run: gzip_cmd::run_gzexe, policy: AppletPolicy { canonical: "gzexe", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "gzip", run: gzip_cmd::run_gzip, policy: AppletPolicy { canonical: "gzip", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "hash", run: posix_shell::run_hash, policy: AppletPolicy { canonical: "hash", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "head", run: head::run, policy: AppletPolicy { canonical: "head", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "hexdump", run: hexdump::run, policy: AppletPolicy { canonical: "hexdump", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "hostid", run: hostid::run, policy: AppletPolicy { canonical: "hostid", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "hostname", run: hostname::run, policy: AppletPolicy { canonical: "hostname", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "id", run: id::run, policy: AppletPolicy { canonical: "id", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "install", run: install::run, policy: AppletPolicy { canonical: "install", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "ionice", run: ionice::run, policy: AppletPolicy { canonical: "ionice", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "jobs", run: posix_shell::run_jobs, policy: AppletPolicy { canonical: "jobs", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "join", run: join::run, policy: AppletPolicy { canonical: "join", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "kill", run: kill::run, policy: AppletPolicy { canonical: "kill", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-pagers")]
    NativeApplet { name: "less", run: less::run_less, policy: AppletPolicy { canonical: "less", family: "fam-pagers", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-pagers")]
    NativeApplet { name: "lessecho", run: less::run_lessecho, policy: AppletPolicy { canonical: "lessecho", family: "fam-pagers", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "lex", run: flex_cmd::run_lex, policy: AppletPolicy { canonical: "flex", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "link", run: link::run, policy: AppletPolicy { canonical: "link", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "ln", run: ln::run, policy: AppletPolicy { canonical: "ln", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "locate", run: findutils::run_locate_applet, policy: AppletPolicy { canonical: "locate", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "logname", run: logname::run, policy: AppletPolicy { canonical: "logname", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "losetup", run: losetup::run, policy: AppletPolicy { canonical: "losetup", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "ls", run: ls::run_ls, policy: AppletPolicy { canonical: "ls", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "lsblk", run: lsblk::run, policy: AppletPolicy { canonical: "lsblk", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "lscpu", run: lscpu::run, policy: AppletPolicy { canonical: "lscpu", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "lsmem", run: lsmem::run, policy: AppletPolicy { canonical: "lsmem", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "lsns", run: lsns::run, policy: AppletPolicy { canonical: "lsns", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lz4", run: lz4_cmd::run_lz4_bin, policy: AppletPolicy { canonical: "lz4", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lz4c", run: lz4_cmd::run_lz4c, policy: AppletPolicy { canonical: "lz4", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lz4cat", run: lz4_cmd::run_lz4cat, policy: AppletPolicy { canonical: "lz4", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzcat", run: xz_cmd::run_lzcat, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzcmp", run: xz_cmd::run_lzcmp, policy: AppletPolicy { canonical: "xzdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzdiff", run: xz_cmd::run_lzdiff, policy: AppletPolicy { canonical: "xzdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzegrep", run: xz_cmd::run_lzegrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzfgrep", run: xz_cmd::run_lzfgrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzgrep", run: xz_cmd::run_lzgrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzless", run: xz_cmd::run_lzless, policy: AppletPolicy { canonical: "xzless", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzma", run: xz_cmd::run_lzma, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzmadec", run: xz_cmd::run_lzmadec, policy: AppletPolicy { canonical: "xzdec", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzmainfo", run: xz_cmd::run_lzmainfo, policy: AppletPolicy { canonical: "lzmainfo", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "lzmore", run: xz_cmd::run_lzmore, policy: AppletPolicy { canonical: "xzmore", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "m4", run: m4::run, policy: AppletPolicy { canonical: "m4", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "make", run: posix_make::run, policy: AppletPolicy { canonical: "make", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "md5sum", run: cksum::run_md5sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "mkdir", run: mkdir::run, policy: AppletPolicy { canonical: "mkdir", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "mkfifo", run: mkfifo::run, policy: AppletPolicy { canonical: "mkfifo", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "mknod", run: mknod::run, policy: AppletPolicy { canonical: "mknod", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "mkswap", run: mkswap::run, policy: AppletPolicy { canonical: "mkswap", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "mktemp", run: mktemp::run, policy: AppletPolicy { canonical: "mktemp", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-pagers")]
    NativeApplet { name: "more", run: more::run, policy: AppletPolicy { canonical: "more", family: "fam-pagers", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "mount", run: mount::run, policy: AppletPolicy { canonical: "mount", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "mountpoint", run: mountpoint::run, policy: AppletPolicy { canonical: "mountpoint", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "mv", run: mv::run, policy: AppletPolicy { canonical: "mv", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "nice", run: nice::run, policy: AppletPolicy { canonical: "nice", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "nl", run: nl::run, policy: AppletPolicy { canonical: "nl", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "nm", run: posix_bintools::run_nm, policy: AppletPolicy { canonical: "nm", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "nohup", run: nohup::run, policy: AppletPolicy { canonical: "nohup", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "nproc", run: nproc::run, policy: AppletPolicy { canonical: "nproc", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "nsenter", run: nsenter::run, policy: AppletPolicy { canonical: "nsenter", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "numfmt", run: numfmt::run, policy: AppletPolicy { canonical: "numfmt", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "od", run: od::run, policy: AppletPolicy { canonical: "od", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "paste", run: paste::run, policy: AppletPolicy { canonical: "paste", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "patch", run: patch::run, policy: AppletPolicy { canonical: "patch", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "pathchk", run: pathchk::run, policy: AppletPolicy { canonical: "pathchk", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "pccritic", run: pkgconf::run_pccritic, policy: AppletPolicy { canonical: "pccritic", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "pinky", run: pinky::run, policy: AppletPolicy { canonical: "pinky", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "pivot_root", run: pivot_root::run, policy: AppletPolicy { canonical: "pivot_root", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "pkg-config", run: pkgconf::run_pkgconf, policy: AppletPolicy { canonical: "pkgconf", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "pkgconf", run: pkgconf::run_pkgconf, policy: AppletPolicy { canonical: "pkgconf", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "pr", run: pr::run, policy: AppletPolicy { canonical: "pr", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "printenv", run: printenv::run, policy: AppletPolicy { canonical: "printenv", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "printf", run: printf::run, policy: AppletPolicy { canonical: "printf", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "prlimit", run: prlimit::run, policy: AppletPolicy { canonical: "prlimit", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "ptx", run: ptx::run, policy: AppletPolicy { canonical: "ptx", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "pwd", run: pwd::run, policy: AppletPolicy { canonical: "pwd", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "read", run: posix_shell::run_read, policy: AppletPolicy { canonical: "read", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "readelf", run: readelf::run_readelf, policy: AppletPolicy { canonical: "readelf", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "readlink", run: readlink::run, policy: AppletPolicy { canonical: "readlink", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "readonly", run: posix_shell::run_readonly, policy: AppletPolicy { canonical: "readonly", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "realpath", run: realpath::run, policy: AppletPolicy { canonical: "realpath", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "return", run: posix_shell::run_return, policy: AppletPolicy { canonical: "return", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "rev", run: rev::run, policy: AppletPolicy { canonical: "rev", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "rm", run: rm::run, policy: AppletPolicy { canonical: "rm", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "rmdir", run: rmdir::run, policy: AppletPolicy { canonical: "rmdir", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "rmt", run: tar::run_rmt_applet, policy: AppletPolicy { canonical: "rmt", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sdiff", run: diffutils::run_sdiff, policy: AppletPolicy { canonical: "sdiff", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sed", run: sed::run, policy: AppletPolicy { canonical: "sed", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "seq", run: seq::run, policy: AppletPolicy { canonical: "seq", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "set", run: posix_shell::run_set, policy: AppletPolicy { canonical: "set", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "setfacl", run: acl_tools::run_setfacl, policy: AppletPolicy { canonical: "setfacl", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-acl-attr")]
    NativeApplet { name: "setfattr", run: attr_tools::run_setfattr, policy: AppletPolicy { canonical: "setfattr", family: "fam-acl-attr", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "setpriv", run: setpriv::run, policy: AppletPolicy { canonical: "setpriv", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "setsid", run: setsid::run, policy: AppletPolicy { canonical: "setsid", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "sfdisk", run: sfdisk::run, policy: AppletPolicy { canonical: "sfdisk", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sh", run: posix_shell::run_sh, policy: AppletPolicy { canonical: "sh", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sha1sum", run: cksum::run_sha1sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sha224sum", run: cksum::run_sha224sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sha256sum", run: cksum::run_sha256sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sha384sum", run: cksum::run_sha384sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sha512sum", run: cksum::run_sha512sum, policy: AppletPolicy { canonical: "cksum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "shift", run: posix_shell::run_shift, policy: AppletPolicy { canonical: "shift", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "shred", run: shred::run, policy: AppletPolicy { canonical: "shred", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "shuf", run: shuf::run, policy: AppletPolicy { canonical: "shuf", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sleep", run: sleep::run, policy: AppletPolicy { canonical: "sleep", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sort", run: sort::run, policy: AppletPolicy { canonical: "sort", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "spdxtool", run: pkgconf::run_spdxtool, policy: AppletPolicy { canonical: "spdxtool", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "split", run: split::run, policy: AppletPolicy { canonical: "split", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "stat", run: stat::run, policy: AppletPolicy { canonical: "stat", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "stdbuf", run: stdbuf::run, policy: AppletPolicy { canonical: "stdbuf", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "strings", run: posix_bintools::run_strings, policy: AppletPolicy { canonical: "strings", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "strip", run: posix_bintools::run_strip, policy: AppletPolicy { canonical: "strip", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "stty", run: stty::run, policy: AppletPolicy { canonical: "stty", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 32, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sum", run: sum::run, policy: AppletPolicy { canonical: "sum", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "swapoff", run: swapoff::run, policy: AppletPolicy { canonical: "swapoff", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "swapon", run: swapon::run, policy: AppletPolicy { canonical: "swapon", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "switch_root", run: switch_root::run, policy: AppletPolicy { canonical: "switch_root", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "sync", run: sync::run, policy: AppletPolicy { canonical: "sync", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tac", run: tac::run, policy: AppletPolicy { canonical: "tac", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tail", run: tail::run, policy: AppletPolicy { canonical: "tail", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "tar", run: tar::run_tar_applet, policy: AppletPolicy { canonical: "tar", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "taskset", run: taskset::run, policy: AppletPolicy { canonical: "taskset", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tee", run: tee::run, policy: AppletPolicy { canonical: "tee", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "test", run: test_applet::run, policy: AppletPolicy { canonical: "test", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "timeout", run: timeout::run, policy: AppletPolicy { canonical: "timeout", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "times", run: posix_shell::run_times, policy: AppletPolicy { canonical: "times", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "touch", run: touch::run, policy: AppletPolicy { canonical: "touch", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tr", run: tr::run, policy: AppletPolicy { canonical: "tr", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "trap", run: posix_shell::run_trap, policy: AppletPolicy { canonical: "trap", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "true", run: true_false::run_true, policy: AppletPolicy { canonical: "true", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessSafe, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "truncate", run: truncate::run, policy: AppletPolicy { canonical: "truncate", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tsort", run: tsort::run, policy: AppletPolicy { canonical: "tsort", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "tty", run: tty::run, policy: AppletPolicy { canonical: "tty", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "type", run: posix_shell::run_type, policy: AppletPolicy { canonical: "type", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "ulimit", run: posix_shell::run_ulimit, policy: AppletPolicy { canonical: "ulimit", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "umask", run: posix_shell::run_umask, policy: AppletPolicy { canonical: "umask", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "umount", run: umount::run, policy: AppletPolicy { canonical: "umount", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootRequired, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "unalias", run: posix_shell::run_unalias, policy: AppletPolicy { canonical: "unalias", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "uname", run: uname_arch::run_uname, policy: AppletPolicy { canonical: "uname", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "uncompress", run: gzip_cmd::run_uncompress, policy: AppletPolicy { canonical: "gzip", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "unexpand", run: unexpand::run, policy: AppletPolicy { canonical: "unexpand", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "uniq", run: uniq::run, policy: AppletPolicy { canonical: "uniq", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "unlink", run: unlink::run, policy: AppletPolicy { canonical: "unlink", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "unlz4", run: lz4_cmd::run_unlz4, policy: AppletPolicy { canonical: "lz4", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "unlzma", run: xz_cmd::run_unlzma, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "unset", run: posix_shell::run_unset, policy: AppletPolicy { canonical: "unset", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-namespaces-admin")]
    NativeApplet { name: "unshare", run: unshare::run, policy: AppletPolicy { canonical: "unshare", family: "fam-namespaces-admin", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::MountAdmin, landlock: LandlockClass::NonePrivilegedMount, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 4194304, max_nesting: 64, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "unxz", run: xz_cmd::run_unxz, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "unzstd", run: zstd_cmd::run_unzstd, policy: AppletPolicy { canonical: "zstd", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "updatedb", run: findutils::run_updatedb_applet, policy: AppletPolicy { canonical: "updatedb", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemWriter, landlock: LandlockClass::WriteTargets, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "uptime", run: uptime::run, policy: AppletPolicy { canonical: "uptime", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "users", run: users::run, policy: AppletPolicy { canonical: "users", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "util-linux-kill", run: ul_kill::run, policy: AppletPolicy { canonical: "kill", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ProcessInspector, landlock: LandlockClass::NoneProcessControl, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 1048576, max_nesting: 32, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "uuidgen", run: uuidgen::run, policy: AppletPolicy { canonical: "uuidgen", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-sys-util")]
    NativeApplet { name: "uuidparse", run: uuidparse::run, policy: AppletPolicy { canonical: "uuidparse", family: "fam-sys-util", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "vdir", run: ls::run_vdir, policy: AppletPolicy { canonical: "ls", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "wait", run: posix_shell::run_wait, policy: AppletPolicy { canonical: "wait", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::InProcessRequired, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 16777216, max_nesting: 256, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "wc", run: wc::run, policy: AppletPolicy { canonical: "wc", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "who", run: who::run, policy: AppletPolicy { canonical: "who", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "whoami", run: whoami::run, policy: AppletPolicy { canonical: "whoami", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-storage")]
    NativeApplet { name: "wipefs", run: wipefs::run, policy: AppletPolicy { canonical: "wipefs", family: "fam-storage", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::RootOptional, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BlockMutator, landlock: LandlockClass::NoneRawBlock, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 64, max_entries: 4096, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "xargs", run: findutils::run_xargs_applet, policy: AppletPolicy { canonical: "xargs", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::UnrestrictedReviewed, env: EnvClass::Inherit, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xz", run: xz_cmd::run_xz, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzcat", run: xz_cmd::run_xzcat, policy: AppletPolicy { canonical: "xz", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzcmp", run: xz_cmd::run_xzcmp, policy: AppletPolicy { canonical: "xzdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzdec", run: xz_cmd::run_xzdec, policy: AppletPolicy { canonical: "xzdec", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzdiff", run: xz_cmd::run_xzdiff, policy: AppletPolicy { canonical: "xzdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzegrep", run: xz_cmd::run_xzegrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzfgrep", run: xz_cmd::run_xzfgrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzgrep", run: xz_cmd::run_xzgrep, policy: AppletPolicy { canonical: "xzgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzless", run: xz_cmd::run_xzless, policy: AppletPolicy { canonical: "xzless", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "xzmore", run: xz_cmd::run_xzmore, policy: AppletPolicy { canonical: "xzmore", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-kernel-build")]
    NativeApplet { name: "yacc", run: bison_cmd::run_yacc, policy: AppletPolicy { canonical: "bison", family: "fam-kernel-build", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::BuildTool, landlock: LandlockClass::NoneExecChildren, child: ChildClass::FixedChildList, env: EnvClass::Sanitized, close_extra_fds: false, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 512, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-coreutils")]
    NativeApplet { name: "yes", run: yes::run, policy: AppletPolicy { canonical: "yes", family: "fam-coreutils", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::PureFilter, landlock: LandlockClass::NonePure, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 67108864, max_nesting: 128, max_entries: 65536, max_expansion_ratio: 1 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zcat", run: gzip_cmd::run_zcat, policy: AppletPolicy { canonical: "gzip", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zcmp", run: gzip_cmd::run_zcmp, policy: AppletPolicy { canonical: "zdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zdiff", run: gzip_cmd::run_zdiff, policy: AppletPolicy { canonical: "zdiff", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zegrep", run: gzip_cmd::run_zegrep, policy: AppletPolicy { canonical: "zgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zfgrep", run: gzip_cmd::run_zfgrep, policy: AppletPolicy { canonical: "zgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zforce", run: gzip_cmd::run_zforce, policy: AppletPolicy { canonical: "zforce", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zgrep", run: gzip_cmd::run_zgrep, policy: AppletPolicy { canonical: "zgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zless", run: gzip_cmd::run_zless, policy: AppletPolicy { canonical: "zless", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zmore", run: gzip_cmd::run_zmore, policy: AppletPolicy { canonical: "zmore", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "znew", run: gzip_cmd::run_znew, policy: AppletPolicy { canonical: "znew", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zstd", run: zstd_cmd::run_zstd, policy: AppletPolicy { canonical: "zstd", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zstdcat", run: zstd_cmd::run_zstdcat, policy: AppletPolicy { canonical: "zstd", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zstdgrep", run: zstd_cmd::run_zstdgrep, policy: AppletPolicy { canonical: "zstdgrep", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zstdless", run: zstd_cmd::run_zstdless, policy: AppletPolicy { canonical: "zstdless", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::FilesystemReader, landlock: LandlockClass::ReadOnlyInputs, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 134217728, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 100 } } },
    #[cfg(feature = "fam-archives")]
    NativeApplet { name: "zstdmt", run: zstd_cmd::run_zstdmt, policy: AppletPolicy { canonical: "zstd", family: "fam-archives", maturity: MaturityClass::Quarantined, privilege: PrivilegeClass::UnprivilegedOnly, execution: ExecutionClass::ExecSelf, syscall: SyscallClass::ArchiveTool, landlock: LandlockClass::ArchiveExtract, child: ChildClass::NoChild, env: EnvClass::Sanitized, close_extra_fds: true, cloexec_internal: true, limits: InputLimitsPolicy { max_item_bytes: 268435456, max_nesting: 256, max_entries: 1000000, max_expansion_ratio: 1000 } } },
];
