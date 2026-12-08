// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acl_tools;
pub mod attr_tools;
pub mod b2sum;
pub mod base32;
pub mod base64;
pub mod basename;
pub mod basenc;
pub mod bc_dc;
mod bison_cex;
mod bison_diag;
mod bison_ielr;
pub mod bison_cmd;
pub mod blkdiscard;
pub mod blkid;
pub mod blockdev;
pub mod bzip2_cmd;
pub mod cat;
pub mod chgrp;
pub mod chmod;
pub mod chown;
pub mod chown_common;
pub mod chroot;
pub mod chrt;
pub mod cksum;
pub mod column;
pub mod comm;
pub mod common;
pub mod copy_common;
pub mod cp;
pub mod cpio;
pub mod csplit;
pub mod cut;
pub mod date;
pub mod dd;
pub mod df;
pub mod diffutils;
pub mod dircolors;
mod dircolors_db;
pub mod dirname;
pub mod dmesg;
pub mod du;
pub mod echo;
pub mod env;
pub mod expand;
pub mod expr;
pub mod factor;
pub mod fallocate;
pub mod fdisk;
pub mod file_cmd;
pub mod findfs;
pub mod findmnt;
pub mod findutils;
pub mod flex_cmd;
pub mod flock;
pub mod fmt;
pub mod fold;
pub mod fsfreeze;
pub mod fstrim;
pub mod gawk;
pub mod grep;
pub mod groups;
pub mod gzip_cmd;
pub mod head;
pub mod hexdump;
pub mod hostid;
pub mod hostname;
pub mod id;
pub mod install;
pub mod ionice;
pub mod join;
pub mod kill;
pub mod less;
pub mod link;
pub mod ln;
pub mod logname;
pub mod losetup;
pub mod ls;
pub mod lsblk;
pub mod lscpu;
pub mod lsmem;
pub mod lsns;
pub mod lz4_cmd;
pub mod m4;
pub mod mkdir;
pub mod mkfifo;
pub mod mknod;
pub mod mkswap;
pub mod mktemp;
pub mod more;
pub mod mount;
pub mod mountpoint;
pub mod mv;
pub mod nice;
pub mod nl;
pub mod nohup;
pub mod nproc;
pub mod nsenter;
pub mod numfmt;
pub mod od;
pub mod paste;
pub mod patch;
pub mod pathchk;
pub mod pinky;
pub mod pkgconf;
pub mod pivot_root;
pub mod posix_bintools;
pub mod posix_make;
pub mod posix_shell;
pub mod pr;
pub mod printenv;
pub mod prlimit;
pub mod printf;
pub mod ptx;
pub mod pwd;
pub mod readelf;
pub mod readlink;
pub mod realpath;
pub mod rev;
pub mod rm;
pub mod rmdir;
pub mod sed;
pub mod seq;
pub mod setpriv;
pub mod setsid;
pub mod sfdisk;
pub mod shred;
pub mod shuf;
pub mod sleep;
pub mod sort;
pub mod split;
pub mod stat;
pub mod stdbuf;
pub mod stty;
pub mod sum;
pub mod swapoff;
pub mod swapon;
pub mod switch_root;
pub mod sync;
pub mod tac;
pub mod tail;
pub mod tar;
mod tar_inc;
pub mod taskset;
pub mod tee;
pub mod test_applet;
pub mod timeout;
pub mod touch;
pub mod tr;
pub mod true_false;
pub mod truncate;
pub mod tsort;
pub mod tty;
pub mod ul_getopt;
pub mod ul_kill;
pub mod umount;
pub mod uname_arch;
pub mod unexpand;
pub mod uniq;
pub mod unlink;
pub mod unshare;
pub mod uptime;
pub mod users;
pub mod uuidgen;
pub mod uuidparse;
pub mod wave27_catalog;
pub mod wave28_catalog;
pub mod wave30_catalog;
pub mod wave31_catalog;
pub mod wave32_catalog;
pub mod wave32_data;
pub mod wc;
pub mod who;
pub mod whoami;
pub mod wipefs;
pub mod xz_cmd;
pub mod yes;
pub mod zstd_cmd;

use rustbox_sys::Sys;

pub type NativeAppletFn = fn(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32;

pub struct NativeApplet {
    pub name: &'static str,
    pub run: NativeAppletFn,
}

pub static NATIVE_APPLETS: &[NativeApplet] = &[
    NativeApplet { name: ".", run: posix_shell::run_dot },
    NativeApplet { name: ":", run: posix_shell::run_colon },
    NativeApplet { name: "[", run: test_applet::run_bracket },
    NativeApplet { name: "alias", run: posix_shell::run_alias },
    NativeApplet { name: "ar", run: posix_bintools::run_ar },
    NativeApplet { name: "arch", run: uname_arch::run_arch },
    NativeApplet { name: "attr", run: attr_tools::run_attr },
    NativeApplet { name: "awk", run: gawk::run_gawk_applet },
    NativeApplet { name: "b2sum", run: b2sum::run },
    NativeApplet { name: "base32", run: base32::run },
    NativeApplet { name: "base64", run: base64::run },
    NativeApplet { name: "basename", run: basename::run },
    NativeApplet { name: "basenc", run: basenc::run },
    NativeApplet { name: "bc", run: bc_dc::run_bc_applet },
    NativeApplet { name: "bg", run: posix_shell::run_bg },
    NativeApplet { name: "bison", run: bison_cmd::run_bison },
    NativeApplet { name: "blkdiscard", run: blkdiscard::run },
    NativeApplet { name: "blkid", run: blkid::run },
    NativeApplet { name: "blockdev", run: blockdev::run },
    NativeApplet { name: "bomtool", run: pkgconf::run_bomtool },
    NativeApplet { name: "break", run: posix_shell::run_break },
    NativeApplet { name: "bunzip2", run: bzip2_cmd::run_bunzip2 },
    NativeApplet { name: "bzcat", run: bzip2_cmd::run_bzcat },
    NativeApplet { name: "bzip2", run: bzip2_cmd::run_bzip2 },
    NativeApplet { name: "cat", run: cat::run },
    NativeApplet { name: "cd", run: posix_shell::run_cd },
    NativeApplet { name: "chacl", run: acl_tools::run_chacl },
    NativeApplet { name: "chgrp", run: chgrp::run },
    NativeApplet { name: "chmod", run: chmod::run },
    NativeApplet { name: "chown", run: chown::run },
    NativeApplet { name: "chroot", run: chroot::run },
    NativeApplet { name: "chrt", run: chrt::run },
    NativeApplet { name: "cksum", run: cksum::run },
    NativeApplet { name: "cmp", run: diffutils::run_cmp },
    NativeApplet { name: "colon", run: posix_shell::run_colon },
    NativeApplet { name: "column", run: column::run },
    NativeApplet { name: "comm", run: comm::run },
    NativeApplet { name: "command", run: posix_shell::run_command },
    NativeApplet { name: "continue", run: posix_shell::run_continue },
    NativeApplet { name: "cp", run: cp::run },
    NativeApplet { name: "cpio", run: cpio::run_cpio },
    NativeApplet { name: "csplit", run: csplit::run },
    NativeApplet { name: "cut", run: cut::run },
    NativeApplet { name: "date", run: date::run },
    NativeApplet { name: "dc", run: bc_dc::run_dc_applet },
    NativeApplet { name: "dd", run: dd::run },
    NativeApplet { name: "df", run: df::run },
    NativeApplet { name: "diff", run: diffutils::run_diff },
    NativeApplet { name: "diff3", run: diffutils::run_diff3 },
    NativeApplet { name: "dir", run: ls::run_dir },
    NativeApplet { name: "dircolors", run: dircolors::run },
    NativeApplet { name: "dirname", run: dirname::run },
    NativeApplet { name: "dmesg", run: dmesg::run },
    NativeApplet { name: "dot", run: posix_shell::run_dot },
    NativeApplet { name: "du", run: du::run },
    NativeApplet { name: "echo", run: echo::run },
    NativeApplet { name: "egrep", run: grep::run_egrep },
    NativeApplet { name: "env", run: env::run },
    NativeApplet { name: "eval", run: posix_shell::run_eval },
    NativeApplet { name: "exec", run: posix_shell::run_exec },
    NativeApplet { name: "exit", run: posix_shell::run_exit },
    NativeApplet { name: "expand", run: expand::run },
    NativeApplet { name: "export", run: posix_shell::run_export },
    NativeApplet { name: "expr", run: expr::run },
    NativeApplet { name: "factor", run: factor::run },
    NativeApplet { name: "fallocate", run: fallocate::run },
    NativeApplet { name: "false", run: true_false::run_false },
    NativeApplet { name: "fc", run: posix_shell::run_fc },
    NativeApplet { name: "fdisk", run: fdisk::run },
    NativeApplet { name: "fg", run: posix_shell::run_fg },
    NativeApplet { name: "fgrep", run: grep::run_fgrep },
    NativeApplet { name: "file", run: file_cmd::run_file },
    NativeApplet { name: "find", run: findutils::run_find_applet },
    NativeApplet { name: "findfs", run: findfs::run },
    NativeApplet { name: "findmnt", run: findmnt::run },
    NativeApplet { name: "flex", run: flex_cmd::run_flex },
    NativeApplet { name: "flex++", run: flex_cmd::run_flexpp },
    NativeApplet { name: "flock", run: flock::run },
    NativeApplet { name: "fmt", run: fmt::run },
    NativeApplet { name: "fold", run: fold::run },
    NativeApplet { name: "fsfreeze", run: fsfreeze::run },
    NativeApplet { name: "fstrim", run: fstrim::run },
    NativeApplet { name: "gawk", run: gawk::run_gawk_applet },
    NativeApplet { name: "gawkbug", run: gawk::run_gawkbug_applet },
    NativeApplet { name: "getfacl", run: acl_tools::run_getfacl },
    NativeApplet { name: "getfattr", run: attr_tools::run_getfattr },
    NativeApplet { name: "getopt", run: ul_getopt::run },
    NativeApplet { name: "getopts", run: posix_shell::run_getopts },
    NativeApplet { name: "grep", run: grep::run_grep },
    NativeApplet { name: "groups", run: groups::run },
    NativeApplet { name: "gunzip", run: gzip_cmd::run_gunzip },
    NativeApplet { name: "gzexe", run: gzip_cmd::run_gzexe },
    NativeApplet { name: "gzip", run: gzip_cmd::run_gzip },
    NativeApplet { name: "hash", run: posix_shell::run_hash },
    NativeApplet { name: "head", run: head::run },
    NativeApplet { name: "hexdump", run: hexdump::run },
    NativeApplet { name: "hostid", run: hostid::run },
    NativeApplet { name: "hostname", run: hostname::run },
    NativeApplet { name: "id", run: id::run },
    NativeApplet { name: "install", run: install::run },
    NativeApplet { name: "ionice", run: ionice::run },
    NativeApplet { name: "jobs", run: posix_shell::run_jobs },
    NativeApplet { name: "join", run: join::run },
    NativeApplet { name: "kill", run: kill::run },
    NativeApplet { name: "less", run: less::run_less },
    NativeApplet { name: "lessecho", run: less::run_lessecho },
    NativeApplet { name: "lex", run: flex_cmd::run_lex },
    NativeApplet { name: "link", run: link::run },
    NativeApplet { name: "ln", run: ln::run },
    NativeApplet { name: "locate", run: findutils::run_locate_applet },
    NativeApplet { name: "logname", run: logname::run },
    NativeApplet { name: "losetup", run: losetup::run },
    NativeApplet { name: "ls", run: ls::run_ls },
    NativeApplet { name: "lsblk", run: lsblk::run },
    NativeApplet { name: "lscpu", run: lscpu::run },
    NativeApplet { name: "lsmem", run: lsmem::run },
    NativeApplet { name: "lsns", run: lsns::run },
    NativeApplet { name: "lz4", run: lz4_cmd::run_lz4_bin },
    NativeApplet { name: "lz4c", run: lz4_cmd::run_lz4c },
    NativeApplet { name: "lz4cat", run: lz4_cmd::run_lz4cat },
    NativeApplet { name: "lzcat", run: xz_cmd::run_lzcat },
    NativeApplet { name: "lzcmp", run: xz_cmd::run_lzcmp },
    NativeApplet { name: "lzdiff", run: xz_cmd::run_lzdiff },
    NativeApplet { name: "lzegrep", run: xz_cmd::run_lzegrep },
    NativeApplet { name: "lzfgrep", run: xz_cmd::run_lzfgrep },
    NativeApplet { name: "lzgrep", run: xz_cmd::run_lzgrep },
    NativeApplet { name: "lzless", run: xz_cmd::run_lzless },
    NativeApplet { name: "lzma", run: xz_cmd::run_lzma },
    NativeApplet { name: "lzmadec", run: xz_cmd::run_lzmadec },
    NativeApplet { name: "lzmainfo", run: xz_cmd::run_lzmainfo },
    NativeApplet { name: "lzmore", run: xz_cmd::run_lzmore },
    NativeApplet { name: "m4", run: m4::run },
    NativeApplet { name: "make", run: posix_make::run },
    NativeApplet { name: "md5sum", run: cksum::run_md5sum },
    NativeApplet { name: "mkdir", run: mkdir::run },
    NativeApplet { name: "mkfifo", run: mkfifo::run },
    NativeApplet { name: "mknod", run: mknod::run },
    NativeApplet { name: "mkswap", run: mkswap::run },
    NativeApplet { name: "mktemp", run: mktemp::run },
    NativeApplet { name: "more", run: more::run },
    NativeApplet { name: "mount", run: mount::run },
    NativeApplet { name: "mountpoint", run: mountpoint::run },
    NativeApplet { name: "mv", run: mv::run },
    NativeApplet { name: "nice", run: nice::run },
    NativeApplet { name: "nl", run: nl::run },
    NativeApplet { name: "nm", run: posix_bintools::run_nm },
    NativeApplet { name: "nohup", run: nohup::run },
    NativeApplet { name: "nproc", run: nproc::run },
    NativeApplet { name: "nsenter", run: nsenter::run },
    NativeApplet { name: "numfmt", run: numfmt::run },
    NativeApplet { name: "od", run: od::run },
    NativeApplet { name: "paste", run: paste::run },
    NativeApplet { name: "patch", run: patch::run },
    NativeApplet { name: "pathchk", run: pathchk::run },
    NativeApplet { name: "pccritic", run: pkgconf::run_pccritic },
    NativeApplet { name: "pinky", run: pinky::run },
    NativeApplet { name: "pivot_root", run: pivot_root::run },
    NativeApplet { name: "pkg-config", run: pkgconf::run_pkgconf },
    NativeApplet { name: "pkgconf", run: pkgconf::run_pkgconf },
    NativeApplet { name: "pr", run: pr::run },
    NativeApplet { name: "printenv", run: printenv::run },
    NativeApplet { name: "printf", run: printf::run },
    NativeApplet { name: "prlimit", run: prlimit::run },
    NativeApplet { name: "ptx", run: ptx::run },
    NativeApplet { name: "pwd", run: pwd::run },
    NativeApplet { name: "read", run: posix_shell::run_read },
    NativeApplet { name: "readelf", run: readelf::run_readelf },
    NativeApplet { name: "readlink", run: readlink::run },
    NativeApplet { name: "readonly", run: posix_shell::run_readonly },
    NativeApplet { name: "realpath", run: realpath::run },
    NativeApplet { name: "return", run: posix_shell::run_return },
    NativeApplet { name: "rev", run: rev::run },
    NativeApplet { name: "rm", run: rm::run },
    NativeApplet { name: "rmdir", run: rmdir::run },
    NativeApplet { name: "rmt", run: tar::run_rmt_applet },
    NativeApplet { name: "sdiff", run: diffutils::run_sdiff },
    NativeApplet { name: "sed", run: sed::run },
    NativeApplet { name: "seq", run: seq::run },
    NativeApplet { name: "set", run: posix_shell::run_set },
    NativeApplet { name: "setfacl", run: acl_tools::run_setfacl },
    NativeApplet { name: "setfattr", run: attr_tools::run_setfattr },
    NativeApplet { name: "setpriv", run: setpriv::run },
    NativeApplet { name: "setsid", run: setsid::run },
    NativeApplet { name: "sfdisk", run: sfdisk::run },
    NativeApplet { name: "sh", run: posix_shell::run_sh },
    NativeApplet { name: "sha1sum", run: cksum::run_sha1sum },
    NativeApplet { name: "sha224sum", run: cksum::run_sha224sum },
    NativeApplet { name: "sha256sum", run: cksum::run_sha256sum },
    NativeApplet { name: "sha384sum", run: cksum::run_sha384sum },
    NativeApplet { name: "sha512sum", run: cksum::run_sha512sum },
    NativeApplet { name: "shift", run: posix_shell::run_shift },
    NativeApplet { name: "shred", run: shred::run },
    NativeApplet { name: "shuf", run: shuf::run },
    NativeApplet { name: "sleep", run: sleep::run },
    NativeApplet { name: "sort", run: sort::run },
    NativeApplet { name: "spdxtool", run: pkgconf::run_spdxtool },
    NativeApplet { name: "split", run: split::run },
    NativeApplet { name: "stat", run: stat::run },
    NativeApplet { name: "stdbuf", run: stdbuf::run },
    NativeApplet { name: "strings", run: posix_bintools::run_strings },
    NativeApplet { name: "strip", run: posix_bintools::run_strip },
    NativeApplet { name: "stty", run: stty::run },
    NativeApplet { name: "sum", run: sum::run },
    NativeApplet { name: "swapoff", run: swapoff::run },
    NativeApplet { name: "swapon", run: swapon::run },
    NativeApplet { name: "switch_root", run: switch_root::run },
    NativeApplet { name: "sync", run: sync::run },
    NativeApplet { name: "tac", run: tac::run },
    NativeApplet { name: "tail", run: tail::run },
    NativeApplet { name: "tar", run: tar::run_tar_applet },
    NativeApplet { name: "taskset", run: taskset::run },
    NativeApplet { name: "tee", run: tee::run },
    NativeApplet { name: "test", run: test_applet::run },
    NativeApplet { name: "timeout", run: timeout::run },
    NativeApplet { name: "times", run: posix_shell::run_times },
    NativeApplet { name: "touch", run: touch::run },
    NativeApplet { name: "tr", run: tr::run },
    NativeApplet { name: "trap", run: posix_shell::run_trap },
    NativeApplet { name: "true", run: true_false::run_true },
    NativeApplet { name: "truncate", run: truncate::run },
    NativeApplet { name: "tsort", run: tsort::run },
    NativeApplet { name: "tty", run: tty::run },
    NativeApplet { name: "type", run: posix_shell::run_type },
    NativeApplet { name: "ulimit", run: posix_shell::run_ulimit },
    NativeApplet { name: "umask", run: posix_shell::run_umask },
    NativeApplet { name: "umount", run: umount::run },
    NativeApplet { name: "unalias", run: posix_shell::run_unalias },
    NativeApplet { name: "uname", run: uname_arch::run_uname },
    NativeApplet { name: "uncompress", run: gzip_cmd::run_uncompress },
    NativeApplet { name: "unexpand", run: unexpand::run },
    NativeApplet { name: "uniq", run: uniq::run },
    NativeApplet { name: "unlink", run: unlink::run },
    NativeApplet { name: "unlz4", run: lz4_cmd::run_unlz4 },
    NativeApplet { name: "unlzma", run: xz_cmd::run_unlzma },
    NativeApplet { name: "unset", run: posix_shell::run_unset },
    NativeApplet { name: "unshare", run: unshare::run },
    NativeApplet { name: "unxz", run: xz_cmd::run_unxz },
    NativeApplet { name: "unzstd", run: zstd_cmd::run_unzstd },
    NativeApplet { name: "updatedb", run: findutils::run_updatedb_applet },
    NativeApplet { name: "uptime", run: uptime::run },
    NativeApplet { name: "users", run: users::run },
    NativeApplet { name: "util-linux-kill", run: ul_kill::run },
    NativeApplet { name: "uuidgen", run: uuidgen::run },
    NativeApplet { name: "uuidparse", run: uuidparse::run },
    NativeApplet { name: "vdir", run: ls::run_vdir },
    NativeApplet { name: "wait", run: posix_shell::run_wait },
    NativeApplet { name: "wc", run: wc::run },
    NativeApplet { name: "who", run: who::run },
    NativeApplet { name: "whoami", run: whoami::run },
    NativeApplet { name: "wipefs", run: wipefs::run },
    NativeApplet { name: "xargs", run: findutils::run_xargs_applet },
    NativeApplet { name: "xz", run: xz_cmd::run_xz },
    NativeApplet { name: "xzcat", run: xz_cmd::run_xzcat },
    NativeApplet { name: "xzcmp", run: xz_cmd::run_xzcmp },
    NativeApplet { name: "xzdec", run: xz_cmd::run_xzdec },
    NativeApplet { name: "xzdiff", run: xz_cmd::run_xzdiff },
    NativeApplet { name: "xzegrep", run: xz_cmd::run_xzegrep },
    NativeApplet { name: "xzfgrep", run: xz_cmd::run_xzfgrep },
    NativeApplet { name: "xzgrep", run: xz_cmd::run_xzgrep },
    NativeApplet { name: "xzless", run: xz_cmd::run_xzless },
    NativeApplet { name: "xzmore", run: xz_cmd::run_xzmore },
    NativeApplet { name: "yacc", run: bison_cmd::run_yacc },
    NativeApplet { name: "yes", run: yes::run },
    NativeApplet { name: "zcat", run: gzip_cmd::run_zcat },
    NativeApplet { name: "zcmp", run: gzip_cmd::run_zcmp },
    NativeApplet { name: "zdiff", run: gzip_cmd::run_zdiff },
    NativeApplet { name: "zegrep", run: gzip_cmd::run_zegrep },
    NativeApplet { name: "zfgrep", run: gzip_cmd::run_zfgrep },
    NativeApplet { name: "zforce", run: gzip_cmd::run_zforce },
    NativeApplet { name: "zgrep", run: gzip_cmd::run_zgrep },
    NativeApplet { name: "zless", run: gzip_cmd::run_zless },
    NativeApplet { name: "zmore", run: gzip_cmd::run_zmore },
    NativeApplet { name: "znew", run: gzip_cmd::run_znew },
    NativeApplet { name: "zstd", run: zstd_cmd::run_zstd },
    NativeApplet { name: "zstdcat", run: zstd_cmd::run_zstdcat },
    NativeApplet { name: "zstdgrep", run: zstd_cmd::run_zstdgrep },
    NativeApplet { name: "zstdless", run: zstd_cmd::run_zstdless },
    NativeApplet { name: "zstdmt", run: zstd_cmd::run_zstdmt },
];

pub fn find(name: &[u8]) -> Option<&'static NativeApplet> {
    NATIVE_APPLETS
        .binary_search_by(|a| a.name.as_bytes().cmp(name))
        .ok()
        .map(|idx| &NATIVE_APPLETS[idx])
}

pub fn dispatch(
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
    let effective_prog = if resolved == b"util-linux-kill"
        && rustbox_core::diag::short_program_name(program_name) == b"util-linux-kill"
    {
        b"kill".as_slice()
    } else if resolved == b"inetutils-hostname"
        && rustbox_core::diag::short_program_name(program_name) == b"inetutils-hostname"
    {
        b"hostname".as_slice()
    } else if resolved == b"inetutils-logger"
        && rustbox_core::diag::short_program_name(program_name) == b"inetutils-logger"
    {
        b"logger".as_slice()
    } else if resolved == b"e2fsprogs-fsck"
        && rustbox_core::diag::short_program_name(program_name) == b"e2fsprogs-fsck"
    {
        b"fsck".as_slice()
    } else {
        program_name
    };
    find(resolved).map(|a| (a.run)(effective_prog, args, sys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn registry_is_strictly_sorted() {
        for pair in NATIVE_APPLETS.windows(2) {
            assert!(pair[0].name < pair[1].name, "{} !< {}", pair[0].name, pair[1].name);
        }
        assert_eq!(NATIVE_APPLETS.len(), 278);
    }

    #[test]
    fn applets_behave_correctly_with_mocksys() {
        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"basename", b"basename", &[b"/usr/bin/sort"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"sort\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"dirname", b"dirname", &[b"/usr/bin"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"/usr\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"true", b"true", &[], &mut sys), Some(0));
        assert_eq!(dispatch(b"false", b"false", &[], &mut sys), Some(1));

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"echo", b"echo", &[b"-ne", br"\x41\101"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"AA");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"arch", b"arch", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"x86_64\n");

        let mut sys = MockSys::default();
        sys.cpu_count = 8;
        assert_eq!(dispatch(b"nproc", b"nproc", &[b"--ignore=2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"6\n");

        let mut sys = MockSys::default();
        sys.dirs.push(b"/prefix".to_vec());
        assert_eq!(
            dispatch(b"readlink", b"readlink", &[b"-m", b"/prefix/missing/../leaf"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b"/prefix/leaf\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"sync", b"sync", &[], &mut sys), Some(0));
        assert!(sys.synced_all);

        let mut sys = MockSys::default();
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"alice:x:1000:1000::/home/alice:/bin/sh\n".to_vec(),
        );
        sys.euid = 1000;
        assert_eq!(dispatch(b"whoami", b"whoami", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"alice\n");

        let mut sys = MockSys::default();
        sys.stdout_fail_after = Some(200);
        assert_eq!(dispatch(b"yes", b"yes", &[], &mut sys), Some(1));
        assert!(sys.stderr.starts_with(b"yes: standard output:"));

        let mut sys = MockSys::default();
        sys.env = vec![(b"K".to_vec(), b"v".to_vec())];
        assert_eq!(dispatch(b"printenv", b"printenv", &[b"K"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"v\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mkfifo", b"mkfifo", &[b"-m", b"734", b"fifo"], &mut sys), Some(0));
        assert_eq!(sys.created_nodes, vec![(b"fifo".to_vec(), 0o010734, 0)]);
        assert_eq!(sys.chmod_calls, vec![(b"fifo".to_vec(), 0o734)]);

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mknod", b"mknod", &[b"node", b"c", b"1", b"3"], &mut sys), Some(0));
        assert_eq!(sys.created_nodes, vec![(b"node".to_vec(), 0o020666, 259)]);

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"factor", b"factor", &[b"-h", b"120"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"120: 2^3 3 5\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abc".to_vec();
        assert_eq!(dispatch(b"base64", b"base64", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"YWJj\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a b\nb c\n".to_vec();
        assert_eq!(dispatch(b"tsort", b"tsort", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"a\nb\nc\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abc".to_vec();
        assert_eq!(dispatch(b"base32", b"base32", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"MFRGG===\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abc\n".to_vec();
        assert_eq!(dispatch(b"sum", b"sum", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"08288     1\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abcdefgh\n".to_vec();
        assert_eq!(dispatch(b"fold", b"fold", &[b"-w", b"4"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"abcd\nefgh\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"kill", b"kill", &[b"-l", b"TERM"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"15\n");

        let mut sys = MockSys::default();
        sys.dirs.push(b"empty_dir".to_vec());
        assert_eq!(dispatch(b"rmdir", b"rmdir", &[b"empty_dir"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"a\n\nb\n".to_vec();
        assert_eq!(dispatch(b"cat", b"cat", &[b"-ns"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"     1\ta\n     2\t\n     3\tb\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a\nb\nc\n".to_vec();
        assert_eq!(dispatch(b"tac", b"tac", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"c\nb\na\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a\na\nb\n".to_vec();
        assert_eq!(dispatch(b"uniq", b"uniq", &[b"-c"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"      2 a\n      1 b\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"dircolors", b"dircolors", &[b"-p"], &mut sys), Some(0));
        assert_eq!(sys.stdout.len(), 5616);

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"timeout", b"timeout", &[b"1", b"/bin/true"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"a\tb\n".to_vec();
        assert_eq!(dispatch(b"expand", b"expand", &[b"-t", b"4"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"a   b\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"expr", b"expr", &[b"abc123", b":", br"[a-z]*\([0-9]*\)"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b"123\n");

        let mut sys = MockSys::default();
        sys.files.insert(b"left".to_vec(), b"1 a\n2 b\n".to_vec());
        sys.files.insert(b"right".to_vec(), b"1 x\n3 y\n".to_vec());
        assert_eq!(dispatch(b"join", b"join", &[b"left", b"right"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1 a x\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"test", b"test", &[b"1", b"-lt", b"2"], &mut sys), Some(0));
        assert_eq!(dispatch(b"test", b"test", &[b"1", b"-eq", b"bad"], &mut sys), Some(2));
        assert_eq!(dispatch(b"[", b"[", &[b"x", b"]"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"abc\n".to_vec();
        assert_eq!(dispatch(b"cksum", b"cksum", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1112837078 4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"numfmt", b"numfmt", &[b"--to=si", b"1000"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1.0k\n");

        let mut sys = MockSys::default();
        sys.stdin = b"1\n2\n3\n".to_vec();
        assert_eq!(dispatch(b"tail", b"tail", &[b"-n", b"2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"2\n3\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abcd".to_vec();
        assert_eq!(dispatch(b"basenc", b"basenc", &[b"--z85"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"vpA.S\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a:b:c\n".to_vec();
        assert_eq!(dispatch(b"cut", b"cut", &[b"-d", b":", b"-f", b"2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"b\n");

        let mut sys = MockSys::default();
        sys.stdin = b"alpha beta\n".to_vec();
        assert_eq!(dispatch(b"tr", b"tr", &[b"a-z", b"A-Z"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"ALPHA BETA\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abc\ndef\n".to_vec();
        assert_eq!(dispatch(b"rev", b"rev", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"cba\nfed\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(
                b"uuidgen",
                b"uuidgen",
                &[b"--sha1", b"--namespace", b"@dns", b"--name", b"rustbox"],
                &mut sys
            ),
            Some(0)
        );
        assert_eq!(sys.stdout, b"f1ffa7a3-7100-5393-b1e2-3607516ac302\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"findfs", b"findfs", &[b"not-a-tag"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"not-a-tag\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(
                b"uuidparse",
                b"uuidparse",
                &[b"--noheadings", b"--output", b"UUID,VARIANT,TYPE", b"550e8400-e29b-41d4-a716-446655440000"],
                &mut sys
            ),
            Some(0)
        );
        assert_eq!(
            sys.stdout,
            b"550e8400-e29b-41d4-a716-446655440000  DCE       random\n"
        );

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"flock", b"flock", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"flock from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"blockdev", b"blockdev", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"blockdev from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"getopt", b"getopt", &[b"-o", b"ab:", b"--", b"-a", b"-b", b"value", b"tail"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b" -a -b 'value' -- 'tail'\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"chrt", b"chrt", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"chrt from util-linux 2.42.4\n");

        for name in [
            b"fstrim".as_slice(),
            b"prlimit".as_slice(),
            b"lsmem".as_slice(),
            b"column".as_slice(),
            b"losetup".as_slice(),
            b"nsenter".as_slice(),
            b"setpriv".as_slice(),
            b"wipefs".as_slice(),
            b"findmnt".as_slice(),
            b"lsblk".as_slice(),
            b"fdisk".as_slice(),
            b"sfdisk".as_slice(),
            b"swapon".as_slice(),
            b"swapoff".as_slice(),
            b"fsfreeze".as_slice(),
        ] {
            let mut sys = MockSys::default();
            assert_eq!(dispatch(name, name, &[b"--version"], &mut sys), Some(0));
            assert!(sys.stdout.ends_with(b" from util-linux 2.42.4\n"));
        }

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"util-linux-kill", b"util-linux-kill", &[b"--version"], &mut sys),
            Some(0)
        );
        assert_eq!(
            sys.stdout,
            b"kill from util-linux 2.42.4 (with: sigqueue, pidfd, pidfdino)\n"
        );

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mkswap", b"mkswap", &[b"--version"], &mut sys), Some(0));
        assert_eq!(
            sys.stdout,
            b"mkswap from util-linux 2.42.4 (features: extends-check, nocow, fallocate, blkid-check, uuid)\n"
        );

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"blkid", b"blkid", &[b"--version"], &mut sys), Some(0));
        assert_eq!(
            sys.stdout,
            b"blkid from util-linux 2.42.4  (libblkid 2.42.4, 21-Sep-2026)\n"
        );
        let mut sys = MockSys::default();
        sys.stdin = b"one two\nthree four\n".to_vec();
        assert_eq!(dispatch(b"column", b"column", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"one two\t\tthree four\n");
        let mut sys = MockSys::default();
        sys.stdin = b"one two\nthree four\n".to_vec();
        assert_eq!(dispatch(b"column", b"column", &[b"-t"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"one    two\nthree  four\n");
        let mut sys = MockSys::default();
        sys.stdin = b"one two three four five\n".to_vec();
        assert_eq!(dispatch(b"column", b"column", &[b"-c", b"12"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"one two three four five\n");

        // Regression tests from Track 4 differential & external suite sweeps (`nl`, `gawk`, `install`)
        let mut sys = MockSys::default();
        sys.stdin = b"a\nb".to_vec();
        assert_eq!(dispatch(b"nl", b"nl", &[b"-ba"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"     1\ta\n     2\tb\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"gawk", b"gawk", &[b"BEGIN{print and(compl(15), 255)}"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b"240\n");

        let mut sys = MockSys::default();
        sys.umask = 0o777;
        sys.files.insert(b"src".to_vec(), b"SOURCE".to_vec());
        assert_eq!(dispatch(b"install", b"install", &[b"-D", b"src", b"new/dst"], &mut sys), Some(0));
        assert!(sys.chmod_calls.contains(&(b"new".to_vec(), 0o755)));
        assert!(sys.chmod_calls.contains(&(b"new/dst".to_vec(), 0o755)));

        let mut sys = MockSys::default();
        sys.dirs.push(b"dir".to_vec());
        sys.stats.insert(
            b"dir".to_vec(),
            rustbox_sys::FileStat { mode: 0o040750, size: 0, nlink: 2, uid: 0, gid: 0, dev: 1, ino: 1, rdev: 0, blksize: 4096, blocks_512: 0, atime_sec: 0, atime_nsec: 0, mtime_sec: 0, mtime_nsec: 0, ctime_sec: 0, ctime_nsec: 0, btime_sec: None, btime_nsec: 0 },
        );
        assert_eq!(dispatch(b"install", b"install", &[b"-d", b"-m", b"g+w", b"dir"], &mut sys), Some(0));
        assert!(sys.chmod_calls.contains(&(b"dir".to_vec(), 0o770)));
    }
}
