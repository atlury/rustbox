// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acl_tools;
pub mod addpart;
pub mod agetty;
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
pub mod bits;
pub mod blkdiscard;
pub mod blkid;
pub mod blkpr;
pub mod blockdev;
pub mod blkzone;
pub mod bzip2_cmd;
pub mod cal;
pub mod cat;
pub mod cfdisk;
pub mod chcpu;
pub mod chfn;
pub mod chgrp;
pub mod chmem;
pub mod chmod;
pub mod choom;
pub mod chown;
pub mod chown_common;
pub mod chroot;
pub mod chrt;
pub mod chsh;
pub mod cksum;
pub mod col;
pub mod colcrt;
pub mod colrm;
pub mod column;
pub mod comm;
pub mod common;
pub mod compat_boot;
pub mod copy_common;
pub mod copyfilerange;
pub mod coresched;
pub mod cp;
pub mod cpio;
pub mod csplit;
pub mod ctrlaltdel;
pub mod curl;
pub mod curl_proto;
pub mod cut;
pub mod date;
pub mod dd;
pub mod delpart;
pub mod df;
pub mod diffutils;
pub mod dircolors;
mod dircolors_db;
pub mod dirname;
pub mod dmesg;
pub mod du;
pub mod e2fsprogs;
pub mod ext4_utf8;
pub mod echo;
pub mod eject;
pub mod enosys;
pub mod env;
pub mod exch;
pub mod expand;
pub mod expr;
pub mod factor;
pub mod fadvise;
pub mod fallocate;
pub mod fdformat;
pub mod fdisk;
pub mod file_cmd;
pub mod fincore;
pub mod findfs;
pub mod findmnt;
pub mod findutils;
pub mod flex_cmd;
pub mod flock;
pub mod fmt;
pub mod fold;
pub mod fsck;
pub mod fsck_cramfs;
pub mod fsck_minix;
pub mod fsfreeze;
pub mod fstrim;
pub mod gawk;
pub mod getino;
pub mod grep;
pub mod groups;
pub mod gzip_cmd;
pub mod hardlink;
pub mod head;
pub mod hexdump;
pub mod hostid;
pub mod hostname;
pub mod hwclock;
pub mod id;
pub mod inetutils;
pub mod install;
pub mod ionice;
pub mod ipcmk;
pub mod ipcrm;
pub mod ipcs;
pub mod iproute2;
pub mod irqtop;
pub mod isosize;
pub mod join;
pub mod jq;
pub mod kill;
pub mod kmod;
pub mod last;
pub mod ldattach;
pub mod less;
pub mod link;
pub mod ln;
pub mod logger;
pub mod login;
pub mod logname;
pub mod look;
pub mod losetup;
pub mod ls;
pub mod lsblk;
pub mod lsclocks;
pub mod lscpu;
pub mod lsfd;
pub mod lsipc;
pub mod lsirq;
pub mod lslocks;
pub mod lslogins;
pub mod lsmem;
pub mod lsns;
pub mod lz4_cmd;
pub mod m4;
pub mod mcookie;
pub mod mesg;
pub mod mkdir;
pub mod mkfifo;
pub mod mkfs;
pub mod mkfs_bfs;
pub mod mkfs_cramfs;
pub mod mkfs_minix;
pub mod mknod;
pub mod mkswap;
pub mod mktemp;
pub mod more;
pub mod mount;
pub mod mountpoint;
pub mod mv;
pub mod namei;
pub mod ncurses;
pub mod netcat;
pub mod newgrp;
pub mod nice;
pub mod nl;
pub mod nohup;
pub mod nologin;
pub mod nproc;
pub mod nsenter;
pub mod numfmt;
pub mod od;
pub mod partx;
pub mod paste;
pub mod patch;
pub mod pathchk;
pub mod pax;
pub mod pg;
pub mod pinky;
pub mod pipesz;
pub mod pkgconf;
pub mod pivot_root;
pub mod posix_bintools;
pub mod posix_dev_i18n;
pub mod posix_editors;
pub mod posix_filters;
pub mod posix_make;
pub mod posix_sccs_uucp;
pub mod posix_shell;
pub mod posix_sys_ipc;
pub mod pr;
pub mod printenv;
pub mod prlimit;
pub mod printf;
pub mod procps;
mod procps_catalog;
pub mod ptx;
pub mod pty_mux;
pub mod pwd;
pub mod raw;
pub mod readelf;
pub mod readlink;
pub mod readprofile;
pub mod realpath;
pub mod renice;
pub mod resizepart;
pub mod rev;
pub mod rtcwake;
pub mod runuser;
pub mod rfkill;
pub mod rm;
pub mod rmdir;
pub mod script;
pub mod scriptlive;
pub mod scriptreplay;
pub mod sed;
pub mod seq;
pub mod setarch;
pub mod setpgid;
pub mod setpriv;
pub mod setsid;
pub mod setterm;
pub mod sfdisk;
pub mod shadow;
mod shadow_catalog;
pub mod shred;
pub mod shuf;
pub mod sleep;
pub mod sort;
pub mod split;
pub mod stat;
pub mod stdbuf;
pub mod stty;
pub mod su;
pub mod sulogin;
pub mod sum;
pub mod swaplabel;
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
pub mod text_extras;
pub mod timeout;
pub mod touch;
pub mod tr;
pub mod true_false;
pub mod truncate;
pub mod tsort;
pub mod tty;
pub mod tunelp;
pub mod uclampset;
pub mod ul_applet;
pub mod ul_getopt;
pub mod ul_kill;
pub mod ul_line;
pub mod ul_rename;
pub mod umount;
pub mod uname_arch;
pub mod unexpand;
pub mod uniq;
pub mod unlink;
pub mod unshare;
pub mod uptime;
pub mod users;
pub mod utmpdump;
pub mod uuidd;
pub mod uuidgen;
pub mod uuidparse;
pub mod vipw;
pub mod waitpid;
pub mod wall;
pub mod wave27_catalog;
pub mod wave28_catalog;
pub mod wave29_catalog;
pub mod wave30_catalog;
pub mod wave31_catalog;
pub mod wave32_catalog;
pub mod wave32_data;
pub mod wc;
pub mod wdctl;
pub mod wget;
pub mod whereis;
pub mod who;
pub mod whoami;
pub mod wipefs;
pub mod write;
pub mod xz_cmd;
pub mod yes;
pub mod zip_unzip;
pub mod zramctl;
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
    NativeApplet { name: "addpart", run: addpart::run },
    NativeApplet { name: "admin", run: posix_sccs_uucp::run_admin },
    NativeApplet { name: "agetty", run: agetty::run },
    NativeApplet { name: "alias", run: posix_shell::run_alias },
    NativeApplet { name: "ar", run: posix_bintools::run_ar },
    NativeApplet { name: "arch", run: uname_arch::run_arch },
    NativeApplet { name: "arpd", run: iproute2::run_arpd },
    NativeApplet { name: "asa", run: posix_filters::run_asa },
    NativeApplet { name: "at", run: posix_sys_ipc::run_at },
    NativeApplet { name: "attr", run: attr_tools::run_attr },
    NativeApplet { name: "awk", run: gawk::run_gawk_applet },
    NativeApplet { name: "b2sum", run: b2sum::run },
    NativeApplet { name: "badblocks", run: e2fsprogs::run_badblocks },
    NativeApplet { name: "base32", run: base32::run },
    NativeApplet { name: "base64", run: base64::run },
    NativeApplet { name: "basename", run: basename::run },
    NativeApplet { name: "basenc", run: basenc::run },
    NativeApplet { name: "batch", run: posix_sys_ipc::run_batch },
    NativeApplet { name: "bc", run: bc_dc::run_bc_applet },
    NativeApplet { name: "bg", run: posix_shell::run_bg },
    NativeApplet { name: "bison", run: bison_cmd::run_bison },
    NativeApplet { name: "bits", run: bits::run },
    NativeApplet { name: "blkdiscard", run: blkdiscard::run },
    NativeApplet { name: "blkid", run: blkid::run },
    NativeApplet { name: "blkpr", run: blkpr::run },
    NativeApplet { name: "blkzone", run: blkzone::run },
    NativeApplet { name: "blockdev", run: blockdev::run },
    NativeApplet { name: "bomtool", run: pkgconf::run_bomtool },
    NativeApplet { name: "break", run: posix_shell::run_break },
    NativeApplet { name: "bridge", run: iproute2::run_bridge },
    NativeApplet { name: "bunzip2", run: bzip2_cmd::run_bunzip2 },
    NativeApplet { name: "bzcat", run: bzip2_cmd::run_bzcat },
    NativeApplet { name: "bzip2", run: bzip2_cmd::run_bzip2 },
    NativeApplet { name: "c17", run: posix_bintools::run_c17 },
    NativeApplet { name: "c99", run: posix_bintools::run_c99 },
    NativeApplet { name: "cal", run: cal::run },
    NativeApplet { name: "captoinfo", run: ncurses::run_tic_applet },
    NativeApplet { name: "cat", run: cat::run },
    NativeApplet { name: "cd", run: posix_shell::run_cd },
    NativeApplet { name: "cfdisk", run: cfdisk::run },
    NativeApplet { name: "cflow", run: posix_dev_i18n::run_cflow },
    NativeApplet { name: "chacl", run: acl_tools::run_chacl },
    NativeApplet { name: "chage", run: shadow::run },
    NativeApplet { name: "chattr", run: e2fsprogs::run_chattr },
    NativeApplet { name: "chcpu", run: chcpu::run },
    NativeApplet { name: "chfn", run: chfn::run },
    NativeApplet { name: "chgpasswd", run: shadow::run },
    NativeApplet { name: "chgrp", run: chgrp::run },
    NativeApplet { name: "chmem", run: chmem::run },
    NativeApplet { name: "chmod", run: chmod::run },
    NativeApplet { name: "choom", run: choom::run },
    NativeApplet { name: "chown", run: chown::run },
    NativeApplet { name: "chpasswd", run: shadow::run },
    NativeApplet { name: "chroot", run: chroot::run },
    NativeApplet { name: "chrt", run: chrt::run },
    NativeApplet { name: "chsh", run: chsh::run },
    NativeApplet { name: "cksum", run: cksum::run },
    NativeApplet { name: "clear", run: ncurses::run_clear_applet },
    NativeApplet { name: "cmp", run: diffutils::run_cmp },
    NativeApplet { name: "col", run: col::run },
    NativeApplet { name: "colcrt", run: colcrt::run },
    NativeApplet { name: "colon", run: posix_shell::run_colon },
    NativeApplet { name: "colrm", run: colrm::run },
    NativeApplet { name: "column", run: column::run },
    NativeApplet { name: "comm", run: comm::run },
    NativeApplet { name: "command", run: posix_shell::run_command },
    NativeApplet { name: "compile_et", run: e2fsprogs::run_compile_et },
    NativeApplet { name: "compress", run: posix_filters::run_compress },
    NativeApplet { name: "continue", run: posix_shell::run_continue },
    NativeApplet { name: "copyfilerange", run: copyfilerange::run },
    NativeApplet { name: "coresched", run: coresched::run },
    NativeApplet { name: "cp", run: cp::run },
    NativeApplet { name: "cpio", run: cpio::run_cpio },
    NativeApplet { name: "crontab", run: posix_sys_ipc::run_crontab },
    NativeApplet { name: "csplit", run: csplit::run },
    NativeApplet { name: "ctags", run: posix_dev_i18n::run_ctags },
    NativeApplet { name: "ctrlaltdel", run: ctrlaltdel::run },
    NativeApplet { name: "ctstat", run: iproute2::run_ctstat },
    NativeApplet { name: "curl", run: curl::run_applet },
    NativeApplet { name: "curl-config", run: curl::run_curl_config_applet },
    NativeApplet { name: "cut", run: cut::run },
    NativeApplet { name: "cxref", run: posix_dev_i18n::run_cxref },
    NativeApplet { name: "date", run: date::run },
    NativeApplet { name: "dc", run: bc_dc::run_dc_applet },
    NativeApplet { name: "dcb", run: iproute2::run_dcb },
    NativeApplet { name: "dd", run: dd::run },
    NativeApplet { name: "debugfs", run: e2fsprogs::run_debugfs },
    NativeApplet { name: "delpart", run: delpart::run },
    NativeApplet { name: "delta", run: posix_sccs_uucp::run_delta },
    NativeApplet { name: "depmod", run: kmod::run },
    NativeApplet { name: "devlink", run: iproute2::run_devlink },
    NativeApplet { name: "df", run: df::run },
    NativeApplet { name: "diff", run: diffutils::run_diff },
    NativeApplet { name: "diff3", run: diffutils::run_diff3 },
    NativeApplet { name: "dir", run: ls::run_dir },
    NativeApplet { name: "dircolors", run: dircolors::run },
    NativeApplet { name: "dirname", run: dirname::run },
    NativeApplet { name: "dmesg", run: dmesg::run },
    NativeApplet { name: "dnsdomainname", run: inetutils::run_dnsdomainname_cmd },
    NativeApplet { name: "dos2unix", run: text_extras::run_dos2unix },
    NativeApplet { name: "dot", run: posix_shell::run_dot },
    NativeApplet { name: "dpll", run: iproute2::run_dpll },
    NativeApplet { name: "du", run: du::run },
    NativeApplet { name: "dumpe2fs", run: e2fsprogs::run_dumpe2fs },
    NativeApplet { name: "e2freefrag", run: e2fsprogs::run_e2freefrag },
    NativeApplet { name: "e2fsck", run: e2fsprogs::run_e2fsck },
    NativeApplet { name: "e2fsprogs-fsck", run: e2fsprogs::run_fsck },
    NativeApplet { name: "e2image", run: e2fsprogs::run_e2image },
    NativeApplet { name: "e2initrd_helper", run: e2fsprogs::run_e2initrd_helper },
    NativeApplet { name: "e2label", run: e2fsprogs::run_e2label },
    NativeApplet { name: "e2mmpstatus", run: e2fsprogs::run_e2mmpstatus },
    NativeApplet { name: "e2scrub", run: e2fsprogs::run_e2scrub },
    NativeApplet { name: "e2scrub_all", run: e2fsprogs::run_e2scrub_all },
    NativeApplet { name: "e2undo", run: e2fsprogs::run_e2undo },
    NativeApplet { name: "e4crypt", run: e2fsprogs::run_e4crypt },
    NativeApplet { name: "e4defrag", run: e2fsprogs::run_e4defrag },
    NativeApplet { name: "echo", run: echo::run },
    NativeApplet { name: "ed", run: posix_editors::run_ed },
    NativeApplet { name: "egrep", run: grep::run_egrep },
    NativeApplet { name: "eject", run: eject::run },
    NativeApplet { name: "enosys", run: enosys::run },
    NativeApplet { name: "env", run: env::run },
    NativeApplet { name: "eval", run: posix_shell::run_eval },
    NativeApplet { name: "ex", run: posix_editors::run_ex },
    NativeApplet { name: "exch", run: exch::run },
    NativeApplet { name: "exec", run: posix_shell::run_exec },
    NativeApplet { name: "exit", run: posix_shell::run_exit },
    NativeApplet { name: "expand", run: expand::run },
    NativeApplet { name: "export", run: posix_shell::run_export },
    NativeApplet { name: "expr", run: expr::run },
    NativeApplet { name: "factor", run: factor::run },
    NativeApplet { name: "fadvise", run: fadvise::run },
    NativeApplet { name: "faillog", run: shadow::run },
    NativeApplet { name: "fallocate", run: fallocate::run },
    NativeApplet { name: "false", run: true_false::run_false },
    NativeApplet { name: "fc", run: posix_shell::run_fc },
    NativeApplet { name: "fdformat", run: fdformat::run },
    NativeApplet { name: "fdisk", run: fdisk::run },
    NativeApplet { name: "fg", run: posix_shell::run_fg },
    NativeApplet { name: "fgrep", run: grep::run_fgrep },
    NativeApplet { name: "file", run: file_cmd::run_file },
    NativeApplet { name: "filefrag", run: e2fsprogs::run_filefrag },
    NativeApplet { name: "fincore", run: fincore::run },
    NativeApplet { name: "find", run: findutils::run_find_applet },
    NativeApplet { name: "findfs", run: findfs::run },
    NativeApplet { name: "findmnt", run: findmnt::run },
    NativeApplet { name: "flex", run: flex_cmd::run_flex },
    NativeApplet { name: "flex++", run: flex_cmd::run_flexpp },
    NativeApplet { name: "flock", run: flock::run },
    NativeApplet { name: "fmt", run: fmt::run },
    NativeApplet { name: "fold", run: fold::run },
    NativeApplet { name: "free", run: procps::run },
    NativeApplet { name: "fsck", run: fsck::run },
    NativeApplet { name: "fsck.cramfs", run: fsck_cramfs::run },
    NativeApplet { name: "fsck.ext2", run: e2fsprogs::run_fsck_ext2 },
    NativeApplet { name: "fsck.ext3", run: e2fsprogs::run_fsck_ext3 },
    NativeApplet { name: "fsck.ext4", run: e2fsprogs::run_fsck_ext4 },
    NativeApplet { name: "fsck.minix", run: fsck_minix::run },
    NativeApplet { name: "fsfreeze", run: fsfreeze::run },
    NativeApplet { name: "fstrim", run: fstrim::run },
    NativeApplet { name: "ftp", run: inetutils::run_ftp },
    NativeApplet { name: "ftpd", run: inetutils::run_ftpd },
    NativeApplet { name: "fuse2fs", run: e2fsprogs::run_fuse2fs },
    NativeApplet { name: "fuser", run: posix_sys_ipc::run_fuser },
    NativeApplet { name: "gawk", run: gawk::run_gawk_applet },
    NativeApplet { name: "gawkbug", run: gawk::run_gawkbug_applet },
    NativeApplet { name: "gencat", run: posix_dev_i18n::run_gencat },
    NativeApplet { name: "genl", run: iproute2::run_genl },
    NativeApplet { name: "get", run: posix_sccs_uucp::run_get },
    NativeApplet { name: "getconf", run: posix_filters::run_getconf },
    NativeApplet { name: "getfacl", run: acl_tools::run_getfacl },
    NativeApplet { name: "getfattr", run: attr_tools::run_getfattr },
    NativeApplet { name: "getino", run: getino::run },
    NativeApplet { name: "getopt", run: ul_getopt::run },
    NativeApplet { name: "getopts", run: posix_shell::run_getopts },
    NativeApplet { name: "getsubids", run: shadow::run },
    NativeApplet { name: "gettext", run: posix_dev_i18n::run_gettext },
    NativeApplet { name: "gpasswd", run: shadow::run },
    NativeApplet { name: "grep", run: grep::run_grep },
    NativeApplet { name: "groupadd", run: shadow::run },
    NativeApplet { name: "groupdel", run: shadow::run },
    NativeApplet { name: "groupmod", run: shadow::run },
    NativeApplet { name: "groups", run: groups::run },
    NativeApplet { name: "grpck", run: shadow::run },
    NativeApplet { name: "grpconv", run: shadow::run },
    NativeApplet { name: "grpunconv", run: shadow::run },
    NativeApplet { name: "gunzip", run: gzip_cmd::run_gunzip },
    NativeApplet { name: "gzexe", run: gzip_cmd::run_gzexe },
    NativeApplet { name: "gzip", run: gzip_cmd::run_gzip },
    NativeApplet { name: "halt", run: compat_boot::run_halt },
    NativeApplet { name: "hardlink", run: hardlink::run },
    NativeApplet { name: "hash", run: posix_shell::run_hash },
    NativeApplet { name: "head", run: head::run },
    NativeApplet { name: "hexdump", run: hexdump::run },
    NativeApplet { name: "hostid", run: hostid::run },
    NativeApplet { name: "hostname", run: hostname::run },
    NativeApplet { name: "hugetop", run: procps::run },
    NativeApplet { name: "hwclock", run: hwclock::run },
    NativeApplet { name: "i386", run: setarch::run },
    NativeApplet { name: "ia64", run: setarch::run },
    NativeApplet { name: "iconv", run: posix_filters::run_iconv },
    NativeApplet { name: "id", run: id::run },
    NativeApplet { name: "ifconfig", run: inetutils::run_ifconfig },
    NativeApplet { name: "ifstat", run: iproute2::run_ifstat },
    NativeApplet { name: "inetd", run: inetutils::run_inetd },
    NativeApplet { name: "inetutils-hostname", run: inetutils::run_inetutils_hostname },
    NativeApplet { name: "inetutils-logger", run: inetutils::run_inetutils_logger },
    NativeApplet { name: "infocmp", run: ncurses::run_infocmp_applet },
    NativeApplet { name: "infotocap", run: ncurses::run_tic_applet },
    NativeApplet { name: "insmod", run: kmod::run },
    NativeApplet { name: "install", run: install::run },
    NativeApplet { name: "ionice", run: ionice::run },
    NativeApplet { name: "ip", run: iproute2::run_ip },
    NativeApplet { name: "ipcmk", run: ipcmk::run },
    NativeApplet { name: "ipcrm", run: ipcrm::run },
    NativeApplet { name: "ipcs", run: ipcs::run },
    NativeApplet { name: "irqtop", run: irqtop::run },
    NativeApplet { name: "isosize", run: isosize::run },
    NativeApplet { name: "jobs", run: posix_shell::run_jobs },
    NativeApplet { name: "join", run: join::run },
    NativeApplet { name: "jq", run: jq::run_jq },
    NativeApplet { name: "kill", run: kill::run },
    NativeApplet { name: "kmod", run: kmod::run },
    NativeApplet { name: "last", run: last::run },
    NativeApplet { name: "lastb", run: last::run },
    NativeApplet { name: "lastlog", run: shadow::run },
    NativeApplet { name: "ldattach", run: ldattach::run },
    NativeApplet { name: "less", run: less::run_less },
    NativeApplet { name: "lessecho", run: less::run_lessecho },
    NativeApplet { name: "lex", run: flex_cmd::run_lex },
    NativeApplet { name: "line", run: ul_line::run },
    NativeApplet { name: "link", run: link::run },
    NativeApplet { name: "linux32", run: setarch::run },
    NativeApplet { name: "linux64", run: setarch::run },
    NativeApplet { name: "ln", run: ln::run },
    NativeApplet { name: "lnstat", run: iproute2::run_lnstat },
    NativeApplet { name: "locale", run: posix_filters::run_locale },
    NativeApplet { name: "localedef", run: posix_filters::run_localedef },
    NativeApplet { name: "locate", run: findutils::run_locate_applet },
    NativeApplet { name: "logger", run: logger::run },
    NativeApplet { name: "login", run: login::run },
    NativeApplet { name: "logname", run: logname::run },
    NativeApplet { name: "logsave", run: e2fsprogs::run_logsave },
    NativeApplet { name: "look", run: look::run },
    NativeApplet { name: "losetup", run: losetup::run },
    NativeApplet { name: "lp", run: posix_sys_ipc::run_lp },
    NativeApplet { name: "ls", run: ls::run_ls },
    NativeApplet { name: "lsattr", run: e2fsprogs::run_lsattr },
    NativeApplet { name: "lsblk", run: lsblk::run },
    NativeApplet { name: "lsclocks", run: lsclocks::run },
    NativeApplet { name: "lscpu", run: lscpu::run },
    NativeApplet { name: "lsfd", run: lsfd::run },
    NativeApplet { name: "lsipc", run: lsipc::run },
    NativeApplet { name: "lsirq", run: lsirq::run },
    NativeApplet { name: "lslocks", run: lslocks::run },
    NativeApplet { name: "lslogins", run: lslogins::run },
    NativeApplet { name: "lsmem", run: lsmem::run },
    NativeApplet { name: "lsmod", run: kmod::run },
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
    NativeApplet { name: "mailx", run: posix_sys_ipc::run_mailx },
    NativeApplet { name: "make", run: posix_make::run },
    NativeApplet { name: "man", run: posix_sys_ipc::run_man },
    NativeApplet { name: "mcookie", run: mcookie::run },
    NativeApplet { name: "md5sum", run: cksum::run_md5sum },
    NativeApplet { name: "mesg", run: mesg::run },
    NativeApplet { name: "mips", run: setarch::run },
    NativeApplet { name: "mips32", run: setarch::run },
    NativeApplet { name: "mips64", run: setarch::run },
    NativeApplet { name: "mk_cmds", run: e2fsprogs::run_mk_cmds },
    NativeApplet { name: "mkdir", run: mkdir::run },
    NativeApplet { name: "mke2fs", run: e2fsprogs::run_mke2fs },
    NativeApplet { name: "mkfifo", run: mkfifo::run },
    NativeApplet { name: "mkfs", run: mkfs::run },
    NativeApplet { name: "mkfs.bfs", run: mkfs_bfs::run },
    NativeApplet { name: "mkfs.cramfs", run: mkfs_cramfs::run },
    NativeApplet { name: "mkfs.ext2", run: e2fsprogs::run_mkfs_ext2 },
    NativeApplet { name: "mkfs.ext3", run: e2fsprogs::run_mkfs_ext3 },
    NativeApplet { name: "mkfs.ext4", run: e2fsprogs::run_mkfs_ext4 },
    NativeApplet { name: "mkfs.minix", run: mkfs_minix::run },
    NativeApplet { name: "mklost+found", run: e2fsprogs::run_mklost_found },
    NativeApplet { name: "mknod", run: mknod::run },
    NativeApplet { name: "mkswap", run: mkswap::run },
    NativeApplet { name: "mktemp", run: mktemp::run },
    NativeApplet { name: "modinfo", run: kmod::run },
    NativeApplet { name: "modprobe", run: kmod::run },
    NativeApplet { name: "more", run: more::run },
    NativeApplet { name: "mount", run: mount::run },
    NativeApplet { name: "mountpoint", run: mountpoint::run },
    NativeApplet { name: "msgfmt", run: posix_dev_i18n::run_msgfmt },
    NativeApplet { name: "mv", run: mv::run },
    NativeApplet { name: "namei", run: namei::run },
    NativeApplet { name: "nc", run: netcat::run_nc },
    NativeApplet { name: "ncursesw6-config", run: ncurses::run_config_applet },
    NativeApplet { name: "netcat", run: netcat::run_nc },
    NativeApplet { name: "netshaper", run: iproute2::run_netshaper },
    NativeApplet { name: "newgidmap", run: shadow::run },
    NativeApplet { name: "newgrp", run: newgrp::run },
    NativeApplet { name: "newuidmap", run: shadow::run },
    NativeApplet { name: "newusers", run: shadow::run },
    NativeApplet { name: "ngettext", run: posix_dev_i18n::run_ngettext },
    NativeApplet { name: "nice", run: nice::run },
    NativeApplet { name: "nl", run: nl::run },
    NativeApplet { name: "nm", run: posix_bintools::run_nm },
    NativeApplet { name: "nohup", run: nohup::run },
    NativeApplet { name: "nologin", run: nologin::run },
    NativeApplet { name: "nproc", run: nproc::run },
    NativeApplet { name: "nsenter", run: nsenter::run },
    NativeApplet { name: "nstat", run: iproute2::run_nstat },
    NativeApplet { name: "numfmt", run: numfmt::run },
    NativeApplet { name: "od", run: od::run },
    NativeApplet { name: "parisc", run: setarch::run },
    NativeApplet { name: "parisc32", run: setarch::run },
    NativeApplet { name: "parisc64", run: setarch::run },
    NativeApplet { name: "partx", run: partx::run },
    NativeApplet { name: "passwd", run: shadow::run },
    NativeApplet { name: "paste", run: paste::run },
    NativeApplet { name: "patch", run: patch::run },
    NativeApplet { name: "pathchk", run: pathchk::run },
    NativeApplet { name: "pax", run: pax::run },
    NativeApplet { name: "pccritic", run: pkgconf::run_pccritic },
    NativeApplet { name: "pg", run: pg::run },
    NativeApplet { name: "pgrep", run: procps::run },
    NativeApplet { name: "pidof", run: procps::run },
    NativeApplet { name: "pidwait", run: procps::run },
    NativeApplet { name: "ping", run: inetutils::run_ping },
    NativeApplet { name: "ping6", run: inetutils::run_ping6 },
    NativeApplet { name: "pinky", run: pinky::run },
    NativeApplet { name: "pipesz", run: pipesz::run },
    NativeApplet { name: "pivot_root", run: pivot_root::run },
    NativeApplet { name: "pkg-config", run: pkgconf::run_pkgconf },
    NativeApplet { name: "pkgconf", run: pkgconf::run_pkgconf },
    NativeApplet { name: "pkill", run: procps::run },
    NativeApplet { name: "pmap", run: procps::run },
    NativeApplet { name: "poweroff", run: compat_boot::run_poweroff },
    NativeApplet { name: "ppc", run: setarch::run },
    NativeApplet { name: "ppc32", run: setarch::run },
    NativeApplet { name: "ppc64", run: setarch::run },
    NativeApplet { name: "pr", run: pr::run },
    NativeApplet { name: "printenv", run: printenv::run },
    NativeApplet { name: "printf", run: printf::run },
    NativeApplet { name: "prlimit", run: prlimit::run },
    NativeApplet { name: "procps-kill", run: procps::run },
    NativeApplet { name: "procps-uptime", run: procps::run },
    NativeApplet { name: "prs", run: posix_sccs_uucp::run_prs },
    NativeApplet { name: "ps", run: procps::run },
    NativeApplet { name: "ptx", run: ptx::run },
    NativeApplet { name: "pwck", run: shadow::run },
    NativeApplet { name: "pwconv", run: shadow::run },
    NativeApplet { name: "pwd", run: pwd::run },
    NativeApplet { name: "pwdx", run: procps::run },
    NativeApplet { name: "pwunconv", run: shadow::run },
    NativeApplet { name: "raw", run: raw::run },
    NativeApplet { name: "rcp", run: inetutils::run_rcp },
    NativeApplet { name: "rdma", run: iproute2::run_rdma },
    NativeApplet { name: "read", run: posix_shell::run_read },
    NativeApplet { name: "readelf", run: readelf::run_readelf },
    NativeApplet { name: "readlink", run: readlink::run },
    NativeApplet { name: "readonly", run: posix_shell::run_readonly },
    NativeApplet { name: "readprofile", run: readprofile::run },
    NativeApplet { name: "realpath", run: realpath::run },
    NativeApplet { name: "reboot", run: compat_boot::run_reboot },
    NativeApplet { name: "rename", run: ul_rename::run },
    NativeApplet { name: "renice", run: renice::run },
    NativeApplet { name: "reset", run: ncurses::run_tset_applet },
    NativeApplet { name: "resize2fs", run: e2fsprogs::run_resize2fs },
    NativeApplet { name: "resizepart", run: resizepart::run },
    NativeApplet { name: "return", run: posix_shell::run_return },
    NativeApplet { name: "rev", run: rev::run },
    NativeApplet { name: "rexec", run: inetutils::run_rexec },
    NativeApplet { name: "rexecd", run: inetutils::run_rexecd },
    NativeApplet { name: "rfkill", run: rfkill::run },
    NativeApplet { name: "rlogin", run: inetutils::run_rlogin },
    NativeApplet { name: "rlogind", run: inetutils::run_rlogind },
    NativeApplet { name: "rm", run: rm::run },
    NativeApplet { name: "rmdel", run: posix_sccs_uucp::run_rmdel },
    NativeApplet { name: "rmdir", run: rmdir::run },
    NativeApplet { name: "rmmod", run: kmod::run },
    NativeApplet { name: "rmt", run: tar::run_rmt_applet },
    NativeApplet { name: "routel", run: iproute2::run_routel },
    NativeApplet { name: "rsh", run: inetutils::run_rsh },
    NativeApplet { name: "rshd", run: inetutils::run_rshd },
    NativeApplet { name: "rtacct", run: iproute2::run_rtacct },
    NativeApplet { name: "rtcwake", run: rtcwake::run },
    NativeApplet { name: "rtmon", run: iproute2::run_rtmon },
    NativeApplet { name: "rtstat", run: iproute2::run_rtstat },
    NativeApplet { name: "runuser", run: runuser::run },
    NativeApplet { name: "s390", run: setarch::run },
    NativeApplet { name: "s390x", run: setarch::run },
    NativeApplet { name: "sact", run: posix_sccs_uucp::run_sact },
    NativeApplet { name: "sccs", run: posix_sccs_uucp::run_sccs },
    NativeApplet { name: "screen", run: pty_mux::run_screen },
    NativeApplet { name: "script", run: script::run },
    NativeApplet { name: "scriptlive", run: scriptlive::run },
    NativeApplet { name: "scriptreplay", run: scriptreplay::run },
    NativeApplet { name: "sdiff", run: diffutils::run_sdiff },
    NativeApplet { name: "sed", run: sed::run },
    NativeApplet { name: "seq", run: seq::run },
    NativeApplet { name: "set", run: posix_shell::run_set },
    NativeApplet { name: "setarch", run: setarch::run },
    NativeApplet { name: "setfacl", run: acl_tools::run_setfacl },
    NativeApplet { name: "setfattr", run: attr_tools::run_setfattr },
    NativeApplet { name: "setpgid", run: setpgid::run },
    NativeApplet { name: "setpriv", run: setpriv::run },
    NativeApplet { name: "setsid", run: setsid::run },
    NativeApplet { name: "setterm", run: setterm::run },
    NativeApplet { name: "sfdisk", run: sfdisk::run },
    NativeApplet { name: "sg", run: shadow::run },
    NativeApplet { name: "sh", run: posix_shell::run_sh },
    NativeApplet { name: "sha1sum", run: cksum::run_sha1sum },
    NativeApplet { name: "sha224sum", run: cksum::run_sha224sum },
    NativeApplet { name: "sha256sum", run: cksum::run_sha256sum },
    NativeApplet { name: "sha384sum", run: cksum::run_sha384sum },
    NativeApplet { name: "sha512sum", run: cksum::run_sha512sum },
    NativeApplet { name: "shadow-chfn", run: shadow::run },
    NativeApplet { name: "shadow-chsh", run: shadow::run },
    NativeApplet { name: "shadow-login", run: shadow::run },
    NativeApplet { name: "shadow-newgrp", run: shadow::run },
    NativeApplet { name: "shadow-nologin", run: shadow::run },
    NativeApplet { name: "shadow-su", run: shadow::run },
    NativeApplet { name: "shadow-vigr", run: shadow::run },
    NativeApplet { name: "shadow-vipw", run: shadow::run },
    NativeApplet { name: "shift", run: posix_shell::run_shift },
    NativeApplet { name: "shred", run: shred::run },
    NativeApplet { name: "shuf", run: shuf::run },
    NativeApplet { name: "skill", run: procps::run },
    NativeApplet { name: "slabtop", run: procps::run },
    NativeApplet { name: "sleep", run: sleep::run },
    NativeApplet { name: "snice", run: procps::run },
    NativeApplet { name: "sort", run: sort::run },
    NativeApplet { name: "sparc", run: setarch::run },
    NativeApplet { name: "sparc32", run: setarch::run },
    NativeApplet { name: "sparc32bash", run: setarch::run },
    NativeApplet { name: "sparc64", run: setarch::run },
    NativeApplet { name: "spdxtool", run: pkgconf::run_spdxtool },
    NativeApplet { name: "split", run: split::run },
    NativeApplet { name: "ss", run: iproute2::run_ss },
    NativeApplet { name: "stat", run: stat::run },
    NativeApplet { name: "stdbuf", run: stdbuf::run },
    NativeApplet { name: "strings", run: posix_bintools::run_strings },
    NativeApplet { name: "strip", run: posix_bintools::run_strip },
    NativeApplet { name: "stty", run: stty::run },
    NativeApplet { name: "su", run: su::run },
    NativeApplet { name: "sulogin", run: sulogin::run },
    NativeApplet { name: "sum", run: sum::run },
    NativeApplet { name: "swaplabel", run: swaplabel::run },
    NativeApplet { name: "swapoff", run: swapoff::run },
    NativeApplet { name: "swapon", run: swapon::run },
    NativeApplet { name: "switch_root", run: switch_root::run },
    NativeApplet { name: "sync", run: sync::run },
    NativeApplet { name: "sysctl", run: procps::run },
    NativeApplet { name: "syslogd", run: inetutils::run_syslogd },
    NativeApplet { name: "tabs", run: ncurses::run_tabs_applet },
    NativeApplet { name: "tac", run: tac::run },
    NativeApplet { name: "tail", run: tail::run },
    NativeApplet { name: "talk", run: inetutils::run_talk },
    NativeApplet { name: "talkd", run: inetutils::run_talkd },
    NativeApplet { name: "tar", run: tar::run_tar_applet },
    NativeApplet { name: "taskset", run: taskset::run },
    NativeApplet { name: "tc", run: iproute2::run_tc },
    NativeApplet { name: "tee", run: tee::run },
    NativeApplet { name: "telnet", run: inetutils::run_telnet },
    NativeApplet { name: "telnetd", run: inetutils::run_telnetd },
    NativeApplet { name: "test", run: test_applet::run },
    NativeApplet { name: "tftp", run: inetutils::run_tftp },
    NativeApplet { name: "tftpd", run: inetutils::run_tftpd },
    NativeApplet { name: "tic", run: ncurses::run_tic_applet },
    NativeApplet { name: "time", run: posix_filters::run_time },
    NativeApplet { name: "timeout", run: timeout::run },
    NativeApplet { name: "times", run: posix_shell::run_times },
    NativeApplet { name: "tipc", run: iproute2::run_tipc },
    NativeApplet { name: "tload", run: procps::run },
    NativeApplet { name: "tmux", run: pty_mux::run_tmux },
    NativeApplet { name: "toe", run: ncurses::run_toe_applet },
    NativeApplet { name: "top", run: procps::run },
    NativeApplet { name: "touch", run: touch::run },
    NativeApplet { name: "tput", run: ncurses::run_tput_applet },
    NativeApplet { name: "tr", run: tr::run },
    NativeApplet { name: "traceroute", run: inetutils::run_traceroute },
    NativeApplet { name: "trap", run: posix_shell::run_trap },
    NativeApplet { name: "tree", run: text_extras::run_tree },
    NativeApplet { name: "true", run: true_false::run_true },
    NativeApplet { name: "truncate", run: truncate::run },
    NativeApplet { name: "tset", run: ncurses::run_tset_applet },
    NativeApplet { name: "tsort", run: tsort::run },
    NativeApplet { name: "tty", run: tty::run },
    NativeApplet { name: "tune2fs", run: e2fsprogs::run_tune2fs },
    NativeApplet { name: "tunelp", run: tunelp::run },
    NativeApplet { name: "type", run: posix_shell::run_type },
    NativeApplet { name: "uclampset", run: uclampset::run },
    NativeApplet { name: "ul", run: ul_applet::run },
    NativeApplet { name: "ulimit", run: posix_shell::run_ulimit },
    NativeApplet { name: "umask", run: posix_shell::run_umask },
    NativeApplet { name: "umount", run: umount::run },
    NativeApplet { name: "unalias", run: posix_shell::run_unalias },
    NativeApplet { name: "uname", run: uname_arch::run_uname },
    NativeApplet { name: "uname26", run: setarch::run },
    NativeApplet { name: "uncompress", run: gzip_cmd::run_uncompress },
    NativeApplet { name: "unexpand", run: unexpand::run },
    NativeApplet { name: "unget", run: posix_sccs_uucp::run_unget },
    NativeApplet { name: "uniq", run: uniq::run },
    NativeApplet { name: "unix2dos", run: text_extras::run_unix2dos },
    NativeApplet { name: "unlink", run: unlink::run },
    NativeApplet { name: "unlz4", run: lz4_cmd::run_unlz4 },
    NativeApplet { name: "unlzma", run: xz_cmd::run_unlzma },
    NativeApplet { name: "unset", run: posix_shell::run_unset },
    NativeApplet { name: "unshare", run: unshare::run },
    NativeApplet { name: "unxz", run: xz_cmd::run_unxz },
    NativeApplet { name: "unzip", run: zip_unzip::run_unzip },
    NativeApplet { name: "unzstd", run: zstd_cmd::run_unzstd },
    NativeApplet { name: "updatedb", run: findutils::run_updatedb_applet },
    NativeApplet { name: "uptime", run: uptime::run },
    NativeApplet { name: "useradd", run: shadow::run },
    NativeApplet { name: "userdel", run: shadow::run },
    NativeApplet { name: "usermod", run: shadow::run },
    NativeApplet { name: "users", run: users::run },
    NativeApplet { name: "util-linux-kill", run: ul_kill::run },
    NativeApplet { name: "utmpdump", run: utmpdump::run },
    NativeApplet { name: "uucp", run: posix_sccs_uucp::run_uucp },
    NativeApplet { name: "uucpd", run: inetutils::run_uucpd },
    NativeApplet { name: "uudecode", run: posix_filters::run_uudecode },
    NativeApplet { name: "uuencode", run: posix_filters::run_uuencode },
    NativeApplet { name: "uuidd", run: uuidd::run },
    NativeApplet { name: "uuidgen", run: uuidgen::run },
    NativeApplet { name: "uuidparse", run: uuidparse::run },
    NativeApplet { name: "uustat", run: posix_sccs_uucp::run_uustat },
    NativeApplet { name: "uux", run: posix_sccs_uucp::run_uux },
    NativeApplet { name: "val", run: posix_sccs_uucp::run_val },
    NativeApplet { name: "vdir", run: ls::run_vdir },
    NativeApplet { name: "vdpa", run: iproute2::run_vdpa },
    NativeApplet { name: "vi", run: posix_editors::run_vi },
    NativeApplet { name: "vigr", run: vipw::run },
    NativeApplet { name: "vipw", run: vipw::run },
    NativeApplet { name: "vmstat", run: procps::run },
    NativeApplet { name: "w", run: procps::run },
    NativeApplet { name: "wait", run: posix_shell::run_wait },
    NativeApplet { name: "waitpid", run: waitpid::run },
    NativeApplet { name: "wall", run: wall::run },
    NativeApplet { name: "watch", run: procps::run },
    NativeApplet { name: "wc", run: wc::run },
    NativeApplet { name: "wdctl", run: wdctl::run },
    NativeApplet { name: "wget", run: wget::run_wget },
    NativeApplet { name: "what", run: posix_sccs_uucp::run_what },
    NativeApplet { name: "whereis", run: whereis::run },
    NativeApplet { name: "which", run: compat_boot::run_which },
    NativeApplet { name: "who", run: who::run },
    NativeApplet { name: "whoami", run: whoami::run },
    NativeApplet { name: "whois", run: inetutils::run_whois },
    NativeApplet { name: "wipefs", run: wipefs::run },
    NativeApplet { name: "write", run: write::run },
    NativeApplet { name: "x86_64", run: setarch::run },
    NativeApplet { name: "xargs", run: findutils::run_xargs_applet },
    NativeApplet { name: "xgettext", run: posix_dev_i18n::run_xgettext },
    NativeApplet { name: "xxd", run: text_extras::run_xxd },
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
    NativeApplet { name: "zip", run: zip_unzip::run_zip },
    NativeApplet { name: "zless", run: gzip_cmd::run_zless },
    NativeApplet { name: "zmore", run: gzip_cmd::run_zmore },
    NativeApplet { name: "znew", run: gzip_cmd::run_znew },
    NativeApplet { name: "zramctl", run: zramctl::run },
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
        assert_eq!(NATIVE_APPLETS.len(), 600);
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
        sys.stdin = b"abcdef\n".to_vec();
        assert_eq!(dispatch(b"colrm", b"colrm", &[b"2", b"4"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"aef\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abc\ndef\n".to_vec();
        assert_eq!(dispatch(b"rev", b"rev", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"cba\nfed\n");

        let mut sys = MockSys::default();
        sys.files.insert(b"left".to_vec(), b"L".to_vec());
        sys.files.insert(b"right".to_vec(), b"R".to_vec());
        assert_eq!(dispatch(b"exch", b"exch", &[b"left", b"right"], &mut sys), Some(0));
        assert_eq!(sys.files.get(b"left".as_slice()), Some(&b"R".to_vec()));
        assert_eq!(sys.files.get(b"right".as_slice()), Some(&b"L".to_vec()));

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mcookie", b"mcookie", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout.len(), 33);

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
        assert_eq!(dispatch(b"nologin", b"nologin", &[], &mut sys), Some(1));
        assert_eq!(sys.stdout, b"This account is currently not available.\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"findfs", b"findfs", &[b"not-a-tag"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"not-a-tag\n");

        let mut sys = MockSys::default();
        sys.files.insert(
            b"irq".to_vec(),
            b"           CPU0       CPU1\n  0:        100         50   IO-APIC   2-edge      timer\n".to_vec(),
        );
        assert_eq!(dispatch(b"lsirq", b"lsirq", &[b"-i", b"irq"], &mut sys), Some(0));
        assert_eq!(
            sys.stdout,
            b"IRQ TOTAL NAME\n  0   150 IO-APIC 2-edge timer\n"
        );

        let mut sys = MockSys::default();
        sys.files.insert(b"words".to_vec(), b"alpha\nbeta\nbetatron\ngamma\n".to_vec());
        assert_eq!(dispatch(b"look", b"look", &[b"beta", b"words"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"beta\nbetatron\n");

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
        assert_eq!(dispatch(b"coresched", b"coresched", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"coresched from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"chcpu", b"chcpu", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"chcpu from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        sys.files.insert(b"file".to_vec(), b"x".to_vec());
        assert_eq!(dispatch(b"namei", b"namei", &[b"file"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"f: file\n - file\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"flock", b"flock", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"flock from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"blockdev", b"blockdev", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"blockdev from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"scriptreplay", b"scriptreplay", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"scriptreplay from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        sys.stdin = b"one\n\x08X\ntwo\rTHREE\n".to_vec();
        assert_eq!(dispatch(b"col", b"col", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"one\nX\nt\x08Tw\x08Ho\x08REE\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"getopt", b"getopt", &[b"-o", b"ab:", b"--", b"-a", b"-b", b"value", b"tail"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b" -a -b 'value' -- 'tail'\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mkfs.bfs", b"mkfs.bfs", &[b"-V"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"mkfs.bfs from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"chrt", b"chrt", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"chrt from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"rfkill", b"rfkill", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"rfkill from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"setarch", b"setarch", &[b"--show=0"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"PER_LINUX\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"setarch", b"setarch", &[b"--show=0x00800000"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"PER_LINUX_32BIT\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"x86_64", b"x86_64", &[b"--version"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"x86_64 from util-linux 2.42.4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"sparc32bash", b"sparc32bash", &[b"--version"], &mut sys), Some(1));
        assert_eq!(sys.stderr, b"sparc32bash: sparc32bash: Unrecognized architecture\n");

        for name in [
            b"blkzone".as_slice(),
            b"ipcrm".as_slice(),
            b"fstrim".as_slice(),
            b"prlimit".as_slice(),
            b"fsck.cramfs".as_slice(),
            b"mkfs.cramfs".as_slice(),
            b"rtcwake".as_slice(),
            b"wdctl".as_slice(),
            b"ul".as_slice(),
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

        for name in [
            b"enosys".as_slice(),
            b"ipcs".as_slice(),
            b"last".as_slice(),
            b"lastb".as_slice(),
            b"lsclocks".as_slice(),
            b"lslocks".as_slice(),
            b"lsmem".as_slice(),
            b"mkfs.minix".as_slice(),
            b"setterm".as_slice(),
            b"uuidd".as_slice(),
        ] {
            let mut sys = MockSys::default();
            assert_eq!(dispatch(name, name, &[b"--version"], &mut sys), Some(0));
            assert!(sys.stdout.ends_with(b" from util-linux 2.42.4\n"));
        }
        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mkswap", b"mkswap", &[b"--version"], &mut sys), Some(0));
        assert_eq!(
            sys.stdout,
            b"mkswap from util-linux 2.42.4 (features: extends-check, nocow, fallocate, blkid-check, uuid)\n"
        );

        for name in [
            b"column".as_slice(),
            b"eject".as_slice(),
            b"logger".as_slice(),
            b"losetup".as_slice(),
            b"nsenter".as_slice(),
            b"partx".as_slice(),
            b"setpriv".as_slice(),
            b"wipefs".as_slice(),
            b"zramctl".as_slice(),
        ] {
            let mut sys = MockSys::default();
            assert_eq!(dispatch(name, name, &[b"--version"], &mut sys), Some(0));
            assert!(sys.stdout.ends_with(b" from util-linux 2.42.4\n"));
        }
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
