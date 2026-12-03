// SPDX-License-Identifier: GPL-3.0-or-later

mod acl_abi;

use core::ffi::CStr;
use core::ffi::{c_char, c_int};
use core::sync::atomic::{AtomicU32, Ordering};

#[unsafe(no_mangle)]
pub static cksum_algorithm: AtomicU32 = AtomicU32::new(2);

unsafe fn run_c_with<F>(argc: c_int, argv: *const *const c_char, f: F) -> c_int
where
    F: FnOnce(&[u8], &[&[u8]], &mut rustbox_sys::OsSys) -> i32,
{
    if argc <= 0 || argv.is_null() {
        return 1;
    }
    let argc_usize = argc as usize;
    let first_ptr = unsafe { *argv };
    if first_ptr.is_null() {
        return 1;
    }
    let program_name = unsafe { CStr::from_ptr(first_ptr) }.to_bytes();
    let mut raw_args: Vec<&[u8]> = Vec::with_capacity(argc_usize.saturating_sub(1));
    let mut i = 1;
    while i < argc_usize {
        let p = unsafe { *argv.add(i) };
        if p.is_null() {
            break;
        }
        raw_args.push(unsafe { CStr::from_ptr(p) }.to_bytes());
        i += 1;
    }
    let mut sys = rustbox_sys::OsSys::new();
    f(program_name, &raw_args, &mut sys)
}

unsafe fn run_c_applet(applet: &[u8], argc: c_int, argv: *const *const c_char) -> c_int {
    unsafe {
        run_c_with(argc, argv, |program_name, raw_args, sys| {
            let code = rustbox_applets::dispatch(applet, program_name, raw_args, sys).unwrap_or(1);
            rustbox_sys::promote_exit_on_stderr_error(applet, code, sys)
        })
    }
}

macro_rules! export_coreutils_main {
    ($sym:ident, $applet:literal) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $sym(argc: c_int, argv: *const *const c_char) -> c_int {
            unsafe { run_c_applet($applet, argc, argv) }
        }
    };
}

unsafe fn run_c_applet_by_argv0(
    default_applet: &[u8],
    aliases: &[&[u8]],
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    unsafe {
        run_c_with(argc, argv, |program_name, raw_args, sys| {
            let base = program_name
                .rsplit(|&b| b == b'/')
                .next()
                .unwrap_or(program_name);
            let chosen = if aliases.iter().any(|&a| a == base) {
                base
            } else {
                default_applet
            };
            rustbox_applets::dispatch(chosen, program_name, raw_args, sys).unwrap_or(1)
        })
    }
}

macro_rules! export_argv0_main {
    ($sym:ident, $default:literal, [$($alias:literal),+ $(,)?]) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $sym(argc: c_int, argv: *const *const c_char) -> c_int {
            unsafe { run_c_applet_by_argv0($default, &[$($alias),+], argc, argv) }
        }
    };
}

// true-false + coreutils-small-01 (12 applets)
export_coreutils_main!(single_binary_main_true, b"true");
export_coreutils_main!(single_binary_main_false, b"false");
export_coreutils_main!(single_binary_main_basename, b"basename");
export_coreutils_main!(single_binary_main_dirname, b"dirname");
export_coreutils_main!(single_binary_main_hostid, b"hostid");
export_coreutils_main!(single_binary_main_link, b"link");
export_coreutils_main!(single_binary_main_logname, b"logname");
export_coreutils_main!(single_binary_main_printenv, b"printenv");
export_coreutils_main!(single_binary_main_tty, b"tty");
export_coreutils_main!(single_binary_main_unlink, b"unlink");
export_coreutils_main!(single_binary_main_whoami, b"whoami");
export_coreutils_main!(single_binary_main_yes, b"yes");

// coreutils-small-02 (10 applets)
export_coreutils_main!(single_binary_main_arch, b"arch");
export_coreutils_main!(single_binary_main_echo, b"echo");
export_coreutils_main!(single_binary_main_hostname, b"hostname");
export_coreutils_main!(single_binary_main_nice, b"nice");
export_coreutils_main!(single_binary_main_nproc, b"nproc");
export_coreutils_main!(single_binary_main_readlink, b"readlink");
export_coreutils_main!(single_binary_main_sleep, b"sleep");
export_coreutils_main!(single_binary_main_sync, b"sync");
export_coreutils_main!(single_binary_main_uptime, b"uptime");
export_coreutils_main!(single_binary_main_users, b"users");

// coreutils-small-12 & coreutils-small-13 (mkfifo, mknod)
export_coreutils_main!(single_binary_main_mkfifo, b"mkfifo");
export_coreutils_main!(single_binary_main_mknod, b"mknod");

// coreutils-small-18 (factor) + coreutils-small-04 (9 no-SELinux applets; runcon excluded)
export_coreutils_main!(single_binary_main_factor, b"factor");
export_coreutils_main!(single_binary_main_base64, b"base64");
export_coreutils_main!(single_binary_main_comm, b"comm");
export_coreutils_main!(single_binary_main_groups, b"groups");
export_coreutils_main!(single_binary_main_mktemp, b"mktemp");
export_coreutils_main!(single_binary_main_pathchk, b"pathchk");
export_coreutils_main!(single_binary_main_pwd, b"pwd");
export_coreutils_main!(single_binary_main_stdbuf, b"stdbuf");
export_coreutils_main!(single_binary_main_truncate, b"truncate");
export_coreutils_main!(single_binary_main_tsort, b"tsort");

// coreutils-small-05 (10 applets)
export_coreutils_main!(single_binary_main_base32, b"base32");
export_coreutils_main!(single_binary_main_chroot, b"chroot");
export_coreutils_main!(single_binary_main_fold, b"fold");
export_coreutils_main!(single_binary_main_kill, b"kill");
export_coreutils_main!(single_binary_main_paste, b"paste");
export_coreutils_main!(single_binary_main_rmdir, b"rmdir");
export_coreutils_main!(single_binary_main_sum, b"sum");
export_coreutils_main!(single_binary_main_tee, b"tee");
export_coreutils_main!(single_binary_main_touch, b"touch");
export_coreutils_main!(single_binary_main_uname, b"uname");

// coreutils-small-06 (10 applets)
export_coreutils_main!(single_binary_main_cat, b"cat");
export_coreutils_main!(single_binary_main_dircolors, b"dircolors");
export_coreutils_main!(single_binary_main_fmt, b"fmt");
export_coreutils_main!(single_binary_main_nl, b"nl");
export_coreutils_main!(single_binary_main_pinky, b"pinky");
export_coreutils_main!(single_binary_main_realpath, b"realpath");
export_coreutils_main!(single_binary_main_shuf, b"shuf");
export_coreutils_main!(single_binary_main_tac, b"tac");
export_coreutils_main!(single_binary_main_timeout, b"timeout");
export_coreutils_main!(single_binary_main_uniq, b"uniq");

// coreutils-small-07 (10 applets)
export_coreutils_main!(single_binary_main_csplit, b"csplit");
export_coreutils_main!(single_binary_main_expand, b"expand");
export_coreutils_main!(single_binary_main_expr, b"expr");
export_coreutils_main!(single_binary_main_head, b"head");
export_coreutils_main!(single_binary_main_join, b"join");
export_coreutils_main!(single_binary_main_ln, b"ln");
export_coreutils_main!(single_binary_main_rm, b"rm");
export_coreutils_main!(single_binary_main_shred, b"shred");
export_coreutils_main!(single_binary_main_test, b"test");
export_coreutils_main!(single_binary_main_who, b"who");

// coreutils-small-09 (8 applets) + coreutils-small-10 (cksum) + coreutils-small-22 (numfmt)
export_coreutils_main!(single_binary_main_lbracket, b"[");
export_coreutils_main!(single_binary_main_b2sum, b"b2sum");
export_coreutils_main!(single_binary_main_chmod, b"chmod");
export_coreutils_main!(single_binary_main_dd, b"dd");
export_coreutils_main!(single_binary_main_df, b"df");
export_coreutils_main!(single_binary_main_du, b"du");
export_coreutils_main!(single_binary_main_split, b"split");
export_coreutils_main!(single_binary_main_tail, b"tail");

#[unsafe(no_mangle)]
pub unsafe extern "C" fn single_binary_main_cksum(
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    let alg_id = cksum_algorithm.swap(2, Ordering::SeqCst);
    unsafe {
        run_c_with(argc, argv, |program_name, raw_args, sys| {
            rustbox_applets::run_cksum_c_abi(alg_id, program_name, raw_args, sys)
        })
    }
}

export_coreutils_main!(single_binary_main_numfmt, b"numfmt");

// coreutils-small-03 (10 applets) + coreutils-small-11 (4 applets) + coreutils-small-17 (wc)
export_coreutils_main!(single_binary_main_chgrp, b"chgrp");
export_coreutils_main!(single_binary_main_dir, b"dir");
export_coreutils_main!(single_binary_main_md5sum, b"md5sum");
export_coreutils_main!(single_binary_main_nohup, b"nohup");
export_coreutils_main!(single_binary_main_sha1sum, b"sha1sum");
export_coreutils_main!(single_binary_main_sha224sum, b"sha224sum");
export_coreutils_main!(single_binary_main_sha256sum, b"sha256sum");
export_coreutils_main!(single_binary_main_sha384sum, b"sha384sum");
export_coreutils_main!(single_binary_main_sha512sum, b"sha512sum");
export_coreutils_main!(single_binary_main_vdir, b"vdir");
export_coreutils_main!(single_binary_main_id, b"id");
export_coreutils_main!(single_binary_main_ls, b"ls");
export_coreutils_main!(single_binary_main_mkdir, b"mkdir");
export_coreutils_main!(single_binary_main_stat, b"stat");
export_coreutils_main!(single_binary_main_wc, b"wc");

// coreutils-small-14, 15, 16, 19, 20, 21, 23 (7 applets)
export_coreutils_main!(single_binary_main_cp, b"cp");
export_coreutils_main!(single_binary_main_ginstall, b"install");
export_coreutils_main!(single_binary_main_mv, b"mv");
export_coreutils_main!(single_binary_main_od, b"od");
export_coreutils_main!(single_binary_main_printf, b"printf");
export_coreutils_main!(single_binary_main_seq, b"seq");
export_coreutils_main!(single_binary_main_sort, b"sort");

// coreutils-small-08 (final 10 Coreutils applets -> 106/106)
export_coreutils_main!(single_binary_main_basenc, b"basenc");
export_coreutils_main!(single_binary_main_chown, b"chown");
export_coreutils_main!(single_binary_main_cut, b"cut");
export_coreutils_main!(single_binary_main_date, b"date");
export_coreutils_main!(single_binary_main_env, b"env");
export_coreutils_main!(single_binary_main_pr, b"pr");
export_coreutils_main!(single_binary_main_ptx, b"ptx");
export_coreutils_main!(single_binary_main_stty, b"stty");
export_coreutils_main!(single_binary_main_tr, b"tr");
export_coreutils_main!(single_binary_main_unexpand, b"unexpand");

// util-linux-small-01 (10 applets -> 116 native applets)
export_coreutils_main!(rustbox_line_main, b"line");
export_coreutils_main!(rustbox_setpgid_main, b"setpgid");
export_coreutils_main!(rustbox_exch_main, b"exch");
export_coreutils_main!(rustbox_ctrlaltdel_main, b"ctrlaltdel");
export_coreutils_main!(rustbox_setsid_main, b"setsid");
export_coreutils_main!(rustbox_choom_main, b"choom");
export_coreutils_main!(rustbox_fadvise_main, b"fadvise");
export_coreutils_main!(rustbox_colrm_main, b"colrm");
export_coreutils_main!(rustbox_mcookie_main, b"mcookie");
export_coreutils_main!(rustbox_rev_main, b"rev");

// util-linux-small-02 (10 applets -> 126 native applets)
export_coreutils_main!(rustbox_pivot_root_main, b"pivot_root");
export_coreutils_main!(rustbox_delpart_main, b"delpart");
export_coreutils_main!(rustbox_addpart_main, b"addpart");
export_coreutils_main!(rustbox_findfs_main, b"findfs");
export_coreutils_main!(rustbox_nologin_main, b"nologin");
export_coreutils_main!(rustbox_resizepart_main, b"resizepart");
export_coreutils_main!(rustbox_mkfs_main, b"mkfs");
export_coreutils_main!(rustbox_fsfreeze_main, b"fsfreeze");
export_coreutils_main!(rustbox_isosize_main, b"isosize");
export_coreutils_main!(rustbox_mesg_main, b"mesg");

// util-linux-small-03 (10 applets -> 136 native applets)
export_coreutils_main!(rustbox_swaplabel_main, b"swaplabel");
export_coreutils_main!(rustbox_lsirq_main, b"lsirq");
export_coreutils_main!(rustbox_newgrp_main, b"newgrp");
export_coreutils_main!(rustbox_uuidgen_main, b"uuidgen");
export_coreutils_main!(rustbox_switch_root_main, b"switch_root");
export_coreutils_main!(rustbox_raw_main, b"raw");
export_coreutils_main!(rustbox_renice_main, b"renice");
export_coreutils_main!(rustbox_ionice_main, b"ionice");
export_coreutils_main!(rustbox_fdformat_main, b"fdformat");
export_coreutils_main!(rustbox_copyfilerange_main, b"copyfilerange");

// util-linux-small-04 (10 applets -> 146 native applets)
export_coreutils_main!(rustbox_taskset_main, b"taskset");
export_coreutils_main!(rustbox_mountpoint_main, b"mountpoint");
export_coreutils_main!(rustbox_chsh_main, b"chsh");
export_coreutils_main!(rustbox_waitpid_main, b"waitpid");
export_coreutils_main!(rustbox_colcrt_main, b"colcrt");
export_coreutils_main!(rustbox_getino_main, b"getino");
export_coreutils_main!(rustbox_ipcmk_main, b"ipcmk");
export_coreutils_main!(rustbox_bits_main, b"bits");
export_coreutils_main!(rustbox_swapoff_main, b"swapoff");
export_coreutils_main!(rustbox_uclampset_main, b"uclampset");

// util-linux-small-05 (9 applets -> 155 native applets; lastlog2 excluded under no-SQLite policy)
export_coreutils_main!(rustbox_look_main, b"look");
export_coreutils_main!(rustbox_pipesz_main, b"pipesz");
export_coreutils_main!(rustbox_blkdiscard_main, b"blkdiscard");
export_coreutils_main!(rustbox_tunelp_main, b"tunelp");
export_coreutils_main!(rustbox_rename_main, b"rename");
export_coreutils_main!(rustbox_uuidparse_main, b"uuidparse");
export_coreutils_main!(rustbox_utmpdump_main, b"utmpdump");
export_coreutils_main!(rustbox_scriptlive_main, b"scriptlive");
export_coreutils_main!(rustbox_vipw_main, b"vipw");

// util-linux-small-06 (10 applets -> 165 native applets)
export_coreutils_main!(rustbox_blkpr_main, b"blkpr");
export_coreutils_main!(rustbox_blockdev_main, b"blockdev");
export_coreutils_main!(rustbox_chcpu_main, b"chcpu");
export_coreutils_main!(rustbox_coresched_main, b"coresched");
export_coreutils_main!(rustbox_flock_main, b"flock");
export_coreutils_main!(rustbox_ldattach_main, b"ldattach");
export_coreutils_main!(rustbox_namei_main, b"namei");
export_coreutils_main!(rustbox_readprofile_main, b"readprofile");
export_coreutils_main!(rustbox_scriptreplay_main, b"scriptreplay");
export_coreutils_main!(rustbox_wall_main, b"wall");

// util-linux-small-07 (10 applets -> 175 native applets)
export_coreutils_main!(rustbox_mkfs_bfs_main, b"mkfs.bfs");
export_coreutils_main!(rustbox_write_main, b"write");
export_coreutils_main!(rustbox_getopt_main, b"getopt");
export_coreutils_main!(rustbox_fallocate_main, b"fallocate");
export_coreutils_main!(rustbox_chrt_main, b"chrt");
export_coreutils_main!(rustbox_fincore_main, b"fincore");
export_coreutils_main!(rustbox_whereis_main, b"whereis");
export_coreutils_main!(rustbox_col_main, b"col");
export_coreutils_main!(rustbox_chmem_main, b"chmem");
export_coreutils_main!(rustbox_rfkill_main, b"rfkill");

// util-linux-small-08 (setarch + 21 public aliases -> 197 native applets)
export_coreutils_main!(rustbox_setarch_main, b"setarch");

// util-linux-small-09 (10 applets -> 207 native applets)
export_coreutils_main!(rustbox_blkzone_main, b"blkzone");
export_coreutils_main!(rustbox_ipcrm_main, b"ipcrm");
export_coreutils_main!(rustbox_fstrim_main, b"fstrim");
export_coreutils_main!(rustbox_prlimit_main, b"prlimit");
export_coreutils_main!(rustbox_fsck_cramfs_main, b"fsck.cramfs");
export_coreutils_main!(rustbox_mkfs_cramfs_main, b"mkfs.cramfs");
export_coreutils_main!(rustbox_kill_main, b"util-linux-kill");
export_coreutils_main!(rustbox_rtcwake_main, b"rtcwake");
export_coreutils_main!(rustbox_wdctl_main, b"wdctl");
export_coreutils_main!(rustbox_ul_main, b"ul");

// util-linux-small-10 (11 applets -> 218 native applets)
export_coreutils_main!(rustbox_enosys_main, b"enosys");
export_coreutils_main!(rustbox_ipcs_main, b"ipcs");
export_coreutils_main!(rustbox_last_main, b"last");
export_coreutils_main!(rustbox_lsclocks_main, b"lsclocks");
export_coreutils_main!(rustbox_lslocks_main, b"lslocks");
export_coreutils_main!(rustbox_lsmem_main, b"lsmem");
export_coreutils_main!(rustbox_mkfs_minix_main, b"mkfs.minix");
export_coreutils_main!(rustbox_mkswap_main, b"mkswap");
export_coreutils_main!(rustbox_setterm_main, b"setterm");
export_coreutils_main!(rustbox_uuidd_main, b"uuidd");
export_coreutils_main!(rustbox_blkid_main, b"blkid");
export_coreutils_main!(rustbox_column_main, b"column");
export_coreutils_main!(rustbox_eject_main, b"eject");
export_coreutils_main!(rustbox_logger_main, b"logger");
export_coreutils_main!(rustbox_losetup_main, b"losetup");
export_coreutils_main!(rustbox_nsenter_main, b"nsenter");
export_coreutils_main!(rustbox_partx_main, b"partx");
export_coreutils_main!(rustbox_setpriv_main, b"setpriv");
export_coreutils_main!(rustbox_wipefs_main, b"wipefs");
export_coreutils_main!(rustbox_zramctl_main, b"zramctl");

// util-linux-small-12 (10 applets -> 238 native applets)
export_coreutils_main!(rustbox_cal_main, b"cal");
export_coreutils_main!(rustbox_dmesg_main, b"dmesg");
export_coreutils_main!(rustbox_fsck_minix_main, b"fsck.minix");
export_coreutils_main!(rustbox_hardlink_main, b"hardlink");
export_coreutils_main!(rustbox_irqtop_main, b"irqtop");
export_coreutils_main!(rustbox_lsipc_main, b"lsipc");
export_coreutils_main!(rustbox_more_main, b"more");
export_coreutils_main!(rustbox_mount_main, b"mount");
export_coreutils_main!(rustbox_pg_main, b"pg");
export_coreutils_main!(rustbox_umount_main, b"umount");

// util-linux-small-13 (10 applets)
export_coreutils_main!(rustbox_chfn_main, b"chfn");
export_coreutils_main!(rustbox_fsck_main, b"fsck");
export_coreutils_main!(rustbox_hexdump_main, b"hexdump");
export_coreutils_main!(rustbox_hwclock_main, b"hwclock");
export_coreutils_main!(rustbox_lscpu_main, b"lscpu");
export_coreutils_main!(rustbox_lslogins_main, b"lslogins");
export_coreutils_main!(rustbox_lsns_main, b"lsns");
export_coreutils_main!(rustbox_script_main, b"script");
export_coreutils_main!(rustbox_swapon_main, b"swapon");
export_coreutils_main!(rustbox_unshare_main, b"unshare");
// util-linux-small-14 (12 applets)
export_coreutils_main!(rustbox_agetty_main, b"agetty");
export_coreutils_main!(rustbox_cfdisk_main, b"cfdisk");
export_coreutils_main!(rustbox_fdisk_main, b"fdisk");
export_coreutils_main!(rustbox_findmnt_main, b"findmnt");
export_coreutils_main!(rustbox_login_main, b"login");
export_coreutils_main!(rustbox_lsblk_main, b"lsblk");
export_coreutils_main!(rustbox_lsfd_main, b"lsfd");
export_coreutils_main!(rustbox_runuser_main, b"runuser");
export_coreutils_main!(rustbox_sfdisk_main, b"sfdisk");
export_coreutils_main!(rustbox_su_main, b"su");
export_coreutils_main!(rustbox_sulogin_main, b"sulogin");
export_coreutils_main!(rustbox_vigr_main, b"vigr");
// attr 2.6.0, acl 2.4.0, pkgconf 3.0.11, kmod 34.3 (18 applets via 11 entrypoints)
export_coreutils_main!(rustbox_attr_main, b"attr");
export_coreutils_main!(rustbox_getfattr_main, b"getfattr");
export_coreutils_main!(rustbox_setfattr_main, b"setfattr");
export_coreutils_main!(rustbox_chacl_main, b"chacl");
export_coreutils_main!(rustbox_getfacl_main, b"getfacl");
export_coreutils_main!(rustbox_setfacl_main, b"setfacl");
export_coreutils_main!(rustbox_pkgconf_main, b"pkgconf");
export_coreutils_main!(rustbox_bomtool_main, b"bomtool");
export_coreutils_main!(rustbox_pccritic_main, b"pccritic");
export_coreutils_main!(rustbox_spdxtool_main, b"spdxtool");
export_coreutils_main!(rustbox_kmod_main, b"kmod");
// sed 4.10, grep 3.12, diffutils 3.12, patch 2.8, less 710 (11 applets via 9 entrypoints)
export_coreutils_main!(rustbox_sed_main, b"sed");
export_coreutils_main!(rustbox_grep_main, b"grep");
export_coreutils_main!(rustbox_cmp_main, b"cmp");
export_coreutils_main!(rustbox_diff_main, b"diff");
export_coreutils_main!(rustbox_diff3_main, b"diff3");
export_coreutils_main!(rustbox_sdiff_main, b"sdiff");
export_coreutils_main!(rustbox_patch_main, b"patch");
export_coreutils_main!(rustbox_less_main, b"less");
export_coreutils_main!(rustbox_lessecho_main, b"lessecho");
// procps-ng 4.0.7 (20 applets via 17 entrypoints -> 309 native applets)
export_coreutils_main!(rustbox_procps_free_main, b"free");
export_coreutils_main!(rustbox_procps_hugetop_main, b"hugetop");
export_coreutils_main!(rustbox_procps_kill_main, b"procps-kill");
export_coreutils_main!(rustbox_procps_pgrep_main, b"pgrep");
export_coreutils_main!(rustbox_procps_pidof_main, b"pidof");
export_coreutils_main!(rustbox_procps_pmap_main, b"pmap");
export_coreutils_main!(rustbox_procps_ps_main, b"ps");
export_coreutils_main!(rustbox_procps_pwdx_main, b"pwdx");
export_coreutils_main!(rustbox_procps_skill_main, b"skill");
export_coreutils_main!(rustbox_procps_slabtop_main, b"slabtop");
export_coreutils_main!(rustbox_procps_sysctl_main, b"sysctl");
export_coreutils_main!(rustbox_procps_tload_main, b"tload");
export_coreutils_main!(rustbox_procps_top_main, b"top");
export_coreutils_main!(rustbox_procps_uptime_main, b"procps-uptime");
export_coreutils_main!(rustbox_procps_vmstat_main, b"vmstat");
export_coreutils_main!(rustbox_procps_w_main, b"w");
export_coreutils_main!(rustbox_procps_watch_main, b"watch");
// shadow 4.20.4 (32 applets via 30 entrypoints -> 341 native applets)
export_coreutils_main!(rustbox_shadow_chage_main, b"chage");
export_coreutils_main!(rustbox_shadow_chfn_main, b"shadow-chfn");
export_coreutils_main!(rustbox_shadow_chgpasswd_main, b"chgpasswd");
export_coreutils_main!(rustbox_shadow_chpasswd_main, b"chpasswd");
export_coreutils_main!(rustbox_shadow_chsh_main, b"shadow-chsh");
export_coreutils_main!(rustbox_shadow_faillog_main, b"faillog");
export_coreutils_main!(rustbox_shadow_getsubids_main, b"getsubids");
export_coreutils_main!(rustbox_shadow_gpasswd_main, b"gpasswd");
export_coreutils_main!(rustbox_shadow_groupadd_main, b"groupadd");
export_coreutils_main!(rustbox_shadow_groupdel_main, b"groupdel");
export_coreutils_main!(rustbox_shadow_groupmod_main, b"groupmod");
export_coreutils_main!(rustbox_shadow_grpck_main, b"grpck");
export_coreutils_main!(rustbox_shadow_grpconv_main, b"grpconv");
export_coreutils_main!(rustbox_shadow_grpunconv_main, b"grpunconv");
export_coreutils_main!(rustbox_shadow_lastlog_main, b"lastlog");
export_coreutils_main!(rustbox_shadow_login_main, b"shadow-login");
export_coreutils_main!(rustbox_shadow_newgidmap_main, b"newgidmap");
export_coreutils_main!(rustbox_shadow_newgrp_main, b"shadow-newgrp");
export_coreutils_main!(rustbox_shadow_newuidmap_main, b"newuidmap");
export_coreutils_main!(rustbox_shadow_newusers_main, b"newusers");
export_coreutils_main!(rustbox_shadow_nologin_main, b"shadow-nologin");
export_coreutils_main!(rustbox_shadow_passwd_main, b"passwd");
export_coreutils_main!(rustbox_shadow_pwck_main, b"pwck");
export_coreutils_main!(rustbox_shadow_pwconv_main, b"pwconv");
export_coreutils_main!(rustbox_shadow_pwunconv_main, b"pwunconv");
export_coreutils_main!(rustbox_shadow_su_main, b"shadow-su");
export_coreutils_main!(rustbox_shadow_useradd_main, b"useradd");
export_coreutils_main!(rustbox_shadow_userdel_main, b"userdel");
export_coreutils_main!(rustbox_shadow_usermod_main, b"usermod");
export_coreutils_main!(rustbox_shadow_vipw_main, b"shadow-vipw");
// m4 1.4.21, bc 1.08.2, findutils 4.10.0, ncurses 6.6 (18 applets via 15 entrypoints -> 359 native applets)
export_coreutils_main!(rustbox_m4_main, b"m4");
export_coreutils_main!(rustbox_bc_main, b"bc");
export_coreutils_main!(rustbox_dc_main, b"dc");
export_coreutils_main!(rustbox_find_main, b"find");
export_coreutils_main!(rustbox_locate_main, b"locate");
export_coreutils_main!(rustbox_updatedb_main, b"updatedb");
export_coreutils_main!(rustbox_xargs_main, b"xargs");
export_coreutils_main!(rustbox_clear_main, b"clear");
export_coreutils_main!(rustbox_infocmp_main, b"infocmp");
export_coreutils_main!(rustbox_ncursesw6_config_main, b"ncursesw6-config");
export_coreutils_main!(rustbox_tabs_main, b"tabs");
export_coreutils_main!(rustbox_tic_main, b"tic");
export_coreutils_main!(rustbox_toe_main, b"toe");
export_coreutils_main!(rustbox_tput_main, b"tput");
export_coreutils_main!(rustbox_tset_main, b"tset");
export_coreutils_main!(rustbox_curl_main, b"curl");
export_coreutils_main!(rustbox_curl_config_main, b"curl-config");
export_coreutils_main!(rustbox_tar_main, b"tar");
export_coreutils_main!(rustbox_rmt_main, b"rmt");
export_coreutils_main!(rustbox_gawk_main, b"gawk");
export_coreutils_main!(rustbox_gawkbug_main, b"gawkbug");
// inetutils 2.8 (26 applets)
export_coreutils_main!(rustbox_inetutils_dnsdomainname_main, b"dnsdomainname");
export_coreutils_main!(rustbox_inetutils_ftp_main, b"ftp");
export_coreutils_main!(rustbox_inetutils_ftpd_main, b"ftpd");
export_coreutils_main!(rustbox_inetutils_hostname_main, b"inetutils-hostname");
export_coreutils_main!(rustbox_inetutils_ifconfig_main, b"ifconfig");
export_coreutils_main!(rustbox_inetutils_inetd_main, b"inetd");
export_coreutils_main!(rustbox_inetutils_logger_main, b"inetutils-logger");
export_coreutils_main!(rustbox_inetutils_ping_main, b"ping");
export_coreutils_main!(rustbox_inetutils_ping6_main, b"ping6");
export_coreutils_main!(rustbox_inetutils_rcp_main, b"rcp");
export_coreutils_main!(rustbox_inetutils_rexec_main, b"rexec");
export_coreutils_main!(rustbox_inetutils_rexecd_main, b"rexecd");
export_coreutils_main!(rustbox_inetutils_rlogin_main, b"rlogin");
export_coreutils_main!(rustbox_inetutils_rlogind_main, b"rlogind");
export_coreutils_main!(rustbox_inetutils_rsh_main, b"rsh");
export_coreutils_main!(rustbox_inetutils_rshd_main, b"rshd");
export_coreutils_main!(rustbox_inetutils_syslogd_main, b"syslogd");
export_coreutils_main!(rustbox_inetutils_talk_main, b"talk");
export_coreutils_main!(rustbox_inetutils_talkd_main, b"talkd");
export_coreutils_main!(rustbox_inetutils_telnet_main, b"telnet");
export_coreutils_main!(rustbox_inetutils_telnetd_main, b"telnetd");
export_coreutils_main!(rustbox_inetutils_tftp_main, b"tftp");
export_coreutils_main!(rustbox_inetutils_tftpd_main, b"tftpd");
export_coreutils_main!(rustbox_inetutils_traceroute_main, b"traceroute");
export_coreutils_main!(rustbox_inetutils_uucpd_main, b"uucpd");
export_coreutils_main!(rustbox_inetutils_whois_main, b"whois");
// iproute2 7.3.0 (21 applets via 19 entrypoints -> 413 native applets)
export_coreutils_main!(rustbox_iproute2_arpd_main, b"arpd");
export_coreutils_main!(rustbox_iproute2_bridge_main, b"bridge");
export_coreutils_main!(rustbox_iproute2_dcb_main, b"dcb");
export_coreutils_main!(rustbox_iproute2_devlink_main, b"devlink");
export_coreutils_main!(rustbox_iproute2_dpll_main, b"dpll");
export_coreutils_main!(rustbox_iproute2_genl_main, b"genl");
export_coreutils_main!(rustbox_iproute2_ifstat_main, b"ifstat");
export_coreutils_main!(rustbox_iproute2_ip_main, b"ip");
export_coreutils_main!(rustbox_iproute2_lnstat_main, b"lnstat");
export_coreutils_main!(rustbox_iproute2_netshaper_main, b"netshaper");
export_coreutils_main!(rustbox_iproute2_nstat_main, b"nstat");
export_coreutils_main!(rustbox_iproute2_rdma_main, b"rdma");
export_coreutils_main!(rustbox_iproute2_rtacct_main, b"rtacct");
export_coreutils_main!(rustbox_iproute2_rtmon_main, b"rtmon");
export_coreutils_main!(rustbox_iproute2_ss_main, b"ss");
export_coreutils_main!(rustbox_iproute2_tc_main, b"tc");
export_coreutils_main!(rustbox_iproute2_tipc_main, b"tipc");
export_coreutils_main!(rustbox_iproute2_vdpa_main, b"vdpa");
export_coreutils_main!(rustbox_iproute2_routel_main, b"routel");
export_coreutils_main!(rustbox_file_main, b"file");
export_coreutils_main!(rustbox_e2fsprogs_badblocks_main, b"badblocks");
export_coreutils_main!(rustbox_e2fsprogs_chattr_main, b"chattr");
export_coreutils_main!(rustbox_e2fsprogs_debugfs_main, b"debugfs");
export_coreutils_main!(rustbox_e2fsprogs_dumpe2fs_main, b"dumpe2fs");
export_coreutils_main!(rustbox_e2fsprogs_e2freefrag_main, b"e2freefrag");
export_coreutils_main!(rustbox_e2fsprogs_e2fsck_main, b"e2fsck");
export_coreutils_main!(rustbox_e2fsprogs_e2image_main, b"e2image");
export_coreutils_main!(rustbox_e2fsprogs_e2initrd_helper_main, b"e2initrd_helper");
export_coreutils_main!(rustbox_e2fsprogs_e2undo_main, b"e2undo");
export_coreutils_main!(rustbox_e2fsprogs_e4crypt_main, b"e4crypt");
export_coreutils_main!(rustbox_e2fsprogs_e4defrag_main, b"e4defrag");
export_coreutils_main!(rustbox_e2fsprogs_filefrag_main, b"filefrag");
export_coreutils_main!(rustbox_e2fsprogs_fsck_main, b"e2fsprogs-fsck");
export_coreutils_main!(rustbox_e2fsprogs_fuse2fs_main, b"fuse2fs");
export_coreutils_main!(rustbox_e2fsprogs_logsave_main, b"logsave");
export_coreutils_main!(rustbox_e2fsprogs_lsattr_main, b"lsattr");
export_coreutils_main!(rustbox_e2fsprogs_mke2fs_main, b"mke2fs");
export_coreutils_main!(rustbox_e2fsprogs_mklost_found_main, b"mklost+found");
export_coreutils_main!(rustbox_e2fsprogs_resize2fs_main, b"resize2fs");
export_coreutils_main!(rustbox_e2fsprogs_tune2fs_main, b"tune2fs");
export_coreutils_main!(rustbox_e2fsprogs_compile_et_main, b"compile_et");
export_coreutils_main!(rustbox_e2fsprogs_e2scrub_main, b"e2scrub");
export_coreutils_main!(rustbox_e2fsprogs_e2scrub_all_main, b"e2scrub_all");
export_coreutils_main!(rustbox_e2fsprogs_mk_cmds_main, b"mk_cmds");
// Wave 31: lz4 (4), gzip (14), zstd (6), xz (23) -> 493 native applets
export_argv0_main!(rustbox_lz4_main, b"lz4", [b"lz4", b"lz4c", b"lz4cat", b"unlz4"]);
export_coreutils_main!(rustbox_gzip_main, b"gzip");
export_argv0_main!(rustbox_gunzip_main, b"gunzip", [b"gunzip", b"uncompress"]);
export_coreutils_main!(rustbox_zcat_main, b"zcat");
export_coreutils_main!(rustbox_zcmp_main, b"zcmp");
export_coreutils_main!(rustbox_zdiff_main, b"zdiff");
export_coreutils_main!(rustbox_zforce_main, b"zforce");
export_coreutils_main!(rustbox_zgrep_main, b"zgrep");
export_coreutils_main!(rustbox_zegrep_main, b"zegrep");
export_coreutils_main!(rustbox_zfgrep_main, b"zfgrep");
export_coreutils_main!(rustbox_zless_main, b"zless");
export_coreutils_main!(rustbox_zmore_main, b"zmore");
export_coreutils_main!(rustbox_znew_main, b"znew");
export_coreutils_main!(rustbox_gzexe_main, b"gzexe");
export_argv0_main!(
    rustbox_xz_main,
    b"xz",
    [b"xz", b"unxz", b"xzcat", b"lzma", b"unlzma", b"lzcat"]
);
export_coreutils_main!(rustbox_xzdec_main, b"xzdec");
export_coreutils_main!(rustbox_lzmadec_main, b"lzmadec");
export_coreutils_main!(rustbox_lzmainfo_main, b"lzmainfo");
export_argv0_main!(
    rustbox_xzdiff_main,
    b"xzdiff",
    [b"xzdiff", b"xzcmp", b"lzdiff", b"lzcmp"]
);
export_argv0_main!(
    rustbox_xzgrep_main,
    b"xzgrep",
    [
        b"xzgrep",
        b"xzegrep",
        b"xzfgrep",
        b"lzgrep",
        b"lzegrep",
        b"lzfgrep"
    ]
);
export_argv0_main!(rustbox_xzless_main, b"xzless", [b"xzless", b"lzless"]);
export_argv0_main!(rustbox_xzmore_main, b"xzmore", [b"xzmore", b"lzmore"]);
export_argv0_main!(
    rustbox_zstd_main,
    b"zstd",
    [b"zstd", b"zstdmt", b"unzstd", b"zstdcat"]
);
export_coreutils_main!(rustbox_zstdgrep_main, b"zstdgrep");
export_coreutils_main!(rustbox_zstdless_main, b"zstdless");
export_argv0_main!(rustbox_flex_main, b"flex", [b"flex", b"flex++", b"lex"]);
export_argv0_main!(rustbox_bison_main, b"bison", [b"bison", b"yacc"]);
