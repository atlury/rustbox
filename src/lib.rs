// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
#![cfg_attr(feature = "freestanding", no_std)]

extern crate alloc;

use alloc::vec::Vec;
#[cfg(not(feature = "freestanding"))]
use std::ffi::{OsStr, OsString};
#[cfg(all(unix, not(feature = "freestanding")))]
use std::os::unix::ffi::OsStrExt;

#[cfg(not(feature = "freestanding"))]
pub type AppletMain = fn(&[OsString]) -> i32;
#[cfg(feature = "freestanding")]
pub type AppletMain = fn(&[Vec<u8>]) -> i32;

pub struct Applet {
    pub name: &'static str,
    pub main: AppletMain,
}

#[cfg(not(feature = "freestanding"))]
fn run_native_applet(name: &[u8], program_name: &[u8], args: &[OsString]) -> i32 {
    #[cfg(unix)]
    let raw_args: Vec<&[u8]> = args.iter().map(|a| a.as_os_str().as_bytes()).collect();
    #[cfg(not(unix))]
    let raw_args: Vec<&[u8]> = Vec::new();
    let mut sys = rustbox_sys::OsSys::new();
    rustbox_applets::dispatch(name, program_name, &raw_args, &mut sys).unwrap_or(127)
}

#[cfg(feature = "freestanding")]
fn run_native_applet(name: &[u8], program_name: &[u8], args: &[Vec<u8>]) -> i32 {
    let raw_args: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    let mut sys = rustbox_sys::OsSys::new();
    rustbox_applets::dispatch(name, program_name, &raw_args, &mut sys).unwrap_or(127)
}

macro_rules! native_applet {
    ($name:literal) => {
        Applet {
            name: $name,
            main: |args| run_native_applet($name.as_bytes(), $name.as_bytes(), args),
        }
    };
}

// Sorted registry of verified pointer-free native safe-Rust applets (106 GNU Coreutils + 154 util-linux + 18 attr/acl/pkgconf/kmod + 11 sed/grep/diffutils/patch/less).
pub static APPLETS: &[Applet] = &[
    native_applet!("."),
    native_applet!(":"),
    native_applet!("["),
    native_applet!("addpart"),
    native_applet!("admin"),
    native_applet!("agetty"),
    native_applet!("alias"),
    native_applet!("ar"),
    native_applet!("arch"),
    native_applet!("arpd"),
    native_applet!("asa"),
    native_applet!("at"),
    native_applet!("attr"),
    native_applet!("awk"),
    native_applet!("b2sum"),
    native_applet!("badblocks"),
    native_applet!("base32"),
    native_applet!("base64"),
    native_applet!("basename"),
    native_applet!("basenc"),
    native_applet!("batch"),
    native_applet!("bc"),
    native_applet!("bg"),
    native_applet!("bison"),
    native_applet!("bits"),
    native_applet!("blkdiscard"),
    native_applet!("blkid"),
    native_applet!("blkpr"),
    native_applet!("blkzone"),
    native_applet!("blockdev"),
    native_applet!("bomtool"),
    native_applet!("break"),
    native_applet!("bridge"),
    native_applet!("bunzip2"),
    native_applet!("bzcat"),
    native_applet!("bzip2"),
    native_applet!("c17"),
    native_applet!("c99"),
    native_applet!("cal"),
    native_applet!("captoinfo"),
    native_applet!("cat"),
    native_applet!("cd"),
    native_applet!("cfdisk"),
    native_applet!("cflow"),
    native_applet!("chacl"),
    native_applet!("chage"),
    native_applet!("chattr"),
    native_applet!("chcpu"),
    native_applet!("chfn"),
    native_applet!("chgpasswd"),
    native_applet!("chgrp"),
    native_applet!("chmem"),
    native_applet!("chmod"),
    native_applet!("choom"),
    native_applet!("chown"),
    native_applet!("chpasswd"),
    native_applet!("chroot"),
    native_applet!("chrt"),
    native_applet!("chsh"),
    native_applet!("cksum"),
    native_applet!("clear"),
    native_applet!("cmp"),
    native_applet!("col"),
    native_applet!("colcrt"),
    native_applet!("colon"),
    native_applet!("colrm"),
    native_applet!("column"),
    native_applet!("comm"),
    native_applet!("command"),
    native_applet!("compile_et"),
    native_applet!("compress"),
    native_applet!("continue"),
    native_applet!("copyfilerange"),
    native_applet!("coresched"),
    native_applet!("cp"),
    native_applet!("cpio"),
    native_applet!("crontab"),
    native_applet!("csplit"),
    native_applet!("ctags"),
    native_applet!("ctrlaltdel"),
    native_applet!("ctstat"),
    native_applet!("curl"),
    native_applet!("curl-config"),
    native_applet!("cut"),
    native_applet!("cxref"),
    native_applet!("date"),
    native_applet!("dc"),
    native_applet!("dcb"),
    native_applet!("dd"),
    native_applet!("debugfs"),
    native_applet!("delpart"),
    native_applet!("delta"),
    native_applet!("depmod"),
    native_applet!("devlink"),
    native_applet!("df"),
    native_applet!("diff"),
    native_applet!("diff3"),
    native_applet!("dir"),
    native_applet!("dircolors"),
    native_applet!("dirname"),
    native_applet!("dmesg"),
    native_applet!("dnsdomainname"),
    native_applet!("dos2unix"),
    native_applet!("dot"),
    native_applet!("dpll"),
    native_applet!("du"),
    native_applet!("dumpe2fs"),
    native_applet!("e2freefrag"),
    native_applet!("e2fsck"),
    native_applet!("e2fsprogs-fsck"),
    native_applet!("e2image"),
    native_applet!("e2initrd_helper"),
    native_applet!("e2label"),
    native_applet!("e2mmpstatus"),
    native_applet!("e2scrub"),
    native_applet!("e2scrub_all"),
    native_applet!("e2undo"),
    native_applet!("e4crypt"),
    native_applet!("e4defrag"),
    native_applet!("echo"),
    native_applet!("ed"),
    native_applet!("egrep"),
    native_applet!("eject"),
    native_applet!("enosys"),
    native_applet!("env"),
    native_applet!("eval"),
    native_applet!("ex"),
    native_applet!("exch"),
    native_applet!("exec"),
    native_applet!("exit"),
    native_applet!("expand"),
    native_applet!("export"),
    native_applet!("expr"),
    native_applet!("factor"),
    native_applet!("fadvise"),
    native_applet!("faillog"),
    native_applet!("fallocate"),
    native_applet!("false"),
    native_applet!("fc"),
    native_applet!("fdformat"),
    native_applet!("fdisk"),
    native_applet!("fg"),
    native_applet!("fgrep"),
    native_applet!("file"),
    native_applet!("filefrag"),
    native_applet!("fincore"),
    native_applet!("find"),
    native_applet!("findfs"),
    native_applet!("findmnt"),
    native_applet!("flex"),
    native_applet!("flex++"),
    native_applet!("flock"),
    native_applet!("fmt"),
    native_applet!("fold"),
    native_applet!("free"),
    native_applet!("fsck"),
    native_applet!("fsck.cramfs"),
    native_applet!("fsck.ext2"),
    native_applet!("fsck.ext3"),
    native_applet!("fsck.ext4"),
    native_applet!("fsck.minix"),
    native_applet!("fsfreeze"),
    native_applet!("fstrim"),
    native_applet!("ftp"),
    native_applet!("ftpd"),
    native_applet!("fuse2fs"),
    native_applet!("fuser"),
    native_applet!("gawk"),
    native_applet!("gawkbug"),
    native_applet!("gencat"),
    native_applet!("genl"),
    native_applet!("get"),
    native_applet!("getconf"),
    native_applet!("getfacl"),
    native_applet!("getfattr"),
    native_applet!("getino"),
    native_applet!("getopt"),
    native_applet!("getopts"),
    native_applet!("getsubids"),
    native_applet!("gettext"),
    native_applet!("gpasswd"),
    native_applet!("grep"),
    native_applet!("groupadd"),
    native_applet!("groupdel"),
    native_applet!("groupmod"),
    native_applet!("groups"),
    native_applet!("grpck"),
    native_applet!("grpconv"),
    native_applet!("grpunconv"),
    native_applet!("gunzip"),
    native_applet!("gzexe"),
    native_applet!("gzip"),
    native_applet!("halt"),
    native_applet!("hardlink"),
    native_applet!("hash"),
    native_applet!("head"),
    native_applet!("hexdump"),
    native_applet!("hostid"),
    native_applet!("hostname"),
    native_applet!("hugetop"),
    native_applet!("hwclock"),
    native_applet!("i386"),
    native_applet!("ia64"),
    native_applet!("iconv"),
    native_applet!("id"),
    native_applet!("ifconfig"),
    native_applet!("ifstat"),
    native_applet!("inetd"),
    native_applet!("inetutils-hostname"),
    native_applet!("inetutils-logger"),
    native_applet!("infocmp"),
    native_applet!("infotocap"),
    native_applet!("insmod"),
    native_applet!("install"),
    native_applet!("ionice"),
    native_applet!("ip"),
    native_applet!("ipcmk"),
    native_applet!("ipcrm"),
    native_applet!("ipcs"),
    native_applet!("irqtop"),
    native_applet!("isosize"),
    native_applet!("jobs"),
    native_applet!("join"),
    native_applet!("jq"),
    native_applet!("kill"),
    native_applet!("kmod"),
    native_applet!("last"),
    native_applet!("lastb"),
    native_applet!("lastlog"),
    native_applet!("ldattach"),
    native_applet!("less"),
    native_applet!("lessecho"),
    native_applet!("lex"),
    native_applet!("line"),
    native_applet!("link"),
    native_applet!("linux32"),
    native_applet!("linux64"),
    native_applet!("ln"),
    native_applet!("lnstat"),
    native_applet!("locale"),
    native_applet!("localedef"),
    native_applet!("locate"),
    native_applet!("logger"),
    native_applet!("login"),
    native_applet!("logname"),
    native_applet!("logsave"),
    native_applet!("look"),
    native_applet!("losetup"),
    native_applet!("lp"),
    native_applet!("ls"),
    native_applet!("lsattr"),
    native_applet!("lsblk"),
    native_applet!("lsclocks"),
    native_applet!("lscpu"),
    native_applet!("lsfd"),
    native_applet!("lsipc"),
    native_applet!("lsirq"),
    native_applet!("lslocks"),
    native_applet!("lslogins"),
    native_applet!("lsmem"),
    native_applet!("lsmod"),
    native_applet!("lsns"),
    native_applet!("lz4"),
    native_applet!("lz4c"),
    native_applet!("lz4cat"),
    native_applet!("lzcat"),
    native_applet!("lzcmp"),
    native_applet!("lzdiff"),
    native_applet!("lzegrep"),
    native_applet!("lzfgrep"),
    native_applet!("lzgrep"),
    native_applet!("lzless"),
    native_applet!("lzma"),
    native_applet!("lzmadec"),
    native_applet!("lzmainfo"),
    native_applet!("lzmore"),
    native_applet!("m4"),
    native_applet!("mailx"),
    native_applet!("make"),
    native_applet!("man"),
    native_applet!("mcookie"),
    native_applet!("md5sum"),
    native_applet!("mesg"),
    native_applet!("mips"),
    native_applet!("mips32"),
    native_applet!("mips64"),
    native_applet!("mk_cmds"),
    native_applet!("mkdir"),
    native_applet!("mke2fs"),
    native_applet!("mkfifo"),
    native_applet!("mkfs"),
    native_applet!("mkfs.bfs"),
    native_applet!("mkfs.cramfs"),
    native_applet!("mkfs.ext2"),
    native_applet!("mkfs.ext3"),
    native_applet!("mkfs.ext4"),
    native_applet!("mkfs.minix"),
    native_applet!("mklost+found"),
    native_applet!("mknod"),
    native_applet!("mkswap"),
    native_applet!("mktemp"),
    native_applet!("modinfo"),
    native_applet!("modprobe"),
    native_applet!("more"),
    native_applet!("mount"),
    native_applet!("mountpoint"),
    native_applet!("msgfmt"),
    native_applet!("mv"),
    native_applet!("namei"),
    native_applet!("nc"),
    native_applet!("ncursesw6-config"),
    native_applet!("netcat"),
    native_applet!("netshaper"),
    native_applet!("newgidmap"),
    native_applet!("newgrp"),
    native_applet!("newuidmap"),
    native_applet!("newusers"),
    native_applet!("ngettext"),
    native_applet!("nice"),
    native_applet!("nl"),
    native_applet!("nm"),
    native_applet!("nohup"),
    native_applet!("nologin"),
    native_applet!("nproc"),
    native_applet!("nsenter"),
    native_applet!("nstat"),
    native_applet!("numfmt"),
    native_applet!("od"),
    native_applet!("parisc"),
    native_applet!("parisc32"),
    native_applet!("parisc64"),
    native_applet!("partx"),
    native_applet!("passwd"),
    native_applet!("paste"),
    native_applet!("patch"),
    native_applet!("pathchk"),
    native_applet!("pax"),
    native_applet!("pccritic"),
    native_applet!("pg"),
    native_applet!("pgrep"),
    native_applet!("pidof"),
    native_applet!("pidwait"),
    native_applet!("ping"),
    native_applet!("ping6"),
    native_applet!("pinky"),
    native_applet!("pipesz"),
    native_applet!("pivot_root"),
    native_applet!("pkg-config"),
    native_applet!("pkgconf"),
    native_applet!("pkill"),
    native_applet!("pmap"),
    native_applet!("poweroff"),
    native_applet!("ppc"),
    native_applet!("ppc32"),
    native_applet!("ppc64"),
    native_applet!("pr"),
    native_applet!("printenv"),
    native_applet!("printf"),
    native_applet!("prlimit"),
    native_applet!("procps-kill"),
    native_applet!("procps-uptime"),
    native_applet!("prs"),
    native_applet!("ps"),
    native_applet!("ptx"),
    native_applet!("pwck"),
    native_applet!("pwconv"),
    native_applet!("pwd"),
    native_applet!("pwdx"),
    native_applet!("pwunconv"),
    native_applet!("raw"),
    native_applet!("rcp"),
    native_applet!("rdma"),
    native_applet!("read"),
    native_applet!("readelf"),
    native_applet!("readlink"),
    native_applet!("readonly"),
    native_applet!("readprofile"),
    native_applet!("realpath"),
    native_applet!("reboot"),
    native_applet!("rename"),
    native_applet!("renice"),
    native_applet!("reset"),
    native_applet!("resize2fs"),
    native_applet!("resizepart"),
    native_applet!("return"),
    native_applet!("rev"),
    native_applet!("rexec"),
    native_applet!("rexecd"),
    native_applet!("rfkill"),
    native_applet!("rlogin"),
    native_applet!("rlogind"),
    native_applet!("rm"),
    native_applet!("rmdel"),
    native_applet!("rmdir"),
    native_applet!("rmmod"),
    native_applet!("rmt"),
    native_applet!("routel"),
    native_applet!("rsh"),
    native_applet!("rshd"),
    native_applet!("rtacct"),
    native_applet!("rtcwake"),
    native_applet!("rtmon"),
    native_applet!("rtstat"),
    native_applet!("runuser"),
    native_applet!("s390"),
    native_applet!("s390x"),
    native_applet!("sact"),
    native_applet!("sccs"),
    native_applet!("screen"),
    native_applet!("script"),
    native_applet!("scriptlive"),
    native_applet!("scriptreplay"),
    native_applet!("sdiff"),
    native_applet!("sed"),
    native_applet!("seq"),
    native_applet!("set"),
    native_applet!("setarch"),
    native_applet!("setfacl"),
    native_applet!("setfattr"),
    native_applet!("setpgid"),
    native_applet!("setpriv"),
    native_applet!("setsid"),
    native_applet!("setterm"),
    native_applet!("sfdisk"),
    native_applet!("sg"),
    native_applet!("sh"),
    native_applet!("sha1sum"),
    native_applet!("sha224sum"),
    native_applet!("sha256sum"),
    native_applet!("sha384sum"),
    native_applet!("sha512sum"),
    native_applet!("shadow-chfn"),
    native_applet!("shadow-chsh"),
    native_applet!("shadow-login"),
    native_applet!("shadow-newgrp"),
    native_applet!("shadow-nologin"),
    native_applet!("shadow-su"),
    native_applet!("shadow-vigr"),
    native_applet!("shadow-vipw"),
    native_applet!("shift"),
    native_applet!("shred"),
    native_applet!("shuf"),
    native_applet!("skill"),
    native_applet!("slabtop"),
    native_applet!("sleep"),
    native_applet!("snice"),
    native_applet!("sort"),
    native_applet!("sparc"),
    native_applet!("sparc32"),
    native_applet!("sparc32bash"),
    native_applet!("sparc64"),
    native_applet!("spdxtool"),
    native_applet!("split"),
    native_applet!("ss"),
    native_applet!("stat"),
    native_applet!("stdbuf"),
    native_applet!("strings"),
    native_applet!("strip"),
    native_applet!("stty"),
    native_applet!("su"),
    native_applet!("sulogin"),
    native_applet!("sum"),
    native_applet!("swaplabel"),
    native_applet!("swapoff"),
    native_applet!("swapon"),
    native_applet!("switch_root"),
    native_applet!("sync"),
    native_applet!("sysctl"),
    native_applet!("syslogd"),
    native_applet!("tabs"),
    native_applet!("tac"),
    native_applet!("tail"),
    native_applet!("talk"),
    native_applet!("talkd"),
    native_applet!("tar"),
    native_applet!("taskset"),
    native_applet!("tc"),
    native_applet!("tee"),
    native_applet!("telnet"),
    native_applet!("telnetd"),
    native_applet!("test"),
    native_applet!("tftp"),
    native_applet!("tftpd"),
    native_applet!("tic"),
    native_applet!("time"),
    native_applet!("timeout"),
    native_applet!("times"),
    native_applet!("tipc"),
    native_applet!("tload"),
    native_applet!("tmux"),
    native_applet!("toe"),
    native_applet!("top"),
    native_applet!("touch"),
    native_applet!("tput"),
    native_applet!("tr"),
    native_applet!("traceroute"),
    native_applet!("trap"),
    native_applet!("tree"),
    native_applet!("true"),
    native_applet!("truncate"),
    native_applet!("tset"),
    native_applet!("tsort"),
    native_applet!("tty"),
    native_applet!("tune2fs"),
    native_applet!("tunelp"),
    native_applet!("type"),
    native_applet!("uclampset"),
    native_applet!("ul"),
    native_applet!("ulimit"),
    native_applet!("umask"),
    native_applet!("umount"),
    native_applet!("unalias"),
    native_applet!("uname"),
    native_applet!("uname26"),
    native_applet!("uncompress"),
    native_applet!("unexpand"),
    native_applet!("unget"),
    native_applet!("uniq"),
    native_applet!("unix2dos"),
    native_applet!("unlink"),
    native_applet!("unlz4"),
    native_applet!("unlzma"),
    native_applet!("unset"),
    native_applet!("unshare"),
    native_applet!("unxz"),
    native_applet!("unzip"),
    native_applet!("unzstd"),
    native_applet!("updatedb"),
    native_applet!("uptime"),
    native_applet!("useradd"),
    native_applet!("userdel"),
    native_applet!("usermod"),
    native_applet!("users"),
    native_applet!("util-linux-kill"),
    native_applet!("utmpdump"),
    native_applet!("uucp"),
    native_applet!("uucpd"),
    native_applet!("uudecode"),
    native_applet!("uuencode"),
    native_applet!("uuidd"),
    native_applet!("uuidgen"),
    native_applet!("uuidparse"),
    native_applet!("uustat"),
    native_applet!("uux"),
    native_applet!("val"),
    native_applet!("vdir"),
    native_applet!("vdpa"),
    native_applet!("vi"),
    native_applet!("vigr"),
    native_applet!("vipw"),
    native_applet!("vmstat"),
    native_applet!("w"),
    native_applet!("wait"),
    native_applet!("waitpid"),
    native_applet!("wall"),
    native_applet!("watch"),
    native_applet!("wc"),
    native_applet!("wdctl"),
    native_applet!("wget"),
    native_applet!("what"),
    native_applet!("whereis"),
    native_applet!("which"),
    native_applet!("who"),
    native_applet!("whoami"),
    native_applet!("whois"),
    native_applet!("wipefs"),
    native_applet!("write"),
    native_applet!("x86_64"),
    native_applet!("xargs"),
    native_applet!("xgettext"),
    native_applet!("xxd"),
    native_applet!("xz"),
    native_applet!("xzcat"),
    native_applet!("xzcmp"),
    native_applet!("xzdec"),
    native_applet!("xzdiff"),
    native_applet!("xzegrep"),
    native_applet!("xzfgrep"),
    native_applet!("xzgrep"),
    native_applet!("xzless"),
    native_applet!("xzmore"),
    native_applet!("yacc"),
    native_applet!("yes"),
    native_applet!("zcat"),
    native_applet!("zcmp"),
    native_applet!("zdiff"),
    native_applet!("zegrep"),
    native_applet!("zfgrep"),
    native_applet!("zforce"),
    native_applet!("zgrep"),
    native_applet!("zip"),
    native_applet!("zless"),
    native_applet!("zmore"),
    native_applet!("znew"),
    native_applet!("zramctl"),
    native_applet!("zstd"),
    native_applet!("zstdcat"),
    native_applet!("zstdgrep"),
    native_applet!("zstdless"),
    native_applet!("zstdmt"),
];

#[cfg(all(unix, not(feature = "freestanding")))]
pub fn invocation_name(path: &OsStr) -> &[u8] {
    path.as_bytes()
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or_default()
}

fn write_stdout_or_diag(
    program_name: &[u8],
    data: &[u8],
    sys: &mut dyn rustbox_sys::Sys,
) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        let msg = rustbox_core::diag::format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(1);
    }
    if let Err(errno) = sys.flush_stdout() {
        let msg = rustbox_core::diag::format_error(program_name, Some(errno), b"write error");
        let _ = sys.write_stderr(&msg);
        return Err(1);
    }
    Ok(())
}

fn is_elevated_allowed_applet(applet: &[u8]) -> bool {
    matches!(
        applet,
        b"su"
            | b"passwd"
            | b"chfn"
            | b"chsh"
            | b"chage"
            | b"gpasswd"
            | b"newgrp"
            | b"sg"
            | b"login"
            | b"mount"
            | b"umount"
            | b"crontab"
            | b"at"
            | b"batch"
            | b"ping"
            | b"ping6"
            | b"traceroute"
            | b"traceroute6"
            | b"wall"
            | b"write"
            | b"newuidmap"
            | b"newgidmap"
            | b"expiry"
            | b"unix_chkpwd"
            | b"sccs"
    )
}

fn drop_elevated_privileges_if_needed(
    invoked: &[u8],
    applet: &[u8],
    sys: &mut dyn rustbox_sys::Sys,
) -> Result<(), i32> {
    let ruid = sys.getuid();
    let euid = sys.geteuid();
    let rgid = sys.getgid();
    let egid = sys.getegid();
    let elevated_ids = ruid != euid || rgid != egid;
    let at_secure = sys.is_at_secure();
    if !elevated_ids && !at_secure {
        return Ok(());
    }
    // Direct multicall invocation (`rustbox APPLET` / `coreutils --coreutils-prog=...`)
    // must NEVER preserve elevated authority regardless of the requested applet.
    // Only explicit symlinked invocations of allowlisted privileged applets keep elevation.
    let direct_multicall = invoked == b"rustbox" || invoked == b"coreutils";
    if !direct_multicall && is_elevated_allowed_applet(applet) {
        return Ok(());
    }
    if egid != rgid {
        let gid_res = match sys.setresgid_ids(rgid, rgid, rgid) {
            Err(38) => sys.setgid(rgid),
            other => other,
        };
        if let Err(errno) = gid_res {
            let msg = rustbox_core::diag::format_error(
                invoked,
                Some(errno),
                b"cannot drop elevated group privileges",
            );
            let _ = sys.write_stderr(&msg);
            return Err(126);
        }
    }
    if euid != ruid {
        let uid_res = match sys.setresuid_ids(ruid, ruid, ruid) {
            Err(38) => sys.setuid(ruid),
            other => other,
        };
        if let Err(errno) = uid_res {
            let msg = rustbox_core::diag::format_error(
                invoked,
                Some(errno),
                b"cannot drop elevated user privileges",
            );
            let _ = sys.write_stderr(&msg);
            return Err(126);
        }
    }
    if sys.geteuid() != ruid || sys.getegid() != rgid {
        let msg = rustbox_core::diag::format_error(
            invoked,
            None,
            b"failed to verify privilege drop before dispatch",
        );
        let _ = sys.write_stderr(&msg);
        return Err(126);
    }
    if at_secure {
        if let Ok(caps) = sys.capget_v3(0) {
            let has_eff_or_perm =
                (caps[0].0 | caps[0].1 | caps[1].0 | caps[1].1) != 0;
            if has_eff_or_perm {
                if let Err(errno) = sys.capset_v3([(0, 0, 0), (0, 0, 0)]) {
                    if errno != 38 {
                        let msg = rustbox_core::diag::format_error(
                            invoked,
                            Some(errno),
                            b"cannot drop elevated file capabilities",
                        );
                        let _ = sys.write_stderr(&msg);
                        return Err(126);
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn run_from_raw_args(raw_args: &[Vec<u8>], sys: &mut dyn rustbox_sys::Sys) -> i32 {
    let invoked = raw_args
        .first()
        .map(|a| invocation_name_bytes(a))
        .unwrap_or_default();
    match parse_invocation(raw_args) {
        Invocation::List => {
            if let Err(rc) = drop_elevated_privileges_if_needed(invoked, b"--list", sys) {
                return rc;
            }
            let prog = raw_args.first().map(Vec::as_slice).unwrap_or(b"rustbox");
            let mut list_buf = Vec::new();
            for applet in APPLETS {
                list_buf.extend_from_slice(applet.name.as_bytes());
                list_buf.push(b'\n');
            }
            if write_stdout_or_diag(prog, &list_buf, sys).is_err() {
                return 1;
            }
            0
        }
        Invocation::Usage => {
            if let Err(rc) = drop_elevated_privileges_if_needed(invoked, b"usage", sys) {
                return rc;
            }
            if invoked == b"coreutils" {
                let prog = raw_args.first().map(Vec::as_slice).unwrap_or(b"coreutils");
                let tail: Vec<&[u8]> = raw_args
                    .get(1..)
                    .unwrap_or(&[])
                    .iter()
                    .map(Vec::as_slice)
                    .collect();
                let lc_all = sys.env_var(b"LC_ALL");
                let lc_ctype = sys.env_var(b"LC_CTYPE");
                let lang = sys.env_var(b"LANG");
                let locale = rustbox_core::locale::detect_locale(
                    lc_all.as_deref(),
                    lc_ctype.as_deref(),
                    lang.as_deref(),
                );
                let parsed = match rustbox_core::getopt::parse_getopt_long(
                    prog,
                    &tail,
                    &[],
                    rustbox_core::getopt::GetoptMode::StopAtFirstNonOpt,
                    sys.env_var(b"POSIXLY_CORRECT").is_some(),
                    locale,
                ) {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = sys.write_stderr(&err.stderr);
                        return 1;
                    }
                };
                for ev in &parsed.events {
                    match ev {
                        rustbox_core::getopt::OptEvent::Help => {
                            let msg = b"Usage: coreutils --coreutils-prog=PROGRAM_NAME [PARAMETERS]...\nExecute the PROGRAM_NAME built-in program with the given PARAMETERS.\n\n      --help        display this help and exit\n      --version     output version information and exit\n";
                            if write_stdout_or_diag(prog, msg, sys).is_err() {
                                return 1;
                            }
                            return 0;
                        }
                        rustbox_core::getopt::OptEvent::Version => {
                            let msg = rustbox_core::diag::format_version(
                                "coreutils",
                                &["Alex Deymo"],
                            );
                            if write_stdout_or_diag(prog, &msg, sys).is_err() {
                                return 1;
                            }
                            return 0;
                        }
                        rustbox_core::getopt::OptEvent::Option { .. } => {}
                    }
                }
                let _ = sys.write_stderr(b"Usage: coreutils --coreutils-prog=PROGRAM_NAME [PARAMETERS]...\nTry 'coreutils --help' for more information.\n");
                return 1;
            }
            let _ = sys.write_stderr(
                b"usage: rustbox APPLET [ARGUMENT]...\n       APPLET [ARGUMENT]...  (through a rustbox symlink)\n",
            );
            125
        }
        Invocation::Run {
            applet,
            program_name,
            args_start,
        } => {
            if let Err(rc) = drop_elevated_privileges_if_needed(invoked, applet, sys) {
                return rc;
            }
            let tail: Vec<&[u8]> = raw_args[args_start..].iter().map(Vec::as_slice).collect();
            match rustbox_applets::dispatch(applet, program_name, &tail, sys) {
                Some(code) => rustbox_sys::promote_exit_on_stderr_error(applet, code, sys),
                None => {
                    let explicit_prog = (invoked == b"coreutils" || invoked == b"rustbox")
                        && raw_args.get(1).is_some_and(|a| {
                            a.starts_with(b"--coreutils-prog=")
                                || a.starts_with(b"--coreutils-prog-shebang=")
                        });
                    if invoked == b"rustbox" && !explicit_prog {
                        let _ = sys.write_stderr(b"rustbox: unknown applet '");
                        let _ = sys.write_stderr(applet);
                        let _ = sys.write_stderr(b"'\n");
                        127
                    } else {
                        let _ = sys.write_stderr(b"coreutils: unknown program '");
                        let _ = sys.write_stderr(applet);
                        let _ = sys.write_stderr(b"'\n");
                        1
                    }
                }
            }
        }
    }
}

#[cfg(all(unix, not(feature = "freestanding")))]
pub fn run_from_os_args(args: &[OsString], sys: &mut dyn rustbox_sys::Sys) -> i32 {
    let raw_args: Vec<Vec<u8>> = args.iter().map(|a| a.as_os_str().as_bytes().to_vec()).collect();
    run_from_raw_args(&raw_args, sys)
}

pub fn invocation_name_bytes(path: &[u8]) -> &[u8] {
    path.rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or_default()
}

pub fn find_applet(name: &[u8]) -> Option<&'static Applet> {
    APPLETS
        .binary_search_by(|applet| applet.name.as_bytes().cmp(name))
        .ok()
        .map(|index| &APPLETS[index])
}

#[derive(Debug, PartialEq, Eq)]
pub enum Invocation<'a> {
    List,
    Usage,
    Run {
        applet: &'a [u8],
        program_name: &'a [u8],
        args_start: usize,
    },
}

pub fn parse_invocation(raw_args: &[Vec<u8>]) -> Invocation<'_> {
    let Some(argv0) = raw_args.first() else {
        return Invocation::Usage;
    };
    let invoked = invocation_name_bytes(argv0);
    if invoked == b"coreutils" || invoked == b"rustbox" {
        if let Some(prog) = raw_args
            .get(1)
            .and_then(|first| first.strip_prefix(b"--coreutils-prog="))
        {
            return Invocation::Run {
                applet: invocation_name_bytes(prog),
                program_name: prog,
                args_start: 2,
            };
        }
        if let Some(prog) = raw_args
            .get(1)
            .and_then(|first| first.strip_prefix(b"--coreutils-prog-shebang="))
        {
            return Invocation::Run {
                applet: invocation_name_bytes(prog),
                program_name: prog,
                args_start: 2,
            };
        }
    }
    if invoked == b"rustbox" {
        let Some(first) = raw_args.get(1) else {
            return Invocation::Usage;
        };
        if first == b"--list" {
            return Invocation::List;
        }
        return Invocation::Run {
            applet: first,
            program_name: first,
            args_start: 2,
        };
    }
    if invoked == b"coreutils" {
        let Some(first) = raw_args.get(1) else {
            return Invocation::Usage;
        };
        if first.starts_with(b"-") {
            return Invocation::Usage;
        }
        return Invocation::Run {
            applet: invocation_name_bytes(first),
            program_name: first,
            args_start: 2,
        };
    }
    if invoked.starts_with(b"rustbox-util-linux-small-") {
        let Some(first) = raw_args.get(1) else {
            return Invocation::Usage;
        };
        let applet = if first == b"kill" {
            b"util-linux-kill".as_slice()
        } else {
            first.as_slice()
        };
        return Invocation::Run {
            applet,
            program_name: first,
            args_start: 2,
        };
    }

    Invocation::Run {
        applet: invoked,
        program_name: argv0,
        args_start: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invocation_uses_final_raw_path_component() {
        assert_eq!(invocation_name(OsStr::new("/usr/bin/rustbox")), b"rustbox");
        assert_eq!(invocation_name(OsStr::new("true")), b"true");
        assert_eq!(invocation_name(OsStr::new("/")), b"");
    }

    #[test]
    fn registry_is_sorted_and_contains_batch_01() {
        for pair in APPLETS.windows(2) {
            assert!(pair[0].name < pair[1].name);
        }
        assert_eq!(APPLETS.len(), 600);
        for name in [
            b"arch".as_slice(),
            b"base32",
            b"base64",
            b"basename",
            b"cat",
            b"chroot",
            b"comm",
            b"dircolors",
            b"dirname",
            b"echo",
            b"factor",
            b"false",
            b"fmt",
            b"fold",
            b"groups",
            b"hostid",
            b"hostname",
            b"kill",
            b"link",
            b"logname",
            b"mkfifo",
            b"mknod",
            b"mktemp",
            b"nice",
            b"nl",
            b"nproc",
            b"paste",
            b"pathchk",
            b"pinky",
            b"printenv",
            b"pwd",
            b"readlink",
            b"realpath",
            b"rmdir",
            b"shuf",
            b"sleep",
            b"stdbuf",
            b"sum",
            b"sync",
            b"tac",
            b"tee",
            b"timeout",
            b"touch",
            b"true",
            b"truncate",
            b"tsort",
            b"tty",
            b"uname",
            b"uniq",
            b"unlink",
            b"uptime",
            b"users",
            b"whoami",
            b"yes",
        ] {
            assert!(find_applet(name).is_some());
        }
    }

    #[test]
    fn parses_all_three_multicall_modes() {
        let a1 = vec![b"rustbox".to_vec(), b"--list".to_vec()];
        assert_eq!(parse_invocation(&a1), Invocation::List);

        let a2 = vec![
            b"/usr/bin/rustbox".to_vec(),
            b"--coreutils-prog=basename".to_vec(),
            b"/a/b".to_vec(),
        ];
        assert_eq!(
            parse_invocation(&a2),
            Invocation::Run {
                applet: b"basename",
                program_name: b"basename",
                args_start: 2,
            }
        );

        let a3 = vec![b"/tmp/link/basename".to_vec(), b"/a/b".to_vec()];
        assert_eq!(
            parse_invocation(&a3),
            Invocation::Run {
                applet: b"basename",
                program_name: b"/tmp/link/basename",
                args_start: 1,
            }
        );

        let a4 = vec![
            b"/tmp/rustbox-util-linux-small-09".to_vec(),
            b"kill".to_vec(),
            b"--table".to_vec(),
        ];
        assert_eq!(
            parse_invocation(&a4),
            Invocation::Run {
                applet: b"util-linux-kill",
                program_name: b"kill",
                args_start: 2,
            }
        );

        // C50: symlinked applets must NEVER allow --coreutils-prog= to hijack dispatch.
        let a5 = vec![
            b"/usr/bin/cat".to_vec(),
            b"--coreutils-prog=sh".to_vec(),
            b"-c".to_vec(),
            b"id".to_vec(),
        ];
        assert_eq!(
            parse_invocation(&a5),
            Invocation::Run {
                applet: b"cat",
                program_name: b"/usr/bin/cat",
                args_start: 1,
            }
        );

        let a6 = vec![
            b"/usr/bin/echo".to_vec(),
            b"--coreutils-prog-shebang=sh".to_vec(),
        ];
        assert_eq!(
            parse_invocation(&a6),
            Invocation::Run {
                applet: b"echo",
                program_name: b"/usr/bin/echo",
                args_start: 1,
            }
        );

        // Coreutils/rustbox multicall binaries still honor --coreutils-prog=.
        let a7 = vec![
            b"/usr/bin/coreutils".to_vec(),
            b"--coreutils-prog=basename".to_vec(),
            b"/a/b".to_vec(),
        ];
        assert_eq!(
            parse_invocation(&a7),
            Invocation::Run {
                applet: b"basename",
                program_name: b"basename",
                args_start: 2,
            }
        );

        // N14: elevated multicall dispatch allowlist check.
        assert!(is_elevated_allowed_applet(b"su"));
        assert!(is_elevated_allowed_applet(b"mount"));
        assert!(!is_elevated_allowed_applet(b"sh"));
        assert!(!is_elevated_allowed_applet(b"cat"));
        assert!(!is_elevated_allowed_applet(b"dd"));
    }
}
