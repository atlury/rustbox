// SPDX-License-Identifier: GPL-3.0-or-later
// AUTO-GENERATED from specs/applet-security-manifest.json by scripts/gen_security_manifest.py.
// Do not hand-edit this file.

pub static APPLETS: &[Applet] = &[
    #[cfg(feature = "fam-coreutils")]
    native_applet!("."),
    #[cfg(feature = "fam-coreutils")]
    native_applet!(":"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("["),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("alias"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("ar"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("arch"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("attr"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("awk"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("b2sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("base32"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("base64"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("basename"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("basenc"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("bc"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("bg"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("bison"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blkdiscard"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blkid"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blockdev"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("bomtool"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("break"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bunzip2"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bzcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bzip2"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cat"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cd"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("chacl"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("chgrp"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("chmod"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("chown"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("chroot"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("chrt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cksum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cmp"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("colon"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("column"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("comm"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("command"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("continue"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cp"),
    #[cfg(feature = "fam-archives")]
    native_applet!("cpio"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("csplit"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cut"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("date"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("dc"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dd"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("df"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("diff"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("diff3"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dir"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dircolors"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dirname"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("dmesg"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dot"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("du"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("echo"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("egrep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("env"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("eval"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("exec"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("exit"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("expand"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("export"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("expr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("factor"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fallocate"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("false"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("fc"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fdisk"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("fg"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("fgrep"),
    #[cfg(feature = "fam-file-magic")]
    native_applet!("file"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("find"),
    #[cfg(feature = "fam-storage")]
    native_applet!("findfs"),
    #[cfg(feature = "fam-storage")]
    native_applet!("findmnt"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("flex"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("flex++"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("flock"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("fmt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("fold"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fsfreeze"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fstrim"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("gawk"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("gawkbug"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("getfacl"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("getfattr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("getopt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("getopts"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("grep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("groups"),
    #[cfg(feature = "fam-archives")]
    native_applet!("gunzip"),
    #[cfg(feature = "fam-archives")]
    native_applet!("gzexe"),
    #[cfg(feature = "fam-archives")]
    native_applet!("gzip"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("hash"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("head"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("hexdump"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("hostid"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("hostname"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("id"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("install"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("ionice"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("jobs"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("join"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("kill"),
    #[cfg(feature = "fam-pagers")]
    native_applet!("less"),
    #[cfg(feature = "fam-pagers")]
    native_applet!("lessecho"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("lex"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("link"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("ln"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("locate"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("logname"),
    #[cfg(feature = "fam-storage")]
    native_applet!("losetup"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("ls"),
    #[cfg(feature = "fam-storage")]
    native_applet!("lsblk"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("lscpu"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("lsmem"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("lsns"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lz4"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lz4c"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lz4cat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzcmp"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzdiff"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzegrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzfgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzless"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzma"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzmadec"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzmainfo"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzmore"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("m4"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("make"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("md5sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("mkdir"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("mkfifo"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("mknod"),
    #[cfg(feature = "fam-storage")]
    native_applet!("mkswap"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("mktemp"),
    #[cfg(feature = "fam-pagers")]
    native_applet!("more"),
    #[cfg(feature = "fam-storage")]
    native_applet!("mount"),
    #[cfg(feature = "fam-storage")]
    native_applet!("mountpoint"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("mv"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("nice"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("nl"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("nm"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("nohup"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("nproc"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("nsenter"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("numfmt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("od"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("paste"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("patch"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("pathchk"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("pccritic"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("pinky"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("pivot_root"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("pkg-config"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("pkgconf"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("pr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("printenv"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("printf"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("prlimit"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("ptx"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("pwd"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("read"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("readelf"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("readlink"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("readonly"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("realpath"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("return"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("rev"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("rm"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("rmdir"),
    #[cfg(feature = "fam-archives")]
    native_applet!("rmt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sdiff"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sed"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("seq"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("set"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("setfacl"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("setfattr"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("setpriv"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("setsid"),
    #[cfg(feature = "fam-storage")]
    native_applet!("sfdisk"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sh"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sha1sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sha224sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sha256sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sha384sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sha512sum"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("shift"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("shred"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("shuf"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sleep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sort"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("spdxtool"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("split"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("stat"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("stdbuf"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("strings"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("strip"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("stty"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sum"),
    #[cfg(feature = "fam-storage")]
    native_applet!("swapoff"),
    #[cfg(feature = "fam-storage")]
    native_applet!("swapon"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("switch_root"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sync"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tac"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tail"),
    #[cfg(feature = "fam-archives")]
    native_applet!("tar"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("taskset"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tee"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("test"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("timeout"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("times"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("touch"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("trap"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("true"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("truncate"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tsort"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tty"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("type"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("ulimit"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("umask"),
    #[cfg(feature = "fam-storage")]
    native_applet!("umount"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("unalias"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("uname"),
    #[cfg(feature = "fam-archives")]
    native_applet!("uncompress"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("unexpand"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("uniq"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("unlink"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unlz4"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unlzma"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("unset"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("unshare"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unxz"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unzstd"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("updatedb"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("uptime"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("users"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("util-linux-kill"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("uuidgen"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("uuidparse"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("vdir"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("wait"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("wc"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("who"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("whoami"),
    #[cfg(feature = "fam-storage")]
    native_applet!("wipefs"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("xargs"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xz"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzcmp"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzdec"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzdiff"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzegrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzfgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzless"),
    #[cfg(feature = "fam-archives")]
    native_applet!("xzmore"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("yacc"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("yes"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zcmp"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zdiff"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zegrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zfgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zforce"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zless"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zmore"),
    #[cfg(feature = "fam-archives")]
    native_applet!("znew"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstd"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdgrep"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdless"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdmt"),
];
