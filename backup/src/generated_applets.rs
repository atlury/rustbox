// SPDX-License-Identifier: GPL-3.0-or-later
// AUTO-GENERATED from specs/applet-security-manifest.json by scripts/gen_security_manifest.py.
// Do not hand-edit this file.

pub static APPLETS: &[Applet] = &[
    #[cfg(feature = "fam-coreutils")]
    native_applet!("["),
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
    native_applet!("base64"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("basename"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("bc"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("bison"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blkdiscard"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blkid"),
    #[cfg(feature = "fam-storage")]
    native_applet!("blockdev"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bunzip2"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bzcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("bzip2"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cat"),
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
    #[cfg(feature = "fam-sys-util")]
    native_applet!("column"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("comm"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cp"),
    #[cfg(feature = "fam-archives")]
    native_applet!("cpio"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("curl"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("cut"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("date"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dd"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("df"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("diff"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("dirname"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("dmesg"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("du"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("echo"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("egrep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("env"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("expand"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("expr"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fallocate"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("false"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fdisk"),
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
    native_applet!("fold"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fsfreeze"),
    #[cfg(feature = "fam-storage")]
    native_applet!("fstrim"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("gawk"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("getfacl"),
    #[cfg(feature = "fam-acl-attr")]
    native_applet!("getfattr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("getopt"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("grep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("groups"),
    #[cfg(feature = "fam-archives")]
    native_applet!("gunzip"),
    #[cfg(feature = "fam-archives")]
    native_applet!("gzip"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("head"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("hexdump"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("hostname"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("id"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("install"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("ionice"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("join"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("kill"),
    #[cfg(feature = "fam-pagers")]
    native_applet!("less"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("lex"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("link"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("ln"),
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
    native_applet!("lzma"),
    #[cfg(feature = "fam-archives")]
    native_applet!("lzmadec"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("m4"),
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
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("pivot_root"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("pkg-config"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("pkgconf"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("printenv"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("printf"),
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("prlimit"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("pwd"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("ranlib"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("readelf"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("readlink"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("realpath"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("rev"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("rm"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("rmdir"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sed"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("seq"),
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
    native_applet!("shred"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sleep"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("sort"),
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
    native_applet!("touch"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tr"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("true"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("truncate"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tsort"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("tty"),
    #[cfg(feature = "fam-storage")]
    native_applet!("umount"),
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
    #[cfg(feature = "fam-namespaces-admin")]
    native_applet!("unshare"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unxz"),
    #[cfg(feature = "fam-archives")]
    native_applet!("unzstd"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("uptime"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("uuidgen"),
    #[cfg(feature = "fam-sys-util")]
    native_applet!("uuidparse"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("wc"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("wget"),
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
    native_applet!("xzdec"),
    #[cfg(feature = "fam-kernel-build")]
    native_applet!("yacc"),
    #[cfg(feature = "fam-coreutils")]
    native_applet!("yes"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstd"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdcat"),
    #[cfg(feature = "fam-archives")]
    native_applet!("zstdmt"),
];
