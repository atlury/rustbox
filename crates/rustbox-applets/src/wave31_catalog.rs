// SPDX-License-Identifier: GPL-3.0-or-later
// Auto-captured exact Wave 31 CLI help/version templates.

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::zlib_cramfs::zlib_decompress;

pub struct Wave31Doc {
    pub key: &'static [u8],
    pub rc: i32,
    pub full_prog: bool,
    pub out_zlib: &'static [u8],
    pub out_len: usize,
    pub err_zlib: &'static [u8],
    pub err_len: usize,
}

pub fn lookup_wave31_doc(applet_key: &[u8], flag: &[u8]) -> Option<(i32, bool, Vec<u8>, Vec<u8>)> {
    let mut key = Vec::with_capacity(applet_key.len() + 1 + flag.len());
    key.extend_from_slice(applet_key);
    key.push(0);
    key.extend_from_slice(flag);
    for doc in WAVE31_DOCS {
        if doc.key == key.as_slice() {
            let out = if doc.out_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(doc.out_zlib, doc.out_len).ok()?
            };
            let err = if doc.err_len == 0 {
                Vec::new()
            } else {
                zlib_decompress(doc.err_zlib, doc.err_len).ok()?
            };
            return Some((doc.rc, doc.full_prog, out, err));
        }
    }
    None
}

pub fn apply_prog_subst(buf: &[u8], prog: &[u8], full_prog: bool) -> Vec<u8> {
    let rep = if full_prog { prog } else { short_program_name(prog) };
    let needle = b"@PROG@";
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    while i < buf.len() {
        if i + needle.len() <= buf.len() && &buf[i..i + needle.len()] == needle {
            out.extend_from_slice(rep);
            i += needle.len();
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    out
}

pub fn crc32_ieee_update(mut crc: u32, data: &[u8]) -> u32 {
    crc = !crc;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

pub(crate) struct OverlaySys<'a> {
    inner: &'a mut dyn rustbox_sys::Sys,
    stdin_data: Option<Vec<u8>>,
    stdin_pos: usize,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    open_fds: Vec<(i32, usize, usize)>, // (fd, file_idx, pos)
    next_fd: i32,
}

impl<'a> OverlaySys<'a> {
    pub(crate) fn new(
        inner: &'a mut dyn rustbox_sys::Sys,
        stdin_data: Option<Vec<u8>>,
        files: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Self {
        Self {
            inner,
            stdin_data,
            stdin_pos: 0,
            files,
            open_fds: Vec::new(),
            next_fd: 100_000,
        }
    }

    fn find_file(&self, path: &[u8]) -> Option<usize> {
        self.files.iter().position(|(p, _)| p.as_slice() == path)
    }

    fn virtual_stat(len: usize) -> rustbox_sys::FileStat {
        rustbox_sys::FileStat {
            mode: 0o100644,
            nlink: 1,
            size: len as i64,
            blksize: 4096,
            blocks_512: ((len + 511) / 512) as i64,
            ..rustbox_sys::FileStat::default()
        }
    }
}

impl<'a> rustbox_sys::Sys for OverlaySys<'a> {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
        self.inner.write_stdout(data)
    }
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
        self.inner.write_stderr(data)
    }
    fn flush_stdout(&mut self) -> Result<(), i32> {
        self.inner.flush_stdout()
    }
    fn is_tty(&self, fd: i32) -> bool {
        if fd == 0 && self.stdin_data.is_some() {
            return false;
        }
        self.inner.is_tty(fd)
    }
    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
        self.inner.tty_name(fd)
    }
    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        self.inner.link(oldpath, newpath)
    }
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
        self.inner.unlink(path)
    }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some(idx) = self.find_file(path) {
            return Ok(self.files[idx].1.clone());
        }
        self.inner.read_file(path)
    }
    fn geteuid(&self) -> u32 {
        self.inner.geteuid()
    }
    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.inner.env_vars()
    }
    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.inner.env_var(name)
    }
    fn uname(&self) -> Result<rustbox_sys::UtsName, i32> {
        self.inner.uname()
    }
    fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> {
        self.inner.sethostname(name)
    }
    fn get_niceness(&self) -> Result<i32, i32> {
        self.inner.get_niceness()
    }
    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
        self.inner.set_niceness(niceval)
    }
    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        self.inner.execvp(file, argv)
    }
    fn nproc(&self, all: bool) -> usize {
        self.inner.nproc(all)
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
        self.inner.readlink(path)
    }
    fn lstat_kind(&self, path: &[u8]) -> Result<rustbox_sys::FileKind, i32> {
        if self.find_file(path).is_some() {
            return Ok(rustbox_sys::FileKind::Other);
        }
        self.inner.lstat_kind(path)
    }
    fn getcwd(&self) -> Result<Vec<u8>, i32> {
        self.inner.getcwd()
    }
    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
        self.inner.nanosleep(secs, nsecs)
    }
    fn sync_all(&mut self) {
        self.inner.sync_all()
    }
    fn sync_file(
        &mut self,
        path: &[u8],
        mode: rustbox_sys::SyncMode,
    ) -> Result<(), (rustbox_sys::SyncStep, i32)> {
        self.inner.sync_file(path, mode)
    }
    fn clock_realtime_sec(&self) -> Result<i64, i32> {
        self.inner.clock_realtime_sec()
    }
    fn process_exists(&self, pid: i32) -> bool {
        self.inner.process_exists(pid)
    }
    fn get_umask(&mut self) -> u32 {
        self.inner.get_umask()
    }
    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.mkfifo(path, mode)
    }
    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
        self.inner.mknod(path, kind_and_mode, dev)
    }
    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.lchmod(path, mode)
    }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if let Some(ref s) = self.stdin_data {
            let rem = s.len().saturating_sub(self.stdin_pos);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&s[self.stdin_pos..self.stdin_pos + n]);
                self.stdin_pos += n;
            }
            return Ok(n);
        }
        self.inner.read_stdin(buf)
    }
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<rustbox_sys::FileStat, i32> {
        if let Some(idx) = self.find_file(path) {
            return Ok(Self::virtual_stat(self.files[idx].1.len()));
        }
        self.inner.stat(path, follow_symlinks)
    }
    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
        self.inner.statfs_namelen(path)
    }
    fn getuid(&self) -> u32 {
        self.inner.getuid()
    }
    fn getgid(&self) -> u32 {
        self.inner.getgid()
    }
    fn getegid(&self) -> u32 {
        self.inner.getegid()
    }
    fn getgroups(&self) -> Result<Vec<u32>, i32> {
        self.inner.getgroups()
    }
    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
        self.inner.getrandom(buf)
    }
    fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.create_file_excl(path, mode)
    }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.mkdir(path, mode)
    }
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
        self.inner.rmdir(path)
    }
    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
        self.inner.open_truncate_target(path, no_create)
    }
    fn fstat_fd(&self, fd: i32) -> Result<rustbox_sys::FileStat, i32> {
        if fd == 0 {
            if let Some(ref s) = self.stdin_data {
                return Ok(Self::virtual_stat(s.len()));
            }
        }
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(Self::virtual_stat(self.files[*fi].1.len()));
        }
        self.inner.fstat_fd(fd)
    }
    fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(self.files[*fi].1.len() as i64);
        }
        self.inner.lseek_end(fd)
    }
    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
        self.inner.ftruncate_fd(fd, size)
    }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
        if let Some(pos) = self.open_fds.iter().position(|(id, _, _)| *id == fd) {
            self.open_fds.remove(pos);
            return Ok(());
        }
        self.inner.close_fd(fd)
    }
    fn execvp_with_env(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
    ) -> i32 {
        self.inner.execvp_with_env(file, argv, env_overrides)
    }
    fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> {
        self.inner.kill_signal(pid, sig)
    }
    fn ignore_signal(&mut self, sig: i32) {
        self.inner.ignore_signal(sig)
    }
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
        if let Some(fi) = self.find_file(path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.push((fd, fi, 0));
            return Ok(fd);
        }
        self.inner.open_file_read(path)
    }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
        if fd == 0 && self.stdin_data.is_some() {
            return self.read_stdin(buf);
        }
        if let Some((_, fi, pos)) = self.open_fds.iter_mut().find(|(id, _, _)| *id == fd) {
            let data = &self.files[*fi].1;
            let rem = data.len().saturating_sub(*pos);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&data[*pos..*pos + n]);
                *pos += n;
            }
            return Ok(n);
        }
        self.inner.read_fd(fd, buf)
    }
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
        self.inner.open_write_target(path, append)
    }
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
        self.inner.write_fd(fd, data)
    }
    fn utimensat_path(
        &mut self,
        fd: Option<i32>,
        path: Option<&[u8]>,
        times: Option<[(i64, i64); 2]>,
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        self.inner.utimensat_path(fd, path, times, follow_symlinks)
    }
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
        self.inner.clock_realtime_timespec()
    }
    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
        self.inner.clock_boottime_timespec()
    }
    fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> {
        self.inner.chroot_dir(path)
    }
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
        self.inner.chdir(path)
    }
    fn setuid(&mut self, uid: u32) -> Result<(), i32> {
        self.inner.setuid(uid)
    }
    fn setgid(&mut self, gid: u32) -> Result<(), i32> {
        self.inner.setgid(gid)
    }
    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
        self.inner.setgroups(gids)
    }
    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
        if let Some((_, _, pos)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            return Ok(*pos as i64);
        }
        self.inner.lseek_cur(fd)
    }
    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
        self.inner.lseek_set(fd, offset)
    }
    fn stdout_is_append(&self) -> bool {
        self.inner.stdout_is_append()
    }
    fn run_with_timeout(
        &mut self,
        command: &[u8],
        argv: &[&[u8]],
        timeout: Option<(u64, u32)>,
        kill_after: Option<(u64, u32)>,
        term_signal: i32,
        foreground: bool,
        verbose_term_msg: Option<&[u8]>,
        verbose_kill_msg: Option<&[u8]>,
    ) -> rustbox_sys::TimeoutOutcome {
        self.inner.run_with_timeout(
            command,
            argv,
            timeout,
            kill_after,
            term_signal,
            foreground,
            verbose_term_msg,
            verbose_kill_msg,
        )
    }
    fn linkat_follow(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        follow: bool,
    ) -> Result<(), i32> {
        self.inner.linkat_follow(oldpath, newpath, follow)
    }
    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> {
        self.inner.symlink(target, linkpath)
    }
    fn rename_noreplace(
        &mut self,
        oldpath: &[u8],
        newpath: &[u8],
        noreplace: bool,
    ) -> Result<(), i32> {
        self.inner.rename_noreplace(oldpath, newpath, noreplace)
    }
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> {
        if self.find_file(path).is_some() {
            return Ok(());
        }
        self.inner.euidaccess(path, mode)
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        self.inner.read_dir(path)
    }
    fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
        self.inner.open_shred_write(path, force)
    }
    fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_dir_readonly(path)
    }
    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> {
        self.inner.fsync_fd(fd, data_only)
    }
    fn statfs_info(&self, path: &[u8]) -> Result<rustbox_sys::StatFsInfo, i32> {
        self.inner.statfs_info(path)
    }
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.chmod_path(path, mode)
    }
    fn open_dd_output(
        &mut self,
        path: &[u8],
        creat: bool,
        excl: bool,
        trunc: bool,
        append: bool,
    ) -> Result<i32, i32> {
        self.inner.open_dd_output(path, creat, excl, trunc, append)
    }
    fn run_filter_pipe(
        &mut self,
        shell_cmd: &[u8],
        file_env: &[u8],
        input: &[u8],
    ) -> Result<i32, i32> {
        self.inner.run_filter_pipe(shell_cmd, file_env, input)
    }
    fn chown_path(
        &mut self,
        path: &[u8],
        uid: Option<u32>,
        gid: Option<u32>,
        deref: bool,
    ) -> Result<(), i32> {
        self.inner.chown_path(path, uid, gid, deref)
    }
    fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_nohup_out(path)
    }
    fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> {
        self.inner.dup2_fd(oldfd, newfd)
    }
    fn cpu_avx_support(&self) -> (bool, bool) {
        self.inner.cpu_avx_support()
    }
    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
        self.inner.rename_exchange(oldpath, newpath)
    }
    fn open_create_mode(
        &mut self,
        path: &[u8],
        mode: u32,
        trunc: bool,
        excl: bool,
    ) -> Result<i32, i32> {
        self.inner.open_create_mode(path, mode, trunc, excl)
    }
    fn execvp_env_full(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: &[(&[u8], &[u8])],
        default_sigs: &[i32],
        ignore_sigs: &[i32],
        block_sigs: &[i32],
    ) -> i32 {
        self.inner.execvp_env_full(
            file,
            argv,
            env_exact,
            default_sigs,
            ignore_sigs,
            block_sigs,
        )
    }
    fn tcgetattr_fd(&self, fd: i32) -> Result<rustbox_sys::TermiosState, i32> {
        self.inner.tcgetattr_fd(fd)
    }
    fn tcsetattr_fd(
        &mut self,
        fd: i32,
        drain: bool,
        state: &rustbox_sys::TermiosState,
    ) -> Result<(), i32> {
        self.inner.tcsetattr_fd(fd, drain, state)
    }
    fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> {
        self.inner.tiocgwinsz_fd(fd)
    }
    fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> {
        self.inner.tiocswinsz_fd(fd, rows, cols)
    }
    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> {
        self.inner.fadvise_fd(fd, offset, len, advice)
    }
    fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> {
        self.inner.reboot_cad(hard)
    }
    fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> {
        self.inner.setpgid_self(foreground)
    }
    fn setsid_exec(
        &mut self,
        force_fork: bool,
        wait_child: bool,
        ctty: bool,
        file: &[u8],
        argv: &[&[u8]],
    ) -> Result<i32, (&'static [u8], i32)> {
        self.inner.setsid_exec(force_fork, wait_child, ctty, file, argv)
    }
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_file_rdwr(path)
    }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> {
        if let Some((_, fi, _)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            let data = &self.files[*fi].1;
            let off = offset.max(0) as usize;
            let rem = data.len().saturating_sub(off);
            let n = rem.min(buf.len());
            if n > 0 {
                buf[..n].copy_from_slice(&data[off..off + n]);
            }
            return Ok(n);
        }
        self.inner.pread_fd(fd, buf, offset)
    }
    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> {
        self.inner.fchmod_fd(fd, mode)
    }
    fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> {
        self.inner.pivot_root_paths(new_root, put_old)
    }
    fn blkpg_part(
        &mut self,
        fd: i32,
        op: i32,
        pno: i32,
        start_bytes: i64,
        length_bytes: i64,
    ) -> Result<(), i32> {
        self.inner.blkpg_part(fd, op, pno, start_bytes, length_bytes)
    }
    fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> {
        self.inner.fsfreeze_fd(fd, freeze)
    }
    fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> {
        self.inner.getpriority_who(which, who)
    }
    fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> {
        self.inner.setpriority_who(which, who, prio)
    }
    fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> {
        self.inner.ioprio_get(which, who)
    }
    fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> {
        self.inner.ioprio_set(which, who, ioprio)
    }
    fn copy_file_range_fd(
        &mut self,
        fd_in: i32,
        off_in: &mut i64,
        fd_out: i32,
        off_out: &mut i64,
        len: usize,
    ) -> Result<usize, i32> {
        self.inner.copy_file_range_fd(fd_in, off_in, fd_out, off_out, len)
    }
    fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> {
        self.inner.mount_move(src, target)
    }
    fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> {
        self.inner.umount_flags(target, flags)
    }
    fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> {
        self.inner.cleanup_old_root_if_initramfs(cfd)
    }
    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
        self.inner.execv_direct(file, argv)
    }
    fn access_exec(&self, path: &[u8]) -> Result<(), i32> {
        self.inner.access_exec(path)
    }
    fn raw_ioctl(
        &mut self,
        fd: i32,
        set: bool,
        raw_minor: i32,
        block_major: u64,
        block_minor: u64,
    ) -> Result<(u64, u64), i32> {
        self.inner.raw_ioctl(fd, set, raw_minor, block_major, block_minor)
    }
    fn floppy_get_prm(&self, fd: i32) -> Result<rustbox_sys::FloppyParam, i32> {
        self.inner.floppy_get_prm(fd)
    }
    fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> {
        self.inner.floppy_format_beg_end(fd, begin)
    }
    fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> {
        self.inner.floppy_format_track(fd, head, track)
    }
    fn getpid(&self) -> i32 {
        self.inner.getpid()
    }
    fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> {
        self.inner.sched_getaffinity_bytes(pid, mask)
    }
    fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> {
        self.inner.sched_setaffinity_bytes(pid, mask)
    }
    fn sched_getattr_pid(&self, pid: i32) -> Result<rustbox_sys::SchedUclampAttr, i32> {
        self.inner.sched_getattr_pid(pid)
    }
    fn sched_setattr_pid(
        &mut self,
        pid: i32,
        attr: &rustbox_sys::SchedUclampAttr,
    ) -> Result<(), i32> {
        self.inner.sched_setattr_pid(pid, attr)
    }
    fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> {
        self.inner.pidfd_open_pid(pid)
    }
    fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> {
        self.inner.fstatfs_type(fd)
    }
    fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> {
        self.inner.pidfd_ns_ioctl(pidfd, cmd)
    }
    fn timerfd_open_monotonic(
        &mut self,
        sec: i64,
        nsec: i64,
    ) -> Result<i32, (&'static [u8], i32)> {
        self.inner.timerfd_open_monotonic(sec, nsec)
    }
    fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
        self.inner.epoll_create_cloexec()
    }
    fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> {
        self.inner.epoll_add_in(epfd, fd, tag)
    }
    fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> {
        self.inner.epoll_del_fd(epfd, fd)
    }
    fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> {
        self.inner.epoll_wait_one(epfd)
    }
    fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> {
        self.inner.sysv_shmget(key, size, shmflg)
    }
    fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> {
        self.inner.sysv_msgget(key, msgflg)
    }
    fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> {
        self.inner.sysv_semget(key, nsems, semflg)
    }
    fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> {
        self.inner.posix_mq_create(name, mode)
    }
    fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> {
        self.inner.swapoff_path(path)
    }
    fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> {
        self.inner.fcntl_pipe_getsz(fd)
    }
    fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> {
        self.inner.fcntl_pipe_setsz(fd, size)
    }
    fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> {
        self.inner.ioctl_fionread(fd)
    }
    fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> {
        self.inner.open_blkdiscard_fd(path, force)
    }
    fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
        self.inner.blkdev_geometry(fd)
    }
    fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> {
        self.inner.blkdev_discard_range(fd, act, start, len)
    }
    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_tunelp_fd(path)
    }
    fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> {
        self.inner.ioctl_int_out(fd, req, init)
    }
    fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> {
        self.inner.ioctl_val(fd, req, val)
    }
    fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> {
        self.inner.faccessat_nofollow(path)
    }
    fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
        self.inner.acquire_pwd_lock()
    }
    fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> {
        self.inner.run_editor_wait(editor, argv0, file_arg)
    }
    fn run_pty_replay(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        echo: bool,
        steps: &[(u64, u32, Vec<u8>)],
    ) -> Result<i32, (&'static [u8], i32)> {
        self.inner.run_pty_replay(shell, command, echo, steps)
    }
    fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> {
        self.inner.prctl_sched_core(cmd, pid, scope)
    }
    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_wr_only_existing(path)
    }
    fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> {
        self.inner.open_tty_wr_nonblock(path)
    }
    fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> {
        self.inner.read_zcat_file(path)
    }
    fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> {
        self.inner.set_stdin_nonblock(enable, restore_flags)
    }
    fn blkpr_ioctl(
        &mut self,
        fd: i32,
        cmd_id: u8,
        key: u64,
        oldkey: u64,
        pr_type: u32,
        flags: u32,
    ) -> Result<i32, i32> {
        self.inner.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags)
    }
    fn ldattach_run(
        &mut self,
        dev: &[u8],
        ldisc: i32,
        speed: i32,
        bits: u8,
        parity: u8,
        stop: u8,
        set_iflag: u32,
        clr_iflag: u32,
        intro: Option<&[u8]>,
        pause_secs: u32,
        gsm_mtu: u32,
        debug: bool,
        prog_name: &[u8],
    ) -> Result<(), (u8, i32)> {
        self.inner.ldattach_run(
            dev,
            ldisc,
            speed,
            bits,
            parity,
            stop,
            set_iflag,
            clr_iflag,
            intro,
            pause_secs,
            gsm_mtu,
            debug,
            prog_name,
        )
    }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> {
        if let Some(fi) = self.find_file(path) {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.push((fd, fi, 0));
            return Ok(fd);
        }
        self.inner.open_ro_flags(path, nonblock)
    }
    fn blockdev_ioctl_typed(
        &mut self,
        fd: i32,
        ioc: u64,
        kind: u8,
        init_val: i64,
        noptr: bool,
    ) -> Result<u64, i32> {
        self.inner.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr)
    }
    fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> {
        self.inner.blkdev_get_size_bytes(fd)
    }
    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> {
        self.inner.open_flock_file(path, mode_kind)
    }
    fn acquire_file_lock(
        &mut self,
        fd: i32,
        use_fcntl_ofd: bool,
        op: i32,
        nonblock: bool,
        start: i64,
        len: i64,
        timeout: Option<(i64, i64)>,
    ) -> Result<(), i32> {
        self.inner
            .acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout)
    }
    fn fork_exec_wait_flock(
        &mut self,
        close_fd: Option<i32>,
        cmd: &[u8],
        argv: &[&[u8]],
        program_name: &[u8],
    ) -> Result<i32, i32> {
        self.inner.fork_exec_wait_flock(close_fd, cmd, argv, program_name)
    }
    fn page_size(&self) -> usize {
        self.inner.page_size()
    }
    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> {
        self.inner.open_fallocate_file(path, create)
    }
    fn fallocate_fd(
        &mut self,
        fd: i32,
        mode: i32,
        offset: i64,
        len: i64,
        posix_mode: bool,
    ) -> Result<(), i32> {
        self.inner.fallocate_fd(fd, mode, offset, len, posix_mode)
    }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> {
        if let Some((_, fi, pos)) = self.open_fds.iter().find(|(id, _, _)| *id == fd) {
            let len = self.files[*fi].1.len() as i64;
            let base = match whence {
                0 => 0,
                1 => *pos as i64,
                2 => len,
                _ => return Err(22),
            };
            return Ok((base + offset).max(0));
        }
        self.inner.lseek_whence(fd, offset, whence)
    }
    fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> {
        self.inner.cachestat_fd(fd)
    }
    fn mincore_resident_pages(
        &self,
        fd: i32,
        file_size: u64,
        page_size: usize,
    ) -> Result<u64, (u8, i32)> {
        self.inner.mincore_resident_pages(fd, file_size, page_size)
    }
    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> {
        self.inner.sched_get_prio_range(policy)
    }
    fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> {
        self.inner.sched_getscheduler_pid(pid)
    }
    fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> {
        self.inner.sched_setscheduler_pid(pid, policy, prio)
    }
    fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> {
        self.inner.open_rfkill(rdonly, nonblock)
    }
    fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> {
        self.inner.personality_syscall(persona)
    }
    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> {
        self.inner.open_blkzone_dev(path, write, excl)
    }
    fn blkzone_report_ioctl(
        &self,
        fd: i32,
        sector: u64,
        nr_zones: u32,
    ) -> Result<Vec<rustbox_sys::BlkZoneInfo>, i32> {
        self.inner.blkzone_report_ioctl(fd, sector, nr_zones)
    }
    fn blkzone_range_ioctl(
        &mut self,
        fd: i32,
        op_cmd: u8,
        sector: u64,
        nr_sectors: u64,
    ) -> Result<(), i32> {
        self.inner.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors)
    }
    fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> {
        self.inner.sysv_ipc_rmid(kind, id)
    }
    fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> {
        self.inner.sysv_ipc_maxid(kind)
    }
    fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> {
        self.inner.sysv_ipc_stat_id(kind, idx)
    }
    fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> {
        self.inner.posix_ipc_unlink(kind, name)
    }
    fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> {
        self.inner.fitrim_ioctl(fd, start, len, minlen)
    }
    fn prlimit64_call(
        &mut self,
        pid: i32,
        resource: i32,
        new_lim: Option<(u64, u64)>,
    ) -> Result<(u64, u64), i32> {
        self.inner.prlimit64_call(pid, resource, new_lim)
    }
    fn rtc_read_time(&self, fd: i32) -> Result<rustbox_sys::RtcDateTime, i32> {
        self.inner.rtc_read_time(fd)
    }
    fn rtc_wkalm_rd(&self, fd: i32) -> Result<rustbox_sys::RtcWkalm, i32> {
        self.inner.rtc_wkalm_rd(fd)
    }
    fn rtc_wkalm_set(
        &mut self,
        fd: i32,
        enabled: bool,
        dt: &rustbox_sys::RtcDateTime,
    ) -> Result<(), i32> {
        self.inner.rtc_wkalm_set(fd, enabled, dt)
    }
    fn rtc_alarm_set(
        &mut self,
        fd: i32,
        dt: &rustbox_sys::RtcDateTime,
        aie_on: bool,
    ) -> Result<(), i32> {
        self.inner.rtc_alarm_set(fd, dt, aie_on)
    }
    fn wdctl_read_info(&self, fd: i32) -> Result<rustbox_sys::WatchdogDevInfo, (&'static [u8], i32)> {
        self.inner.wdctl_read_info(fd)
    }
    fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> {
        self.inner.wdctl_set_timeout(fd, timeout)
    }
    fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> {
        self.inner.wdctl_set_pretimeout(fd, pretimeout)
    }
    fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> {
        self.inner.wdctl_set_options(fd, flags)
    }
    fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> {
        self.inner.wdctl_keepalive(fd)
    }
    fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> {
        self.inner.kill_sigqueue(pid, sig, value)
    }
    fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> {
        self.inner.pidfd_send_sig(pidfd, sig, value)
    }
    fn enosys_environ_addr(&self) -> u64 {
        self.inner.enosys_environ_addr()
    }
    fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) {
        self.inner.enosys_exec(bpf_insns, file, argv)
    }
    fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> {
        self.inner.sysv_ipc_ctl_buf(kind, id, cmd)
    }
    fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
        self.inner.clock_gettime_id(clock_id)
    }
    fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> {
        self.inner.clock_getres_id(clock_id)
    }
    fn unix_stream_call_uuidd(
        &mut self,
        socket_path: &[u8],
        req: &[u8],
        max_reply: usize,
    ) -> Result<Vec<u8>, (&'static [u8], i32)> {
        self.inner.unix_stream_call_uuidd(socket_path, req, max_reply)
    }
    fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> {
        self.inner.tioclinux_ioctl(fd, arg)
    }
    fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> {
        self.inner.klogctl_call(syslog_type, level)
    }
    fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> {
        self.inner.unix_socket_connect(socket_path, sock_mode)
    }
    fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
        self.inner.setns_fd(fd, nstype)
    }
    fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> {
        self.inner.fchdir_fd(fd)
    }
    fn fork_exec_wait_ns(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_exact: Option<&[(&[u8], &[u8])]>,
    ) -> Result<i32, (u8, i32)> {
        self.inner.fork_exec_wait_ns(file, argv, env_exact)
    }
    fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> {
        self.inner.prctl_op(option, arg2, arg3, arg4, arg5)
    }
    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
        self.inner.prctl_get_pdeathsig()
    }
    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
        self.inner.getresuid_ids()
    }
    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
        self.inner.getresgid_ids()
    }
    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        self.inner.setresuid_ids(r, e, s)
    }
    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
        self.inner.setresgid_ids(r, e, s)
    }
    fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> {
        self.inner.capget_v3(pid)
    }
    fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> {
        self.inner.capset_v3(data)
    }
    fn mount_fs(
        &mut self,
        source: Option<&[u8]>,
        target: &[u8],
        fstype: Option<&[u8]>,
        flags: u64,
        data: Option<&[u8]>,
    ) -> Result<(), i32> {
        self.inner.mount_fs(source, target, fstype, flags, data)
    }
    fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> {
        self.inner.klogctl_read_buf(syslog_type, buf)
    }
    fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> {
        self.inner.swapon_path(path, swapflags)
    }
    fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> {
        self.inner.unshare_flags(flags)
    }
    fn run_pty_script(
        &mut self,
        shell: &[u8],
        command: Option<&[u8]>,
        exec_argv: Option<&[&[u8]]>,
        echo: bool,
        out_fd: Option<i32>,
        max_bytes: Option<u64>,
        flush: bool,
    ) -> Result<(i32, bool), (&'static [u8], i32)> {
        self.inner
            .run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush)
    }
    fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> {
        self.inner.xattr_list(path, follow_symlinks)
    }
    fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> {
        self.inner.xattr_get(path, name, follow_symlinks)
    }
    fn xattr_set(
        &mut self,
        path: &[u8],
        name: &[u8],
        value: &[u8],
        flags: i32,
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        self.inner.xattr_set(path, name, value, flags, follow_symlinks)
    }
    fn xattr_remove(
        &mut self,
        path: &[u8],
        name: &[u8],
        follow_symlinks: bool,
    ) -> Result<(), i32> {
        self.inner.xattr_remove(path, name, follow_symlinks)
    }
    fn netlink_dump_routes(&self, family: u8) -> Result<Vec<rustbox_sys::NetlinkRoute>, i32> {
        self.inner.netlink_dump_routes(family)
    }
    fn fork_exec_capture(
        &mut self,
        file: &[u8],
        argv: &[&[u8]],
        env_overrides: &[(&[u8], &[u8])],
        capture_stdout: bool,
        suppress_stderr: bool,
    ) -> Result<(i32, Vec<u8>), i32> {
        self.inner
            .fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr)
    }
}

pub const WAVE31_DOCS: &[Wave31Doc] = &[
    Wave31Doc {
        key: &[108, 122, 52, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 4, 225, 86, 249, 213, 29, 221, 106, 219, 245, 17, 223, 174, 143, 233, 98, 50, 73, 119, 16, 180, 32, 69, 141, 54, 108, 85, 203, 251, 133, 242, 217, 98, 35, 178, 142, 126, 185, 190, 249, 121, 78, 206, 211, 118, 205, 54, 253, 34, 29, 168, 144, 59, 33, 214, 218, 206, 73, 210, 193, 181, 178, 181, 242, 53, 37, 220, 201, 39, 191, 234, 91, 182, 49, 164, 108, 138, 243, 4, 185, 160, 70, 133, 72, 149, 107, 59, 207, 33, 104, 103, 105, 86, 115, 163, 80, 213, 73, 138, 122, 151, 163, 130, 113, 91, 126, 22, 104, 120, 195, 70, 130, 254, 152, 230, 160, 62, 48, 77, 105, 235, 252, 61, 123, 202, 156, 4, 106, 144, 213, 107, 240, 139, 183, 151, 151, 170, 143, 46, 109, 83, 15, 201, 212, 252, 90, 104, 194, 120, 35, 212, 241, 67, 100, 43, 207, 78, 176, 168, 25, 22, 185, 13, 251, 173, 215, 145, 41, 83, 153, 120, 194, 37, 117, 30, 96, 81, 219, 149, 108, 113, 63, 68, 11, 58, 251, 13, 83, 112, 189, 175, 56, 17, 29, 102, 225, 132, 198, 133, 23, 133, 111, 115, 184, 231, 214, 29, 7, 75, 172, 106, 34, 74, 12, 125, 85, 33, 213, 166, 55, 72, 252, 108, 156, 57, 246, 91, 159, 21, 191, 165, 146, 116, 232, 140, 218, 209, 154, 77, 119, 102, 28, 146, 145, 43, 66, 107, 80, 13, 4, 52, 153, 124, 170, 55, 202, 86, 92, 147, 58, 116, 8, 0, 95, 247, 156, 12, 0, 95, 217, 39, 108, 219, 183, 37, 54, 63, 0, 80, 177, 25, 66, 65, 68, 233, 208, 132, 214, 213, 34, 156, 226, 159, 225, 126, 232, 187, 148, 26, 109, 149, 183, 224, 35, 252, 72, 161, 227, 74, 55, 59, 138, 91, 141, 186, 162, 59, 196, 176, 247, 206, 7, 220, 114, 64, 168, 246, 42, 113, 82, 126, 102, 89, 130, 247, 210, 202, 140, 207, 9, 82, 176, 164, 27, 66, 62, 144, 98, 92, 51, 122, 110, 131, 51, 12, 140, 56, 96, 196, 177, 128, 80, 174, 144, 9, 109, 70, 94, 1, 118, 135, 192, 118, 8, 76, 158, 234, 210, 67, 105, 103, 234, 16, 205, 116, 219, 25, 141, 11, 17, 77, 171, 162, 174, 246, 237, 222, 91, 37, 136, 40, 252, 94, 20, 29, 123, 133, 100, 61, 87, 61, 120, 131, 82, 119, 4, 242, 106, 141, 27, 209, 121, 1, 154, 5, 6, 213, 202, 4, 135, 173, 147, 12, 205, 176, 120, 159, 36, 20, 45, 234, 185, 225, 149, 170, 118, 194, 1, 246, 165, 217, 141, 182, 253, 3, 65, 227, 22, 242, 31, 117, 93, 182, 127, 60, 226, 235, 153, 36, 174, 146, 87, 179, 79, 146, 107, 85, 64, 66, 85, 196, 99, 229, 119, 52, 27, 135, 127, 119, 236, 5, 193, 94, 14, 54, 171, 134, 154, 133, 59, 71, 165, 113, 213, 125, 32, 215, 80, 208, 143, 226, 191, 114, 7, 162, 233, 246, 253, 187, 239, 239, 198, 195, 99, 244, 129, 155, 128, 11, 181, 107, 139, 54, 36, 128, 188, 248, 246, 162, 248, 120, 119, 112, 40, 125, 60, 249, 15, 132, 89, 213, 7, 116, 33, 173, 146, 121, 34, 52, 25, 46, 178, 231, 129, 57, 206, 92, 42, 95, 94, 231, 212, 151, 105, 175, 107, 91, 115, 199, 248, 7, 213, 31, 143, 155, 229, 213, 56, 238, 41, 106, 151, 186, 239, 97, 196, 112, 196, 41, 58, 172, 243, 0, 89, 126, 203, 11, 33, 132, 18, 204, 228, 154, 170, 53, 131, 154, 190, 61, 84, 4, 47, 201, 243, 58, 89, 220, 186, 162, 241, 208, 77, 81, 249, 42, 251, 44, 173, 13, 17, 69, 180, 175, 44, 206, 216, 121, 45, 212, 141, 73, 20, 139, 68, 219, 226, 72, 213, 2, 137, 214, 84, 166, 175, 145, 46, 164, 182, 210, 86, 153, 76, 240, 19, 150, 117, 49, 79, 34, 27, 79, 0, 103, 52, 172, 145, 36, 177, 32, 185, 14, 0, 200, 114, 147, 50, 85, 41, 211, 44, 13, 192, 193, 11, 80, 144, 76, 29, 153, 139, 249, 206, 40, 129, 116, 74, 60, 203, 176, 49, 106, 37, 251, 220, 162, 230, 187, 208, 41, 15, 5, 74, 219, 242, 85, 26, 23, 207, 203, 20, 183, 8, 246, 124, 79, 76, 186, 131, 243, 5, 185, 8, 84, 139, 193, 232, 119, 151, 211, 189, 103, 211, 79, 42, 251, 122, 133, 147, 15, 106, 76, 38, 126, 85, 17, 35, 129, 93, 188, 253, 225, 3, 125, 89, 158, 16, 6, 82, 223, 52, 250, 1, 165, 124, 158, 211, 151, 57, 253, 42, 44, 31, 201, 106, 100, 203, 196, 113, 200, 149, 202, 172, 105, 149, 182, 195, 129, 3, 63, 59, 139, 164, 133, 96, 49, 74, 242, 200, 223, 174, 4, 105, 195, 184, 168, 148, 140, 129, 166, 193, 12, 109, 112, 64, 224, 248, 58, 31, 56, 91, 94, 61, 113, 212, 182, 170, 27, 23, 86, 200, 239, 76, 53, 240, 158, 18, 121, 65, 90, 58, 145, 101, 148, 58, 31, 33, 149, 151, 238, 65, 94, 99, 193, 8, 29, 141, 210, 38, 200, 240, 148, 82, 178, 177, 177, 139, 239, 109, 133, 1, 86, 139, 91, 61, 203, 228, 69, 59, 145, 141, 178, 219, 181, 196, 32, 211, 70, 109, 156, 47, 48, 39, 126, 239, 152, 235, 197, 243, 217, 26, 70, 35, 36, 29, 243, 236, 241, 138, 2, 6, 148, 103, 28, 222, 225, 72, 53, 9, 46, 196, 219, 203, 233, 29, 116, 1, 62, 170, 181, 84, 138, 218, 188, 122, 249, 142, 144, 143, 254, 67, 31, 207, 133, 184, 82, 230, 187, 168, 74, 12, 128, 209, 134, 151, 135, 201, 18, 238, 93, 183, 202, 223, 143, 15, 55, 49, 108, 57, 12, 179, 242, 41, 96, 56, 91, 231, 195, 208, 157, 254, 207, 134, 36, 59, 10, 10, 79, 71, 71, 139, 50, 230, 229, 154, 48, 52, 185, 252, 38, 229, 76, 143, 33, 128, 160, 7, 132, 86, 91, 221, 194, 237, 188, 81, 166, 207, 182, 139, 58, 25, 153, 2, 88, 180, 117, 24, 47, 125, 143, 119, 128, 201, 191, 166, 120, 74, 9],
        out_len: 2578,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 4, 225, 86, 249, 213, 29, 221, 106, 219, 245, 17, 223, 174, 143, 233, 98, 50, 73, 119, 16, 180, 32, 69, 141, 54, 108, 85, 203, 251, 133, 242, 217, 98, 35, 178, 142, 126, 185, 190, 249, 121, 78, 206, 211, 118, 205, 54, 253, 34, 29, 168, 144, 59, 33, 214, 218, 206, 73, 210, 193, 181, 178, 181, 242, 53, 37, 220, 201, 39, 191, 234, 91, 182, 49, 164, 108, 138, 243, 4, 185, 160, 70, 133, 72, 149, 107, 59, 207, 33, 104, 103, 105, 86, 115, 163, 80, 213, 73, 138, 122, 151, 163, 130, 113, 91, 126, 22, 104, 120, 195, 70, 130, 254, 152, 230, 160, 62, 48, 77, 105, 235, 252, 61, 123, 202, 156, 4, 106, 144, 213, 107, 240, 139, 183, 151, 151, 170, 143, 46, 109, 83, 15, 201, 212, 252, 90, 104, 194, 120, 35, 212, 241, 67, 100, 43, 207, 78, 176, 168, 25, 22, 185, 13, 251, 173, 215, 145, 41, 83, 153, 120, 194, 37, 117, 30, 96, 81, 219, 149, 108, 113, 63, 68, 11, 58, 251, 13, 83, 112, 189, 175, 56, 17, 29, 102, 225, 132, 198, 133, 23, 133, 111, 115, 184, 231, 214, 29, 7, 75, 172, 106, 34, 74, 12, 125, 85, 33, 213, 166, 55, 72, 252, 108, 156, 57, 246, 91, 159, 21, 191, 165, 146, 116, 232, 140, 218, 209, 154, 77, 119, 102, 28, 146, 145, 43, 66, 107, 80, 13, 4, 52, 153, 124, 170, 55, 202, 86, 92, 147, 58, 116, 8, 0, 95, 247, 156, 12, 0, 95, 217, 39, 108, 219, 183, 37, 54, 63, 0, 80, 177, 25, 66, 65, 68, 233, 208, 132, 214, 213, 34, 156, 226, 159, 225, 126, 232, 187, 148, 26, 109, 149, 183, 224, 35, 252, 72, 161, 227, 74, 55, 59, 138, 91, 141, 186, 162, 59, 196, 176, 247, 206, 7, 220, 114, 64, 168, 246, 42, 113, 82, 126, 102, 89, 130, 247, 210, 202, 140, 207, 9, 82, 176, 164, 27, 66, 62, 144, 98, 92, 51, 122, 110, 131, 51, 12, 140, 56, 96, 196, 177, 128, 80, 174, 144, 9, 109, 70, 94, 1, 118, 135, 192, 118, 8, 76, 158, 234, 210, 67, 105, 103, 234, 16, 205, 116, 219, 25, 141, 11, 17, 77, 171, 162, 174, 246, 237, 222, 91, 37, 136, 40, 252, 94, 20, 29, 123, 133, 100, 61, 87, 61, 120, 131, 82, 119, 4, 242, 106, 141, 27, 209, 121, 1, 154, 5, 6, 213, 202, 4, 135, 173, 147, 12, 205, 176, 120, 159, 36, 20, 45, 234, 185, 225, 149, 170, 118, 194, 1, 246, 165, 217, 141, 182, 253, 3, 65, 227, 22, 242, 31, 117, 93, 182, 127, 60, 226, 235, 153, 36, 174, 146, 87, 179, 79, 146, 107, 85, 64, 66, 85, 196, 99, 229, 119, 52, 27, 135, 127, 119, 236, 5, 193, 94, 14, 54, 171, 134, 154, 133, 59, 71, 165, 113, 213, 125, 32, 215, 80, 208, 143, 226, 191, 114, 7, 162, 233, 246, 253, 187, 239, 239, 198, 195, 99, 244, 129, 155, 128, 11, 181, 107, 139, 54, 36, 128, 188, 248, 246, 162, 248, 120, 119, 112, 40, 125, 60, 249, 15, 132, 89, 213, 7, 116, 33, 173, 146, 121, 34, 52, 25, 46, 178, 231, 129, 57, 206, 92, 42, 95, 94, 231, 212, 151, 105, 175, 107, 91, 115, 199, 248, 7, 213, 31, 143, 155, 229, 213, 56, 238, 41, 106, 151, 186, 239, 97, 196, 112, 196, 41, 58, 172, 243, 0, 89, 126, 203, 11, 33, 132, 18, 204, 228, 154, 170, 53, 131, 154, 190, 61, 84, 4, 47, 201, 243, 58, 89, 220, 186, 162, 241, 208, 77, 81, 249, 42, 251, 44, 173, 13, 17, 69, 180, 175, 44, 206, 216, 121, 45, 212, 141, 73, 20, 139, 68, 219, 226, 72, 213, 2, 137, 214, 84, 166, 175, 145, 46, 164, 182, 210, 86, 153, 76, 240, 19, 150, 117, 49, 79, 34, 27, 79, 0, 103, 52, 172, 145, 36, 177, 32, 185, 14, 0, 200, 114, 147, 50, 85, 41, 211, 44, 13, 192, 193, 11, 80, 144, 76, 29, 153, 139, 249, 206, 40, 129, 116, 74, 60, 203, 176, 49, 106, 37, 251, 220, 162, 230, 187, 208, 41, 15, 5, 74, 219, 242, 85, 26, 23, 207, 203, 20, 183, 8, 246, 124, 79, 76, 186, 131, 243, 5, 185, 8, 84, 139, 193, 232, 119, 151, 211, 189, 103, 211, 79, 42, 251, 122, 133, 147, 15, 106, 76, 38, 126, 85, 17, 35, 129, 93, 188, 253, 225, 3, 125, 89, 158, 16, 6, 82, 223, 52, 250, 1, 165, 124, 158, 211, 151, 57, 253, 42, 44, 31, 201, 106, 100, 203, 196, 113, 200, 149, 202, 172, 105, 149, 182, 195, 129, 3, 63, 59, 139, 164, 133, 96, 49, 74, 242, 200, 223, 174, 4, 105, 195, 184, 168, 148, 140, 129, 166, 193, 12, 109, 112, 64, 224, 248, 58, 31, 56, 91, 94, 61, 113, 212, 182, 170, 27, 23, 86, 200, 239, 76, 53, 240, 158, 18, 121, 65, 90, 58, 145, 101, 148, 58, 31, 33, 149, 151, 238, 65, 94, 99, 193, 8, 29, 141, 210, 38, 200, 240, 148, 82, 178, 177, 177, 139, 239, 109, 133, 1, 86, 139, 91, 61, 203, 228, 69, 59, 145, 141, 178, 219, 181, 196, 32, 211, 70, 109, 156, 47, 48, 39, 126, 239, 152, 235, 197, 243, 217, 26, 70, 35, 36, 29, 243, 236, 241, 138, 2, 6, 148, 103, 28, 222, 225, 72, 53, 9, 46, 196, 219, 203, 233, 29, 116, 1, 62, 170, 181, 84, 138, 218, 188, 122, 249, 142, 144, 143, 254, 67, 31, 207, 133, 184, 82, 230, 187, 168, 74, 12, 128, 209, 134, 151, 135, 201, 18, 238, 93, 183, 202, 223, 143, 15, 55, 49, 108, 57, 12, 179, 242, 41, 96, 56, 91, 231, 195, 208, 157, 254, 207, 134, 36, 59, 10, 10, 79, 71, 71, 139, 50, 230, 229, 154, 48, 52, 185, 252, 38, 229, 76, 143, 33, 128, 160, 7, 132, 86, 91, 221, 194, 237, 188, 81, 166, 207, 182, 139, 58, 25, 153, 2, 88, 180, 117, 24, 47, 125, 143, 119, 128, 201, 191, 166, 120, 74, 9],
        out_len: 2578,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 0, 45, 72],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 87, 93, 111, 219, 198, 18, 125, 231, 175, 24, 192, 192, 165, 236, 138, 78, 156, 4, 45, 170, 194, 45, 234, 230, 166, 13, 154, 62, 181, 183, 183, 23, 134, 31, 150, 228, 82, 218, 107, 114, 151, 221, 93, 74, 81, 208, 31, 223, 51, 195, 15, 81, 178, 220, 162, 68, 16, 83, 228, 236, 236, 204, 217, 51, 103, 134, 87, 87, 87, 84, 127, 122, 67, 219, 155, 235, 27, 252, 163, 207, 223, 100, 185, 137, 212, 116, 117, 52, 113, 227, 181, 42, 151, 148, 239, 233, 127, 202, 90, 250, 206, 213, 181, 142, 116, 117, 117, 149, 252, 39, 168, 181, 166, 21, 37, 36, 23, 123, 184, 87, 126, 253, 64, 247, 198, 182, 93, 196, 95, 215, 69, 185, 73, 18, 121, 2, 163, 21, 41, 170, 76, 173, 173, 106, 244, 184, 144, 175, 29, 54, 34, 235, 232, 221, 251, 15, 255, 94, 146, 243, 180, 219, 104, 43, 191, 200, 4, 202, 248, 73, 136, 165, 177, 75, 226, 112, 112, 175, 108, 169, 124, 73, 226, 55, 249, 214, 175, 187, 70, 219, 24, 36, 154, 236, 70, 92, 174, 168, 82, 33, 82, 225, 154, 214, 235, 16, 140, 179, 180, 40, 117, 165, 144, 213, 165, 88, 189, 234, 173, 66, 237, 118, 250, 196, 176, 214, 91, 93, 179, 209, 47, 23, 189, 81, 23, 52, 93, 208, 206, 249, 71, 237, 169, 199, 36, 80, 133, 168, 206, 185, 95, 189, 188, 189, 85, 93, 116, 178, 77, 57, 4, 83, 234, 115, 166, 226, 227, 154, 161, 211, 31, 163, 182, 252, 238, 18, 139, 170, 97, 145, 219, 106, 191, 243, 38, 106, 234, 161, 20, 156, 112, 75, 173, 135, 179, 104, 236, 154, 183, 120, 28, 172, 217, 187, 246, 91, 77, 193, 117, 190, 208, 2, 116, 88, 132, 75, 154, 39, 158, 101, 190, 233, 205, 189, 110, 220, 177, 49, 219, 170, 42, 34, 197, 208, 21, 5, 66, 173, 186, 26, 129, 191, 152, 71, 142, 253, 54, 47, 178, 31, 36, 37, 19, 218, 90, 237, 105, 163, 235, 246, 69, 237, 16, 12, 223, 17, 142, 6, 217, 128, 64, 73, 242, 109, 185, 85, 182, 208, 37, 169, 195, 9, 193, 193, 175, 35, 38, 131, 131, 95, 181, 23, 223, 182, 107, 114, 108, 126, 112, 64, 217, 118, 48, 5, 16, 185, 195, 33, 52, 174, 100, 226, 100, 191, 15, 207, 67, 215, 74, 104, 180, 83, 222, 2, 143, 240, 21, 133, 86, 23, 166, 218, 83, 220, 25, 228, 21, 221, 193, 70, 123, 239, 124, 192, 35, 7, 15, 197, 200, 18, 199, 233, 247, 40, 179, 241, 72, 173, 30, 241, 37, 129, 10, 150, 76, 69, 136, 7, 84, 140, 27, 141, 51, 183, 193, 213, 26, 62, 226, 224, 35, 206, 9, 132, 116, 25, 76, 112, 51, 234, 53, 220, 238, 97, 216, 12, 134, 82, 83, 173, 188, 228, 227, 148, 19, 162, 133, 105, 218, 218, 224, 134, 73, 211, 168, 104, 138, 241, 184, 199, 82, 9, 76, 10, 63, 146, 162, 213, 94, 33, 88, 175, 139, 14, 184, 129, 169, 123, 2, 120, 165, 193, 131, 232, 60, 59, 90, 4, 13, 168, 85, 29, 28, 182, 22, 26, 214, 195, 226, 49, 72, 48, 154, 217, 243, 65, 175, 85, 177, 103, 12, 176, 47, 45, 62, 24, 219, 125, 36, 112, 220, 130, 254, 179, 83, 231, 237, 63, 29, 225, 117, 66, 137, 183, 82, 171, 125, 157, 72, 213, 170, 128, 128, 138, 136, 215, 202, 239, 105, 49, 55, 255, 215, 113, 45, 176, 239, 187, 161, 204, 138, 33, 103, 198, 206, 81, 94, 187, 226, 49, 144, 171, 40, 152, 79, 92, 127, 249, 30, 64, 211, 253, 235, 87, 159, 61, 204, 197, 99, 118, 161, 154, 224, 23, 108, 55, 22, 199, 32, 14, 250, 197, 247, 111, 178, 47, 30, 14, 21, 74, 95, 92, 62, 227, 97, 81, 116, 1, 167, 32, 171, 88, 79, 24, 166, 90, 103, 125, 205, 195, 231, 60, 114, 206, 252, 238, 125, 31, 250, 157, 236, 245, 222, 150, 186, 213, 248, 15, 172, 63, 150, 155, 187, 183, 115, 187, 201, 106, 47, 167, 239, 81, 136, 225, 8, 83, 156, 176, 233, 5, 228, 238, 183, 126, 33, 136, 144, 3, 153, 62, 167, 98, 163, 1, 77, 215, 28, 50, 66, 45, 241, 251, 82, 74, 220, 186, 172, 242, 224, 77, 86, 248, 162, 175, 51, 89, 27, 34, 146, 104, 206, 44, 238, 125, 247, 107, 193, 110, 40, 81, 204, 4, 182, 213, 17, 171, 217, 37, 142, 166, 168, 187, 18, 225, 130, 106, 107, 99, 85, 221, 3, 60, 249, 178, 46, 246, 74, 100, 227, 37, 220, 213, 6, 165, 33, 148, 88, 17, 223, 7, 56, 232, 233, 198, 105, 170, 156, 213, 76, 4, 112, 168, 5, 48, 136, 85, 135, 117, 177, 127, 50, 11, 64, 186, 196, 73, 132, 85, 173, 214, 188, 207, 61, 114, 126, 8, 173, 242, 96, 32, 31, 91, 127, 39, 114, 113, 154, 38, 87, 11, 251, 94, 142, 192, 200, 19, 244, 23, 196, 194, 174, 26, 8, 163, 223, 223, 94, 140, 53, 43, 63, 41, 239, 202, 53, 58, 31, 216, 40, 69, 124, 150, 17, 51, 130, 189, 121, 249, 229, 231, 244, 211, 221, 37, 65, 144, 186, 170, 50, 31, 145, 202, 143, 75, 250, 105, 73, 223, 51, 202, 71, 180, 154, 149, 165, 96, 28, 250, 76, 89, 107, 26, 101, 236, 208, 112, 80, 207, 206, 34, 104, 6, 152, 11, 69, 106, 228, 255, 46, 7, 104, 131, 92, 20, 138, 101, 160, 170, 160, 161, 21, 26, 4, 218, 215, 205, 128, 217, 221, 219, 9, 163, 166, 81, 237, 60, 177, 140, 127, 247, 80, 195, 223, 20, 200, 19, 208, 164, 35, 179, 148, 58, 31, 65, 149, 167, 213, 131, 184, 230, 132, 97, 56, 42, 101, 234, 192, 226, 201, 169, 244, 133, 141, 93, 124, 103, 11, 8, 88, 201, 213, 234, 53, 43, 47, 142, 19, 209, 40, 187, 219, 176, 13, 34, 173, 212, 214, 249, 12, 58, 241, 115, 171, 117, 185, 58, 213, 214, 48, 147, 16, 105, 243, 218, 99, 68, 1, 2, 202, 107, 52, 239, 112, 196, 26, 113, 23, 226, 253, 237, 197, 3, 120, 1, 60, 138, 13, 103, 138, 220, 188, 122, 58, 35, 244, 173, 255, 112, 142, 55, 12, 92, 206, 250, 206, 172, 226, 2, 128, 180, 97, 120, 72, 238, 80, 189, 155, 70, 249, 199, 121, 115, 227, 130, 205, 7, 49, 203, 39, 131, 161, 183, 46, 7, 209, 189, 248, 139, 13, 137, 119, 100, 47, 250, 98, 214, 90, 84, 93, 63, 93, 19, 134, 67, 206, 127, 227, 116, 46, 142, 93, 192, 131, 25, 60, 52, 198, 154, 6, 213, 174, 183, 170, 238, 250, 178, 139, 70, 10, 153, 2, 80, 180, 101, 152, 47, 125, 141, 25, 32, 73, 174, 254, 226, 234, 95, 210, 212, 219, 17, 24, 103, 79, 179, 151, 207, 173, 76, 254, 187, 49, 64, 159, 3, 225, 202, 6, 93, 167, 25, 113, 163, 48, 139, 124, 195, 135, 245, 55, 87, 50, 45, 121, 110, 152, 76, 251, 82, 78, 101, 144, 76, 179, 84, 196, 228, 164, 175, 211, 162, 53, 109, 175, 15, 115, 42, 167, 182, 171, 235, 148, 241, 132, 52, 20, 115, 115, 57, 7, 49, 167, 67, 4, 156, 65, 206, 140, 171, 34, 105, 12, 100, 251, 107, 116, 0, 144, 221, 112, 114, 1, 181, 138, 161, 1, 93, 89, 27, 150, 119, 169, 1, 140, 207, 110, 199, 36, 16, 12, 120, 26, 154, 174, 140, 11, 165, 15, 157, 203, 132, 203, 124, 54, 109, 44, 249, 199, 12, 175, 219, 209, 244, 121, 15, 195, 202, 195, 136, 62, 93, 159, 157, 206, 174, 203, 49, 79, 100, 62, 66, 42, 170, 124, 126, 229, 81, 3, 63, 183, 118, 26, 84, 83, 246, 146, 158, 109, 181, 95, 203, 84, 101, 231, 115, 14, 88, 192, 137, 15, 171, 14, 51, 49, 183, 63, 158, 221, 192, 204, 239, 158, 150, 193, 234, 25, 214, 36, 217, 75, 162, 219, 175, 233, 237, 64, 110, 49, 199, 153, 160, 239, 98, 198, 66, 227, 66, 192, 248, 88, 72, 248, 131, 1, 102, 239, 78, 165, 32, 201, 94, 209, 245, 181, 124, 41, 224, 245, 15, 102, 189, 153, 191, 254, 138, 54, 120, 2, 169, 29, 166, 214, 219, 91, 208, 195, 31, 79, 70, 44, 73, 242, 125, 225, 39, 17, 161, 209, 151, 212, 245, 22, 2, 41, 173, 249, 140, 34, 96, 223, 203, 81, 188, 184, 25, 13, 33, 106, 255, 55, 81, 244, 122, 40, 123, 79, 26, 201, 154, 152, 36, 195, 39, 212, 192, 16, 30, 179, 103, 4, 123, 22, 198, 57, 162, 191, 56, 254, 244, 136, 24, 52, 143, 150, 138, 16, 229, 70, 102, 189, 170, 118, 174, 100, 134, 47, 114, 117, 24, 252, 161, 66, 168, 192, 71, 20, 27, 179, 106, 103, 32, 104, 30, 141, 62, 200, 204, 45, 221, 77, 124, 76, 100, 231, 79, 192, 113, 36, 31, 119, 73, 244, 199, 66, 183, 145, 105, 147, 102, 69, 42, 194, 195, 73, 128, 234, 253, 204, 111, 52, 190, 84, 153, 133, 50, 162, 30, 88, 57, 57, 72, 126, 230, 81, 91, 131, 88, 74, 254, 174, 158, 100, 156, 220, 204, 135, 228, 116, 36, 102, 42, 168, 142, 2, 62, 170, 229, 176, 131, 48, 55, 157, 151, 205, 156, 240, 227, 108, 195, 239, 16, 192, 6, 237, 115, 214, 49, 6, 5, 81, 235, 181, 199, 40, 142, 166, 120, 77, 239, 144, 251, 243, 1, 158, 57, 148, 87, 207, 132, 12, 129, 223, 156, 144, 86, 20, 108, 249, 244, 187, 18, 144, 226, 139, 11, 211, 217, 73, 224, 217, 151, 252, 49, 122, 44, 178, 128, 91, 255, 222, 25, 8, 24, 159, 43, 224, 93, 61, 89, 52, 95, 34, 7, 62, 164, 217, 113, 63, 70, 88, 105, 219, 161, 82, 38, 5, 78, 255, 121, 210, 156, 247, 235, 121, 222, 165, 138, 106, 28, 112, 133, 74, 233, 90, 91, 254, 80, 114, 30, 141, 0, 211, 104, 9, 154, 5, 62, 53, 68, 156, 50, 35, 112, 2, 126, 126, 80, 147, 61, 253, 33, 105, 252, 65, 163, 21, 37, 127, 2, 22, 98, 108, 173],
        out_len: 4387,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 200, 169, 50, 81, 40, 51, 212, 51, 4, 34, 5, 51, 19, 221, 164, 204, 18, 133, 220, 210, 156, 146, 204, 146, 140, 162, 212, 196, 20, 29, 133, 164, 74, 133, 200, 196, 188, 60, 5, 231, 252, 156, 156, 212, 18, 5, 45, 45, 45, 46, 0, 180, 133, 16, 48],
        out_len: 55,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 97, 187, 214, 37, 190, 11, 238, 80, 23, 121, 56, 55, 253, 8, 46, 247, 212, 246, 112, 133, 145, 7, 74, 162, 44, 54, 20, 169, 146, 148, 29, 231, 215, 119, 150, 148, 99, 217, 201, 21, 168, 17, 196, 178, 180, 28, 238, 206, 206, 44, 53, 155, 205, 72, 63, 93, 209, 118, 241, 102, 129, 63, 122, 127, 149, 229, 42, 80, 211, 233, 160, 66, 237, 164, 40, 231, 148, 239, 233, 47, 97, 12, 253, 100, 181, 150, 129, 102, 179, 217, 232, 79, 47, 54, 146, 150, 52, 162, 248, 1, 66, 65, 107, 225, 54, 247, 180, 86, 166, 237, 2, 190, 109, 23, 226, 197, 104, 20, 239, 32, 106, 73, 130, 42, 165, 165, 17, 141, 60, 172, 228, 207, 14, 59, 145, 177, 244, 203, 237, 221, 207, 115, 178, 142, 118, 181, 52, 241, 23, 41, 79, 25, 223, 241, 161, 84, 102, 78, 156, 15, 174, 133, 41, 133, 43, 41, 226, 142, 62, 186, 77, 215, 72, 19, 124, 76, 39, 91, 68, 200, 37, 85, 194, 7, 42, 108, 211, 58, 233, 189, 178, 134, 38, 165, 172, 4, 202, 154, 198, 168, 183, 41, 202, 107, 187, 147, 103, 129, 90, 110, 165, 230, 160, 63, 198, 41, 168, 243, 146, 198, 180, 179, 238, 65, 58, 74, 164, 120, 170, 144, 213, 107, 240, 203, 203, 235, 107, 209, 5, 27, 183, 41, 251, 100, 74, 249, 90, 104, 196, 120, 195, 236, 203, 199, 32, 13, 63, 155, 98, 81, 213, 47, 178, 91, 233, 118, 78, 5, 73, 137, 202, 200, 19, 46, 169, 117, 0, 11, 202, 108, 120, 139, 135, 62, 154, 209, 165, 219, 74, 242, 182, 115, 133, 140, 68, 251, 137, 159, 210, 176, 240, 44, 115, 77, 10, 119, 178, 177, 167, 193, 28, 43, 170, 128, 18, 125, 87, 20, 72, 181, 234, 52, 18, 191, 24, 102, 142, 253, 234, 139, 236, 183, 88, 146, 242, 173, 22, 123, 170, 165, 110, 47, 180, 69, 50, 124, 69, 104, 13, 170, 129, 130, 70, 163, 143, 229, 86, 152, 66, 150, 36, 142, 29, 2, 192, 151, 3, 39, 61, 192, 23, 233, 34, 182, 233, 154, 28, 155, 31, 1, 40, 219, 246, 161, 32, 34, 183, 104, 66, 99, 75, 22, 78, 246, 79, 127, 223, 119, 109, 76, 141, 118, 194, 25, 240, 225, 127, 36, 223, 202, 66, 85, 123, 10, 59, 133, 186, 130, 61, 198, 72, 231, 172, 243, 184, 101, 129, 80, 28, 84, 98, 185, 252, 196, 50, 7, 31, 164, 149, 24, 159, 19, 164, 96, 72, 85, 132, 124, 32, 197, 80, 75, 244, 220, 120, 171, 37, 48, 66, 143, 17, 134, 2, 66, 185, 76, 38, 180, 25, 228, 6, 176, 123, 4, 54, 125, 96, 52, 85, 27, 31, 114, 59, 99, 135, 104, 162, 154, 86, 43, 92, 176, 104, 26, 17, 84, 113, 104, 247, 193, 42, 158, 69, 225, 14, 162, 104, 165, 19, 72, 214, 201, 162, 3, 111, 80, 234, 158, 64, 94, 169, 112, 35, 88, 199, 64, 19, 47, 65, 181, 208, 222, 98, 235, 40, 67, 221, 47, 62, 36, 9, 69, 179, 122, 238, 228, 70, 20, 123, 230, 0, 251, 210, 228, 78, 153, 238, 145, 160, 113, 3, 249, 15, 186, 206, 219, 63, 157, 240, 117, 38, 137, 155, 232, 213, 228, 147, 232, 90, 225, 145, 80, 17, 240, 88, 184, 61, 77, 134, 225, 223, 157, 122, 129, 177, 87, 189, 205, 138, 190, 102, 230, 206, 82, 174, 109, 241, 224, 201, 86, 228, 213, 19, 251, 47, 223, 131, 104, 90, 191, 123, 251, 253, 253, 112, 120, 12, 62, 112, 19, 112, 161, 118, 101, 208, 134, 8, 144, 22, 175, 175, 178, 15, 247, 71, 135, 210, 135, 233, 55, 16, 38, 69, 231, 209, 133, 184, 138, 231, 9, 211, 164, 101, 150, 60, 15, 204, 97, 230, 92, 249, 234, 54, 165, 190, 138, 123, 221, 154, 82, 182, 18, 255, 160, 250, 211, 113, 179, 186, 25, 198, 61, 71, 237, 99, 247, 29, 140, 232, 79, 56, 69, 135, 85, 26, 32, 171, 175, 105, 33, 132, 144, 131, 153, 84, 83, 81, 75, 80, 211, 53, 199, 138, 224, 37, 126, 94, 70, 139, 27, 155, 85, 14, 186, 201, 10, 87, 36, 159, 197, 181, 62, 160, 136, 230, 149, 197, 9, 59, 173, 133, 186, 49, 137, 66, 22, 105, 91, 158, 168, 154, 33, 209, 154, 66, 119, 37, 210, 133, 212, 54, 202, 8, 157, 8, 126, 198, 50, 54, 164, 73, 100, 194, 20, 112, 90, 193, 26, 81, 18, 75, 226, 107, 15, 128, 36, 55, 46, 83, 228, 60, 205, 226, 0, 236, 189, 0, 5, 241, 212, 225, 185, 152, 238, 12, 18, 136, 167, 196, 89, 134, 149, 22, 27, 222, 103, 141, 154, 239, 125, 43, 28, 20, 200, 109, 75, 87, 113, 92, 156, 151, 201, 110, 97, 236, 249, 129, 152, 120, 7, 231, 11, 114, 97, 168, 6, 131, 209, 237, 175, 199, 7, 207, 198, 159, 148, 119, 229, 6, 71, 31, 212, 24, 77, 252, 170, 34, 6, 2, 187, 186, 252, 225, 61, 125, 94, 77, 9, 3, 169, 171, 42, 245, 136, 82, 62, 205, 233, 243, 156, 126, 101, 150, 79, 100, 53, 176, 101, 228, 216, 167, 74, 121, 214, 52, 66, 153, 254, 192, 129, 159, 173, 65, 210, 76, 48, 27, 37, 122, 228, 111, 155, 131, 180, 126, 92, 20, 130, 199, 64, 85, 97, 134, 86, 56, 32, 112, 124, 45, 122, 206, 86, 55, 207, 28, 53, 141, 104, 135, 133, 101, 252, 59, 81, 13, 188, 231, 68, 94, 144, 22, 79, 100, 30, 165, 214, 5, 72, 229, 165, 123, 144, 215, 80, 48, 76, 71, 37, 148, 246, 60, 60, 185, 148, 100, 108, 236, 226, 58, 83, 96, 128, 149, 236, 86, 39, 121, 242, 162, 157, 200, 70, 152, 93, 205, 49, 200, 180, 18, 91, 235, 50, 204, 137, 223, 91, 41, 203, 229, 249, 108, 245, 131, 17, 18, 143, 121, 233, 240, 142, 2, 6, 132, 147, 56, 188, 253, 137, 106, 34, 156, 15, 235, 235, 241, 61, 116, 1, 62, 138, 154, 43, 69, 109, 78, 188, 124, 71, 72, 71, 255, 177, 143, 11, 38, 46, 231, 249, 206, 170, 98, 3, 96, 180, 225, 229, 97, 180, 130, 123, 235, 70, 184, 135, 225, 225, 198, 134, 205, 251, 97, 150, 63, 7, 244, 103, 235, 188, 31, 186, 227, 255, 216, 144, 120, 71, 70, 145, 227, 193, 209, 34, 180, 126, 185, 198, 247, 77, 206, 191, 114, 57, 227, 83, 8, 32, 168, 30, 161, 81, 70, 53, 112, 187, 220, 10, 221, 37, 219, 5, 21, 141, 76, 30, 44, 154, 210, 15, 151, 190, 195, 59, 192, 168, 63, 22, 206, 10, 43, 46, 191, 241, 94, 197, 207, 22, 233, 89, 173, 54, 245, 139, 103, 111, 231, 89, 93, 196, 51, 124, 255, 106, 192, 254, 127, 188, 238, 252, 11, 100, 188, 124, 174],
        out_len: 2734,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 97, 187, 214, 37, 190, 11, 238, 80, 23, 121, 56, 55, 253, 8, 46, 247, 212, 246, 112, 133, 145, 7, 74, 162, 44, 54, 20, 169, 146, 148, 29, 231, 215, 119, 150, 148, 99, 217, 201, 21, 168, 17, 196, 178, 180, 28, 238, 206, 206, 44, 53, 155, 205, 72, 63, 93, 209, 118, 241, 102, 129, 63, 122, 127, 149, 229, 42, 80, 211, 233, 160, 66, 237, 164, 40, 231, 148, 239, 233, 47, 97, 12, 253, 100, 181, 150, 129, 102, 179, 217, 232, 79, 47, 54, 146, 150, 52, 162, 248, 1, 66, 65, 107, 225, 54, 247, 180, 86, 166, 237, 2, 190, 109, 23, 226, 197, 104, 20, 239, 32, 106, 73, 130, 42, 165, 165, 17, 141, 60, 172, 228, 207, 14, 59, 145, 177, 244, 203, 237, 221, 207, 115, 178, 142, 118, 181, 52, 241, 23, 41, 79, 25, 223, 241, 161, 84, 102, 78, 156, 15, 174, 133, 41, 133, 43, 41, 226, 142, 62, 186, 77, 215, 72, 19, 124, 76, 39, 91, 68, 200, 37, 85, 194, 7, 42, 108, 211, 58, 233, 189, 178, 134, 38, 165, 172, 4, 202, 154, 198, 168, 183, 41, 202, 107, 187, 147, 103, 129, 90, 110, 165, 230, 160, 63, 198, 41, 168, 243, 146, 198, 180, 179, 238, 65, 58, 74, 164, 120, 170, 144, 213, 107, 240, 203, 203, 235, 107, 209, 5, 27, 183, 41, 251, 100, 74, 249, 90, 104, 196, 120, 195, 236, 203, 199, 32, 13, 63, 155, 98, 81, 213, 47, 178, 91, 233, 118, 78, 5, 73, 137, 202, 200, 19, 46, 169, 117, 0, 11, 202, 108, 120, 139, 135, 62, 154, 209, 165, 219, 74, 242, 182, 115, 133, 140, 68, 251, 137, 159, 210, 176, 240, 44, 115, 77, 10, 119, 178, 177, 167, 193, 28, 43, 170, 128, 18, 125, 87, 20, 72, 181, 234, 52, 18, 191, 24, 102, 142, 253, 234, 139, 236, 183, 88, 146, 242, 173, 22, 123, 170, 165, 110, 47, 180, 69, 50, 124, 69, 104, 13, 170, 129, 130, 70, 163, 143, 229, 86, 152, 66, 150, 36, 142, 29, 2, 192, 151, 3, 39, 61, 192, 23, 233, 34, 182, 233, 154, 28, 155, 31, 1, 40, 219, 246, 161, 32, 34, 183, 104, 66, 99, 75, 22, 78, 246, 79, 127, 223, 119, 109, 76, 141, 118, 194, 25, 240, 225, 127, 36, 223, 202, 66, 85, 123, 10, 59, 133, 186, 130, 61, 198, 72, 231, 172, 243, 184, 101, 129, 80, 28, 84, 98, 185, 252, 196, 50, 7, 31, 164, 149, 24, 159, 19, 164, 96, 72, 85, 132, 124, 32, 197, 80, 75, 244, 220, 120, 171, 37, 48, 66, 143, 17, 134, 2, 66, 185, 76, 38, 180, 25, 228, 6, 176, 123, 4, 54, 125, 96, 52, 85, 27, 31, 114, 59, 99, 135, 104, 162, 154, 86, 43, 92, 176, 104, 26, 17, 84, 113, 104, 247, 193, 42, 158, 69, 225, 14, 162, 104, 165, 19, 72, 214, 201, 162, 3, 111, 80, 234, 158, 64, 94, 169, 112, 35, 88, 199, 64, 19, 47, 65, 181, 208, 222, 98, 235, 40, 67, 221, 47, 62, 36, 9, 69, 179, 122, 238, 228, 70, 20, 123, 230, 0, 251, 210, 228, 78, 153, 238, 145, 160, 113, 3, 249, 15, 186, 206, 219, 63, 157, 240, 117, 38, 137, 155, 232, 213, 228, 147, 232, 90, 225, 145, 80, 17, 240, 88, 184, 61, 77, 134, 225, 223, 157, 122, 129, 177, 87, 189, 205, 138, 190, 102, 230, 206, 82, 174, 109, 241, 224, 201, 86, 228, 213, 19, 251, 47, 223, 131, 104, 90, 191, 123, 251, 253, 253, 112, 120, 12, 62, 112, 19, 112, 161, 118, 101, 208, 134, 8, 144, 22, 175, 175, 178, 15, 247, 71, 135, 210, 135, 233, 55, 16, 38, 69, 231, 209, 133, 184, 138, 231, 9, 211, 164, 101, 150, 60, 15, 204, 97, 230, 92, 249, 234, 54, 165, 190, 138, 123, 221, 154, 82, 182, 18, 255, 160, 250, 211, 113, 179, 186, 25, 198, 61, 71, 237, 99, 247, 29, 140, 232, 79, 56, 69, 135, 85, 26, 32, 171, 175, 105, 33, 132, 144, 131, 153, 84, 83, 81, 75, 80, 211, 53, 199, 138, 224, 37, 126, 94, 70, 139, 27, 155, 85, 14, 186, 201, 10, 87, 36, 159, 197, 181, 62, 160, 136, 230, 149, 197, 9, 59, 173, 133, 186, 49, 137, 66, 22, 105, 91, 158, 168, 154, 33, 209, 154, 66, 119, 37, 210, 133, 212, 54, 202, 8, 157, 8, 126, 198, 50, 54, 164, 73, 100, 194, 20, 112, 90, 193, 26, 81, 18, 75, 226, 107, 15, 128, 36, 55, 46, 83, 228, 60, 205, 226, 0, 236, 189, 0, 5, 241, 212, 225, 185, 152, 238, 12, 18, 136, 167, 196, 89, 134, 149, 22, 27, 222, 103, 141, 154, 239, 125, 43, 28, 20, 200, 109, 75, 87, 113, 92, 156, 151, 201, 110, 97, 236, 249, 129, 152, 120, 7, 231, 11, 114, 97, 168, 6, 131, 209, 237, 175, 199, 7, 207, 198, 159, 148, 119, 229, 6, 71, 31, 212, 24, 77, 252, 170, 34, 6, 2, 187, 186, 252, 225, 61, 125, 94, 77, 9, 3, 169, 171, 42, 245, 136, 82, 62, 205, 233, 243, 156, 126, 101, 150, 79, 100, 53, 176, 101, 228, 216, 167, 74, 121, 214, 52, 66, 153, 254, 192, 129, 159, 173, 65, 210, 76, 48, 27, 37, 122, 228, 111, 155, 131, 180, 126, 92, 20, 130, 199, 64, 85, 97, 134, 86, 56, 32, 112, 124, 45, 122, 206, 86, 55, 207, 28, 53, 141, 104, 135, 133, 101, 252, 59, 81, 13, 188, 231, 68, 94, 144, 22, 79, 100, 30, 165, 214, 5, 72, 229, 165, 123, 144, 215, 80, 48, 76, 71, 37, 148, 246, 60, 60, 185, 148, 100, 108, 236, 226, 58, 83, 96, 128, 149, 236, 86, 39, 121, 242, 162, 157, 200, 70, 152, 93, 205, 49, 200, 180, 18, 91, 235, 50, 204, 137, 223, 91, 41, 203, 229, 249, 108, 245, 131, 17, 18, 143, 121, 233, 240, 142, 2, 6, 132, 147, 56, 188, 253, 137, 106, 34, 156, 15, 235, 235, 241, 61, 116, 1, 62, 138, 154, 43, 69, 109, 78, 188, 124, 71, 72, 71, 255, 177, 143, 11, 38, 46, 231, 249, 206, 170, 98, 3, 96, 180, 225, 229, 97, 180, 130, 123, 235, 70, 184, 135, 225, 225, 198, 134, 205, 251, 97, 150, 63, 7, 244, 103, 235, 188, 31, 186, 227, 255, 216, 144, 120, 71, 70, 145, 227, 193, 209, 34, 180, 126, 185, 198, 247, 77, 206, 191, 114, 57, 227, 83, 8, 32, 168, 30, 161, 81, 70, 53, 112, 187, 220, 10, 221, 37, 219, 5, 21, 141, 76, 30, 44, 154, 210, 15, 151, 190, 195, 59, 192, 168, 63, 22, 206, 10, 43, 46, 191, 241, 94, 197, 207, 22, 233, 89, 173, 54, 245, 139, 103, 111, 231, 89, 93, 196, 51, 124, 255, 106, 192, 254, 127, 188, 238, 252, 11, 100, 188, 124, 174],
        out_len: 2734,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 0, 45, 72],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 88, 107, 111, 219, 198, 18, 253, 206, 95, 49, 128, 129, 75, 219, 21, 157, 216, 9, 90, 84, 133, 91, 212, 205, 77, 27, 52, 253, 212, 220, 182, 23, 134, 63, 172, 200, 165, 180, 215, 36, 151, 221, 93, 74, 81, 208, 31, 127, 207, 204, 146, 20, 245, 234, 131, 8, 98, 74, 59, 59, 59, 143, 51, 103, 102, 117, 125, 125, 77, 213, 167, 215, 180, 190, 189, 185, 197, 63, 250, 252, 117, 182, 48, 129, 234, 174, 10, 38, 172, 156, 86, 197, 140, 22, 91, 250, 175, 106, 26, 250, 206, 86, 149, 14, 116, 125, 125, 157, 252, 199, 171, 165, 166, 57, 37, 36, 15, 52, 228, 244, 168, 220, 242, 137, 30, 77, 211, 118, 1, 127, 109, 23, 228, 37, 73, 228, 27, 72, 205, 73, 81, 105, 42, 221, 168, 90, 15, 59, 249, 217, 224, 36, 106, 44, 189, 125, 247, 254, 223, 51, 178, 142, 54, 43, 221, 200, 39, 50, 158, 50, 254, 198, 135, 194, 52, 51, 98, 123, 240, 174, 154, 66, 185, 130, 68, 111, 242, 173, 91, 118, 181, 110, 130, 23, 115, 178, 91, 81, 57, 167, 82, 249, 64, 185, 173, 91, 167, 189, 55, 182, 161, 203, 66, 151, 10, 110, 93, 137, 212, 93, 148, 242, 149, 221, 232, 3, 193, 74, 175, 117, 197, 66, 31, 46, 162, 80, 231, 53, 93, 208, 198, 186, 103, 237, 40, 6, 197, 83, 9, 171, 78, 169, 159, 191, 188, 191, 87, 93, 176, 114, 76, 209, 27, 83, 232, 83, 162, 162, 227, 134, 163, 175, 63, 6, 221, 240, 218, 21, 54, 149, 253, 38, 187, 214, 110, 227, 76, 208, 20, 67, 41, 113, 194, 43, 181, 14, 202, 130, 105, 150, 124, 196, 115, 47, 205, 218, 181, 91, 107, 242, 182, 115, 185, 150, 64, 251, 75, 127, 69, 83, 199, 179, 204, 213, 81, 220, 233, 218, 238, 11, 179, 172, 42, 3, 92, 244, 93, 158, 195, 212, 178, 171, 96, 248, 139, 169, 229, 56, 111, 245, 34, 251, 65, 92, 50, 190, 173, 212, 150, 86, 186, 106, 95, 84, 22, 198, 240, 27, 33, 53, 240, 6, 8, 74, 146, 111, 139, 181, 106, 114, 93, 144, 218, 101, 8, 10, 126, 25, 98, 210, 43, 248, 69, 59, 209, 221, 116, 245, 2, 135, 239, 20, 80, 182, 238, 69, 17, 136, 133, 69, 18, 106, 91, 48, 112, 178, 223, 251, 239, 125, 215, 138, 105, 180, 81, 174, 65, 60, 252, 87, 228, 91, 157, 155, 114, 75, 97, 99, 224, 87, 176, 59, 25, 237, 156, 117, 30, 95, 89, 104, 200, 7, 148, 88, 118, 63, 70, 153, 133, 7, 104, 197, 136, 207, 8, 80, 104, 200, 148, 4, 123, 0, 197, 176, 210, 200, 121, 227, 109, 165, 161, 35, 244, 58, 194, 20, 64, 112, 151, 131, 9, 108, 6, 189, 132, 218, 45, 4, 235, 94, 80, 138, 170, 149, 69, 78, 167, 100, 136, 46, 77, 221, 86, 6, 47, 12, 154, 90, 5, 147, 15, 233, 30, 74, 197, 51, 40, 220, 0, 138, 86, 59, 5, 99, 157, 206, 59, 196, 13, 72, 221, 18, 130, 87, 24, 124, 17, 172, 99, 69, 151, 94, 35, 212, 170, 242, 22, 71, 11, 12, 171, 126, 243, 96, 36, 16, 205, 232, 121, 175, 151, 42, 223, 114, 12, 112, 46, 93, 190, 55, 77, 247, 145, 128, 241, 6, 240, 159, 100, 157, 143, 255, 180, 23, 175, 3, 72, 188, 145, 90, 141, 117, 34, 85, 171, 60, 12, 202, 3, 150, 149, 219, 210, 229, 84, 252, 95, 251, 181, 192, 186, 31, 250, 50, 203, 123, 159, 57, 118, 150, 22, 149, 205, 159, 61, 217, 146, 188, 249, 196, 245, 183, 216, 34, 208, 244, 248, 234, 238, 179, 167, 41, 121, 76, 30, 84, 19, 244, 2, 237, 166, 65, 26, 68, 65, 220, 252, 248, 58, 251, 226, 105, 87, 161, 244, 197, 213, 25, 13, 151, 121, 231, 145, 5, 217, 197, 124, 194, 97, 170, 116, 22, 107, 30, 58, 167, 150, 179, 231, 15, 239, 162, 233, 15, 114, 214, 187, 166, 208, 173, 198, 127, 64, 253, 62, 221, 60, 188, 153, 202, 141, 82, 91, 201, 190, 67, 33, 250, 189, 152, 34, 195, 38, 18, 200, 195, 111, 113, 35, 128, 176, 64, 100, 162, 79, 249, 74, 35, 52, 93, 189, 243, 8, 181, 196, 235, 133, 148, 120, 99, 179, 210, 1, 55, 89, 238, 242, 88, 103, 178, 215, 7, 56, 81, 159, 216, 28, 117, 199, 189, 64, 55, 152, 40, 100, 18, 182, 249, 30, 170, 89, 37, 82, 147, 87, 93, 1, 115, 1, 181, 165, 105, 84, 21, 3, 60, 234, 106, 108, 136, 76, 212, 132, 43, 168, 171, 12, 74, 67, 32, 49, 39, 126, 247, 80, 16, 225, 198, 110, 170, 5, 179, 153, 16, 96, 95, 11, 64, 16, 179, 14, 243, 98, 252, 102, 98, 128, 116, 137, 3, 11, 203, 74, 45, 249, 156, 71, 248, 252, 228, 91, 229, 128, 64, 78, 91, 124, 19, 186, 56, 116, 147, 171, 133, 117, 207, 134, 192, 200, 55, 232, 47, 176, 133, 85, 213, 32, 70, 183, 189, 191, 24, 106, 86, 62, 210, 162, 43, 150, 104, 125, 64, 163, 20, 241, 73, 68, 76, 0, 246, 250, 229, 151, 159, 211, 79, 15, 87, 4, 66, 234, 202, 210, 124, 132, 43, 63, 206, 232, 167, 25, 125, 207, 81, 222, 131, 213, 164, 44, 37, 198, 62, 122, 202, 92, 83, 43, 211, 244, 13, 7, 245, 108, 27, 24, 205, 1, 230, 66, 145, 26, 249, 159, 93, 32, 104, 61, 93, 228, 138, 105, 160, 44, 193, 161, 37, 26, 4, 218, 215, 109, 31, 179, 135, 55, 99, 140, 234, 90, 181, 83, 199, 50, 254, 28, 67, 13, 125, 163, 33, 71, 65, 147, 142, 204, 84, 106, 93, 0, 84, 142, 171, 7, 118, 77, 1, 195, 225, 40, 149, 169, 60, 147, 39, 187, 18, 11, 27, 167, 184, 174, 201, 65, 96, 5, 87, 171, 211, 204, 188, 72, 39, 172, 81, 205, 102, 197, 50, 176, 180, 84, 107, 235, 50, 240, 196, 207, 173, 214, 197, 252, 144, 91, 253, 132, 66, 164, 205, 107, 135, 25, 5, 17, 80, 78, 163, 121, 251, 61, 212, 136, 58, 31, 30, 239, 47, 158, 128, 11, 196, 35, 95, 177, 167, 240, 205, 169, 227, 25, 33, 182, 254, 93, 30, 111, 57, 112, 11, 230, 119, 70, 21, 23, 0, 168, 13, 195, 67, 242, 128, 234, 93, 213, 202, 61, 79, 155, 27, 23, 236, 162, 39, 179, 197, 40, 208, 247, 214, 89, 79, 186, 23, 127, 114, 32, 241, 137, 172, 69, 95, 76, 90, 139, 170, 170, 227, 61, 190, 79, 242, 226, 55, 118, 231, 98, 95, 5, 52, 152, 94, 67, 109, 26, 83, 163, 218, 245, 90, 85, 93, 44, 187, 96, 164, 144, 201, 35, 138, 77, 225, 167, 91, 95, 97, 6, 72, 250, 182, 112, 224, 88, 254, 242, 204, 92, 197, 107, 183, 113, 109, 101, 150, 171, 163, 181, 187, 89, 182, 202, 165, 135, 111, 79, 10, 108, 255, 193, 184, 147, 92, 255, 201, 19, 23, 105, 28, 59, 112, 14, 219, 79, 147, 197, 115, 59, 147, 95, 87, 6, 192, 224, 24, 49, 233, 160, 146, 198, 241, 117, 165, 48, 38, 125, 195, 56, 250, 139, 39, 25, 183, 156, 155, 115, 211, 200, 50, 169, 204, 184, 105, 150, 10, 207, 29, 140, 28, 116, 217, 154, 54, 82, 215, 180, 202, 210, 166, 171, 170, 148, 83, 13, 214, 202, 167, 226, 2, 17, 17, 167, 157, 5, 236, 193, 130, 139, 161, 12, 164, 17, 188, 237, 13, 154, 19, 234, 208, 176, 115, 30, 52, 130, 121, 6, 3, 131, 54, 220, 121, 164, 60, 49, 218, 219, 13, 199, 88, 98, 192, 131, 218, 248, 100, 92, 195, 209, 116, 174, 96, 102, 160, 201, 32, 52, 227, 15, 147, 120, 221, 15, 162, 231, 53, 244, 59, 119, 215, 135, 241, 249, 236, 112, 172, 158, 13, 126, 194, 243, 33, 164, 210, 48, 78, 239, 220, 155, 45, 78, 237, 29, 65, 149, 178, 150, 244, 228, 20, 240, 181, 12, 124, 205, 116, 4, 3, 10, 216, 241, 126, 215, 110, 92, 231, 206, 204, 99, 37, 144, 249, 221, 113, 133, 206, 207, 160, 38, 201, 80, 75, 247, 95, 211, 155, 190, 238, 68, 28, 57, 193, 72, 128, 241, 15, 61, 21, 6, 227, 30, 147, 240, 93, 6, 98, 111, 143, 42, 46, 187, 163, 155, 27, 185, 196, 96, 249, 135, 131, 154, 250, 74, 170, 12, 93, 160, 31, 168, 239, 239, 1, 15, 183, 63, 180, 49, 91, 202, 213, 199, 141, 252, 70, 131, 46, 161, 156, 53, 184, 91, 166, 134, 19, 100, 133, 115, 175, 6, 94, 229, 62, 217, 155, 168, 221, 95, 88, 17, 169, 90, 206, 30, 233, 155, 233, 58, 73, 250, 219, 93, 143, 16, 190, 1, 76, 0, 118, 54, 140, 211, 136, 126, 176, 76, 19, 1, 51, 240, 222, 86, 225, 200, 133, 145, 49, 180, 172, 172, 45, 24, 225, 151, 11, 181, 187, 147, 128, 32, 81, 129, 207, 40, 54, 185, 195, 110, 12, 200, 214, 97, 8, 241, 114, 31, 144, 206, 43, 74, 70, 180, 243, 245, 116, 184, 46, 12, 199, 36, 250, 99, 174, 219, 192, 184, 73, 179, 60, 21, 230, 97, 47, 128, 245, 120, 31, 49, 26, 215, 104, 134, 161, 140, 207, 59, 88, 142, 10, 146, 159, 249, 26, 160, 129, 44, 37, 127, 231, 71, 46, 39, 183, 211, 1, 62, 29, 144, 153, 74, 88, 135, 230, 50, 48, 121, 127, 130, 64, 55, 157, 214, 205, 20, 241, 226, 240, 176, 8, 11, 86, 232, 237, 19, 214, 239, 57, 68, 45, 151, 14, 13, 1, 29, 251, 134, 222, 194, 249, 243, 22, 158, 72, 203, 221, 25, 155, 209, 125, 142, 90, 1, 115, 216, 236, 184, 11, 32, 166, 184, 14, 98, 116, 60, 180, 60, 251, 146, 175, 202, 251, 60, 139, 128, 235, 223, 59, 3, 14, 227, 212, 34, 192, 243, 227, 93, 211, 61, 49, 233, 189, 167, 29, 207, 11, 176, 44, 109, 59, 148, 203, 72, 195, 233, 63, 247, 155, 93, 127, 53, 117, 189, 80, 65, 13, 3, 184, 192, 41, 93, 234, 134, 47, 114, 214, 161, 27, 96, 90, 46, 0, 53, 207, 153, 131, 205, 41, 163, 2, 73, 112, 211, 100, 141, 242, 244, 71, 116, 228, 15, 26, 196, 134, 182, 72, 191, 198, 91, 48, 197, 142, 119, 162, 145, 51, 208, 121, 60, 71, 119, 228, 59, 202, 13, 125, 64, 133, 234, 146, 217, 225, 111, 20, 89, 70, 71, 193, 92, 229, 147, 96, 242, 12, 231, 217, 250, 97, 52, 27, 86, 206, 101, 59, 165, 228, 221, 216, 82, 14, 242, 118, 226, 44, 190, 181, 239, 78, 219, 72, 199, 238, 127, 68, 240, 241, 199, 135, 0, 98, 30, 127, 64, 240, 148, 252, 31, 8, 31, 245, 84],
        out_len: 4829,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 200, 169, 50, 81, 40, 51, 212, 51, 4, 34, 5, 51, 19, 221, 164, 204, 18, 133, 220, 210, 156, 146, 204, 146, 140, 162, 212, 196, 20, 29, 133, 164, 74, 133, 200, 196, 188, 60, 5, 231, 252, 156, 156, 212, 18, 5, 45, 45, 45, 46, 0, 180, 133, 16, 48],
        out_len: 55,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 97, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 128, 80, 169, 72, 183, 202, 175, 238, 232, 86, 219, 174, 143, 248, 118, 125, 76, 23, 147, 73, 186, 131, 184, 5, 41, 106, 180, 97, 171, 90, 222, 175, 149, 207, 22, 123, 145, 117, 244, 203, 245, 205, 207, 115, 114, 158, 182, 107, 182, 233, 23, 233, 64, 133, 220, 9, 177, 214, 118, 78, 146, 17, 174, 149, 173, 149, 175, 41, 225, 78, 62, 249, 85, 223, 178, 141, 33, 37, 84, 156, 39, 200, 5, 53, 42, 68, 170, 92, 219, 121, 14, 65, 59, 75, 179, 154, 27, 133, 194, 78, 82, 212, 187, 28, 21, 140, 219, 242, 179, 64, 195, 27, 54, 18, 244, 199, 52, 7, 245, 129, 105, 74, 91, 231, 239, 217, 83, 166, 37, 80, 131, 172, 94, 131, 95, 188, 189, 188, 84, 125, 116, 105, 155, 122, 72, 166, 230, 215, 66, 19, 198, 27, 225, 159, 31, 34, 91, 121, 118, 130, 69, 205, 176, 200, 109, 216, 111, 189, 142, 76, 153, 202, 196, 19, 46, 169, 243, 0, 139, 218, 174, 100, 139, 251, 33, 90, 208, 217, 111, 152, 130, 235, 125, 197, 137, 232, 48, 11, 39, 52, 46, 188, 40, 124, 155, 195, 61, 183, 238, 56, 88, 98, 85, 19, 81, 98, 232, 171, 10, 169, 54, 189, 65, 226, 103, 227, 204, 177, 223, 250, 172, 248, 45, 149, 164, 67, 103, 212, 142, 214, 108, 186, 51, 227, 144, 140, 92, 17, 90, 131, 106, 160, 161, 201, 228, 83, 189, 81, 182, 226, 154, 212, 161, 67, 0, 248, 186, 231, 100, 0, 248, 202, 62, 97, 219, 190, 45, 177, 249, 1, 128, 138, 205, 16, 10, 34, 74, 135, 38, 180, 174, 22, 225, 20, 255, 12, 247, 67, 223, 165, 212, 104, 171, 188, 5, 31, 225, 71, 10, 29, 87, 186, 217, 81, 220, 106, 212, 21, 221, 33, 134, 189, 119, 62, 224, 150, 3, 66, 181, 87, 137, 147, 242, 51, 203, 18, 188, 151, 86, 102, 124, 78, 144, 130, 37, 221, 16, 242, 129, 20, 227, 154, 209, 115, 27, 156, 97, 96, 196, 1, 35, 142, 5, 132, 114, 133, 76, 104, 51, 242, 10, 176, 59, 4, 182, 67, 96, 178, 85, 151, 30, 74, 59, 83, 135, 104, 166, 219, 206, 104, 92, 136, 104, 90, 21, 117, 181, 111, 247, 222, 42, 65, 68, 225, 247, 162, 232, 216, 43, 36, 235, 185, 234, 193, 27, 148, 186, 35, 144, 87, 107, 220, 136, 206, 11, 208, 44, 48, 168, 86, 38, 56, 108, 157, 100, 104, 134, 197, 251, 36, 161, 104, 81, 207, 13, 175, 84, 181, 19, 14, 176, 47, 205, 110, 180, 237, 31, 8, 26, 183, 144, 255, 168, 235, 178, 253, 227, 17, 95, 207, 36, 113, 149, 188, 154, 125, 146, 92, 171, 2, 18, 170, 34, 30, 43, 191, 163, 217, 56, 252, 187, 99, 47, 8, 246, 114, 176, 89, 53, 212, 44, 220, 57, 42, 141, 171, 238, 3, 185, 134, 130, 126, 20, 255, 149, 59, 16, 77, 183, 239, 223, 125, 127, 55, 30, 30, 163, 15, 220, 4, 92, 168, 93, 91, 180, 33, 1, 228, 197, 183, 23, 197, 199, 187, 131, 67, 233, 227, 201, 127, 32, 204, 170, 62, 160, 11, 105, 149, 204, 19, 161, 201, 112, 145, 61, 15, 204, 113, 230, 82, 249, 242, 58, 167, 190, 76, 123, 93, 219, 154, 59, 198, 63, 168, 254, 120, 220, 44, 175, 198, 113, 79, 81, 187, 212, 125, 15, 35, 134, 35, 78, 209, 97, 157, 7, 200, 242, 91, 94, 8, 33, 148, 96, 38, 215, 84, 173, 25, 212, 244, 237, 161, 34, 120, 73, 158, 215, 201, 226, 214, 21, 141, 135, 110, 138, 202, 87, 217, 103, 105, 109, 136, 40, 162, 125, 101, 113, 198, 206, 107, 161, 110, 76, 162, 88, 36, 218, 22, 71, 170, 22, 72, 180, 166, 50, 125, 141, 116, 33, 181, 149, 182, 202, 100, 130, 159, 176, 172, 139, 121, 18, 217, 120, 2, 56, 163, 97, 141, 36, 137, 5, 201, 117, 0, 64, 150, 155, 148, 169, 74, 153, 102, 105, 0, 14, 94, 128, 130, 100, 234, 200, 92, 204, 119, 70, 9, 164, 83, 226, 89, 134, 141, 81, 43, 217, 231, 22, 53, 223, 133, 78, 121, 40, 80, 218, 150, 175, 210, 184, 120, 94, 166, 184, 69, 176, 231, 123, 98, 210, 29, 156, 47, 200, 69, 160, 90, 12, 70, 191, 187, 156, 238, 61, 155, 126, 82, 217, 215, 43, 28, 126, 80, 99, 50, 241, 171, 138, 24, 9, 236, 226, 237, 15, 31, 232, 203, 242, 132, 48, 144, 250, 166, 209, 15, 40, 229, 243, 156, 190, 204, 233, 87, 97, 249, 72, 86, 35, 91, 38, 142, 67, 174, 84, 102, 77, 171, 180, 29, 14, 28, 248, 217, 89, 36, 45, 4, 139, 81, 146, 71, 254, 118, 37, 72, 27, 198, 69, 165, 100, 12, 52, 13, 102, 104, 131, 3, 2, 199, 215, 249, 192, 217, 242, 234, 137, 163, 182, 85, 221, 184, 176, 66, 126, 103, 170, 129, 247, 148, 200, 11, 210, 210, 137, 44, 163, 212, 249, 8, 169, 188, 116, 15, 242, 26, 11, 70, 232, 104, 148, 54, 65, 134, 167, 148, 146, 141, 141, 93, 124, 111, 241, 178, 32, 172, 123, 12, 49, 153, 188, 104, 39, 178, 81, 118, 187, 150, 24, 100, 218, 168, 141, 243, 5, 230, 196, 239, 29, 115, 189, 120, 62, 91, 195, 104, 132, 164, 99, 158, 61, 222, 82, 192, 128, 242, 140, 195, 59, 28, 169, 38, 193, 133, 120, 123, 57, 189, 131, 46, 192, 71, 181, 150, 74, 81, 155, 87, 47, 223, 17, 242, 209, 127, 232, 227, 185, 16, 87, 202, 124, 23, 85, 137, 1, 48, 218, 240, 242, 48, 89, 194, 189, 235, 86, 249, 251, 241, 225, 38, 134, 45, 135, 97, 86, 62, 5, 12, 103, 235, 124, 24, 186, 211, 255, 217, 144, 100, 71, 65, 225, 233, 232, 104, 81, 198, 188, 92, 19, 134, 38, 151, 223, 164, 156, 233, 49, 4, 16, 244, 128, 208, 106, 171, 91, 184, 157, 55, 202, 244, 217, 118, 81, 39, 35, 83, 0, 139, 182, 14, 227, 165, 239, 241, 14, 48, 249, 23, 212, 12, 75, 65],
        out_len: 2581,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 97, 116, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 128, 80, 169, 72, 183, 202, 175, 238, 232, 86, 219, 174, 143, 248, 118, 125, 76, 23, 147, 73, 186, 131, 184, 5, 41, 106, 180, 97, 171, 90, 222, 175, 149, 207, 22, 123, 145, 117, 244, 203, 245, 205, 207, 115, 114, 158, 182, 107, 182, 233, 23, 233, 64, 133, 220, 9, 177, 214, 118, 78, 146, 17, 174, 149, 173, 149, 175, 41, 225, 78, 62, 249, 85, 223, 178, 141, 33, 37, 84, 156, 39, 200, 5, 53, 42, 68, 170, 92, 219, 121, 14, 65, 59, 75, 179, 154, 27, 133, 194, 78, 82, 212, 187, 28, 21, 140, 219, 242, 179, 64, 195, 27, 54, 18, 244, 199, 52, 7, 245, 129, 105, 74, 91, 231, 239, 217, 83, 166, 37, 80, 131, 172, 94, 131, 95, 188, 189, 188, 84, 125, 116, 105, 155, 122, 72, 166, 230, 215, 66, 19, 198, 27, 225, 159, 31, 34, 91, 121, 118, 130, 69, 205, 176, 200, 109, 216, 111, 189, 142, 76, 153, 202, 196, 19, 46, 169, 243, 0, 139, 218, 174, 100, 139, 251, 33, 90, 208, 217, 111, 152, 130, 235, 125, 197, 137, 232, 48, 11, 39, 52, 46, 188, 40, 124, 155, 195, 61, 183, 238, 56, 88, 98, 85, 19, 81, 98, 232, 171, 10, 169, 54, 189, 65, 226, 103, 227, 204, 177, 223, 250, 172, 248, 45, 149, 164, 67, 103, 212, 142, 214, 108, 186, 51, 227, 144, 140, 92, 17, 90, 131, 106, 160, 161, 201, 228, 83, 189, 81, 182, 226, 154, 212, 161, 67, 0, 248, 186, 231, 100, 0, 248, 202, 62, 97, 219, 190, 45, 177, 249, 1, 128, 138, 205, 16, 10, 34, 74, 135, 38, 180, 174, 22, 225, 20, 255, 12, 247, 67, 223, 165, 212, 104, 171, 188, 5, 31, 225, 71, 10, 29, 87, 186, 217, 81, 220, 106, 212, 21, 221, 33, 134, 189, 119, 62, 224, 150, 3, 66, 181, 87, 137, 147, 242, 51, 203, 18, 188, 151, 86, 102, 124, 78, 144, 130, 37, 221, 16, 242, 129, 20, 227, 154, 209, 115, 27, 156, 97, 96, 196, 1, 35, 142, 5, 132, 114, 133, 76, 104, 51, 242, 10, 176, 59, 4, 182, 67, 96, 178, 85, 151, 30, 74, 59, 83, 135, 104, 166, 219, 206, 104, 92, 136, 104, 90, 21, 117, 181, 111, 247, 222, 42, 65, 68, 225, 247, 162, 232, 216, 43, 36, 235, 185, 234, 193, 27, 148, 186, 35, 144, 87, 107, 220, 136, 206, 11, 208, 44, 48, 168, 86, 38, 56, 108, 157, 100, 104, 134, 197, 251, 36, 161, 104, 81, 207, 13, 175, 84, 181, 19, 14, 176, 47, 205, 110, 180, 237, 31, 8, 26, 183, 144, 255, 168, 235, 178, 253, 227, 17, 95, 207, 36, 113, 149, 188, 154, 125, 146, 92, 171, 2, 18, 170, 34, 30, 43, 191, 163, 217, 56, 252, 187, 99, 47, 8, 246, 114, 176, 89, 53, 212, 44, 220, 57, 42, 141, 171, 238, 3, 185, 134, 130, 126, 20, 255, 149, 59, 16, 77, 183, 239, 223, 125, 127, 55, 30, 30, 163, 15, 220, 4, 92, 168, 93, 91, 180, 33, 1, 228, 197, 183, 23, 197, 199, 187, 131, 67, 233, 227, 201, 127, 32, 204, 170, 62, 160, 11, 105, 149, 204, 19, 161, 201, 112, 145, 61, 15, 204, 113, 230, 82, 249, 242, 58, 167, 190, 76, 123, 93, 219, 154, 59, 198, 63, 168, 254, 120, 220, 44, 175, 198, 113, 79, 81, 187, 212, 125, 15, 35, 134, 35, 78, 209, 97, 157, 7, 200, 242, 91, 94, 8, 33, 148, 96, 38, 215, 84, 173, 25, 212, 244, 237, 161, 34, 120, 73, 158, 215, 201, 226, 214, 21, 141, 135, 110, 138, 202, 87, 217, 103, 105, 109, 136, 40, 162, 125, 101, 113, 198, 206, 107, 161, 110, 76, 162, 88, 36, 218, 22, 71, 170, 22, 72, 180, 166, 50, 125, 141, 116, 33, 181, 149, 182, 202, 100, 130, 159, 176, 172, 139, 121, 18, 217, 120, 2, 56, 163, 97, 141, 36, 137, 5, 201, 117, 0, 64, 150, 155, 148, 169, 74, 153, 102, 105, 0, 14, 94, 128, 130, 100, 234, 200, 92, 204, 119, 70, 9, 164, 83, 226, 89, 134, 141, 81, 43, 217, 231, 22, 53, 223, 133, 78, 121, 40, 80, 218, 150, 175, 210, 184, 120, 94, 166, 184, 69, 176, 231, 123, 98, 210, 29, 156, 47, 200, 69, 160, 90, 12, 70, 191, 187, 156, 238, 61, 155, 126, 82, 217, 215, 43, 28, 126, 80, 99, 50, 241, 171, 138, 24, 9, 236, 226, 237, 15, 31, 232, 203, 242, 132, 48, 144, 250, 166, 209, 15, 40, 229, 243, 156, 190, 204, 233, 87, 97, 249, 72, 86, 35, 91, 38, 142, 67, 174, 84, 102, 77, 171, 180, 29, 14, 28, 248, 217, 89, 36, 45, 4, 139, 81, 146, 71, 254, 118, 37, 72, 27, 198, 69, 165, 100, 12, 52, 13, 102, 104, 131, 3, 2, 199, 215, 249, 192, 217, 242, 234, 137, 163, 182, 85, 221, 184, 176, 66, 126, 103, 170, 129, 247, 148, 200, 11, 210, 210, 137, 44, 163, 212, 249, 8, 169, 188, 116, 15, 242, 26, 11, 70, 232, 104, 148, 54, 65, 134, 167, 148, 146, 141, 141, 93, 124, 111, 241, 178, 32, 172, 123, 12, 49, 153, 188, 104, 39, 178, 81, 118, 187, 150, 24, 100, 218, 168, 141, 243, 5, 230, 196, 239, 29, 115, 189, 120, 62, 91, 195, 104, 132, 164, 99, 158, 61, 222, 82, 192, 128, 242, 140, 195, 59, 28, 169, 38, 193, 133, 120, 123, 57, 189, 131, 46, 192, 71, 181, 150, 74, 81, 155, 87, 47, 223, 17, 242, 209, 127, 232, 227, 185, 16, 87, 202, 124, 23, 85, 137, 1, 48, 218, 240, 242, 48, 89, 194, 189, 235, 86, 249, 251, 241, 225, 38, 134, 45, 135, 97, 86, 62, 5, 12, 103, 235, 124, 24, 186, 211, 255, 217, 144, 100, 71, 65, 225, 233, 232, 104, 81, 198, 188, 92, 19, 134, 38, 151, 223, 164, 156, 233, 49, 4, 16, 244, 128, 208, 106, 171, 91, 184, 157, 55, 202, 244, 217, 118, 81, 39, 35, 83, 0, 139, 182, 14, 227, 165, 239, 241, 14, 48, 249, 23, 212, 12, 75, 65],
        out_len: 2581,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 97, 116, 0, 45, 72],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 87, 97, 143, 219, 54, 18, 253, 174, 95, 49, 192, 2, 39, 239, 214, 218, 100, 147, 160, 69, 93, 108, 139, 110, 115, 105, 131, 166, 159, 218, 235, 245, 176, 216, 15, 148, 68, 217, 188, 149, 72, 149, 164, 236, 56, 232, 143, 239, 27, 82, 146, 105, 175, 183, 69, 133, 32, 43, 75, 195, 225, 204, 227, 155, 55, 163, 171, 171, 43, 106, 63, 189, 161, 237, 205, 245, 13, 254, 209, 231, 111, 138, 82, 121, 234, 134, 214, 43, 191, 177, 82, 212, 75, 42, 247, 244, 63, 161, 53, 125, 103, 218, 86, 122, 186, 186, 186, 202, 254, 227, 196, 90, 210, 138, 50, 10, 23, 60, 84, 194, 211, 189, 176, 235, 7, 186, 87, 186, 31, 60, 254, 154, 193, 135, 155, 44, 11, 79, 96, 183, 34, 65, 141, 106, 165, 22, 157, 156, 214, 242, 181, 195, 94, 164, 13, 189, 123, 255, 225, 223, 75, 50, 150, 118, 27, 169, 195, 47, 82, 142, 10, 126, 226, 124, 173, 244, 146, 56, 34, 220, 11, 93, 11, 91, 83, 240, 155, 125, 107, 215, 67, 39, 181, 119, 33, 160, 226, 38, 184, 92, 81, 35, 156, 167, 202, 116, 189, 149, 206, 41, 163, 105, 81, 203, 70, 32, 177, 203, 96, 245, 42, 90, 185, 214, 236, 228, 137, 97, 43, 183, 178, 101, 163, 95, 46, 162, 209, 224, 36, 93, 208, 206, 216, 71, 105, 41, 194, 226, 168, 65, 84, 231, 220, 175, 94, 222, 222, 138, 193, 155, 176, 77, 61, 6, 83, 203, 115, 166, 193, 199, 53, 227, 47, 63, 122, 169, 249, 221, 37, 22, 53, 227, 34, 179, 149, 118, 103, 149, 151, 20, 161, 12, 56, 225, 150, 122, 11, 103, 94, 233, 53, 111, 241, 56, 90, 179, 119, 105, 183, 146, 156, 25, 108, 37, 3, 208, 110, 225, 46, 41, 77, 188, 40, 108, 23, 205, 173, 236, 204, 177, 49, 219, 138, 198, 35, 69, 55, 84, 21, 66, 109, 134, 22, 129, 191, 72, 35, 199, 126, 155, 23, 197, 15, 33, 37, 229, 250, 86, 236, 105, 35, 219, 254, 69, 107, 16, 12, 223, 17, 142, 6, 217, 128, 67, 89, 246, 109, 189, 21, 186, 146, 53, 137, 195, 9, 193, 193, 175, 19, 38, 163, 131, 95, 165, 13, 190, 245, 208, 149, 216, 252, 224, 128, 138, 237, 104, 10, 32, 74, 131, 67, 232, 76, 205, 196, 41, 126, 31, 159, 187, 161, 15, 161, 209, 78, 88, 13, 60, 220, 87, 228, 122, 89, 169, 102, 79, 126, 167, 144, 151, 55, 7, 27, 105, 173, 177, 14, 143, 12, 60, 84, 19, 75, 12, 167, 31, 81, 102, 227, 137, 90, 17, 241, 37, 129, 10, 154, 84, 67, 136, 7, 84, 244, 27, 137, 51, 215, 206, 180, 18, 62, 252, 232, 195, 167, 4, 66, 186, 12, 38, 184, 233, 229, 26, 110, 247, 48, 236, 70, 195, 80, 86, 125, 120, 201, 199, 25, 78, 136, 22, 170, 235, 91, 133, 27, 38, 77, 39, 188, 170, 166, 227, 158, 74, 197, 49, 41, 236, 68, 138, 94, 90, 129, 96, 173, 172, 6, 224, 6, 166, 238, 9, 224, 213, 10, 15, 188, 177, 236, 104, 225, 36, 160, 22, 173, 51, 216, 58, 208, 176, 29, 23, 79, 65, 130, 209, 204, 158, 15, 114, 45, 170, 61, 99, 128, 125, 105, 241, 65, 233, 225, 35, 129, 227, 26, 244, 79, 78, 157, 183, 255, 116, 132, 215, 9, 37, 222, 134, 90, 141, 117, 18, 170, 86, 56, 4, 84, 121, 188, 22, 118, 79, 139, 212, 252, 95, 199, 181, 192, 190, 239, 198, 50, 171, 198, 156, 25, 59, 67, 101, 107, 170, 71, 71, 166, 33, 167, 62, 113, 253, 149, 123, 0, 77, 247, 175, 95, 125, 246, 144, 138, 71, 114, 161, 154, 224, 23, 108, 87, 26, 199, 16, 28, 196, 197, 247, 111, 138, 47, 30, 14, 21, 74, 95, 92, 62, 227, 97, 81, 13, 14, 167, 16, 86, 177, 158, 48, 76, 173, 44, 98, 205, 195, 103, 26, 57, 103, 126, 247, 62, 134, 126, 23, 246, 122, 175, 107, 217, 75, 252, 7, 214, 31, 203, 205, 221, 219, 212, 110, 182, 218, 135, 211, 183, 40, 68, 119, 132, 41, 78, 88, 69, 1, 185, 251, 45, 46, 4, 17, 74, 32, 19, 115, 170, 54, 18, 208, 12, 221, 33, 35, 212, 18, 191, 175, 67, 137, 107, 83, 52, 22, 188, 41, 42, 91, 197, 58, 11, 107, 157, 71, 18, 221, 153, 197, 209, 119, 92, 11, 118, 67, 137, 124, 17, 96, 91, 29, 177, 154, 93, 226, 104, 170, 118, 168, 17, 46, 168, 182, 86, 90, 180, 17, 224, 217, 151, 54, 62, 42, 145, 246, 151, 112, 215, 42, 148, 70, 160, 196, 138, 248, 222, 193, 65, 164, 27, 167, 41, 74, 86, 179, 32, 128, 99, 45, 128, 65, 172, 58, 172, 139, 241, 73, 18, 64, 232, 18, 39, 17, 54, 173, 88, 243, 62, 247, 200, 249, 193, 245, 194, 130, 129, 124, 108, 241, 46, 200, 197, 105, 154, 92, 45, 236, 123, 57, 1, 19, 158, 160, 191, 32, 22, 118, 213, 65, 24, 237, 254, 246, 98, 170, 217, 240, 147, 202, 161, 94, 163, 249, 129, 141, 161, 136, 207, 50, 34, 33, 216, 155, 151, 95, 126, 78, 63, 221, 93, 18, 4, 105, 104, 26, 245, 17, 169, 252, 184, 164, 159, 150, 244, 61, 163, 124, 68, 171, 164, 44, 3, 198, 46, 102, 202, 90, 211, 9, 165, 199, 134, 131, 122, 54, 26, 65, 51, 192, 92, 40, 161, 70, 254, 111, 74, 128, 54, 202, 69, 37, 88, 6, 154, 6, 26, 218, 160, 65, 160, 125, 221, 140, 152, 221, 189, 157, 49, 234, 58, 209, 167, 137, 21, 252, 59, 66, 13, 127, 115, 32, 79, 64, 11, 29, 153, 165, 212, 88, 15, 170, 60, 173, 30, 196, 149, 18, 134, 225, 104, 132, 106, 29, 139, 39, 167, 18, 11, 27, 187, 216, 65, 99, 88, 96, 212, 45, 68, 140, 149, 23, 199, 137, 104, 132, 222, 109, 216, 6, 145, 54, 98, 107, 108, 1, 157, 248, 185, 151, 178, 94, 157, 106, 171, 75, 36, 36, 180, 121, 105, 49, 165, 0, 1, 97, 37, 154, 183, 59, 98, 77, 112, 231, 252, 253, 237, 197, 3, 120, 1, 60, 170, 13, 103, 138, 220, 172, 120, 58, 35, 196, 214, 127, 56, 199, 27, 6, 174, 100, 125, 103, 86, 113, 1, 64, 218, 48, 60, 100, 119, 168, 222, 77, 39, 236, 99, 218, 220, 184, 96, 203, 81, 204, 202, 217, 96, 236, 173, 203, 81, 116, 47, 254, 98, 67, 226, 29, 217, 139, 188, 72, 90, 139, 104, 219, 167, 107, 220, 120, 200, 229, 111, 156, 206, 197, 177, 11, 120, 80, 163, 135, 78, 105, 213, 161, 218, 229, 86, 180, 67, 44, 59, 175, 66, 33, 147, 3, 138, 186, 118, 233, 210, 215, 152, 1, 178, 236, 234, 47, 174, 248, 146, 230, 222, 142, 192, 56, 123, 74, 94, 62, 183, 50, 251, 239, 70, 1, 125, 14, 132, 43, 27, 116, 157, 103, 196, 141, 192, 44, 242, 13, 31, 214, 223, 92, 217, 188, 228, 185, 97, 50, 143, 165, 156, 135, 65, 50, 47, 242, 32, 38, 39, 125, 157, 22, 189, 234, 163, 62, 164, 84, 206, 245, 208, 182, 57, 227, 9, 105, 168, 82, 243, 112, 14, 193, 156, 14, 17, 112, 6, 37, 51, 174, 241, 36, 49, 144, 237, 175, 209, 1, 64, 118, 197, 201, 57, 212, 42, 134, 6, 116, 101, 169, 88, 222, 67, 13, 96, 130, 54, 59, 38, 65, 192, 128, 167, 161, 249, 42, 184, 80, 98, 232, 92, 38, 92, 230, 201, 180, 177, 228, 31, 9, 94, 183, 147, 233, 243, 30, 198, 149, 135, 41, 125, 190, 62, 59, 157, 93, 151, 83, 158, 200, 124, 130, 52, 168, 242, 249, 149, 71, 13, 252, 220, 218, 121, 80, 205, 217, 75, 126, 182, 213, 126, 29, 166, 42, 157, 206, 57, 96, 1, 39, 62, 174, 58, 204, 196, 220, 254, 120, 118, 3, 51, 191, 123, 90, 6, 171, 103, 88, 147, 21, 47, 137, 110, 191, 166, 183, 35, 185, 131, 57, 206, 4, 125, 23, 51, 22, 26, 23, 2, 198, 199, 66, 198, 31, 12, 48, 123, 119, 42, 5, 89, 241, 138, 174, 175, 195, 151, 2, 94, 255, 160, 214, 155, 244, 245, 87, 180, 193, 19, 72, 237, 56, 181, 222, 222, 130, 30, 246, 120, 50, 98, 73, 10, 223, 23, 118, 22, 17, 154, 124, 133, 186, 222, 66, 32, 67, 107, 62, 163, 8, 216, 247, 114, 18, 47, 110, 70, 99, 136, 210, 254, 77, 20, 81, 15, 195, 222, 179, 70, 178, 38, 102, 217, 248, 9, 53, 50, 132, 199, 236, 132, 96, 207, 194, 152, 34, 250, 139, 225, 79, 15, 143, 65, 243, 104, 105, 16, 162, 82, 133, 89, 175, 105, 141, 169, 153, 225, 139, 82, 28, 6, 127, 168, 16, 42, 240, 17, 197, 54, 126, 42, 238, 20, 52, 205, 162, 215, 187, 48, 118, 135, 6, 23, 220, 204, 124, 231, 175, 192, 105, 42, 159, 54, 202, 228, 199, 74, 246, 158, 153, 147, 23, 85, 30, 180, 135, 243, 0, 219, 227, 216, 175, 36, 190, 87, 153, 136, 97, 74, 61, 16, 115, 118, 144, 253, 204, 211, 182, 4, 183, 68, 248, 187, 122, 146, 116, 118, 147, 206, 201, 249, 196, 205, 60, 0, 59, 105, 248, 36, 152, 227, 14, 129, 188, 121, 90, 57, 41, 231, 199, 148, 167, 215, 136, 97, 131, 38, 154, 244, 141, 81, 71, 196, 122, 109, 49, 144, 163, 53, 94, 211, 59, 164, 255, 124, 140, 103, 142, 230, 213, 51, 81, 67, 230, 55, 39, 212, 13, 58, 182, 124, 250, 117, 9, 84, 241, 221, 133, 25, 237, 105, 236, 197, 151, 252, 85, 122, 172, 182, 0, 93, 254, 62, 40, 40, 25, 31, 48, 64, 94, 157, 91, 151, 174, 154, 14, 127, 204, 119, 224, 246, 140, 248, 242, 126, 64, 225, 204, 130, 156, 255, 243, 236, 25, 128, 215, 41, 0, 181, 240, 98, 154, 119, 3, 173, 242, 181, 212, 252, 221, 100, 44, 250, 2, 134, 211, 26, 148, 115, 124, 130, 136, 59, 103, 118, 224, 40, 108, 122, 104, 179, 61, 253, 49, 37, 243, 7, 77, 134, 148, 253, 9, 31, 65, 117, 53],
        out_len: 4408,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 52, 99, 97, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 200, 169, 50, 81, 40, 51, 212, 51, 4, 34, 5, 51, 19, 221, 164, 204, 18, 133, 220, 210, 156, 146, 204, 146, 140, 162, 212, 196, 20, 29, 133, 164, 74, 133, 200, 196, 188, 60, 5, 231, 252, 156, 156, 212, 18, 5, 45, 45, 45, 46, 0, 180, 133, 16, 48],
        out_len: 55,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 52, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 122, 43, 24, 183, 202, 175, 238, 232, 86, 219, 174, 143, 248, 118, 125, 76, 23, 147, 73, 186, 131, 176, 5, 41, 106, 180, 97, 171, 90, 222, 47, 149, 207, 22, 91, 145, 117, 244, 203, 245, 205, 207, 115, 114, 158, 182, 107, 182, 233, 23, 233, 64, 133, 220, 9, 177, 214, 118, 78, 146, 16, 174, 149, 173, 149, 175, 41, 225, 78, 62, 249, 85, 223, 178, 141, 33, 229, 83, 156, 39, 200, 5, 53, 42, 68, 170, 92, 219, 121, 14, 65, 59, 75, 179, 154, 27, 133, 186, 78, 82, 212, 187, 28, 21, 140, 219, 242, 179, 64, 195, 27, 54, 18, 244, 199, 52, 7, 245, 129, 105, 74, 91, 231, 239, 217, 83, 102, 37, 80, 131, 172, 94, 131, 95, 188, 189, 188, 84, 125, 116, 105, 155, 122, 72, 166, 230, 215, 66, 19, 198, 27, 161, 142, 31, 34, 91, 121, 118, 130, 69, 205, 176, 200, 109, 216, 111, 189, 142, 76, 153, 202, 196, 19, 46, 169, 243, 0, 139, 218, 174, 100, 139, 251, 33, 90, 208, 217, 111, 152, 130, 235, 125, 197, 137, 232, 48, 11, 39, 52, 46, 188, 40, 124, 155, 195, 61, 183, 238, 56, 88, 98, 85, 19, 81, 98, 232, 171, 10, 169, 54, 189, 65, 226, 103, 227, 204, 177, 223, 250, 172, 248, 45, 149, 164, 67, 103, 212, 142, 214, 108, 186, 51, 227, 144, 140, 92, 17, 90, 131, 106, 32, 161, 201, 228, 83, 189, 81, 182, 226, 154, 212, 161, 67, 0, 248, 186, 231, 100, 0, 248, 202, 62, 97, 219, 190, 45, 177, 249, 1, 128, 138, 205, 16, 10, 34, 74, 135, 38, 180, 174, 22, 225, 20, 255, 12, 247, 67, 223, 165, 212, 104, 171, 188, 5, 31, 225, 71, 10, 29, 87, 186, 217, 81, 220, 106, 212, 21, 221, 33, 134, 189, 119, 62, 224, 150, 3, 66, 181, 87, 137, 147, 242, 51, 203, 18, 188, 151, 86, 102, 124, 78, 144, 130, 37, 221, 16, 242, 129, 20, 227, 154, 209, 115, 27, 156, 97, 96, 196, 1, 35, 142, 5, 132, 114, 133, 76, 104, 51, 242, 10, 176, 59, 4, 182, 67, 96, 114, 85, 151, 30, 74, 59, 83, 135, 104, 166, 219, 206, 104, 92, 136, 104, 90, 21, 117, 181, 111, 247, 222, 42, 65, 68, 225, 247, 162, 232, 216, 43, 36, 235, 185, 234, 193, 27, 148, 186, 35, 144, 87, 107, 220, 136, 206, 11, 208, 44, 48, 168, 86, 38, 56, 108, 157, 100, 104, 134, 197, 251, 36, 161, 104, 81, 207, 13, 175, 84, 181, 19, 14, 176, 47, 205, 110, 180, 237, 31, 8, 26, 183, 144, 255, 168, 235, 178, 253, 227, 17, 95, 207, 36, 113, 149, 188, 154, 125, 146, 92, 171, 2, 18, 170, 34, 30, 43, 191, 163, 217, 56, 252, 187, 99, 47, 8, 246, 114, 176, 89, 53, 212, 44, 220, 57, 42, 141, 171, 238, 3, 185, 134, 130, 126, 20, 255, 149, 59, 16, 77, 183, 239, 223, 125, 127, 55, 30, 30, 163, 15, 220, 4, 92, 168, 93, 91, 180, 33, 1, 228, 197, 183, 23, 197, 199, 187, 131, 67, 233, 227, 201, 127, 32, 204, 170, 62, 160, 11, 105, 149, 204, 19, 161, 201, 112, 145, 61, 15, 204, 113, 230, 82, 249, 242, 58, 167, 190, 76, 123, 93, 219, 154, 59, 198, 63, 168, 254, 120, 220, 44, 175, 198, 113, 79, 81, 187, 212, 125, 15, 35, 134, 35, 78, 209, 97, 157, 7, 200, 242, 91, 94, 8, 33, 148, 96, 38, 215, 84, 173, 25, 212, 244, 237, 161, 34, 120, 73, 158, 215, 201, 226, 214, 21, 141, 135, 110, 138, 202, 87, 217, 103, 105, 109, 136, 40, 162, 125, 101, 113, 198, 206, 107, 161, 110, 76, 162, 88, 36, 218, 22, 71, 170, 22, 72, 180, 166, 50, 125, 141, 116, 33, 181, 149, 182, 202, 100, 130, 159, 176, 172, 139, 121, 18, 217, 120, 2, 56, 163, 97, 141, 36, 137, 5, 201, 117, 0, 64, 150, 155, 148, 169, 74, 153, 102, 105, 0, 14, 94, 128, 130, 100, 234, 200, 92, 204, 119, 70, 9, 164, 83, 226, 89, 134, 141, 81, 43, 217, 231, 22, 53, 223, 133, 78, 121, 40, 80, 218, 150, 175, 210, 184, 120, 94, 166, 184, 69, 176, 231, 123, 98, 210, 29, 156, 47, 200, 69, 160, 90, 12, 70, 191, 187, 156, 238, 61, 155, 126, 82, 217, 215, 43, 156, 125, 80, 99, 50, 241, 171, 138, 24, 9, 236, 226, 237, 15, 31, 232, 203, 242, 132, 48, 144, 250, 166, 209, 15, 40, 229, 243, 156, 190, 204, 233, 87, 97, 249, 72, 86, 35, 91, 38, 142, 67, 174, 84, 102, 77, 171, 180, 29, 14, 28, 248, 217, 89, 36, 45, 4, 139, 81, 146, 71, 254, 118, 37, 72, 27, 198, 69, 165, 100, 12, 52, 13, 102, 104, 131, 3, 2, 199, 215, 249, 192, 217, 242, 234, 137, 163, 182, 85, 221, 184, 176, 66, 126, 103, 170, 129, 247, 148, 200, 11, 210, 210, 137, 44, 163, 212, 249, 8, 169, 188, 116, 15, 242, 26, 11, 70, 232, 104, 148, 54, 65, 134, 167, 148, 146, 141, 141, 93, 124, 111, 43, 12, 176, 90, 220, 234, 89, 38, 47, 218, 137, 108, 148, 221, 174, 37, 6, 153, 54, 106, 227, 124, 129, 57, 241, 123, 199, 92, 47, 158, 207, 214, 48, 26, 33, 233, 152, 103, 143, 151, 20, 48, 160, 60, 227, 240, 14, 71, 170, 73, 112, 33, 222, 94, 78, 239, 160, 11, 240, 81, 173, 165, 82, 212, 230, 213, 203, 119, 132, 124, 244, 31, 250, 120, 46, 196, 149, 50, 223, 69, 85, 98, 0, 140, 54, 188, 60, 76, 150, 112, 239, 186, 85, 254, 126, 124, 184, 137, 97, 203, 97, 152, 149, 79, 1, 195, 217, 58, 31, 134, 238, 244, 127, 54, 36, 217, 81, 80, 120, 58, 58, 90, 148, 49, 47, 215, 132, 161, 201, 229, 55, 41, 103, 122, 12, 1, 4, 61, 32, 180, 218, 234, 22, 110, 231, 141, 50, 125, 182, 93, 212, 201, 200, 20, 192, 162, 173, 195, 120, 233, 123, 188, 3, 76, 254, 5, 127, 13, 74, 236],
        out_len: 2580,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 52, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 125, 86, 93, 111, 227, 54, 16, 124, 247, 175, 88, 192, 64, 225, 164, 214, 229, 114, 23, 220, 161, 46, 242, 112, 110, 250, 17, 92, 238, 169, 237, 225, 138, 32, 15, 148, 180, 178, 217, 80, 164, 74, 82, 118, 156, 95, 223, 89, 82, 142, 229, 36, 173, 17, 196, 178, 180, 28, 238, 206, 206, 44, 117, 122, 122, 74, 230, 241, 130, 54, 231, 111, 206, 241, 71, 31, 46, 138, 82, 71, 106, 123, 19, 117, 92, 123, 86, 245, 156, 202, 29, 253, 165, 172, 165, 159, 156, 49, 28, 233, 244, 244, 116, 242, 103, 80, 43, 166, 5, 77, 40, 125, 122, 43, 24, 183, 202, 175, 238, 232, 86, 219, 174, 143, 248, 118, 125, 76, 23, 147, 73, 186, 131, 176, 5, 41, 106, 180, 97, 171, 90, 222, 47, 149, 207, 22, 91, 145, 117, 244, 203, 245, 205, 207, 115, 114, 158, 182, 107, 182, 233, 23, 233, 64, 133, 220, 9, 177, 214, 118, 78, 146, 16, 174, 149, 173, 149, 175, 41, 225, 78, 62, 249, 85, 223, 178, 141, 33, 229, 83, 156, 39, 200, 5, 53, 42, 68, 170, 92, 219, 121, 14, 65, 59, 75, 179, 154, 27, 133, 186, 78, 82, 212, 187, 28, 21, 140, 219, 242, 179, 64, 195, 27, 54, 18, 244, 199, 52, 7, 245, 129, 105, 74, 91, 231, 239, 217, 83, 102, 37, 80, 131, 172, 94, 131, 95, 188, 189, 188, 84, 125, 116, 105, 155, 122, 72, 166, 230, 215, 66, 19, 198, 27, 161, 142, 31, 34, 91, 121, 118, 130, 69, 205, 176, 200, 109, 216, 111, 189, 142, 76, 153, 202, 196, 19, 46, 169, 243, 0, 139, 218, 174, 100, 139, 251, 33, 90, 208, 217, 111, 152, 130, 235, 125, 197, 137, 232, 48, 11, 39, 52, 46, 188, 40, 124, 155, 195, 61, 183, 238, 56, 88, 98, 85, 19, 81, 98, 232, 171, 10, 169, 54, 189, 65, 226, 103, 227, 204, 177, 223, 250, 172, 248, 45, 149, 164, 67, 103, 212, 142, 214, 108, 186, 51, 227, 144, 140, 92, 17, 90, 131, 106, 32, 161, 201, 228, 83, 189, 81, 182, 226, 154, 212, 161, 67, 0, 248, 186, 231, 100, 0, 248, 202, 62, 97, 219, 190, 45, 177, 249, 1, 128, 138, 205, 16, 10, 34, 74, 135, 38, 180, 174, 22, 225, 20, 255, 12, 247, 67, 223, 165, 212, 104, 171, 188, 5, 31, 225, 71, 10, 29, 87, 186, 217, 81, 220, 106, 212, 21, 221, 33, 134, 189, 119, 62, 224, 150, 3, 66, 181, 87, 137, 147, 242, 51, 203, 18, 188, 151, 86, 102, 124, 78, 144, 130, 37, 221, 16, 242, 129, 20, 227, 154, 209, 115, 27, 156, 97, 96, 196, 1, 35, 142, 5, 132, 114, 133, 76, 104, 51, 242, 10, 176, 59, 4, 182, 67, 96, 114, 85, 151, 30, 74, 59, 83, 135, 104, 166, 219, 206, 104, 92, 136, 104, 90, 21, 117, 181, 111, 247, 222, 42, 65, 68, 225, 247, 162, 232, 216, 43, 36, 235, 185, 234, 193, 27, 148, 186, 35, 144, 87, 107, 220, 136, 206, 11, 208, 44, 48, 168, 86, 38, 56, 108, 157, 100, 104, 134, 197, 251, 36, 161, 104, 81, 207, 13, 175, 84, 181, 19, 14, 176, 47, 205, 110, 180, 237, 31, 8, 26, 183, 144, 255, 168, 235, 178, 253, 227, 17, 95, 207, 36, 113, 149, 188, 154, 125, 146, 92, 171, 2, 18, 170, 34, 30, 43, 191, 163, 217, 56, 252, 187, 99, 47, 8, 246, 114, 176, 89, 53, 212, 44, 220, 57, 42, 141, 171, 238, 3, 185, 134, 130, 126, 20, 255, 149, 59, 16, 77, 183, 239, 223, 125, 127, 55, 30, 30, 163, 15, 220, 4, 92, 168, 93, 91, 180, 33, 1, 228, 197, 183, 23, 197, 199, 187, 131, 67, 233, 227, 201, 127, 32, 204, 170, 62, 160, 11, 105, 149, 204, 19, 161, 201, 112, 145, 61, 15, 204, 113, 230, 82, 249, 242, 58, 167, 190, 76, 123, 93, 219, 154, 59, 198, 63, 168, 254, 120, 220, 44, 175, 198, 113, 79, 81, 187, 212, 125, 15, 35, 134, 35, 78, 209, 97, 157, 7, 200, 242, 91, 94, 8, 33, 148, 96, 38, 215, 84, 173, 25, 212, 244, 237, 161, 34, 120, 73, 158, 215, 201, 226, 214, 21, 141, 135, 110, 138, 202, 87, 217, 103, 105, 109, 136, 40, 162, 125, 101, 113, 198, 206, 107, 161, 110, 76, 162, 88, 36, 218, 22, 71, 170, 22, 72, 180, 166, 50, 125, 141, 116, 33, 181, 149, 182, 202, 100, 130, 159, 176, 172, 139, 121, 18, 217, 120, 2, 56, 163, 97, 141, 36, 137, 5, 201, 117, 0, 64, 150, 155, 148, 169, 74, 153, 102, 105, 0, 14, 94, 128, 130, 100, 234, 200, 92, 204, 119, 70, 9, 164, 83, 226, 89, 134, 141, 81, 43, 217, 231, 22, 53, 223, 133, 78, 121, 40, 80, 218, 150, 175, 210, 184, 120, 94, 166, 184, 69, 176, 231, 123, 98, 210, 29, 156, 47, 200, 69, 160, 90, 12, 70, 191, 187, 156, 238, 61, 155, 126, 82, 217, 215, 43, 156, 125, 80, 99, 50, 241, 171, 138, 24, 9, 236, 226, 237, 15, 31, 232, 203, 242, 132, 48, 144, 250, 166, 209, 15, 40, 229, 243, 156, 190, 204, 233, 87, 97, 249, 72, 86, 35, 91, 38, 142, 67, 174, 84, 102, 77, 171, 180, 29, 14, 28, 248, 217, 89, 36, 45, 4, 139, 81, 146, 71, 254, 118, 37, 72, 27, 198, 69, 165, 100, 12, 52, 13, 102, 104, 131, 3, 2, 199, 215, 249, 192, 217, 242, 234, 137, 163, 182, 85, 221, 184, 176, 66, 126, 103, 170, 129, 247, 148, 200, 11, 210, 210, 137, 44, 163, 212, 249, 8, 169, 188, 116, 15, 242, 26, 11, 70, 232, 104, 148, 54, 65, 134, 167, 148, 146, 141, 141, 93, 124, 111, 43, 12, 176, 90, 220, 234, 89, 38, 47, 218, 137, 108, 148, 221, 174, 37, 6, 153, 54, 106, 227, 124, 129, 57, 241, 123, 199, 92, 47, 158, 207, 214, 48, 26, 33, 233, 152, 103, 143, 151, 20, 48, 160, 60, 227, 240, 14, 71, 170, 73, 112, 33, 222, 94, 78, 239, 160, 11, 240, 81, 173, 165, 82, 212, 230, 213, 203, 119, 132, 124, 244, 31, 250, 120, 46, 196, 149, 50, 223, 69, 85, 98, 0, 140, 54, 188, 60, 76, 150, 112, 239, 186, 85, 254, 126, 124, 184, 137, 97, 203, 97, 152, 149, 79, 1, 195, 217, 58, 31, 134, 238, 244, 127, 54, 36, 217, 81, 80, 120, 58, 58, 90, 148, 49, 47, 215, 132, 161, 201, 229, 55, 41, 103, 122, 12, 1, 4, 61, 32, 180, 218, 234, 22, 110, 231, 141, 50, 125, 182, 93, 212, 201, 200, 20, 192, 162, 173, 195, 120, 233, 123, 188, 3, 76, 254, 5, 127, 13, 74, 236],
        out_len: 2580,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 52, 0, 45, 72],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 149, 87, 97, 143, 219, 54, 18, 253, 174, 95, 49, 192, 2, 39, 239, 214, 218, 100, 147, 160, 69, 93, 108, 139, 110, 115, 105, 131, 166, 159, 218, 235, 245, 176, 216, 15, 148, 68, 217, 188, 149, 72, 149, 164, 236, 56, 232, 143, 239, 27, 82, 146, 105, 175, 183, 69, 133, 32, 43, 75, 195, 225, 204, 227, 155, 55, 163, 171, 171, 43, 106, 63, 189, 161, 237, 205, 245, 13, 254, 209, 231, 111, 138, 82, 121, 234, 134, 214, 43, 191, 177, 82, 212, 75, 42, 247, 244, 63, 161, 53, 125, 103, 218, 86, 122, 186, 186, 186, 202, 254, 227, 196, 90, 210, 138, 50, 10, 215, 160, 217, 199, 189, 176, 235, 7, 186, 87, 186, 31, 60, 254, 154, 193, 135, 155, 44, 11, 79, 96, 182, 34, 65, 141, 106, 165, 22, 157, 156, 150, 242, 181, 195, 86, 164, 13, 189, 123, 255, 225, 223, 75, 50, 150, 118, 27, 169, 195, 47, 82, 142, 10, 126, 226, 124, 173, 244, 146, 56, 32, 220, 11, 93, 11, 91, 83, 240, 155, 125, 107, 215, 67, 39, 181, 119, 33, 158, 226, 38, 184, 92, 81, 35, 156, 167, 202, 116, 189, 149, 206, 41, 163, 105, 81, 203, 70, 32, 175, 203, 96, 245, 42, 90, 185, 214, 236, 228, 137, 97, 43, 183, 178, 101, 163, 95, 46, 162, 209, 224, 36, 93, 208, 206, 216, 71, 105, 41, 162, 226, 168, 65, 84, 231, 220, 175, 94, 222, 222, 138, 193, 155, 176, 77, 61, 6, 83, 203, 115, 166, 193, 199, 53, 67, 39, 63, 122, 169, 249, 221, 37, 22, 53, 227, 34, 179, 149, 118, 103, 149, 151, 20, 161, 12, 56, 225, 150, 122, 11, 103, 94, 233, 53, 111, 241, 56, 90, 179, 119, 105, 183, 146, 156, 25, 108, 37, 3, 208, 110, 225, 46, 41, 77, 188, 40, 108, 23, 205, 173, 236, 204, 177, 49, 219, 138, 198, 35, 69, 55, 84, 21, 66, 109, 134, 22, 129, 191, 72, 35, 199, 126, 155, 23, 197, 15, 33, 37, 229, 250, 86, 236, 105, 35, 219, 254, 69, 107, 16, 12, 223, 17, 142, 6, 217, 128, 66, 89, 246, 109, 189, 21, 186, 146, 53, 137, 195, 9, 193, 193, 175, 19, 38, 163, 131, 95, 165, 13, 190, 245, 208, 149, 216, 252, 224, 128, 138, 237, 104, 10, 32, 74, 131, 67, 232, 76, 205, 196, 41, 126, 31, 159, 187, 161, 15, 161, 209, 78, 88, 13, 60, 220, 87, 228, 122, 89, 169, 102, 79, 126, 167, 144, 151, 55, 7, 27, 105, 173, 177, 14, 143, 12, 60, 84, 19, 75, 12, 167, 31, 81, 102, 227, 137, 90, 17, 241, 37, 129, 10, 154, 84, 67, 136, 7, 84, 244, 27, 137, 51, 215, 206, 180, 18, 62, 252, 232, 195, 167, 4, 66, 186, 12, 38, 184, 233, 229, 26, 110, 247, 48, 236, 70, 195, 80, 85, 125, 120, 201, 199, 25, 78, 136, 22, 170, 235, 91, 133, 27, 38, 77, 39, 188, 170, 166, 227, 158, 74, 197, 49, 41, 236, 68, 138, 94, 90, 129, 96, 173, 172, 6, 224, 6, 166, 238, 9, 224, 213, 10, 15, 188, 177, 236, 104, 225, 36, 160, 22, 173, 51, 216, 58, 208, 176, 29, 23, 79, 65, 130, 209, 204, 158, 15, 114, 45, 170, 61, 99, 128, 125, 105, 241, 65, 233, 225, 35, 129, 227, 26, 244, 79, 78, 157, 183, 255, 116, 132, 215, 9, 37, 222, 134, 90, 141, 117, 18, 170, 86, 56, 4, 84, 121, 188, 22, 118, 79, 139, 212, 252, 95, 199, 181, 192, 190, 239, 198, 50, 171, 198, 156, 25, 59, 67, 101, 107, 170, 71, 71, 166, 33, 167, 62, 113, 253, 149, 123, 0, 77, 247, 175, 95, 125, 246, 144, 138, 71, 114, 161, 154, 224, 23, 108, 87, 26, 199, 16, 28, 196, 197, 247, 111, 138, 47, 30, 14, 21, 74, 95, 92, 62, 227, 97, 81, 13, 14, 167, 16, 86, 177, 158, 48, 76, 173, 44, 98, 205, 195, 103, 26, 57, 103, 126, 247, 62, 134, 126, 23, 246, 122, 175, 107, 217, 75, 252, 7, 214, 31, 203, 205, 221, 219, 212, 110, 182, 218, 135, 211, 183, 40, 68, 119, 132, 41, 78, 88, 69, 1, 185, 251, 45, 46, 4, 17, 74, 32, 19, 115, 170, 54, 18, 208, 12, 221, 33, 35, 212, 18, 191, 175, 67, 137, 107, 83, 52, 22, 188, 41, 42, 91, 197, 58, 11, 107, 157, 71, 18, 221, 153, 197, 209, 119, 92, 11, 118, 67, 137, 124, 17, 96, 91, 29, 177, 154, 93, 226, 104, 170, 118, 168, 17, 46, 168, 182, 86, 90, 180, 17, 224, 217, 151, 54, 62, 42, 145, 246, 151, 112, 215, 42, 148, 70, 160, 196, 138, 248, 222, 193, 65, 164, 27, 167, 41, 74, 86, 179, 32, 128, 99, 45, 128, 65, 172, 58, 172, 139, 241, 73, 18, 64, 232, 18, 39, 17, 54, 173, 88, 243, 62, 247, 200, 249, 193, 245, 194, 130, 129, 124, 108, 241, 46, 200, 197, 105, 154, 92, 45, 236, 123, 57, 1, 19, 158, 160, 191, 32, 22, 118, 213, 65, 24, 237, 254, 246, 98, 170, 217, 240, 147, 202, 161, 94, 163, 247, 129, 141, 161, 136, 207, 50, 34, 33, 216, 155, 151, 95, 126, 78, 63, 221, 93, 18, 4, 105, 104, 26, 245, 17, 169, 252, 184, 164, 159, 150, 244, 61, 163, 124, 68, 171, 164, 44, 3, 198, 46, 102, 202, 90, 211, 9, 165, 199, 134, 131, 122, 54, 26, 65, 51, 192, 92, 40, 161, 70, 254, 111, 74, 128, 54, 202, 69, 37, 88, 6, 154, 6, 26, 218, 160, 65, 160, 125, 221, 140, 152, 221, 189, 157, 49, 234, 58, 209, 167, 137, 21, 252, 59, 66, 13, 127, 115, 32, 79, 64, 11, 29, 153, 165, 212, 88, 15, 170, 60, 173, 30, 196, 149, 18, 134, 225, 104, 132, 106, 29, 139, 39, 167, 18, 11, 27, 187, 216, 65, 87, 16, 176, 154, 171, 213, 74, 86, 94, 28, 39, 162, 17, 122, 183, 97, 27, 68, 218, 136, 173, 177, 5, 116, 226, 231, 94, 202, 122, 117, 170, 173, 46, 145, 144, 208, 230, 165, 197, 144, 2, 4, 132, 149, 104, 222, 238, 136, 53, 193, 157, 243, 247, 183, 23, 15, 224, 5, 240, 168, 54, 156, 41, 114, 179, 226, 233, 140, 16, 91, 255, 225, 28, 111, 24, 184, 146, 245, 157, 89, 197, 5, 0, 105, 195, 240, 144, 221, 161, 122, 55, 157, 176, 143, 105, 115, 227, 130, 45, 71, 49, 43, 103, 131, 177, 183, 46, 71, 209, 189, 248, 139, 13, 137, 119, 100, 47, 242, 34, 105, 45, 162, 109, 159, 174, 113, 227, 33, 151, 191, 113, 58, 23, 199, 46, 224, 65, 141, 30, 58, 165, 85, 135, 106, 151, 91, 209, 14, 177, 236, 188, 10, 133, 76, 14, 40, 234, 218, 165, 75, 95, 99, 6, 200, 178, 171, 191, 184, 226, 75, 154, 123, 59, 2, 227, 236, 41, 121, 249, 220, 202, 236, 191, 27, 5, 244, 57, 16, 174, 108, 208, 117, 158, 17, 55, 2, 179, 200, 55, 124, 88, 127, 115, 101, 243, 146, 231, 134, 201, 60, 150, 114, 30, 6, 201, 188, 200, 131, 152, 156, 244, 117, 90, 244, 170, 143, 250, 144, 82, 57, 215, 67, 219, 230, 140, 39, 164, 161, 74, 205, 195, 57, 4, 115, 58, 68, 192, 25, 148, 204, 184, 198, 147, 196, 64, 182, 191, 70, 7, 0, 217, 21, 39, 231, 80, 171, 24, 26, 208, 149, 165, 98, 121, 15, 53, 128, 1, 218, 236, 152, 4, 1, 3, 158, 134, 230, 171, 224, 66, 137, 161, 115, 153, 112, 153, 39, 211, 198, 146, 127, 36, 120, 221, 78, 166, 207, 123, 24, 87, 30, 134, 244, 249, 250, 236, 116, 118, 93, 78, 121, 34, 243, 9, 210, 160, 202, 231, 87, 30, 53, 240, 115, 107, 231, 65, 53, 103, 47, 249, 217, 86, 251, 117, 152, 170, 116, 58, 231, 128, 5, 156, 248, 184, 234, 48, 19, 115, 251, 227, 217, 13, 204, 252, 238, 105, 25, 172, 158, 97, 77, 86, 188, 36, 186, 253, 154, 222, 142, 228, 14, 230, 56, 19, 244, 93, 204, 88, 104, 92, 8, 24, 31, 11, 25, 127, 48, 192, 236, 221, 169, 20, 100, 197, 43, 186, 190, 14, 95, 10, 120, 253, 131, 90, 111, 210, 215, 95, 209, 6, 79, 32, 181, 227, 212, 122, 123, 11, 122, 216, 227, 201, 136, 37, 41, 124, 95, 216, 89, 68, 104, 242, 21, 234, 122, 11, 129, 12, 173, 249, 140, 34, 96, 223, 203, 73, 188, 184, 25, 141, 33, 74, 251, 55, 81, 68, 61, 12, 123, 207, 26, 201, 154, 152, 101, 227, 39, 212, 200, 16, 30, 179, 19, 130, 61, 11, 99, 138, 232, 47, 134, 63, 61, 60, 6, 205, 163, 165, 65, 136, 74, 21, 102, 189, 166, 53, 166, 102, 134, 47, 74, 113, 24, 252, 161, 66, 168, 192, 71, 20, 91, 252, 82, 220, 41, 72, 154, 69, 171, 119, 97, 234, 14, 253, 45, 120, 153, 233, 206, 31, 129, 211, 80, 62, 237, 147, 201, 143, 149, 236, 61, 19, 39, 47, 170, 60, 72, 15, 167, 1, 178, 199, 169, 95, 73, 124, 173, 50, 15, 195, 144, 122, 224, 229, 236, 32, 251, 153, 135, 109, 9, 106, 137, 240, 119, 245, 36, 231, 236, 38, 29, 147, 243, 137, 154, 121, 192, 117, 146, 240, 73, 47, 199, 29, 2, 119, 243, 180, 112, 82, 202, 199, 140, 167, 183, 8, 97, 131, 22, 154, 116, 141, 81, 69, 196, 122, 109, 49, 142, 163, 49, 94, 211, 59, 100, 255, 124, 136, 103, 14, 230, 213, 51, 65, 67, 228, 55, 39, 196, 13, 42, 182, 124, 250, 109, 9, 80, 241, 213, 133, 9, 237, 73, 232, 197, 151, 252, 73, 122, 44, 181, 128, 92, 254, 62, 40, 200, 24, 159, 46, 32, 94, 157, 89, 150, 46, 26, 15, 126, 76, 118, 224, 206, 140, 224, 242, 126, 64, 205, 204, 90, 156, 255, 243, 212, 57, 251, 215, 105, 246, 181, 240, 98, 26, 117, 3, 165, 242, 181, 212, 252, 201, 100, 44, 90, 2, 230, 210, 26, 116, 115, 124, 122, 136, 58, 103, 102, 224, 28, 108, 122, 96, 179, 61, 253, 49, 166, 242, 7, 77, 118, 148, 253, 9, 130, 30, 114, 226],
        out_len: 4401,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 52, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 200, 169, 50, 81, 40, 51, 212, 51, 4, 34, 5, 51, 19, 221, 164, 204, 18, 133, 220, 210, 156, 146, 204, 146, 140, 162, 212, 196, 20, 29, 133, 164, 74, 133, 200, 196, 188, 60, 5, 231, 252, 156, 156, 212, 18, 5, 45, 45, 45, 46, 0, 180, 133, 16, 48],
        out_len: 55,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 157, 88, 109, 111, 219, 56, 18, 254, 158, 95, 49, 128, 63, 228, 5, 150, 211, 244, 122, 93, 108, 10, 127, 104, 147, 238, 110, 128, 54, 41, 154, 116, 111, 239, 2, 3, 166, 37, 218, 226, 69, 18, 181, 36, 101, 199, 189, 189, 255, 126, 207, 144, 180, 45, 191, 166, 56, 3, 129, 29, 145, 156, 25, 206, 60, 51, 243, 140, 206, 206, 206, 232, 95, 214, 137, 42, 19, 38, 163, 171, 79, 55, 116, 242, 246, 77, 50, 82, 238, 148, 166, 23, 189, 191, 247, 126, 234, 210, 104, 78, 255, 20, 85, 69, 87, 186, 40, 164, 163, 179, 179, 179, 163, 163, 43, 93, 214, 70, 90, 75, 218, 80, 38, 211, 197, 127, 46, 151, 116, 115, 251, 229, 219, 3, 141, 85, 33, 79, 236, 233, 59, 50, 82, 100, 150, 198, 70, 151, 116, 255, 112, 125, 115, 75, 106, 28, 183, 40, 75, 195, 100, 200, 18, 42, 237, 168, 54, 122, 170, 50, 153, 245, 142, 142, 190, 89, 49, 145, 151, 244, 221, 186, 140, 30, 239, 190, 60, 220, 220, 221, 222, 247, 122, 189, 1, 61, 250, 131, 248, 73, 127, 81, 130, 127, 19, 77, 119, 223, 30, 240, 104, 112, 116, 116, 87, 59, 165, 43, 123, 121, 68, 180, 124, 76, 187, 62, 255, 48, 202, 73, 210, 141, 171, 27, 71, 78, 147, 32, 171, 170, 73, 33, 189, 201, 221, 120, 178, 199, 98, 158, 186, 148, 36, 79, 82, 214, 187, 196, 124, 193, 133, 165, 153, 110, 220, 183, 71, 143, 215, 114, 44, 154, 194, 13, 136, 69, 36, 166, 164, 189, 159, 175, 178, 212, 155, 2, 72, 140, 157, 52, 100, 155, 52, 133, 67, 199, 77, 65, 39, 153, 60, 93, 56, 24, 55, 132, 127, 32, 183, 67, 7, 62, 215, 210, 42, 35, 51, 106, 157, 162, 66, 78, 101, 209, 165, 89, 46, 141, 164, 97, 103, 200, 222, 23, 84, 53, 229, 8, 218, 70, 210, 205, 164, 172, 232, 130, 128, 3, 186, 248, 249, 221, 17, 189, 240, 41, 244, 12, 231, 194, 113, 187, 136, 29, 141, 133, 101, 227, 91, 122, 187, 148, 171, 73, 222, 218, 58, 87, 178, 200, 94, 20, 15, 131, 54, 4, 145, 17, 136, 175, 93, 249, 247, 146, 254, 54, 240, 174, 200, 56, 74, 45, 12, 174, 71, 73, 154, 177, 70, 12, 86, 235, 222, 133, 56, 118, 77, 215, 55, 87, 15, 123, 244, 127, 179, 50, 44, 139, 128, 233, 76, 165, 140, 46, 97, 230, 4, 113, 107, 118, 173, 37, 192, 50, 62, 99, 54, 10, 91, 83, 185, 43, 62, 202, 138, 17, 0, 167, 42, 134, 32, 187, 60, 162, 49, 205, 101, 250, 132, 59, 190, 47, 224, 95, 228, 214, 84, 154, 25, 208, 10, 120, 146, 124, 86, 214, 255, 96, 156, 216, 238, 139, 30, 52, 50, 149, 106, 202, 7, 130, 22, 159, 128, 124, 149, 20, 73, 162, 25, 232, 181, 81, 149, 151, 184, 74, 5, 36, 40, 224, 223, 101, 147, 94, 84, 160, 107, 201, 33, 225, 243, 64, 151, 170, 158, 44, 42, 69, 161, 211, 39, 184, 99, 170, 0, 222, 46, 73, 151, 246, 232, 91, 5, 83, 244, 164, 82, 223, 129, 72, 142, 133, 112, 150, 102, 170, 40, 16, 228, 23, 149, 212, 194, 90, 153, 37, 46, 55, 186, 153, 228, 180, 248, 22, 54, 81, 54, 56, 58, 63, 152, 8, 202, 214, 133, 152, 147, 205, 181, 113, 212, 112, 89, 241, 238, 134, 51, 157, 7, 193, 111, 28, 166, 92, 22, 245, 161, 211, 72, 194, 130, 252, 166, 181, 179, 191, 243, 89, 68, 200, 163, 96, 223, 89, 246, 56, 178, 99, 98, 68, 73, 139, 189, 43, 41, 71, 239, 179, 169, 168, 82, 56, 70, 183, 170, 87, 202, 130, 81, 251, 16, 151, 125, 213, 107, 25, 43, 58, 65, 94, 87, 92, 83, 149, 11, 41, 29, 227, 123, 234, 213, 248, 226, 181, 85, 148, 131, 231, 166, 209, 254, 145, 182, 219, 32, 253, 88, 121, 132, 46, 150, 3, 68, 222, 249, 120, 80, 137, 236, 83, 53, 86, 157, 42, 165, 101, 91, 84, 149, 162, 204, 219, 197, 126, 229, 230, 222, 67, 127, 178, 134, 63, 27, 37, 119, 220, 131, 238, 155, 58, 228, 235, 76, 152, 10, 48, 178, 81, 186, 155, 1, 60, 44, 212, 46, 54, 72, 99, 180, 177, 94, 98, 226, 140, 192, 234, 167, 187, 95, 119, 72, 252, 164, 39, 196, 235, 1, 244, 1, 106, 236, 111, 200, 194, 129, 112, 233, 228, 177, 210, 201, 192, 71, 100, 171, 86, 208, 47, 200, 87, 53, 42, 60, 94, 102, 231, 57, 87, 180, 101, 252, 120, 119, 170, 155, 10, 101, 169, 71, 183, 119, 15, 31, 47, 233, 125, 53, 95, 43, 206, 242, 7, 146, 102, 153, 106, 144, 83, 170, 74, 20, 33, 21, 74, 245, 140, 31, 46, 223, 210, 133, 125, 207, 46, 152, 110, 14, 9, 190, 243, 217, 40, 57, 237, 27, 160, 12, 181, 126, 206, 121, 153, 161, 15, 164, 78, 27, 37, 163, 255, 24, 1, 5, 42, 9, 125, 186, 185, 127, 216, 106, 71, 34, 3, 128, 252, 178, 30, 135, 66, 195, 166, 234, 40, 27, 242, 124, 21, 225, 163, 65, 90, 184, 78, 2, 45, 201, 184, 16, 14, 37, 243, 235, 42, 190, 80, 235, 125, 151, 122, 215, 68, 113, 170, 226, 77, 91, 167, 75, 197, 49, 110, 157, 63, 116, 186, 139, 91, 218, 26, 247, 242, 197, 199, 168, 137, 247, 227, 226, 170, 136, 158, 51, 77, 234, 26, 35, 123, 171, 136, 11, 59, 175, 82, 165, 119, 213, 121, 191, 132, 194, 82, 233, 198, 210, 205, 93, 187, 195, 132, 44, 200, 6, 45, 232, 248, 18, 189, 237, 255, 247, 89, 70, 127, 252, 241, 219, 219, 55, 176, 209, 201, 9, 146, 116, 30, 171, 121, 83, 90, 202, 26, 195, 182, 182, 187, 68, 75, 11, 206, 118, 233, 119, 81, 168, 12, 94, 30, 188, 136, 161, 155, 49, 104, 83, 230, 27, 56, 75, 147, 149, 235, 146, 154, 84, 240, 215, 249, 52, 10, 217, 86, 189, 163, 69, 37, 135, 148, 60, 32, 159, 29, 252, 92, 10, 197, 201, 73, 194, 76, 154, 18, 170, 108, 228, 39, 195, 4, 204, 13, 205, 209, 199, 165, 93, 200, 214, 90, 99, 171, 168, 37, 184, 170, 17, 123, 180, 197, 106, 227, 57, 138, 69, 95, 152, 107, 79, 67, 186, 212, 212, 12, 192, 215, 175, 153, 70, 162, 144, 64, 48, 149, 12, 140, 18, 204, 201, 204, 35, 164, 65, 58, 30, 251, 157, 193, 190, 62, 14, 1, 40, 75, 115, 79, 78, 182, 41, 209, 26, 163, 184, 24, 120, 137, 34, 19, 181, 219, 215, 82, 230, 149, 40, 85, 42, 10, 36, 88, 216, 183, 37, 146, 53, 222, 156, 223, 113, 37, 206, 148, 247, 64, 48, 180, 208, 213, 100, 159, 161, 11, 15, 104, 142, 149, 98, 62, 142, 50, 135, 250, 149, 230, 236, 125, 95, 26, 102, 170, 202, 244, 12, 91, 38, 212, 105, 27, 253, 250, 167, 96, 117, 205, 187, 19, 206, 208, 254, 215, 143, 191, 108, 251, 129, 31, 70, 58, 99, 228, 24, 52, 144, 85, 212, 26, 120, 245, 156, 102, 57, 4, 28, 3, 52, 106, 60, 38, 89, 33, 177, 100, 143, 60, 88, 30, 14, 17, 206, 251, 90, 204, 42, 234, 172, 121, 2, 173, 154, 137, 255, 154, 119, 99, 133, 127, 21, 57, 148, 145, 161, 202, 245, 130, 253, 129, 133, 39, 225, 224, 166, 134, 92, 96, 247, 146, 169, 199, 61, 44, 134, 29, 205, 157, 174, 173, 251, 196, 22, 32, 157, 14, 17, 226, 139, 240, 77, 81, 114, 115, 81, 1, 181, 15, 23, 195, 211, 16, 13, 209, 56, 29, 149, 217, 254, 127, 234, 124, 110, 57, 170, 127, 193, 189, 252, 253, 223, 23, 211, 144, 93, 186, 56, 117, 30, 79, 249, 75, 89, 38, 217, 21, 216, 6, 71, 14, 26, 95, 13, 219, 78, 248, 18, 143, 132, 154, 242, 225, 160, 91, 209, 55, 255, 173, 71, 184, 244, 119, 143, 226, 181, 168, 191, 162, 19, 190, 1, 183, 184, 244, 52, 56, 208, 112, 33, 243, 48, 218, 254, 44, 231, 181, 96, 150, 32, 191, 25, 104, 81, 178, 202, 224, 168, 82, 186, 92, 103, 116, 50, 76, 62, 12, 201, 74, 228, 121, 224, 114, 172, 251, 52, 98, 32, 145, 207, 105, 209, 100, 50, 89, 53, 188, 86, 3, 170, 32, 101, 201, 193, 99, 239, 200, 81, 67, 56, 112, 60, 223, 137, 130, 93, 189, 218, 227, 39, 61, 31, 119, 135, 133, 50, 97, 77, 253, 206, 22, 178, 100, 170, 198, 243, 224, 2, 244, 164, 176, 119, 131, 213, 250, 177, 178, 23, 49, 244, 93, 38, 72, 25, 215, 239, 236, 104, 145, 224, 43, 44, 167, 13, 149, 90, 128, 153, 73, 199, 147, 9, 163, 105, 83, 62, 84, 10, 176, 16, 253, 172, 224, 104, 238, 169, 222, 144, 78, 228, 34, 40, 138, 210, 181, 188, 145, 120, 159, 197, 155, 188, 8, 160, 95, 101, 21, 250, 106, 203, 157, 94, 128, 221, 86, 219, 241, 138, 163, 195, 208, 134, 120, 30, 185, 185, 222, 85, 158, 116, 117, 236, 104, 230, 73, 226, 48, 236, 26, 114, 75, 210, 62, 239, 115, 68, 0, 197, 251, 164, 53, 206, 172, 213, 107, 196, 240, 180, 213, 52, 23, 107, 73, 1, 113, 70, 20, 118, 69, 147, 36, 157, 52, 85, 139, 249, 208, 98, 75, 235, 184, 209, 179, 164, 12, 69, 9, 165, 75, 46, 248, 203, 199, 231, 186, 80, 169, 226, 244, 148, 190, 234, 157, 103, 113, 30, 98, 19, 185, 74, 163, 193, 227, 232, 72, 176, 92, 47, 32, 158, 71, 132, 94, 244, 42, 203, 56, 6, 133, 146, 217, 252, 184, 75, 199, 133, 248, 206, 223, 92, 33, 252, 239, 215, 199, 28, 99, 56, 117, 226, 41, 81, 104, 32, 158, 41, 246, 253, 235, 134, 189, 121, 179, 100, 67, 172, 96, 216, 195, 230, 97, 156, 102, 90, 35, 255, 234, 238, 101, 41, 106, 31, 165, 117, 113, 159, 125, 223, 130, 87, 234, 181, 145, 18, 178, 121, 190, 229, 57, 217, 215, 169, 18, 237, 69, 123, 30, 203, 134, 23, 90, 100, 254, 55, 136, 34, 18, 74, 163, 110, 183, 26, 238, 90, 103, 95, 107, 185, 197, 33, 63, 125, 225, 233, 111, 141, 38, 139, 17, 15, 28, 203, 54, 208, 206, 242, 216, 229, 61, 232, 165, 117, 123, 73, 131, 108, 117, 216, 120, 108, 197, 135, 252, 249, 207, 47, 21, 60, 118, 111, 232, 238, 113, 94, 43, 144, 180, 158, 49, 119, 240, 124, 34, 70, 115, 39, 219, 32, 179, 200, 224, 253, 243, 75, 92, 45, 117, 38, 119, 240, 58, 159, 242, 97, 158, 166, 136, 193, 240, 44, 204, 86, 189, 86, 60, 185, 113, 45, 199, 208, 150, 23, 253, 196, 18, 31, 55, 213, 166, 203, 226, 160, 218, 210, 28, 71, 127, 166, 148, 215, 43, 0, 140, 26, 85, 0, 224, 151, 139, 17, 71, 85, 123, 60, 116, 197, 180, 140, 27, 97, 27, 61, 92, 3, 5, 249, 99, 12, 19, 84, 239, 37, 125, 143, 8, 247, 107, 8, 40, 120, 208, 99, 255, 169, 223, 233, 102, 248, 179, 78, 214, 150, 191, 145, 142, 142, 191, 115, 64, 226, 137, 9, 202, 224, 135, 154, 95, 120, 153, 0, 145, 0, 230, 4, 52, 220, 229, 37, 157, 120, 166, 18, 64, 136, 118, 184, 100, 141, 167, 189, 150, 29, 156, 226, 27, 182, 140, 119, 216, 35, 210, 84, 22, 255, 167, 93, 145, 235, 253, 176, 113, 45, 235, 10, 128, 44, 157, 63, 246, 237, 26, 83, 91, 8, 14, 171, 45, 161, 94, 166, 149, 5, 143, 35, 83, 102, 253, 107, 93, 250, 231, 65, 120, 29, 121, 251, 254, 243, 199, 3, 38, 251, 101, 97, 219, 81, 5, 203, 92, 131, 236, 106, 41, 160, 178, 20, 207, 252, 168, 191, 43, 159, 62, 249, 148, 105, 9, 227, 105, 218, 119, 82, 5, 100, 198, 22, 214, 38, 102, 23, 175, 223, 190, 121, 21, 228, 134, 158, 177, 83, 108, 44, 252, 45, 185, 104, 65, 155, 188, 228, 43, 170, 135, 46, 1, 239, 15, 224, 151, 121, 41, 204, 211, 90, 77, 26, 29, 202, 255, 197, 203, 186, 209, 226, 232, 146, 251, 110, 115, 236, 206, 198, 155, 64, 200, 150, 135, 100, 251, 218, 196, 21, 116, 123, 2, 136, 83, 70, 231, 29, 90, 131, 48, 126, 170, 12, 58, 252, 11, 234, 81, 103, 184, 61, 34, 168, 31, 42, 99, 200, 199, 178, 41, 73, 98, 44, 107, 150, 175, 34, 248, 165, 9, 247, 115, 201, 227, 129, 221, 190, 197, 65, 74, 120, 197, 156, 39, 86, 85, 126, 237, 146, 201, 26, 252, 141, 249, 109, 154, 55, 85, 96, 14, 219, 241, 189, 213, 97, 25, 55, 243, 42, 238, 15, 190, 73, 8, 175, 40, 116, 37, 87, 113, 224, 129, 27, 146, 168, 70, 62, 69, 226, 5, 35, 218, 42, 174, 252, 91, 39, 63, 124, 102, 113, 247, 32, 188, 101, 109, 193, 101, 243, 179, 130, 72, 96, 165, 173, 173, 97, 162, 49, 138, 179, 108, 222, 55, 110, 167, 147, 227, 235, 1, 90, 236, 99, 247, 162, 64, 22, 9, 251, 184, 119, 244, 63, 231, 79, 76, 176],
        out_len: 6363,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 136, 42, 46, 73, 204, 75, 73, 44, 74, 81, 112, 246, 241, 84, 208, 48, 51, 209, 77, 202, 44, 209, 84, 40, 51, 212, 51, 213, 51, 215, 81, 72, 170, 84, 136, 76, 204, 203, 83, 112, 206, 207, 201, 73, 45, 81, 208, 210, 210, 226, 2, 0, 166, 157, 15, 32],
        out_len: 54,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 109, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 157, 88, 109, 111, 219, 56, 18, 254, 158, 95, 49, 128, 63, 228, 5, 150, 211, 244, 122, 93, 108, 10, 127, 104, 147, 238, 110, 128, 54, 41, 154, 116, 111, 239, 2, 3, 166, 37, 218, 226, 69, 18, 181, 36, 101, 199, 189, 189, 255, 126, 207, 144, 180, 45, 191, 166, 56, 3, 129, 29, 145, 156, 25, 206, 60, 51, 243, 140, 206, 206, 206, 232, 95, 214, 137, 42, 19, 38, 163, 171, 79, 55, 116, 242, 246, 77, 50, 82, 238, 148, 166, 23, 189, 191, 247, 126, 234, 210, 104, 78, 255, 20, 85, 69, 87, 186, 40, 164, 163, 179, 179, 179, 163, 163, 43, 93, 214, 70, 90, 75, 218, 80, 38, 211, 197, 127, 46, 151, 116, 115, 251, 229, 219, 3, 141, 85, 33, 79, 236, 233, 59, 50, 82, 100, 150, 198, 70, 151, 116, 255, 112, 125, 115, 75, 106, 28, 183, 40, 75, 195, 100, 200, 18, 42, 237, 168, 54, 122, 170, 50, 153, 245, 142, 142, 190, 89, 49, 145, 151, 244, 221, 186, 172, 116, 244, 120, 247, 229, 225, 230, 238, 246, 190, 215, 235, 13, 232, 209, 31, 197, 79, 250, 139, 18, 252, 155, 104, 186, 251, 246, 128, 71, 131, 163, 163, 187, 218, 41, 93, 217, 203, 35, 162, 229, 99, 218, 245, 249, 135, 81, 78, 146, 110, 92, 221, 56, 114, 154, 4, 89, 85, 77, 10, 233, 141, 238, 198, 147, 61, 22, 243, 212, 165, 36, 121, 146, 178, 222, 37, 230, 11, 174, 44, 205, 116, 227, 198, 61, 122, 188, 150, 99, 209, 20, 110, 64, 44, 34, 49, 37, 237, 253, 124, 149, 165, 222, 20, 64, 98, 236, 164, 33, 219, 164, 41, 92, 58, 110, 10, 58, 201, 228, 233, 194, 197, 184, 33, 60, 4, 185, 29, 58, 240, 185, 150, 86, 25, 153, 81, 235, 20, 21, 114, 42, 139, 46, 205, 114, 105, 36, 13, 59, 67, 246, 191, 160, 170, 41, 71, 208, 54, 146, 110, 38, 101, 69, 23, 4, 36, 208, 197, 207, 239, 142, 232, 133, 79, 161, 103, 56, 23, 142, 219, 69, 244, 104, 44, 44, 27, 223, 210, 219, 165, 92, 77, 242, 214, 214, 185, 146, 69, 246, 162, 120, 24, 180, 33, 136, 140, 64, 124, 237, 202, 191, 151, 244, 183, 129, 119, 69, 198, 81, 106, 161, 112, 61, 74, 210, 140, 53, 98, 176, 90, 247, 46, 196, 177, 107, 186, 190, 185, 122, 216, 163, 255, 155, 149, 97, 89, 4, 84, 103, 42, 101, 116, 9, 51, 39, 136, 91, 179, 107, 45, 5, 150, 241, 25, 179, 81, 216, 154, 202, 93, 241, 81, 86, 140, 0, 56, 85, 49, 4, 217, 229, 17, 141, 105, 46, 211, 39, 220, 241, 125, 1, 255, 34, 187, 166, 210, 204, 128, 86, 192, 147, 228, 179, 178, 254, 7, 227, 196, 118, 95, 244, 160, 145, 169, 84, 83, 62, 16, 180, 248, 20, 228, 171, 164, 72, 18, 205, 64, 175, 141, 170, 188, 196, 85, 42, 32, 69, 1, 255, 46, 155, 244, 162, 2, 93, 75, 14, 9, 159, 7, 186, 84, 245, 100, 81, 43, 10, 157, 62, 193, 29, 83, 5, 240, 118, 73, 186, 180, 71, 223, 42, 152, 162, 39, 149, 250, 14, 68, 114, 44, 132, 179, 52, 83, 69, 129, 32, 191, 168, 164, 22, 214, 202, 44, 113, 185, 209, 205, 36, 167, 197, 183, 176, 137, 178, 193, 209, 249, 193, 68, 80, 182, 46, 196, 156, 108, 174, 141, 163, 134, 11, 139, 119, 55, 156, 233, 60, 8, 126, 227, 48, 229, 178, 168, 15, 157, 70, 18, 22, 228, 55, 173, 157, 253, 157, 207, 34, 66, 30, 5, 251, 206, 178, 199, 145, 29, 19, 35, 74, 90, 236, 93, 73, 57, 122, 159, 77, 69, 149, 194, 49, 186, 85, 189, 82, 22, 140, 234, 135, 184, 236, 171, 94, 203, 88, 209, 9, 242, 186, 226, 170, 170, 92, 72, 233, 24, 223, 83, 175, 198, 23, 175, 173, 178, 28, 60, 55, 141, 246, 143, 180, 221, 6, 233, 199, 202, 35, 116, 177, 28, 32, 242, 206, 199, 131, 74, 100, 159, 170, 177, 234, 84, 41, 45, 219, 162, 170, 20, 133, 222, 46, 246, 43, 55, 247, 30, 250, 147, 53, 252, 217, 40, 185, 227, 30, 116, 223, 212, 33, 95, 103, 194, 84, 128, 145, 141, 210, 221, 12, 224, 97, 161, 118, 177, 65, 26, 163, 141, 245, 18, 19, 103, 4, 86, 63, 221, 253, 186, 67, 226, 39, 61, 33, 94, 15, 160, 15, 80, 99, 127, 67, 22, 14, 132, 75, 39, 143, 149, 78, 6, 62, 34, 91, 181, 130, 126, 65, 190, 170, 81, 225, 241, 50, 59, 207, 185, 162, 45, 227, 199, 187, 83, 221, 84, 40, 75, 61, 186, 189, 123, 248, 120, 73, 239, 171, 249, 90, 113, 150, 63, 144, 52, 203, 84, 131, 156, 82, 85, 162, 8, 169, 80, 170, 103, 252, 112, 249, 150, 46, 236, 123, 118, 193, 116, 115, 72, 240, 157, 207, 70, 201, 105, 223, 0, 101, 168, 245, 115, 206, 203, 12, 125, 32, 117, 218, 40, 25, 253, 199, 8, 40, 80, 73, 232, 211, 205, 253, 195, 86, 59, 18, 25, 0, 228, 151, 245, 56, 20, 26, 54, 85, 71, 217, 144, 231, 171, 8, 31, 13, 210, 194, 117, 18, 104, 73, 198, 133, 112, 40, 153, 95, 87, 241, 133, 90, 239, 187, 212, 187, 38, 138, 83, 21, 111, 218, 58, 93, 42, 142, 113, 235, 252, 161, 211, 93, 220, 210, 214, 184, 151, 47, 62, 70, 77, 188, 31, 23, 87, 69, 244, 156, 105, 82, 215, 24, 217, 91, 69, 92, 216, 121, 149, 42, 189, 171, 206, 251, 37, 20, 150, 74, 55, 150, 110, 238, 218, 29, 38, 100, 65, 54, 104, 65, 199, 151, 232, 109, 255, 191, 207, 50, 250, 227, 143, 223, 222, 190, 129, 141, 78, 78, 144, 164, 243, 88, 205, 155, 210, 82, 214, 24, 182, 181, 221, 37, 90, 90, 112, 182, 75, 191, 139, 66, 101, 240, 242, 224, 69, 12, 221, 140, 65, 156, 50, 223, 192, 89, 154, 172, 92, 151, 212, 164, 130, 191, 206, 167, 81, 200, 182, 234, 29, 45, 42, 57, 164, 228, 1, 249, 236, 224, 231, 82, 40, 78, 78, 18, 102, 210, 148, 80, 101, 35, 63, 25, 38, 224, 110, 104, 142, 62, 46, 237, 66, 182, 214, 26, 91, 69, 45, 193, 85, 141, 216, 163, 45, 86, 27, 207, 81, 44, 250, 194, 92, 123, 26, 210, 165, 166, 102, 0, 190, 126, 205, 68, 18, 133, 4, 130, 169, 100, 96, 148, 96, 78, 102, 30, 33, 13, 210, 241, 216, 239, 12, 246, 245, 113, 8, 64, 89, 154, 123, 114, 178, 77, 137, 214, 24, 197, 197, 192, 75, 20, 153, 168, 221, 190, 150, 50, 175, 68, 169, 82, 81, 32, 193, 194, 190, 45, 145, 172, 241, 230, 252, 142, 43, 113, 166, 188, 7, 130, 161, 133, 174, 38, 251, 12, 93, 120, 64, 115, 172, 20, 51, 114, 148, 57, 212, 175, 52, 103, 239, 251, 210, 48, 83, 85, 166, 103, 216, 50, 161, 78, 219, 232, 215, 63, 5, 171, 107, 222, 157, 112, 134, 246, 191, 126, 252, 101, 219, 15, 252, 48, 210, 25, 35, 199, 160, 129, 172, 162, 214, 192, 171, 231, 52, 203, 49, 224, 24, 160, 81, 227, 49, 201, 10, 137, 37, 123, 228, 193, 242, 112, 136, 112, 222, 215, 98, 86, 81, 103, 205, 19, 104, 213, 76, 253, 215, 188, 27, 43, 252, 171, 200, 161, 140, 12, 85, 174, 23, 236, 15, 44, 60, 9, 7, 55, 53, 228, 2, 187, 151, 76, 61, 238, 97, 49, 236, 104, 238, 116, 109, 221, 39, 182, 0, 233, 116, 136, 16, 95, 132, 111, 138, 146, 155, 139, 10, 168, 125, 184, 24, 158, 134, 104, 136, 198, 233, 168, 204, 246, 255, 83, 231, 115, 203, 81, 253, 11, 238, 229, 239, 255, 190, 152, 134, 236, 210, 197, 169, 243, 120, 202, 95, 202, 50, 201, 174, 192, 54, 56, 114, 208, 248, 106, 216, 118, 194, 151, 120, 36, 212, 148, 15, 7, 221, 138, 190, 249, 111, 61, 194, 165, 191, 123, 20, 175, 69, 253, 21, 157, 240, 13, 184, 197, 165, 167, 193, 129, 134, 11, 153, 135, 209, 246, 103, 57, 177, 5, 179, 4, 249, 205, 64, 139, 146, 85, 6, 71, 149, 210, 229, 58, 163, 147, 97, 242, 97, 72, 86, 34, 207, 3, 151, 99, 221, 167, 17, 3, 137, 124, 78, 139, 38, 147, 201, 170, 225, 181, 26, 80, 5, 41, 75, 14, 30, 123, 71, 142, 26, 194, 129, 227, 9, 79, 20, 236, 234, 213, 30, 63, 235, 249, 184, 59, 44, 148, 9, 107, 234, 119, 182, 144, 37, 83, 53, 158, 7, 23, 160, 39, 133, 189, 27, 172, 214, 15, 150, 189, 136, 161, 239, 50, 65, 202, 184, 126, 103, 71, 139, 4, 95, 97, 57, 109, 168, 212, 2, 204, 76, 58, 158, 76, 24, 77, 155, 242, 161, 82, 128, 133, 232, 103, 5, 71, 115, 79, 245, 134, 116, 34, 23, 65, 81, 148, 174, 229, 141, 196, 251, 44, 222, 228, 69, 0, 253, 42, 171, 208, 87, 91, 238, 244, 2, 236, 182, 218, 142, 87, 28, 29, 134, 54, 196, 243, 200, 205, 245, 174, 242, 164, 171, 99, 71, 51, 79, 18, 135, 97, 215, 144, 91, 146, 246, 121, 159, 35, 2, 40, 222, 39, 173, 113, 102, 173, 94, 35, 134, 167, 173, 166, 185, 88, 75, 10, 136, 51, 162, 176, 43, 154, 36, 233, 164, 169, 90, 204, 135, 22, 91, 90, 199, 141, 158, 37, 101, 40, 74, 40, 93, 114, 193, 95, 62, 62, 215, 133, 74, 21, 167, 167, 244, 85, 239, 60, 139, 243, 16, 155, 200, 85, 26, 13, 30, 71, 71, 130, 229, 122, 1, 241, 60, 34, 244, 162, 87, 89, 198, 49, 40, 148, 204, 230, 199, 93, 58, 46, 196, 119, 254, 230, 10, 225, 127, 191, 62, 230, 24, 195, 169, 19, 79, 137, 66, 3, 241, 76, 177, 207, 47, 28, 246, 231, 205, 146, 13, 177, 130, 97, 15, 155, 135, 113, 154, 105, 141, 252, 171, 187, 151, 165, 168, 125, 148, 214, 197, 125, 246, 125, 11, 94, 169, 215, 70, 74, 200, 230, 249, 150, 231, 100, 95, 167, 74, 180, 23, 237, 121, 44, 27, 94, 104, 145, 249, 223, 32, 138, 72, 40, 141, 186, 221, 106, 184, 107, 157, 125, 173, 229, 22, 135, 252, 244, 133, 167, 191, 53, 154, 44, 70, 60, 112, 44, 219, 64, 59, 203, 99, 151, 247, 160, 151, 214, 237, 37, 13, 178, 213, 97, 227, 177, 21, 31, 242, 231, 63, 191, 84, 240, 216, 189, 161, 187, 199, 121, 173, 64, 210, 122, 198, 220, 193, 243, 137, 24, 205, 157, 108, 131, 204, 34, 131, 247, 207, 47, 113, 181, 212, 153, 220, 193, 235, 124, 202, 135, 121, 154, 34, 6, 195, 179, 48, 91, 245, 90, 241, 228, 198, 181, 28, 67, 91, 94, 244, 19, 75, 124, 220, 84, 155, 46, 139, 131, 106, 75, 115, 28, 253, 153, 82, 94, 175, 0, 48, 106, 84, 1, 128, 95, 46, 70, 28, 85, 237, 241, 208, 21, 211, 50, 110, 132, 109, 244, 112, 13, 20, 228, 143, 49, 76, 80, 189, 151, 244, 61, 34, 220, 175, 33, 160, 224, 65, 143, 253, 167, 126, 167, 155, 225, 207, 58, 89, 91, 254, 70, 58, 58, 254, 206, 1, 137, 39, 38, 40, 131, 31, 106, 126, 225, 101, 2, 68, 2, 152, 19, 208, 112, 151, 151, 116, 226, 153, 74, 0, 33, 218, 225, 146, 53, 158, 246, 90, 118, 112, 138, 111, 216, 50, 222, 97, 143, 72, 83, 89, 252, 159, 118, 69, 174, 247, 195, 198, 181, 172, 43, 0, 178, 116, 254, 216, 183, 107, 76, 109, 33, 56, 172, 182, 132, 122, 153, 86, 22, 60, 142, 76, 153, 245, 175, 117, 233, 159, 7, 225, 117, 228, 237, 251, 207, 31, 15, 152, 236, 151, 133, 109, 71, 21, 44, 115, 13, 178, 171, 165, 128, 202, 82, 60, 243, 163, 254, 174, 124, 250, 228, 83, 166, 37, 140, 167, 105, 223, 73, 21, 144, 25, 91, 88, 155, 152, 93, 188, 126, 251, 230, 85, 144, 27, 122, 198, 78, 177, 177, 240, 183, 228, 162, 5, 109, 242, 146, 175, 168, 30, 186, 4, 188, 63, 128, 95, 230, 165, 48, 79, 107, 53, 105, 116, 40, 255, 23, 47, 235, 70, 139, 163, 75, 238, 187, 205, 177, 59, 27, 111, 2, 33, 91, 30, 146, 237, 107, 19, 87, 208, 237, 9, 32, 78, 25, 157, 119, 104, 13, 194, 248, 169, 50, 232, 240, 175, 168, 71, 157, 225, 246, 136, 160, 126, 168, 140, 33, 31, 203, 166, 36, 137, 177, 172, 89, 190, 138, 224, 151, 38, 220, 207, 37, 143, 7, 118, 251, 22, 7, 41, 225, 21, 115, 158, 88, 85, 249, 181, 75, 38, 107, 240, 55, 230, 183, 105, 222, 84, 129, 57, 108, 199, 247, 86, 135, 101, 220, 204, 171, 184, 63, 248, 38, 33, 188, 162, 208, 149, 92, 197, 129, 7, 110, 72, 162, 26, 249, 20, 137, 23, 140, 104, 171, 184, 242, 111, 157, 252, 240, 153, 197, 221, 131, 240, 150, 181, 5, 151, 205, 207, 10, 34, 129, 149, 182, 182, 134, 137, 198, 40, 206, 178, 121, 223, 184, 157, 78, 142, 175, 7, 104, 177, 143, 221, 139, 2, 89, 36, 236, 227, 222, 209, 255, 0, 154, 255, 77, 145],
        out_len: 6365,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 109, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 136, 42, 46, 73, 204, 75, 73, 44, 74, 81, 112, 246, 241, 84, 208, 48, 51, 209, 77, 202, 44, 209, 84, 40, 51, 212, 51, 213, 51, 215, 81, 72, 170, 84, 136, 76, 204, 203, 83, 112, 206, 207, 201, 73, 45, 81, 208, 210, 210, 226, 2, 0, 166, 157, 15, 32],
        out_len: 54,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 122, 115, 116, 100, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 157, 88, 109, 111, 27, 57, 14, 254, 158, 95, 65, 192, 31, 242, 2, 143, 219, 244, 122, 93, 108, 139, 124, 104, 147, 238, 110, 128, 54, 41, 154, 116, 111, 239, 2, 3, 150, 103, 100, 143, 46, 51, 210, 172, 164, 137, 227, 222, 222, 127, 191, 135, 146, 108, 143, 227, 151, 20, 103, 32, 176, 51, 146, 72, 138, 124, 72, 62, 156, 147, 147, 19, 250, 151, 243, 66, 23, 194, 22, 116, 254, 233, 146, 142, 222, 188, 206, 198, 202, 31, 211, 195, 233, 224, 239, 131, 159, 250, 52, 158, 211, 63, 133, 214, 116, 110, 170, 74, 122, 58, 57, 57, 57, 56, 56, 55, 117, 99, 165, 115, 100, 44, 21, 50, 95, 252, 231, 75, 73, 151, 87, 95, 190, 221, 210, 68, 85, 242, 200, 29, 191, 35, 43, 69, 225, 104, 98, 77, 77, 55, 183, 23, 151, 87, 164, 38, 105, 139, 114, 52, 202, 70, 44, 65, 27, 79, 141, 53, 15, 170, 144, 197, 224, 224, 224, 155, 19, 83, 249, 150, 90, 253, 221, 249, 130, 238, 174, 191, 220, 94, 94, 95, 221, 12, 6, 131, 33, 221, 133, 163, 248, 73, 127, 81, 134, 127, 51, 67, 215, 223, 110, 241, 104, 120, 112, 112, 221, 120, 101, 180, 123, 123, 64, 180, 124, 76, 219, 62, 255, 176, 202, 75, 50, 173, 111, 90, 79, 222, 144, 32, 167, 244, 180, 146, 193, 232, 126, 58, 57, 96, 49, 247, 125, 202, 178, 123, 41, 155, 109, 98, 190, 224, 202, 210, 62, 60, 185, 241, 128, 238, 46, 228, 68, 180, 149, 31, 18, 139, 200, 108, 77, 59, 63, 95, 101, 109, 158, 10, 32, 49, 241, 210, 146, 107, 243, 28, 46, 157, 180, 21, 29, 21, 242, 120, 225, 98, 220, 16, 30, 130, 220, 30, 237, 249, 92, 72, 167, 172, 44, 168, 115, 138, 42, 249, 32, 171, 62, 205, 74, 105, 37, 141, 122, 35, 246, 191, 32, 221, 214, 99, 104, 27, 75, 63, 147, 82, 211, 41, 1, 9, 116, 250, 243, 187, 3, 122, 230, 83, 153, 25, 206, 197, 227, 110, 17, 61, 154, 8, 199, 198, 119, 244, 246, 169, 84, 211, 178, 179, 117, 174, 100, 85, 60, 43, 30, 6, 61, 17, 68, 86, 32, 190, 110, 229, 223, 183, 244, 183, 97, 112, 69, 193, 81, 234, 160, 112, 61, 74, 210, 78, 12, 98, 176, 90, 15, 46, 196, 177, 11, 186, 184, 60, 191, 221, 161, 255, 155, 147, 113, 89, 68, 84, 23, 42, 103, 116, 9, 59, 39, 136, 91, 179, 107, 45, 5, 150, 241, 153, 176, 81, 216, 154, 203, 109, 241, 81, 78, 140, 1, 56, 165, 25, 130, 236, 242, 132, 198, 188, 148, 249, 61, 238, 248, 190, 130, 127, 145, 93, 15, 210, 206, 128, 86, 192, 147, 228, 163, 114, 225, 7, 227, 196, 245, 159, 245, 160, 149, 185, 84, 15, 124, 32, 106, 9, 41, 200, 87, 201, 145, 36, 134, 129, 222, 88, 165, 131, 196, 85, 42, 32, 69, 1, 255, 62, 155, 244, 172, 2, 211, 72, 14, 9, 159, 7, 186, 148, 190, 119, 168, 21, 149, 201, 239, 225, 142, 7, 5, 240, 246, 73, 250, 124, 64, 223, 52, 76, 49, 83, 173, 190, 3, 145, 28, 11, 225, 29, 205, 84, 85, 33, 200, 207, 42, 105, 132, 115, 178, 200, 124, 105, 77, 59, 45, 105, 241, 45, 92, 166, 92, 116, 116, 185, 55, 17, 148, 107, 42, 49, 39, 87, 26, 235, 169, 229, 194, 18, 220, 13, 103, 250, 0, 130, 223, 56, 76, 165, 172, 154, 125, 167, 145, 132, 21, 133, 77, 107, 103, 127, 231, 179, 136, 80, 64, 193, 174, 179, 236, 113, 100, 199, 212, 138, 154, 22, 123, 87, 82, 14, 222, 23, 15, 66, 231, 112, 140, 233, 84, 175, 156, 5, 163, 246, 33, 46, 187, 170, 215, 50, 86, 116, 132, 188, 214, 92, 85, 149, 143, 41, 157, 226, 123, 28, 212, 132, 226, 181, 81, 150, 163, 231, 30, 146, 253, 99, 227, 54, 65, 250, 81, 7, 132, 46, 150, 35, 68, 222, 133, 120, 80, 141, 236, 83, 13, 86, 189, 170, 165, 99, 91, 148, 206, 81, 232, 221, 98, 191, 242, 243, 224, 161, 63, 89, 195, 159, 173, 146, 91, 238, 65, 55, 109, 19, 243, 117, 38, 172, 6, 140, 92, 146, 238, 103, 0, 15, 11, 117, 139, 13, 210, 90, 99, 93, 144, 152, 121, 43, 176, 250, 233, 250, 215, 45, 18, 63, 153, 41, 241, 122, 4, 125, 132, 26, 251, 27, 178, 112, 32, 94, 58, 187, 211, 38, 27, 134, 136, 108, 212, 10, 250, 5, 249, 170, 198, 85, 192, 203, 236, 69, 201, 21, 109, 25, 63, 222, 157, 155, 86, 163, 44, 13, 232, 234, 250, 246, 227, 91, 122, 175, 231, 107, 197, 89, 254, 64, 210, 44, 83, 13, 114, 106, 165, 69, 21, 83, 161, 86, 143, 248, 225, 203, 13, 93, 216, 247, 232, 163, 233, 118, 159, 224, 235, 144, 141, 146, 211, 190, 5, 202, 80, 235, 231, 156, 151, 5, 250, 64, 238, 141, 85, 50, 249, 143, 17, 80, 161, 146, 208, 167, 203, 155, 219, 141, 118, 36, 10, 0, 40, 44, 155, 73, 44, 52, 108, 170, 73, 178, 33, 47, 84, 17, 62, 26, 165, 197, 235, 100, 208, 146, 77, 42, 225, 81, 50, 191, 174, 226, 11, 181, 193, 119, 121, 112, 77, 18, 167, 52, 111, 218, 56, 93, 43, 142, 113, 231, 252, 190, 211, 125, 220, 210, 53, 184, 87, 40, 62, 86, 77, 131, 31, 23, 87, 69, 244, 188, 109, 115, 223, 90, 57, 88, 69, 92, 184, 185, 206, 149, 217, 86, 231, 195, 18, 10, 139, 54, 173, 163, 203, 235, 110, 135, 137, 89, 80, 12, 59, 208, 9, 37, 122, 211, 255, 239, 139, 130, 254, 248, 227, 183, 55, 175, 97, 163, 151, 83, 36, 233, 60, 85, 243, 182, 118, 84, 180, 150, 109, 237, 118, 137, 142, 22, 156, 237, 211, 239, 162, 82, 5, 188, 60, 124, 22, 67, 151, 19, 16, 167, 34, 52, 112, 150, 38, 181, 239, 147, 154, 106, 248, 235, 197, 67, 18, 178, 169, 122, 75, 139, 202, 246, 41, 185, 69, 62, 123, 248, 185, 22, 138, 147, 147, 132, 157, 182, 53, 84, 185, 196, 79, 70, 25, 184, 27, 154, 99, 136, 75, 183, 144, 173, 181, 198, 78, 81, 203, 112, 85, 43, 118, 104, 75, 213, 38, 112, 20, 135, 190, 48, 55, 129, 134, 244, 169, 109, 24, 128, 175, 94, 49, 145, 68, 33, 129, 96, 170, 25, 24, 53, 152, 147, 157, 39, 72, 131, 116, 220, 157, 245, 134, 187, 250, 56, 4, 160, 44, 205, 3, 57, 217, 164, 68, 107, 140, 226, 116, 24, 36, 138, 66, 52, 126, 87, 75, 153, 107, 81, 171, 92, 84, 72, 176, 184, 111, 67, 36, 107, 188, 124, 113, 205, 149, 184, 80, 193, 3, 209, 208, 202, 232, 233, 46, 67, 23, 30, 48, 28, 43, 197, 140, 28, 101, 14, 245, 43, 47, 217, 251, 161, 52, 204, 148, 46, 204, 12, 91, 166, 212, 235, 26, 253, 234, 167, 104, 117, 195, 187, 51, 206, 208, 179, 175, 31, 127, 217, 244, 3, 63, 76, 116, 198, 202, 9, 104, 32, 171, 104, 12, 240, 26, 56, 205, 114, 12, 56, 4, 104, 212, 100, 66, 82, 35, 177, 228, 128, 2, 88, 110, 247, 17, 206, 155, 70, 204, 52, 245, 214, 60, 129, 86, 205, 212, 127, 205, 187, 169, 194, 191, 76, 28, 202, 202, 88, 229, 6, 209, 254, 200, 194, 179, 120, 240, 169, 134, 82, 96, 247, 146, 169, 167, 61, 44, 134, 29, 205, 157, 174, 171, 251, 200, 85, 32, 157, 30, 17, 226, 139, 240, 77, 81, 114, 75, 161, 129, 218, 219, 211, 209, 113, 140, 134, 104, 189, 73, 202, 220, 217, 127, 154, 114, 238, 56, 170, 127, 193, 189, 252, 253, 223, 103, 211, 144, 93, 186, 56, 245, 34, 157, 10, 151, 114, 76, 178, 53, 216, 6, 71, 14, 26, 95, 142, 186, 78, 248, 146, 142, 196, 154, 242, 97, 175, 91, 209, 55, 255, 109, 198, 184, 244, 247, 128, 226, 181, 168, 191, 164, 35, 190, 1, 183, 184, 252, 56, 58, 208, 114, 33, 11, 48, 218, 252, 44, 39, 182, 104, 150, 160, 176, 25, 104, 81, 82, 23, 112, 84, 45, 125, 105, 10, 58, 26, 101, 31, 70, 228, 36, 242, 60, 114, 57, 214, 125, 156, 48, 144, 201, 199, 188, 106, 11, 153, 173, 26, 94, 167, 1, 105, 72, 89, 114, 240, 212, 59, 74, 212, 16, 14, 28, 79, 120, 162, 98, 87, 175, 246, 132, 89, 47, 196, 221, 99, 161, 206, 88, 211, 89, 111, 3, 89, 50, 87, 147, 121, 116, 1, 122, 82, 220, 251, 132, 213, 134, 193, 114, 144, 48, 244, 93, 102, 72, 25, 127, 214, 219, 210, 34, 193, 87, 88, 78, 23, 42, 141, 0, 51, 147, 158, 39, 19, 70, 211, 83, 249, 80, 41, 192, 66, 204, 163, 130, 163, 185, 167, 6, 67, 122, 137, 139, 160, 40, 74, 223, 241, 70, 22, 124, 150, 110, 242, 44, 128, 126, 149, 58, 246, 213, 142, 59, 131, 0, 183, 169, 182, 23, 20, 39, 135, 161, 13, 241, 60, 114, 121, 177, 173, 60, 25, 125, 232, 105, 22, 72, 226, 40, 238, 26, 113, 75, 50, 33, 239, 75, 68, 0, 197, 251, 168, 51, 206, 172, 213, 107, 196, 240, 184, 211, 52, 23, 107, 89, 5, 113, 86, 84, 110, 69, 147, 36, 29, 181, 186, 195, 124, 104, 177, 165, 115, 220, 154, 89, 86, 199, 162, 132, 210, 37, 23, 252, 229, 227, 99, 83, 169, 92, 113, 122, 202, 80, 245, 94, 20, 105, 30, 98, 19, 185, 74, 163, 193, 227, 232, 88, 176, 220, 32, 32, 157, 71, 132, 158, 245, 42, 203, 56, 4, 133, 146, 197, 252, 176, 79, 135, 149, 248, 206, 223, 92, 33, 194, 239, 87, 135, 28, 99, 56, 117, 26, 40, 81, 108, 32, 129, 41, 158, 133, 215, 13, 59, 243, 102, 201, 134, 88, 193, 104, 128, 205, 163, 52, 205, 116, 70, 254, 213, 221, 235, 90, 52, 33, 74, 235, 226, 62, 135, 190, 5, 175, 52, 107, 35, 37, 100, 243, 124, 203, 115, 114, 168, 83, 53, 218, 139, 9, 60, 150, 13, 175, 140, 40, 194, 111, 16, 69, 36, 148, 65, 221, 238, 52, 220, 181, 206, 190, 214, 114, 171, 125, 126, 250, 194, 211, 223, 26, 77, 22, 99, 30, 56, 150, 109, 160, 155, 229, 169, 203, 7, 208, 75, 231, 119, 146, 6, 217, 233, 176, 233, 216, 138, 15, 133, 243, 159, 159, 43, 120, 236, 222, 216, 221, 211, 188, 86, 33, 105, 3, 99, 238, 225, 249, 84, 140, 231, 94, 118, 65, 230, 144, 193, 187, 231, 151, 180, 90, 155, 66, 110, 225, 117, 33, 229, 227, 60, 77, 9, 131, 241, 89, 156, 173, 6, 157, 120, 114, 227, 90, 142, 161, 29, 47, 134, 137, 37, 61, 110, 245, 83, 151, 165, 65, 181, 163, 57, 141, 254, 76, 41, 47, 86, 0, 24, 183, 170, 2, 192, 223, 46, 70, 28, 165, 119, 120, 232, 156, 105, 25, 55, 194, 46, 122, 184, 6, 10, 10, 199, 24, 38, 168, 222, 75, 250, 158, 16, 30, 214, 16, 80, 240, 160, 187, 179, 251, 179, 94, 191, 192, 159, 243, 178, 113, 252, 141, 116, 244, 252, 93, 2, 18, 247, 76, 80, 134, 63, 212, 252, 226, 203, 4, 136, 4, 48, 167, 160, 225, 190, 172, 233, 40, 48, 149, 8, 66, 180, 195, 37, 107, 60, 30, 116, 236, 224, 20, 127, 98, 203, 100, 139, 61, 34, 207, 101, 245, 127, 218, 149, 184, 222, 15, 27, 215, 177, 174, 2, 200, 242, 249, 221, 153, 91, 99, 106, 11, 193, 113, 181, 35, 52, 200, 116, 178, 226, 113, 228, 129, 89, 255, 90, 151, 254, 121, 24, 95, 71, 94, 189, 255, 252, 113, 143, 201, 97, 89, 184, 110, 84, 193, 50, 215, 32, 187, 90, 138, 168, 172, 197, 35, 63, 58, 219, 150, 79, 159, 66, 202, 116, 132, 241, 52, 29, 58, 169, 2, 50, 83, 11, 235, 18, 179, 211, 87, 111, 94, 191, 140, 114, 99, 207, 216, 42, 54, 21, 254, 142, 92, 180, 160, 167, 188, 228, 43, 170, 135, 169, 1, 239, 15, 224, 151, 101, 45, 236, 253, 90, 77, 26, 239, 203, 255, 197, 203, 186, 241, 226, 232, 146, 251, 110, 114, 236, 222, 147, 55, 129, 144, 45, 247, 201, 14, 181, 137, 43, 232, 230, 4, 144, 166, 140, 222, 59, 180, 6, 97, 195, 84, 25, 117, 132, 87, 212, 227, 222, 104, 115, 68, 80, 63, 84, 198, 144, 143, 117, 91, 147, 196, 88, 214, 46, 95, 69, 240, 75, 19, 238, 231, 146, 199, 3, 183, 121, 139, 189, 148, 240, 156, 57, 79, 170, 170, 252, 218, 165, 144, 13, 248, 27, 243, 219, 188, 108, 117, 100, 14, 155, 241, 189, 50, 113, 25, 55, 11, 42, 110, 246, 190, 73, 136, 175, 40, 140, 150, 171, 56, 240, 192, 13, 73, 212, 32, 159, 18, 241, 130, 17, 93, 21, 231, 225, 173, 83, 24, 62, 139, 180, 123, 24, 223, 178, 118, 224, 242, 244, 179, 130, 72, 100, 165, 157, 173, 113, 162, 177, 138, 179, 108, 126, 102, 253, 86, 39, 167, 215, 3, 180, 216, 199, 238, 69, 129, 172, 50, 246, 241, 224, 224, 127, 203, 131, 77, 147],
        out_len: 6365,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 122, 115, 116, 100, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 211, 210, 210, 82, 136, 42, 46, 73, 204, 75, 73, 44, 74, 81, 112, 246, 241, 84, 208, 48, 51, 209, 77, 202, 44, 209, 84, 40, 51, 212, 51, 213, 51, 215, 81, 72, 170, 84, 136, 76, 204, 203, 83, 112, 206, 207, 201, 73, 45, 81, 208, 210, 210, 226, 2, 0, 166, 157, 15, 32],
        out_len: 54,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 99, 97, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 157, 88, 109, 111, 219, 56, 18, 254, 158, 95, 49, 128, 63, 228, 5, 150, 219, 244, 122, 93, 108, 11, 127, 104, 147, 238, 174, 129, 54, 41, 154, 116, 111, 239, 2, 3, 166, 37, 218, 226, 69, 18, 181, 36, 101, 199, 189, 189, 255, 126, 207, 144, 180, 45, 191, 166, 56, 3, 129, 29, 145, 156, 25, 206, 60, 51, 243, 140, 46, 46, 46, 232, 95, 214, 137, 42, 19, 38, 163, 171, 79, 3, 58, 123, 243, 58, 25, 43, 119, 78, 179, 203, 222, 223, 123, 63, 117, 105, 188, 160, 127, 138, 170, 162, 43, 93, 20, 210, 209, 197, 197, 197, 201, 201, 149, 46, 107, 35, 173, 37, 109, 40, 147, 233, 242, 63, 151, 75, 26, 220, 124, 249, 118, 79, 19, 85, 200, 51, 123, 254, 142, 140, 20, 153, 165, 137, 209, 37, 221, 221, 95, 15, 110, 72, 77, 226, 22, 101, 105, 148, 140, 88, 66, 165, 29, 213, 70, 207, 84, 38, 179, 222, 201, 201, 55, 43, 166, 242, 45, 125, 183, 46, 75, 133, 163, 135, 219, 47, 247, 131, 219, 155, 187, 94, 175, 55, 164, 7, 127, 22, 63, 233, 47, 74, 240, 111, 162, 233, 246, 219, 61, 30, 13, 79, 78, 110, 107, 167, 116, 101, 223, 158, 16, 173, 30, 211, 190, 207, 63, 140, 114, 146, 116, 227, 234, 198, 145, 211, 36, 200, 170, 106, 90, 72, 111, 117, 55, 158, 236, 177, 152, 199, 46, 37, 201, 163, 148, 245, 62, 49, 95, 112, 103, 105, 102, 91, 87, 238, 209, 195, 181, 156, 136, 166, 112, 67, 98, 17, 137, 41, 233, 224, 231, 171, 44, 245, 182, 0, 18, 19, 39, 13, 217, 38, 77, 225, 211, 73, 83, 208, 89, 38, 207, 151, 62, 198, 13, 225, 34, 200, 237, 208, 145, 207, 181, 180, 202, 200, 140, 90, 167, 168, 144, 51, 89, 116, 105, 158, 75, 35, 105, 212, 25, 113, 0, 4, 85, 77, 57, 134, 182, 177, 116, 115, 41, 43, 186, 36, 64, 129, 46, 127, 126, 119, 66, 207, 124, 10, 61, 199, 185, 112, 220, 46, 195, 71, 19, 97, 217, 248, 150, 222, 46, 229, 106, 154, 183, 182, 46, 148, 44, 178, 103, 197, 195, 160, 45, 65, 100, 4, 226, 107, 215, 254, 125, 75, 127, 27, 122, 87, 100, 28, 165, 22, 12, 55, 163, 36, 205, 68, 35, 6, 235, 117, 239, 66, 28, 187, 166, 235, 193, 213, 253, 1, 253, 223, 172, 12, 203, 34, 192, 58, 83, 41, 163, 75, 152, 5, 65, 220, 134, 93, 27, 57, 176, 138, 207, 132, 141, 194, 214, 84, 238, 139, 143, 178, 98, 12, 192, 169, 138, 33, 200, 46, 143, 104, 76, 115, 153, 62, 226, 142, 239, 11, 248, 23, 233, 53, 147, 102, 14, 180, 2, 158, 36, 159, 148, 245, 63, 24, 39, 182, 251, 172, 7, 141, 76, 165, 154, 241, 129, 160, 197, 231, 32, 95, 37, 69, 146, 104, 6, 122, 109, 84, 229, 37, 174, 83, 1, 57, 10, 248, 119, 217, 164, 103, 21, 232, 90, 114, 72, 248, 60, 208, 165, 170, 71, 139, 98, 81, 232, 244, 17, 238, 152, 41, 128, 183, 75, 210, 165, 61, 250, 86, 193, 20, 61, 173, 212, 119, 32, 146, 99, 33, 156, 165, 185, 42, 10, 4, 249, 89, 37, 181, 176, 86, 102, 137, 203, 141, 110, 166, 57, 45, 191, 133, 77, 148, 13, 142, 206, 143, 38, 130, 178, 117, 33, 22, 100, 115, 109, 28, 53, 92, 89, 188, 187, 225, 76, 231, 65, 240, 27, 135, 41, 151, 69, 125, 236, 52, 146, 176, 32, 191, 105, 227, 236, 239, 124, 22, 17, 242, 40, 56, 116, 150, 61, 142, 236, 152, 26, 81, 210, 114, 239, 90, 202, 201, 251, 108, 38, 170, 20, 142, 209, 173, 234, 149, 178, 96, 148, 63, 196, 229, 80, 245, 90, 197, 138, 206, 144, 215, 21, 151, 85, 229, 66, 74, 199, 248, 158, 123, 53, 190, 120, 237, 212, 229, 224, 185, 89, 180, 127, 172, 237, 46, 72, 63, 86, 30, 161, 203, 229, 0, 145, 119, 62, 30, 84, 34, 251, 84, 141, 85, 167, 74, 105, 217, 22, 85, 165, 168, 244, 118, 185, 95, 185, 133, 247, 208, 159, 172, 225, 207, 70, 201, 61, 247, 160, 187, 166, 14, 249, 58, 23, 166, 2, 140, 108, 148, 238, 230, 0, 15, 11, 181, 203, 13, 210, 24, 109, 172, 151, 152, 56, 35, 176, 250, 233, 246, 215, 61, 18, 63, 233, 41, 241, 122, 0, 125, 128, 26, 251, 27, 178, 112, 32, 92, 58, 121, 168, 116, 50, 244, 17, 217, 169, 21, 244, 11, 242, 85, 141, 11, 143, 151, 249, 139, 156, 43, 218, 42, 126, 188, 59, 213, 77, 133, 178, 212, 163, 155, 219, 251, 143, 111, 233, 125, 181, 216, 40, 206, 242, 7, 146, 102, 149, 106, 144, 83, 170, 74, 20, 33, 21, 74, 245, 132, 31, 46, 223, 209, 133, 125, 79, 46, 152, 110, 142, 9, 190, 245, 217, 40, 57, 237, 27, 160, 12, 181, 126, 193, 121, 153, 161, 15, 164, 78, 27, 37, 163, 255, 24, 1, 5, 42, 9, 125, 26, 220, 221, 239, 180, 35, 145, 1, 64, 126, 89, 79, 66, 161, 97, 83, 117, 148, 13, 121, 190, 138, 240, 209, 32, 45, 92, 39, 129, 150, 100, 82, 160, 89, 95, 15, 190, 174, 227, 11, 181, 222, 119, 169, 119, 77, 20, 167, 42, 222, 180, 115, 186, 84, 28, 227, 214, 249, 99, 167, 187, 184, 165, 173, 113, 47, 95, 124, 140, 154, 122, 63, 46, 175, 138, 232, 57, 211, 164, 174, 49, 178, 183, 142, 184, 176, 139, 42, 85, 122, 95, 157, 247, 75, 40, 44, 149, 110, 44, 13, 110, 219, 29, 38, 100, 65, 54, 108, 65, 199, 151, 232, 93, 255, 191, 207, 50, 250, 227, 143, 223, 222, 188, 134, 141, 78, 78, 145, 164, 139, 88, 205, 155, 210, 82, 214, 24, 182, 181, 221, 37, 90, 90, 112, 182, 75, 191, 139, 66, 101, 240, 242, 240, 89, 12, 13, 38, 96, 78, 153, 111, 224, 44, 77, 86, 174, 75, 106, 90, 193, 95, 47, 102, 81, 200, 174, 234, 61, 45, 42, 57, 166, 228, 30, 249, 236, 224, 231, 82, 40, 78, 78, 18, 102, 218, 148, 80, 101, 35, 63, 25, 37, 32, 111, 104, 142, 62, 46, 237, 66, 182, 209, 26, 91, 69, 45, 193, 85, 141, 56, 160, 45, 86, 27, 207, 81, 44, 250, 194, 66, 123, 26, 210, 165, 166, 102, 0, 190, 122, 197, 76, 18, 133, 4, 130, 169, 100, 96, 148, 96, 78, 102, 17, 33, 13, 210, 241, 208, 239, 12, 15, 245, 113, 8, 64, 89, 90, 120, 114, 178, 75, 137, 54, 24, 197, 229, 208, 75, 20, 153, 168, 221, 161, 150, 178, 168, 68, 169, 82, 81, 32, 193, 194, 190, 29, 145, 172, 113, 240, 226, 150, 43, 113, 166, 188, 7, 130, 161, 133, 174, 166, 135, 12, 93, 122, 64, 115, 172, 20, 83, 114, 148, 57, 212, 175, 52, 103, 239, 251, 210, 48, 87, 85, 166, 231, 216, 50, 165, 78, 219, 232, 87, 63, 5, 171, 107, 222, 157, 112, 134, 246, 191, 126, 252, 101, 215, 15, 252, 48, 210, 25, 35, 39, 160, 129, 172, 162, 214, 192, 171, 231, 52, 171, 57, 224, 20, 160, 81, 147, 9, 201, 10, 137, 37, 123, 228, 193, 114, 127, 140, 112, 222, 213, 98, 94, 81, 103, 195, 19, 104, 213, 204, 253, 55, 188, 27, 43, 252, 203, 200, 161, 140, 12, 85, 174, 23, 236, 15, 44, 60, 9, 7, 183, 53, 228, 2, 187, 87, 76, 61, 238, 97, 49, 236, 104, 238, 116, 109, 221, 103, 182, 0, 233, 116, 136, 16, 95, 132, 111, 138, 146, 155, 139, 10, 168, 189, 191, 28, 157, 135, 104, 136, 198, 233, 168, 204, 246, 255, 83, 231, 11, 203, 81, 253, 11, 238, 229, 239, 255, 62, 155, 134, 236, 210, 229, 169, 23, 241, 148, 191, 148, 101, 146, 93, 129, 109, 112, 228, 160, 241, 229, 168, 237, 132, 47, 241, 72, 168, 41, 31, 142, 186, 21, 125, 243, 223, 122, 140, 75, 127, 247, 40, 222, 136, 250, 75, 58, 227, 27, 112, 139, 75, 207, 131, 3, 13, 23, 50, 15, 163, 221, 207, 106, 100, 11, 102, 9, 242, 155, 129, 22, 37, 171, 12, 142, 42, 165, 203, 117, 70, 103, 163, 228, 195, 136, 172, 68, 158, 7, 46, 199, 186, 207, 35, 6, 18, 249, 148, 22, 77, 38, 147, 117, 195, 107, 53, 160, 10, 82, 86, 28, 60, 246, 142, 28, 53, 132, 3, 199, 35, 158, 40, 216, 213, 235, 61, 126, 216, 243, 113, 119, 88, 40, 19, 214, 212, 239, 236, 32, 75, 166, 106, 178, 8, 46, 64, 79, 10, 123, 183, 88, 173, 159, 44, 123, 17, 67, 223, 101, 130, 148, 113, 253, 206, 158, 22, 9, 190, 194, 114, 218, 80, 169, 5, 152, 153, 116, 60, 153, 48, 154, 182, 229, 67, 165, 0, 11, 209, 79, 10, 142, 230, 158, 234, 13, 233, 68, 46, 130, 162, 40, 93, 203, 27, 137, 247, 89, 188, 201, 179, 0, 250, 85, 86, 161, 175, 182, 220, 233, 5, 216, 93, 181, 29, 175, 56, 58, 12, 109, 136, 231, 145, 193, 245, 190, 242, 164, 171, 83, 71, 115, 79, 18, 71, 97, 215, 136, 91, 146, 246, 121, 159, 35, 2, 40, 222, 103, 173, 113, 102, 163, 94, 35, 134, 231, 173, 166, 185, 92, 75, 10, 136, 51, 162, 176, 107, 154, 36, 233, 172, 169, 90, 204, 135, 150, 91, 90, 199, 141, 158, 39, 101, 40, 74, 40, 93, 114, 201, 95, 62, 62, 213, 133, 74, 21, 167, 167, 244, 85, 239, 69, 22, 231, 33, 54, 145, 171, 52, 26, 60, 142, 142, 5, 203, 245, 2, 226, 121, 68, 232, 89, 175, 178, 140, 83, 80, 40, 153, 45, 78, 187, 116, 90, 136, 239, 252, 205, 21, 194, 255, 126, 117, 202, 49, 134, 83, 167, 158, 18, 133, 6, 226, 153, 98, 159, 223, 56, 28, 206, 155, 21, 27, 98, 5, 163, 30, 54, 143, 226, 52, 211, 26, 249, 215, 119, 47, 75, 81, 251, 40, 109, 138, 251, 236, 251, 22, 188, 82, 111, 140, 148, 144, 205, 243, 45, 207, 201, 190, 78, 149, 104, 47, 218, 243, 88, 54, 188, 208, 34, 243, 191, 65, 20, 145, 80, 26, 117, 187, 213, 112, 55, 58, 251, 70, 203, 45, 142, 249, 233, 11, 79, 127, 27, 52, 89, 140, 121, 224, 88, 181, 129, 118, 150, 199, 46, 239, 65, 47, 173, 59, 72, 26, 100, 171, 195, 198, 99, 107, 62, 228, 207, 127, 126, 174, 224, 177, 123, 67, 119, 143, 243, 90, 129, 164, 245, 140, 185, 131, 231, 83, 49, 94, 56, 217, 6, 153, 69, 6, 31, 158, 95, 226, 106, 169, 51, 185, 135, 215, 249, 148, 15, 243, 52, 69, 12, 134, 103, 97, 182, 234, 181, 226, 201, 141, 107, 53, 134, 182, 188, 232, 39, 150, 248, 184, 169, 182, 93, 22, 7, 213, 189, 140, 242, 122, 29, 255, 113, 163, 10, 224, 251, 237, 114, 194, 81, 213, 1, 7, 93, 49, 43, 227, 62, 216, 6, 15, 151, 64, 65, 254, 24, 163, 4, 197, 123, 197, 222, 35, 192, 253, 26, 226, 9, 26, 244, 208, 127, 236, 119, 186, 25, 254, 172, 147, 181, 229, 111, 100, 163, 227, 239, 28, 136, 120, 100, 126, 50, 252, 161, 222, 23, 222, 37, 64, 36, 112, 57, 5, 11, 119, 121, 73, 103, 158, 168, 4, 12, 162, 27, 174, 72, 227, 121, 175, 101, 7, 103, 248, 150, 45, 147, 61, 246, 136, 52, 149, 197, 255, 105, 87, 164, 122, 63, 108, 92, 203, 186, 2, 24, 75, 23, 15, 125, 187, 65, 212, 150, 130, 195, 106, 75, 168, 151, 105, 101, 193, 211, 200, 140, 73, 255, 70, 147, 254, 121, 24, 222, 70, 222, 188, 255, 252, 241, 136, 201, 126, 89, 216, 118, 84, 65, 50, 55, 16, 187, 94, 10, 160, 44, 197, 19, 63, 234, 239, 75, 167, 79, 62, 99, 90, 194, 120, 152, 246, 141, 84, 1, 152, 177, 131, 181, 121, 217, 229, 171, 55, 175, 95, 6, 185, 161, 101, 236, 21, 27, 235, 126, 75, 46, 58, 208, 54, 45, 249, 138, 226, 161, 75, 192, 251, 3, 232, 101, 94, 10, 243, 184, 81, 146, 198, 199, 210, 127, 249, 174, 110, 188, 60, 186, 162, 190, 187, 20, 187, 179, 245, 34, 16, 178, 229, 49, 217, 190, 52, 113, 1, 221, 29, 0, 226, 144, 209, 121, 135, 206, 32, 140, 31, 42, 131, 14, 255, 138, 122, 220, 25, 237, 78, 8, 234, 135, 170, 24, 242, 177, 108, 74, 146, 152, 202, 154, 213, 155, 8, 126, 103, 194, 237, 92, 242, 116, 96, 119, 111, 113, 148, 17, 94, 49, 229, 137, 69, 149, 223, 186, 100, 178, 6, 125, 99, 122, 155, 230, 77, 21, 136, 195, 110, 124, 111, 116, 88, 198, 205, 188, 138, 187, 163, 47, 18, 194, 27, 10, 93, 201, 117, 28, 120, 222, 134, 36, 170, 145, 79, 145, 119, 193, 136, 182, 138, 43, 255, 210, 201, 207, 158, 89, 220, 61, 12, 47, 89, 91, 112, 217, 254, 172, 33, 18, 72, 105, 107, 107, 24, 104, 140, 226, 44, 91, 244, 141, 219, 235, 228, 248, 118, 128, 150, 251, 216, 189, 40, 144, 69, 194, 62, 238, 157, 252, 15, 0, 234, 77, 123],
        out_len: 6365,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 99, 97, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 51, 212, 51, 213, 51, 231, 2, 0, 3, 232, 1, 4],
        out_len: 6,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 122, 105, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 157, 84, 77, 111, 212, 48, 16, 189, 239, 175, 152, 27, 173, 180, 89, 137, 35, 8, 16, 18, 162, 82, 165, 210, 34, 74, 225, 80, 245, 224, 196, 147, 196, 90, 103, 156, 122, 236, 46, 203, 175, 103, 198, 73, 54, 180, 226, 132, 79, 99, 207, 155, 55, 31, 126, 246, 29, 155, 14, 223, 66, 247, 219, 141, 112, 127, 243, 245, 251, 229, 205, 245, 195, 110, 183, 131, 251, 139, 203, 171, 207, 106, 109, 62, 133, 97, 140, 200, 12, 33, 66, 166, 102, 217, 169, 159, 225, 172, 62, 130, 197, 214, 100, 159, 182, 240, 204, 119, 11, 142, 170, 209, 155, 6, 207, 119, 155, 205, 23, 67, 214, 164, 16, 143, 96, 98, 151, 7, 164, 196, 144, 2, 248, 64, 29, 132, 49, 185, 64, 44, 30, 132, 225, 132, 107, 37, 29, 247, 33, 166, 147, 63, 133, 32, 76, 0, 85, 179, 133, 170, 226, 100, 67, 78, 80, 214, 33, 186, 132, 16, 8, 56, 105, 124, 180, 32, 174, 49, 75, 73, 123, 196, 81, 10, 119, 157, 35, 227, 161, 117, 30, 89, 155, 232, 13, 117, 104, 149, 203, 42, 151, 197, 83, 233, 176, 218, 234, 110, 213, 45, 165, 52, 56, 101, 130, 201, 14, 79, 24, 231, 164, 237, 156, 171, 144, 131, 164, 95, 199, 224, 29, 237, 11, 75, 175, 44, 61, 250, 113, 38, 129, 206, 61, 33, 164, 222, 49, 232, 169, 66, 246, 10, 41, 213, 206, 171, 216, 103, 54, 208, 171, 36, 53, 121, 76, 120, 46, 19, 93, 18, 21, 90, 175, 49, 222, 113, 90, 98, 138, 189, 164, 71, 59, 149, 212, 4, 74, 58, 111, 141, 184, 154, 34, 26, 36, 158, 26, 178, 142, 229, 142, 142, 192, 161, 77, 7, 189, 128, 217, 169, 96, 82, 48, 133, 138, 204, 48, 131, 3, 80, 72, 192, 70, 138, 151, 219, 145, 36, 114, 83, 218, 7, 174, 35, 46, 96, 157, 66, 114, 131, 248, 205, 80, 186, 187, 46, 84, 11, 143, 172, 255, 224, 120, 84, 142, 199, 236, 112, 105, 151, 243, 56, 205, 217, 120, 15, 82, 60, 57, 234, 74, 151, 81, 145, 17, 155, 28, 89, 231, 12, 162, 32, 140, 70, 46, 235, 116, 230, 143, 170, 22, 235, 228, 64, 210, 187, 50, 78, 93, 18, 198, 71, 106, 76, 237, 53, 108, 48, 123, 137, 209, 131, 170, 21, 16, 89, 175, 242, 109, 122, 33, 208, 52, 183, 69, 134, 185, 109, 221, 175, 247, 183, 119, 23, 0, 89, 134, 58, 237, 65, 247, 146, 225, 197, 93, 172, 105, 148, 180, 143, 129, 66, 102, 248, 219, 158, 181, 116, 198, 166, 197, 8, 174, 21, 39, 39, 28, 160, 137, 134, 123, 228, 45, 212, 226, 101, 31, 14, 24, 207, 181, 134, 164, 53, 36, 92, 37, 80, 236, 151, 18, 112, 162, 128, 78, 228, 122, 212, 144, 39, 13, 17, 253, 214, 97, 214, 192, 98, 15, 193, 150, 190, 126, 204, 0, 150, 87, 247, 76, 36, 203, 25, 229, 161, 198, 168, 208, 215, 229, 121, 152, 53, 253, 73, 251, 122, 56, 97, 222, 40, 166, 198, 127, 96, 106, 76, 138, 217, 252, 116, 169, 23, 101, 149, 111, 99, 171, 170, 56, 244, 72, 101, 7, 242, 66, 170, 173, 220, 155, 177, 235, 219, 46, 175, 64, 126, 130, 111, 56, 234, 247, 80, 231, 174, 252, 37, 239, 196, 168, 244, 31, 251, 216, 81, 222, 133, 216, 125, 216, 109, 254, 0, 188, 231, 148, 69],
        out_len: 1246,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 122, 105, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 101, 143, 65, 75, 195, 64, 16, 133, 239, 249, 21, 239, 168, 80, 55, 166, 234, 161, 34, 66, 41, 52, 40, 82, 165, 182, 148, 30, 55, 201, 36, 89, 216, 236, 46, 187, 179, 196, 248, 235, 205, 170, 39, 133, 185, 204, 27, 230, 125, 239, 117, 159, 202, 161, 16, 197, 109, 182, 177, 110, 242, 170, 235, 25, 23, 155, 75, 44, 175, 151, 119, 216, 122, 34, 188, 219, 150, 71, 233, 9, 91, 27, 77, 35, 89, 89, 179, 192, 147, 169, 197, 159, 143, 98, 181, 186, 193, 51, 73, 115, 165, 109, 116, 40, 165, 210, 122, 18, 217, 161, 87, 1, 243, 180, 201, 43, 252, 122, 9, 224, 108, 35, 6, 57, 193, 83, 163, 2, 123, 85, 69, 38, 212, 214, 41, 10, 176, 45, 20, 99, 166, 145, 7, 247, 4, 38, 63, 36, 53, 75, 75, 185, 59, 162, 36, 67, 94, 106, 188, 197, 74, 171, 26, 47, 170, 38, 19, 8, 15, 61, 179, 11, 247, 121, 62, 142, 163, 232, 76, 20, 214, 119, 185, 254, 57, 134, 188, 115, 90, 244, 60, 232, 199, 20, 138, 230, 66, 115, 170, 221, 43, 78, 235, 253, 126, 189, 59, 156, 23, 96, 251, 77, 163, 15, 38, 195, 112, 51, 84, 49, 83, 131, 106, 130, 150, 163, 200, 178, 147, 79, 130, 73, 194, 255, 162, 95, 74, 59, 111, 210],
        out_len: 330,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 117, 110, 122, 105, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 157, 83, 193, 110, 219, 48, 12, 189, 231, 43, 120, 91, 2, 196, 254, 128, 97, 27, 122, 89, 135, 2, 91, 83, 180, 11, 118, 40, 118, 80, 108, 218, 22, 34, 139, 174, 40, 37, 245, 190, 126, 164, 28, 59, 107, 143, 211, 137, 18, 249, 30, 169, 71, 114, 207, 166, 197, 143, 112, 243, 240, 184, 251, 118, 3, 207, 187, 135, 159, 119, 187, 251, 223, 101, 89, 194, 243, 237, 221, 247, 175, 106, 173, 246, 190, 162, 126, 8, 200, 12, 250, 198, 176, 62, 140, 80, 99, 99, 146, 139, 91, 176, 190, 24, 156, 169, 112, 83, 174, 86, 63, 140, 175, 77, 164, 48, 130, 9, 109, 234, 209, 71, 134, 72, 224, 200, 183, 64, 67, 180, 228, 89, 60, 8, 253, 18, 215, 80, 0, 238, 40, 196, 197, 31, 137, 132, 9, 160, 168, 182, 80, 20, 28, 107, 74, 17, 242, 57, 7, 27, 17, 200, 3, 71, 197, 135, 26, 196, 53, 36, 169, 225, 136, 56, 0, 5, 219, 90, 111, 28, 52, 214, 33, 67, 242, 85, 103, 124, 139, 181, 114, 53, 202, 37, 185, 42, 156, 168, 96, 178, 233, 132, 225, 194, 218, 92, 200, 50, 26, 132, 31, 150, 79, 59, 235, 143, 172, 44, 71, 101, 201, 185, 46, 39, 219, 235, 154, 252, 135, 40, 130, 56, 140, 184, 17, 61, 102, 150, 140, 113, 138, 113, 150, 227, 140, 201, 246, 204, 141, 245, 148, 175, 34, 31, 85, 45, 69, 120, 69, 120, 42, 188, 233, 167, 106, 107, 2, 79, 17, 216, 156, 164, 206, 0, 130, 19, 233, 16, 98, 135, 215, 63, 231, 96, 173, 58, 218, 94, 252, 166, 31, 148, 234, 62, 83, 205, 60, 114, 254, 131, 227, 69, 57, 94, 146, 197, 249, 7, 156, 134, 73, 23, 227, 28, 156, 77, 240, 214, 183, 185, 240, 160, 145, 1, 171, 20, 216, 158, 52, 37, 13, 24, 140, 136, 187, 188, 185, 81, 219, 87, 91, 121, 144, 244, 118, 82, 232, 41, 247, 57, 53, 141, 125, 253, 252, 180, 191, 5, 72, 140, 48, 221, 65, 239, 130, 120, 39, 151, 194, 244, 8, 108, 148, 46, 7, 242, 148, 24, 254, 181, 47, 189, 92, 179, 105, 48, 128, 109, 196, 201, 17, 123, 168, 130, 225, 14, 121, 11, 7, 241, 178, 163, 51, 134, 141, 214, 16, 181, 134, 136, 215, 46, 101, 251, 125, 151, 172, 52, 169, 149, 113, 25, 21, 114, 82, 136, 204, 207, 129, 120, 146, 119, 182, 123, 170, 113, 41, 176, 67, 183, 76, 75, 109, 89, 54, 101, 20, 209, 45, 67, 118, 168, 216, 248, 106, 227, 18, 46, 28, 44, 91, 240, 38, 124, 126, 179, 94, 134, 182, 55, 186, 37, 87, 224, 234, 151, 141, 157, 140, 71, 222, 204, 173, 182, 246, 220, 161, 207, 55, 144, 44, 197, 86, 196, 55, 245, 117, 99, 242, 116, 202, 126, 61, 226, 160, 75, 119, 72, 109, 222, 208, 79, 98, 20, 237, 31, 59, 220, 180, 62, 149, 20, 218, 47, 229, 234, 47, 26, 111, 87, 43],
        out_len: 1051,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 117, 110, 122, 105, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 81, 75, 3, 49, 16, 132, 223, 239, 87, 204, 99, 11, 37, 103, 139, 190, 136, 8, 165, 216, 34, 72, 45, 181, 82, 250, 152, 187, 219, 203, 5, 114, 73, 72, 54, 156, 231, 175, 55, 81, 97, 89, 216, 111, 134, 157, 81, 201, 126, 107, 143, 133, 202, 123, 137, 181, 88, 223, 87, 59, 231, 231, 160, 213, 192, 88, 236, 150, 216, 220, 109, 30, 176, 15, 68, 248, 112, 61, 79, 50, 16, 246, 46, 217, 78, 178, 118, 118, 133, 87, 219, 138, 234, 50, 232, 136, 60, 125, 177, 197, 127, 155, 0, 110, 46, 97, 148, 51, 2, 117, 58, 114, 208, 77, 98, 66, 235, 188, 166, 8, 215, 67, 51, 242, 35, 10, 224, 129, 192, 20, 198, 66, 171, 114, 28, 142, 159, 56, 144, 165, 32, 13, 78, 169, 49, 186, 197, 155, 110, 201, 70, 194, 211, 192, 236, 227, 99, 93, 79, 211, 36, 148, 77, 194, 5, 85, 155, 63, 49, 214, 202, 27, 49, 240, 104, 158, 75, 41, 202, 93, 115, 171, 227, 59, 174, 219, 243, 121, 123, 188, 220, 86, 96, 247, 155, 70, 95, 76, 150, 225, 115, 168, 102, 166, 14, 205, 12, 35, 39, 81, 85, 215, 80, 128, 45, 224, 36, 147, 193, 139, 82, 20, 88, 84, 63, 161, 64, 101, 91],
        out_len: 297,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 99, 97, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 93, 82, 203, 110, 219, 64, 12, 188, 235, 43, 230, 216, 0, 150, 62, 160, 105, 11, 95, 154, 34, 64, 81, 7, 73, 141, 30, 130, 30, 54, 18, 37, 17, 88, 237, 42, 36, 101, 199, 253, 250, 238, 74, 149, 106, 100, 79, 195, 199, 140, 70, 36, 143, 234, 58, 250, 136, 253, 195, 227, 225, 219, 30, 207, 135, 135, 159, 247, 135, 31, 191, 171, 170, 194, 243, 221, 253, 247, 175, 25, 21, 199, 80, 199, 97, 20, 82, 69, 206, 41, 44, 66, 205, 133, 198, 73, 131, 56, 217, 56, 89, 85, 20, 64, 217, 238, 80, 150, 109, 148, 154, 176, 188, 25, 223, 66, 200, 53, 88, 53, 168, 65, 227, 204, 129, 78, 20, 208, 74, 28, 224, 96, 36, 3, 7, 231, 179, 136, 207, 34, 158, 213, 254, 105, 96, 198, 87, 236, 150, 61, 165, 56, 24, 5, 211, 204, 120, 205, 140, 215, 137, 105, 165, 232, 52, 46, 118, 157, 247, 56, 59, 9, 28, 186, 185, 83, 114, 167, 80, 61, 137, 242, 41, 155, 140, 35, 137, 51, 194, 150, 243, 23, 196, 128, 134, 83, 194, 162, 48, 205, 180, 167, 76, 211, 169, 109, 249, 237, 243, 211, 241, 14, 152, 148, 176, 196, 200, 113, 98, 188, 243, 151, 105, 249, 37, 218, 37, 212, 189, 196, 16, 39, 197, 53, 94, 230, 134, 15, 234, 90, 18, 112, 155, 138, 106, 52, 160, 22, 167, 61, 233, 14, 47, 169, 170, 62, 158, 73, 110, 178, 7, 203, 30, 140, 254, 143, 101, 198, 239, 199, 194, 105, 42, 157, 176, 93, 50, 229, 148, 41, 39, 146, 151, 168, 203, 66, 86, 60, 196, 134, 54, 131, 61, 249, 113, 213, 108, 88, 71, 239, 46, 176, 158, 21, 115, 33, 109, 25, 244, 198, 182, 181, 39, 13, 229, 244, 195, 215, 237, 107, 142, 67, 90, 248, 224, 44, 227, 141, 88, 252, 98, 235, 17, 226, 124, 59, 59, 68, 193, 185, 79, 155, 207, 17, 210, 87, 202, 221, 114, 30, 219, 65, 113, 88, 238, 233, 145, 198, 40, 150, 198, 208, 205, 7, 247, 41, 129, 178, 251, 195, 227, 190, 11, 83, 21, 165, 251, 82, 21, 127, 1, 184, 207, 226, 159],
        out_len: 701,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 99, 97, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 65, 75, 3, 49, 16, 133, 239, 251, 43, 222, 209, 66, 201, 218, 162, 23, 17, 161, 20, 91, 4, 89, 75, 173, 148, 30, 179, 187, 179, 217, 64, 54, 9, 201, 132, 181, 253, 245, 38, 42, 204, 101, 190, 121, 204, 251, 110, 157, 100, 220, 169, 155, 246, 11, 172, 196, 234, 161, 218, 58, 127, 13, 90, 141, 153, 110, 23, 88, 223, 175, 31, 177, 11, 68, 248, 116, 3, 207, 50, 16, 118, 46, 217, 94, 178, 118, 118, 137, 55, 219, 137, 234, 52, 234, 136, 60, 67, 137, 197, 255, 152, 0, 46, 46, 97, 146, 87, 4, 234, 117, 228, 160, 219, 196, 132, 206, 121, 77, 17, 110, 128, 102, 228, 71, 20, 192, 35, 129, 41, 76, 133, 86, 101, 217, 55, 95, 216, 147, 165, 32, 13, 14, 169, 53, 186, 195, 187, 238, 200, 70, 194, 243, 200, 236, 227, 83, 93, 207, 243, 44, 148, 77, 194, 5, 85, 155, 191, 99, 172, 149, 55, 98, 228, 201, 188, 20, 41, 202, 174, 217, 170, 249, 192, 121, 115, 60, 110, 154, 211, 101, 9, 118, 191, 109, 244, 205, 100, 25, 62, 151, 106, 102, 234, 209, 94, 97, 228, 44, 170, 234, 28, 10, 176, 5, 28, 100, 50, 120, 85, 138, 2, 139, 234, 7, 145, 58, 100, 112],
        out_len: 295,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 99, 111, 109, 112, 114, 101, 115, 115, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 157, 83, 193, 110, 219, 48, 12, 189, 231, 43, 120, 91, 2, 196, 254, 128, 97, 27, 122, 89, 135, 2, 91, 83, 180, 11, 118, 40, 118, 80, 108, 218, 22, 34, 139, 174, 40, 37, 245, 190, 126, 164, 28, 59, 107, 143, 211, 137, 18, 249, 30, 169, 71, 114, 207, 166, 197, 143, 112, 243, 240, 184, 251, 118, 3, 207, 187, 135, 159, 119, 187, 251, 223, 101, 89, 194, 243, 237, 221, 247, 175, 106, 173, 246, 190, 162, 126, 8, 200, 12, 250, 198, 176, 62, 140, 80, 99, 99, 146, 139, 91, 176, 190, 24, 156, 169, 112, 83, 174, 86, 63, 140, 175, 77, 164, 48, 130, 9, 109, 234, 209, 71, 134, 72, 224, 200, 183, 64, 67, 180, 228, 89, 60, 8, 253, 18, 215, 80, 0, 238, 40, 196, 197, 31, 137, 132, 9, 160, 168, 182, 80, 20, 28, 107, 74, 17, 242, 57, 7, 27, 17, 200, 3, 71, 197, 135, 26, 196, 53, 36, 169, 225, 136, 56, 0, 5, 219, 90, 111, 28, 52, 214, 33, 67, 242, 85, 103, 124, 139, 181, 114, 53, 202, 37, 185, 42, 156, 168, 96, 178, 233, 132, 225, 194, 218, 92, 200, 50, 26, 132, 31, 150, 79, 59, 235, 143, 172, 44, 71, 101, 201, 185, 46, 39, 219, 235, 154, 252, 135, 40, 130, 56, 140, 184, 17, 61, 102, 150, 140, 113, 138, 113, 150, 227, 140, 201, 246, 204, 141, 245, 148, 175, 34, 31, 85, 45, 69, 120, 69, 120, 42, 188, 233, 167, 106, 107, 2, 79, 17, 216, 156, 164, 206, 0, 130, 19, 233, 16, 98, 135, 215, 63, 231, 96, 173, 58, 218, 94, 252, 166, 31, 148, 234, 62, 83, 205, 60, 114, 254, 131, 227, 69, 57, 94, 146, 197, 249, 7, 156, 134, 73, 23, 227, 28, 156, 77, 240, 214, 183, 185, 240, 160, 145, 1, 171, 20, 216, 158, 52, 37, 13, 24, 140, 136, 187, 188, 185, 81, 219, 87, 91, 121, 144, 244, 118, 82, 232, 41, 247, 57, 53, 141, 125, 253, 252, 180, 191, 5, 72, 140, 48, 221, 65, 239, 130, 120, 39, 151, 194, 244, 8, 108, 148, 46, 7, 242, 148, 24, 254, 181, 47, 189, 92, 179, 105, 48, 128, 109, 196, 201, 17, 123, 168, 130, 225, 14, 121, 11, 7, 241, 178, 163, 51, 134, 141, 214, 16, 181, 134, 136, 215, 46, 101, 251, 125, 151, 172, 52, 169, 149, 113, 25, 21, 114, 82, 136, 204, 207, 129, 120, 146, 119, 182, 123, 170, 113, 41, 176, 67, 183, 76, 75, 109, 89, 54, 101, 20, 209, 45, 67, 118, 168, 216, 248, 106, 227, 18, 46, 28, 44, 91, 240, 38, 124, 126, 179, 94, 134, 182, 55, 186, 37, 87, 224, 234, 151, 141, 157, 140, 71, 222, 204, 173, 182, 246, 220, 161, 207, 55, 144, 44, 197, 86, 196, 55, 245, 117, 99, 242, 116, 202, 126, 61, 226, 160, 75, 119, 72, 109, 222, 208, 79, 98, 20, 237, 31, 59, 220, 180, 62, 149, 20, 218, 47, 229, 234, 47, 26, 111, 87, 43],
        out_len: 1051,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 99, 111, 109, 112, 114, 101, 115, 115, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 81, 75, 3, 49, 16, 132, 223, 239, 87, 204, 99, 11, 37, 103, 139, 190, 136, 8, 165, 216, 34, 72, 45, 181, 82, 250, 152, 187, 219, 203, 5, 114, 73, 72, 54, 156, 231, 175, 55, 81, 97, 89, 216, 111, 134, 157, 81, 201, 126, 107, 143, 133, 202, 123, 137, 181, 88, 223, 87, 59, 231, 231, 160, 213, 192, 88, 236, 150, 216, 220, 109, 30, 176, 15, 68, 248, 112, 61, 79, 50, 16, 246, 46, 217, 78, 178, 118, 118, 133, 87, 219, 138, 234, 50, 232, 136, 60, 125, 177, 197, 127, 155, 0, 110, 46, 97, 148, 51, 2, 117, 58, 114, 208, 77, 98, 66, 235, 188, 166, 8, 215, 67, 51, 242, 35, 10, 224, 129, 192, 20, 198, 66, 171, 114, 28, 142, 159, 56, 144, 165, 32, 13, 78, 169, 49, 186, 197, 155, 110, 201, 70, 194, 211, 192, 236, 227, 99, 93, 79, 211, 36, 148, 77, 194, 5, 85, 155, 63, 49, 214, 202, 27, 49, 240, 104, 158, 75, 41, 202, 93, 115, 171, 227, 59, 174, 219, 243, 121, 123, 188, 220, 86, 96, 247, 155, 70, 95, 76, 150, 225, 115, 168, 102, 166, 14, 205, 12, 35, 39, 81, 85, 215, 80, 128, 45, 224, 36, 147, 193, 139, 82, 20, 88, 84, 63, 161, 64, 101, 91],
        out_len: 297,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 99, 109, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 109, 143, 49, 107, 195, 48, 20, 132, 119, 253, 138, 219, 188, 56, 130, 100, 12, 165, 24, 218, 166, 24, 66, 29, 66, 59, 133, 12, 138, 245, 172, 138, 214, 146, 208, 147, 135, 228, 215, 87, 114, 12, 165, 208, 69, 239, 161, 187, 251, 116, 250, 96, 101, 104, 139, 230, 112, 236, 94, 27, 156, 186, 195, 123, 219, 189, 157, 165, 148, 216, 181, 251, 151, 53, 78, 101, 108, 206, 226, 201, 143, 65, 69, 90, 110, 147, 159, 151, 13, 46, 215, 68, 249, 152, 103, 141, 137, 173, 51, 72, 159, 100, 35, 38, 215, 231, 72, 36, 102, 210, 232, 189, 75, 228, 18, 11, 59, 20, 249, 138, 130, 250, 213, 37, 208, 14, 11, 209, 50, 252, 104, 83, 34, 93, 207, 142, 63, 143, 230, 172, 248, 23, 12, 127, 207, 175, 165, 185, 101, 218, 179, 95, 178, 150, 189, 99, 124, 219, 47, 66, 213, 143, 161, 130, 246, 196, 82, 136, 46, 36, 91, 148, 66, 207, 80, 176, 26, 9, 138, 49, 248, 120, 55, 102, 79, 174, 164, 102, 104, 233, 84, 173, 42, 100, 109, 180, 92, 254, 88, 35, 146, 210, 224, 164, 156, 86, 81, 195, 186, 48, 165, 28, 57, 82, 240, 49, 225, 50, 25, 46, 117, 31, 242, 178, 50, 55, 27, 26, 227, 38, 233, 163, 121, 148, 226, 7, 232, 228, 121, 83],
        out_len: 369,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 99, 109, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 16, 228, 36, 180, 151, 82, 10, 33, 52, 161, 80, 220, 144, 166, 132, 28, 101, 123, 45, 11, 100, 73, 72, 43, 92, 231, 235, 107, 181, 133, 189, 236, 219, 97, 231, 221, 155, 193, 99, 161, 238, 218, 47, 177, 17, 155, 135, 98, 239, 252, 20, 180, 234, 25, 139, 253, 18, 219, 245, 246, 17, 135, 64, 132, 79, 215, 241, 40, 3, 225, 224, 146, 109, 37, 107, 103, 87, 120, 179, 141, 40, 46, 189, 142, 152, 167, 203, 177, 248, 31, 19, 192, 205, 37, 12, 114, 66, 160, 86, 71, 14, 186, 78, 76, 104, 156, 215, 20, 225, 58, 104, 198, 252, 136, 2, 184, 39, 48, 133, 33, 211, 34, 47, 199, 234, 11, 71, 178, 20, 164, 193, 41, 213, 70, 55, 120, 215, 13, 217, 72, 120, 238, 153, 125, 124, 42, 203, 113, 28, 133, 178, 73, 184, 160, 74, 243, 119, 140, 165, 242, 70, 244, 60, 152, 151, 44, 69, 179, 235, 108, 85, 125, 224, 186, 59, 159, 119, 213, 229, 182, 2, 187, 223, 54, 250, 102, 178, 12, 63, 151, 106, 102, 106, 81, 79, 48, 114, 20, 69, 113, 13, 25, 216, 12, 78, 50, 25, 188, 42, 69, 129, 69, 241, 3, 154, 102, 100, 120],
        out_len: 295,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 100, 105, 102, 102, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 93, 143, 49, 107, 195, 64, 12, 133, 247, 251, 21, 111, 203, 146, 28, 36, 99, 41, 193, 208, 54, 197, 80, 234, 16, 218, 41, 100, 112, 109, 221, 85, 180, 62, 153, 211, 121, 72, 126, 125, 206, 177, 105, 105, 39, 9, 233, 189, 239, 73, 239, 90, 123, 186, 67, 177, 63, 84, 207, 5, 142, 213, 254, 173, 172, 94, 79, 214, 90, 236, 202, 151, 167, 53, 142, 99, 217, 156, 204, 131, 116, 125, 29, 105, 158, 38, 185, 53, 155, 37, 6, 229, 224, 145, 62, 137, 35, 134, 208, 100, 85, 36, 85, 106, 209, 72, 72, 20, 146, 130, 221, 184, 62, 35, 187, 205, 239, 222, 2, 165, 155, 32, 96, 133, 116, 156, 18, 181, 75, 52, 255, 115, 178, 247, 15, 216, 252, 128, 101, 242, 175, 173, 191, 100, 218, 163, 204, 94, 86, 9, 138, 111, 254, 34, 44, 90, 118, 110, 129, 86, 72, 173, 49, 211, 111, 58, 30, 114, 163, 106, 221, 17, 106, 133, 147, 56, 43, 179, 232, 64, 189, 196, 132, 143, 193, 235, 152, 126, 159, 155, 149, 191, 112, 95, 248, 48, 88, 137, 126, 107, 205, 21, 215, 127, 100, 181],
        out_len: 307,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 100, 105, 102, 102, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 65, 75, 195, 64, 16, 133, 239, 249, 21, 239, 216, 66, 221, 216, 162, 23, 145, 66, 41, 52, 40, 82, 165, 86, 74, 143, 155, 100, 146, 12, 108, 118, 151, 221, 9, 49, 253, 245, 102, 85, 152, 203, 124, 243, 152, 247, 221, 106, 110, 26, 44, 218, 27, 251, 37, 214, 106, 253, 144, 237, 157, 159, 2, 183, 157, 96, 177, 95, 98, 115, 191, 121, 196, 33, 16, 225, 211, 53, 50, 234, 64, 56, 184, 193, 214, 90, 216, 217, 21, 94, 108, 165, 178, 115, 199, 17, 243, 52, 41, 22, 255, 99, 10, 184, 186, 1, 189, 158, 16, 168, 230, 40, 129, 203, 65, 8, 149, 243, 76, 17, 174, 1, 11, 230, 71, 20, 32, 29, 65, 40, 244, 137, 102, 105, 41, 142, 95, 40, 200, 82, 208, 6, 31, 67, 105, 184, 194, 27, 87, 100, 35, 225, 185, 19, 241, 241, 41, 207, 199, 113, 84, 173, 29, 148, 11, 109, 110, 254, 142, 49, 111, 189, 81, 157, 244, 102, 155, 164, 104, 118, 157, 173, 142, 239, 184, 236, 78, 167, 221, 241, 124, 93, 65, 220, 111, 27, 125, 11, 89, 129, 159, 75, 89, 132, 106, 148, 19, 140, 30, 85, 150, 93, 66, 2, 54, 129, 87, 210, 246, 206, 184, 193, 163, 208, 108, 204, 164, 178, 31, 1, 153, 102, 174],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 102, 111, 114, 99, 101, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 61, 139, 65, 10, 194, 48, 16, 69, 247, 57, 197, 191, 128, 115, 0, 17, 201, 198, 138, 32, 40, 133, 174, 196, 69, 172, 67, 12, 164, 153, 144, 76, 169, 244, 244, 166, 27, 225, 47, 62, 188, 247, 134, 234, 60, 239, 97, 239, 253, 237, 108, 241, 232, 46, 215, 211, 147, 136, 76, 39, 101, 100, 56, 144, 95, 193, 95, 229, 84, 131, 36, 180, 185, 24, 49, 202, 148, 11, 215, 202, 111, 108, 65, 69, 21, 232, 199, 41, 252, 26, 50, 150, 16, 163, 73, 162, 127, 173, 49, 158, 160, 75, 24, 153, 140, 233, 57, 75, 81, 188, 102, 223, 128, 224, 208, 206, 110, 235, 172, 79, 51, 73, 241, 71, 50, 63, 125, 146, 50, 141],
        out_len: 149,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 102, 111, 114, 99, 101, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 250, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 218, 22, 200, 146, 144, 86, 184, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 187, 181, 46, 212, 132, 69, 119, 211, 126, 137, 181, 92, 63, 136, 189, 243, 83, 208, 93, 207, 88, 236, 151, 216, 220, 111, 30, 113, 8, 68, 248, 116, 45, 143, 42, 16, 14, 46, 217, 70, 177, 118, 118, 133, 23, 91, 75, 113, 238, 117, 196, 60, 109, 142, 197, 255, 152, 4, 174, 46, 97, 80, 19, 2, 53, 58, 114, 208, 85, 98, 66, 237, 188, 166, 8, 215, 66, 51, 230, 71, 20, 192, 61, 129, 41, 12, 153, 138, 188, 148, 199, 47, 148, 100, 41, 40, 131, 143, 84, 25, 93, 227, 77, 215, 100, 35, 225, 185, 103, 246, 241, 169, 40, 198, 113, 148, 157, 77, 210, 133, 174, 48, 127, 199, 88, 116, 222, 200, 158, 7, 179, 205, 82, 52, 187, 206, 86, 199, 119, 92, 118, 167, 211, 238, 120, 190, 174, 192, 238, 183, 141, 190, 153, 44, 195, 207, 165, 154, 153, 26, 84, 19, 140, 26, 165, 16, 151, 144, 129, 205, 224, 149, 148, 189, 51, 46, 121, 148, 74, 27, 51, 73, 241, 3, 140, 194, 103, 36],
        out_len: 302,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 79, 203, 110, 2, 49, 12, 188, 231, 43, 124, 3, 164, 205, 126, 0, 170, 42, 122, 160, 8, 9, 1, 90, 209, 75, 17, 135, 116, 215, 155, 70, 93, 226, 40, 78, 250, 224, 235, 235, 44, 21, 229, 16, 197, 158, 25, 207, 216, 47, 108, 44, 206, 97, 177, 111, 118, 171, 5, 28, 119, 251, 195, 122, 183, 61, 213, 117, 13, 71, 141, 39, 216, 63, 29, 14, 203, 102, 11, 199, 231, 245, 102, 89, 96, 181, 33, 250, 128, 158, 34, 56, 207, 201, 248, 22, 25, 168, 191, 233, 156, 135, 244, 142, 242, 133, 156, 160, 204, 112, 5, 153, 157, 183, 5, 118, 81, 101, 223, 210, 57, 68, 100, 198, 14, 90, 242, 9, 125, 98, 112, 125, 161, 127, 192, 68, 132, 127, 190, 86, 234, 186, 14, 143, 68, 241, 101, 115, 70, 48, 60, 230, 79, 108, 196, 48, 169, 0, 191, 91, 12, 73, 104, 147, 70, 77, 79, 195, 64, 95, 37, 242, 170, 80, 20, 146, 35, 127, 53, 241, 148, 128, 115, 8, 20, 19, 118, 115, 208, 186, 195, 136, 189, 60, 57, 68, 71, 108, 115, 100, 247, 137, 48, 213, 205, 172, 42, 172, 19, 44, 81, 116, 114, 229, 84, 119, 179, 74, 105, 45, 121, 67, 238, 176, 208, 127, 165, 238, 35, 157, 239, 123, 25, 43, 173, 243, 55, 165, 207, 195, 32, 14, 175, 163, 67, 105, 116, 103, 146, 17, 228, 34, 57, 198, 119, 34, 185, 79, 143, 51, 57, 190, 193, 178, 38, 188, 101, 203, 144, 8, 30, 164, 208, 246, 226, 194, 194, 250, 92, 83, 180, 143, 181, 250, 5, 171, 34, 146, 254],
        out_len: 446,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 90, 22, 200, 146, 144, 86, 184, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 187, 169, 64, 30, 11, 117, 211, 126, 137, 181, 88, 63, 20, 123, 231, 167, 160, 85, 207, 88, 236, 151, 216, 220, 111, 30, 113, 8, 68, 248, 116, 29, 143, 50, 16, 14, 46, 217, 86, 178, 118, 118, 133, 23, 219, 136, 226, 220, 235, 136, 121, 186, 28, 139, 255, 49, 1, 92, 93, 194, 32, 39, 4, 106, 117, 228, 160, 235, 196, 132, 198, 121, 77, 17, 174, 131, 102, 204, 143, 40, 128, 123, 2, 83, 24, 50, 45, 242, 82, 29, 191, 80, 145, 165, 32, 13, 62, 82, 109, 116, 131, 55, 221, 144, 141, 132, 231, 158, 217, 199, 167, 178, 28, 199, 81, 40, 155, 132, 11, 170, 52, 127, 199, 88, 42, 111, 68, 207, 131, 217, 102, 41, 154, 93, 103, 171, 227, 59, 46, 187, 211, 105, 119, 60, 95, 87, 96, 247, 219, 70, 223, 76, 150, 225, 231, 82, 205, 76, 45, 234, 9, 70, 142, 162, 40, 46, 33, 3, 155, 193, 43, 73, 123, 103, 92, 242, 168, 164, 54, 102, 18, 197, 15, 26, 16, 102, 195],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 101, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 79, 203, 110, 2, 49, 12, 188, 231, 43, 124, 3, 164, 205, 126, 0, 170, 42, 122, 160, 8, 9, 1, 90, 209, 75, 17, 135, 116, 215, 155, 70, 93, 226, 40, 78, 250, 224, 235, 235, 44, 21, 229, 16, 197, 158, 25, 207, 216, 47, 108, 44, 206, 97, 177, 111, 118, 171, 5, 28, 119, 251, 195, 122, 183, 61, 213, 117, 13, 71, 141, 39, 216, 63, 29, 14, 203, 102, 11, 199, 231, 245, 102, 89, 96, 181, 33, 250, 128, 158, 34, 56, 207, 201, 248, 22, 25, 168, 191, 233, 156, 135, 244, 142, 242, 133, 156, 160, 204, 112, 5, 153, 157, 183, 5, 118, 81, 101, 223, 210, 57, 68, 100, 198, 14, 90, 242, 9, 125, 98, 112, 125, 161, 127, 192, 68, 132, 127, 190, 86, 234, 186, 14, 143, 68, 241, 101, 115, 70, 48, 60, 230, 79, 108, 196, 48, 169, 0, 191, 91, 12, 73, 104, 147, 70, 77, 79, 195, 64, 95, 37, 242, 170, 80, 20, 146, 35, 127, 53, 241, 148, 128, 115, 8, 20, 19, 118, 115, 208, 186, 195, 136, 189, 60, 57, 68, 71, 108, 115, 100, 247, 137, 48, 213, 205, 172, 42, 172, 19, 44, 81, 116, 114, 229, 84, 119, 179, 74, 105, 45, 121, 67, 238, 176, 208, 127, 165, 238, 35, 157, 239, 123, 25, 43, 173, 243, 55, 165, 207, 195, 32, 14, 175, 163, 67, 105, 116, 103, 146, 17, 228, 34, 57, 198, 119, 34, 185, 79, 143, 51, 57, 190, 193, 178, 38, 188, 101, 203, 144, 8, 30, 164, 208, 246, 226, 194, 194, 250, 92, 83, 180, 143, 181, 250, 5, 171, 34, 146, 254],
        out_len: 446,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 101, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 90, 22, 200, 146, 144, 86, 184, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 187, 169, 64, 30, 11, 117, 211, 126, 137, 181, 88, 63, 20, 123, 231, 167, 160, 85, 207, 88, 236, 151, 216, 220, 111, 30, 113, 8, 68, 248, 116, 29, 143, 50, 16, 14, 46, 217, 86, 178, 118, 118, 133, 23, 219, 136, 226, 220, 235, 136, 121, 186, 28, 139, 255, 49, 1, 92, 93, 194, 32, 39, 4, 106, 117, 228, 160, 235, 196, 132, 198, 121, 77, 17, 174, 131, 102, 204, 143, 40, 128, 123, 2, 83, 24, 50, 45, 242, 82, 29, 191, 80, 145, 165, 32, 13, 62, 82, 109, 116, 131, 55, 221, 144, 141, 132, 231, 158, 217, 199, 167, 178, 28, 199, 81, 40, 155, 132, 11, 170, 52, 127, 199, 88, 42, 111, 68, 207, 131, 217, 102, 41, 154, 93, 103, 171, 227, 59, 46, 187, 211, 105, 119, 60, 95, 87, 96, 247, 219, 70, 223, 76, 150, 225, 231, 82, 205, 76, 45, 234, 9, 70, 142, 162, 40, 46, 33, 3, 155, 193, 43, 73, 123, 103, 92, 242, 168, 164, 54, 102, 18, 197, 15, 26, 16, 102, 195],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 102, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 79, 203, 110, 2, 49, 12, 188, 231, 43, 124, 3, 164, 205, 126, 0, 170, 42, 122, 160, 8, 9, 1, 90, 209, 75, 17, 135, 116, 215, 155, 70, 93, 226, 40, 78, 250, 224, 235, 235, 44, 21, 229, 16, 197, 158, 25, 207, 216, 47, 108, 44, 206, 97, 177, 111, 118, 171, 5, 28, 119, 251, 195, 122, 183, 61, 213, 117, 13, 71, 141, 39, 216, 63, 29, 14, 203, 102, 11, 199, 231, 245, 102, 89, 96, 181, 33, 250, 128, 158, 34, 56, 207, 201, 248, 22, 25, 168, 191, 233, 156, 135, 244, 142, 242, 133, 156, 160, 204, 112, 5, 153, 157, 183, 5, 118, 81, 101, 223, 210, 57, 68, 100, 198, 14, 90, 242, 9, 125, 98, 112, 125, 161, 127, 192, 68, 132, 127, 190, 86, 234, 186, 14, 143, 68, 241, 101, 115, 70, 48, 60, 230, 79, 108, 196, 48, 169, 0, 191, 91, 12, 73, 104, 147, 70, 77, 79, 195, 64, 95, 37, 242, 170, 80, 20, 146, 35, 127, 53, 241, 148, 128, 115, 8, 20, 19, 118, 115, 208, 186, 195, 136, 189, 60, 57, 68, 71, 108, 115, 100, 247, 137, 48, 213, 205, 172, 42, 172, 19, 44, 81, 116, 114, 229, 84, 119, 179, 74, 105, 45, 121, 67, 238, 176, 208, 127, 165, 238, 35, 157, 239, 123, 25, 43, 173, 243, 55, 165, 207, 195, 32, 14, 175, 163, 67, 105, 116, 103, 146, 17, 228, 34, 57, 198, 119, 34, 185, 79, 143, 51, 57, 190, 193, 178, 38, 188, 101, 203, 144, 8, 30, 164, 208, 246, 226, 194, 194, 250, 92, 83, 180, 143, 181, 250, 5, 171, 34, 146, 254],
        out_len: 446,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 102, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 90, 22, 200, 146, 144, 86, 184, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 187, 169, 64, 30, 11, 117, 211, 126, 137, 181, 88, 63, 20, 123, 231, 167, 160, 85, 207, 88, 236, 151, 216, 220, 111, 30, 113, 8, 68, 248, 116, 29, 143, 50, 16, 14, 46, 217, 86, 178, 118, 118, 133, 23, 219, 136, 226, 220, 235, 136, 121, 186, 28, 139, 255, 49, 1, 92, 93, 194, 32, 39, 4, 106, 117, 228, 160, 235, 196, 132, 198, 121, 77, 17, 174, 131, 102, 204, 143, 40, 128, 123, 2, 83, 24, 50, 45, 242, 82, 29, 191, 80, 145, 165, 32, 13, 62, 82, 109, 116, 131, 55, 221, 144, 141, 132, 231, 158, 217, 199, 167, 178, 28, 199, 81, 40, 155, 132, 11, 170, 52, 127, 199, 88, 42, 111, 68, 207, 131, 217, 102, 41, 154, 93, 103, 171, 227, 59, 46, 187, 211, 105, 119, 60, 95, 87, 96, 247, 219, 70, 223, 76, 150, 225, 231, 82, 205, 76, 45, 234, 9, 70, 142, 162, 40, 46, 33, 3, 155, 193, 43, 73, 123, 103, 92, 242, 168, 164, 54, 102, 18, 197, 15, 26, 16, 102, 195],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 108, 101, 115, 115, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 141, 177, 10, 194, 48, 20, 69, 247, 124, 197, 221, 92, 52, 31, 32, 34, 93, 84, 10, 197, 148, 162, 83, 113, 136, 245, 53, 22, 109, 94, 200, 75, 7, 253, 122, 83, 113, 112, 187, 112, 238, 189, 231, 44, 214, 209, 26, 69, 221, 152, 67, 129, 214, 212, 167, 210, 28, 47, 90, 107, 180, 251, 178, 218, 205, 73, 85, 195, 131, 176, 120, 146, 200, 98, 137, 235, 148, 192, 129, 162, 77, 4, 246, 72, 119, 194, 228, 59, 30, 67, 204, 156, 110, 232, 216, 39, 242, 73, 192, 61, 172, 127, 225, 15, 205, 135, 162, 149, 50, 33, 13, 236, 5, 54, 210, 119, 47, 118, 36, 88, 65, 207, 241, 167, 201, 165, 134, 2, 199, 148, 117, 78, 144, 24, 155, 28, 86, 238, 61, 132, 194, 249, 73, 115, 116, 91, 173, 62, 145, 18, 62, 95],
        out_len: 188,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 108, 101, 115, 115, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 16, 228, 36, 180, 151, 82, 10, 33, 52, 161, 80, 220, 144, 166, 132, 28, 101, 123, 45, 11, 100, 73, 72, 43, 92, 231, 235, 107, 181, 133, 189, 236, 219, 97, 231, 221, 13, 197, 136, 133, 186, 107, 191, 196, 70, 108, 30, 138, 189, 243, 83, 208, 170, 103, 44, 246, 75, 108, 215, 219, 71, 28, 2, 17, 62, 93, 199, 163, 12, 132, 131, 75, 182, 149, 172, 157, 93, 225, 205, 54, 162, 184, 244, 58, 98, 158, 46, 199, 226, 127, 76, 0, 55, 151, 48, 200, 9, 129, 90, 29, 57, 232, 58, 49, 161, 113, 94, 83, 132, 235, 160, 25, 243, 35, 10, 224, 158, 192, 20, 134, 76, 139, 188, 28, 171, 47, 28, 201, 82, 144, 6, 167, 84, 27, 221, 224, 93, 55, 100, 35, 225, 185, 103, 246, 241, 169, 44, 199, 113, 20, 202, 38, 225, 130, 42, 205, 223, 49, 150, 202, 27, 209, 243, 96, 94, 178, 20, 205, 174, 179, 85, 245, 129, 235, 238, 124, 222, 85, 151, 219, 10, 236, 126, 219, 232, 155, 201, 50, 252, 92, 170, 153, 169, 69, 61, 193, 200, 81, 20, 197, 53, 100, 96, 51, 56, 201, 100, 240, 170, 20, 5, 22, 197, 15, 35, 250, 100, 239],
        out_len: 296,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 109, 111, 114, 101, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 204, 177, 10, 194, 48, 20, 70, 225, 61, 79, 241, 111, 93, 52, 15, 32, 34, 89, 84, 10, 197, 148, 162, 83, 113, 136, 245, 26, 75, 105, 110, 72, 110, 6, 125, 122, 219, 205, 237, 131, 3, 231, 150, 157, 167, 29, 76, 219, 217, 179, 65, 111, 219, 107, 109, 47, 119, 173, 53, 250, 83, 221, 28, 87, 169, 102, 156, 8, 213, 204, 137, 170, 13, 30, 69, 192, 145, 146, 19, 2, 7, 200, 155, 80, 194, 192, 115, 76, 148, 51, 61, 49, 112, 16, 10, 146, 193, 47, 184, 240, 193, 95, 90, 135, 89, 43, 213, 81, 228, 36, 203, 201, 103, 8, 99, 191, 96, 235, 191, 99, 52, 62, 20, 205, 201, 31, 180, 250, 1, 109, 210, 50, 46],
        out_len: 151,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 109, 111, 114, 101, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 250, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 218, 22, 200, 146, 144, 86, 184, 206, 215, 215, 106, 11, 123, 217, 217, 199, 206, 187, 13, 46, 16, 22, 221, 77, 251, 37, 214, 114, 253, 32, 246, 206, 79, 65, 119, 61, 99, 177, 95, 98, 115, 191, 121, 196, 33, 16, 225, 211, 181, 60, 170, 25, 62, 184, 100, 27, 197, 218, 217, 21, 94, 108, 45, 197, 185, 215, 17, 243, 180, 25, 139, 255, 152, 4, 174, 46, 97, 80, 19, 2, 53, 58, 114, 208, 85, 98, 66, 237, 188, 166, 8, 215, 66, 51, 230, 71, 20, 192, 61, 129, 41, 12, 57, 21, 121, 41, 143, 95, 40, 201, 82, 80, 6, 31, 169, 50, 186, 198, 155, 174, 201, 70, 194, 115, 207, 236, 227, 83, 81, 140, 227, 40, 59, 155, 164, 11, 93, 97, 254, 142, 177, 232, 188, 145, 61, 15, 102, 155, 165, 104, 118, 157, 173, 142, 239, 184, 236, 78, 167, 221, 241, 124, 93, 129, 221, 111, 27, 125, 51, 89, 134, 159, 75, 53, 51, 53, 168, 38, 24, 53, 74, 33, 46, 33, 7, 54, 7, 175, 164, 236, 157, 113, 201, 163, 84, 218, 152, 73, 138, 31, 31, 246, 102, 200],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 110, 101, 119, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 146, 49, 111, 219, 48, 16, 133, 119, 253, 138, 55, 58, 131, 184, 55, 9, 2, 47, 77, 17, 36, 168, 141, 32, 233, 144, 160, 3, 45, 157, 37, 162, 20, 73, 240, 40, 187, 201, 175, 239, 29, 85, 25, 225, 32, 28, 73, 221, 247, 30, 31, 249, 202, 118, 160, 107, 108, 247, 207, 187, 31, 91, 188, 239, 246, 47, 15, 187, 159, 191, 141, 49, 120, 191, 127, 120, 250, 174, 85, 243, 76, 93, 156, 82, 38, 102, 28, 157, 39, 249, 230, 56, 193, 188, 97, 179, 174, 95, 225, 24, 243, 100, 11, 74, 132, 25, 62, 177, 25, 62, 93, 90, 23, 77, 211, 236, 82, 113, 49, 240, 117, 211, 0, 237, 17, 58, 238, 99, 238, 8, 249, 130, 150, 125, 208, 137, 2, 220, 17, 182, 66, 84, 11, 214, 103, 178, 253, 7, 232, 175, 227, 194, 70, 251, 75, 237, 127, 33, 22, 185, 145, 16, 232, 252, 223, 214, 129, 68, 144, 208, 147, 167, 226, 194, 128, 152, 221, 224, 130, 245, 75, 219, 169, 182, 253, 162, 124, 136, 76, 55, 232, 29, 39, 111, 63, 16, 236, 36, 42, 161, 7, 23, 91, 68, 195, 117, 172, 190, 65, 182, 27, 23, 11, 171, 67, 234, 43, 231, 91, 229, 188, 50, 85, 117, 246, 241, 172, 78, 190, 30, 99, 162, 50, 198, 30, 155, 40, 167, 158, 172, 255, 186, 119, 85, 17, 251, 11, 34, 185, 68, 139, 158, 194, 186, 24, 78, 148, 43, 67, 130, 204, 212, 207, 18, 145, 24, 253, 3, 78, 86, 202, 89, 47, 171, 18, 30, 43, 225, 145, 40, 105, 88, 111, 139, 209, 243, 168, 241, 21, 56, 6, 139, 174, 39, 165, 218, 80, 209, 107, 160, 55, 112, 83, 242, 78, 68, 219, 162, 36, 29, 109, 59, 146, 79, 181, 92, 83, 41, 163, 64, 234, 170, 70, 35, 225, 151, 203, 191, 171, 67, 196, 185, 164, 185, 96, 157, 187, 176, 92, 183, 214, 151, 38, 121, 59, 41, 230, 130, 195, 60, 176, 158, 233, 86, 138, 86, 31, 199, 118, 8, 179, 137, 121, 184, 51, 205, 63, 232, 83, 211, 65],
        out_len: 643,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[122, 110, 101, 119, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 144, 202, 77, 104, 47, 165, 4, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 218, 22, 200, 146, 144, 86, 168, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 187, 25, 74, 88, 244, 55, 229, 150, 88, 139, 245, 67, 177, 183, 110, 242, 170, 31, 24, 139, 253, 18, 155, 251, 205, 35, 14, 158, 8, 159, 182, 227, 36, 61, 225, 96, 163, 105, 37, 43, 107, 86, 120, 49, 141, 40, 206, 131, 10, 152, 167, 203, 177, 240, 31, 19, 192, 213, 70, 140, 114, 130, 167, 86, 5, 246, 170, 142, 76, 104, 172, 83, 20, 96, 59, 40, 198, 252, 136, 60, 120, 32, 48, 249, 49, 211, 34, 47, 213, 241, 11, 21, 25, 242, 82, 227, 35, 214, 90, 53, 120, 83, 13, 153, 64, 120, 30, 152, 93, 120, 42, 203, 148, 146, 232, 77, 20, 214, 247, 165, 254, 59, 134, 178, 119, 90, 12, 60, 234, 109, 150, 162, 217, 117, 182, 58, 190, 227, 178, 59, 157, 118, 199, 243, 117, 5, 182, 191, 109, 244, 205, 100, 24, 110, 46, 85, 204, 212, 162, 158, 160, 101, 18, 69, 113, 241, 25, 152, 12, 94, 73, 154, 59, 109, 163, 67, 37, 149, 214, 147, 40, 126, 0, 164, 69, 102, 95],
        out_len: 300,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 122, 101, 120, 101, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 85, 144, 75, 110, 196, 32, 16, 68, 247, 156, 162, 47, 96, 14, 16, 69, 145, 23, 249, 104, 164, 100, 60, 26, 37, 171, 40, 139, 54, 180, 49, 26, 6, 16, 52, 249, 45, 114, 246, 96, 70, 182, 18, 86, 37, 170, 75, 175, 186, 95, 50, 26, 186, 130, 254, 112, 28, 30, 122, 120, 29, 14, 207, 187, 97, 255, 6, 247, 187, 199, 59, 41, 165, 56, 82, 116, 168, 8, 8, 213, 12, 244, 73, 170, 48, 142, 142, 154, 15, 31, 150, 103, 64, 80, 225, 28, 19, 229, 76, 26, 222, 41, 101, 27, 60, 132, 9, 44, 103, 114, 147, 20, 79, 120, 162, 58, 52, 162, 58, 149, 216, 114, 63, 139, 205, 51, 65, 112, 255, 18, 141, 41, 4, 64, 167, 225, 239, 187, 165, 149, 112, 169, 209, 216, 214, 103, 38, 212, 75, 110, 117, 173, 55, 149, 42, 197, 37, 213, 117, 51, 185, 216, 164, 182, 185, 110, 241, 85, 153, 54, 67, 251, 69, 175, 235, 54, 150, 183, 217, 181, 6, 132, 194, 177, 240, 86, 203, 250, 41, 164, 51, 242, 162, 183, 208, 114, 149, 144, 24, 198, 98, 50, 112, 128, 235, 42, 58, 243, 109, 99, 111, 124, 145, 33, 153, 27, 41, 126, 1, 211, 48, 110, 246],
        out_len: 344,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[103, 122, 101, 120, 101, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 45, 142, 193, 106, 195, 48, 16, 68, 239, 254, 138, 57, 38, 144, 202, 77, 104, 47, 165, 20, 66, 32, 166, 165, 164, 37, 77, 9, 57, 202, 246, 90, 22, 200, 146, 144, 86, 56, 206, 215, 215, 106, 11, 123, 217, 183, 195, 206, 83, 55, 186, 18, 22, 234, 166, 253, 18, 107, 177, 126, 40, 118, 206, 79, 65, 171, 158, 177, 216, 45, 177, 185, 223, 60, 98, 31, 136, 240, 229, 58, 30, 101, 32, 236, 93, 178, 173, 100, 237, 236, 10, 175, 182, 17, 197, 169, 215, 17, 243, 116, 57, 22, 255, 99, 2, 184, 184, 132, 65, 78, 8, 212, 234, 200, 65, 215, 137, 9, 141, 243, 154, 34, 92, 7, 205, 152, 31, 81, 0, 247, 4, 166, 48, 100, 90, 228, 165, 58, 124, 163, 34, 75, 65, 26, 124, 166, 218, 232, 6, 239, 186, 33, 27, 9, 207, 61, 179, 143, 79, 101, 57, 142, 163, 80, 54, 9, 23, 84, 105, 254, 142, 177, 84, 222, 136, 158, 7, 243, 146, 165, 104, 118, 157, 173, 14, 31, 56, 111, 143, 199, 237, 225, 116, 89, 129, 221, 111, 27, 93, 153, 44, 195, 207, 165, 154, 153, 90, 212, 19, 140, 28, 69, 81, 156, 67, 6, 54, 131, 55, 146, 246, 206, 184, 228, 81, 73, 109, 204, 36, 138, 31, 20, 41, 102, 190],
        out_len: 301,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 120, 122, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 120, 122, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 120, 122, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 120, 122, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 97, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 97, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 97, 116, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 97, 116, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 109, 97, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 109, 97, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 109, 97, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[117, 110, 108, 122, 109, 97, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 97, 116, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 97, 116, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 97, 116, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 117, 84, 219, 78, 220, 48, 16, 125, 223, 175, 152, 62, 149, 69, 108, 150, 167, 86, 176, 20, 33, 33, 104, 145, 202, 69, 136, 109, 171, 162, 62, 56, 201, 100, 99, 109, 98, 7, 123, 178, 183, 175, 239, 140, 147, 108, 82, 10, 126, 242, 101, 206, 241, 153, 235, 220, 171, 5, 158, 194, 197, 195, 227, 253, 215, 11, 120, 190, 127, 120, 186, 185, 191, 251, 19, 69, 17, 60, 95, 223, 124, 191, 146, 221, 232, 210, 150, 149, 67, 239, 193, 58, 72, 49, 233, 78, 242, 238, 65, 27, 160, 28, 33, 218, 236, 32, 179, 174, 84, 20, 141, 70, 183, 202, 164, 138, 172, 219, 130, 114, 139, 186, 68, 67, 30, 200, 66, 97, 205, 2, 108, 69, 218, 26, 207, 47, 8, 229, 222, 142, 161, 224, 115, 235, 104, 255, 78, 214, 50, 19, 192, 100, 119, 4, 147, 201, 254, 211, 176, 216, 58, 65, 232, 238, 216, 92, 236, 82, 177, 27, 200, 219, 219, 245, 119, 173, 37, 137, 37, 161, 39, 216, 175, 112, 234, 204, 48, 133, 76, 23, 200, 174, 17, 46, 156, 166, 173, 128, 10, 1, 21, 122, 8, 10, 39, 109, 26, 183, 153, 27, 84, 108, 107, 106, 66, 193, 120, 47, 176, 165, 192, 150, 136, 85, 15, 11, 167, 131, 212, 154, 143, 196, 218, 10, 36, 28, 51, 75, 197, 200, 61, 42, 19, 84, 163, 190, 91, 205, 201, 174, 208, 173, 89, 18, 239, 50, 224, 207, 58, 20, 112, 36, 153, 19, 199, 123, 247, 11, 109, 150, 129, 43, 17, 46, 79, 169, 72, 107, 87, 195, 192, 25, 241, 36, 25, 112, 105, 71, 37, 44, 67, 97, 175, 117, 29, 131, 84, 198, 228, 164, 119, 102, 152, 5, 144, 13, 210, 140, 193, 153, 170, 11, 142, 141, 135, 79, 51, 32, 181, 236, 147, 197, 121, 62, 228, 95, 14, 71, 240, 230, 234, 115, 197, 134, 37, 150, 82, 27, 181, 148, 168, 36, 195, 130, 74, 18, 91, 27, 130, 24, 57, 28, 200, 47, 154, 43, 234, 243, 228, 228, 131, 136, 67, 113, 20, 55, 228, 176, 236, 194, 70, 12, 103, 152, 102, 74, 142, 220, 63, 90, 157, 164, 12, 226, 109, 75, 82, 10, 223, 229, 195, 28, 72, 151, 56, 123, 79, 157, 69, 15, 198, 114, 156, 178, 12, 19, 122, 83, 173, 195, 151, 90, 139, 4, 46, 122, 81, 245, 20, 138, 45, 119, 168, 82, 255, 229, 110, 126, 203, 52, 181, 231, 124, 17, 127, 201, 229, 35, 55, 237, 235, 44, 52, 210, 32, 118, 199, 176, 206, 117, 146, 139, 61, 247, 139, 127, 71, 20, 55, 209, 182, 163, 96, 43, 33, 97, 87, 164, 189, 216, 233, 164, 209, 150, 176, 119, 65, 205, 139, 168, 97, 129, 216, 151, 177, 175, 171, 166, 98, 214, 202, 25, 14, 5, 235, 240, 21, 38, 58, 99, 214, 181, 78, 154, 58, 233, 108, 208, 57, 235, 66, 115, 10, 219, 74, 216, 184, 34, 99, 235, 187, 136, 199, 8, 237, 197, 107, 26, 105, 113, 92, 161, 105, 66, 221, 26, 9, 75, 46, 44, 57, 22, 131, 22, 73, 181, 175, 10, 37, 110, 113, 24, 154, 185, 16, 12, 164, 62, 113, 163, 73, 96, 223, 66, 67, 242, 72, 233, 177, 61, 12, 155, 97, 19, 94, 14, 164, 79, 57, 52, 133, 183, 225, 69, 165, 43, 101, 18, 110, 242, 118, 212, 140, 133, 237, 71, 235, 74, 168, 13, 248, 143, 173, 123, 49, 117, 25, 163, 235, 117, 140, 126, 106, 202, 185, 36, 194, 48, 60, 146, 1, 185, 206, 217, 69, 57, 73, 6, 39, 71, 32, 121, 233, 251, 44, 244, 19, 207, 181, 71, 172, 196, 169, 184, 94, 132, 201, 120, 182, 217, 93, 80, 189, 84, 202, 232, 200, 186, 197, 57, 28, 240, 88, 189, 50, 11, 86, 158, 11, 233, 181, 54, 134, 183, 227, 104, 244, 235, 55, 204, 73, 23, 30, 114, 203, 85, 94, 133, 225, 125, 150, 19, 85, 254, 116, 58, 29, 80, 76, 55, 187, 233, 249, 232, 47, 97, 30, 223, 187],
        out_len: 1502,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 97, 116, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 82, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 177, 157, 9, 128],
        out_len: 34,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 101, 99, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 109, 146, 65, 79, 227, 64, 12, 133, 239, 249, 21, 62, 2, 34, 169, 196, 17, 33, 212, 3, 176, 66, 90, 81, 64, 176, 172, 22, 113, 24, 26, 55, 177, 154, 122, 134, 177, 103, 211, 246, 215, 51, 78, 41, 65, 236, 230, 52, 145, 253, 61, 191, 231, 153, 71, 113, 13, 158, 194, 244, 246, 126, 246, 99, 10, 207, 179, 219, 135, 235, 217, 205, 75, 85, 85, 240, 124, 117, 253, 243, 210, 78, 197, 5, 206, 253, 42, 68, 20, 129, 5, 117, 40, 64, 12, 218, 34, 84, 235, 45, 44, 124, 92, 57, 5, 245, 32, 234, 184, 118, 177, 6, 159, 52, 36, 173, 138, 2, 160, 172, 143, 161, 44, 235, 145, 7, 56, 160, 134, 125, 196, 92, 240, 220, 109, 96, 172, 145, 103, 32, 1, 73, 33, 248, 168, 88, 31, 26, 191, 52, 126, 137, 24, 96, 255, 141, 252, 206, 139, 139, 8, 140, 127, 49, 102, 169, 14, 247, 220, 220, 56, 209, 58, 123, 249, 135, 219, 249, 179, 89, 174, 235, 221, 70, 160, 143, 164, 138, 252, 159, 16, 131, 214, 155, 105, 189, 37, 194, 189, 20, 72, 192, 57, 45, 54, 112, 164, 61, 205, 241, 104, 0, 179, 237, 33, 33, 198, 232, 163, 24, 119, 103, 28, 251, 178, 119, 145, 191, 123, 176, 245, 225, 154, 212, 6, 106, 18, 56, 49, 59, 187, 24, 73, 62, 50, 180, 198, 183, 216, 141, 217, 107, 146, 208, 185, 77, 166, 115, 247, 80, 201, 110, 7, 29, 235, 255, 101, 253, 89, 97, 216, 228, 183, 126, 132, 125, 129, 211, 234, 53, 79, 249, 4, 139, 39, 210, 22, 216, 131, 93, 119, 94, 78, 132, 190, 205, 187, 176, 63, 243, 84, 30, 67, 68, 87, 143, 139, 33, 222, 93, 238, 61, 218, 53, 193, 107, 106, 196, 242, 159, 173, 183, 83, 77, 75, 231, 152, 42, 31, 155, 243, 156, 149, 225, 146, 155, 142, 164, 53, 209, 43, 98, 206, 199, 195, 170, 248, 253, 7, 30, 149, 186, 28, 192, 175, 16, 194, 240, 252, 206, 90, 213, 32, 167, 147, 201, 23, 137, 201, 122, 59, 57, 47, 222, 1, 110, 93, 216, 136],
        out_len: 672,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 101, 99, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 73, 77, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 220, 79, 10, 172],
        out_len: 37,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 101, 99, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 109, 146, 65, 79, 227, 64, 12, 133, 239, 249, 21, 62, 2, 34, 169, 196, 17, 33, 212, 3, 176, 66, 90, 81, 64, 176, 172, 22, 113, 24, 26, 55, 177, 154, 122, 134, 177, 103, 211, 246, 215, 51, 78, 41, 65, 236, 230, 52, 145, 253, 61, 191, 231, 153, 71, 113, 13, 158, 194, 244, 246, 126, 246, 99, 10, 207, 179, 219, 135, 235, 217, 205, 75, 85, 85, 240, 124, 117, 253, 243, 210, 78, 197, 5, 206, 253, 42, 68, 20, 129, 5, 117, 40, 64, 12, 218, 34, 84, 235, 45, 44, 124, 92, 57, 5, 245, 32, 234, 184, 118, 177, 6, 159, 52, 36, 173, 138, 2, 160, 172, 143, 161, 44, 235, 145, 7, 56, 160, 134, 125, 196, 92, 240, 220, 109, 96, 172, 145, 103, 32, 1, 73, 33, 248, 168, 88, 31, 26, 191, 52, 126, 137, 24, 96, 255, 141, 252, 206, 139, 139, 8, 140, 127, 49, 102, 169, 14, 247, 220, 220, 56, 209, 58, 123, 249, 135, 219, 249, 179, 89, 174, 235, 221, 70, 160, 143, 164, 138, 252, 159, 16, 131, 214, 155, 105, 189, 37, 194, 189, 20, 72, 192, 57, 45, 54, 112, 164, 61, 205, 241, 104, 0, 179, 237, 33, 33, 198, 232, 163, 24, 119, 103, 28, 251, 178, 119, 145, 191, 123, 176, 245, 225, 154, 212, 6, 106, 18, 56, 49, 59, 187, 24, 73, 62, 50, 180, 198, 183, 216, 141, 217, 107, 146, 208, 185, 77, 166, 115, 247, 80, 201, 110, 7, 29, 235, 255, 101, 253, 89, 97, 216, 228, 183, 126, 132, 125, 129, 211, 234, 53, 79, 249, 4, 139, 39, 210, 22, 216, 131, 93, 119, 94, 78, 132, 190, 205, 187, 176, 63, 243, 84, 30, 67, 68, 87, 143, 139, 33, 222, 93, 238, 61, 218, 53, 193, 107, 106, 196, 242, 159, 173, 183, 83, 77, 75, 231, 152, 42, 31, 155, 243, 156, 149, 225, 146, 155, 142, 164, 53, 209, 43, 98, 206, 199, 195, 170, 248, 253, 7, 30, 149, 186, 28, 192, 175, 16, 194, 240, 252, 206, 90, 213, 32, 167, 147, 201, 23, 137, 201, 122, 59, 57, 47, 222, 1, 110, 93, 216, 136],
        out_len: 672,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 101, 99, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 73, 77, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 169, 202, 77, 132, 242, 0, 220, 79, 10, 172],
        out_len: 37,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 100, 101, 99, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 109, 146, 65, 111, 219, 48, 12, 133, 239, 254, 21, 60, 174, 69, 237, 0, 59, 22, 69, 145, 195, 218, 161, 192, 176, 116, 197, 186, 13, 43, 118, 80, 99, 198, 38, 34, 83, 170, 72, 205, 73, 126, 253, 68, 103, 153, 135, 110, 62, 201, 32, 191, 199, 247, 40, 61, 138, 235, 240, 18, 150, 247, 15, 171, 247, 75, 120, 90, 221, 127, 190, 91, 125, 252, 209, 52, 13, 60, 221, 222, 125, 184, 177, 83, 245, 14, 215, 97, 136, 9, 69, 96, 67, 30, 5, 136, 65, 123, 132, 198, 31, 6, 7, 155, 144, 6, 167, 160, 1, 68, 29, 183, 46, 181, 16, 178, 198, 172, 77, 85, 1, 212, 237, 5, 212, 117, 59, 43, 0, 188, 161, 142, 67, 194, 82, 8, 236, 247, 48, 215, 40, 48, 144, 128, 228, 24, 67, 82, 108, 207, 140, 223, 26, 191, 69, 140, 112, 250, 102, 254, 232, 198, 37, 4, 198, 159, 152, 138, 148, 199, 19, 183, 54, 78, 180, 45, 94, 254, 225, 142, 254, 108, 150, 243, 163, 219, 11, 140, 137, 84, 145, 255, 19, 98, 210, 122, 49, 173, 151, 76, 120, 146, 2, 137, 184, 166, 205, 30, 206, 117, 164, 53, 158, 79, 96, 177, 61, 37, 196, 148, 66, 18, 227, 62, 25, 199, 161, 30, 93, 226, 215, 30, 108, 129, 184, 35, 181, 129, 154, 5, 222, 154, 157, 99, 140, 44, 191, 51, 244, 198, 247, 232, 231, 236, 45, 73, 244, 110, 95, 232, 210, 61, 85, 138, 219, 73, 199, 250, 191, 88, 127, 81, 152, 54, 249, 170, 31, 225, 84, 224, 60, 60, 151, 41, 127, 192, 234, 43, 105, 15, 28, 192, 46, 188, 44, 39, 193, 216, 151, 93, 216, 159, 121, 170, 47, 32, 161, 107, 231, 197, 16, 31, 47, 247, 1, 237, 154, 224, 57, 119, 98, 249, 175, 118, 135, 165, 230, 173, 115, 76, 77, 72, 221, 117, 201, 202, 112, 195, 157, 39, 233, 77, 244, 150, 152, 203, 241, 172, 169, 190, 125, 135, 71, 37, 95, 2, 132, 1, 33, 78, 15, 240, 170, 87, 141, 114, 185, 88, 252, 37, 177, 216, 29, 22, 215, 213, 47, 100, 102, 217, 74],
        out_len: 674,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 100, 101, 99, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 203, 169, 202, 77, 76, 73, 77, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 1, 202, 65, 121, 0, 249, 198, 11, 110],
        out_len: 39,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 100, 101, 99, 0, 45, 104],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 109, 146, 65, 111, 219, 48, 12, 133, 239, 254, 21, 60, 174, 69, 237, 0, 59, 22, 69, 145, 195, 218, 161, 192, 176, 116, 197, 186, 13, 43, 118, 80, 99, 198, 38, 34, 83, 170, 72, 205, 73, 126, 253, 68, 103, 153, 135, 110, 62, 201, 32, 191, 199, 247, 40, 61, 138, 235, 240, 18, 150, 247, 15, 171, 247, 75, 120, 90, 221, 127, 190, 91, 125, 252, 209, 52, 13, 60, 221, 222, 125, 184, 177, 83, 245, 14, 215, 97, 136, 9, 69, 96, 67, 30, 5, 136, 65, 123, 132, 198, 31, 6, 7, 155, 144, 6, 167, 160, 1, 68, 29, 183, 46, 181, 16, 178, 198, 172, 77, 85, 1, 212, 237, 5, 212, 117, 59, 43, 0, 188, 161, 142, 67, 194, 82, 8, 236, 247, 48, 215, 40, 48, 144, 128, 228, 24, 67, 82, 108, 207, 140, 223, 26, 191, 69, 140, 112, 250, 102, 254, 232, 198, 37, 4, 198, 159, 152, 138, 148, 199, 19, 183, 54, 78, 180, 45, 94, 254, 225, 142, 254, 108, 150, 243, 163, 219, 11, 140, 137, 84, 145, 255, 19, 98, 210, 122, 49, 173, 151, 76, 120, 146, 2, 137, 184, 166, 205, 30, 206, 117, 164, 53, 158, 79, 96, 177, 61, 37, 196, 148, 66, 18, 227, 62, 25, 199, 161, 30, 93, 226, 215, 30, 108, 129, 184, 35, 181, 129, 154, 5, 222, 154, 157, 99, 140, 44, 191, 51, 244, 198, 247, 232, 231, 236, 45, 73, 244, 110, 95, 232, 210, 61, 85, 138, 219, 73, 199, 250, 191, 88, 127, 81, 152, 54, 249, 170, 31, 225, 84, 224, 60, 60, 151, 41, 127, 192, 234, 43, 105, 15, 28, 192, 46, 188, 44, 39, 193, 216, 151, 93, 216, 159, 121, 170, 47, 32, 161, 107, 231, 197, 16, 31, 47, 247, 1, 237, 154, 224, 57, 119, 98, 249, 175, 118, 135, 165, 230, 173, 115, 76, 77, 72, 221, 117, 201, 202, 112, 195, 157, 39, 233, 77, 244, 150, 152, 203, 241, 172, 169, 190, 125, 135, 71, 37, 95, 2, 132, 1, 33, 78, 15, 240, 170, 87, 141, 114, 185, 88, 252, 37, 177, 216, 29, 22, 215, 213, 47, 100, 102, 217, 74],
        out_len: 674,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 100, 101, 99, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 203, 169, 202, 77, 76, 73, 77, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 202, 201, 76, 202, 1, 202, 65, 121, 0, 249, 198, 11, 110],
        out_len: 39,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 105, 110, 102, 111, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: true,
        out_zlib: &[120, 218, 77, 143, 65, 107, 195, 48, 12, 133, 239, 254, 21, 239, 184, 65, 227, 220, 75, 41, 185, 180, 163, 48, 216, 232, 40, 27, 27, 61, 120, 68, 141, 204, 28, 203, 216, 202, 90, 242, 235, 231, 244, 180, 219, 247, 36, 241, 61, 116, 42, 110, 160, 53, 186, 215, 227, 203, 83, 135, 175, 166, 97, 10, 233, 188, 192, 47, 229, 226, 37, 86, 222, 31, 158, 119, 103, 107, 173, 121, 99, 185, 194, 199, 139, 228, 209, 105, 221, 161, 168, 100, 234, 235, 8, 202, 4, 27, 230, 209, 225, 226, 3, 129, 201, 245, 148, 173, 121, 247, 202, 136, 130, 69, 177, 130, 100, 92, 153, 226, 61, 193, 23, 52, 43, 228, 122, 88, 53, 46, 246, 46, 47, 162, 52, 169, 53, 230, 72, 73, 178, 226, 123, 26, 10, 84, 176, 185, 205, 157, 78, 63, 206, 69, 111, 37, 15, 91, 60, 212, 198, 93, 28, 130, 47, 188, 72, 247, 62, 198, 138, 143, 214, 124, 124, 226, 164, 62, 20, 176, 140, 132, 116, 255, 109, 195, 170, 169, 172, 219, 246, 159, 162, 189, 205, 237, 214, 252, 1, 136, 154, 84, 132],
        out_len: 253,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 105, 110, 102, 111, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 203, 169, 202, 77, 204, 204, 75, 203, 87, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 122, 73, 7, 220],
        out_len: 26,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 105, 110, 102, 111, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 203, 169, 202, 77, 204, 204, 75, 203, 183, 82, 200, 204, 43, 75, 204, 201, 76, 81, 200, 47, 40, 201, 204, 207, 83, 208, 213, 85, 80, 207, 80, 231, 2, 0, 197, 232, 10, 181],
        err_len: 32,
    },
    Wave31Doc {
        key: &[108, 122, 109, 97, 105, 110, 102, 111, 0, 45, 86],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 203, 169, 202, 77, 204, 204, 75, 203, 183, 82, 200, 204, 43, 75, 204, 201, 76, 81, 200, 47, 40, 201, 204, 207, 83, 208, 213, 85, 80, 15, 83, 231, 2, 0, 197, 178, 10, 163],
        err_len: 32,
    },
    Wave31Doc {
        key: &[120, 122, 100, 105, 102, 102, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 144, 79, 107, 195, 48, 12, 197, 239, 249, 20, 239, 214, 75, 49, 172, 199, 49, 198, 96, 127, 32, 80, 214, 49, 182, 83, 233, 193, 141, 229, 68, 180, 177, 130, 229, 176, 172, 159, 126, 118, 210, 209, 139, 36, 172, 167, 223, 51, 239, 91, 109, 75, 247, 152, 46, 142, 189, 199, 126, 247, 241, 85, 239, 222, 15, 198, 24, 188, 213, 219, 215, 59, 236, 75, 219, 28, 170, 103, 233, 7, 27, 233, 250, 154, 100, 30, 54, 107, 140, 202, 161, 69, 234, 136, 35, 198, 208, 100, 85, 36, 85, 114, 104, 36, 36, 10, 73, 193, 190, 172, 127, 145, 175, 171, 219, 222, 0, 181, 95, 32, 96, 133, 244, 156, 18, 185, 117, 145, 134, 82, 224, 249, 76, 138, 102, 177, 117, 184, 121, 219, 224, 170, 101, 242, 81, 122, 252, 116, 220, 116, 243, 197, 63, 156, 37, 192, 75, 236, 109, 130, 142, 222, 243, 132, 206, 42, 142, 148, 193, 154, 34, 15, 67, 118, 175, 170, 23, 185, 194, 89, 37, 40, 206, 124, 34, 172, 74, 8, 43, 56, 33, 205, 255, 91, 178, 208, 217, 186, 240, 213, 246, 132, 76, 202, 236, 171, 50, 99, 62, 105, 144, 152, 112, 28, 91, 45, 169, 60, 76, 151, 167, 52, 158, 172, 13, 108, 36, 182, 143, 166, 250, 3, 60, 123, 118, 117],
        out_len: 353,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 105, 102, 102, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 201, 76, 75, 83, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 101, 42, 7, 7],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 100, 105, 102, 102, 0, 45, 104],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 65, 14, 130, 48, 16, 70, 225, 189, 167, 248, 119, 172, 202, 108, 52, 49, 114, 2, 142, 49, 208, 86, 27, 202, 12, 153, 130, 10, 167, 7, 116, 243, 242, 22, 31, 125, 212, 6, 250, 133, 133, 243, 90, 82, 161, 239, 230, 110, 245, 189, 190, 146, 168, 141, 156, 211, 22, 60, 245, 153, 229, 233, 76, 117, 166, 165, 24, 117, 73, 14, 230, 83, 140, 15, 180, 242, 62, 144, 135, 44, 99, 23, 12, 26, 161, 83, 48, 22, 95, 26, 204, 182, 162, 250, 67, 56, 247, 10, 121, 170, 16, 213, 112, 222, 101, 7, 0, 240, 44, 66],
        err_len: 124,
    },
    Wave31Doc {
        key: &[120, 122, 100, 105, 102, 102, 0, 45, 86],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 65, 14, 130, 48, 16, 70, 225, 189, 167, 248, 119, 172, 202, 108, 52, 49, 114, 2, 142, 49, 208, 86, 27, 202, 12, 153, 130, 10, 167, 7, 116, 243, 242, 22, 31, 125, 212, 6, 250, 133, 133, 243, 90, 82, 161, 239, 230, 110, 245, 189, 190, 146, 168, 141, 156, 211, 22, 60, 245, 153, 229, 233, 76, 117, 166, 165, 24, 117, 73, 14, 230, 83, 140, 15, 180, 242, 62, 144, 135, 44, 99, 23, 12, 26, 161, 83, 48, 22, 95, 26, 204, 182, 162, 250, 67, 56, 247, 10, 121, 170, 16, 213, 112, 222, 101, 7, 0, 240, 44, 66],
        err_len: 124,
    },
    Wave31Doc {
        key: &[120, 122, 99, 109, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 144, 79, 107, 195, 48, 12, 197, 239, 249, 20, 239, 214, 75, 49, 172, 199, 49, 198, 96, 127, 32, 80, 214, 49, 182, 83, 233, 193, 77, 228, 68, 180, 182, 130, 229, 176, 172, 159, 126, 118, 210, 209, 139, 36, 172, 167, 223, 51, 239, 91, 109, 71, 247, 152, 46, 141, 31, 176, 223, 125, 124, 213, 187, 247, 131, 49, 6, 111, 245, 246, 245, 14, 251, 210, 54, 135, 234, 89, 252, 96, 35, 93, 95, 147, 204, 195, 102, 141, 81, 57, 116, 72, 61, 113, 196, 24, 154, 172, 138, 164, 74, 45, 26, 9, 137, 66, 82, 176, 43, 235, 95, 228, 235, 234, 182, 55, 64, 237, 22, 8, 88, 33, 158, 83, 162, 118, 93, 164, 161, 20, 56, 62, 147, 162, 89, 108, 91, 220, 188, 109, 104, 171, 101, 114, 81, 60, 126, 122, 110, 250, 249, 226, 31, 206, 18, 224, 36, 122, 155, 160, 163, 115, 60, 161, 183, 138, 35, 101, 176, 166, 200, 195, 144, 221, 171, 234, 69, 174, 112, 86, 9, 138, 51, 159, 8, 171, 156, 193, 10, 173, 144, 230, 239, 45, 81, 232, 236, 92, 240, 106, 61, 33, 131, 50, 122, 17, 102, 200, 39, 13, 18, 19, 142, 99, 167, 37, 147, 135, 233, 242, 148, 198, 147, 181, 129, 141, 196, 238, 209, 84, 127, 210, 238, 117, 106],
        out_len: 350,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 109, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 206, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 92, 107, 6, 174],
        out_len: 23,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 99, 109, 112, 0, 45, 104],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 65, 14, 130, 48, 16, 70, 225, 189, 167, 248, 119, 172, 202, 108, 52, 33, 122, 2, 143, 49, 208, 34, 141, 237, 76, 51, 5, 20, 78, 47, 178, 121, 121, 139, 143, 62, 106, 111, 58, 195, 194, 105, 171, 177, 210, 119, 119, 183, 182, 107, 175, 36, 106, 153, 83, 220, 131, 167, 33, 177, 188, 156, 169, 206, 180, 84, 163, 62, 202, 193, 134, 92, 238, 120, 202, 122, 24, 15, 89, 114, 31, 12, 58, 66, 75, 48, 22, 95, 31, 152, 109, 67, 115, 58, 56, 55, 133, 84, 26, 140, 106, 248, 223, 229, 7, 167, 222, 43, 144],
        err_len: 122,
    },
    Wave31Doc {
        key: &[120, 122, 99, 109, 112, 0, 45, 86],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 65, 14, 130, 48, 16, 70, 225, 189, 167, 248, 119, 172, 202, 108, 52, 33, 122, 2, 143, 49, 208, 34, 141, 237, 76, 51, 5, 20, 78, 47, 178, 121, 121, 139, 143, 62, 106, 111, 58, 195, 194, 105, 171, 177, 210, 119, 119, 183, 182, 107, 175, 36, 106, 153, 83, 220, 131, 167, 33, 177, 188, 156, 169, 206, 180, 84, 163, 62, 202, 193, 134, 92, 238, 120, 202, 122, 24, 15, 89, 114, 31, 12, 58, 66, 75, 48, 22, 95, 31, 152, 109, 67, 115, 58, 56, 55, 133, 84, 26, 140, 106, 248, 223, 229, 7, 167, 222, 43, 144],
        err_len: 122,
    },
    Wave31Doc {
        key: &[120, 122, 101, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 209, 124, 128, 136, 232, 161, 130, 32, 86, 164, 158, 74, 15, 177, 110, 99, 144, 102, 75, 54, 1, 245, 235, 109, 42, 232, 105, 96, 222, 236, 206, 92, 196, 88, 90, 226, 249, 38, 27, 104, 64, 93, 158, 170, 125, 121, 108, 180, 214, 168, 23, 212, 224, 180, 173, 170, 226, 124, 68, 189, 219, 31, 138, 108, 171, 3, 243, 3, 29, 7, 56, 47, 209, 248, 150, 4, 220, 253, 114, 206, 35, 222, 105, 148, 33, 69, 228, 27, 153, 35, 137, 243, 54, 219, 46, 168, 228, 91, 238, 135, 64, 34, 116, 67, 203, 62, 146, 143, 2, 215, 101, 252, 130, 9, 132, 63, 215, 74, 125, 231, 200, 4, 242, 95, 49, 61, 193, 200, 212, 63, 155, 22, 47, 138, 217, 152, 59, 211, 192, 33, 226, 154, 172, 32, 50, 86, 207, 247, 38, 166, 135, 49, 222, 105, 14, 118, 173, 213, 7, 198, 6, 77, 25],
        out_len: 232,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 101, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 77, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 217, 7, 129],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 101, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 45, 202, 49, 14, 194, 48, 12, 64, 209, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 8, 96, 130, 69, 176, 35, 59, 85, 105, 79, 95, 64, 44, 95, 127, 120, 56, 169, 61, 241, 151, 36, 169, 204, 206, 142, 239, 37, 236, 251, 99, 191, 67, 81, 123, 165, 194, 11, 221, 240, 90, 146, 228, 96, 170, 13, 71, 55, 188, 176, 124, 24, 101, 163, 26, 161, 176, 16, 12, 135, 109, 132, 33, 194, 153, 221, 89, 50, 212, 212, 26, 153, 156, 160, 217, 12, 221, 223, 66, 8, 15, 42, 181, 131, 187, 26, 124, 111, 179, 2, 122, 82, 44, 147],
        err_len: 128,
    },
    Wave31Doc {
        key: &[120, 122, 101, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 77, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 217, 7, 129],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 102, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 209, 124, 128, 136, 232, 161, 5, 65, 84, 164, 158, 74, 15, 177, 110, 99, 40, 102, 75, 54, 1, 245, 235, 109, 42, 232, 105, 96, 222, 236, 206, 92, 196, 88, 90, 226, 249, 238, 108, 160, 1, 245, 241, 84, 237, 142, 135, 70, 107, 141, 122, 65, 13, 78, 219, 170, 42, 206, 7, 212, 229, 110, 95, 100, 91, 237, 153, 123, 116, 28, 224, 188, 68, 227, 91, 18, 112, 247, 203, 57, 143, 120, 167, 81, 134, 20, 145, 111, 100, 142, 36, 206, 219, 108, 187, 160, 146, 111, 249, 49, 4, 18, 161, 27, 90, 246, 145, 124, 20, 184, 46, 227, 23, 76, 32, 252, 185, 86, 234, 59, 71, 38, 144, 255, 138, 121, 16, 140, 76, 253, 179, 105, 241, 162, 156, 141, 185, 51, 13, 28, 34, 174, 201, 10, 34, 99, 245, 124, 111, 98, 234, 141, 241, 78, 115, 176, 107, 173, 62, 199, 11, 77, 27],
        out_len: 232,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 102, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 75, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 240, 7, 130],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 102, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 45, 202, 61, 14, 194, 48, 12, 64, 225, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 8, 197, 13, 22, 198, 137, 236, 32, 218, 158, 158, 31, 177, 60, 189, 225, 195, 87, 177, 59, 254, 146, 52, 201, 226, 236, 56, 175, 97, 223, 31, 251, 29, 106, 177, 71, 18, 94, 233, 138, 163, 36, 205, 193, 74, 105, 248, 116, 195, 11, 235, 135, 77, 217, 168, 70, 16, 86, 130, 225, 176, 141, 48, 68, 56, 179, 59, 107, 134, 154, 90, 35, 211, 19, 52, 91, 160, 251, 91, 8, 225, 70, 82, 59, 152, 138, 193, 247, 54, 111, 122, 172, 44, 149],
        err_len: 128,
    },
    Wave31Doc {
        key: &[120, 122, 102, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 75, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 240, 7, 130],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 209, 124, 128, 136, 232, 161, 130, 32, 90, 74, 61, 149, 30, 98, 221, 198, 32, 102, 75, 54, 1, 245, 235, 109, 42, 232, 105, 96, 222, 236, 206, 156, 197, 88, 90, 226, 249, 182, 129, 6, 52, 167, 178, 222, 159, 142, 173, 214, 26, 205, 130, 90, 148, 219, 186, 46, 170, 35, 154, 221, 254, 80, 100, 91, 29, 152, 239, 232, 57, 192, 121, 137, 198, 119, 36, 224, 254, 151, 115, 30, 241, 70, 163, 12, 41, 34, 223, 200, 28, 73, 156, 183, 217, 118, 65, 37, 223, 241, 99, 8, 36, 66, 87, 116, 236, 35, 249, 40, 112, 125, 198, 47, 152, 64, 248, 115, 173, 212, 119, 142, 76, 32, 255, 21, 243, 32, 24, 153, 250, 103, 121, 241, 108, 12, 85, 52, 112, 136, 184, 36, 43, 136, 140, 213, 243, 189, 137, 233, 110, 140, 119, 154, 131, 93, 107, 245, 1, 148, 155, 76, 34],
        out_len: 228,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 102, 211, 7, 28],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 61, 14, 194, 48, 12, 64, 225, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 8, 96, 130, 69, 176, 35, 59, 85, 105, 79, 95, 126, 150, 167, 55, 124, 56, 169, 61, 241, 151, 36, 169, 204, 206, 142, 239, 37, 236, 251, 99, 191, 67, 81, 123, 165, 194, 11, 221, 240, 90, 146, 228, 96, 170, 13, 71, 55, 188, 176, 124, 88, 54, 170, 17, 10, 11, 193, 112, 216, 70, 24, 34, 156, 217, 157, 37, 67, 77, 173, 145, 201, 9, 154, 205, 208, 253, 41, 132, 240, 160, 82, 59, 184, 171, 193, 247, 54, 43, 27, 219, 43, 201],
        err_len: 126,
    },
    Wave31Doc {
        key: &[120, 122, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 102, 211, 7, 28],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 108, 101, 115, 115, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 77, 141, 177, 10, 194, 64, 16, 68, 251, 251, 138, 233, 210, 200, 125, 128, 136, 216, 40, 4, 130, 17, 209, 42, 88, 156, 113, 19, 67, 146, 219, 227, 118, 3, 33, 95, 239, 69, 44, 236, 6, 230, 205, 155, 187, 184, 150, 182, 152, 151, 129, 68, 80, 149, 151, 91, 94, 158, 31, 214, 90, 84, 167, 188, 56, 174, 201, 20, 93, 79, 200, 86, 32, 219, 224, 57, 41, 56, 80, 116, 74, 96, 15, 125, 19, 38, 95, 243, 24, 98, 234, 233, 133, 154, 189, 146, 87, 1, 55, 201, 138, 191, 102, 245, 137, 53, 166, 12, 218, 177, 23, 184, 72, 223, 185, 184, 145, 224, 4, 13, 199, 223, 75, 130, 174, 20, 56, 106, 122, 107, 5, 202, 216, 205, 203, 65, 167, 222, 57, 223, 89, 142, 237, 222, 154, 15, 126, 45, 62, 106],
        out_len: 185,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 108, 101, 115, 115, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 202, 73, 45, 46, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 103, 129, 7, 37],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 108, 101, 115, 115, 0, 45, 104],
        rc: 127,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 189, 145, 81, 10, 194, 48, 16, 68, 255, 61, 197, 94, 160, 93, 197, 182, 74, 110, 19, 147, 181, 44, 38, 187, 146, 164, 88, 123, 122, 99, 65, 188, 64, 233, 207, 48, 3, 195, 188, 143, 193, 151, 166, 7, 174, 98, 197, 134, 119, 230, 140, 243, 210, 244, 237, 181, 237, 80, 52, 69, 27, 120, 33, 143, 46, 88, 25, 155, 164, 90, 112, 202, 9, 111, 44, 181, 22, 40, 103, 3, 129, 133, 160, 63, 87, 179, 70, 167, 49, 90, 241, 32, 90, 224, 174, 147, 248, 3, 110, 197, 232, 12, 20, 202, 197, 128, 1, 150, 66, 35, 37, 160, 249, 153, 106, 131, 85, 190, 150, 92, 161, 237, 120, 195, 105, 95, 222, 229, 184, 51, 111, 48, 117, 148, 220, 239, 185, 255, 99, 31, 63, 5, 191, 21],
        err_len: 534,
    },
    Wave31Doc {
        key: &[120, 122, 108, 101, 115, 115, 0, 45, 86],
        rc: 127,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 189, 145, 81, 10, 194, 48, 16, 68, 255, 61, 197, 94, 160, 93, 197, 182, 74, 110, 19, 147, 181, 44, 38, 187, 146, 164, 88, 123, 122, 99, 65, 188, 64, 233, 207, 48, 3, 195, 188, 143, 193, 151, 166, 7, 174, 98, 197, 134, 119, 230, 140, 243, 210, 244, 237, 181, 237, 80, 52, 69, 27, 120, 33, 143, 46, 88, 25, 155, 164, 90, 112, 202, 9, 111, 44, 181, 22, 40, 103, 3, 129, 133, 160, 63, 87, 179, 70, 167, 49, 90, 241, 32, 90, 224, 174, 147, 248, 3, 110, 197, 232, 12, 20, 202, 197, 128, 1, 150, 66, 35, 37, 160, 249, 153, 106, 131, 85, 190, 150, 92, 161, 237, 120, 195, 105, 95, 222, 229, 184, 51, 111, 48, 117, 148, 220, 239, 185, 255, 99, 31, 63, 5, 191, 21],
        err_len: 534,
    },
    Wave31Doc {
        key: &[120, 122, 109, 111, 114, 101, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 77, 204, 177, 10, 194, 48, 20, 133, 225, 61, 79, 113, 182, 46, 146, 7, 16, 17, 23, 133, 66, 177, 69, 116, 42, 14, 177, 94, 99, 41, 205, 13, 185, 55, 80, 250, 244, 54, 155, 219, 129, 255, 240, 61, 196, 121, 218, 99, 89, 103, 78, 132, 190, 237, 238, 117, 123, 125, 90, 107, 209, 95, 234, 230, 92, 150, 105, 198, 137, 80, 149, 67, 181, 195, 43, 43, 56, 82, 114, 74, 224, 0, 253, 18, 114, 24, 120, 142, 137, 68, 232, 141, 129, 131, 82, 80, 1, 127, 54, 21, 127, 165, 120, 98, 141, 185, 81, 228, 164, 27, 228, 5, 202, 56, 44, 235, 73, 243, 228, 92, 24, 45, 39, 127, 180, 230, 7, 90, 226, 50, 53],
        out_len: 148,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 109, 111, 114, 101, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 202, 205, 47, 74, 85, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 103, 75, 7, 33],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[120, 122, 109, 111, 114, 101, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 193, 13, 131, 48, 12, 0, 192, 63, 83, 120, 129, 196, 15, 104, 133, 50, 4, 59, 164, 193, 109, 44, 140, 45, 57, 160, 22, 166, 47, 226, 115, 175, 195, 175, 249, 130, 55, 89, 179, 28, 141, 27, 254, 206, 240, 136, 99, 28, 80, 205, 215, 44, 124, 210, 140, 69, 178, 126, 130, 155, 109, 184, 55, 199, 23, 235, 213, 86, 115, 74, 32, 172, 4, 207, 62, 65, 168, 9, 38, 131, 182, 151, 10, 111, 22, 2, 115, 152, 217, 169, 108, 230, 71, 247, 7, 234, 100, 37, 53],
        err_len: 106,
    },
    Wave31Doc {
        key: &[120, 122, 109, 111, 114, 101, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 49, 14, 131, 48, 12, 0, 192, 189, 175, 240, 7, 130, 135, 182, 8, 229, 17, 140, 236, 105, 48, 96, 97, 108, 201, 1, 81, 120, 61, 136, 229, 166, 195, 221, 124, 198, 135, 164, 73, 142, 194, 5, 255, 103, 248, 86, 77, 245, 65, 53, 95, 146, 240, 73, 61, 102, 73, 58, 6, 55, 91, 113, 43, 142, 63, 214, 187, 45, 230, 20, 65, 88, 9, 234, 119, 132, 208, 69, 104, 13, 202, 150, 39, 24, 88, 8, 204, 161, 103, 167, 188, 154, 31, 175, 11, 232, 90, 37, 35],
        err_len: 106,
    },
    Wave31Doc {
        key: &[108, 122, 100, 105, 102, 102, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 144, 79, 107, 195, 48, 12, 197, 239, 249, 20, 239, 214, 75, 49, 172, 199, 49, 198, 96, 127, 32, 80, 214, 49, 182, 83, 233, 193, 141, 229, 68, 52, 177, 130, 229, 176, 174, 159, 126, 118, 210, 209, 139, 36, 172, 167, 223, 51, 239, 91, 109, 75, 247, 232, 47, 142, 189, 199, 126, 247, 241, 85, 239, 222, 15, 198, 24, 188, 213, 219, 215, 59, 236, 75, 219, 28, 170, 103, 25, 70, 27, 233, 250, 154, 100, 30, 54, 107, 76, 202, 161, 69, 234, 136, 35, 166, 208, 100, 85, 36, 85, 114, 104, 36, 36, 10, 73, 193, 190, 172, 127, 145, 175, 171, 219, 222, 0, 181, 95, 32, 96, 133, 12, 156, 18, 185, 117, 145, 134, 82, 224, 185, 39, 69, 179, 216, 58, 220, 188, 109, 112, 213, 50, 249, 40, 3, 126, 58, 110, 186, 249, 226, 31, 206, 18, 224, 37, 14, 54, 65, 39, 239, 249, 140, 206, 42, 142, 148, 193, 154, 34, 143, 99, 118, 175, 170, 23, 185, 194, 89, 37, 40, 122, 62, 17, 86, 37, 132, 21, 156, 144, 230, 255, 45, 89, 232, 108, 93, 248, 106, 7, 66, 38, 101, 246, 85, 153, 49, 159, 52, 74, 76, 56, 78, 173, 150, 84, 30, 206, 151, 167, 52, 157, 172, 13, 108, 36, 182, 143, 166, 250, 3, 44, 67, 118, 105],
        out_len: 353,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 100, 105, 102, 102, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 201, 76, 75, 83, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 101, 42, 7, 7],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 100, 105, 102, 102, 0, 45, 104],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 61, 14, 194, 48, 12, 134, 225, 157, 83, 124, 91, 167, 212, 11, 72, 8, 78, 192, 49, 92, 146, 64, 132, 107, 87, 78, 91, 104, 78, 207, 223, 242, 234, 29, 30, 122, 154, 63, 232, 23, 86, 150, 173, 150, 74, 175, 22, 14, 253, 177, 223, 147, 154, 143, 44, 165, 165, 72, 87, 97, 189, 5, 55, 155, 105, 169, 78, 67, 81, 146, 22, 75, 206, 39, 92, 116, 253, 160, 8, 93, 198, 33, 57, 44, 195, 166, 228, 172, 177, 158, 49, 251, 134, 238, 15, 17, 194, 61, 201, 212, 33, 155, 227, 123, 187, 55, 252, 181, 44, 42],
        err_len: 124,
    },
    Wave31Doc {
        key: &[108, 122, 100, 105, 102, 102, 0, 45, 86],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 61, 14, 194, 48, 12, 134, 225, 157, 83, 124, 91, 167, 212, 11, 72, 8, 78, 192, 49, 92, 146, 64, 132, 107, 87, 78, 91, 104, 78, 207, 223, 242, 234, 29, 30, 122, 154, 63, 232, 23, 86, 150, 173, 150, 74, 175, 22, 14, 253, 177, 223, 147, 154, 143, 44, 165, 165, 72, 87, 97, 189, 5, 55, 155, 105, 169, 78, 67, 81, 146, 22, 75, 206, 39, 92, 116, 253, 160, 8, 93, 198, 33, 57, 44, 195, 166, 228, 172, 177, 158, 49, 251, 134, 238, 15, 17, 194, 61, 201, 212, 33, 155, 227, 123, 187, 55, 252, 181, 44, 42],
        err_len: 124,
    },
    Wave31Doc {
        key: &[108, 122, 99, 109, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 144, 79, 107, 195, 48, 12, 197, 239, 249, 20, 239, 214, 75, 49, 172, 199, 49, 198, 96, 127, 32, 80, 214, 49, 182, 83, 233, 193, 77, 228, 68, 52, 182, 130, 229, 176, 174, 159, 126, 118, 210, 209, 139, 36, 172, 167, 223, 51, 239, 91, 109, 71, 247, 24, 46, 141, 31, 177, 223, 125, 124, 213, 187, 247, 131, 49, 6, 111, 245, 246, 245, 14, 251, 210, 54, 135, 234, 89, 252, 104, 35, 93, 95, 147, 204, 195, 102, 141, 73, 57, 116, 72, 61, 113, 196, 20, 154, 172, 138, 164, 74, 45, 26, 9, 137, 66, 82, 176, 43, 235, 95, 228, 235, 234, 182, 55, 64, 237, 22, 8, 88, 33, 158, 83, 162, 118, 93, 164, 161, 20, 56, 30, 72, 209, 44, 182, 45, 110, 222, 54, 180, 213, 50, 185, 40, 30, 63, 61, 55, 253, 124, 241, 15, 103, 9, 112, 18, 189, 77, 208, 201, 57, 62, 163, 183, 138, 35, 101, 176, 166, 200, 227, 152, 221, 171, 234, 69, 174, 112, 86, 9, 138, 129, 79, 132, 85, 206, 96, 133, 86, 72, 243, 247, 150, 40, 116, 118, 46, 120, 181, 158, 144, 65, 25, 189, 8, 51, 228, 147, 70, 137, 9, 199, 169, 211, 146, 201, 195, 249, 242, 148, 166, 147, 181, 129, 141, 196, 238, 209, 84, 127, 194, 218, 117, 94],
        out_len: 350,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 109, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 206, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 92, 107, 6, 174],
        out_len: 23,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 99, 109, 112, 0, 45, 104],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 61, 14, 131, 48, 12, 64, 225, 189, 167, 240, 198, 20, 188, 180, 82, 85, 78, 192, 49, 12, 9, 109, 132, 99, 71, 14, 180, 37, 167, 231, 103, 121, 122, 195, 135, 63, 181, 25, 175, 144, 16, 111, 37, 22, 252, 87, 247, 104, 159, 237, 29, 69, 45, 17, 199, 26, 60, 142, 76, 242, 118, 166, 186, 224, 90, 12, 135, 40, 200, 117, 76, 249, 5, 189, 124, 15, 227, 65, 214, 52, 4, 3, 157, 64, 115, 48, 18, 95, 58, 88, 108, 131, 230, 114, 224, 220, 39, 112, 110, 96, 82, 131, 243, 110, 59, 163, 214, 43, 120],
        err_len: 122,
    },
    Wave31Doc {
        key: &[108, 122, 99, 109, 112, 0, 45, 86],
        rc: 2,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 202, 61, 14, 131, 48, 12, 64, 225, 189, 167, 240, 198, 20, 188, 180, 82, 85, 78, 192, 49, 12, 9, 109, 132, 99, 71, 14, 180, 37, 167, 231, 103, 121, 122, 195, 135, 63, 181, 25, 175, 144, 16, 111, 37, 22, 252, 87, 247, 104, 159, 237, 29, 69, 45, 17, 199, 26, 60, 142, 76, 242, 118, 166, 186, 224, 90, 12, 135, 40, 200, 117, 76, 249, 5, 189, 124, 15, 227, 65, 214, 52, 4, 3, 157, 64, 115, 48, 18, 95, 58, 88, 108, 131, 230, 114, 224, 220, 39, 112, 110, 96, 82, 131, 243, 110, 59, 163, 214, 43, 120],
        err_len: 122,
    },
    Wave31Doc {
        key: &[108, 122, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 209, 124, 128, 136, 232, 65, 65, 16, 149, 82, 79, 165, 135, 88, 183, 49, 84, 179, 37, 155, 128, 246, 235, 109, 20, 244, 52, 48, 111, 118, 103, 206, 98, 44, 205, 113, 31, 108, 160, 30, 213, 241, 84, 238, 142, 135, 90, 107, 141, 106, 70, 53, 78, 235, 178, 220, 20, 7, 84, 219, 221, 126, 147, 109, 181, 103, 238, 208, 114, 128, 243, 18, 141, 111, 72, 192, 237, 47, 231, 60, 226, 141, 70, 233, 83, 68, 190, 145, 41, 146, 56, 111, 179, 237, 130, 74, 190, 225, 71, 31, 72, 132, 174, 104, 216, 71, 242, 81, 224, 218, 140, 95, 48, 129, 240, 231, 90, 169, 239, 28, 249, 128, 252, 87, 204, 131, 96, 228, 211, 63, 201, 139, 39, 99, 168, 160, 158, 67, 196, 37, 89, 65, 100, 44, 158, 195, 42, 166, 206, 24, 239, 52, 7, 187, 212, 234, 13, 138, 63, 76, 22],
        out_len: 228,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 102, 211, 7, 28],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 37, 202, 49, 14, 194, 48, 12, 64, 209, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 8, 52, 4, 11, 99, 71, 118, 42, 104, 78, 143, 128, 229, 235, 13, 31, 95, 106, 15, 252, 37, 73, 226, 213, 201, 241, 221, 195, 126, 60, 142, 59, 20, 181, 103, 98, 234, 121, 198, 43, 39, 41, 193, 84, 27, 46, 110, 120, 33, 65, 238, 197, 114, 141, 192, 36, 25, 166, 195, 54, 194, 20, 225, 76, 238, 36, 5, 106, 106, 45, 155, 156, 160, 217, 10, 195, 127, 133, 16, 238, 153, 235, 0, 55, 53, 248, 106, 243, 1, 23, 151, 43, 177],
        err_len: 126,
    },
    Wave31Doc {
        key: &[108, 122, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 102, 211, 7, 28],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 101, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 209, 124, 128, 136, 232, 161, 130, 32, 42, 165, 158, 138, 135, 88, 183, 49, 84, 179, 37, 155, 128, 246, 235, 53, 21, 244, 52, 48, 111, 118, 103, 78, 98, 44, 205, 113, 31, 200, 6, 234, 81, 31, 142, 213, 246, 176, 63, 107, 173, 81, 207, 232, 140, 227, 186, 170, 138, 114, 143, 122, 179, 221, 21, 217, 86, 59, 230, 14, 45, 7, 56, 47, 209, 248, 134, 4, 220, 254, 114, 206, 35, 222, 232, 35, 125, 138, 200, 55, 50, 69, 18, 231, 109, 182, 93, 80, 201, 55, 252, 232, 3, 137, 208, 21, 13, 251, 72, 62, 10, 92, 155, 241, 11, 38, 16, 254, 92, 43, 245, 157, 35, 35, 200, 127, 197, 60, 8, 70, 198, 254, 201, 184, 120, 86, 76, 62, 185, 146, 122, 14, 17, 151, 100, 5, 145, 177, 120, 14, 171, 152, 58, 99, 188, 211, 28, 236, 82, 171, 55, 187, 122, 77, 13],
        out_len: 232,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 101, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 77, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 217, 7, 129],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 101, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 45, 202, 49, 14, 194, 48, 12, 64, 209, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 48, 212, 4, 11, 227, 68, 78, 42, 104, 78, 143, 64, 44, 95, 111, 248, 248, 202, 254, 192, 95, 200, 72, 215, 42, 21, 223, 61, 236, 199, 227, 184, 67, 203, 254, 36, 149, 206, 51, 94, 149, 44, 5, 207, 185, 225, 82, 29, 47, 98, 168, 157, 147, 115, 137, 160, 98, 12, 211, 97, 27, 97, 138, 112, 150, 90, 197, 18, 20, 106, 141, 221, 78, 208, 124, 133, 225, 255, 66, 8, 119, 214, 50, 192, 45, 59, 124, 181, 249, 0, 117, 234, 44, 123],
        err_len: 128,
    },
    Wave31Doc {
        key: &[108, 122, 101, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 77, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 217, 7, 129],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 102, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 69, 142, 193, 10, 194, 48, 16, 68, 239, 249, 138, 185, 121, 177, 249, 0, 17, 209, 131, 130, 32, 85, 164, 158, 138, 135, 88, 183, 49, 84, 179, 37, 155, 128, 250, 245, 54, 21, 244, 52, 48, 111, 118, 103, 78, 98, 44, 205, 112, 127, 183, 54, 80, 143, 122, 127, 168, 182, 251, 242, 172, 181, 70, 93, 208, 25, 135, 85, 85, 173, 143, 37, 234, 205, 118, 183, 206, 182, 218, 49, 119, 104, 57, 192, 121, 137, 198, 55, 36, 224, 246, 151, 115, 30, 241, 70, 131, 244, 41, 34, 223, 200, 20, 73, 156, 183, 217, 118, 65, 37, 223, 240, 163, 15, 36, 66, 87, 52, 236, 35, 249, 40, 112, 109, 198, 47, 152, 64, 248, 115, 173, 212, 119, 142, 140, 32, 255, 21, 243, 32, 24, 25, 251, 39, 227, 226, 98, 51, 25, 114, 71, 234, 57, 68, 92, 146, 21, 68, 198, 252, 249, 94, 198, 212, 25, 227, 157, 230, 96, 23, 90, 125, 0, 188, 127, 77, 15],
        out_len: 232,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 102, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 75, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 240, 7, 130],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 102, 103, 114, 101, 112, 0, 45, 104],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 45, 202, 49, 14, 194, 48, 12, 64, 209, 157, 83, 120, 235, 148, 90, 69, 128, 80, 56, 3, 135, 8, 144, 6, 11, 99, 71, 118, 42, 104, 78, 143, 64, 44, 95, 111, 248, 248, 82, 123, 224, 47, 73, 18, 175, 78, 142, 239, 30, 246, 227, 113, 220, 161, 168, 61, 19, 83, 207, 55, 188, 114, 146, 18, 76, 181, 225, 226, 134, 23, 18, 228, 62, 23, 203, 53, 2, 147, 100, 152, 14, 219, 8, 83, 132, 51, 185, 147, 20, 168, 169, 181, 108, 114, 130, 102, 43, 12, 255, 23, 66, 184, 103, 174, 3, 204, 106, 240, 213, 230, 3, 118, 68, 44, 125],
        err_len: 128,
    },
    Wave31Doc {
        key: &[108, 122, 102, 103, 114, 101, 112, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 74, 75, 47, 74, 45, 80, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 112, 240, 7, 130],
        out_len: 25,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 111, 114, 101, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 77, 140, 193, 10, 194, 48, 16, 5, 239, 249, 138, 119, 235, 69, 242, 1, 34, 226, 69, 161, 80, 172, 136, 158, 138, 135, 88, 215, 88, 218, 102, 75, 118, 3, 37, 95, 175, 185, 121, 27, 152, 97, 238, 226, 60, 109, 49, 229, 153, 35, 161, 107, 47, 183, 186, 61, 63, 172, 181, 232, 78, 117, 115, 44, 100, 154, 97, 36, 84, 37, 168, 54, 120, 38, 5, 47, 20, 157, 18, 56, 64, 63, 132, 20, 122, 158, 151, 72, 34, 244, 66, 207, 65, 41, 168, 128, 223, 88, 51, 254, 76, 249, 137, 53, 230, 74, 11, 71, 253, 141, 188, 64, 25, 187, 53, 31, 52, 141, 206, 133, 193, 114, 244, 123, 107, 190, 84, 70, 50, 41],
        out_len: 148,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 111, 114, 101, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 202, 205, 47, 74, 85, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 103, 75, 7, 33],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 109, 111, 114, 101, 0, 45, 104],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 196, 193, 13, 131, 48, 12, 0, 192, 63, 83, 120, 129, 224, 7, 45, 66, 25, 162, 59, 132, 224, 54, 86, 141, 45, 57, 160, 146, 76, 95, 137, 123, 28, 254, 204, 191, 120, 151, 52, 73, 171, 92, 241, 234, 225, 57, 46, 227, 3, 213, 124, 79, 194, 157, 54, 204, 146, 244, 19, 220, 236, 192, 179, 58, 174, 172, 40, 125, 55, 167, 8, 194, 74, 48, 79, 17, 66, 137, 240, 50, 168, 103, 46, 240, 102, 33, 48, 135, 141, 157, 242, 97, 222, 134, 63, 232, 48, 37, 41],
        err_len: 106,
    },
    Wave31Doc {
        key: &[108, 122, 109, 111, 114, 101, 0, 45, 86],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 29, 196, 49, 14, 131, 48, 12, 0, 192, 157, 87, 248, 3, 193, 3, 20, 85, 121, 68, 71, 246, 144, 152, 214, 170, 177, 37, 7, 84, 200, 235, 145, 122, 195, 225, 207, 252, 139, 255, 146, 38, 185, 42, 87, 60, 91, 120, 244, 207, 126, 68, 53, 223, 146, 112, 163, 130, 89, 146, 190, 131, 155, 237, 120, 84, 199, 133, 21, 165, 109, 230, 20, 65, 88, 9, 166, 33, 66, 152, 35, 188, 12, 234, 145, 63, 176, 178, 16, 152, 67, 97, 167, 188, 155, 95, 221, 13, 230, 38, 37, 23],
        err_len: 106,
    },
    Wave31Doc {
        key: &[108, 122, 108, 101, 115, 115, 0, 45, 45, 104, 101, 108, 112],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 77, 141, 177, 10, 194, 64, 16, 68, 251, 251, 138, 233, 210, 200, 125, 128, 136, 216, 40, 4, 130, 17, 209, 42, 88, 156, 113, 19, 67, 146, 219, 227, 118, 3, 33, 95, 239, 69, 44, 236, 6, 222, 204, 188, 187, 184, 150, 182, 24, 150, 129, 68, 80, 149, 151, 91, 94, 158, 31, 214, 90, 84, 167, 188, 56, 174, 201, 20, 93, 79, 200, 214, 66, 182, 193, 115, 82, 112, 160, 232, 148, 192, 30, 250, 38, 76, 190, 230, 49, 196, 196, 233, 133, 154, 189, 146, 87, 1, 55, 152, 23, 252, 145, 245, 79, 172, 49, 101, 208, 142, 189, 192, 69, 250, 206, 197, 141, 4, 39, 104, 56, 254, 44, 169, 116, 165, 192, 81, 147, 173, 21, 40, 99, 55, 47, 7, 157, 122, 231, 124, 103, 57, 182, 123, 107, 62, 117, 213, 62, 94],
        out_len: 185,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 108, 101, 115, 115, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 0,
        full_prog: false,
        out_zlib: &[120, 218, 171, 168, 202, 73, 45, 46, 86, 208, 136, 136, 82, 8, 45, 201, 204, 41, 214, 84, 48, 213, 179, 208, 51, 225, 2, 0, 103, 129, 7, 37],
        out_len: 24,
        err_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        err_len: 0,
    },
    Wave31Doc {
        key: &[108, 122, 108, 101, 115, 115, 0, 45, 104],
        rc: 127,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 189, 145, 81, 10, 194, 48, 16, 68, 255, 61, 197, 94, 160, 93, 197, 182, 74, 110, 19, 147, 181, 4, 147, 93, 217, 164, 88, 123, 122, 99, 65, 188, 64, 233, 207, 48, 3, 195, 188, 143, 193, 151, 232, 3, 87, 177, 108, 227, 59, 135, 140, 243, 210, 244, 237, 181, 237, 144, 69, 147, 141, 97, 33, 143, 46, 90, 30, 27, 21, 41, 56, 101, 197, 91, 96, 140, 75, 164, 156, 13, 196, 192, 4, 253, 185, 154, 53, 58, 73, 201, 178, 7, 150, 2, 119, 153, 216, 31, 112, 43, 70, 103, 160, 80, 46, 6, 12, 4, 46, 52, 146, 2, 205, 79, 173, 141, 32, 252, 181, 228, 10, 109, 199, 27, 78, 251, 242, 46, 199, 157, 121, 131, 169, 163, 228, 126, 207, 253, 31, 251, 0, 1, 241, 190, 217],
        err_len: 534,
    },
    Wave31Doc {
        key: &[108, 122, 108, 101, 115, 115, 0, 45, 86],
        rc: 127,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 189, 145, 81, 10, 194, 48, 16, 68, 255, 61, 197, 94, 160, 93, 197, 182, 74, 110, 19, 147, 181, 4, 147, 93, 217, 164, 88, 123, 122, 99, 65, 188, 64, 233, 207, 48, 3, 195, 188, 143, 193, 151, 232, 3, 87, 177, 108, 227, 59, 135, 140, 243, 210, 244, 237, 181, 237, 144, 69, 147, 141, 97, 33, 143, 46, 90, 30, 27, 21, 41, 56, 101, 197, 91, 96, 140, 75, 164, 156, 13, 196, 192, 4, 253, 185, 154, 53, 58, 73, 201, 178, 7, 150, 2, 119, 153, 216, 31, 112, 43, 70, 103, 160, 80, 46, 6, 12, 4, 46, 52, 146, 2, 205, 79, 173, 141, 32, 252, 181, 228, 10, 109, 199, 27, 78, 251, 242, 46, 199, 157, 121, 131, 169, 163, 228, 126, 207, 253, 31, 251, 0, 1, 241, 190, 217],
        err_len: 534,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 103, 114, 101, 112, 0, 45, 45, 104, 101, 108, 112],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 171, 42, 46, 73, 73, 47, 74, 45, 176, 82, 200, 205, 44, 46, 206, 204, 75, 87, 40, 72, 44, 41, 73, 45, 202, 227, 2, 0, 139, 8, 9, 240],
        err_len: 26,
    },
    Wave31Doc {
        key: &[122, 115, 116, 100, 103, 114, 101, 112, 0, 45, 45, 118, 101, 114, 115, 105, 111, 110],
        rc: 1,
        full_prog: false,
        out_zlib: &[120, 218, 3, 0, 0, 0, 0, 1],
        out_len: 0,
        err_zlib: &[120, 218, 171, 42, 46, 73, 73, 47, 74, 45, 176, 82, 200, 205, 44, 46, 206, 204, 75, 87, 40, 72, 44, 41, 73, 45, 202, 227, 2, 0, 139, 8, 9, 240],
        err_len: 26,
    },
];
