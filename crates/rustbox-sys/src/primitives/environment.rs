//! Environment records and explicit process replacement for the env applet.
use super::{Sys, errno};
use crate::stream;
use alloc::{ffi::CString, vec::Vec};
use core::{ffi::CStr, mem::MaybeUninit, ptr};
unsafe extern "C" {
    static environ: *const *const libc::c_char;
}
impl Sys {
    pub fn inherited_env(key: &[u8]) -> Option<Vec<u8>> {
        let mut p = unsafe { environ };
        while !p.is_null() && !unsafe { *p }.is_null() {
            let entry = unsafe { CStr::from_ptr(*p) }.to_bytes();
            if entry.starts_with(key) && entry.get(key.len()) == Some(&b'=') {
                return Some(entry[key.len() + 1..].to_vec());
            }
            p = unsafe { p.add(1) };
        }
        None
    }
    fn visit_entries(mut visit: impl FnMut(&[u8])) {
        // musl supplies a null-terminated table of live strings. These processes
        // never mutate environ and construct the child's table separately.
        let mut p = unsafe { environ };
        while !p.is_null() && !unsafe { *p }.is_null() {
            visit(unsafe { CStr::from_ptr(*p) }.to_bytes());
            p = unsafe { p.add(1) };
        }
    }
    pub fn env_raw_entries(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        Self::visit_entries(|entry| out.push(entry.to_vec()));
        out
    }
    pub fn execvp(&self, file: &[u8], args: &[&[u8]]) -> i32 {
        let env = self.env_raw_entries();
        let entries = env.iter().map(Vec::as_slice).collect::<Vec<_>>();
        self.execvp_raw_env(file, args, &entries)
    }
    pub fn get_niceness(&self) -> Result<i32, i32> {
        super::process_more::Priority::Process.get(0)
    }
    pub fn set_niceness(&self, priority: i32) -> Result<(), i32> {
        super::process_more::Priority::Process.set(0, priority)
    }
    pub fn drop_exec_caps(&self) -> Result<(), alloc::string::String> {
        crate::sandbox::limit_caps(crate::Startup::Ordinary)
    }
    pub fn set_hostname(&self, name: &[u8]) -> Result<(), i32> {
        if unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn for_each_env(mut visit: impl FnMut(&[u8], &[u8])) {
        Self::visit_entries(|entry| {
            if let Some(i) = entry.iter().position(|&b| b == b'=') {
                visit(&entry[..i], &entry[i + 1..]);
            }
        });
    }
    pub fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        Self::for_each_env(|k, v| out.push((k.to_vec(), v.to_vec())));
        out
    }
    /// Enumerate a configuration include directory before sealing the inputs.
    pub fn include_files(&self, dir: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
        let path = crate::path(dir).map_err(|_| libc::EINVAL)?;
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if raw < 0 { return Err(crate::errno()); }
        let fd = crate::Fd(raw);
        super::attributes::dir_entries(fd.0)
    }
    pub fn include_reader(&self, name: &[u8]) -> Result<stream::Reader, i32> {
        stream::file_reader(name)
    }
    pub fn env_file(&self, name: &[u8]) -> Result<Vec<u8>, i32> {
        let input = stream::named_reader(name).map_err(|_| libc::EIO)?;
        super::read_contents(input)
    }
    pub fn chdir(&self, dir: &[u8]) -> Result<(), i32> {
        let d = CString::new(dir).map_err(|_| libc::EINVAL)?;
        if unsafe { libc::chdir(d.as_ptr()) } < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }
    /// Iterate the same PATH spellings for command lookup and execution.
    pub fn candidates<'a>(file: &'a [u8], path: &'a [u8]) -> impl Iterator<Item = Vec<u8>> + 'a {
        let explicit = file.contains(&b'/');
        path.split(|&b| b == b':').take(if explicit { 1 } else { usize::MAX }).map(move |dir| {
            let mut name = Vec::new();
            if !explicit && !dir.is_empty() {
                name.extend(dir);
                name.push(b'/');
            }
            name.extend(file);
            name
        })
    }
    pub fn executable(&self, name: &[u8]) -> bool {
        self.paths.as_ref().and_then(|p| p.pin(name, true).ok()).is_some_and(|inode| {
            inode.metadata().is_ok_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFREG)
                && inode.check_access(libc::X_OK).is_ok()
        })
    }
    pub fn execvp_raw_env(&self, file: &[u8], args: &[&[u8]], env: &[&[u8]]) -> i32 {
        if file.is_empty() {
            return libc::ENOENT;
        }
        let strings = |values: &[&[u8]]| {
            values
                .iter()
                .map(|&v| CString::new(v))
                .collect::<Result<Vec<_>, _>>()
        };
        let (Ok(argv), Ok(envp)) = (strings(args), strings(env)) else {
            return libc::EINVAL;
        };
        let pointers = |v: &[CString]| {
            v.iter()
                .map(|s| s.as_ptr())
                .chain(core::iter::once(ptr::null()))
                .collect::<Vec<_>>()
        };
        let argv = pointers(&argv);
        let envp = pointers(&envp);
        let path = env
            .iter()
            .find_map(|e| e.strip_prefix(b"PATH="))
            .unwrap_or(b"/bin:/usr/bin");
        let explicit = file.contains(&b'/');
        let mut last = libc::ENOENT;
        for candidate in Self::candidates(file, path) {
            let Ok(exe) = CString::new(candidate) else {
                return libc::EINVAL;
            };
            unsafe { libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            let e = errno();
            if e == libc::ENOEXEC {
                let mut shell = alloc::vec![c"sh".as_ptr(), exe.as_ptr()];
                shell.extend_from_slice(&argv[1..]);
                unsafe { libc::execve(c"/bin/sh".as_ptr(), shell.as_ptr(), envp.as_ptr()) };
                return errno();
            }
            if explicit {
                return e;
            }
            match e {
                libc::EACCES => last = e,
                libc::ENOENT | libc::ENOTDIR => {}
                _ => return e,
            }
        }
        last
    }
    pub fn ignore_interrupts(&self) -> Result<(), i32> {
        self.env_change_signals(&[(libc::SIGINT, 2)], &[], &[])
            .map_err(|e| e.0)
    }
    pub fn env_change_signals(
        &self,
        actions: &[(i32, u8)],
        block: &[i32],
        unblock: &[i32],
    ) -> Result<(), (i32, i32, bool)> {
        for &(sig, mode) in actions {
            let mut action = MaybeUninit::uninit();
            let rc = unsafe { libc::sigaction(sig, ptr::null(), action.as_mut_ptr()) };
            if rc < 0 {
                if mode >= 3 {
                    continue;
                }
                return Err((errno(), sig, false));
            }
            let mut action = unsafe { action.assume_init() };
            action.sa_sigaction = if matches!(mode, 1 | 3) {
                libc::SIG_DFL
            } else {
                libc::SIG_IGN
            };
            if unsafe { libc::sigaction(sig, &action, ptr::null_mut()) } < 0 && mode < 3 {
                return Err((errno(), sig, false));
            }
        }
        if !block.is_empty() || !unblock.is_empty() {
            let mut mask = MaybeUninit::uninit();
            if unsafe { libc::sigprocmask(libc::SIG_BLOCK, ptr::null(), mask.as_mut_ptr()) } < 0 {
                return Err((errno(), 0, true));
            }
            let mut mask = unsafe { mask.assume_init() };
            for &sig in unblock {
                unsafe { libc::sigdelset(&mut mask, sig) };
            }
            for &sig in block {
                unsafe { libc::sigaddset(&mut mask, sig) };
            }
            if unsafe { libc::sigprocmask(libc::SIG_SETMASK, &mask, ptr::null_mut()) } < 0 {
                return Err((errno(), 0, true));
            }
        }
        Ok(())
    }
    pub fn env_apply_signals(
        &self,
        actions: &[(i32, u8)],
        block: &[i32],
        unblock: &[i32],
    ) -> Result<Vec<(i32, bool, bool)>, (i32, i32, bool)> {
        self.env_change_signals(actions, block, unblock)?;
        let mut mask = MaybeUninit::uninit();
        if unsafe { libc::sigprocmask(libc::SIG_BLOCK, ptr::null(), mask.as_mut_ptr()) } < 0 {
            return Err((errno(), 0, true));
        }
        let mask = unsafe { mask.assume_init() };
        let mut out = Vec::with_capacity(64);
        for sig in 1..=64 {
            let mut action = MaybeUninit::uninit();
            if unsafe { libc::sigaction(sig, ptr::null(), action.as_mut_ptr()) } == 0 {
                out.push((
                    sig,
                    unsafe { libc::sigismember(&mask, sig) } == 1,
                    unsafe { action.assume_init() }.sa_sigaction == libc::SIG_IGN,
                ))
            }
        }
        Ok(out)
    }
}

/// Descriptors used for terminal redirection are closed on a successful exec.
pub struct Redirect(crate::Fd);
impl Redirect {
    fn owned(fd: i32) -> Result<Self, i32> {
        if fd < 0 { Err(errno()) } else { Ok(Self(crate::Fd(fd))) }
    }
    pub fn save_stderr() -> Result<Self, i32> {
        Self::owned(unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 3) })
    }
    pub fn to(&self, target: i32) -> Result<(), i32> {
        redirect(self.0.0, target)
    }
    pub fn disable_stdin() -> Result<(), i32> {
        Self::input(false,libc::O_WRONLY)?.to(0)
    }
    pub(super) fn input(tty:bool,access:i32)->Result<Self,i32>{
        let path=if tty{c"/dev/tty"}else{c"/dev/null"};
        Self::owned(unsafe { libc::open(path.as_ptr(), access | libc::O_CLOEXEC) })
    }
    pub fn nohup_output(parent: &[u8]) -> Result<Self, i32> {
        let parent = CString::new(parent).map_err(|_| libc::EINVAL)?;
        let dir = Self::owned(unsafe { libc::open(parent.as_ptr(), super::entries::DIRECTORY) })?;
        let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC;
        let leaf = c"nohup.out".as_ptr();
        // This single-threaded command restores the mask before running the child.
        let mask = unsafe { libc::umask(0) };
        let new = Self::owned(unsafe { libc::openat(dir.0.0, leaf, flags | libc::O_CREAT | libc::O_EXCL, 0o600u32) });
        unsafe { libc::umask(mask) };
        if !matches!(new, Err(libc::EEXIST)) { return new; }
        let pin = Self::owned(unsafe { libc::openat(dir.0.0, leaf, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) })?;
        let st = crate::stat(pin.0.0).map_err(|_| libc::EIO)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 { return Err(libc::EACCES); }
        let path = crate::proc_fd_cstr(pin.0.0);
        Self::owned(unsafe { libc::open(path.as_ptr(), flags) })
    }
}

pub fn redirect(source: i32, target: i32) -> Result<(), i32> {
    if unsafe { libc::dup2(source, target) } < 0 { Err(errno()) } else { Ok(()) }
}

/// Keep the selected directory pinned from credential lookup through chroot.
pub struct NewRoot(crate::Fd);
impl NewRoot {
    pub fn pin(name: &[u8]) -> Result<Self, i32> {
        let p = CString::new(name).map_err(|_| libc::EINVAL)?;
        let fd = unsafe { libc::open(p.as_ptr(), super::entries::DIRECTORY) };
        if fd < 0 { Err(errno()) } else { Ok(Self(crate::Fd(fd))) }
    }
    pub fn current(&self) -> Result<bool, i32> {
        let root = Self::pin(b"/")?;
        let st = crate::stat(self.0.0).map_err(|_| errno())?;
        let old = crate::stat(root.0.0).map_err(|_| errno())?;
        Ok((st.st_dev, st.st_ino) == (old.st_dev, old.st_ino))
    }
    pub fn accounts(&self, groups: bool) -> Result<Vec<u8>,i32> {
        let name = if groups { b"etc/group".as_slice() } else { b"etc/passwd" };
        match stream::rooted_reader(&self.0,name).map_err(|_|libc::EACCES)? {
            Some(reader) => super::read_contents(reader),
            None => Ok(Vec::new()),
        }
    }
    pub fn enter(self, keep_cwd: bool) -> Result<(), i32> {
        // For --skip-chdir use the actual old root. Re-resolving a caller's
        // pathname after checking identity would permit a rename race.
        let path = if keep_cwd && self.current()? { c"/" } else {
            if keep_cwd { return Err(libc::EINVAL); }
            if unsafe { libc::fchdir(self.0.0) } != 0 { return Err(errno()); }
            c"."
        };
        if unsafe { libc::chroot(path.as_ptr()) } < 0 { return Err(errno()); }
        if !keep_cwd && unsafe { libc::chdir(c"/".as_ptr()) } < 0 { return Err(errno()); }
        Ok(())
    }
}
impl Sys {
    pub fn setgroups(&self, groups: &[u32]) -> Result<(),i32> {
        if unsafe { libc::setgroups(groups.len(),groups.as_ptr()) } < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn setgid(&self,gid: u32) -> Result<(),i32> {
        if unsafe { libc::setresgid(gid,gid,gid) } < 0 { Err(errno()) } else { Ok(()) }
    }
    pub fn setuid(&self,uid: u32) -> Result<(),i32> {
        if unsafe { libc::setresuid(uid,uid,uid) } < 0 { Err(errno()) } else { Ok(()) }
    }
}

/// Only the two conventional regular files below an account's pinned home.
pub struct LoginHome(crate::Fd);
impl LoginHome {
    pub fn pin(dir:&[u8])->Option<Self>{
        dir.starts_with(b"/").then(||crate::pin_directory(dir).ok().map(Self)).flatten()
    }
    pub fn profile(&self,plan:bool)->Option<stream::Reader>{
        stream::rooted_reader(&self.0,if plan {b".plan"}else{b".project"}).ok().flatten()
    }
}
pub struct LoginDevices(crate::Fd);
impl LoginDevices {
    pub fn pin()->Option<Self>{crate::pin_directory(b"/dev").ok().map(Self)}
    pub fn metadata(&self,tty:&[u8])->Option<(u32,u32,i64)>{
        let line=tty.splitn(2,|&c|c==b' ').last()?;
        let name=CString::new(line.strip_prefix(b"/dev/").unwrap_or(line)).ok()?;
        let mut how:libc::open_how=unsafe{core::mem::zeroed()};
        how.flags=(libc::O_PATH|libc::O_CLOEXEC) as u64;
        // devpts is commonly a separate mount below /dev.
        how.resolve=libc::RESOLVE_BENEATH|libc::RESOLVE_NO_MAGICLINKS;
        let fd=unsafe{libc::syscall(libc::SYS_openat2,self.0.0,name.as_ptr(),&how,size_of_val(&how))} as i32;
        if fd<0 {return None;}
        let fd=crate::Fd(fd);let s=crate::stat(fd.0).ok()?;
        (s.st_mode & libc::S_IFMT == libc::S_IFCHR).then_some((s.st_mode,s.st_gid,s.st_atime))
    }
}

impl Sys {
    pub fn tty_confirm(&self)->Result<bool,i32>{
        let input=Redirect::input(true,libc::O_RDONLY)?;
        let mut buf=[0;128];
        Ok(self.read_fd(input.0.0,&mut buf)?>0 && matches!(buf[0],b'y'|b'Y'))
    }
}
