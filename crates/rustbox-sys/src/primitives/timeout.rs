//! Synchronous signal handling keeps all child state in the monitor's sole thread.
use super::{Sys, errno};
use crate::sandbox;
use core::{mem::MaybeUninit, ptr, time::Duration};

pub(super) enum Launch<'a> {
    Command(&'a [u8]),
    Part(&'a super::process_more::Program, u32),
}

pub enum TimeoutOutcome {
    ExecFailed(i32),
    ForkFailed(i32),
    WaitFailed(i32),
    Exited {
        timed_out: bool,
        code: i32,
    },
    Signaled {
        timed_out: bool,
        sig: i32,
        coredump: bool,
    },
}

pub(super) fn clock() -> Result<Duration, i32> {
    let mut now = MaybeUninit::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, now.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    let now = unsafe { now.assume_init() };
    Ok(Duration::new(now.tv_sec as u64, now.tv_nsec as u32))
}

fn deadline(interval: Option<(u64, u32)>) -> Result<Option<Duration>, i32> {
    interval
        .map(|(s, ns)| Ok(clock()?.saturating_add(Duration::new(s, ns))))
        .transpose()
}
fn fork_child() -> i32 {
    unsafe { libc::fork() }
}
fn reap(child: i32, flags: i32) -> Result<Option<i32>, i32> {
    wait(child, flags).map(|v| v.map(|(_, s)| s))
}
fn wait(child: i32, flags: i32) -> Result<Option<(i32, i32)>, i32> {
    loop {
        let mut status = 0;
        let n = unsafe { libc::waitpid(child, &mut status, flags) };
        if n >= 0 {
            return Ok((n > 0).then_some((n, status)));
        }
        if errno() != libc::EINTR {
            return Err(errno());
        }
    }
}

impl Sys {
    pub fn getpid(&self) -> i32 {
        unsafe { libc::getpid() }
    }
    pub fn run_with_timeout(
        &self,
        argv: &[&[u8]],
        interval: Option<(u64, u32)>,
        mut grace: Option<(u64, u32)>,
        sig: i32,
        foreground: bool,
        verbose: bool,
        mut notify: impl FnMut(i32),
    ) -> TimeoutOutcome {
        use TimeoutOutcome::*;
        let me = self.getpid();
        if !foreground && unsafe { libc::getpgrp() } != me && unsafe { libc::setpgid(0, 0) } < 0 {
            return ForkFailed(errno());
        }
        let mut set = unsafe { core::mem::zeroed::<libc::sigset_t>() };
        let mut orig = MaybeUninit::uninit();
        if unsafe { libc::sigprocmask(libc::SIG_BLOCK, ptr::null(), orig.as_mut_ptr()) } < 0 {
            return ForkFailed(errno());
        }
        let orig = unsafe { orig.assume_init() };
        for n in [
            libc::SIGCHLD,
            libc::SIGALRM,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGHUP,
            libc::SIGTERM,
            libc::SIGPIPE,
            libc::SIGUSR1,
            libc::SIGUSR2,
            libc::SIGILL,
            libc::SIGTRAP,
            libc::SIGABRT,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGSEGV,
            libc::SIGXCPU,
            libc::SIGXFSZ,
            libc::SIGSYS,
            libc::SIGVTALRM,
            libc::SIGPROF,
            libc::SIGPOLL,
            libc::SIGPWR,
            libc::SIGSTKFLT,
            sig,
        ]
        .into_iter()
        .chain(libc::SIGRTMIN()..=libc::SIGRTMAX())
        {
            if matches!(n, 0 | libc::SIGKILL | libc::SIGSTOP) {
                continue;
            }
            let mut sa = MaybeUninit::uninit();
            if unsafe { libc::sigaction(n, ptr::null(), sa.as_mut_ptr()) } < 0 {
                return ForkFailed(errno());
            }
            let forced = matches!(n, libc::SIGCHLD | libc::SIGALRM);
            if forced
                || (unsafe { libc::sigismember(&orig, n) } == 0
                    && (n == sig || unsafe { sa.assume_init() }.sa_sigaction != libc::SIG_IGN))
            {
                unsafe { libc::sigaddset(&mut set, n) };
            }
        }
        if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &set, ptr::null_mut()) } < 0 {
            return ForkFailed(errno());
        }
        // A caller ignoring SIGCHLD must not cause the kernel to auto-reap our child.
        for n in [libc::SIGCHLD, libc::SIGALRM, sig] {
            if !matches!(n, 0 | libc::SIGSTOP | libc::SIGKILL)
                && unsafe { libc::signal(n, libc::SIG_DFL) } == libc::SIG_ERR
            {
                return ForkFailed(errno());
            }
        }
        let child = fork_child();
        if child < 0 {
            return ForkFailed(errno());
        }
        if child == 0 {
            // The CLI is single threaded. No allocator or libc lock can be held by another thread.
            if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, sig, 0, 0, 0) } < 0
                || unsafe { libc::getppid() } != me
            {
                crate::stream::exit(125);
            }
            let mut mask = orig;
            unsafe { libc::sigdelset(&mut mask, libc::SIGALRM) };
            if unsafe { libc::sigprocmask(libc::SIG_SETMASK, &mask, ptr::null_mut()) } < 0 {
                crate::stream::exit(125);
            }
            for n in [libc::SIGTTIN, libc::SIGTTOU] {
                unsafe { libc::signal(n, libc::SIG_DFL) };
            }
            return ExecFailed(self.execvp(argv[0], argv));
        }

        let mut reporter = 0;
        let mut supervise = || -> Result<TimeoutOutcome, i32> {
            // Only the child owns inherited pipe ends after fork.
            crate::close_extra_fds(&[]).map_err(|_| errno())?;
            for n in [libc::SIGTTIN, libc::SIGTTOU] {
                unsafe { libc::signal(n, libc::SIG_IGN) };
            }
            let mut end = deadline(interval)?;
            if verbose {
                // The command already has its original descriptors. Only the
                // monitor uses fd 1 for one-byte, nonblocking notifications.
                let mut pipe = [-1; 2];
                if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
                    return Err(errno());
                }
                let (read, write) = (crate::Fd(pipe[0]), crate::Fd(pipe[1]));
                reporter = fork_child();
                if reporter == 0 {
                    drop(write);
                    unsafe { libc::close(0); libc::close(1); }
                    if sandbox::for_streams(&[], None).is_err() {
                        crate::stream::exit(125);
                    }
                    let mut byte = 0u8;
                    loop {
                        let n = unsafe { libc::read(read.0, (&mut byte as *mut u8).cast(), 1) };
                        if n == 1 {
                            notify(i32::from(byte));
                        } else if n == 0 || errno() != libc::EINTR {
                            crate::stream::exit(if n == 0 { 0 } else { 125 });
                        }
                    }
                }
                // Move only the writer out of reach of group-wide SIGKILL.
                if reporter < 0 || unsafe { libc::setpgid(reporter, reporter) } < 0
                    || unsafe { libc::fcntl(write.0, libc::F_SETFL, libc::O_NONBLOCK) } < 0
                    || unsafe { libc::dup2(write.0, 1) } < 0
                {
                    return Err(errno());
                }
            }
            sandbox::for_timeout(child, me, !foreground, reporter).map_err(|_| libc::EPERM)?;
            let mut timed_out = false;
            let mut alarm = sig;
            loop {
                if let Some(status) = reap(child, libc::WNOHANG)? {
                    if libc::WIFEXITED(status) {
                        return Ok(Exited {
                            timed_out,
                            code: libc::WEXITSTATUS(status),
                        });
                    }
                    let sig = libc::WTERMSIG(status);
                    if !timed_out {
                        let mut one = unsafe { core::mem::zeroed::<libc::sigset_t>() };
                        unsafe {
                            libc::sigaddset(&mut one, sig);
                            libc::signal(sig, libc::SIG_DFL);
                            libc::sigprocmask(libc::SIG_UNBLOCK, &one, ptr::null_mut());
                            libc::kill(me, sig);
                        }
                    }
                    return Ok(Signaled {
                        timed_out,
                        sig,
                        coredump: libc::WCOREDUMP(status),
                    });
                }
                let remaining = match end {
                    Some(t) => Some(t.saturating_sub(clock()?)),
                    None => None,
                };
                let time = remaining.map(|d| libc::timespec {
                    tv_sec: d.as_secs().min(i64::MAX as u64) as i64,
                    tv_nsec: d.subsec_nanos().into(),
                });
                let mut info = MaybeUninit::uninit();
                let received = unsafe {
                    libc::sigtimedwait(&set, info.as_mut_ptr(), time.as_ref().map_or(ptr::null(), |t| t))
                };
                let signal = if received < 0 {
                    match errno() {
                        libc::EINTR => continue,
                        libc::EAGAIN => libc::SIGALRM,
                        e => return Err(e),
                    }
                } else {
                    if received == libc::SIGCHLD || unsafe { info.assume_init().si_pid() } == me {
                        continue;
                    }
                    received
                };
                let sent = if signal == libc::SIGALRM {
                    timed_out = true;
                    end = None;
                    alarm
                } else {
                    signal
                };
                if let Some(delay) = grace.take() {
                    end = deadline(Some(delay))?;
                    alarm = libc::SIGKILL;
                }
                if verbose {
                    let _ = crate::write_all(1, &[sent as u8]);
                }
                unsafe {
                    libc::kill(child, sent);
                    if !foreground {
                        libc::kill(-me, sent);
                        if !matches!(sent, libc::SIGKILL | libc::SIGCONT) {
                            libc::kill(child, libc::SIGCONT);
                            libc::kill(-me, libc::SIGCONT);
                        }
                    }
                }
            }
        };
        let outcome = match supervise() {
            Ok(status) => status,
            Err(e) => {
                // No other thread or handler reaps this child. An unreaped PID cannot be reused.
                if e != libc::ECHILD {
                    unsafe { libc::kill(child, libc::SIGKILL) };
                    let _ = reap(child, 0);
                }
                WaitFailed(e)
            }
        };
        if reporter > 0 {
            unsafe { libc::close(1) };
            let _ = reap(reporter, 0);
        }
        outcome
    }
}

impl Sys {
    // The pipe closes on exec or child exit. Publish setup errors in
    // shared memory so a failed write cannot look like a successful exec.
    pub fn spawn_search(
        &self,
        args: &[alloc::vec::Vec<u8>],
        cwd: Option<&[u8]>,
        input: Option<bool>,
    ) -> Result<i32, i32> {
        let argv = args.iter().map(|s| s.as_slice()).collect::<alloc::vec::Vec<_>>();
        let file = *argv.first().ok_or(libc::EINVAL)?;
        self.spawn(Launch::Command(file), &argv, cwd, input, None)
    }

    pub fn run_command(&self, argv: &[&[u8]]) -> Result<i32, i32> {
        self.run_as(Launch::Command(*argv.first().ok_or(libc::EINVAL)?), argv)
    }
    pub(super) fn run_as(&self, file: Launch<'_>, argv: &[&[u8]]) -> Result<i32, i32> {
        let pid = self.spawn(file, argv, None, None, None)?;
        let status = reap(pid, 0)?.ok_or(libc::ECHILD)?;
        Ok(if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            128 + libc::WTERMSIG(status)
        })
    }

    // Drain before waiting so a child can write more than one pipe buffer.
    // A read error closes the reader and still reaps the child.
    pub fn run_shell(&self, command: &[u8], capture: bool) -> Result<(i32, alloc::vec::Vec<u8>), i32> {
        self.capture(b"/bin/sh", &[b"sh", b"-c", command], capture, false)
    }

    pub fn lookup_addresses(&self,name:&[u8],v6:bool)->Result<(i32,alloc::vec::Vec<u8>),i32>{
        self.capture(b"/proc/self/exe",&[b"dig",b"+short",name,if v6 {b"AAAA"}else{b"A"}],true,false)
    }

    pub fn command_output(&self, args:&[&[u8]], merge_stderr:bool) -> Result<(i32,alloc::vec::Vec<u8>),i32>{
        self.capture(*args.first().ok_or(libc::EINVAL)?,args,true,merge_stderr)
    }

    fn capture(&self,file:&[u8],args:&[&[u8]],capture:bool,merge:bool)->Result<(i32,alloc::vec::Vec<u8>),i32>{
        let (mut reader, writer) = if capture {
            let (rx, tx) = crate::rewrite::pipe()?;
            (Some(rx), Some(tx))
        } else {
            (None, None)
        };
        let pid = self.spawn(Launch::Command(file), args, None, merge.then_some(false),
                             writer.map(|fd| (fd, merge, &mut reader)))?;
        let limit=if merge {1<<20} else {128<<20};
        let bytes = reader.map(|fd| super::read_limited(crate::stream::Reader(Some(fd)),limit)).transpose();
        let status = reap(pid, 0)?.ok_or(libc::ECHILD)?;
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            libc::WTERMSIG(status) << 8
        };
        Ok((code, bytes?.unwrap_or_default()))
    }

    fn spawn(&self, file: Launch<'_>, argv: &[&[u8]], cwd: Option<&[u8]>, input: Option<bool>,
             output: Option<(crate::Fd, bool, &mut Option<crate::Fd>)>) -> Result<i32, i32> {
        self.env_change_signals(&[(libc::SIGCHLD, 1)], &[], &[])
            .map_err(|e| e.0)?;
        use core::sync::atomic::{AtomicI32, Ordering};
        let (rx, tx) = crate::rewrite::pipe()?;
        // One zero-initialized word per launch, shared only across this
        // fork. The child loses the mapping on exec or exit.
        let page = unsafe {
            libc::mmap(ptr::null_mut(), size_of::<AtomicI32>(), libc::PROT_READ | libc::PROT_WRITE,
                       libc::MAP_ANONYMOUS | libc::MAP_SHARED, -1, 0)
        };
        if page == libc::MAP_FAILED {
            return Err(errno());
        }
        let reply = ExecReply(page.cast());
        if reply.0.is_null() {
            return Err(libc::ENOMEM);
        }
        let pid = fork_child();
        if pid < 0 {
            return Err(errno());
        }
        if pid == 0 {
            drop(rx);
            let result = (|| {
                if let Some(d) = cwd {
                    self.chdir(d)?;
                }
                if let Some(tty) = input {
                    super::Redirect::input(tty, libc::O_RDONLY)?.to(0)?;
                }
                if let Some((fd, merge, _)) = output.as_ref() {
                    super::redirect(fd.0, 1)?;
                    if *merge {super::redirect(fd.0,2)?;}
                }
                Ok::<_, i32>(match file {
                    Launch::Command(name) => self.execvp(name, argv),
                    Launch::Part(program, mask) => program.exec(argv, mask)?,
                })
            })();
            let e = result.unwrap_or_else(|e| e);
            unsafe { (*reply.0).store(e, Ordering::Release) };
            crate::stream::exit(126)
        }
        let reader = match output {
            Some((writer, _, reader)) => {
                drop(writer);
                Some(reader)
            }
            None => None,
        };
        drop(tx);
        let error = loop {
            match self.read_fd(rx.0, &mut [0]) {
                Ok(0) => break unsafe { (*reply.0).load(Ordering::Acquire) },
                Err(libc::EINTR) => continue,
                _ => break libc::EIO,
            }
        };
        if error == 0 {
            return Ok(pid);
        }
        // Exec may have succeeded despite a failed status read. Close
        // the undrained pipe before waiting for a blocked writer.
        if let Some(reader) = reader {
            drop(reader.take());
        }
        reap(pid, 0)?;
        Err(error)
    }
    pub fn wait_any_child(&self, nohang: bool) -> Result<Option<(i32, TimeoutOutcome)>, i32> {
        Ok(wait(-1, if nohang { libc::WNOHANG } else { 0 })?.map(|(pid, s)| {
            let o = if libc::WIFEXITED(s) {
                TimeoutOutcome::Exited {
                    timed_out: false,
                    code: libc::WEXITSTATUS(s),
                }
            } else {
                TimeoutOutcome::Signaled {
                    timed_out: false,
                    sig: libc::WTERMSIG(s),
                    coredump: libc::WCOREDUMP(s),
                }
            };
            (pid, o)
        }))
    }
}

struct ExecReply(*mut core::sync::atomic::AtomicI32);

impl Drop for ExecReply {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0.cast(), size_of::<core::sync::atomic::AtomicI32>()) };
    }
}
