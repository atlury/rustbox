//! Construct all argv, environment and descriptor state before fork.
use crate::{
    ChildSetup, cvt,
    fs::cpath,
    io::{Error, ErrorKind, File, Result},
};
use alloc::{ffi::CString, vec, vec::Vec};
use core::{ffi::CStr, ptr};
use libc as c;

pub fn id() -> u32 {
    unsafe { c::getpid() as u32 }
}
pub fn exit(code: i32) -> ! {
    unsafe { c::_exit(code) }
}

pub enum Stdio {
    Null,
    Pipe,
    Handle(File),
}
impl From<File> for Stdio {
    fn from(f: File) -> Self {
        Self::Handle(f)
    }
}

pub struct Child {
    pid: i32,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    stderr: Option<File>,
}
#[derive(Debug)]
pub struct Status(i32);
impl Status {
    pub fn code(&self) -> Option<i32> {
        c::WIFEXITED(self.0).then(|| c::WEXITSTATUS(self.0))
    }
    pub fn success(&self) -> bool {
        self.0 == 0
    }
}
impl core::fmt::Display for Status {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.code() {
            Some(code) => write!(f, "exit status {code}"),
            None => write!(f, "signal {}", c::WTERMSIG(self.0)),
        }
    }
}
impl Child {
    pub fn id(&self) -> u32 {
        self.pid as u32
    }
    pub fn wait(&mut self) -> Result<Status> {
        self.stdin = None;
        let mut status = 0;
        loop {
            match crate::wait_for_pid(self.pid, &mut status, 0) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                r => return r.map(|_| Status(status)),
            }
        }
    }
}

pub struct Command {
    args: Vec<Vec<u8>>,
    env: Vec<(Vec<u8>, Vec<u8>)>,
    dir: Option<Vec<u8>>,
    stdio: [Option<Stdio>; 3],
    pub(crate) setup: Option<ChildSetup>,
}
pub struct Output {
    pub status: Status,
    pub bytes: Vec<u8>,
}
fn pipe() -> Result<(File, File)> {
    crate::pipe2_flags(c::O_CLOEXEC).map(|(r, w)| (File(r), File(w)))
}
fn pointers(items: &[CString]) -> Vec<*const c::c_char> {
    items.iter().map(|a| a.as_ptr()).chain([ptr::null()]).collect()
}

impl Command {
    pub fn new(name: impl AsRef<[u8]>) -> Self {
        Self {
            args: vec![name.as_ref().to_vec()],
            env: Vec::new(),
            dir: None,
            stdio: [None, None, None],
            setup: None,
        }
    }
    pub fn arg(&mut self, v: impl AsRef<[u8]>) -> &mut Self {
        self.args.push(v.as_ref().to_vec());
        self
    }
    pub fn args(&mut self, values: impl IntoIterator<Item = impl AsRef<[u8]>>) -> &mut Self {
        for v in values {
            self.arg(v);
        }
        self
    }
    pub fn env(&mut self, key: &str, val: &str) -> &mut Self {
        self.env.push((key.as_bytes().to_vec(), val.as_bytes().to_vec()));
        self
    }
    pub fn current_dir(&mut self, p: impl AsRef<[u8]>) -> &mut Self {
        self.dir = Some(p.as_ref().to_vec());
        self
    }
    pub fn stdin(&mut self, f: impl Into<Stdio>) -> &mut Self {
        self.stdio[0] = Some(f.into());
        self
    }
    pub fn stdout(&mut self, f: Stdio) -> &mut Self {
        self.stdio[1] = Some(f);
        self
    }
    pub fn stderr(&mut self, f: Stdio) -> &mut Self {
        self.stdio[2] = Some(f);
        self
    }
    pub fn status(&mut self) -> Result<Status> {
        self.spawn()?.wait()
    }
    pub fn capture(&mut self, stderr: bool) -> Result<Output> {
        self.stdin(Stdio::Null).stdout(Stdio::Null).stderr(Stdio::Null);
        self.stdio[if stderr { 2 } else { 1 }] = Some(Stdio::Pipe);
        let mut child = self.spawn()?;
        let data =
            if stderr { child.stderr.take() } else { child.stdout.take() }.unwrap().read_bytes(usize::MAX);
        let status = child.wait()?;
        Ok(Output { status, bytes: data? })
    }
    pub fn spawn(&mut self) -> Result<Child> {
        let args = self.args.iter().map(cpath).collect::<Result<Vec<_>>>()?;
        let argv = pointers(&args);
        let dir = self.dir.as_ref().map(cpath).transpose()?;
        let mut envp: Vec<*const c::c_char> = Vec::new();
        let mut overrides: Vec<CString> = Vec::with_capacity(self.env.len());
        for (key, value) in &self.env {
            if key.is_empty() || key.contains(&b'=') {
                return Err(ErrorKind::InvalidInput.into());
            }
            let mut kv = Vec::with_capacity(key.len() + 1 + value.len());
            kv.extend_from_slice(key);
            kv.push(b'=');
            kv.extend_from_slice(value);
            overrides.push(cpath(kv)?);
        }
        unsafe extern "C" {
            static environ: *const *const c::c_char;
        }
        let mut inherited_path: Option<&[u8]> = None;
        // The init runtime never mutates environ. Borrow inherited entries without cloning.
        unsafe {
            let mut p = environ;
            while !p.is_null() && !(*p).is_null() {
                let entry = CStr::from_ptr(*p).to_bytes();
                let overridden = self.env.iter().any(|(k, _)| {
                    entry.len() > k.len()
                        && entry.starts_with(k)
                        && entry[k.len()] == b'='
                });
                if !overridden {
                    if inherited_path.is_none() {
                        inherited_path = entry.strip_prefix(b"PATH=");
                    }
                    envp.push(*p);
                }
                p = p.add(1);
            }
        }
        for ov in &overrides {
            if let Some(p) = ov.as_bytes().strip_prefix(b"PATH=") {
                inherited_path = Some(p);
            }
            envp.push(ov.as_ptr());
        }
        envp.push(core::ptr::null());
        let name = args[0].as_bytes();
        let executables = if name.contains(&b'/') {
            vec![args[0].clone()]
        } else {
            let path = inherited_path.unwrap_or(b"/usr/local/bin:/bin:/usr/bin");
            path.split(|&b| b == b':')
                .map(|p| cpath(crate::fs::Path::new(p).join(name)))
                .collect::<Result<Vec<_>>>()?
        };
        let mut ends = [None, None, None];
        let mut handles = [None, None, None];
        for (i, slot) in self.stdio.iter_mut().enumerate() {
            let Some(stream) = slot.take() else { continue };
            handles[i] = Some(match stream {
                Stdio::Null => File(crate::open_raw(c"/dev/null", c::O_RDWR | c::O_CLOEXEC)?),
                Stdio::Handle(f) => f,
                Stdio::Pipe => {
                    let (r, w) = pipe()?;
                    let (ours, theirs) = if i == 0 { (w, r) } else { (r, w) };
                    ends[i] = Some(ours);
                    theirs
                }
            });
        }
        let (reader, mut writer) = pipe()?;
        if self.setup.as_ref().is_some_and(|s| {
            (s.socket.is_some() && writer.0 == 3) || s.notify.is_some_and(|(_, target)| target == writer.0)
        }) {
            let min = self.setup.as_ref().and_then(|s| s.notify).map_or(4, |(_, n)| n.max(3) + 1);
            writer = File(crate::dup_cloexec_min(writer.0, min)?);
        }
        let pid = cvt(unsafe { c::fork() })?;
        if pid == 0 {
            let launch = || -> Result<()> {
                for (i, f) in handles.iter().enumerate() {
                    if let Some(f) = f {
                        crate::dup2_inheritable(f.0, i as i32)?;
                    }
                }
                if let Some(d) = dir.as_ref() {
                    cvt(unsafe { c::chdir(d.as_ptr()) })?;
                }
                if let Some(setup) = &self.setup {
                    setup.prepare()?
                } else {
                    crate::reset_child_signals()
                }
                let mut error = c::ENOENT;
                for p in &executables {
                    unsafe {
                        c::execve(p.as_ptr(), argv.as_ptr(), envp.as_ptr());
                    }
                    match crate::get_errno() {
                        c::ENOENT | c::ENOTDIR => (),
                        c::EACCES => error = c::EACCES,
                        n => return Err(Error::from_raw_os_error(n)),
                    }
                }
                Err(Error::from_raw_os_error(error))
            };
            let errno = launch().err().and_then(|e| e.raw_os_error()).unwrap_or(c::EIO);
            let _ = writer.write_all(&errno.to_ne_bytes());
            exit(127)
        }
        drop(writer);
        drop(handles);
        let [stdin, stdout, stderr] = ends;
        let mut child = Child { pid, stdin, stdout, stderr };
        let mut status = [0; 4];
        loop {
            match reader.read(&mut status) {
                Ok(0) => return Ok(child),
                Ok(4) => {
                    let _ = child.wait();
                    return Err(Error::from_raw_os_error(i32::from_ne_bytes(status)));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                _ => {
                    let _ = crate::kill_process(pid, c::SIGKILL);
                    let _ = child.wait();
                    return Err(Error::from_raw_os_error(c::EIO));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn spawn_reports_exec_failure_and_preserves_parent_environment() {
        let before = std::env::var_os("RUSTBOX_INIT_CHILD");
        let result = Command::new("sh")
            .args(["-c", "printf '%s:%s' \"$RUSTBOX_INIT_CHILD\" \"$PWD\""])
            .env("PATH", "/bin:/usr/bin")
            .env("RUSTBOX_INIT_CHILD", "child")
            .current_dir("/tmp")
            .capture(false)
            .unwrap();
        assert!(result.status.success());
        assert_eq!(result.bytes, b"child:/tmp");
        assert_eq!(std::env::var_os("RUSTBOX_INIT_CHILD"), before);
        assert!(
            matches!(Command::new("/no-such-rustbox-command").spawn(),Err(e) if e.kind()==ErrorKind::NotFound)
        );
        assert_eq!(Command::new("/bin/sh").args(["-c", "exit 127"]).status().unwrap().code(), Some(127));
    }

    #[test]
    fn pipe_closes_and_child_logs_reach_the_requested_stream() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "cat; printf diagnostic >&2"])
            .stdin(Stdio::Pipe)
            .stdout(Stdio::Pipe)
            .stderr(Stdio::Pipe)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"hello").unwrap();
        assert_eq!(child.stdout.take().unwrap().read_bytes(32).unwrap(), b"hello");
        assert_eq!(child.stderr.take().unwrap().read_bytes(32).unwrap(), b"diagnostic");
        assert!(child.wait().unwrap().success());
    }
}
