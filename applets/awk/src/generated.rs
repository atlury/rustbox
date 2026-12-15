//! Virtual files for build generators. Only explicit operands leave the worker.
use crate::io::{Files, Lines, decode, encode};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use rustbox_primitive_core::fxhash::{FxMap, FxSet};

// POSIX mode supports literal commands in memory. Never delegate to a shell.
pub fn builtin(cmd: &str) -> Option<(u8, Vec<u8>)> {
    if !cmd.bytes().all(|c| c.is_ascii_alphanumeric() || b" \t./_:+,-".contains(&c))
        || rustbox_sys::primitives::Sys::inherited_env(b"POSIXLY_CORRECT").is_none()
    {
        return None;
    }
    let mut words = cmd.split_ascii_whitespace();
    match words.next()? {
        "true" => Some((0, Vec::new())),
        "false" => Some((1, Vec::new())),
        "echo" => {
            let args = words.map(str::as_bytes).collect::<Vec<_>>();
            Some((0, rustbox_primitive_core::echo::render_echo(&args, true)))
        }
        _ => None,
    }
}

#[derive(Default)]
pub struct Generated {
    outputs: Vec<String>,
    data: FxMap<String, Vec<u8>>,
    open: FxSet<String>,
    bytes: usize,
}
impl Generated {
    pub fn new(names: &[&[u8]]) -> Result<Self, String> {
        if names
            .iter()
            .any(|n| n.strip_suffix(b"T").is_some_and(|p| names.contains(&p)))
        {
            return Err("output conflicts with a generator temporary".into());
        }
        Ok(Self {
            outputs: names.iter().map(|s| decode(s)).collect(),
            ..Default::default()
        })
    }
    fn allowed(&self, name: &str) -> bool {
        self.outputs
            .iter()
            .any(|p| p == name || name.strip_suffix('T') == Some(p))
    }
    pub fn append(&mut self, name: &str, b: &[u8]) -> Result<(), String> {
        if !self.open.contains(name) {
            if !self.allowed(name) {
                return Err("output was not named with --generate".into());
            }
            self.open.insert(name.to_string());
            if let Some(old) = self.data.insert(name.to_string(), Vec::new()) {
                self.bytes -= old.len()
            }
        }
        self.bytes += b.len();
        if self.bytes > 16 << 20 {
            return Err("generated data exceeds 16 MiB".into());
        }
        self.data
            .get_mut(name)
            .ok_or("missing output buffer")?
            .extend_from_slice(b);
        Ok(())
    }
    pub fn close(&mut self, name: &str) -> bool {
        self.open.remove(name)
    }
    pub fn read(&self, name: &str) -> Option<Lines> {
        self.data.get(name).map(|data| Lines::memory(data.clone()))
    }
    pub fn finish(mut self) -> Result<Vec<Option<Vec<u8>>>, String> {
        let files = self
            .outputs
            .iter()
            .map(|name| self.data.remove(name))
            .collect();
        if !self.data.is_empty() {
            return Err("uncommitted generator temporary".into());
        }
        Ok(files)
    }
    pub fn operation(&mut self, files: &Files, cmd: &str) -> Result<bool, String> {
        let tokens: Vec<_> = cmd.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["test", flag @ ("-d" | "-f"), path]
                if path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._+-".contains(&c)) =>
            {
                files
                    .root
                    .as_ref()
                    .ok_or("test requires --build-root")?
                    .matches_type(&encode(path)?, *flag == "-d")
            }
            ["/bin/bash" | "/bin/sh", helper, src, dst, ">&2"]
                if matches!(
                    *helper,
                    "scripts/move-if-change"
                        | "../scripts/move-if-change"
                        | "./scripts/move-if-change"
                ) && src.strip_suffix('T') == Some(*dst)
                    && self.outputs.iter().any(|p| p == dst) =>
            {
                if self.open.contains(*src) || self.open.contains(*dst) {
                    return Err("close output before moving it".into());
                }
                let data = self.data.remove(*src).ok_or("missing temporary output")?;
                if let Some(old) = self.data.insert(dst.to_string(), data) {
                    self.bytes -= old.len()
                }
                Ok(true)
            }
            ["rm", "-f", path] if self.allowed(path) && self.data.contains_key(*path) => {
                self.close(path);
                if let Some(old) = self.data.remove(*path) {
                    self.bytes -= old.len()
                }
                Ok(true)
            }
            _ => Err("shell commands are unavailable".into()),
        }
    }
    pub fn flush(&mut self, name: &str, pipe: crate::sort::Pipe) -> Result<(), String> {
        if let Some((_, target)) = name.split_once(" > ") {
            self.append(target, &[])?;
            pipe.flush(|b| self.append(target, b))?;
            self.close(target);
            Ok(())
        } else {
            pipe.flush(|b| rustbox_sys::write_fd(1, b))
        }
    }
}
