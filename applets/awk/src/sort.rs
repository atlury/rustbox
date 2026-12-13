//! In-process C-locale sort for Awk output pipes. No subprocess or shell.
use alloc::{string::String, vec::Vec};
use rustbox_primitive_core::sort_key::Order;

pub struct Pipe {
    order: Order,
    data: Vec<u8>,
    lines: usize,
}
impl Pipe {
    pub fn new(cmd: &str) -> Result<Self, String> {
        let mut words = cmd.split_ascii_whitespace();
        if words.next() != Some("sort") {
            return Err("only in-process sort is available".into());
        }
        let mut flags = Vec::new();
        let mut values = Vec::new();
        while let Some(word) = words.next() {
            let mut opts = word
                .strip_prefix('-')
                .filter(|s| !s.is_empty())
                .ok_or("expected sort option")?
                .as_bytes();
            while let Some((&key, rest)) = opts.split_first() {
                if matches!(key, b'k' | b't') {
                    values.push((
                        key,
                        if rest.is_empty() {
                            words.next().ok_or("missing sort argument")?.as_bytes()
                        } else {
                            rest
                        },
                    ));
                    break;
                }
                if !b"bdfinrsuV".contains(&key) {
                    return Err("unsupported sort option".into());
                }
                flags.push(key);
                opts = rest;
            }
        }
        Ok(Self {
            order: Order::new(&flags, &values)?,
            data: Vec::new(),
            lines: 0,
        })
    }
    pub fn append(&mut self, data: &[u8]) -> Result<(), String> {
        self.lines += data.iter().filter(|&&c| c == b'\n').count();
        let last = data.last().or_else(|| self.data.last());
        let unfinished = last.is_some_and(|&c| c != b'\n');
        if self.lines + usize::from(unfinished) > 262144 || self.data.len() + data.len() > 16 << 20
        {
            return Err("Awk sort pipe too large".into());
        }
        self.data.extend_from_slice(data);
        Ok(())
    }
    pub fn flush(self, mut send: impl FnMut(&[u8]) -> Result<(), String>) -> Result<(), String> {
        if self.data.is_empty() {
            return Ok(());
        }
        let mut rows: Vec<_> = self
            .data
            .strip_suffix(b"\n")
            .unwrap_or(&self.data)
            .split(|&c| c == b'\n')
            .collect();
        rows.sort_by(|a, b| self.order.compare(a, b));
        if self.order.unique {
            rows.dedup_by(|a, b| self.order.compare(a, b).is_eq())
        }
        let mut out = Vec::new();
        for row in rows {
            out.extend_from_slice(row);
            out.push(b'\n');
            if out.len() >= 32768 {
                send(&out)?;
                out.clear()
            }
        }
        send(&out)
    }
}
