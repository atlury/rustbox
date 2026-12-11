use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use rustbox_sys::stream::{BuildRoot, Operand, Reader};

// One scalar per input byte keeps field positions and regex offsets in the C locale.
pub fn decode(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}
pub fn encode(s: &str) -> Result<Vec<u8>, String> {
    s.chars()
        .map(|c| u8::try_from(c as u32).map_err(|_| "character outside byte locale".into()))
        .collect()
}

pub struct Files {
    pub named: BTreeMap<String, Operand>,
    pub root: Option<BuildRoot>,
}
impl Files {
    pub fn open(&self, name: &str) -> Result<Lines, String> {
        let reader = if let Some(op) = self.named.get(name) {
            op.open()?
        } else {
            self.root
                .as_ref()
                .ok_or("input was not explicitly named")?
                .open(&encode(name)?)?
        };
        Ok(Lines {
            reader,
            buf: Box::new([0; 8192]),
            start: 0,
            end: 0,
        })
    }
}
pub struct Lines {
    reader: Reader,
    buf: Box<[u8; 8192]>,
    start: usize,
    end: usize,
}
impl Lines {
    pub fn record(&mut self, separator: u8) -> Result<Option<String>, String> {
        let mut record = Vec::new();
        loop {
            if self.start == self.end {
                self.end = self.reader.read(&mut *self.buf)?;
                self.start = 0;
                if self.end == 0 {
                    return Ok((!record.is_empty()).then(|| decode(&record)));
                }
            }
            let unread = &self.buf[self.start..self.end];
            let newline = unread.iter().position(|&b| b == separator);
            let n = newline.unwrap_or(unread.len());
            record.extend_from_slice(&unread[..n]);
            self.start += n;
            if newline.is_some() {
                self.start += 1;
                return Ok(Some(decode(&record)));
            }
        }
    }
}
