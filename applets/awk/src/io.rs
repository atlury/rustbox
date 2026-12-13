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
            reader: Source::File(reader),
            buf: Box::new([0; 8192]),
            start: 0,
            end: 0,
        })
    }
}
enum Source {
    File(Reader),
    Memory(alloc::vec::IntoIter<u8>),
}
pub struct Lines {
    reader: Source,
    buf: Box<[u8; 8192]>,
    start: usize,
    end: usize,
}
impl Lines {
    pub fn memory(bytes: Vec<u8>) -> Self {
        Self {
            reader: Source::Memory(bytes.into_iter()),
            buf: Box::new([0; 8192]),
            start: 0,
            end: 0,
        }
    }
    fn fill(&mut self) -> Result<bool, String> {
        if self.start == self.end {
            self.end = match &mut self.reader {
                Source::File(reader) => reader.read(&mut *self.buf)?,
                Source::Memory(bytes) => {
                    let n = self.buf.len().min(bytes.len());
                    self.buf[..n].copy_from_slice(&bytes.as_slice()[..n]);
                    let _ = bytes.by_ref().take(n).count();
                    n
                }
            };
            self.start = 0;
        }
        Ok(self.start < self.end)
    }

    fn newlines(&mut self) -> Result<usize, String> {
        let mut count = 0;
        while self.fill()? {
            let n = self.buf[self.start..self.end]
                .iter()
                .take_while(|&&b| b == b'\n')
                .count();
            count += n;
            self.start += n;
            if self.start < self.end {
                break;
            }
        }
        Ok(count)
    }

    pub fn record(
        &mut self,
        separator: Option<u8>,
        rt: &mut String,
    ) -> Result<Option<String>, String> {
        if separator.is_none() {
            self.newlines()?;
        }
        let delimiter = separator.unwrap_or(b'\n');
        let mut record = Vec::new();
        while self.fill()? {
            let bytes = &self.buf[self.start..self.end];
            let found = bytes.iter().position(|&b| b == delimiter);
            let n = found.unwrap_or(bytes.len());
            record.extend_from_slice(&bytes[..n]);
            self.start += n;
            if found.is_some() {
                self.start += 1;
                let mut count = 1;
                if separator.is_none() {
                    count += self.newlines()?;
                    if count == 1 && self.start < self.end {
                        record.push(b'\n');
                        continue;
                    }
                }
                rt.clear();
                rt.extend(core::iter::repeat_n(char::from(delimiter), count));
                return Ok(Some(decode(&record)));
            }
        }
        if record.is_empty() {
            return Ok(None);
        }
        rt.clear();
        Ok(Some(decode(&record)))
    }
}
