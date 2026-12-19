// SPDX-License-Identifier: GPL-3.0-or-later
use super::stream::Reader;
use alloc::{boxed::Box, string::String, vec::Vec};

pub(super) trait Input {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String>;
}
impl Input for Reader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        Reader::read(self, buf)
    }
}
pub(super) struct Records<R = Reader> {
    reader: R,
    buf: Box<[u8; 65536]>,
    start: usize,
    end: usize,
    eof: bool,
}
impl<R: Input> Records<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Box::new([0; 65536]),
            start: 0,
            end: 0,
            eof: false,
        }
    }
    pub fn has_buffered_record(&self, delimiter: u8) -> bool {
        rustbox_sedes::bytes::memchr(delimiter, &self.buf[self.start..self.end]).is_some()
    }
    pub fn terminated(&self) -> bool {
        self.end != 0
    }
    /// Return one record without its delimiter. The first EOF ends this input,
    /// even if it also completes a final fragment on a terminal or FIFO.
    pub fn next(&mut self, delim: u8, record: &mut Vec<u8>) -> Result<bool, String> {
        record.clear();
        if self.eof {
            return Ok(false);
        }
        loop {
            if self.start == self.end {
                self.end = self.reader.read(&mut self.buf[..])?;
                self.start = 0;
                if self.end == 0 {
                    self.eof = true;
                    return Ok(!record.is_empty());
                }
            }
            let bytes = &self.buf[self.start..self.end];
            let stop = rustbox_sedes::bytes::memchr(delim, bytes);
            let n = stop.unwrap_or(bytes.len());
            record
                .try_reserve(n)
                .map_err(|_| "record exceeds available memory")?;
            record.extend_from_slice(&bytes[..n]);
            self.start += n;
            if stop.is_some() {
                self.start += 1;
                return Ok(true);
            }
        }
    }
}
