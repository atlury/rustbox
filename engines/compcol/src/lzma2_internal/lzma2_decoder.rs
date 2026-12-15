use crate::error::Error;
use crate::lzma::kernel::{Limits, LzmaDec, Props, Window, run_contiguous, run_window_ahead};

pub const DEFAULT_MAX_DICT_SIZE: u64 = 128 * 1024 * 1024;

pub const MAX_CHUNK_UNCOMP: usize = 1 << 21;

pub const MAX_DICT_SIZE: u64 = if (isize::MAX as u64) < u32::MAX as u64 {
    isize::MAX as u64
} else {
    u32::MAX as u64
};

pub const MIN_DICT_SIZE: u64 = 4096;

pub const fn effective_max_dict_size(bytes: u64) -> u64 {
    if bytes < MIN_DICT_SIZE {
        MIN_DICT_SIZE
    } else if bytes > MAX_DICT_SIZE {
        MAX_DICT_SIZE
    } else {
        bytes
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OutputMode {
    contiguous: Option<bool>,
    written: usize,
}

impl OutputMode {
    pub fn enter_streaming(&mut self) -> Result<(), Error> {
        if self.contiguous == Some(true) {
            return Err(Error::Unsupported);
        }
        self.contiguous = Some(false);
        Ok(())
    }

    pub fn enter_contiguous(&mut self, output_len: usize, filled: usize) -> Result<(), Error> {
        if self.contiguous == Some(false) || filled > output_len || filled != self.written {
            return Err(Error::Unsupported);
        }
        self.contiguous = Some(true);
        Ok(())
    }

    pub fn is_contiguous(&self) -> bool {
        self.contiguous == Some(true)
    }

    pub fn advance(&mut self, n: usize) {
        self.written += n;
    }
}

pub type Lzma2Props = Props;

pub struct LzmaCore {
    dec: LzmaDec,
    win: Window,
    since_reset: u64,
    ahead: usize,
}

impl LzmaCore {
    pub fn new(props: Lzma2Props, dict_size: usize) -> Self {
        #[cfg(test)]
        test_stats::add_core();
        Self {
            dec: LzmaDec::new(props),
            win: Window::with_lead(dict_size, MAX_CHUNK_UNCOMP),
            since_reset: 0,
            ahead: 0,
        }
    }

    pub fn replace_props(&mut self, props: Lzma2Props) {
        self.dec.set_props(props);
    }

    pub fn dict_capacity(&self) -> usize {
        self.win.dict_size()
    }

    pub fn reset_dict(&mut self) {
        self.win.reset();
        self.since_reset = 0;
        self.ahead = 0;
    }

    #[cfg_attr(not(feature = "xz"), allow(dead_code))]
    pub fn release_window(&mut self) {
        if self.win.allocated() != 0 {
            self.win.release();
        }
    }

    #[cfg(all(test, feature = "xz"))]
    pub(crate) fn window_allocated(&self) -> usize {
        self.win.allocated()
    }

    pub fn reset_full(&mut self, props: Lzma2Props) {
        self.replace_props(props);
        self.reset_dict();
        self.reset_state();
    }

    pub fn reset_state(&mut self) {
        self.dec.reset_state();
    }

    pub fn init_range(&mut self, buf: &[u8]) -> Result<(), Error> {
        if self.dec.init_range(buf)? {
            Ok(())
        } else {
            Err(Error::UnexpectedEnd)
        }
    }

    pub fn append_literals(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.ahead, 0);
        self.win.append(bytes);
        self.since_reset += bytes.len() as u64;
    }

    pub fn append_contiguous(&mut self, n: usize) {
        self.since_reset += n as u64;
    }

    #[cfg_attr(not(any(feature = "lzma2", test)), allow(dead_code))]
    pub fn decode_chunk(&mut self, buf: &[u8], len: usize) -> Result<(), Error> {
        let mut produced = 0usize;
        self.decode_ahead(buf, len, 0, len, &mut produced)?;
        self.finish_chunk(buf)
    }

    pub fn finish_chunk(&mut self, buf: &[u8]) -> Result<(), Error> {
        match self.dec.finish_range(buf, false)? {
            Some(true) if self.dec.in_pos == buf.len() => Ok(()),
            _ => Err(Error::Corrupt),
        }
    }

    pub fn decode_ahead(
        &mut self,
        buf: &[u8],
        left: usize,
        margin: usize,
        step: usize,
        produced: &mut usize,
    ) -> Result<(), Error> {
        debug_assert!(self.ahead + left <= MAX_CHUNK_UNCOMP);
        let lim = chunk_limits(margin, left as u64);
        let room = step.min(left);
        let (n, r) = run_window_ahead(&mut self.dec, buf, &mut self.win, room, &lim);
        *produced += n;
        self.ahead += n;
        self.since_reset += n as u64;
        r.map(drop)
    }

    pub fn ahead(&self) -> usize {
        self.ahead
    }

    pub fn peek_ahead(&self, max: usize) -> &[u8] {
        self.win.recent(self.ahead, max.min(self.ahead))
    }

    pub fn take_ahead(&mut self, n: usize) {
        self.ahead -= n;
    }

    pub fn decode_contiguous(
        &mut self,
        buf: &[u8],
        output: &mut [u8],
        pos: &mut usize,
        chunk_left: usize,
        margin: usize,
    ) -> Result<(), Error> {
        let start = *pos;
        let floor = usize::try_from(self.since_reset)
            .ok()
            .and_then(|n| start.checked_sub(n));
        let (Some(floor), true) = (floor, start <= output.len()) else {
            return Err(Error::Corrupt);
        };
        let end = start.saturating_add(chunk_left).min(output.len());
        let lim = chunk_limits(margin, chunk_left as u64);
        let dict_size = self.win.dict_size();
        let r = run_contiguous(&mut self.dec, buf, output, pos, floor, end, dict_size, &lim);
        self.since_reset += (*pos - start) as u64;
        r.map(drop)
    }

    #[cfg_attr(not(feature = "xz"), allow(dead_code))]
    pub fn can_continue(&self, buf: &[u8], margin: usize) -> bool {
        self.dec.has_pending() || buf.len().saturating_sub(self.dec.in_pos) >= margin
    }
}

fn chunk_limits(margin: usize, left: u64) -> Limits {
    Limits {
        margin,
        hard_left: left,
        stop_at_limit: true,
        exact_end: false,
        marker_ok: false,
        decode_when_full: false,
    }
}

#[cfg_attr(not(feature = "xz"), allow(dead_code))]
pub const IN_REQUIRED: usize = 21;

pub fn lzma2_dict_size(b: u8) -> Result<u32, Error> {
    if b > 40 {
        return Err(Error::Corrupt);
    }
    if b == 40 {
        Ok(u32::MAX)
    } else {
        let raw = (2u64 | (b as u64 & 1)) << (b as u64 / 2 + 11);
        Ok(raw as u32)
    }
}

#[cfg(test)]
pub(crate) use crate::lzma::kernel::test_stats;
