use alloc::vec::Vec;
use crate::error::Error;
use crate::traits::{RawEncoder, RawProgress};

mod arch;
pub use arch::{Arm, Arm64, ArmThumb, Ia64, Ppc, RiscV, Sparc, X86};

pub trait BcjArch {
    const NAME: &'static str;
    const EXT: &'static str;
    const ALIGN: usize;
    type State: Default + Clone + core::fmt::Debug;
    fn convert(data: &mut [u8], ip: u32, encode: bool, state: &mut Self::State) -> usize;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoState;

pub(crate) const MAX_INSN: usize = 16;

#[derive(Debug, Clone)]
pub struct BcjEncoder<A: BcjArch> {
    hold: Vec<u8>,
    pending: Vec<u8>,
    head: usize,
    ip: u32,
    state: A::State,
    _arch: core::marker::PhantomData<A>,
}

impl<A: BcjArch> Default for BcjEncoder<A> {
    fn default() -> Self {
        Self {
            hold: Vec::new(),
            pending: Vec::new(),
            head: 0,
            ip: 0,
            state: A::State::default(),
            _arch: core::marker::PhantomData,
        }
    }
}

impl<A: BcjArch> BcjEncoder<A> {
    fn drain_pending(&mut self, out: &mut [u8]) -> usize {
        let n = (self.pending.len() - self.head).min(out.len());
        out[..n].copy_from_slice(&self.pending[self.head..self.head + n]);
        self.head += n;
        if self.head == self.pending.len() {
            self.pending.clear();
            self.head = 0;
        }
        n
    }

    fn convert_hold(&mut self, flush_tail: bool) {
        if !self.hold.is_empty() {
            let mut scratch = [0u8; MAX_INSN];
            let len = self.hold.len();
            scratch[..len].copy_from_slice(&self.hold);
            let processed = A::convert(&mut scratch[..len], self.ip, true, &mut self.state);
            if processed > 0 {
                self.pending.extend_from_slice(&scratch[..processed]);
                self.hold.drain(..processed);
                self.ip = self.ip.wrapping_add(processed as u32);
            }
        }
        if flush_tail && !self.hold.is_empty() {
            let tail_len = self.hold.len();
            self.pending.extend_from_slice(&self.hold);
            self.hold.clear();
            self.ip = self.ip.wrapping_add(tail_len as u32);
        }
    }

    fn step(&mut self, input: &[u8], output: &mut [u8], final_call: bool) -> (usize, usize, bool) {
        let mut consumed = 0usize;
        let mut written = 0usize;
        loop {
            if self.head < self.pending.len() && written < output.len() {
                written += self.drain_pending(&mut output[written..]);
            }
            if written == output.len() && !output.is_empty() && self.head < self.pending.len() {
                break;
            }
            if self.head >= self.pending.len() {
                let held = self.hold.len();
                let n = (held + input.len() - consumed).min(output.len() - written);
                if n >= 4 * MAX_INSN {
                    let out = &mut output[written..written + n];
                    out[..held].copy_from_slice(&self.hold);
                    out[held..].copy_from_slice(&input[consumed..consumed + n - held]);
                    let processed = A::convert(out, self.ip, true, &mut self.state).min(n);
                    if processed >= held {
                        self.hold.clear();
                        consumed += processed - held;
                    } else {
                        self.hold.drain(..processed);
                    }
                    self.ip = self.ip.wrapping_add(processed as u32);
                    written += processed;
                    if processed > 0 {
                        continue;
                    }
                }
            }
            let before = consumed;
            while self.hold.len() < MAX_INSN && consumed < input.len() {
                self.hold.push(input[consumed]);
                consumed += 1;
            }
            let refilled = consumed > before;
            if final_call {
                self.convert_hold(true);
            } else if self.hold.len() == MAX_INSN {
                self.convert_hold(false);
            }
            if self.head < self.pending.len() && written < output.len() {
                written += self.drain_pending(&mut output[written..]);
            }
            let pending_left = self.head < self.pending.len();
            let can_make = self.hold.len() == MAX_INSN || (final_call && !self.hold.is_empty());
            if (!pending_left && !refilled && !can_make)
                || (written == output.len() && !output.is_empty() && pending_left)
                || (output.is_empty() && !refilled)
            {
                break;
            }
        }
        let done = final_call && self.hold.is_empty() && self.head >= self.pending.len();
        (consumed, written, done)
    }
}

impl<A: BcjArch> RawEncoder for BcjEncoder<A> {
    fn raw_encode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        let (consumed, written, _) = self.step(input, output, false);
        Ok(RawProgress { consumed, written, done: false })
    }
    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        let (_, written, done) = self.step(&[], output, true);
        Ok(RawProgress { consumed: 0, written, done })
    }
    fn raw_reset(&mut self) {
        self.hold.clear();
        self.pending.clear();
        self.head = 0;
        self.ip = 0;
        self.state = A::State::default();
    }
}

pub type X86Encoder = BcjEncoder<X86>;
pub type Arm64Encoder = BcjEncoder<Arm64>;
