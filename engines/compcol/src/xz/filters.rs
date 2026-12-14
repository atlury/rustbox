use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::bcj::{Arm, Arm64, ArmThumb, BcjArch, Ia64, MAX_INSN, Ppc, RiscV, Sparc, X86};
use crate::delta;
use crate::error::Error;

const FILTER_ID_DELTA: u64 = 0x03;

enum BcjKind {
    X86(<X86 as BcjArch>::State),
    Ppc,
    Ia64,
    Arm,
    ArmThumb,
    Sparc,
    Arm64,
    RiscV,
}

enum Filter {
    Delta(Box<delta::Decoder>),
    Bcj {
        kind: BcjKind,
        ip: u32,
    },
}

fn bcj_convert<A: BcjArch>(data: &mut [u8], ip: u32, state: &mut A::State) -> usize {
    let len = data.len();
    let keep = len.min(MAX_INSN);
    let mut raw_tail = [0u8; MAX_INSN];
    raw_tail[..keep].copy_from_slice(&data[len - keep..]);
    let done = A::convert(data, ip, false, state);
    debug_assert!(len - done <= keep);
    let start = done.max(len - keep);
    data[start..].copy_from_slice(&raw_tail[start - (len - keep)..keep]);
    done
}

impl Filter {
    fn parse(id: u64, props: &[u8]) -> Result<Self, Error> {
        if id == FILTER_ID_DELTA {
            return match props {
                [d] => Ok(Self::Delta(Box::new(delta::Decoder::new(*d as usize + 1)))),
                _ => Err(Error::Unsupported),
            };
        }
        let kind = match id {
            0x04 => BcjKind::X86(Default::default()),
            0x05 => BcjKind::Ppc,
            0x06 => BcjKind::Ia64,
            0x07 => BcjKind::Arm,
            0x08 => BcjKind::ArmThumb,
            0x09 => BcjKind::Sparc,
            0x0A => BcjKind::Arm64,
            0x0B => BcjKind::RiscV,
            _ => return Err(Error::Unsupported),
        };
        let ip = match props {
            [] => 0,
            [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
            _ => return Err(Error::Unsupported),
        };
        Ok(Self::Bcj { kind, ip })
    }

    fn run(&mut self, data: &mut [u8], end: bool) -> Result<usize, Error> {
        match self {
            Self::Delta(d) => {
                d.decode_in_place(data)?;
                Ok(data.len())
            }
            Self::Bcj { kind, ip } => {
                let done = match kind {
                    BcjKind::X86(state) => bcj_convert::<X86>(data, *ip, state),
                    BcjKind::Ppc => bcj_convert::<Ppc>(data, *ip, &mut Default::default()),
                    BcjKind::Ia64 => bcj_convert::<Ia64>(data, *ip, &mut Default::default()),
                    BcjKind::Arm => bcj_convert::<Arm>(data, *ip, &mut Default::default()),
                    BcjKind::ArmThumb => {
                        bcj_convert::<ArmThumb>(data, *ip, &mut Default::default())
                    }
                    BcjKind::Sparc => bcj_convert::<Sparc>(data, *ip, &mut Default::default()),
                    BcjKind::Arm64 => bcj_convert::<Arm64>(data, *ip, &mut Default::default()),
                    BcjKind::RiscV => bcj_convert::<RiscV>(data, *ip, &mut Default::default()),
                };
                let done = if end { data.len() } else { done };
                *ip = ip.wrapping_add(done as u32);
                Ok(done)
            }
        }
    }
}

struct Stage {
    filter: Filter,
    done: usize,
}

pub(super) struct FilterChain {
    stages: Vec<Stage>,
    buf: Vec<u8>,
    out_pos: usize,
}

impl FilterChain {
    pub(super) fn new(filters: &[(u64, &[u8])]) -> Result<Self, Error> {
        let mut stages = Vec::with_capacity(filters.len());
        for &(id, props) in filters.iter().rev() {
            stages.push(Stage {
                filter: Filter::parse(id, props)?,
                done: 0,
            });
        }
        Ok(Self {
            stages,
            buf: Vec::new(),
            out_pos: 0,
        })
    }

    fn ready_end(&self) -> usize {
        self.stages.last().map_or(self.buf.len(), |s| s.done)
    }

    pub(super) fn ready(&self) -> &[u8] {
        &self.buf[self.out_pos..self.ready_end()]
    }

    pub(super) fn consume(&mut self, n: usize) {
        self.out_pos += n;
        debug_assert!(self.out_pos <= self.ready_end());
    }

    pub(super) fn push(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.out_pos > 0 {
            self.buf.drain(..self.out_pos);
            for s in &mut self.stages {
                s.done -= self.out_pos;
            }
            self.out_pos = 0;
        }
        self.buf.extend_from_slice(data);
        self.run(false)
    }

    pub(super) fn finish(&mut self) -> Result<(), Error> {
        self.run(true)
    }

    fn run(&mut self, end: bool) -> Result<(), Error> {
        let mut limit = self.buf.len();
        for s in &mut self.stages {
            s.done += s.filter.run(&mut self.buf[s.done..limit], end)?;
            limit = s.done;
        }
        Ok(())
    }
}
