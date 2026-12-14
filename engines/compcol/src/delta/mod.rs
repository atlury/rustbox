use crate::error::Error;

#[derive(Debug, Clone)]
pub struct Decoder {
    buf: [u8; 256],
    dist: usize,
    pos: usize,
}

impl Decoder {
    pub const fn new(dist: usize) -> Self {
        Self {
            buf: [0u8; 256],
            dist,
            pos: 0,
        }
    }

    pub(crate) fn decode_in_place(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        if !(1..=256).contains(&self.dist) {
            return Err(Error::Unsupported);
        }
        for b in buf {
            let orig = b.wrapping_add(self.buf[self.pos]);
            *b = orig;
            self.buf[self.pos] = orig;
            self.pos += 1;
            if self.pos == self.dist {
                self.pos = 0;
            }
        }
        Ok(())
    }
}
