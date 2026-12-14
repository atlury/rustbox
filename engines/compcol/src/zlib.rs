use alloc::vec::Vec;

use crate::checksum::Adler32;
use crate::deflate;
use crate::error::Error;
use crate::traits::{Progress, RawDecoder, RawProgress, Status};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecoderConfig {
    pub dictionary: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecPhase {
    Header,
    DictId,
    NeedDict,
    Deflate,
    Trailer,
    Done,
}

pub struct Decoder {
    inner: deflate::Decoder,
    adler: Adler32,
    header: [u8; 2],
    header_idx: u8,
    dictionary: Vec<u8>,
    dictid: [u8; 4],
    dictid_idx: u8,
    trailer: [u8; 4],
    trailer_idx: u8,
    phase: DecPhase,
    stop_at_block: bool,
    poisoned: bool,
}

impl Decoder {
    pub fn new() -> Self {
        Self {
            inner: deflate::Decoder::new(),
            adler: Adler32::new(),
            header: [0u8; 2],
            header_idx: 0,
            dictionary: Vec::new(),
            dictid: [0u8; 4],
            dictid_idx: 0,
            trailer: [0u8; 4],
            trailer_idx: 0,
            phase: DecPhase::Header,
            stop_at_block: false,
            poisoned: false,
        }
    }

    pub fn with_config(config: DecoderConfig) -> Self {
        let mut d = Self::new();
        d.dictionary = config.dictionary;
        d
    }

    pub fn dictionary_id(&self) -> Option<u32> {
        if self.dictid_idx == 4 {
            Some(u32::from_be_bytes(self.dictid))
        } else {
            None
        }
    }

    pub fn needs_dictionary(&self) -> bool {
        self.phase == DecPhase::NeedDict
    }

    pub fn set_dictionary(&mut self, dictionary: &[u8]) -> Result<(), Error> {
        if self.phase != DecPhase::NeedDict {
            return Err(Error::Unsupported);
        }
        if adler32(dictionary) != u32::from_be_bytes(self.dictid) {
            return Err(Error::ChecksumMismatch);
        }
        self.inner.load_dictionary(dictionary);
        self.phase = DecPhase::Deflate;
        Ok(())
    }

    pub fn decode_block(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(Progress, Status), Error> {
        self.stop_at_block = true;
        self.inner.set_stop_at_block(true);
        let r = crate::Decoder::decode(self, input, output);
        self.stop_at_block = false;
        self.inner.set_stop_at_block(false);
        r
    }

    pub fn at_block_boundary(&self) -> bool {
        self.phase == DecPhase::Deflate && self.inner.at_block_boundary()
    }

    pub fn in_final_block(&self) -> bool {
        self.inner.in_final_block()
    }

    pub fn unused_bits(&self) -> u32 {
        if self.phase == DecPhase::Deflate {
            self.inner.unused_bits()
        } else {
            0
        }
    }

    fn poison(&mut self, e: Error) -> Error {
        self.poisoned = true;
        e
    }

    fn validate_header(&mut self) -> Result<DecPhase, Error> {
        let cmf = self.header[0];
        let flg = self.header[1];
        if cmf & 0x0F != 8 || cmf >> 4 > 7 {
            return Err(self.poison(Error::Unsupported));
        }
        let total = ((cmf as u32) << 8) | (flg as u32);
        if !total.is_multiple_of(31) {
            return Err(self.poison(Error::BadHeader));
        }
        let fdict = (flg & 0x20) != 0;
        if fdict {
            Ok(DecPhase::DictId)
        } else {
            Ok(DecPhase::Deflate)
        }
    }

    fn after_dictid(&mut self) -> Result<DecPhase, Error> {
        if self.dictionary.is_empty() {
            return Ok(DecPhase::NeedDict);
        }
        if adler32(&self.dictionary) != u32::from_be_bytes(self.dictid) {
            return Err(self.poison(Error::ChecksumMismatch));
        }
        self.inner.load_dictionary(&self.dictionary);
        Ok(DecPhase::Deflate)
    }
}

fn adler32(data: &[u8]) -> u32 {
    let mut sum = Adler32::new();
    sum.update(data);
    sum.finalize()
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawDecoder for Decoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        let mut consumed = 0usize;
        let mut written = 0usize;
        let progress = |consumed, written, done| RawProgress {
            consumed,
            written,
            done,
        };

        loop {
            let initial_consumed = consumed;
            let initial_written = written;
            let initial_phase = self.phase;

            match self.phase {
                DecPhase::Header => {
                    while self.header_idx < 2 && consumed < input.len() {
                        self.header[self.header_idx as usize] = input[consumed];
                        self.header_idx += 1;
                        consumed += 1;
                    }
                    if self.header_idx == 2 {
                        self.phase = self.validate_header()?;
                    } else {
                        return Ok(progress(consumed, written, false));
                    }
                }
                DecPhase::DictId => {
                    while self.dictid_idx < 4 && consumed < input.len() {
                        self.dictid[self.dictid_idx as usize] = input[consumed];
                        self.dictid_idx += 1;
                        consumed += 1;
                    }
                    if self.dictid_idx == 4 {
                        self.phase = self.after_dictid()?;
                    } else {
                        return Ok(progress(consumed, written, false));
                    }
                }
                DecPhase::NeedDict => {
                    if consumed > 0 || written > 0 {
                        return Ok(progress(consumed, written, false));
                    }
                    return Err(Error::NeedDictionary);
                }
                DecPhase::Deflate => {
                    let before_written = written;
                    let p = self
                        .inner
                        .raw_decode(&input[consumed..], &mut output[written..])
                        .map_err(|e| self.poison(e))?;
                    consumed += p.consumed;
                    written += p.written;
                    self.adler.update(&output[before_written..written]);

                    if self.inner.is_complete() {
                        self.phase = DecPhase::Trailer;
                    } else if (p.consumed == 0 && p.written == 0)
                        || (self.stop_at_block && self.inner.at_block_boundary())
                    {
                        return Ok(progress(consumed, written, false));
                    }
                }
                DecPhase::Trailer => {
                    while self.trailer_idx < 4 && consumed < input.len() {
                        self.trailer[self.trailer_idx as usize] = input[consumed];
                        self.trailer_idx += 1;
                        consumed += 1;
                    }
                    if self.trailer_idx < 4 {
                        return Ok(progress(consumed, written, false));
                    }
                    let expected = u32::from_be_bytes(self.trailer);
                    if expected != self.adler.finalize() {
                        return Err(self.poison(Error::ChecksumMismatch));
                    }
                    self.phase = DecPhase::Done;
                }
                DecPhase::Done => {
                    return Ok(progress(consumed, written, true));
                }
            }

            if self.stop_at_block
                && self.phase == DecPhase::Deflate
                && initial_phase != DecPhase::Deflate
            {
                return Ok(progress(consumed, written, false));
            }
            if consumed == initial_consumed
                && written == initial_written
                && self.phase == initial_phase
            {
                return Ok(progress(
                    consumed,
                    written,
                    matches!(self.phase, DecPhase::Done),
                ));
            }
        }
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        if self.phase == DecPhase::NeedDict {
            return Err(Error::NeedDictionary);
        }
        let empty: [u8; 0] = [];
        let p = self.raw_decode(&empty, output)?;
        let done = matches!(self.phase, DecPhase::Done);
        if done || p.written > 0 {
            Ok(RawProgress {
                consumed: 0,
                written: p.written,
                done,
            })
        } else {
            Err(self.poison(Error::UnexpectedEnd))
        }
    }

    fn raw_reset(&mut self) {
        self.inner.raw_reset();
        self.adler.reset();
        self.header_idx = 0;
        self.dictid_idx = 0;
        self.trailer_idx = 0;
        self.phase = DecPhase::Header;
        self.poisoned = false;
    }
}
