// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{string::String, vec::Vec};
/// Encode a single non-`\n` byte using GNU `cat -v` `^` / `M-` notation.
pub fn cat_show_byte(show_tabs: bool, ch: u8, out: &mut Vec<u8>) {
    if ch >= 32 {
        if ch < 127 {
            out.push(ch);
        } else if ch == 127 {
            out.extend_from_slice(b"^?");
        } else {
            out.extend_from_slice(b"M-");
            if ch >= 128 + 32 {
                if ch < 128 + 127 {
                    out.push(ch - 128);
                } else {
                    out.extend_from_slice(b"^?");
                }
            } else {
                out.push(b'^');
                out.push(ch - 128 + 64);
            }
        }
    } else if ch == b'\t' && !show_tabs {
        out.push(b'\t');
    } else {
        out.push(b'^');
        out.push(ch + 64);
    }
}
struct LineCounter {
    buf: [u8; 20],
    print_start: usize,
    digit_start: usize,
    digit_end: usize,
}

impl LineCounter {
    fn new() -> Self {
        let mut buf = [b' '; 20];
        buf[17] = b'0';
        buf[18] = b'\t';
        buf[19] = 0;
        Self {
            buf,
            print_start: 12,
            digit_start: 17,
            digit_end: 17,
        }
    }

    fn next_and_push(&mut self, out: &mut Vec<u8>) {
        let mut idx = self.digit_end;
        loop {
            if self.buf[idx] < b'9' {
                self.buf[idx] += 1;
                out.extend_from_slice(&self.buf[self.print_start..19]);
                return;
            }
            self.buf[idx] = b'0';
            if idx <= self.digit_start {
                break;
            }
            idx -= 1;
        }
        if self.digit_start > 0 {
            self.digit_start -= 1;
            self.buf[self.digit_start] = b'1';
        } else {
            self.buf[0] = b'>';
        }
        if self.digit_start < self.print_start {
            self.print_start -= 1;
        }
        out.extend_from_slice(&self.buf[self.print_start..19]);
    }
}

struct CatState {
    number: bool,
    number_nonblank: bool,
    squeeze_blank: bool,
    show_ends: bool,
    show_nonprinting: bool,
    show_tabs: bool,
    newlines: i32,
    pending_cr: bool,
    counter: LineCounter,
}

impl CatState {
    fn is_plain(&self) -> bool {
        !(self.number
            || self.show_ends
            || self.show_nonprinting
            || self.show_tabs
            || self.squeeze_blank)
    }

    fn process_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        out.clear();
        for (idx, &ch) in chunk.iter().enumerate() {
            if ch == b'\n' {
                if self.newlines >= 0 {
                    self.newlines += 1;
                    if self.newlines > 0 {
                        if self.newlines >= 2 {
                            self.newlines = 2;
                            if self.squeeze_blank {
                                continue;
                            }
                        }
                        if self.number && !self.number_nonblank {
                            self.counter.next_and_push(out);
                        }
                    }
                } else {
                    self.newlines = 0;
                }

                if self.show_ends {
                    if self.pending_cr {
                        out.extend_from_slice(b"^M");
                        self.pending_cr = false;
                    }
                    out.push(b'$');
                }
                out.push(b'\n');
                continue;
            }

            if self.pending_cr {
                out.push(b'\r');
                self.pending_cr = false;
            }

            if self.newlines >= 0 {
                if self.number {
                    self.counter.next_and_push(out);
                }
                self.newlines = -1;
            }

            if self.show_nonprinting {
                cat_show_byte(self.show_tabs, ch, out);
            } else if ch == b'\t' && self.show_tabs {
                out.extend_from_slice(b"^I");
            } else if ch == b'\r' && self.show_ends {
                if idx + 1 >= chunk.len() {
                    self.pending_cr = true;
                } else if chunk[idx + 1] == b'\n' {
                    out.extend_from_slice(b"^M");
                } else {
                    out.push(b'\r');
                }
            } else {
                out.push(ch);
            }
        }
    }
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut opt = options(
        args,
        &[
            (b'A', b"show-all"),
            (b'b', b"number-nonblank"),
            (b'e', b""),
            (b'E', b"show-ends"),
            (b'n', b"number"),
            (b's', b"squeeze-blank"),
            (b't', b""),
            (b'T', b"show-tabs"),
            (b'u', b""),
            (b'v', b"show-nonprinting"),
        ],
        false,
        b"",
    )?;
    if opt.info(b"cat [-AbeEnstTuv] [FILE...]\n")? {
        return Ok(());
    }
    let has = |flags: &[u8]| opt.flags.iter().any(|f| flags.contains(f));
    let mut state = CatState {
        number: has(b"nb"),
        number_nonblank: has(b"b"),
        squeeze_blank: has(b"s"),
        show_ends: has(b"EeA"),
        show_nonprinting: has(b"vetA"),
        show_tabs: has(b"TtA"),
        newlines: 0,
        pending_cr: false,
        counter: LineCounter::new(),
    };
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    let files = stream::confine(&opt.operands)?;
    let mut input = [0u8; 65536];
    let mut output = Vec::new();
    let mut failed = false;
    for (name, operand) in opt.operands.into_iter().zip(files) {
        let reader = super::filter_input(&operand);
        let error = match reader {
            Err(e) => Some(e),
            Ok(reader) => loop {
                match reader.read(&mut input) {
                    Ok(0) => break None,
                    Ok(n) => {
                        if state.is_plain() {
                            write_fd(1, &input[..n])?;
                        } else {
                            state.process_chunk(&input[..n], &mut output);
                            write_fd(1, &output)?;
                        }
                    }
                    Err(e) => break Some(e),
                }
            },
        };
        if let Some(error) = error {
            failed = true;
            for part in [b"cat: ".as_slice(), name, b": ", error.as_bytes(), b"\n"] {
                write_fd(2, part)?;
            }
        }
    }
    if state.pending_cr {
        write_fd(1, b"\r")?;
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
