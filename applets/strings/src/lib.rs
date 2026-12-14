//! C-locale strings from byte streams and initialized ELF sections.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use elf::abi::{SHF_ALLOC, SHT_NOBITS};
use rustbox_sys::{stream, write_fd};

struct Options {
    minimum: usize,
    radix: Option<u8>,
    filename: bool,
    data: bool,
}

fn minimum(value: &[u8]) -> Result<usize, String> {
    core::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| "strings: expected a positive length".into())
}

fn options<'a>(args: &[&'a [u8]]) -> Result<(Options, Vec<&'a [u8]>), String> {
    let mut opts = Options {
        minimum: 4,
        radix: None,
        filename: false,
        data: false,
    };
    let mut files = Vec::new();
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            b"--" => {
                files.extend(args);
                break;
            }
            b"-" | b"--all" => opts.data = false,
            b"--data" => opts.data = true,
            b"--print-file-name" => opts.filename = true,
            [b'-', b'0'..=b'9', ..] => opts.minimum = minimum(&arg[1..])?,
            [b'-', flags @ ..] => {
                for (i, flag) in flags.iter().enumerate() {
                    match flag {
                        b'a' => opts.data = false,
                        b'd' => opts.data = true,
                        b'f' => opts.filename = true,
                        b'o' => opts.radix = Some(b'o'),
                        b'n' | b't' => {
                            let val = if i + 1 < flags.len() {
                                &flags[i + 1..]
                            } else {
                                args.next().ok_or("strings: missing option argument")?
                            };
                            if *flag == b'n' {
                                opts.minimum = minimum(val)?;
                            } else if matches!(val, b"d" | b"o" | b"x") {
                                opts.radix = Some(val[0]);
                            } else {
                                return Err("strings: expected radix d, o or x".into());
                            }
                            break;
                        }
                        _ => return Err("strings: unsupported option".into()),
                    }
                }
            }
            _ => files.push(arg),
        }
    }
    Ok((opts, files))
}

struct Scan<'a> {
    opts: &'a Options,
    name: &'a [u8],
    offset: u64,
    pending: Vec<u8>,
    printing: bool,
    out: Vec<u8>,
}

impl<'a> Scan<'a> {
    fn new(opts: &'a Options, name: &'a [u8], offset: u64) -> Self {
        Self {
            opts,
            name,
            offset,
            pending: Vec::new(),
            printing: false,
            out: Vec::with_capacity(16384),
        }
    }

    fn flush(&mut self) -> Result<(), String> {
        if !self.out.is_empty() {
            write_fd(1, &self.out)?;
            self.out.clear();
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        self.pending.clear();
        if self.printing {
            self.printing = false;
            self.out.push(b'\n');
        }
        self.flush()
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<(), String> {
        #[inline]
        fn printable(b: u8) -> bool {
            b == b'\t' || (b' '..=b'~').contains(&b)
        }
        #[inline]
        fn push_offset(out: &mut Vec<u8>, mut val: u64, radix: u8) {
            let base: u64 = match radix {
                b'x' => 16,
                b'o' => 8,
                _ => 10,
            };
            let mut buf = [b' '; 24];
            let mut p = 23usize;
            if val == 0 {
                p -= 1;
                buf[p] = b'0';
            } else {
                while val > 0 {
                    p -= 1;
                    let d = (val % base) as u8;
                    buf[p] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
                    val /= base;
                }
            }
            let digits = 23 - p;
            let start = if digits < 7 { p - (7 - digits) } else { p };
            out.extend_from_slice(&buf[start..24]);
        }

        let n = bytes.len();
        let mut i = 0usize;
        while i < n {
            if !printable(bytes[i]) {
                self.pending.clear();
                if self.printing {
                    self.printing = false;
                    self.out.push(b'\n');
                    if self.out.len() >= 16384 {
                        self.flush()?;
                    }
                }
                let start_skip = i;
                i += 1;
                while i < n && !printable(bytes[i]) {
                    i += 1;
                }
                self.offset += (i - start_skip) as u64;
                continue;
            }
            let run_start = i;
            i += 1;
            while i < n && printable(bytes[i]) {
                i += 1;
            }
            let run = &bytes[run_start..i];
            let ended = i < n;
            if !self.printing && run.len() >= self.opts.minimum - self.pending.len() {
                if self.opts.filename {
                    self.out.extend_from_slice(self.name);
                    self.out.extend_from_slice(b": ");
                }
                let start = self.offset - self.pending.len() as u64;
                if let Some(radix) = self.opts.radix {
                    push_offset(&mut self.out, start, radix);
                }
                self.out.extend_from_slice(&self.pending);
                self.pending.clear();
                self.printing = true;
            }
            if self.printing {
                self.out.extend_from_slice(run);
                if self.out.len() >= 16384 {
                    self.flush()?;
                }
            } else if !ended {
                self.pending
                    .try_reserve(run.len())
                    .map_err(|_| "strings: prefix exceeds memory budget")?;
                self.pending.extend_from_slice(run);
            }
            if ended {
                self.pending.clear();
                if self.printing {
                    self.printing = false;
                    self.out.push(b'\n');
                    if self.out.len() >= 16384 {
                        self.flush()?;
                    }
                }
                i += 1;
                self.offset += (run.len() + 1) as u64;
            } else {
                self.offset += run.len() as u64;
            }
        }
        Ok(())
    }
}

fn sections(opts: &Options, name: &[u8], bytes: &[u8]) -> Result<(), String> {
    let mut scan = Scan::new(opts, name, 0);
    if bytes.starts_with(b"\x7fELF") {
        let file = rustbox_core::read_elf(bytes)?;
        if let Some(sections) = file.section_headers() {
            let mut budget = bytes.len();
            for i in 0..sections.len() {
                let section = sections.get(i).map_err(|e| e.to_string())?;
                if section.sh_flags & u64::from(SHF_ALLOC) == 0 || section.sh_type == SHT_NOBITS {
                    continue;
                }
                let (data, _) = file.section_data(&section).map_err(|e| e.to_string())?;
                budget = budget
                    .checked_sub(data.len())
                    .ok_or("strings: ELF sections exceed input size")?;
                scan.offset = section.sh_offset;
                scan.feed(data)?;
                scan.finish()?;
            }
            return Ok(());
        }
    }
    scan.feed(bytes)?;
    scan.finish()
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let (opts, mut files) = options(args)?;
    let stdin = files.is_empty();
    if stdin {
        files.push(b"-");
    }
    let mut buffer = [0; 16384];
    let mut failure = false;
    for (name, operand) in files.iter().zip(stream::confine(&files)?) {
        let reader = match operand.open() {
            Ok(r) => r,
            Err(e) => {
                write_fd(2, b"strings: ")?;
                write_fd(2, name)?;
                write_fd(2, b": ")?;
                write_fd(2, e.as_bytes())?;
                write_fd(2, b"\n")?;
                failure = true;
                continue;
            }
        };
        let mut scan = Scan::new(&opts, if stdin { b"{standard input}" } else { name }, 0);
        let mut object = Vec::new();
        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            if opts.data && !stdin {
                if n as u64 + object.len() as u64 > 1 << 32 {
                    return Err("strings: input exceeds 4 GiB".into());
                }
                object
                    .try_reserve(n)
                    .map_err(|_| "strings: input exceeds memory budget")?;
                object.extend_from_slice(&buffer[..n]);
            } else {
                scan.feed(&buffer[..n])?;
            }
        }
        if opts.data && !stdin {
            sections(&opts, name, &object)?;
        } else {
            scan.finish()?;
        }
    }
    if failure {
        stream::exit(1)
    }
    Ok(())
}
