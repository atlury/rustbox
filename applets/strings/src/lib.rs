//! C-locale strings from byte streams and initialized ELF sections.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{
    format,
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
        let printable = |b: u8| b == b'\t' || (b' '..=b'~').contains(&b);
        for part in bytes.split_inclusive(|&b| !printable(b)) {
            let ended = !printable(part[part.len() - 1]);
            let run = &part[..part.len() - usize::from(ended)];
            if !self.printing && run.len() >= self.opts.minimum - self.pending.len() {
                if self.opts.filename {
                    self.out.extend_from_slice(self.name);
                    self.out.extend_from_slice(b": ");
                }
                let start = self.offset - self.pending.len() as u64;
                if let Some(radix) = self.opts.radix {
                    let prefix = match radix {
                        b'x' => format!("{start:7x} "),
                        b'o' => format!("{start:7o} "),
                        _ => format!("{start:7} "),
                    };
                    self.out.extend_from_slice(prefix.as_bytes());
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
            }
            self.offset += part.len() as u64;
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
