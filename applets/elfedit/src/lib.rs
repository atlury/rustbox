#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_core::edit::{self, Options};
use rustbox_sys::rewrite;

pub fn run(args: &[&[u8]], strip: bool) -> Result<(), String> {
    let mut opt = Options::default();
    let mut out = None;
    let mut operands = Vec::new();
    let mut argv = args.iter().copied();
    let mut flags = true;
    let mut strip_mode = false;
    while let Some(arg) = argv.next() {
        if !flags || !arg.starts_with(b"-") {
            operands.push(arg);
            continue;
        }
        if arg == b"--" {
            flags = false;
            continue;
        }
        let (key, value) = match arg.iter().position(|&b| b == b'=') {
            Some(i) if arg.starts_with(b"--") => (&arg[..i], Some(&arg[i + 1..])),
            _ if !arg.starts_with(b"--") && arg.len() > 2 && b"RjOo".contains(&arg[1]) => {
                (&arg[..2], Some(&arg[2..]))
            }
            _ => (arg, None),
        };
        let mut val = || {
            value
                .or_else(|| argv.next())
                .ok_or("missing option argument")
        };
        match key {
            b"-S" | b"--strip-debug" | b"-g" if (strip || key != b"-S") && value.is_none() => {
                opt.debug = true;
                strip_mode = true;
            }
            b"--strip-all" | b"-S" | b"-s" if value.is_none() && (key != b"-s" || strip) => {
                opt.all = true;
                strip_mode = true;
            }
            b"-R" | b"--remove-section" => opt.remove.push(val()?),
            b"-j" | b"--only-section" if !strip => opt.only.push(val()?),
            b"--prefix-symbols" if !strip => opt.prefix = val()?,
            b"--prefix-alloc-sections" if !strip => opt.alloc_prefix = val()?,
            b"-O" | b"--output-target" if !strip => {
                if val()? != b"binary" {
                    return Err("objcopy: unsupported output target".into());
                }
                opt.binary = true;
            }
            b"-o" if strip && out.is_none() => out = Some(val()?),
            _ => return Err("unsupported ELF transform option".into()),
        }
    }
    opt.all |= strip && !strip_mode;
    if !strip && operands.len() == 2 {
        out = operands.pop();
    }
    if operands.is_empty() || (!strip || out.is_some()) && operands.len() != 1 {
        return Err("invalid number of file operands".into());
    }
    rewrite::each(&operands, |input| {
        rewrite::file(input, out.unwrap_or(input), false, |bytes, _| {
            if bytes.starts_with(b"!<arch>\n") {
                if opt.binary {
                    return Err("raw binary output requires a single ELF".into());
                }
                let archive = rustbox_core::archive::edit_members(bytes, opt.all, |member| {
                    edit::convert(member, &opt)
                })?;
                return Ok((archive, false));
            }
            let output = edit::convert(bytes, &opt)?;
            let executable = !opt.binary
                && matches!(
                    rustbox_core::read_elf(bytes)?.ehdr.e_type,
                    elf::abi::ET_EXEC | elf::abi::ET_DYN
                );
            Ok((output, executable))
        })
    })
}
