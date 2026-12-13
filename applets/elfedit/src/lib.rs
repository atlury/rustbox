#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_core::edit::{self, Options};
use rustbox_sys::rewrite;

pub fn run(args: &[&[u8]], strip: bool) -> Result<(), String> {
    // glibc emits a response file of section removals. Only the command
    // line can supply file operands. Parse the list inside the rewrite scope.
    if !strip && let [list, input, output] = args
        && let Some(path) = list.strip_prefix(b"@")
    {
        if [input, output].iter().any(|s| matches!(s.first(), Some(b'-' | b'@'))) {
            return Err("objcopy: expected input and output paths after response file".into());
        }
        let operand = rustbox_sys::stream::Operand::explicit(path);
        if !matches!(operand.regular_size()?, Some(0..=1048576)) {
            return Err("objcopy: expected a regular response file up to 1 MiB".into());
        }
        let reader = operand.open()?;
        return rewrite::file(input, output, false, |bytes, _| {
            let data = rustbox_sys::primitives::read_limited(reader, 1 << 20)
                .map_err(|_| "objcopy: cannot read response file")?;
            let mut fields = data.split(u8::is_ascii_whitespace).filter(|f| !f.is_empty());
            let mut opt = Options::default();
            while let Some(flag) = fields.next() {
                let name = fields.next().ok_or("objcopy: missing section name")?;
                if flag != b"-R" || !name.iter().all(|b| b.is_ascii_alphanumeric() || b"._-$".contains(b)) {
                    return Err("objcopy: expected literal -R SECTION pairs".into());
                }
                opt.remove.push(name);
            }
            transform(bytes, &opt)
        });
    }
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
            transform(bytes, &opt)
        })
    })
}

fn transform(bytes: &[u8], opt: &Options<'_>) -> Result<(Vec<u8>, bool), String> {
    if bytes.starts_with(b"!<arch>\n") {
        if opt.binary {
            return Err("raw binary output requires a single ELF".into());
        }
        let archive = rustbox_core::archive::edit_members(bytes, opt.all, |member| {
            edit::convert(member, opt)
        })?;
        return Ok((archive, false));
    }
    let output = edit::convert(bytes, opt)?;
    let executable = !opt.binary
        && matches!(
            rustbox_core::read_elf(bytes)?.ehdr.e_type,
            elf::abi::ET_EXEC | elf::abi::ET_DYN
        );
    Ok((output, executable))
}
