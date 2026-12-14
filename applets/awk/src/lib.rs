//! Confined C-locale AWK for Linux build scripts.
#![no_std]
#![forbid(unsafe_code)]
#[macro_use]
extern crate alloc;
mod format;
mod generated;
mod io;
mod machine;
mod matcher;
mod sort;
mod value;
use crate::{
    io::{Files, decode, encode},
    machine::Interp,
    value::{Scalar, Value},
};
use alloc::{string::String, vec::Vec};
use rustbox_awk_syntax::{ast::Program, parse_full};
use rustbox_sys::{stream, write_fd};

fn execute(args: &[&[u8]]) -> Result<i32, String> {
    let mut args = args.iter().copied().peekable();
    let mut scripts = Vec::new();
    let mut assigns = Vec::new();
    let mut root = None;
    let mut extra = Vec::new();
    let mut outputs = Vec::new();
    while let Some(&opt) = args.peek() {
        if opt == b"--" {
            args.next();
            break;
        }
        if opt == b"--version" {
            write_fd(1, b"awk (Rustbox) 0.1.0\n")?;
            return Ok(0);
        }
        if opt == b"--help" {
            write_fd(1,b"usage: awk [--build-root DIR] [--input FILE] [--generate FILE] [-F sep] [-v var=value] [-f program] [program] [file ...]\n")?;
            return Ok(0);
        }
        if matches!(opt, b"--input" | b"--generate") {
            args.next();
            let name = args.next().ok_or("missing generator operand")?;
            if opt == b"--input" {
                extra.push(name)
            } else {
                outputs.push(name)
            }
            continue;
        }
        if opt == b"--build-root" {
            args.next();
            root = Some(args.next().ok_or("missing build root")?);
            continue;
        }
        if opt.len() < 2 || opt[0] != b'-' {
            break;
        }
        args.next();
        if !b"fFv".contains(&opt[1]) {
            return Err(format!("unknown option {}", decode(opt)));
        }
        let val = if opt.len() > 2 {
            &opt[2..]
        } else {
            args.next().ok_or("missing option argument")?
        };
        match opt[1] {
            b'f' => scripts.push(val),
            b'F' => assigns.push((String::from("FS"), decode(val))),
            _ => {
                assigns.push(
                    machine::operand_assign(&decode(val)).ok_or("expected variable assignment")?,
                );
            }
        }
    }
    let mut program = String::new();
    if scripts.is_empty() {
        program = decode(args.next().ok_or("missing AWK program")?)
    }
    let operands: Vec<_> = args.collect();
    let mut names = vec![b"-".as_slice()];
    names.extend(scripts.iter().copied());
    names.extend(
        operands
            .iter()
            .copied()
            .filter(|b| machine::operand_assign(&decode(b)).is_none()),
    );
    names.extend(extra);
    rustbox_sys::rewrite::generate(&names, root, &outputs, |pinned, root| {
        let files = Files {
            named: names
                .iter()
                .copied()
                .zip(pinned)
                .map(|(n, p)| (decode(n), p))
                .collect(),
            root,
        };
        for file in scripts {
            let mut lines = files.open(&decode(file))?;
            let mut terminator = String::new();
            while let Some(line) = lines.record(Some(b'\n'), &mut terminator)? {
                program.push_str(&line);
                program.push('\n')
            }
        }
        let (funcs, Program::Rules(rules)) = parse_full(&program)?;
        let mut machine = Interp::new(funcs, rules, files);
        machine.set_args(
            "awk",
            &operands.iter().map(|s| decode(s)).collect::<Vec<_>>(),
        )?;
        for (key, val) in assigns {
            machine.set_var(
                &key,
                Value::Scalar(Scalar::from_input(value::unescape(&val))),
            )?
        }
        machine.generated = generated::Generated::new(&outputs)?;
        let status = machine.run()?;
        Ok((
            status,
            if status == 0 {
                machine.generated.finish()?
            } else {
                vec![]
            },
        ))
    })
}
pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let status = execute(args).unwrap_or_else(|e| {
        let _ = write_fd(
            2,
            &encode(&format!("awk: {e}\n")).unwrap_or_else(|_| b"awk: runtime error\n".to_vec()),
        );
        2
    });
    stream::exit(status)
}
