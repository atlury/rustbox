// Host-only driver for instrumenting the same parser and formatter as the applet.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = Vec::new();
    io::stdin()
        .take(256 * 1024 * 1024 + 1)
        .read_to_end(&mut input)?;
    if input.len() <= 256 * 1024 * 1024 {
        use rustbox_core::symbols::{Options, Sort};
        if let Ok(Some(rows)) = rustbox_core::symbols::read(
            &input,
            Options {
                sort: Sort::Numeric,
                dynamic: false,
                defined_only: false,
                undefined_only: false,
                external_only: false,
            },
        ) {
            let mut out = io::BufWriter::new(io::stdout().lock());
            for row in rows {
                out.write_all(row.prefix(&mut [0; 19]))?;
                out.write_all(row.name)?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
        }
    }
    Ok(())
}
