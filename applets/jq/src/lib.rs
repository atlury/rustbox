#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod value;

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use hifijson::{SliceLexer, token::Lex};
use jaq_core::{
    Compiler, Ctx, ValT, Vars,
    data::JustLut,
    load::{Arena, File, Loader},
    native::{self, bome, v},
};
use rustbox_sys::{stream, write_fd};
use value::V;
type Data = JustLut<V>;
type Result<T = ()> = core::result::Result<T, String>;

fn text(b: &[u8]) -> Result<&str> {
    core::str::from_utf8(b).map_err(|_| "invalid UTF-8".into())
}
fn fail(code: i32, msg: &str) -> ! {
    let _ = write_fd(2, format!("jq: {msg}\n").as_bytes());
    stream::exit(code)
}
fn next(lexer: &mut SliceLexer) -> Result<Option<V>> {
    let Some(c) = lexer.ws_peek() else {
        return Ok(None);
    };
    Ok(Some(V::parse_lexer(128, c, lexer)?))
}
fn single(data: &[u8]) -> Result<V> {
    let mut lexer = SliceLexer::new(data);
    let v = next(&mut lexer)?.ok_or("expected JSON")?;
    if lexer.ws_peek().is_some() {
        return Err("unexpected trailing input".into());
    }
    Ok(v)
}
fn natives() -> impl Iterator<Item = native::Fun<Data>> {
    use jaq_core::Error;
    let functions: [native::Filter<jaq_core::RunPtr<Data>>; 9] = [
        ("null", v(0), |_| bome(Ok(V::Null))),
        ("type", v(0), |(_, x)| bome(Ok(x.kind()))),
        ("length", v(0), |(_, x)| bome(x.length())),
        ("sort", v(0), |(_, x)| bome(x.sorted(false))),
        ("unique", v(0), |(_, x)| bome(x.sorted(true))),
        ("tonumber", v(0), |(_, x)| {
            bome(match x {
                V::Num(_) | V::Wide(_) => Ok(x),
                V::Str(s) => V::from_num(&s),
                _ => Err(Error::str("expected number")),
            })
        }),
        ("fromjson", v(0), |(_, x)| {
            bome(match x {
                V::Str(s) => single(s.as_bytes()).map_err(Error::str),
                _ => Err(Error::str("expected JSON string")),
            })
        }),
        ("tojson", v(0), |(_, x)| bome(Ok(x.to_string().into()))),
        ("has", v(1), |(mut c, x)| {
            bome(match (x, c.pop_var()) {
                (V::Object(m), V::Str(k)) => Ok(m.has(&k).into()),
                (V::Array(_), V::Wide(_)) => Ok(false.into()),
                (V::Array(a), V::Num(n)) => {
                    Ok((n >= 0. && n < a.len() as f64 && n as usize as f64 == n).into())
                }
                (V::Null, _) => Ok(false.into()),
                _ => Err(Error::str("invalid key")),
            })
        }),
    ];
    functions.into_iter().map(|f| native::run::<Data>(f))
}
const DEFS: &str = r#"
def keys: keys_unsorted | sort;
def add: reduce .[] as $x (null; . + $x);
def min: sort | first;
def max: sort | last;
def reverse: [range(length-1; -1; -1) as $i | .[$i]];
def values: select(. != null);
def arrays: select(type == "array");
def objects: select(type == "object");
def numbers: select(type == "number");
def strings: select(type == "string");
def split($d): . / $d;
def sort_by(f): [to_entries[] | [(.value | [f]),.key,.value]] | sort | map(.[2]);
"#;
pub fn run(args: &[&[u8]]) -> Result {
    let (mut compact, mut raw, mut slurp, mut null, mut status, mut sorted, mut join) =
        (false, false, false, false, false, false, false);
    let mut lines = false;
    let mut keys = Vec::new();
    let mut values = Vec::new();
    let mut args = args.iter().copied();
    let program = loop {
        let Some(a) = args.next() else { break "." };
        match a {
            b"--" => break text(args.next().ok_or("expected filter")?)?,
            b"--arg" | b"--argjson" => {
                let k = text(args.next().ok_or("missing name")?)?;
                let val = args.next().ok_or("missing value")?;
                keys.push(["$", k].concat());
                values.push(if a == b"--arg" {
                    text(val)?.to_string().into()
                } else {
                    single(val)?
                });
            }
            b"--compact-output" => compact = true,
            b"--raw-output" => raw = true,
            b"--raw-input" => lines = true,
            b"--null-input" => null = true,
            b"--sort-keys" => sorted = true,
            b"--slurp" => slurp = true,
            b"--exit-status" => status = true,
            [b'-', flags @ ..] if flags.first().is_some_and(u8::is_ascii_alphabetic) => {
                for c in flags {
                    match c {
                        b'c' => compact = true,
                        b'r' => raw = true,
                        b'R' => lines = true,
                        b's' => slurp = true,
                        b'n' => null = true,
                        b'e' => status = true,
                        b'S' => sorted = true,
                        b'j' => {
                            raw = true;
                            join = true
                        }
                        _ => return Err("unsupported jq flag".into()),
                    }
                }
            }
            _ => break text(a)?,
        }
    };
    if program.len() > 16384 {
        return Err("filter exceeds 16 KiB".into());
    }
    let mut files: Vec<_> = args.collect();
    if files.is_empty() {
        files.push(b"-")
    }
    let inputs = stream::confine(if null { &[] } else { &files })?;
    let arena = Arena::default();
    let defs = jaq_core::load::parse(DEFS, |p| p.defs()).ok_or("invalid built-in definitions")?;
    let loader = Loader::new(jaq_core::defs().chain(defs));
    let modules = loader
        .load(
            &arena,
            File {
                code: program,
                path: (),
            },
        )
        .unwrap_or_else(|_| fail(3, "invalid filter or unsupported import"));
    let filter = Compiler::default()
        .with_global_vars(keys.iter().map(String::as_str))
        .with_funs(
            jaq_core::funs()
                .chain(natives())
                .map(|(n, a, f)| (n as &str, a, f)),
        )
        .compile(modules)
        .unwrap_or_else(|_| fail(3, "invalid filter or unknown function"));
    let ctx = Ctx::<Data>::new(&filter.lut, Vars::new(values));
    let mut last = 4;
    let mut out = String::with_capacity(8192);
    let mut eval = |input: V| -> Result {
        for item in filter.id.run((ctx.clone(), input)) {
            let v = match jaq_core::unwrap_valr(item) {
                Ok(v) => v,
                Err(e) => {
                    if !out.is_empty() {
                        let _ = write_fd(1, out.as_bytes());
                        out.clear();
                    }
                    fail(5, &e.to_string())
                }
            };
            last = if v.as_bool() { 0 } else { 1 };
            if raw && let V::Str(s) = &v {
                out.push_str(s)
            } else {
                v.render(&mut out, !compact, sorted, 0)
                    .map_err(|_| "invalid output")?
            }
            if !join {
                out.push('\n')
            }
            if out.len() >= 65536 {
                write_fd(1, out.as_bytes())?;
                out.clear();
            }
        }
        if !out.is_empty() {
            write_fd(1, out.as_bytes())?;
            out.clear();
        }
        Ok(())
    };
    if null {
        eval(V::Null)?
    } else {
        let mut all = vec![];
        let mut total = 0;
        let mut buf = Vec::new();
        let string = |bytes: &[u8]| V::Str(String::from_utf8_lossy(bytes).as_ref().into());
        for file in inputs {
            let reader = file.open()?;
            let mut chunk = [0; 16384];
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                total += n;
                if total > 16 << 20 {
                    return Err("input exceeds 16 MiB".into());
                }
                if lines && !slurp {
                    // A line may span reads or files. Only LF ends a record.
                    for part in chunk[..n].split_inclusive(|&b| b == b'\n') {
                        if let Some(line) = part.strip_suffix(b"\n") {
                            buf.extend_from_slice(line);
                            eval(string(&buf))?;
                            buf.clear();
                        } else {
                            buf.extend_from_slice(part);
                        }
                    }
                } else {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            if !lines {
                let mut lexer = SliceLexer::new(&buf);
                while let Some(value) = next(&mut lexer).unwrap_or_else(|e| fail(5, &e)) {
                    if slurp { all.push(value) } else { eval(value)? }
                }
                buf.clear();
            }
        }
        if lines {
            if slurp || !buf.is_empty() {
                eval(string(&buf))?
            }
        } else if slurp {
            eval(all.into_iter().collect())?
        }
    }
    if status && last != 0 {
        stream::exit(last)
    }
    Ok(())
}
