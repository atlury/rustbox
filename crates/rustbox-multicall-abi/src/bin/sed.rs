#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(
    argv | args | {
        match args[0].rsplit(|&b| b == b'/').next() {
            Some(b"ed") => rustbox_sed::edit(&args[1..]),
            Some(b"sed") => rustbox_sed::run(&args[1..]),
            Some(b"diff3") => rustbox_grep::diff3(&args[1..]),
            Some(b"sdiff") => rustbox_grep::sdiff(&args[1..]),
            Some(b"patch") => rustbox_grep::patch(&args[1..]),
            Some(b"cmp") => rustbox_grep::cmp(&args[1..]),
            Some(b"diff") => rustbox_grep::diff(&args[1..]),
            Some(b"egrep") => rustbox_grep::alias(&args[1..], false),
            Some(b"fgrep") => rustbox_grep::alias(&args[1..], true),
            Some(b"grep") => rustbox_grep::run(&args[1..]),
            _ => Err("unknown text applet".into()),
        }
    },
    b"text tool: panic\n"
);
