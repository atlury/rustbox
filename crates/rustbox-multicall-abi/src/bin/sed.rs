#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(
    argv | args | {
        match args[0].rsplit(|&b| b == b'/').next() {
            Some(b"sed") => rustbox_sed::run(&args[1..]),
            Some(b"grep") => rustbox_grep::run(&args[1..]),
            _ => Err("unknown text applet".into()),
        }
    },
    b"text tool: panic\n"
);
