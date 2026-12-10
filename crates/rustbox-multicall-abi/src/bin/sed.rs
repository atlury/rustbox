#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(
    argv | args | {
        if args[0].rsplit(|&b| b == b'/').next() == Some(b"grep") {
            rustbox_grep::run(&args[1..])
        } else {
            rustbox_sed::run(&args[1..])
        }
    },
    b"text tool: panic\n"
);
