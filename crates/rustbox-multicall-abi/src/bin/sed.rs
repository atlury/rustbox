#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(
    argv | args | {
        let name = args[0].rsplit(|&b| b == b'/').next();
        if matches!(name, Some(b"cmp" | b"diff" | b"diff3" | b"sdiff" | b"patch" | b"ed")) {
            match &args[1..] {
                [b"--version"] => return rustbox_sys::write_fd(1, rustbox_sys::VERSION),
                [b"--help"] => return rustbox_sys::write_fd(1,
                    b"cmp [-sl] [-n N] [-i N[:M]] FILE [FILE [SKIP1 [SKIP2]]]\ndiff [-ruNq] [-U N] [-I PATTERN] FILE FILE\ndiff3 [-m [-E] [-L LABEL]...] MINE OLD YOURS\nsdiff [-st] [-w WIDTH] FILE FILE\npatch [-p N] [-i PATCH] [-o OUTPUT] [--dry-run] [FILE]\ned [-s] [FILE]\n"),
                _ => (),
            }
        }
        match name {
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
