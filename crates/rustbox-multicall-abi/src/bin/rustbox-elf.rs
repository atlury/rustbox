#![no_std]
#![no_main]

extern crate alloc;

fn dispatch(argv: &[&[u8]]) -> Result<(), alloc::string::String> {
    let basename = argv[0].rsplit(|&b| b == b'/').next().unwrap_or_default();
    let (command, args) = if basename == b"rustbox-elf" {
        argv[1..].split_first().ok_or("expected ELF tool name")?
    } else {
        (&basename, &argv[1..])
    };
    let usage: &[u8] = match *command {
        b"ar" => b"ar [--build-root DIR] {r|q|t|m}[cDPisSTu] [POSITION] ARCHIVE [MEMBER...]\nar x ARCHIVE [MEMBER...]  (new files only)\n",
        b"addr2line" => b"addr2line [-afps] [-j SECTION] [-e FILE] [ADDRESS...]\n",
        b"nm" => b"nm [-npgDu] [--defined-only] [FILE...]\n",
        b"strings" => b"strings [-adf] [-n LENGTH] [-t d|o|x] [FILE...]\n",
        b"size" => b"size [-Bdt] [FILE...]\n",
        b"readelf" => b"readelf [-hSlserdnW] [--dyn-syms] [-x SECTION] [-p SECTION] FILE...\n",
        b"ranlib" => b"ranlib [-D|-U] [-t] ARCHIVE...\n",
        b"strip" => b"strip [-s|-g] [-R SECTION] [-o OUTPUT] FILE...\n",
        b"objcopy" => b"objcopy @REMOVE_LIST INPUT OUTPUT\nobjcopy [-S|-g] [-R SECTION] [-j SECTION -O binary] [--prefix-symbols=PREFIX] [--prefix-alloc-sections=PREFIX] INPUT [OUTPUT]\n",
        _ => return Err("rustbox-elf: unknown archive or ELF tool".into()),
    };
    if matches!(args, [b"--help"]) {
        return rustbox_sys::write_fd(1, usage);
    }
    if matches!(args, [b"--version"])
        || (*command == b"readelf" && matches!(args, [b"-v"]))
        || (*command != b"readelf" && matches!(args, [b"-V"]))
    {
        rustbox_sys::write_fd(1, b"Rustbox ")?;
        rustbox_sys::write_fd(1, command)?;
        return rustbox_sys::write_fd(1, concat!(" ", env!("CARGO_PKG_VERSION"), "\n").as_bytes());
    }
    match *command {
        b"ar" => rustbox_ar::run(args),
        b"ranlib" => rustbox_ar::ranlib(args),
        b"readelf" => rustbox_readelf::run(args),
        b"strip" => rustbox_elfedit::run(args, true),
        b"objcopy" => rustbox_elfedit::run(args, false),
        b"addr2line" => rustbox_readelf::addr2line(args),
        b"nm" => rustbox_nm::run(args),
        b"strings" => rustbox_strings::run(args),
        b"size" => rustbox_size::run(args),
        _ => Err("rustbox-elf: unknown archive or ELF tool".into()),
    }
}

rustbox_generator_abi::standalone!(argv dispatch, b"rustbox-elf: internal error\n");
