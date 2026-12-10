#![no_std]
#![no_main]

extern crate alloc;

fn dispatch(argv: &[&[u8]]) -> Result<(), alloc::string::String> {
    let basename = argv[0].rsplit(|&b| b == b'/').next().unwrap_or_default();
    let (command, args) = if basename == b"rustbox" {
        argv[1..].split_first().ok_or("expected applet name")?
    } else {
        (&basename, &argv[1..])
    };
    match *command {
        b"nm" => rustbox_nm::run(args),
        b"flex" => rustbox_flex::run(args),
        b"bison" => rustbox_bison::run(args),
        _ => Err("rustbox: unknown applet".into()),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn main(argc: libc::c_int, argv: *const *const libc::c_char) -> libc::c_int {
    // musl's CRT supplies argc valid argument strings.
    unsafe { rustbox_generator_abi::enter(argc, argv, dispatch) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    let _ = rustbox_sys::write_fd(2, b"rustbox: internal error\n");
    unsafe { libc::_exit(101) }
}
