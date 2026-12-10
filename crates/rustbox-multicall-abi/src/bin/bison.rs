#![no_std]
#![no_main]

#[unsafe(no_mangle)]
unsafe extern "C" fn main(argc: libc::c_int, argv: *const *const libc::c_char) -> libc::c_int {
    // musl's CRT supplies argc valid argument strings.
    unsafe { rustbox_generator_abi::enter(argc, argv, |args| rustbox_bison::run(&args[1..])) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    let _ = rustbox_sys::write_fd(2, b"bison: internal error\n");
    unsafe { libc::_exit(101) }
}
