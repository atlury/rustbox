#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_primitives::m4, |_| rustbox_sys::Startup::Execute, b"m4: panic\n");
