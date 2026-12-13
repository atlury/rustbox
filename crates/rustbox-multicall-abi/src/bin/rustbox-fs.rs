#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_primitives::fs, rustbox_primitives::fs_startup, b"rustbox-fs: panic\n");
