#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_primitives::encode, b"rustbox-encode: panic\n");
