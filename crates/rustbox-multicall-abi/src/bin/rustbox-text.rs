#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_primitives::text, b"rustbox-text: panic\n");
