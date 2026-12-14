#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(
    argv rustbox_primitives::primitives,
    rustbox_primitives::primitives_startup,
    b"rustbox-primitives: panic\n"
);
