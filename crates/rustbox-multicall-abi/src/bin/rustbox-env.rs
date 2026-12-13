#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_primitives::env, rustbox_primitives::env_startup, b"rustbox-env: panic\n");
