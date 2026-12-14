#![no_std]
#![no_main]
rustbox_generator_abi::standalone!(argv rustbox_bc::dispatch, b"bc: panic\n");
