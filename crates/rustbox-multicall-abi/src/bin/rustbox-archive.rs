#![no_std]
#![no_main]

rustbox_generator_abi::standalone!(argv rustbox_archive::combined, rustbox_archive::startup, b"archive codec: panic\n");
