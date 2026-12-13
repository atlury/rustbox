#![no_std]
#![no_main]
rustbox_generator_abi::standalone!(argv |args| rustbox_awk::run(&args[1..]), |_| rustbox_sys::Startup::InheritCpu, b"awk: panic\n");
