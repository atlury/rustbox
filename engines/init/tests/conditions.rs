#![forbid(unsafe_code)]
use rustbox_init_core::Gate;

#[test]
fn blocking_and_optional() {
    let mut trace = Vec::new();
    for blocking in 0u8..16 {
        for met in 0u8..16 {
            let mut gate = Gate::Ready;
            for bit in [1, 2, 4, 8] {
                gate.observe(blocking & bit != 0, met & bit != 0);
            }
            assert_eq!(gate.can_start(), blocking & !met == 0);
            assert_eq!(gate.all_met(), met == 15);
            trace.push(u8::from(gate.can_start()) + 2 * u8::from(gate.all_met()));
        }
    }
    if let Some(path) = std::env::var_os("GATE_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}
