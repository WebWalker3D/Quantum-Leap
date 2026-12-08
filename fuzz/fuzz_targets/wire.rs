#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::wire::{Collector, parse};
fuzz_target!(|data: &[u8]| {
    let _ = parse(data);
    let mut c = Collector::new(data.first().is_some_and(|v| v & 1 != 0));
    for part in data.chunks(1101).take(10) {
        let _ = c.add(part);
    }
});
