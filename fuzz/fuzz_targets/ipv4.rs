#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    let _ = quantum_leap::carrier::decode_ipv4(data, 253);
    let _ = quantum_leap::carrier::decode_ipv4(data, 254);
});
