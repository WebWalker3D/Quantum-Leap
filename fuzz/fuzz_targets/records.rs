#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| quantum_leap::crypto::exercise_record_state(data));
