#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::message::Message;
fuzz_target!(|data: &[u8]| {
    let mut message = Message::default();
    for piece in data.chunks(1125).take(10) {
        let _ = message.append(piece);
    }
});
