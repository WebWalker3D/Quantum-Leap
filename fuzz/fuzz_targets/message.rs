#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::{
    message::{MAX_MESSAGE, Message},
    wire::PIECE,
};

fuzz_target!(|data: &[u8]| {
    let mut message = Message::default();
    let mut done = false;
    for piece in data.chunks(25 + PIECE).take(32) {
        let before = message.bytes().to_vec();
        let result = message.append(piece);
        if done {
            assert!(result.is_err());
        }
        match result {
            Ok(end) => {
                assert_eq!(&message.bytes()[..before.len()], before);
                assert_eq!(&message.bytes()[before.len()..], &piece[25..]);
                assert!(message.bytes().len() <= MAX_MESSAGE);
                done = end;
                if done {
                    assert!(message.append(piece).is_err());
                }
            }
            Err(_) => assert_eq!(message.bytes(), before),
        }
    }
});
