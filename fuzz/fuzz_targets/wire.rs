#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::wire::{Collector, Flight, HEADER, MAX, PIECE, parse};

fuzz_target!(|data: &[u8]| {
    if let Ok((kind, sid, body)) = parse(data) {
        assert!((HEADER..=MAX).contains(&data.len()));
        assert_eq!(&data[..6], b"QLP2\x02\x01");
        assert_eq!(data[6], kind);
        assert_eq!(data[7..HEADER], sid);
        assert_eq!(body, &data[HEADER..]);
    }
    for shape in [Flight::Init, Flight::Server, Flight::Auth] {
        let mut collector = Collector::new(shape);
        let mut model = vec![None; shape.size().div_ceil(PIECE)];
        // Length-prefixed operations allow short final pieces anywhere in the stream.
        let mut rest = data;
        while let Some((size, after)) = rest.split_at_checked(2) {
            let n = u16::from_be_bytes(size.try_into().unwrap()) as usize;
            let Some((frag, tail)) = after.split_at_checked(n) else {
                break;
            };
            rest = tail;
            let result = collector.add(frag);
            let Some((&idx, piece)) = frag.split_first() else {
                assert!(result.is_err());
                continue;
            };
            let index = usize::from(idx);
            let Some(slot) = model.get_mut(index) else {
                assert!(result.is_err());
                continue;
            };
            if piece.len() != PIECE.min(shape.size() - index * PIECE)
                || slot.is_some_and(|p| p != piece)
            {
                assert!(result.is_err());
                continue;
            }
            *slot = Some(piece);
            match result.unwrap() {
                Some(bytes) => {
                    assert!(model.iter().all(Option::is_some));
                    assert_eq!(bytes.len(), shape.size());
                    for (i, p) in bytes.chunks(PIECE).enumerate() {
                        assert_eq!(Some(p), model[i]);
                    }
                }
                None => assert!(model.iter().any(Option::is_none)),
            }
        }
    }
});
