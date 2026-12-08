#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_leap::{carrier::decode_ipv4, wire::parse};
fuzz_target!(|data: &[u8]| {
    for proto in [253, 254] {
        if let Ok((src, body)) = decode_ipv4(data, proto) {
            assert_eq!(src.port(), 0);
            assert_eq!(data[9], proto);
            assert_eq!(
                usize::from(u16::from_be_bytes([data[2], data[3]])),
                data.len()
            );
            assert_eq!(&data[12..16], &src.ip().octets());
            assert_eq!(body, &data[usize::from(data[0] & 15) * 4..]);
            assert!(parse(body).is_ok());
            assert!(decode_ipv4(data, proto ^ 3).is_err());
        }
    }
});
