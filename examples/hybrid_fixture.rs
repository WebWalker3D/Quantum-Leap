// SPDX-License-Identifier: CPAL-1.0
//! Deterministic PUBLIC TEST MATERIAL only. This is not an operational key tool.
//! Used only by tools/check_hybrid_vectors.py --create; routine checks consume
//! the checked-in fixture and cannot overwrite it.
use ml_dsa::{KeyInit, MlDsa65, SignatureEncoding, Signer, SigningKey};
use ml_kem::{DecapsulationKey, MlKem768};

fn unhex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("hex"))
        .collect()
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        4,
        "PUBLIC TEST ONLY: kem seed randomness | sign seed message"
    );
    let seed = unhex(&args[2]);
    let input = unhex(&args[3]);
    match args[1].as_str() {
        "kem" => {
            let seed: [u8; 64] = seed.try_into().expect("64-byte seed");
            let randomness: [u8; 32] = input.try_into().expect("32-byte randomness");
            let key = DecapsulationKey::<MlKem768>::from_seed(seed.into());
            let (ciphertext, shared) = key
                .encapsulation_key()
                .encapsulate_deterministic(&randomness.into());
            println!("{} {}", hex(&shared), hex(&ciphertext));
        }
        "sign" => {
            let key = SigningKey::<MlDsa65>::new_from_slice(&seed).expect("32-byte identity seed");
            println!("{}", hex(&key.sign(&input).to_bytes()));
        }
        _ => panic!("expected kem or sign"),
    }
}
