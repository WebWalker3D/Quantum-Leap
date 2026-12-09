// SPDX-License-Identifier: CPAL-1.0
//
// The contents of this file are subject to the Common Public Attribution License Version 1.0
// (the “License”); you may not use this file except in compliance with the License. You may
// obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
// based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
// cover use of software over a computer network and provide for limited attribution for the
// Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
// B.
// Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
// OF ANY KIND, either express or implied. See the License for the specific language governing
// rights and limitations under the License.
// The Original Code is Quantum Leap.
// The Original Developer is the Initial Developer.
// The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
// written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Contributor: none designated in this notice.

//! QLO4 fixed-grid recipes inspired by Shard Rush by Blaine Bouvier.
//!
//! Logical data and the optional basis are bounded local snapshots. Only the
//! caller selects the basis. The operation ID identifies a submission.

use crate::{
    carrier::Carrier,
    crypto::{Identity, Pin},
    invalid, transport,
};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io, net::SocketAddr, time::Instant};

pub const SHARD_SIZE: usize = 65536;
pub const MAX_OBJECT: usize = 64 * 1024 * 1024;
const HEADER: usize = 112;
const DESCRIPTOR: usize = 33;
const MAX_PACK: usize = HEADER + MAX_OBJECT + DESCRIPTOR * (MAX_OBJECT / SHARD_SIZE);
const ZERO_SHARD: &[u8; SHARD_SIZE] = &[0; SHARD_SIZE];

#[derive(Debug, Eq, PartialEq)]
pub struct DecodedObject {
    pub operation_id: [u8; 16],
    pub data: Vec<u8>,
    pub digest: [u8; 32],
    pub encoded_size: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ObjectReceipt {
    pub digest: [u8; 32],
    pub operation_id: [u8; 16],
    pub encoded_size: usize,
}

pub struct ObjectOptions<'a> {
    pub basis: Option<&'a [u8]>,
    pub operation_id: [u8; 16],
    pub literal_only: bool,
}

enum Recipe<'a> {
    Raw(&'a [u8]),
    Zero,
    Basis,
    Repeat(u32),
}

fn check_basis(basis: Option<&[u8]>) -> io::Result<()> {
    if basis.is_some_and(|bytes| bytes.len() > MAX_OBJECT) {
        return Err(invalid("basis exceeds size limit"));
    }
    Ok(())
}

/// Encode a deterministic pack. Equal-length repeats use the earliest identical shard.
pub fn encode(
    data: &[u8],
    basis: Option<&[u8]>,
    operation_id: [u8; 16],
    literal_only: bool,
) -> io::Result<Vec<u8>> {
    if data.len() > MAX_OBJECT {
        return Err(invalid("object exceeds size limit"));
    }
    check_basis(basis)?;
    let count = data.len().div_ceil(SHARD_SIZE);
    let mut recipes = Vec::new();
    recipes.try_reserve_exact(count)?;
    let mut earlier = HashMap::new();
    if !literal_only {
        earlier.try_reserve(count)?;
    }
    let mut uses_basis = false;
    let mut encoded_len = HEADER + count * DESCRIPTOR;
    for (index, shard) in data.chunks(SHARD_SIZE).enumerate() {
        let index32 = index as u32; // count <= 1024
        let start = index * SHARD_SIZE;
        let recipe = if literal_only {
            Recipe::Raw(shard)
        } else {
            let first = *earlier.entry(shard).or_insert(index32);
            if shard == &ZERO_SHARD[..shard.len()] {
                Recipe::Zero
            } else if basis.and_then(|b| b.get(start..start + shard.len())) == Some(shard) {
                uses_basis = true;
                Recipe::Basis
            } else if first < index32 {
                Recipe::Repeat(first)
            } else {
                Recipe::Raw(shard)
            }
        };
        encoded_len += match recipe {
            Recipe::Raw(bytes) => bytes.len(),
            Recipe::Repeat(_) => 4,
            _ => 0,
        };
        recipes.push(recipe);
    }
    let mut pack = Vec::new();
    pack.try_reserve_exact(encoded_len)?;
    pack.extend_from_slice(b"QLO4");
    pack.extend_from_slice(&[1, u8::from(uses_basis), 0, 0]);
    pack.extend_from_slice(&operation_id);
    pack.extend_from_slice(&(data.len() as u64).to_be_bytes());
    pack.extend_from_slice(&(SHARD_SIZE as u32).to_be_bytes());
    pack.extend_from_slice(&(count as u32).to_be_bytes());
    pack.extend_from_slice(&Sha256::digest(data));
    if let Some(snapshot) = basis.filter(|_| uses_basis) {
        pack.extend_from_slice(&(snapshot.len() as u64).to_be_bytes());
        pack.extend_from_slice(&Sha256::digest(snapshot));
    } else {
        pack.extend_from_slice(&[0; 40]);
    }
    for (recipe, shard) in recipes.into_iter().zip(data.chunks(SHARD_SIZE)) {
        pack.push(match recipe {
            Recipe::Raw(_) => 0,
            Recipe::Zero => 1,
            Recipe::Basis => 2,
            Recipe::Repeat(_) => 3,
        });
        pack.extend_from_slice(&Sha256::digest(shard));
        match recipe {
            Recipe::Raw(bytes) => pack.extend_from_slice(bytes),
            Recipe::Repeat(index) => pack.extend_from_slice(&index.to_be_bytes()),
            _ => {}
        }
    }
    Ok(pack)
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> io::Result<&'a [u8]> {
    input
        .split_off(..length)
        .ok_or_else(|| invalid("truncated object pack"))
}

/// Verify the complete pack and return reconstructed logical bytes and identity.
pub fn decode(pack: &[u8], basis: Option<&[u8]>) -> io::Result<DecodedObject> {
    if pack.len() > MAX_PACK {
        return Err(invalid("pack exceeds size limit"));
    }
    check_basis(basis)?;
    let mut input = pack;
    let header = take(&mut input, HEADER)?;
    if &header[..5] != b"QLO4\x01" || header[5] > 1 || header[6..8] != [0; 2] {
        return Err(invalid("invalid object header"));
    }
    let size64 = u64::from_be_bytes(header[24..32].try_into().unwrap());
    if size64 > MAX_OBJECT as u64 {
        return Err(invalid("logical size exceeds limit"));
    }
    let size = size64 as usize;
    let count = size.div_ceil(SHARD_SIZE);
    if header[32..36] != (SHARD_SIZE as u32).to_be_bytes()
        || header[36..40] != (count as u32).to_be_bytes()
    {
        return Err(invalid("invalid shard geometry"));
    }
    let local = if header[5] == 1 {
        let snapshot = basis.ok_or_else(|| invalid("local basis required"))?;
        if header[72..80] != (snapshot.len() as u64).to_be_bytes() {
            return Err(invalid("basis length mismatch"));
        }
        Some(snapshot)
    } else {
        if header[72..112] != [0; 40] {
            return Err(invalid("unused basis metadata"));
        }
        None
    };
    // Each reference points into stable snapshots or ZERO_SHARD. Resolve framing
    // and verify each referenced shard before allocating the logical output.
    let mut verified: Vec<&[u8]> = Vec::new();
    verified.try_reserve_exact(count)?;
    let mut uses_basis = false;
    let mut logical = Sha256::new();
    for index in 0..count {
        let descriptor = take(&mut input, DESCRIPTOR)?;
        let start = index * SHARD_SIZE;
        let length = SHARD_SIZE.min(size - start);
        let shard = match descriptor[0] {
            0 => take(&mut input, length)?,
            1 => &ZERO_SHARD[..length],
            2 => {
                let snapshot = local.ok_or_else(|| invalid("unexpected basis reference"))?;
                let shard = snapshot
                    .get(start..start + length)
                    .ok_or_else(|| invalid("invalid basis extent"))?;
                if !uses_basis && Sha256::digest(snapshot)[..] != header[80..112] {
                    return Err(invalid("basis digest mismatch"));
                }
                uses_basis = true;
                shard
            }
            3 => {
                let prior = u32::from_be_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
                verified
                    .get(prior)
                    .copied()
                    .filter(|s| s.len() == length)
                    .ok_or_else(|| invalid("invalid earlier shard reference"))?
            }
            _ => return Err(invalid("unknown shard kind")),
        };
        if Sha256::digest(shard)[..] != descriptor[1..33] {
            return Err(invalid("shard digest mismatch"));
        }
        logical.update(shard);
        verified.push(shard);
    }
    if !input.is_empty() || uses_basis != local.is_some() {
        return Err(invalid("trailing object bytes or inconsistent basis flag"));
    }
    let digest: [u8; 32] = logical.finalize().into();
    if header[40..72] != digest[..] {
        return Err(invalid("logical digest mismatch"));
    }
    let mut data = Vec::new();
    data.try_reserve_exact(size)?;
    for shard in verified {
        data.extend_from_slice(shard);
    }
    Ok(DecodedObject {
        operation_id: header[8..24].try_into().unwrap(),
        encoded_size: pack.len(),
        data,
        digest,
    })
}

/// Return logical SHA-256 once the fixed-service transport has verified its pack receipt.
pub fn send_object(
    socket: &mut Carrier,
    addr: impl Into<SocketAddr>,
    me: &Identity,
    peer: &Pin,
    data: &[u8],
    options: ObjectOptions<'_>,
    end: Instant,
) -> Result<[u8; 32], transport::SendError> {
    Ok(send_object_with_receipt(socket, addr, me, peer, data, options, end)?.digest)
}

/// Report the logical digest, operation ID and actual size of the receipted pack.
pub fn send_object_with_receipt(
    socket: &mut Carrier,
    addr: impl Into<SocketAddr>,
    me: &Identity,
    peer: &Pin,
    data: &[u8],
    options: ObjectOptions<'_>,
    end: Instant,
) -> Result<ObjectReceipt, transport::SendError> {
    let pack = encode(
        data,
        options.basis,
        options.operation_id,
        options.literal_only,
    )?;
    transport::send_object_payload(socket, addr.into(), me, peer, &pack, end)?;
    Ok(ObjectReceipt {
        digest: pack[40..72].try_into().unwrap(),
        operation_id: options.operation_id,
        encoded_size: pack.len(),
    })
}

/// Validate before synchronous delivery. A callback failure prevents acceptance.
pub fn receive_object(
    socket: &mut Carrier,
    me: &Identity,
    peer: &Pin,
    basis: Option<&[u8]>,
    deliver: impl FnOnce(&DecodedObject) -> io::Result<()>,
    credit: usize,
    end: Instant,
) -> io::Result<[u8; 32]> {
    check_basis(basis)?;
    let mut digest = None;
    transport::receive_object_payload(
        socket,
        me,
        peer,
        |pack| {
            let obj = decode(pack, basis)?;
            deliver(&obj)?;
            digest = Some(obj.digest);
            Ok(())
        },
        credit,
        end,
    )?;
    digest.ok_or_else(|| invalid("object transport completed without delivery"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &[u8] = include_bytes!("../docs/vectors/object4.bin");
    const OP: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn example() -> (Vec<u8>, Vec<u8>) {
        let mut basis = vec![b'A'; SHARD_SIZE];
        let mut data = basis.repeat(2);
        data.extend_from_slice(ZERO_SHARD);
        data.extend_from_slice(b"end!\n");
        basis.push(b'!');
        (data, basis)
    }

    #[test]
    fn canonical_golden_and_literal_escape() {
        let (data, basis) = example();
        assert_eq!(encode(&data, Some(&basis), OP, false).unwrap(), GOLDEN);
        let object = decode(GOLDEN, Some(&basis)).unwrap();
        assert_eq!(object.operation_id, OP);
        assert_eq!(object.encoded_size, GOLDEN.len());
        assert_eq!(object.data, data);
        assert_eq!(object.digest[..], Sha256::digest(&data)[..]);
        let raw = encode(&data, Some(&basis), OP, true).unwrap();
        assert_eq!(raw.len(), HEADER + data.len() + 4 * DESCRIPTOR);
        assert_eq!(raw[5], 0);
        assert_eq!(&raw[72..112], &[0; 40]);
        assert_eq!(decode(&raw, None).unwrap().data, data);
    }

    #[test]
    fn loopback_returns_logical_digest_after_verified_delivery() {
        use crate::{carrier::deadline, crypto};
        use ml_dsa::Keypair;
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut rx = Carrier::bind(local, None).unwrap();
        let mut tx = Carrier::bind(local, None).unwrap();
        let dest = rx.local_addr().unwrap();
        let sender = crypto::identity(&[51; 32]).unwrap();
        let listener = crypto::identity(&[52; 32]).unwrap();
        let (data, basis) = example();
        let expected: [u8; 32] = Sha256::digest(&data).into();
        let end = deadline(5.).unwrap();
        std::thread::scope(|scope| {
            let received = scope.spawn(|| {
                receive_object(
                    &mut rx,
                    &listener,
                    &sender.verifying_key(),
                    Some(&basis),
                    |obj| {
                        assert_eq!(obj.operation_id, OP);
                        assert_eq!(obj.digest, expected);
                        assert_eq!(obj.data, data);
                        Ok(())
                    },
                    17,
                    end,
                )
            });
            let options = ObjectOptions {
                basis: Some(&basis),
                operation_id: OP,
                literal_only: false,
            };
            let confirmed = send_object_with_receipt(
                &mut tx,
                dest,
                &sender,
                &listener.verifying_key(),
                &data,
                options,
                end,
            )
            .unwrap();
            assert_eq!(confirmed.digest, expected);
            assert_eq!(confirmed.operation_id, OP);
            assert_eq!(confirmed.encoded_size, GOLDEN.len());
            assert_eq!(received.join().unwrap().unwrap(), expected);
        });
    }

    #[test]
    fn canonical_priority_and_earliest_repeat() {
        let mut data = vec![7; 4 * SHARD_SIZE];
        data.extend_from_slice(ZERO_SHARD);
        let mut basis = data.clone();
        basis[2 * SHARD_SIZE..4 * SHARD_SIZE].fill(2);
        let pack = encode(&data, Some(&basis), OP, false).unwrap();
        assert_eq!(
            [pack[112], pack[145], pack[178], pack[215], pack[252]],
            [2, 2, 3, 3, 1]
        );
        assert_eq!(pack[211..215], [0; 4]);
        assert_eq!(pack[248..252], [0; 4]);
        assert_eq!(decode(&pack, Some(&basis)).unwrap().data, data);
    }

    #[test]
    fn empty_and_short_final_lengths() {
        for n in [0, 1, SHARD_SIZE - 1, SHARD_SIZE, SHARD_SIZE + 1] {
            for byte in [0, 42] {
                let data = vec![byte; n];
                let pack = encode(&data, None, OP, false).unwrap();
                assert_eq!(decode(&pack, None).unwrap().data, data);
                if n == 0 {
                    assert_eq!(pack.len(), HEADER);
                }
                if byte == 42 && n == SHARD_SIZE + 1 {
                    assert_eq!(pack[HEADER + SHARD_SIZE + DESCRIPTOR], 0);
                }
            }
        }
    }

    #[test]
    fn strict_framing_and_digest_failures() {
        let (_, basis) = example();
        for (index, delta) in [
            (0, 1),
            (4, 1),
            (5, 4),
            (7, 1),
            (24, 1),
            (35, 1),
            (39, 1),
            (40, 8),
            (72, 1),
            (80, 1),
            (112, 8),
            (113, 1),
            (146, 1),
            (210, 1),
            (252, 1),
        ] {
            let mut pack = GOLDEN.to_vec();
            pack[index] ^= delta;
            assert!(
                decode(&pack, Some(&basis)).is_err(),
                "accepted corruption at {index}"
            );
        }
        for cut in 0..GOLDEN.len() {
            assert!(
                decode(&GOLDEN[..cut], Some(&basis)).is_err(),
                "accepted truncation at {cut}"
            );
        }
        let mut trailing = GOLDEN.to_vec();
        trailing.push(0);
        assert!(decode(&trailing, Some(&basis)).is_err());
    }

    #[test]
    fn repeat_must_be_earlier_and_same_length() {
        let (_, basis) = example();
        for prior in [1u32, 2, u32::MAX] {
            let mut pack = GOLDEN.to_vec();
            pack[178..182].copy_from_slice(&prior.to_be_bytes());
            assert!(decode(&pack, Some(&basis)).is_err());
        }
        let mut wrong_length = GOLDEN[..248].to_vec();
        wrong_length[215] = 3;
        wrong_length.extend_from_slice(&0u32.to_be_bytes());
        assert!(decode(&wrong_length, Some(&basis)).is_err());
    }

    #[test]
    fn basis_flag_complete_hash_and_extent() {
        let (_, mut basis) = example();
        assert!(decode(GOLDEN, None).is_err());
        basis[SHARD_SIZE] = b'?';
        assert!(decode(GOLDEN, Some(&basis)).is_err()); // unused byte still commits
        let mut pack = GOLDEN.to_vec();
        pack[72..80].copy_from_slice(&1u64.to_be_bytes());
        pack[80..112].copy_from_slice(&Sha256::digest(&basis[..1]));
        assert!(decode(&pack, Some(&basis[..1])).is_err());
        pack[5] = 0;
        assert!(decode(&pack, Some(&basis)).is_err());
        pack[72..112].fill(0);
        assert!(decode(&pack, Some(&basis)).is_err());
        let mut raw = encode(b"abc", None, OP, false).unwrap();
        raw[5] = 1;
        raw[72..112].copy_from_slice(&GOLDEN[72..112]);
        let (_, basis) = example();
        assert!(decode(&raw, Some(&basis)).is_err());
    }

    #[test]
    fn maximum_zero_expansion_and_independent_caps() {
        let data = vec![0; MAX_OBJECT + 1];
        let pack = encode(&data[..MAX_OBJECT], None, OP, false).unwrap();
        assert_eq!(pack.len(), HEADER + 1024 * DESCRIPTOR);
        assert!(decode(&pack, None).unwrap().data == data[..MAX_OBJECT]);
        assert!(encode(&data, None, OP, false).is_err());
        assert!(encode(b"", Some(&data), OP, true).is_err());
        assert!(decode(&pack, Some(&data)).is_err());
        assert!(decode(&vec![0; MAX_PACK + 1], None).is_err());
        for size in [MAX_OBJECT as u64 + 1, u64::MAX] {
            let mut bad = pack.clone();
            bad[24..32].copy_from_slice(&size.to_be_bytes());
            assert!(decode(&bad, None).is_err());
        }
    }

    #[test]
    fn maximum_fresh_raw_object_fits_pack_budget() {
        let mut data = vec![0; MAX_OBJECT];
        getrandom::fill(&mut data).unwrap();
        let pack = encode(&data, None, OP, false).unwrap();
        assert_eq!(pack.len(), MAX_PACK);
        assert!(decode(&pack, None).unwrap().data == data);
    }
}
