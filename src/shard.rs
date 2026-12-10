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

//! QSH6 bounded content-defined recipes for immutable messages and snapshots.
//!
//! The caller selects the application context and optional immutable basis.
//! This codec performs no I/O or application acceptance. See docs/SHARD_V6.md.

use crate::invalid;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io, ops::Range};

pub const MIN_CHUNK: usize = 4096;
pub const MAX_CHUNK: usize = 65536;
pub const BOUNDARY_MASK: u64 = 0x3fff;
pub const MAX_OBJECT: usize = 64 * 1024 * 1024;
pub const MAX_BASIS: usize = MAX_OBJECT;
pub const MAX_CHUNKS: usize = MAX_OBJECT / MIN_CHUNK;
pub const HEADER_SIZE: usize = 144;
pub const DESCRIPTOR_SIZE: usize = 37;
pub const MAX_PACK: usize = HEADER_SIZE + MAX_OBJECT + MAX_CHUNKS * (DESCRIPTOR_SIZE + 4);

const RAW: u8 = 0;
const ZERO: u8 = 1;
const BASIS: u8 = 2;
const REPEAT: u8 = 3;
const RLE1: u8 = 4;
const HAS_BASIS: u8 = 1;
const HAS_RLE: u8 = 2;
const ZERO_CHUNK: &[u8; MAX_CHUNK] = &[0; MAX_CHUNK];

const fn gear_table() -> [u64; 256] {
    let mut result = [0; 256];
    let mut state = 0x514c_5036_5f53_4852u64;
    let mut index = 0;
    while index < result.len() {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        result[index] = value ^ (value >> 31);
        index += 1;
    }
    result
}

const GEAR: [u64; 256] = gear_table();

fn check_basis(basis: Option<&[u8]>) -> io::Result<()> {
    if basis.is_some_and(|snapshot| snapshot.len() > MAX_BASIS) {
        return Err(invalid("basis exceeds size limit"));
    }
    Ok(())
}

fn chunk_ranges(data: &[u8], literal: bool) -> io::Result<Vec<Range<usize>>> {
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(
        data.len()
            .div_ceil(if literal { MAX_CHUNK } else { MIN_CHUNK }),
    )?;
    if literal {
        for start in (0..data.len()).step_by(MAX_CHUNK) {
            ranges.push(start..(start + MAX_CHUNK).min(data.len()));
        }
        return Ok(ranges);
    }
    let mut start = 0;
    let mut rolling = 0u64;
    for (position, byte) in data.iter().copied().enumerate() {
        rolling = rolling.wrapping_shl(1).wrapping_add(GEAR[byte as usize]);
        let length = position + 1 - start;
        if length == MAX_CHUNK || (length >= MIN_CHUNK && rolling & BOUNDARY_MASK == 0) {
            if ranges.len() >= MAX_CHUNKS {
                return Err(invalid("chunk count exceeds limit"));
            }
            ranges.push(start..position + 1);
            start = position + 1;
            rolling = 0;
        }
    }
    if start != data.len() {
        if ranges.len() >= MAX_CHUNKS {
            return Err(invalid("chunk count exceeds limit"));
        }
        ranges.push(start..data.len());
    }
    Ok(ranges)
}

fn encode_rle(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(data.len() + data.len().div_ceil(128))?;
    let mut position = 0;
    while position < data.len() {
        let mut run = 1;
        while run < 130 && position + run < data.len() && data[position + run] == data[position] {
            run += 1;
        }
        if run >= 3 {
            encoded.push((128 + run - 3) as u8);
            encoded.push(data[position]);
            position += run;
            continue;
        }
        let start = position;
        position += run;
        while position < data.len() && position - start < 128 {
            if position + 2 < data.len()
                && data[position] == data[position + 1]
                && data[position] == data[position + 2]
            {
                break;
            }
            position += 1;
        }
        encoded.push((position - start - 1) as u8);
        encoded.extend_from_slice(&data[start..position]);
    }
    Ok(encoded)
}

fn decode_rle(encoded: &[u8], length: usize) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    decoded.try_reserve_exact(length)?;
    let mut input = encoded;
    while !input.is_empty() {
        let control = take(&mut input, 1)?[0];
        let run = if control >= 128 {
            (control as usize & 127) + 3
        } else {
            control as usize + 1
        };
        if run > length - decoded.len() {
            return Err(invalid("RLE1 expansion exceeds chunk length"));
        }
        if control >= 128 {
            let byte = take(&mut input, 1)?[0];
            decoded.resize(decoded.len() + run, byte);
        } else {
            decoded.extend_from_slice(take(&mut input, run)?);
        }
    }
    if decoded.len() != length {
        return Err(invalid("RLE1 logical length mismatch"));
    }
    Ok(decoded)
}

enum Recipe<'a> {
    Raw(&'a [u8]),
    Zero,
    Basis(u32),
    Repeat(u32),
    Rle(Vec<u8>),
}

struct EncodedChunk<'a> {
    length: usize,
    digest: [u8; 32],
    recipe: Recipe<'a>,
}

/// Encode application bytes with deterministic bounded recipes. Literal mode
/// uses fixed RAW chunks and disables references and compression.
pub fn encode(
    data: &[u8],
    context: &[u8; 32],
    operation_id: &[u8; 16],
    basis: Option<&[u8]>,
    literal: bool,
    compress: bool,
) -> io::Result<Vec<u8>> {
    if data.len() > MAX_OBJECT {
        return Err(invalid("logical data exceeds size limit"));
    }
    check_basis(basis)?;
    let ranges = chunk_ranges(data, literal)?;
    let mut basis_index = HashMap::new();
    if let Some(snapshot) = basis.filter(|_| !literal) {
        let basis_ranges = chunk_ranges(snapshot, false)?;
        basis_index.try_reserve(basis_ranges.len())?;
        for range in basis_ranges {
            let digest: [u8; 32] = Sha256::digest(&snapshot[range.clone()]).into();
            let key = (range.len(), digest);
            if basis_index.len() >= MAX_CHUNKS && !basis_index.contains_key(&key) {
                return Err(invalid("basis index exceeds limit"));
            }
            basis_index.entry(key).or_insert(range.start);
        }
    }
    let mut earlier = HashMap::new();
    if !literal {
        earlier.try_reserve(ranges.len())?;
    }
    let mut chunks = Vec::new();
    chunks.try_reserve_exact(ranges.len())?;
    let mut flags = 0;
    let mut body_length = 0;
    for (index, range) in ranges.into_iter().enumerate() {
        let shard = &data[range.clone()];
        let length = shard.len();
        let digest: [u8; 32] = Sha256::digest(shard).into();
        let recipe = if literal {
            Recipe::Raw(shard)
        } else {
            let key = (length, digest);
            if earlier.len() >= MAX_CHUNKS && !earlier.contains_key(&key) {
                return Err(invalid("earlier index exceeds limit"));
            }
            let (first, first_start) = *earlier.entry(key).or_insert((index, range.start));
            let basis_start = basis_index.get(&key).copied().filter(|offset| {
                basis.and_then(|snapshot| snapshot.get(*offset..*offset + length)) == Some(shard)
            });
            if shard.iter().all(|byte| *byte == 0) {
                Recipe::Zero
            } else if let Some(offset) = basis_start {
                flags |= HAS_BASIS;
                Recipe::Basis(offset as u32)
            } else if first < index && data.get(first_start..first_start + length) == Some(shard) {
                Recipe::Repeat(first as u32)
            } else if compress {
                let compressed = encode_rle(shard)?;
                if compressed.len() + 4 < length {
                    flags |= HAS_RLE;
                    Recipe::Rle(compressed)
                } else {
                    Recipe::Raw(shard)
                }
            } else {
                Recipe::Raw(shard)
            }
        };
        body_length += DESCRIPTOR_SIZE
            + match &recipe {
                Recipe::Raw(bytes) => bytes.len(),
                Recipe::Zero => 0,
                Recipe::Basis(_) | Recipe::Repeat(_) => 4,
                Recipe::Rle(bytes) => 4 + bytes.len(),
            };
        if body_length > MAX_PACK - HEADER_SIZE {
            return Err(invalid("encoded pack exceeds limit"));
        }
        chunks.push(EncodedChunk {
            length,
            digest,
            recipe,
        });
    }
    let mut pack = Vec::new();
    pack.try_reserve_exact(HEADER_SIZE + body_length)?;
    pack.extend_from_slice(b"QSH6");
    pack.extend_from_slice(&[1, flags, u8::from(!literal), 0]);
    pack.extend_from_slice(context);
    pack.extend_from_slice(operation_id);
    pack.extend_from_slice(&(data.len() as u64).to_be_bytes());
    pack.extend_from_slice(&(chunks.len() as u32).to_be_bytes());
    pack.extend_from_slice(&(body_length as u32).to_be_bytes());
    pack.extend_from_slice(&Sha256::digest(data));
    if let Some(snapshot) = basis.filter(|_| flags & HAS_BASIS != 0) {
        pack.extend_from_slice(&(snapshot.len() as u64).to_be_bytes());
        pack.extend_from_slice(&Sha256::digest(snapshot));
    } else {
        pack.extend_from_slice(&[0; 40]);
    }
    for chunk in chunks {
        pack.push(match &chunk.recipe {
            Recipe::Raw(_) => RAW,
            Recipe::Zero => ZERO,
            Recipe::Basis(_) => BASIS,
            Recipe::Repeat(_) => REPEAT,
            Recipe::Rle(_) => RLE1,
        });
        pack.extend_from_slice(&(chunk.length as u32).to_be_bytes());
        pack.extend_from_slice(&chunk.digest);
        match chunk.recipe {
            Recipe::Raw(bytes) => pack.extend_from_slice(bytes),
            Recipe::Zero => {}
            Recipe::Basis(offset) => pack.extend_from_slice(&offset.to_be_bytes()),
            Recipe::Repeat(index) => pack.extend_from_slice(&index.to_be_bytes()),
            Recipe::Rle(bytes) => {
                pack.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                pack.extend_from_slice(&bytes);
            }
        }
    }
    Ok(pack)
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> io::Result<&'a [u8]> {
    let result = input
        .get(..length)
        .ok_or_else(|| invalid("truncated Shard pack"))?;
    *input = &input[length..];
    Ok(result)
}

enum Source<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl Source<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

/// Return logical bytes only after complete framing, context, basis and digest
/// verification. The supplied basis is never modified or selected remotely.
pub fn decode(pack: &[u8], context: &[u8; 32], basis: Option<&[u8]>) -> io::Result<Vec<u8>> {
    if pack.len() > MAX_PACK {
        return Err(invalid("encoded pack exceeds size limit"));
    }
    check_basis(basis)?;
    let mut input = pack;
    let header = take(&mut input, HEADER_SIZE)?;
    let flags = header[5];
    let profile = header[6];
    let size64 = u64::from_be_bytes(header[56..64].try_into().unwrap());
    let count = u32::from_be_bytes(header[64..68].try_into().unwrap()) as usize;
    let body_length = u32::from_be_bytes(header[68..72].try_into().unwrap()) as usize;
    if &header[..5] != b"QSH6\x01"
        || flags & !3 != 0
        || profile > 1
        || header[7] != 0
        || header[8..40] != context[..]
        || size64 > MAX_OBJECT as u64
        || count > MAX_CHUNKS
        || body_length != input.len()
        || body_length < count * DESCRIPTOR_SIZE
    {
        return Err(invalid("invalid Shard header, context or limits"));
    }
    let size = size64 as usize;
    if profile == 0 {
        if flags != 0 || count != size.div_ceil(MAX_CHUNK) {
            return Err(invalid("invalid literal profile"));
        }
    } else if count < size.div_ceil(MAX_CHUNK) || count > size.div_ceil(MIN_CHUNK) {
        return Err(invalid("invalid descriptor count for logical size"));
    }
    let local = if flags & HAS_BASIS != 0 {
        let snapshot = basis.ok_or_else(|| invalid("Shard requires a local basis"))?;
        if header[104..112] != (snapshot.len() as u64).to_be_bytes() {
            return Err(invalid("Shard basis length mismatch"));
        }
        if Sha256::digest(snapshot)[..] != header[112..144] {
            return Err(invalid("Shard basis digest mismatch"));
        }
        Some(snapshot)
    } else {
        if header[104..144] != [0; 40] {
            return Err(invalid("unused Shard basis metadata"));
        }
        None
    };

    // Each repeat resolves directly to one earlier immutable source, never to
    // a recursive chain. Raw and basis references retain borrowed storage;
    // compressed sources allocate no more than their verified chunk lengths.
    let mut sources: Vec<Source<'_>> = Vec::new();
    sources.try_reserve_exact(count)?;
    let mut order: Vec<usize> = Vec::new();
    order.try_reserve_exact(count)?;
    let mut logical_size = 0;
    let mut logical = Sha256::new();
    let mut used_flags = 0;
    for index in 0..count {
        let descriptor = take(&mut input, DESCRIPTOR_SIZE)?;
        let kind = descriptor[0];
        let length = u32::from_be_bytes(descriptor[1..5].try_into().unwrap()) as usize;
        if !(1..=MAX_CHUNK).contains(&length)
            || length > size - logical_size
            || (index + 1 < count && length < MIN_CHUNK)
        {
            return Err(invalid("invalid logical chunk extent"));
        }
        if profile == 0 && (kind != RAW || (index + 1 < count && length != MAX_CHUNK)) {
            return Err(invalid("invalid literal chunk"));
        }
        let source = match kind {
            RAW => Some(Source::Borrowed(take(&mut input, length)?)),
            ZERO => Some(Source::Borrowed(&ZERO_CHUNK[..length])),
            BASIS => {
                let snapshot = local.ok_or_else(|| invalid("unexpected basis descriptor"))?;
                let offset = u32::from_be_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
                let end = offset
                    .checked_add(length)
                    .ok_or_else(|| invalid("basis extent overflow"))?;
                let bytes = snapshot
                    .get(offset..end)
                    .ok_or_else(|| invalid("basis reference outside snapshot"))?;
                used_flags |= HAS_BASIS;
                Some(Source::Borrowed(bytes))
            }
            REPEAT => None,
            RLE1 => {
                if flags & HAS_RLE == 0 {
                    return Err(invalid("unexpected RLE1 descriptor"));
                }
                let stored = u32::from_be_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
                if stored == 0 || stored >= length.saturating_sub(4) {
                    return Err(invalid("invalid RLE1 stored length"));
                }
                let decoded = decode_rle(take(&mut input, stored)?, length)?;
                used_flags |= HAS_RLE;
                Some(Source::Owned(decoded))
            }
            _ => return Err(invalid("unknown Shard descriptor kind")),
        };
        let source_index = if let Some(source) = source {
            sources.push(source);
            sources.len() - 1
        } else {
            let prior = u32::from_be_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
            *order
                .get(prior)
                .ok_or_else(|| invalid("invalid earlier chunk reference"))?
        };
        let shard = sources[source_index].bytes();
        if shard.len() != length {
            return Err(invalid("earlier chunk length mismatch"));
        }
        if Sha256::digest(shard)[..] != descriptor[5..37] {
            return Err(invalid("Shard chunk digest mismatch"));
        }
        logical.update(shard);
        logical_size += length;
        order.push(source_index);
    }
    if !input.is_empty() || logical_size != size || used_flags != flags {
        return Err(invalid("Shard framing, logical coverage or flags mismatch"));
    }
    if logical.finalize()[..] != header[72..104] {
        return Err(invalid("Shard logical digest mismatch"));
    }
    let mut data = Vec::new();
    data.try_reserve_exact(size)?;
    for source_index in order {
        data.extend_from_slice(sources[source_index].bytes());
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("../tests/shard_vectors.json");
    const CONTEXT: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const OP: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn vector_pack(name: &str) -> Vec<u8> {
        // Read only the fixed fixture field used here; JSON schema/materializing
        // recipes are checked by the companion Python test, without a new crate.
        let marker = format!("\"name\": \"{name}\"");
        let section = VECTORS.split_once(&marker).unwrap().1;
        let value = section.split_once("\"pack_hex\": \"").unwrap().1;
        let hex = value.split_once('"').unwrap().0;
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect()
    }

    fn five_kinds() -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![b'C'; 2 * MAX_CHUNK];
        data.extend_from_slice(&vec![b'A'; MAX_CHUNK]);
        data.extend_from_slice(ZERO_CHUNK);
        data.extend_from_slice(b"end!\n");
        let mut basis = vec![b'Z'; MAX_CHUNK];
        basis.extend_from_slice(&vec![b'A'; MAX_CHUNK]);
        basis.push(b'!');
        (data, basis)
    }

    fn counter_bytes(blocks: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        for index in 0..blocks {
            bytes.extend_from_slice(&Sha256::digest(index.to_be_bytes()));
        }
        bytes
    }

    fn custom_pack(data: &[u8], body: &[u8], count: u32, flags: u8) -> Vec<u8> {
        let mut header = vector_pack("empty");
        header[5] = flags;
        header[56..64].copy_from_slice(&(data.len() as u64).to_be_bytes());
        header[64..68].copy_from_slice(&count.to_be_bytes());
        header[68..72].copy_from_slice(&(body.len() as u32).to_be_bytes());
        header[72..104].copy_from_slice(&Sha256::digest(data));
        header.extend_from_slice(body);
        header
    }

    #[test]
    fn shared_exact_wire_vectors_and_all_kinds() {
        for (name, data, literal) in [
            ("empty", &b""[..], false),
            ("literal_abc", &b"abc"[..], true),
            ("zero", &ZERO_CHUNK[..MIN_CHUNK], false),
        ] {
            let expected = vector_pack(name);
            assert_eq!(
                encode(data, &CONTEXT, &OP, None, literal, false).unwrap(),
                expected
            );
            assert_eq!(decode(&expected, &CONTEXT, None).unwrap(), data);
        }
        let (data, basis) = five_kinds();
        let expected = vector_pack("five_kinds");
        assert_eq!(
            encode(&data, &CONTEXT, &OP, Some(&basis), false, true).unwrap(),
            expected
        );
        assert_eq!(decode(&expected, &CONTEXT, Some(&basis)).unwrap(), data);
        assert_eq!(
            [
                expected[144],
                expected[1195],
                expected[1236],
                expected[1277],
                expected[1314]
            ],
            [RLE1, REPEAT, BASIS, ZERO, RAW]
        );
        assert_eq!(&expected[1232..1236], &0u32.to_be_bytes());
        assert_eq!(&expected[1273..1277], &(MAX_CHUNK as u32).to_be_bytes());
    }

    #[test]
    fn published_content_defined_boundaries_and_shifted_vector() {
        assert_eq!(
            &GEAR[..4],
            &[
                0x4a62_2147_6aa0_186a,
                0x16c7_5ac3_7b1f_3016,
                0x2354_e254_1139_2c92,
                0xe508_172b_b982_e9eb,
            ]
        );
        let basis = counter_bytes(8192);
        let cuts: Vec<_> = chunk_ranges(&basis, false)
            .unwrap()
            .into_iter()
            .map(|r| r.end)
            .collect();
        assert_eq!(
            cuts,
            [
                34373, 41180, 64420, 75879, 86243, 91838, 135047, 180320, 191686, 203292, 229813,
                236828, 262144
            ]
        );
        let mut data = basis[..137].to_vec();
        data.extend_from_slice(b"revision-prefix:");
        data.extend(0u8..31);
        data.extend_from_slice(&basis[137..]);
        let pack = encode(&data, &CONTEXT, &OP, Some(&basis), false, false).unwrap();
        assert_eq!(pack, vector_pack("shifted"));
        assert!(pack.len() < data.len() / 3);
        assert_eq!(decode(&pack, &CONTEXT, Some(&basis)).unwrap(), data);

        let mut deleted = basis[..911].to_vec();
        deleted.extend_from_slice(&basis[948..]);
        let pack = encode(&deleted, &CONTEXT, &OP, Some(&basis), false, false).unwrap();
        assert!(pack.len() < deleted.len() / 3);
        assert_eq!(decode(&pack, &CONTEXT, Some(&basis)).unwrap(), deleted);
    }

    #[test]
    fn literal_mode_and_edge_lengths() {
        for length in [
            0,
            1,
            MIN_CHUNK - 1,
            MIN_CHUNK,
            MAX_CHUNK - 1,
            MAX_CHUNK,
            MAX_CHUNK + 1,
        ] {
            for byte in [0, b'A'] {
                let data = vec![byte; length];
                let pack = encode(&data, &CONTEXT, &OP, None, false, true).unwrap();
                assert_eq!(decode(&pack, &CONTEXT, None).unwrap(), data);
                let raw = encode(&data, &CONTEXT, &OP, Some(&data), true, true).unwrap();
                assert_eq!(&raw[5..8], &[0; 3]);
                assert_eq!(&raw[104..144], &[0; 40]);
                assert_eq!(
                    raw.len(),
                    HEADER_SIZE + length + length.div_ceil(MAX_CHUNK) * DESCRIPTOR_SIZE
                );
                assert_eq!(decode(&raw, &CONTEXT, None).unwrap(), data);
            }
        }
    }

    #[test]
    fn complete_basis_and_context_commitment() {
        let (data, mut basis) = five_kinds();
        let pack = encode(&data, &CONTEXT, &OP, Some(&basis), false, true).unwrap();
        assert!(decode(&pack, &[0; 32], Some(&basis)).is_err());
        assert!(decode(&pack, &CONTEXT, None).is_err());
        assert!(decode(&pack, &CONTEXT, Some(&basis[..basis.len() - 1])).is_err());
        *basis.last_mut().unwrap() = b'?'; // The unused byte is still committed.
        assert!(decode(&pack, &CONTEXT, Some(&basis)).is_err());
        let raw = encode(&data, &CONTEXT, &OP, Some(&basis), true, true).unwrap();
        assert_eq!(decode(&raw, &CONTEXT, Some(b"unrelated")).unwrap(), data);
    }

    #[test]
    fn strict_framing_flags_and_reference_failures() {
        let (_, basis) = five_kinds();
        let pack = vector_pack("five_kinds");
        for cut in 0..pack.len() {
            assert!(
                decode(&pack[..cut], &CONTEXT, Some(&basis)).is_err(),
                "cut {cut}"
            );
        }
        for index in [
            0,
            4,
            5,
            6,
            7,
            8,
            56,
            64,
            68,
            72,
            104,
            112,
            144,
            145,
            149,
            pack.len() - 1,
        ] {
            let mut bad = pack.clone();
            bad[index] ^= 0x80;
            assert!(
                decode(&bad, &CONTEXT, Some(&basis)).is_err(),
                "byte {index}"
            );
        }
        for index in [1u32, 2, u32::MAX] {
            let mut bad = pack.clone();
            bad[1232..1236].copy_from_slice(&index.to_be_bytes());
            assert!(decode(&bad, &CONTEXT, Some(&basis)).is_err());
        }
        for offset in [basis.len() as u32, u32::MAX] {
            let mut bad = pack.clone();
            bad[1273..1277].copy_from_slice(&offset.to_be_bytes());
            assert!(decode(&bad, &CONTEXT, Some(&basis)).is_err());
        }
        let mut bad = pack.clone();
        bad[1196..1200].copy_from_slice(&((MAX_CHUNK - 1) as u32).to_be_bytes());
        assert!(decode(&bad, &CONTEXT, Some(&basis)).is_err());
        let mut trailing = pack.clone();
        trailing.push(0);
        assert!(decode(&trailing, &CONTEXT, Some(&basis)).is_err());
        let trailing_length = (trailing.len() - HEADER_SIZE) as u32;
        trailing[68..72].copy_from_slice(&trailing_length.to_be_bytes());
        assert!(decode(&trailing, &CONTEXT, Some(&basis)).is_err());
        for flag in [0, 1, 2, 4, 255] {
            let mut bad = pack.clone();
            bad[5] = flag;
            assert!(decode(&bad, &CONTEXT, Some(&basis)).is_err());
        }
    }

    #[test]
    fn rle_token_boundaries_and_malformed_expansion() {
        for (data, expected) in [
            (b"AAA".to_vec(), b"\x80A".to_vec()),
            (vec![b'A'; 130], b"\xffA".to_vec()),
            (b"abcccd".to_vec(), b"\x01ab\x80c\x00d".to_vec()),
        ] {
            assert_eq!(encode_rle(&data).unwrap(), expected);
            assert_eq!(decode_rle(&expected, data.len()).unwrap(), data);
        }
        let data: Vec<_> = (0u8..128).collect();
        let expected = [&[127][..], &data].concat();
        assert_eq!(encode_rle(&data).unwrap(), expected);
        assert_eq!(decode_rle(&expected, data.len()).unwrap(), data);

        let data = vec![b'A'; MIN_CHUNK];
        for compressed in [
            vec![],
            b"\xffA".repeat(32),
            b"\xffA".repeat(31),
            [b"\xffA".repeat(31), vec![0xbf]].concat(),
            b"\x7fabc".to_vec(),
            [b"\xffA".repeat(31), vec![127], vec![b'A'; 66]].concat(),
        ] {
            let mut body = vec![RLE1];
            body.extend_from_slice(&(data.len() as u32).to_be_bytes());
            body.extend_from_slice(&Sha256::digest(&data));
            body.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
            body.extend_from_slice(&compressed);
            let pack = custom_pack(&data, &body, 1, HAS_RLE);
            assert!(decode(&pack, &CONTEXT, None).is_err());
        }
    }

    #[test]
    fn maximum_descriptor_count_and_independent_limits() {
        let data = vec![0; MAX_OBJECT];
        let mut descriptor = vec![ZERO];
        descriptor.extend_from_slice(&(MIN_CHUNK as u32).to_be_bytes());
        descriptor.extend_from_slice(&Sha256::digest(&ZERO_CHUNK[..MIN_CHUNK]));
        let body = descriptor.repeat(MAX_CHUNKS);
        let pack = custom_pack(&data, &body, MAX_CHUNKS as u32, 0);
        assert!(pack.len() <= MAX_PACK);
        assert_eq!(decode(&pack, &CONTEXT, None).unwrap(), data);
        for size in [MAX_OBJECT as u64 + 1, u64::MAX] {
            let mut bad = pack.clone();
            bad[56..64].copy_from_slice(&size.to_be_bytes());
            assert!(decode(&bad, &CONTEXT, None).is_err());
        }
        for count in [MAX_CHUNKS as u32 + 1, u32::MAX] {
            let mut bad = pack.clone();
            bad[64..68].copy_from_slice(&count.to_be_bytes());
            assert!(decode(&bad, &CONTEXT, None).is_err());
        }
        let too_large = vec![0; MAX_OBJECT + 1];
        assert!(encode(&too_large, &CONTEXT, &OP, None, false, false).is_err());
        assert!(encode(b"", &CONTEXT, &OP, Some(&too_large), true, false).is_err());
        assert!(decode(&pack, &CONTEXT, Some(&too_large)).is_err());
        assert!(decode(&vec![0; MAX_PACK + 1], &CONTEXT, None).is_err());
    }

    #[test]
    fn bounded_malformed_input_regression_never_returns_changed_bytes() {
        let data = counter_bytes(256);
        let pack = encode(&data, &CONTEXT, &OP, None, true, false).unwrap();
        let mut random = 0x514c_5036u64;
        for _ in 0..800 {
            let mut bad = pack.clone();
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let offset = (random as usize) % bad.len();
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            bad[offset] ^= 1 << (random % 8);
            if let Ok(decoded) = decode(&bad, &CONTEXT, None) {
                assert_eq!(decoded, data);
            }
        }
        for length in (0..1024).step_by(7) {
            let mut input = vec![0; length];
            for byte in &mut input {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (random >> 32) as u8;
            }
            assert!(decode(&input, &CONTEXT, None).is_err());
        }
    }
}
