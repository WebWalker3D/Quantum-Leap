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

use crate::{
    invalid, random,
    wire::{self, Sid, Suite},
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{KeyExport, Keypair, MlDsa65, Signature, Signer, Verifier};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, MlKem768,
    kem::{Decapsulate, Generate},
};
use sha2::{Digest, Sha256, Sha384};
use std::io;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublic, StaticSecret as XSecret};
use zeroize::Zeroizing;

pub type Identity = ml_dsa::SigningKey<MlDsa65>;
pub type Pin = ml_dsa::VerifyingKey<MlDsa65>;
type Ephemeral = DecapsulationKey<MlKem768>;
type Material = Zeroizing<[u8; 36]>;
pub(crate) type Finished = [u8; 48];
const LIMIT: u64 = 1 << 20;
const EPOCH: u64 = 4096;
const REPLAY: u64 = 2048;
pub const OBJECT_SERVICE: &str = "quantum-leap/object/v5";
pub const FILE_SERVICE: &str = "quantum-leap/large-file/v5";
pub const SESSION_SERVICE: &str = "quantum-leap/session/v6";

pub const DEFAULT_SERVICE: &str = "quantum-leap/file/v5";

pub fn service_id(label: &str) -> io::Result<[u8; 32]> {
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let bytes = label.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !alnum(bytes[0])
        || !bytes.iter().all(|&c| alnum(c) || b"._/-".contains(&c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid service label",
        ));
    }
    Ok(Sha256::new()
        .chain_update(b"QLP5/service\0")
        .chain_update(bytes)
        .finalize()
        .into())
}

pub fn identity(seed: &[u8]) -> io::Result<Identity> {
    use ml_dsa::KeyInit;
    Identity::new_from_slice(seed).map_err(|_| invalid("identity requires a 32-byte ML-DSA seed"))
}

pub fn pin(encoded: &[u8]) -> io::Result<Pin> {
    use ml_dsa::KeyInit;
    Pin::new_from_slice(encoded).map_err(|_| invalid("peer requires a 1952-byte ML-DSA public key"))
}

pub fn public_key(identity: &Identity) -> Vec<u8> {
    identity.verifying_key().to_bytes().to_vec()
}

pub fn generate_seed() -> io::Result<Zeroizing<[u8; 32]>> {
    random().map(Zeroizing::new)
}

pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

fn digest(parts: &[&[u8]]) -> Finished {
    let mut hash = Sha384::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn derive<const N: usize>(secret: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha384>::new(Some(salt), secret)
        .expand(info, out.as_mut())
        .expect("fixed HKDF length");
    out
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Finished {
    let mut h = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("HMAC accepts any key");
    for part in parts {
        h.update(part);
    }
    h.finalize().into_bytes().into()
}

fn verify(peer: &Pin, msg: &[u8], signature: &[u8]) -> io::Result<()> {
    let signature = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| invalid("malformed ML-DSA signature"))?;
    peer.verify(msg, &signature)
        .map_err(|_| invalid("incorrect ML-DSA signature"))
}

#[cfg(test)]
fn transcript(sid: &Sid, hello: &[u8], server_core: &[u8]) -> Finished {
    transcript_for_suite(sid, hello, server_core, Suite::Legacy)
}

fn transcript_for_suite(sid: &Sid, hello: &[u8], server_core: &[u8], suite: Suite) -> Finished {
    digest(&[
        &wire::header_for_suite(wire::INIT, sid, suite),
        hello,
        &wire::header_for_suite(wire::SERVER, sid, suite),
        server_core,
    ])
}

type Root = Zeroizing<[u8; 48]>;

/// Check that the configured peer pin belongs to a different identity.
pub fn distinct(me: &Identity, peer: &Pin) -> io::Result<()> {
    if equal(&public_key(me), &peer.to_bytes()) {
        return Err(invalid("local and peer pins must differ"));
    }
    Ok(())
}

struct Handshake {
    sid: Sid,
    secret: Zeroizing<Vec<u8>>,
    suite: Suite,
    th: Finished,
    sf: Finished,
}

impl Handshake {
    #[cfg(test)]
    fn new(sid: Sid, secret: &[u8], t0: &Finished, sig: &[u8]) -> Self {
        Self::new_for_suite(sid, secret, t0, sig, Suite::Legacy)
    }
    fn new_for_suite(sid: Sid, secret: &[u8], t0: &Finished, sig: &[u8], suite: Suite) -> Self {
        assert_eq!(secret.len(), if suite == Suite::Hybrid { 64 } else { 32 });
        let th = digest(&[t0, sig]);
        let sf = mac(
            derive::<48>(secret, &th, &suite.domain(b"server finished")).as_ref(),
            &[&suite.domain(b"SF\0"), &th],
        );
        Self {
            sid,
            secret: Zeroizing::new(secret.to_vec()),
            suite,
            th,
            sf,
        }
    }
    fn client_finished(&self, sig: &[u8]) -> Finished {
        mac(
            derive::<48>(
                self.secret.as_ref(),
                &self.th,
                &self.suite.domain(b"client finished"),
            )
            .as_ref(),
            &[&self.suite.domain(b"CF\0"), &self.th, sig],
        )
    }
    fn auth_key(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(
            derive::<32>(
                self.secret.as_ref(),
                &self.th,
                &self.suite.domain(b"client authentication"),
            )
            .as_ref(),
        )
        .expect("AES key length")
    }
    fn auth_aad(&self) -> Vec<u8> {
        wire::packet_for_suite(wire::AUTH, &self.sid, &self.th, self.suite)
    }
    fn records(self, auth: &[u8], server: bool) -> Records {
        let final_hash = digest(&[&self.th, &self.sf, auth]);
        let c = derive(
            self.secret.as_ref(),
            &final_hash,
            &self.suite.domain(b"client traffic secret"),
        );
        let s = derive(
            self.secret.as_ref(),
            &final_hash,
            &self.suite.domain(b"server traffic secret"),
        );
        let (tx, rx) = if server { (s, c) } else { (c, s) };
        Records::new_for_suite(self.sid, tx, rx, self.suite)
    }
}

#[cfg(test)]
fn server_signed(t0: &Finished, server: &[u8]) -> Vec<u8> {
    server_signed_for_suite(t0, server, Suite::Legacy)
}
fn server_signed_for_suite(t0: &Finished, server: &[u8], suite: Suite) -> Vec<u8> {
    [
        suite.domain(b"server signature\0").as_slice(),
        t0,
        &digest(&[server]),
    ]
    .concat()
}
#[cfg(test)]
fn client_signed(th: &Finished, client: &[u8], server: &[u8]) -> Vec<u8> {
    client_signed_for_suite(th, client, server, Suite::Legacy)
}
fn client_signed_for_suite(th: &Finished, client: &[u8], server: &[u8], suite: Suite) -> Vec<u8> {
    [
        suite.domain(b"client signature\0").as_slice(),
        th,
        &digest(&[client]),
        &digest(&[server]),
    ]
    .concat()
}

/// Bounded FIPS 203 canonical check; no provider expansion or allocation.
pub(crate) fn check_kem_encoding(encoded: &[u8]) -> io::Result<()> {
    if encoded.len() != 1184 {
        return Err(invalid("ML-KEM public key length"));
    }
    for chunk in encoded[..1152].as_chunks::<3>().0 {
        let a = u16::from(chunk[0]) | (u16::from(chunk[1] & 15) << 8);
        let b = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        if a >= 3329 || b >= 3329 {
            return Err(invalid("noncanonical ML-KEM public key"));
        }
    }
    Ok(())
}

pub(crate) struct ClientOffer {
    hello: Vec<u8>,
    sid: Sid,
    ephemeral: Option<Ephemeral>,
    x_secret: Option<XSecret>,
    suite: Suite,
}
impl ClientOffer {
    pub(crate) fn hello(&self) -> &[u8] {
        &self.hello
    }
    #[cfg(test)]
    pub(crate) fn new(sid: Sid, proof: &[u8; 40], carrier: u8) -> io::Result<Self> {
        Self::new_for_service(sid, proof, carrier, &service_id(DEFAULT_SERVICE)?)
    }
    #[cfg(test)]
    pub(crate) fn new_for_service(
        sid: Sid,
        proof: &[u8; 40],
        carrier: u8,
        service_id: &[u8; 32],
    ) -> io::Result<Self> {
        Self::new_for_suite(sid, proof, carrier, service_id, Suite::Legacy)
    }
    pub(crate) fn new_for_suite(
        sid: Sid,
        proof: &[u8; 40],
        carrier: u8,
        service_id: &[u8; 32],
        suite: Suite,
    ) -> io::Result<Self> {
        if !(1..=6).contains(&carrier) {
            return Err(invalid("invalid carrier"));
        }
        let dk = Ephemeral::try_generate().map_err(io::Error::other)?;
        let ek = dk.encapsulation_key();
        let mut hello = [
            proof.as_slice(),
            &[carrier],
            service_id,
            &random::<32>()?,
            &ek.to_bytes(),
        ]
        .concat();
        let x_secret = if suite == Suite::Hybrid {
            let key = XSecret::from(*Zeroizing::new(random::<32>()?));
            hello.extend_from_slice(XPublic::from(&key).as_bytes());
            Some(key)
        } else {
            None
        };
        Ok(Self {
            hello,
            sid,
            ephemeral: Some(dk),
            x_secret,
            suite,
        })
    }
    pub(crate) fn authenticate(
        &mut self,
        me: &Identity,
        peer: &Pin,
        response: &[u8],
    ) -> io::Result<(Vec<u8>, Provisional)> {
        let dk = self
            .ephemeral
            .as_ref()
            .ok_or_else(|| io::Error::other("client offer already consumed"))?;
        if response.len() != self.suite.server_size() {
            return Err(invalid("invalid server flight length"));
        }
        let (core, rest) = response.split_at(self.suite.server_core_size());
        let (sig, sf) = rest.split_at(3309);
        let t0 = transcript_for_suite(&self.sid, &self.hello, core, self.suite);
        let server = peer.to_bytes();
        verify(
            peer,
            &server_signed_for_suite(&t0, &server, self.suite),
            sig,
        )?;
        let ss = Zeroizing::new(
            dk.decapsulate(core[32..1120].try_into().expect("KEM ciphertext length")),
        );
        let mut combined = Zeroizing::new(ss.to_vec());
        if let Some(key) = &self.x_secret {
            let public = XPublic::from(
                <[u8; 32]>::try_from(&core[1120..1152]).expect("X25519 public length"),
            );
            let shared = key.diffie_hellman(&public);
            if !shared.was_contributory() {
                // The authenticated peer supplied an unusable contribution. This
                // attempt is burned, rather than waiting for another SERVER flight
                // under the same ephemeral state. The operation may only start a
                // fresh bounded attempt under its original suite policy.
                drop(self.ephemeral.take());
                drop(self.x_secret.take());
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "authenticated noncontributory X25519 share; handshake retired",
                ));
            }
            combined.extend_from_slice(shared.as_bytes());
        }
        let hs = Handshake::new_for_suite(self.sid, &combined, &t0, sig, self.suite);
        drop(combined);
        drop(ss);
        if !equal(sf, &hs.sf) {
            return Err(invalid("invalid server Finished"));
        }
        // Consume before signing and encryption. Neither a local error nor a replay
        // may dispatch another encryption under this handshake's fixed nonce.
        drop(self.ephemeral.take());
        drop(self.x_secret.take());
        let csig = me
            .try_sign(&client_signed_for_suite(
                &hs.th,
                &public_key(me),
                &server,
                self.suite,
            ))
            .map_err(io::Error::other)?
            .encode();
        let plain = Zeroizing::new([csig.as_slice(), &hs.client_finished(&csig)].concat());
        let auth = hs
            .auth_key()
            .encrypt(
                Nonce::from_slice(&[0; 12]),
                Payload {
                    msg: &plain,
                    aad: &hs.auth_aad(),
                },
            )
            .map_err(io::Error::other)?;
        let rec = hs.records(&auth, false);
        Ok((auth, Provisional(Some(rec))))
    }
}

pub(crate) struct Provisional(Option<Records>);
impl Provisional {
    pub(crate) fn confirm(&mut self, packet: &[u8]) -> io::Result<Option<Records>> {
        let records = self
            .0
            .as_mut()
            .ok_or_else(|| io::Error::other("confirmation already consumed"))?;
        let Some(plain) = records.try_open(packet)? else {
            return Ok(None);
        };
        let seq = records.highest;
        let owner = self.0.take();
        if seq != Some(0) || plain != [crate::message::ESTABLISHED] {
            return Err(io::Error::other("authenticated invalid ESTABLISHED"));
        }
        Ok(owner)
    }
}

pub(crate) struct PendingAuth<'pin> {
    peer: &'pin Pin,
    hs: Handshake,
    signed: Vec<u8>,
    failures: u8,
}

#[cfg(test)]
pub(crate) fn server_hello<'pin>(
    me: &Identity,
    peer: &'pin Pin,
    sid: Sid,
    proof: &[u8; 40],
    carrier: u8,
    hello: &[u8],
) -> io::Result<(Vec<u8>, PendingAuth<'pin>)> {
    server_hello_for_service(
        me,
        peer,
        sid,
        proof,
        carrier,
        hello,
        &service_id(DEFAULT_SERVICE)?,
    )
}

#[cfg(test)]
pub(crate) fn server_hello_for_service<'pin>(
    me: &Identity,
    peer: &'pin Pin,
    sid: Sid,
    proof: &[u8; 40],
    carrier: u8,
    hello: &[u8],
    service_id: &[u8; 32],
) -> io::Result<(Vec<u8>, PendingAuth<'pin>)> {
    server_hello_for_suite(
        me,
        peer,
        sid,
        proof,
        carrier,
        hello,
        service_id,
        Suite::Legacy,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn server_hello_for_suite<'pin>(
    me: &Identity,
    peer: &'pin Pin,
    sid: Sid,
    proof: &[u8; 40],
    carrier: u8,
    hello: &[u8],
    service_id: &[u8; 32],
    suite: Suite,
) -> io::Result<(Vec<u8>, PendingAuth<'pin>)> {
    if hello.len() != suite.client_size()
        || !equal(&hello[..40], proof)
        || !(1..=6).contains(&carrier)
        || hello[40] != carrier
        || !equal(&hello[41..73], service_id)
    {
        return Err(invalid("cookie, carrier or service mismatch"));
    }
    check_kem_encoding(&hello[105..1289])?;
    let ek = EncapsulationKey::<MlKem768>::new(
        hello[105..1289].try_into().expect("KEM public key length"),
    )
    .map_err(|_| invalid("invalid ML-KEM public key"))?;
    // This is the provider's encapsulate_with_rng construction, using its
    // fallible OS randomness entry point so an unavailable RNG returns io::Error.
    let coins = Zeroizing::new(ml_kem::B32::try_generate().map_err(io::Error::other)?);
    let (ct, ss) = ek.encapsulate_deterministic(&coins);
    drop(coins);
    let secret = Zeroizing::new(ss);
    let mut combined = Zeroizing::new(secret.to_vec());
    let mut response = [random::<32>()?.as_slice(), &ct].concat();
    if suite == Suite::Hybrid {
        let key = XSecret::from(*Zeroizing::new(random::<32>()?));
        let public =
            XPublic::from(<[u8; 32]>::try_from(&hello[1289..1321]).expect("X25519 public length"));
        let shared = key.diffie_hellman(&public);
        if !shared.was_contributory() {
            return Err(invalid("noncontributory X25519 public share"));
        }
        combined.extend_from_slice(shared.as_bytes());
        response.extend_from_slice(XPublic::from(&key).as_bytes());
    }
    let t0 = transcript_for_suite(&sid, hello, &response, suite);
    let server = public_key(me);
    let sig = me
        .try_sign(&server_signed_for_suite(&t0, &server, suite))
        .map_err(io::Error::other)?
        .encode();
    let hs = Handshake::new_for_suite(sid, &combined, &t0, &sig, suite);
    drop(combined);
    drop(secret);
    let signed = client_signed_for_suite(&hs.th, &peer.to_bytes(), &server, suite);
    response.extend_from_slice(&sig);
    response.extend_from_slice(&hs.sf);
    Ok((
        response,
        PendingAuth {
            peer,
            hs,
            signed,
            failures: 0,
        },
    ))
}

pub(crate) struct AuthProof {
    sig: Zeroizing<Vec<u8>>,
    auth: Vec<u8>,
}
impl AuthProof {
    pub(crate) fn matches(&self, fragment: &[u8]) -> bool {
        wire::Flight::Auth.matches(&self.auth, fragment)
    }
}
pub(crate) enum AuthCheck {
    Retry,
    Retire,
    Proof(AuthProof),
}
const AUTH_FAILURE_LIMIT: u8 = 4;

impl PendingAuth<'_> {
    pub(crate) fn check(&mut self, auth: &[u8]) -> AuthCheck {
        if self.failures >= AUTH_FAILURE_LIMIT || auth.len() != wire::AUTH_SIZE {
            self.failures = AUTH_FAILURE_LIMIT;
            return AuthCheck::Retire;
        }
        let Ok(plain) = self.hs.auth_key().decrypt(
            Nonce::from_slice(&[0; 12]),
            Payload {
                msg: auth,
                aad: &self.hs.auth_aad(),
            },
        ) else {
            self.failures += 1;
            return if self.failures == AUTH_FAILURE_LIMIT {
                AuthCheck::Retire
            } else {
                AuthCheck::Retry
            };
        };
        let mut sig = Zeroizing::new(plain);
        if sig.len() != 3357 {
            self.failures = AUTH_FAILURE_LIMIT;
            return AuthCheck::Retire;
        }
        let (signature, cf) = sig.split_at(3309);
        if !equal(cf, &self.hs.client_finished(signature)) {
            self.failures = AUTH_FAILURE_LIMIT;
            return AuthCheck::Retire;
        }
        sig.truncate(3309);
        AuthCheck::Proof(AuthProof {
            sig,
            auth: auth.to_vec(),
        })
    }
    pub(crate) fn activate(self, proof: AuthProof) -> io::Result<(Records, Vec<u8>)> {
        if self.failures >= AUTH_FAILURE_LIMIT {
            return Err(invalid("retired AUTH context"));
        }
        verify(self.peer, &self.signed, &proof.sig)?;
        Ok((self.hs.records(&proof.auth, true), proof.auth))
    }
}

struct Direction {
    suite: Suite,
    epoch: u64,
    root: Root,
    material: Material,
}

impl Direction {
    #[cfg(test)]
    fn new(root: Root, epoch: u64) -> Self {
        Self::new_for_suite(root, epoch, Suite::Legacy)
    }
    fn new_for_suite(root: Root, epoch: u64, suite: Suite) -> Self {
        let material = derive(
            root.as_ref(),
            &epoch.to_be_bytes(),
            &suite.domain(b"aead key and iv"),
        );
        Self {
            suite,
            epoch,
            root,
            material,
        }
    }
    fn next(&self) -> Self {
        let epoch = self.epoch + 1;
        let root = derive(
            self.root.as_ref(),
            &epoch.to_be_bytes(),
            &self.suite.domain(b"traffic update"),
        );
        Self::new_for_suite(root, epoch, self.suite)
    }
}

fn cipher_nonce(material: &Material, number: u64) -> (Aes256Gcm, [u8; 12]) {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&material[32..]);
    nonce[4..].copy_from_slice(&number.to_be_bytes());
    (
        Aes256Gcm::new_from_slice(&material[..32]).expect("AES-256 key length"),
        nonce,
    )
}

pub(crate) struct Records {
    sid: Sid,
    suite: Suite,
    tx: Direction,
    rx: Direction,
    candidate: Option<Direction>,
    previous: Option<Material>,
    bitmap: Vec<u64>,
    epoch_size: u64,
    replay: u64,
    next: u64,
    highest: Option<u64>,
    failures: u16,
    send_closed: bool,
}
const FAILURES: u16 = 1024;
impl Records {
    #[cfg(any(test, feature = "fuzzing"))]
    fn new(sid: Sid, tx: Root, rx: Root) -> Self {
        Self::new_for_suite(sid, tx, rx, Suite::Legacy)
    }
    fn new_for_suite(sid: Sid, tx: Root, rx: Root, suite: Suite) -> Self {
        Self::with_profile_suite(sid, tx, rx, EPOCH, REPLAY, suite)
    }
    #[cfg(test)]
    fn with_profile(sid: Sid, tx: Root, rx: Root, epoch_size: u64, replay: u64) -> Self {
        Self::with_profile_suite(sid, tx, rx, epoch_size, replay, Suite::Legacy)
    }
    fn with_profile_suite(
        sid: Sid,
        tx: Root,
        rx: Root,
        epoch_size: u64,
        replay: u64,
        suite: Suite,
    ) -> Self {
        Self {
            sid,
            suite,
            tx: Direction::new_for_suite(tx, 0, suite),
            rx: Direction::new_for_suite(rx, 0, suite),
            candidate: None,
            previous: None,
            bitmap: vec![0; replay as usize / 64],
            epoch_size,
            replay,
            next: 0,
            highest: None,
            failures: 0,
            send_closed: false,
        }
    }
    pub(crate) fn suite(&self) -> Suite {
        self.suite
    }
    pub(crate) fn sid(&self) -> Sid {
        self.sid
    }
    pub(crate) fn next_number(&self) -> u64 {
        self.next
    }
    pub(crate) fn remaining(&self) -> u64 {
        LIMIT.saturating_sub(self.next)
    }
    #[cfg(test)]
    pub(crate) fn session_test_pair() -> ((Self, Self), (Self, Self)) {
        let data = || {
            (
                Self::with_profile(
                    [90; 16],
                    Zeroizing::new([1; 48]),
                    Zeroizing::new([2; 48]),
                    32768,
                    16384,
                ),
                Self::with_profile(
                    [90; 16],
                    Zeroizing::new([2; 48]),
                    Zeroizing::new([1; 48]),
                    32768,
                    16384,
                ),
            )
        };
        let feedback = || {
            (
                Self::with_profile(
                    [91; 16],
                    Zeroizing::new([3; 48]),
                    Zeroizing::new([4; 48]),
                    32768,
                    16384,
                ),
                Self::with_profile(
                    [91; 16],
                    Zeroizing::new([4; 48]),
                    Zeroizing::new([3; 48]),
                    32768,
                    16384,
                ),
            )
        };
        let (cd, sd) = data();
        let (cf, sf) = feedback();
        ((cd, cf), (sd, sf))
    }
    #[cfg(test)]
    pub(crate) fn exhaust_session_test_budget(&mut self) {
        self.next = LIMIT - 64;
    }
    /// Consume the base owner; session traffic can never reuse its record state.
    pub(crate) fn into_session_lanes(self, context: &[u8]) -> io::Result<(Self, Self)> {
        if self.tx.epoch != 0
            || self.rx.epoch != 0
            || self.send_closed
            || self.epoch_size != EPOCH
            || !matches!((self.next, self.highest), (1, Some(1)) | (2, Some(0)))
        {
            return Err(invalid("invalid session exporter state"));
        }
        let tag = self.suite.tag();
        let binding: &[u8] = if self.suite == Suite::Hybrid {
            &tag
        } else {
            &[]
        };
        let salt = digest(&[b"QLS6/session lanes\0", binding, &self.sid, context]);
        let lane = |label: &[u8]| {
            let sid_hash = Sha256::new()
                .chain_update(b"QLS6/lane sid\0")
                .chain_update(binding)
                .chain_update(self.sid)
                .chain_update(context)
                .chain_update(label)
                .finalize();
            let sid = sid_hash[..16].try_into().expect("lane SID length");
            Self::with_profile_suite(
                sid,
                derive(self.tx.root.as_ref(), &salt, label),
                derive(self.rx.root.as_ref(), &salt, label),
                32768,
                16384,
                self.suite,
            )
        };
        Ok((lane(b"QLS6/data"), lane(b"QLS6/feedback")))
    }
    pub(crate) fn seal(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        self.seal_with(plain, |cipher, nonce, payload| {
            cipher.encrypt(Nonce::from_slice(nonce), payload)
        })
    }
    fn seal_with(
        &mut self,
        plain: &[u8],
        encrypt: impl FnOnce(&Aes256Gcm, &[u8; 12], Payload<'_, '_>) -> Result<Vec<u8>, aes_gcm::Error>,
    ) -> io::Result<Vec<u8>> {
        if self.failures >= FAILURES || self.send_closed || self.next >= LIMIT {
            return Err(io::Error::other("record security limit"));
        }
        if plain.len() > wire::MAX - wire::HEADER - 24 {
            return Err(invalid("oversized record"));
        }
        let n = self.next;
        if n / self.epoch_size != self.tx.epoch {
            self.tx = self.tx.next();
        }
        let (cipher, nonce) = cipher_nonce(&self.tx.material, n);
        let mut packet =
            wire::packet_for_suite(wire::RECORD, &self.sid, &n.to_be_bytes(), self.suite);
        self.next += 1;
        self.send_closed = true;
        let ct = encrypt(
            &cipher,
            &nonce,
            Payload {
                msg: plain,
                aad: &packet,
            },
        )
        .map_err(io::Error::other)?;
        self.send_closed = false;
        packet.extend_from_slice(&ct);
        Ok(packet)
    }
    // None is unauthenticated noise. Errors are terminal and must propagate to the transfer.
    pub(crate) fn try_open(&mut self, packet: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.open_if(packet, |_| true)
    }
    pub(crate) fn open_if(
        &mut self,
        packet: &[u8],
        accept: impl FnOnce(&[u8]) -> bool,
    ) -> io::Result<Option<Vec<u8>>> {
        if self.failures >= FAILURES {
            return Err(io::Error::other("record authentication limit"));
        }
        let Ok((kind, sid, body)) = wire::parse_for_suite(packet, self.suite) else {
            return Ok(None);
        };
        if kind != wire::RECORD || sid != self.sid || body.len() < 24 {
            return Ok(None);
        }
        let n = u64::from_be_bytes(body[..8].try_into().unwrap());
        let epoch = n / self.epoch_size;
        if n >= LIMIT {
            return Ok(None);
        }
        if let Some(behind) = self.highest.and_then(|h| h.checked_sub(n))
            && (behind >= self.replay
                || self.bitmap[(n % self.replay / 64) as usize] & (1 << (n % 64)) != 0)
        {
            return Ok(None);
        }
        let material = if epoch == self.rx.epoch {
            &self.rx.material
        } else if epoch == self.rx.epoch + 1 {
            &self
                .candidate
                .get_or_insert_with(|| self.rx.next())
                .material
        } else if epoch + 1 == self.rx.epoch {
            let Some(material) = &self.previous else {
                return Ok(None);
            };
            material
        } else {
            return Ok(None);
        };
        let (cipher, nonce) = cipher_nonce(material, n);
        match cipher.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &body[8..],
                aad: &packet[..wire::HEADER + 8],
            },
        ) {
            Ok(plain) => {
                if !accept(&plain) {
                    return Ok(None);
                }
                if epoch > self.rx.epoch {
                    let next = self.candidate.take().expect("speculative epoch");
                    let old = std::mem::replace(&mut self.rx, next);
                    self.previous = Some(old.material);
                }
                if self.highest.is_none_or(|h| n > h) {
                    match self.highest {
                        Some(h) if n - h < self.replay => {
                            // Clear only slots newly entering the circular window.
                            let mut start = h + 1;
                            while start <= n {
                                let offset = start % 64;
                                let width = (64 - offset).min(n - start + 1);
                                let mask = (u64::MAX >> (64 - width)) << offset;
                                self.bitmap[(start % self.replay / 64) as usize] &= !mask;
                                start += width;
                            }
                        }
                        _ => self.bitmap.fill(0),
                    }
                    self.highest = Some(n);
                    if n % self.epoch_size >= self.replay - 1 {
                        self.previous = None;
                    }
                }
                self.bitmap[(n % self.replay / 64) as usize] |= 1 << (n % 64);
                Ok(Some(plain))
            }
            Err(_) => {
                self.failures += 1;
                if self.failures == FAILURES {
                    Err(io::Error::other("record authentication limit"))
                } else {
                    Ok(None)
                }
            }
        }
    }
}

/// Exercises the internal record state machine with public test keys.
/// Exposes no keys, installed state, or cryptographic outputs to the caller.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn exercise_record_state(commands: &[u8]) {
    run_record_commands(commands);
}

#[cfg(any(test, feature = "fuzzing"))]
fn run_record_commands(commands: &[u8]) -> (std::collections::BTreeSet<u64>, u16) {
    use std::collections::BTreeSet;

    let owner = || Records::new([0; 16], Zeroizing::new([1; 48]), Zeroizing::new([1; 48]));
    let mut tx = owner();
    let mut rx = owner();
    // Begin close to rotation and save issued packets to exercise reordering.
    tx.next = EPOCH - 2;
    let mut issued = Vec::new();
    let mut accepted = BTreeSet::new();
    let mut failures = 0;
    // Each operation is followed by an big-endian 16-bit lookback distance.
    for &[command, hi, lo] in commands.as_chunks::<3>().0.iter().take(3072) {
        let distance = u16::from_be_bytes([hi, lo]);
        let op = command % 8;
        if issued.is_empty() || op <= 2 {
            let n = tx.next;
            issued.push((n, tx.seal(&n.to_be_bytes()).unwrap()));
        }
        let last = issued.len() - 1;
        let index = if op <= 2 {
            last
        } else {
            last.saturating_sub(usize::from(distance))
        };
        let (seq, original) = &issued[index];
        if op == 0 {
            continue; // hold this packet in the network
        }
        let mut packet = original.clone();
        let in_window = accepted
            .last()
            .is_none_or(|highest| seq + REPLAY > *highest);
        let unseen = in_window && !accepted.contains(seq);
        let mut authentic = false;
        match op {
            1 | 3 => authentic = unseen,
            2 | 4 => {
                *packet.last_mut().unwrap() ^= 1;
                if unseen {
                    failures += 1;
                }
            }
            5 => packet[wire::HEADER..wire::HEADER + 8].copy_from_slice(&LIMIT.to_be_bytes()),
            6 => packet.truncate(wire::HEADER),
            _ => packet[wire::HEADER..wire::HEADER + 8].copy_from_slice(&(4 * EPOCH).to_be_bytes()),
        }
        if failures == FAILURES {
            assert!(rx.try_open(&packet).is_err());
            break;
        }
        let opened = rx.try_open(&packet).unwrap();
        if authentic {
            assert_eq!(opened.unwrap(), seq.to_be_bytes());
            accepted.insert(*seq);
        } else {
            assert!(opened.is_none());
        }
        assert_eq!(rx.highest, accepted.last().copied());
        assert_eq!(rx.failures, failures);
    }
    (accepted, failures)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        net::{Ipv4Addr, SocketAddrV4},
    };

    fn fixture() -> HashMap<&'static str, Vec<u8>> {
        include_str!("../docs/vectors/qlp5.txt")
            .lines()
            .filter_map(|l| {
                let (name, hex) = l.split_once('=')?;
                (!l.starts_with('#')).then(|| {
                    (
                        name,
                        hex.as_bytes()
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|b| {
                                u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()
                            })
                            .collect(),
                    )
                })
            })
            .collect()
    }
    fn state() -> Records {
        Records::new([5; 16], Zeroizing::new([7; 48]), Zeroizing::new([7; 48]))
    }

    #[test]
    fn public_fixture_checks_ciphertext_signatures_finished_and_three_epochs() {
        let v = fixture();
        let sid: Sid = v["sid"].as_slice().try_into().unwrap();
        let dk = Ephemeral::from_seed(v["ephemeral_seed"].as_slice().try_into().unwrap());
        let server = identity(&v["server_seed"]).unwrap();
        let client = identity(&v["client_seed"]).unwrap();
        let cpin = client.verifying_key();
        let spub = public_key(&server);
        let cpub = public_key(&client);
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49371);
        let cookie =
            crate::transport::cookie(&v["cookie_key"], 1, &sid, address.into(), 1800000000);
        assert_eq!(cookie.as_slice(), v["cookie"]);
        let ek = dk.encapsulation_key().to_bytes();
        let service = service_id(DEFAULT_SERVICE).unwrap();
        assert_eq!(service.as_slice(), v["service_id"]);
        let ci = [cookie.as_slice(), &[1], &service, &v["nonce_c"], &ek].concat();
        let sc = [v["nonce_s"].as_slice(), &v["kem_ciphertext"]].concat();
        assert_eq!(digest(&[&ci]).as_slice(), v["ci_sha384"]);
        let ss = dk.decapsulate(v["kem_ciphertext"].as_slice().try_into().unwrap());
        assert_eq!(ss.as_slice(), v["shared_secret"]);
        let t0 = transcript(&sid, &ci, &sc);
        assert_eq!(t0.as_slice(), v["t0"]);
        let signed = server_signed(&t0, &spub);
        assert_eq!(signed, v["server_input"]);
        verify(&server.verifying_key(), &signed, &v["server_signature"]).unwrap();
        let hs = Handshake::new(sid, &ss, &t0, &v["server_signature"]);
        assert_eq!(hs.th.as_slice(), v["th"]);
        assert_eq!(hs.sf.as_slice(), v["server_finished"]);
        assert_eq!(
            hs.client_finished(&v["client_signature"]).as_slice(),
            v["client_finished"]
        );
        assert_eq!(hs.auth_aad(), v["auth_aad"]);
        let signed = client_signed(&hs.th, &cpub, &spub);
        assert_eq!(signed, v["client_input"]);
        let mut owner = PendingAuth {
            peer: &cpin,
            hs,
            signed,
            failures: 0,
        };
        let AuthCheck::Proof(proof) = owner.check(&v["auth"]) else {
            panic!("fixture AUTH rejected")
        };
        let (mut record, _) = owner.activate(proof).unwrap();
        for (role, mut dir) in [
            ("client", Direction::new(record.rx.root.clone(), 0)),
            ("server", Direction::new(record.tx.root.clone(), 0)),
        ] {
            for e in 0..3 {
                assert_eq!(dir.root.as_slice(), v[format!("{role}_root_{e}").as_str()]);
                assert_eq!(
                    dir.material.as_slice(),
                    v[format!("{role}_material_{e}").as_str()]
                );
                dir = dir.next();
            }
        }
        let mut client = Records::new(sid, record.rx.root.clone(), record.tx.root.clone());
        for n in [0, 4094, 4095, 4096, 6142, 6143, 8192] {
            client.next = n;
            let sealed = client.seal(b"QLP5 public vector").unwrap();
            assert_eq!(sealed, v[format!("record_{n}").as_str()]);
            assert_eq!(
                record.try_open(&sealed).unwrap().unwrap(),
                b"QLP5 public vector"
            );
        }
    }

    #[test]
    fn service_binding_rejects_wrong_context_and_invalid_labels() {
        for good in ["9", "a._/-", &"0".repeat(64)] {
            assert!(service_id(good).is_ok());
        }
        for bad in ["", ".a", "A", &"a".repeat(65), "a\n", "a\0", "é"] {
            assert!(service_id(bad).is_err());
        }
        let sid = [0; 16];
        let cookie = [0; 40];
        let client = identity(&[1; 32]).unwrap();
        let server = identity(&[2; 32]).unwrap();
        let pin = client.verifying_key();
        let label = service_id("example/v5").unwrap();
        let mut offer = ClientOffer::new_for_service(sid, &cookie, 1, &label).unwrap();
        assert_eq!(&offer.hello[41..73], label.as_slice());
        assert!(server_hello(&server, &pin, sid, &cookie, 1, offer.hello()).is_err());
        let mut changed = offer.hello.clone();
        changed[41..73].copy_from_slice(&service_id(DEFAULT_SERVICE).unwrap());
        let (other, _) = server_hello(&server, &pin, sid, &cookie, 1, &changed).unwrap();
        assert!(
            offer
                .authenticate(&client, &server.verifying_key(), &other)
                .is_err()
        );
        let (response, _) =
            server_hello_for_service(&server, &pin, sid, &cookie, 1, offer.hello(), &label)
                .unwrap();
        assert!(
            offer
                .authenticate(&client, &server.verifying_key(), &response)
                .is_ok()
        );
    }

    #[test]
    fn previous_material_survives_forged_successor_until_window_passes_epoch() {
        let v = fixture();
        let receiver = || {
            Records::new(
                v["sid"].as_slice().try_into().unwrap(),
                Zeroizing::new(v["server_root_0"].as_slice().try_into().unwrap()),
                Zeroizing::new(v["client_root_0"].as_slice().try_into().unwrap()),
            )
        };
        let mut rx = receiver();
        for seq in [4096, 4094] {
            let record = &v[format!("record_{seq}").as_str()];
            assert_eq!(rx.try_open(record).unwrap().unwrap(), b"QLP5 public vector");
            assert!(rx.try_open(record).unwrap().is_none());
        }
        let mut false_future = v["record_8192"].clone();
        *false_future.last_mut().unwrap() ^= 1;
        assert!(rx.try_open(&false_future).unwrap().is_none());
        assert_eq!((rx.highest, rx.rx.epoch, rx.failures), (Some(4096), 1, 1));
        assert!(rx.try_open(&v["record_6142"]).unwrap().is_some());
        assert!(rx.previous.is_some());
        assert!(rx.try_open(&v["record_4095"]).unwrap().is_some());
        assert!(rx.try_open(&v["record_6143"]).unwrap().is_some());
        assert!(rx.previous.is_none());
        assert!(rx.try_open(&v["record_4095"]).unwrap().is_none());
        assert_eq!(rx.failures, 1);
        assert!(rx.try_open(&v["record_8192"]).unwrap().is_some());

        // Here 4095 is unseen when the high-water mark reaches 6143.
        let mut delayed = receiver();
        assert!(delayed.try_open(&v["record_4096"]).unwrap().is_some());
        assert!(delayed.try_open(&false_future).unwrap().is_none());
        assert!(delayed.try_open(&v["record_6143"]).unwrap().is_some());
        assert!(delayed.try_open(&v["record_4095"]).unwrap().is_none());
        assert_eq!(delayed.failures, 1);

        // A real failed tag in any retained epoch charges the same lifetime budget.
        let mut across = receiver();
        assert!(across.try_open(&v["record_4096"]).unwrap().is_some());
        let mut old = v["record_4095"].clone();
        *old.last_mut().unwrap() ^= 1;
        let mut current = v["record_6142"].clone();
        *current.last_mut().unwrap() ^= 1;
        assert!(across.try_open(&false_future).unwrap().is_none());
        assert!(across.try_open(&old).unwrap().is_none());
        for _ in 0..1021 {
            assert!(across.try_open(&current).unwrap().is_none());
        }
        assert!(across.try_open(&v["record_6142"]).unwrap().is_some());
        assert!(across.try_open(&old).is_err());
        assert!(across.try_open(&v["record_8192"]).is_err());
    }

    #[test]
    fn one_use_auth_requires_server_signature_finished_and_confirmation() {
        let me = identity(&[1; 32]).unwrap();
        let server = identity(&[2; 32]).unwrap();
        let sp = server.verifying_key();
        let cp = me.verifying_key();
        let sid = [1; 16];
        let cookie = [0; 40];
        let mut client = ClientOffer::new(sid, &cookie, 1).unwrap();
        assert!(server_hello(&server, &cp, sid, &cookie, 2, &client.hello).is_err());
        let mut bad_key = client.hello.clone();
        bad_key[105..108].fill(0xff);
        assert!(server_hello(&server, &cp, sid, &cookie, 1, &bad_key).is_err());
        let (sh, mut owner) = server_hello(&server, &cp, sid, &cookie, 1, &client.hello).unwrap();
        assert!(client.authenticate(&me, &cp, &sh).is_err());
        let mut altered = sh.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(client.authenticate(&me, &sp, &altered).is_err());
        let (auth, mut provisional) = client.authenticate(&me, &sp, &sh).unwrap();
        assert!(client.authenticate(&me, &sp, &sh).is_err());
        let AuthCheck::Proof(proof) = owner.check(&auth) else {
            panic!("AUTH rejected")
        };
        let (mut active, _) = owner.activate(proof).unwrap();
        assert!(provisional.confirm(b"noise").unwrap().is_none());
        let p = active.seal(&[crate::message::ESTABLISHED]).unwrap();
        let mut confirmed = provisional.confirm(&p).unwrap().unwrap();
        assert!(provisional.confirm(&p).is_err());
        assert_eq!(
            active
                .try_open(&confirmed.seal(b"data").unwrap())
                .unwrap()
                .unwrap(),
            b"data"
        );
    }
    #[test]
    fn fourth_invalid_auth_is_terminal_and_wrong_client_signature_fails() {
        let me = identity(&[1; 32]).unwrap();
        let server = identity(&[2; 32]).unwrap();
        let sid = [0; 16];
        let cookie = [0; 40];
        let mut client = ClientOffer::new(sid, &cookie, 1).unwrap();
        let pin = identity(&[3; 32]).unwrap().verifying_key();
        let (sh, mut owner) = server_hello(&server, &pin, sid, &cookie, 1, &client.hello).unwrap();
        let (auth, _) = client
            .authenticate(&me, &server.verifying_key(), &sh)
            .unwrap();
        let AuthCheck::Proof(proof) = owner.check(&auth) else {
            panic!("unexpected tag failure")
        };
        assert!(owner.activate(proof).is_err());
        let (_, mut owner) = server_hello(&server, &pin, sid, &cookie, 1, &client.hello).unwrap();
        for _ in 0..3 {
            assert!(matches!(owner.check(&auth), AuthCheck::Retry));
        }
        assert!(matches!(owner.check(&auth), AuthCheck::Retire));
        assert!(matches!(owner.check(&auth), AuthCheck::Retire));
    }
    #[test]
    fn retired_context_cannot_activate_a_previously_checked_auth_proof() {
        let client = identity(&[1; 32]).unwrap();
        let server = identity(&[2; 32]).unwrap();
        let pin = client.verifying_key();
        let cookie = [0; 40];
        let sid = [0; 16];
        for bad_length in [true, false] {
            let mut offer = ClientOffer::new(sid, &cookie, 1).unwrap();
            let (response, mut owner) =
                server_hello(&server, &pin, sid, &cookie, 1, offer.hello()).unwrap();
            let (mut auth, _) = offer
                .authenticate(&client, &server.verifying_key(), &response)
                .unwrap();
            let AuthCheck::Proof(proof) = owner.check(&auth) else {
                panic!("expected valid AUTH proof")
            };
            if bad_length {
                auth.pop();
            } else {
                *auth.last_mut().unwrap() ^= 1;
                for _ in 1..AUTH_FAILURE_LIMIT {
                    assert!(matches!(owner.check(&auth), AuthCheck::Retry));
                }
            }
            assert!(matches!(owner.check(&auth), AuthCheck::Retire));
            assert!(owner.activate(proof).is_err());
        }
    }

    #[test]
    fn record_fuzz_seed_reaches_both_unseen_replay_window_edges() {
        // Keep this regression runnable from the packaged crate, which excludes
        // the nested fuzz package. These are the public rotation seed's commands.
        let mut commands = vec![0; 6]; // hold 4094 and 4095
        for _ in 4096..=6142 {
            commands.extend_from_slice(&[1, 0, 0]);
        }
        for (command, distance) in [
            (4, 2047u16),
            (3, 2047),
            (4, 2048),
            (3, 2048),
            (4, 2047),
            (5, 0),
            (6, 0),
            (7, 0),
        ] {
            commands.push(command);
            commands.extend_from_slice(&distance.to_be_bytes());
        }
        let (accepted, failures) = run_record_commands(&commands);
        assert_eq!(accepted.last(), Some(&6142));
        assert!(accepted.contains(&4095));
        assert!(!accepted.contains(&4094));
        assert_eq!(failures, 1);
    }

    #[test]
    fn lifetime_forgery_limit_does_not_charge_replay_or_commit_speculation() {
        let mut tx = state();
        let mut rx = state();
        let good = tx.seal(b"good").unwrap();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        for _ in 0..FAILURES - 2 {
            assert!(rx.try_open(&bad).unwrap().is_none());
        }
        assert!(rx.try_open(&good).unwrap().is_some());
        assert!(rx.try_open(&good).unwrap().is_none());
        assert!(rx.try_open(&[]).unwrap().is_none());
        tx.next = EPOCH;
        let next = tx.seal(b"next").unwrap();
        let mut forged = next.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(rx.try_open(&forged).unwrap().is_none());
        assert_eq!(
            (rx.highest, rx.rx.epoch, rx.failures),
            (Some(0), 0, FAILURES - 1)
        );
        assert!(rx.candidate.is_some());
        let mut distant = next.clone();
        distant[wire::HEADER..wire::HEADER + 8].copy_from_slice(&(2 * EPOCH).to_be_bytes());
        assert!(rx.try_open(&distant).unwrap().is_none());
        assert_eq!(rx.failures, FAILURES - 1);
        assert!(rx.try_open(&next).unwrap().is_some());
        assert!(rx.candidate.is_none());
        let mut corrupt = tx.seal(b"corrupt").unwrap();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(rx.try_open(&corrupt).is_err());
        assert!(rx.try_open(&tx.seal(b"legitimate").unwrap()).is_err());
        assert!(rx.seal(b"closed").is_err());
    }
    #[test]
    fn provider_failure_consumes_nonce_and_closes_sending() {
        let mut tx = state();
        assert!(tx.seal(&[0; 1200]).is_err());
        assert_eq!(tx.next, 0);
        assert!(
            tx.seal_with(b"data", |_, _, _| Err(aes_gcm::Error))
                .is_err()
        );
        assert_eq!(tx.next, 1);
        assert!(tx.seal(b"retry").is_err());
        let mut active = state();
        active.next = LIMIT;
        assert!(active.seal(b"limit").is_err());
        for number in [0, EPOCH] {
            let mut tx = state();
            tx.next = number;
            let p = tx.seal(b"wrong confirmation").unwrap();
            let mut provisional = Provisional(Some(state()));
            assert!(provisional.confirm(&p).is_err());
            assert!(provisional.0.is_none());
        }
    }

    #[test]
    fn qls6_public_exporter_lane_ciphertexts_epoch_and_replay_vectors() {
        let v: HashMap<&str, Vec<u8>> = include_str!("../docs/vectors/session6.txt")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, hex)| {
                (
                    name,
                    hex.as_bytes()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                        .collect(),
                )
            })
            .collect();
        let sid: Sid = v["base_sid"].as_slice().try_into().unwrap();
        let croot: Root = Zeroizing::new(v["client_root"].as_slice().try_into().unwrap());
        let sroot: Root = Zeroizing::new(v["server_root"].as_slice().try_into().unwrap());
        assert_eq!(
            digest(&[b"QLS6/session lanes\0", &sid, &v["context"]]).as_slice(),
            v["export_salt"]
        );
        let mut c = Records::new(sid, croot.clone(), sroot.clone());
        c.next = 1;
        c.highest = Some(1);
        let mut s = Records::new(sid, sroot, croot);
        s.next = 2;
        s.highest = Some(0);
        let (cd, cf) = c.into_session_lanes(&v["context"]).unwrap();
        let (sd, sf) = s.into_session_lanes(&v["context"]).unwrap();
        for (name, mut client, mut server) in [("data", cd, sd), ("feedback", cf, sf)] {
            assert_eq!(client.sid.as_slice(), v[format!("{name}_sid").as_str()]);
            assert_eq!(
                client.tx.root.as_slice(),
                v[format!("{name}_client_root").as_str()]
            );
            assert_eq!(
                server.tx.root.as_slice(),
                v[format!("{name}_server_root").as_str()]
            );
            assert_eq!((client.epoch_size, client.replay), (32768, 16384));
            let plain = &v[format!("{name}_plain").as_str()];
            let mut packets = Vec::new();
            for number in [0, 32767, 32768] {
                client.next = number;
                server.next = number;
                let c = client.seal(plain).unwrap();
                let s = server.seal(plain).unwrap();
                assert_eq!(c, v[format!("{name}_client_record_{number}").as_str()]);
                assert_eq!(s, v[format!("{name}_server_record_{number}").as_str()]);
                packets.push((c, s));
            }
            assert_eq!(
                server.try_open(&packets[0].0).unwrap().as_ref(),
                Some(plain)
            );
            assert_eq!(
                client.try_open(&packets[0].1).unwrap().as_ref(),
                Some(plain)
            );
            let mut forged = packets[2].0.clone();
            *forged.last_mut().unwrap() ^= 1;
            assert!(server.try_open(&forged).unwrap().is_none());
            assert_eq!((server.rx.epoch, server.highest), (0, Some(0)));
            assert_eq!(
                server.try_open(&packets[2].0).unwrap().as_ref(),
                Some(plain)
            );
            assert_eq!(
                server.try_open(&packets[1].0).unwrap().as_ref(),
                Some(plain)
            );
            assert!(server.try_open(&packets[1].0).unwrap().is_none());
            assert_eq!(
                client.try_open(&packets[2].1).unwrap().as_ref(),
                Some(plain)
            );
            assert_eq!(
                client.try_open(&packets[1].1).unwrap().as_ref(),
                Some(plain)
            );
            client.next = 32768 + 16383;
            let far = client.seal(plain).unwrap();
            assert!(server.try_open(&far).unwrap().is_some());
            assert!(server.previous.is_none());
            assert!(server.try_open(&packets[1].0).unwrap().is_none());
        }
    }
    #[test]
    fn hybrid_handshake_records_single_auth_and_confirmation() {
        let c = identity(&[51; 32]).unwrap();
        let s = identity(&[52; 32]).unwrap();
        let cp = c.verifying_key();
        let sp = s.verifying_key();
        let sid = [91; 16];
        let cookie = [15; 40];
        let service = service_id(DEFAULT_SERVICE).unwrap();
        let mut offer =
            ClientOffer::new_for_suite(sid, &cookie, 1, &service, Suite::Hybrid).unwrap();
        assert_eq!(offer.hello.len(), 1321);
        let (response, mut server) = server_hello_for_suite(
            &s,
            &cp,
            sid,
            &cookie,
            1,
            offer.hello(),
            &service,
            Suite::Hybrid,
        )
        .unwrap();
        assert_eq!(response.len(), 4509);
        let (auth, mut provisional) = offer.authenticate(&c, &sp, &response).unwrap();
        assert_eq!(auth.len(), wire::AUTH_SIZE);
        assert!(offer.ephemeral.is_none() && offer.x_secret.is_none());
        assert!(offer.authenticate(&c, &sp, &response).is_err());
        let AuthCheck::Proof(proof) = server.check(&auth) else {
            panic!("valid hybrid AUTH rejected")
        };
        let (mut server, _) = server.activate(proof).unwrap();
        let established = server.seal(&[crate::message::ESTABLISHED]).unwrap();
        assert!(wire::parse(&established).is_err());
        assert_eq!(
            wire::parse_for_suite(&established, Suite::Hybrid)
                .unwrap()
                .0,
            wire::RECORD
        );
        let mut client = provisional.confirm(&established).unwrap().unwrap();
        assert!(provisional.confirm(&established).is_err());
        for n in 0u64..4100 {
            let packet = client.seal(&n.to_be_bytes()).unwrap();
            assert_eq!(
                server.try_open(&packet).unwrap(),
                Some(n.to_be_bytes().to_vec())
            );
            assert!(server.try_open(&packet).unwrap().is_none());
        }
        let mut wrong = client.seal(b"cross suite").unwrap();
        wrong[5] = 1;
        let failures = server.failures;
        assert!(server.try_open(&wrong).unwrap().is_none());
        assert_eq!(server.failures, failures);
    }

    #[test]
    fn hybrid_rejects_null_shares_malformed_keys_and_modified_contributions() {
        let c = identity(&[61; 32]).unwrap();
        let s = identity(&[62; 32]).unwrap();
        let cp = c.verifying_key();
        let sp = s.verifying_key();
        let sid = [92; 16];
        let cookie = [13; 40];
        let service = service_id(DEFAULT_SERVICE).unwrap();
        let mut offer =
            ClientOffer::new_for_suite(sid, &cookie, 1, &service, Suite::Hybrid).unwrap();
        let mut bad = offer.hello.clone();
        bad[1289..].fill(0);
        assert!(
            server_hello_for_suite(&s, &cp, sid, &cookie, 1, &bad, &service, Suite::Hybrid)
                .is_err()
        );
        bad = offer.hello.clone();
        bad[105..108].fill(255);
        assert!(check_kem_encoding(&bad[105..1289]).is_err());
        assert!(
            server_hello_for_suite(&s, &cp, sid, &cookie, 1, &bad, &service, Suite::Hybrid)
                .is_err()
        );
        assert!(
            server_hello_for_suite(
                &s,
                &cp,
                sid,
                &cookie,
                1,
                &offer.hello,
                &service,
                Suite::Legacy
            )
            .is_err()
        );
        let (response, _) = server_hello_for_suite(
            &s,
            &cp,
            sid,
            &cookie,
            1,
            &offer.hello,
            &service,
            Suite::Hybrid,
        )
        .unwrap();
        for index in [0, 32, 1119, 1120, 1151, 1152, 4461, 4508] {
            let mut changed = response.clone();
            changed[index] ^= 1;
            assert!(offer.authenticate(&c, &sp, &changed).is_err());
            assert!(offer.ephemeral.is_some() && offer.x_secret.is_some());
        }
        // A correctly signed null contribution must still be rejected before AUTH.
        let mut changed = response.clone();
        changed[1120..1152].fill(0);
        let t0 = transcript_for_suite(&sid, &offer.hello, &changed[..1152], Suite::Hybrid);
        let signature = s
            .try_sign(&server_signed_for_suite(
                &t0,
                &public_key(&s),
                Suite::Hybrid,
            ))
            .unwrap()
            .encode();
        changed[1152..4461].copy_from_slice(&signature);
        assert_eq!(
            offer.authenticate(&c, &sp, &changed).err().unwrap().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(offer.ephemeral.is_none() && offer.x_secret.is_none());
        assert!(offer.authenticate(&c, &sp, &response).is_err());
    }

    #[test]
    fn x25519_provider_rfc7748_aliases_and_null_output() {
        let secret = XSecret::from([7; 32]);
        let canonical = XPublic::from([
            9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ]);
        let expected = secret.diffie_hellman(&canonical);
        let mut high = *canonical.as_bytes();
        high[31] |= 128;
        assert!(equal(
            expected.as_bytes(),
            secret.diffie_hellman(&XPublic::from(high)).as_bytes()
        ));
        // p + 9 represents the same u-coordinate as 9 under RFC 7748 reduction.
        let mut noncanonical = [255; 32];
        noncanonical[0] = 246;
        noncanonical[31] = 127;
        assert!(equal(
            expected.as_bytes(),
            secret
                .diffie_hellman(&XPublic::from(noncanonical))
                .as_bytes()
        ));
        assert!(
            !secret
                .diffie_hellman(&XPublic::from([0; 32]))
                .was_contributory()
        );
        let mut one = [0; 32];
        one[0] = 1;
        assert!(
            !secret
                .diffie_hellman(&XPublic::from(one))
                .was_contributory()
        );
    }
    #[test]
    fn hybrid_independent_vectors_cover_providers_transcript_roots_records_and_lanes() {
        let v: HashMap<&str, Vec<u8>> = include_str!("../docs/vectors/qlp5_suite2.txt")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, hex)| {
                (
                    name,
                    hex.as_bytes()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                        .collect(),
                )
            })
            .collect();
        let suite = Suite::Hybrid;
        let sid: Sid = v["sid"].as_slice().try_into().unwrap();
        let dk = Ephemeral::from_seed(v["ephemeral_seed"].as_slice().try_into().unwrap());
        let (ct, ss) = dk
            .encapsulation_key()
            .encapsulate_deterministic(v["kem_randomness"].as_slice().try_into().unwrap());
        assert_eq!(ct.as_slice(), v["kem_ciphertext"]);
        assert_eq!(ss.as_slice(), v["shared_secret"]);
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            v["ephemeral_public"]
        );
        let xs = XSecret::from(<[u8; 32]>::try_from(v["x25519_client_seed"].as_slice()).unwrap());
        let ys = XSecret::from(<[u8; 32]>::try_from(v["x25519_server_seed"].as_slice()).unwrap());
        assert_eq!(
            XPublic::from(&xs).as_bytes().as_slice(),
            v["x25519_client_public"]
        );
        assert_eq!(
            XPublic::from(&ys).as_bytes().as_slice(),
            v["x25519_server_public"]
        );
        let shared = xs.diffie_hellman(&XPublic::from(&ys));
        assert!(shared.was_contributory());
        assert_eq!(shared.as_bytes().as_slice(), v["x25519_shared"]);
        let combined = [ss.as_slice(), shared.as_bytes()].concat();
        assert_eq!(combined, v["combined_secret"]);
        let stamp = u64::from_be_bytes(v["timestamp"].as_slice().try_into().unwrap());
        let port = u16::from_be_bytes(v["source_port"].as_slice().try_into().unwrap());
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(v["source_ip"].as_slice()).unwrap());
        let cookie = crate::transport::cookie_for_suite(
            &v["cookie_key"],
            v["carrier"][0],
            &sid,
            SocketAddrV4::new(ip, port).into(),
            stamp,
            suite,
        );
        assert_eq!(cookie.as_slice(), v["cookie"]);
        assert!(!crate::transport::valid_cookie_for_suite(
            &v["cookie_key"],
            v["carrier"][0],
            &sid,
            SocketAddrV4::new(ip, port).into(),
            &cookie,
            stamp,
            Suite::Legacy
        ));
        let service = service_id(std::str::from_utf8(&v["service_label"]).unwrap()).unwrap();
        assert_eq!(service.as_slice(), v["service_id"]);
        let ci = [
            cookie.as_slice(),
            v["carrier"].as_slice(),
            &service,
            &v["nonce_c"],
            &v["ephemeral_public"],
            &v["x25519_client_public"],
        ]
        .concat();
        let sc = [v["nonce_s"].as_slice(), &ct, &v["x25519_server_public"]].concat();
        assert_eq!(ci, v["ci"]);
        assert_eq!(sc, v["sc"]);
        let t0 = transcript_for_suite(&sid, &ci, &sc, suite);
        assert_eq!(t0.as_slice(), v["t0"]);
        let server = identity(&v["server_seed"]).unwrap();
        let client = identity(&v["client_seed"]).unwrap();
        let cpin = client.verifying_key();
        let spin = server.verifying_key();
        let input = server_signed_for_suite(&t0, &public_key(&server), suite);
        assert_eq!(input, v["server_input"]);
        assert_eq!(
            server.try_sign(&input).unwrap().encode().as_slice(),
            v["server_signature"]
        );
        let hs = Handshake::new_for_suite(sid, &combined, &t0, &v["server_signature"], suite);
        assert_eq!(hs.th.as_slice(), v["th"]);
        assert_eq!(hs.sf.as_slice(), v["server_finished"]);
        assert_eq!(hs.auth_aad(), v["auth_aad"]);
        assert_eq!(
            hs.client_finished(&v["client_signature"]).as_slice(),
            v["client_finished"]
        );
        let signed =
            client_signed_for_suite(&hs.th, &public_key(&client), &public_key(&server), suite);
        assert_eq!(signed, v["client_input"]);
        assert_eq!(
            client.try_sign(&signed).unwrap().encode().as_slice(),
            v["client_signature"]
        );
        let mut offer = ClientOffer {
            hello: ci,
            sid,
            ephemeral: Some(dk),
            x_secret: Some(xs),
            suite,
        };
        let (auth, _) = offer.authenticate(&client, &spin, &v["sh"]).unwrap();
        assert_eq!(auth, v["auth"]);
        let mut pending = PendingAuth {
            peer: &cpin,
            hs,
            signed,
            failures: 0,
        };
        let AuthCheck::Proof(proof) = pending.check(&auth) else {
            panic!("fixture AUTH rejected")
        };
        let (server_records, _) = pending.activate(proof).unwrap();
        let croot = server_records.rx.root.clone();
        let sroot = server_records.tx.root.clone();
        for (name, tx, rx) in [
            ("client", croot.clone(), sroot.clone()),
            ("server", sroot.clone(), croot.clone()),
        ] {
            let mut records = Records::new_for_suite(sid, tx, rx, suite);
            for n in [0, 4094, 4095, 4096, 6142, 6143, 8192] {
                records.next = n;
                let packet = records.seal(b"QLP5 suite2 public vector").unwrap();
                assert_eq!(packet, v[format!("{name}_record_{n}").as_str()]);
                let e = n / EPOCH;
                assert_eq!(
                    records.tx.root.as_slice(),
                    v[format!("{name}_root_{e}").as_str()]
                );
                assert_eq!(
                    records.tx.material.as_slice(),
                    v[format!("{name}_material_{e}").as_str()]
                );
            }
        }
        let context = b"QLS6\x01\x00\x00\x80\x00\x00\x00\x40\x00\x00\x10\x00\x00";
        for (name, tx, rx, next, highest) in [
            ("client", croot.clone(), sroot.clone(), 1, 1),
            ("server", sroot, croot, 2, 0),
        ] {
            let mut base = Records::new_for_suite(sid, tx, rx, suite);
            base.next = next;
            base.highest = Some(highest);
            let (data, feedback) = base.into_session_lanes(context).unwrap();
            for (lane, mut record) in [("data", data), ("feedback", feedback)] {
                assert_eq!(record.suite, suite);
                assert_eq!(
                    record.sid.as_slice(),
                    v[format!("lane_{lane}_sid").as_str()]
                );
                assert_eq!(
                    record.tx.root.as_slice(),
                    v[format!("{name}_lane_{lane}_root").as_str()]
                );
                assert_eq!(
                    record.tx.material.as_slice(),
                    v[format!("{name}_lane_{lane}_material").as_str()]
                );
                assert_eq!(
                    record.seal(b"QLP5 suite2 public vector").unwrap(),
                    v[format!("{name}_lane_{lane}_record_0").as_str()]
                );
            }
        }
    }
}
