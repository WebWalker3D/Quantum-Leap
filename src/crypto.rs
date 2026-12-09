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
    wire::{self, Sid},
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
use sha2::{Digest, Sha384};
use std::io;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub type Identity = ml_dsa::SigningKey<MlDsa65>;
pub type Pin = ml_dsa::VerifyingKey<MlDsa65>;
type Ephemeral = DecapsulationKey<MlKem768>;
type Material = Zeroizing<[u8; 36]>;
pub(crate) type Finished = [u8; 48];
const LIMIT: u64 = 1 << 20;
const EPOCH: u64 = 1024;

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

fn transcript(sid: &Sid, hello: &[u8], server_core: &[u8]) -> Finished {
    digest(&[
        &wire::header(wire::INIT, sid),
        hello,
        &wire::header(wire::SERVER, sid),
        server_core,
    ])
}

type Root = Zeroizing<[u8; 48]>;
const AUTH_SIGN: &[u8] = b"QLP2/client signature\0";

pub(crate) fn distinct(me: &Identity, peer: &Pin) -> io::Result<()> {
    if equal(&public_key(me), &peer.to_bytes()) {
        return Err(invalid("local and peer pins must differ"));
    }
    Ok(())
}

struct Handshake {
    sid: Sid,
    secret: Zeroizing<[u8; 32]>,
    th: Finished,
    sf: Finished,
}

impl Handshake {
    fn new(sid: Sid, secret: &[u8], t0: &Finished, sig: &[u8]) -> Self {
        let th = digest(&[t0, sig]);
        let sf = mac(
            derive::<48>(secret, &th, b"QLP2/server finished").as_ref(),
            &[b"QLP2/SF\0", &th],
        );
        Self {
            sid,
            secret: Zeroizing::new(secret.try_into().expect("ML-KEM shared secret length")),
            th,
            sf,
        }
    }
    fn client_finished(&self, sig: &[u8]) -> Finished {
        mac(
            derive::<48>(self.secret.as_ref(), &self.th, b"QLP2/client finished").as_ref(),
            &[b"QLP2/CF\0", &self.th, sig],
        )
    }
    fn auth_key(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(
            derive::<32>(
                self.secret.as_ref(),
                &self.th,
                b"QLP2/client authentication",
            )
            .as_ref(),
        )
        .expect("AES key length")
    }
    fn auth_aad(&self) -> Vec<u8> {
        wire::packet(wire::AUTH, &self.sid, &self.th)
    }
    fn records(self, auth: &[u8], server: bool) -> Records {
        let final_hash = digest(&[&self.th, &self.sf, auth]);
        let c = derive(
            self.secret.as_ref(),
            &final_hash,
            b"QLP2/client traffic secret",
        );
        let s = derive(
            self.secret.as_ref(),
            &final_hash,
            b"QLP2/server traffic secret",
        );
        let (tx, rx) = if server { (s, c) } else { (c, s) };
        Records::new(self.sid, tx, rx)
    }
}

fn server_signed(t0: &Finished, server: &[u8]) -> Vec<u8> {
    [
        b"QLP2/server signature\0".as_slice(),
        t0,
        &digest(&[server]),
    ]
    .concat()
}
fn client_signed(th: &Finished, client: &[u8], server: &[u8]) -> Vec<u8> {
    [AUTH_SIGN, th, &digest(&[client]), &digest(&[server])].concat()
}

pub(crate) struct ClientOffer {
    hello: Vec<u8>,
    sid: Sid,
    ephemeral: Option<Ephemeral>,
}
impl ClientOffer {
    pub(crate) fn hello(&self) -> &[u8] {
        &self.hello
    }
    pub(crate) fn new(sid: Sid, proof: &[u8; 40], carrier: u8) -> io::Result<Self> {
        let dk = Ephemeral::try_generate()
            .map_err(|_| io::Error::other("ML-KEM entropy unavailable"))?;
        let ek = dk.encapsulation_key();
        let hello = [
            proof.as_slice(),
            &[carrier],
            &random::<32>()?,
            &ek.to_bytes(),
        ]
        .concat();
        Ok(Self {
            hello,
            sid,
            ephemeral: Some(dk),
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
        if response.len() != wire::SERVER_SIZE {
            return Err(invalid("invalid server flight length"));
        }
        let (core, rest) = response.split_at(1120);
        let (sig, sf) = rest.split_at(3309);
        let t0 = transcript(&self.sid, &self.hello, core);
        let server = peer.to_bytes();
        verify(peer, &server_signed(&t0, &server), sig)?;
        let ss =
            Zeroizing::new(dk.decapsulate(core[32..].try_into().expect("KEM ciphertext length")));
        let hs = Handshake::new(self.sid, &ss, &t0, sig);
        if !equal(sf, &hs.sf) {
            return Err(invalid("invalid server Finished"));
        }
        // Consume before signing and encryption. Neither a local error nor a replay
        // may dispatch another encryption under this handshake's fixed nonce.
        drop(self.ephemeral.take());
        let csig = me
            .try_sign(&client_signed(&hs.th, &public_key(me), &server))
            .map_err(|_| io::Error::other("client signing failed"))?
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
            .map_err(|_| io::Error::other("AUTH encryption failed"))?;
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

pub(crate) fn server_hello<'pin>(
    me: &Identity,
    peer: &'pin Pin,
    sid: Sid,
    proof: &[u8; 40],
    carrier: u8,
    hello: &[u8],
) -> io::Result<(Vec<u8>, PendingAuth<'pin>)> {
    if hello.len() != wire::CLIENT_SIZE || !equal(&hello[..40], proof) || hello[40] != carrier {
        return Err(invalid("cookie or carrier mismatch"));
    }
    let ek =
        EncapsulationKey::<MlKem768>::new(hello[73..].try_into().expect("KEM public key length"))
            .map_err(|_| invalid("invalid ML-KEM public key"))?;
    // This is the provider's encapsulate_with_rng construction, using its
    // fallible OS randomness entry point so an unavailable RNG returns io::Error.
    let coins = Zeroizing::new(
        ml_kem::B32::try_generate().map_err(|_| io::Error::other("ML-KEM entropy unavailable"))?,
    );
    let (ct, ss) = ek.encapsulate_deterministic(&coins);
    drop(coins);
    let secret = Zeroizing::new(ss);
    let mut response = [random::<32>()?.as_slice(), &ct].concat();
    let t0 = transcript(&sid, hello, &response);
    let server = public_key(me);
    let sig = me
        .try_sign(&server_signed(&t0, &server))
        .map_err(|_| io::Error::other("server signing failed"))?
        .encode();
    let hs = Handshake::new(sid, &secret, &t0, &sig);
    let signed = client_signed(&hs.th, &peer.to_bytes(), &server);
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
impl PendingAuth<'_> {
    pub(crate) fn check(&mut self, auth: &[u8]) -> AuthCheck {
        if self.failures >= 4 || auth.len() != wire::AUTH_SIZE {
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
            return if self.failures == 4 {
                AuthCheck::Retire
            } else {
                AuthCheck::Retry
            };
        };
        let mut sig = Zeroizing::new(plain);
        let (signature, cf) = sig.split_at(3309);
        if !equal(cf, &self.hs.client_finished(signature)) {
            self.failures = 4;
            return AuthCheck::Retire;
        }
        sig.truncate(3309);
        AuthCheck::Proof(AuthProof {
            sig,
            auth: auth.to_vec(),
        })
    }
    pub(crate) fn activate(self, proof: AuthProof) -> io::Result<(Records, Vec<u8>)> {
        verify(self.peer, &self.signed, &proof.sig)?;
        Ok((self.hs.records(&proof.auth, true), proof.auth))
    }
}

struct Direction {
    epoch: u64,
    root: Root,
    material: Material,
}

impl Direction {
    fn new(root: Root, epoch: u64) -> Self {
        let material = derive(root.as_ref(), &epoch.to_be_bytes(), b"QLP2/aead key and iv");
        Self {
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
            b"QLP2/traffic update",
        );
        Self::new(root, epoch)
    }
    fn cipher_nonce(&self, number: u64) -> (Aes256Gcm, [u8; 12]) {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.material[32..]);
        nonce[4..].copy_from_slice(&number.to_be_bytes());
        (
            Aes256Gcm::new_from_slice(&self.material[..32]).expect("AES-256 key length"),
            nonce,
        )
    }
}

pub(crate) struct Records {
    sid: Sid,
    tx: Direction,
    rx: Direction,
    candidate: Option<Direction>,
    next: u64,
    highest: Option<u64>,
    failures: u16,
    send_closed: bool,
}
const FAILURES: u16 = 1024;
impl Records {
    fn new(sid: Sid, tx: Root, rx: Root) -> Self {
        Self {
            sid,
            tx: Direction::new(tx, 0),
            rx: Direction::new(rx, 0),
            candidate: None,
            next: 0,
            highest: None,
            failures: 0,
            send_closed: false,
        }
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
        if n / EPOCH != self.tx.epoch {
            self.tx = self.tx.next();
        }
        let (cipher, nonce) = self.tx.cipher_nonce(n);
        let mut packet = wire::packet(wire::RECORD, &self.sid, &n.to_be_bytes());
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
        .map_err(|_| io::Error::other("record encryption failed"))?;
        self.send_closed = false;
        packet.extend_from_slice(&ct);
        Ok(packet)
    }
    // None is unauthenticated noise. Errors are terminal and must propagate to the transfer.
    pub(crate) fn try_open(&mut self, packet: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if self.failures >= FAILURES {
            return Err(io::Error::other("record authentication limit"));
        }
        let Ok((kind, sid, body)) = wire::parse(packet) else {
            return Ok(None);
        };
        if kind != wire::RECORD || sid != self.sid || body.len() < 24 {
            return Ok(None);
        }
        let n = u64::from_be_bytes(body[..8].try_into().unwrap());
        let epoch = n / EPOCH;
        if n >= LIMIT
            || self.highest.is_some_and(|h| n <= h)
            || epoch < self.rx.epoch
            || epoch > self.rx.epoch + 1
        {
            return Ok(None);
        }
        let dir = if epoch > self.rx.epoch {
            self.candidate.get_or_insert_with(|| self.rx.next())
        } else {
            &self.rx
        };
        let (cipher, nonce) = dir.cipher_nonce(n);
        match cipher.decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &body[8..],
                aad: &packet[..wire::HEADER + 8],
            },
        ) {
            Ok(plain) => {
                if epoch > self.rx.epoch {
                    self.rx = self.candidate.take().expect("speculative epoch");
                }
                self.highest = Some(n);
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
    let sid = [0; 16];
    let owner = || Records::new(sid, Zeroizing::new([1; 48]), Zeroizing::new([1; 48]));
    let mut tx = owner();
    let mut rx = owner();
    // Exercise the epoch transition in short generated sequences.
    tx.next = EPOCH - 2;
    let mut last = Vec::new();
    for &cmd in commands.iter().take(128) {
        let before = (rx.highest, rx.rx.epoch, rx.failures);
        match cmd % 5 {
            0 | 1 => {
                let p = tx.seal(&[cmd]).unwrap();
                if cmd % 5 == 0 {
                    assert_eq!(rx.try_open(&p).unwrap().unwrap(), [cmd]);
                    last = p;
                } else {
                    let mut bad = p;
                    *bad.last_mut().unwrap() ^= 1;
                    assert!(rx.try_open(&bad).unwrap().is_none());
                    assert_eq!(
                        (rx.highest, rx.rx.epoch, rx.failures),
                        (before.0, before.1, before.2 + 1)
                    );
                }
            }
            _ => {
                let mut p = last.clone();
                if cmd % 5 == 3 && !p.is_empty() {
                    p[wire::HEADER..wire::HEADER + 8].copy_from_slice(&LIMIT.to_be_bytes());
                } else if cmd % 5 == 4 {
                    p.truncate(wire::HEADER);
                }
                assert!(rx.try_open(&p).unwrap().is_none());
                assert_eq!((rx.highest, rx.rx.epoch, rx.failures), before);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        net::{Ipv4Addr, SocketAddrV4},
    };

    fn fixture() -> HashMap<&'static str, Vec<u8>> {
        include_str!("../docs/vectors/qlp2.txt")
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
        let cookie = crate::transport::cookie(&v["cookie_key"], 1, &sid, address, 1800000000);
        assert_eq!(cookie.as_slice(), v["cookie"]);
        let ek = dk.encapsulation_key().to_bytes();
        let ci = [cookie.as_slice(), &[1], &v["nonce_c"], &ek].concat();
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
        for n in [0, 1023, 1024, 2048] {
            client.next = n;
            let sealed = client.seal(b"QLP2 public vector").unwrap();
            assert_eq!(sealed, v[format!("record_{n}").as_str()]);
            assert_eq!(
                record.try_open(&sealed).unwrap().unwrap(),
                b"QLP2 public vector"
            );
        }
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
        bad_key[73..76].fill(0xff);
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
}
