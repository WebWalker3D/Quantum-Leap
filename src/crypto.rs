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
    kem::{Decapsulate, Encapsulate, Kem},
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
        &wire::header(wire::CLIENT, sid),
        hello,
        &wire::header(wire::SERVER, sid),
        server_core,
    ])
}

fn schedule(
    shared: &[u8],
    t0: &Finished,
    sig: &[u8],
    sid: Sid,
    server: bool,
) -> (Finished, Finished, Records) {
    let th = digest(&[t0, sig]);
    let sf = mac(
        derive::<48>(shared, &th, b"QLP1/server finished").as_ref(),
        &[b"QLP1/SF\0", &th],
    );
    let cf = mac(
        derive::<48>(shared, &th, b"QLP1/client finished").as_ref(),
        &[b"QLP1/CF\0", &th, &sf],
    );
    let final_hash = digest(&[&th, &sf, &cf]);
    let c = derive(shared, &final_hash, b"QLP1/client traffic");
    let s = derive(shared, &final_hash, b"QLP1/server traffic");
    let (tx, rx) = if server { (s, c) } else { (c, s) };
    (sf, cf, Records::new(sid, tx, rx))
}

pub(crate) fn client_hello(
    me: &Identity,
    peer: &Pin,
    sid: &Sid,
    proof: &[u8; 40],
) -> io::Result<(Vec<u8>, Ephemeral)> {
    let (dk, ek) = MlKem768::generate_keypair();
    let mut core = [
        proof.as_slice(),
        &digest(&[&public_key(me)]),
        &digest(&[&peer.to_bytes()]),
        &random::<32>()?,
        &ek.to_bytes(),
    ]
    .concat();
    let signed = [
        b"QLP1/client signature\0".as_slice(),
        &wire::header(wire::CLIENT, sid),
        &core,
    ]
    .concat();
    core.extend_from_slice(&me.sign(&signed).encode());
    Ok((core, dk))
}

pub(crate) fn server_hello(
    me: &Identity,
    peer: &Pin,
    sid: &Sid,
    hello: &[u8],
) -> io::Result<(Vec<u8>, Finished, Records)> {
    if hello.len() != wire::CLIENT_SIZE
        || hello[40..88] != digest(&[&peer.to_bytes()])
        || hello[88..136] != digest(&[&public_key(me)])
    {
        return Err(invalid("incorrect client hello or pins"));
    }
    let (core, sig) = hello.split_at(1352);
    verify(
        peer,
        &[
            b"QLP1/client signature\0".as_slice(),
            &wire::header(wire::CLIENT, sid),
            core,
        ]
        .concat(),
        sig,
    )?;
    let ek = EncapsulationKey::<MlKem768>::new(
        core[168..]
            .try_into()
            .map_err(|_| invalid("invalid KEM length"))?,
    )
    .map_err(|_| invalid("invalid ML-KEM public key"))?;
    let (ct, ss) = ek.encapsulate();
    let secret = Zeroizing::new(ss);
    let mut response = [random::<32>()?.as_slice(), &ct].concat();
    let t0 = transcript(sid, hello, &response);
    let sig = me
        .sign(&[b"QLP1/server signature\0".as_slice(), &t0].concat())
        .encode();
    let (sf, cf, records) = schedule(&secret, &t0, &sig, *sid, true);
    response.extend_from_slice(&sig);
    response.extend_from_slice(&sf);
    Ok((response, cf, records))
}

pub(crate) fn client_finish(
    dk: &Ephemeral,
    peer: &Pin,
    sid: &Sid,
    hello: &[u8],
    response: &[u8],
) -> io::Result<(Finished, Records)> {
    if response.len() != wire::SERVER_SIZE {
        return Err(invalid("invalid server hello length"));
    }
    let (core, rest) = response.split_at(1120);
    let (sig, sf) = rest.split_at(3309);
    let t0 = transcript(sid, hello, core);
    verify(
        peer,
        &[b"QLP1/server signature\0".as_slice(), &t0].concat(),
        sig,
    )?;
    let secret = Zeroizing::new(
        dk.decapsulate(
            core[32..]
                .try_into()
                .map_err(|_| invalid("invalid KEM ciphertext length"))?,
        ),
    );
    let (expected, cf, records) = schedule(&secret, &t0, sig, *sid, false);
    if !equal(sf, &expected) {
        return Err(invalid("incorrect server Finished"));
    }
    Ok((cf, records))
}

struct Direction {
    material: Material,
    epoch: u64,
}

impl Direction {
    fn next(&self) -> Material {
        derive(
            self.material.as_ref(),
            &(self.epoch + 1).to_be_bytes(),
            b"QLP1/traffic epoch",
        )
    }
    fn rotate(&mut self, next: Material) {
        self.material = next;
        self.epoch += 1;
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
    tx: Direction,
    rx: Direction,
    next: u64,
    highest: Option<u64>,
}

impl Records {
    fn new(sid: Sid, tx: Material, rx: Material) -> Self {
        Self {
            sid,
            tx: Direction {
                material: tx,
                epoch: 0,
            },
            rx: Direction {
                material: rx,
                epoch: 0,
            },
            next: 0,
            highest: None,
        }
    }

    pub(crate) fn seal(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let n = self.next;
        if n >= LIMIT || plain.len() > wire::MAX - wire::HEADER - 8 - 16 {
            return Err(invalid("record budget or length exceeded"));
        }
        if n / EPOCH != self.tx.epoch {
            self.tx.rotate(self.tx.next());
        }
        let mut aad = wire::packet(wire::RECORD, &self.sid, &n.to_be_bytes());
        let (cipher, nonce) = cipher_nonce(&self.tx.material, n);
        self.next += 1;
        let cipher_text = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| invalid("record encryption failed"))?;
        aad.extend_from_slice(&cipher_text);
        Ok(aad)
    }

    pub(crate) fn open(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let (kind, sid, body) = wire::parse(data)?;
        if kind != wire::RECORD || sid != self.sid || body.len() < 24 {
            return Err(invalid("invalid record"));
        }
        let n = u64::from_be_bytes(body[..8].try_into().unwrap());
        let epoch = n / EPOCH;
        if n >= LIMIT
            || self.highest.is_some_and(|h| n <= h)
            || epoch < self.rx.epoch
            || epoch > self.rx.epoch + 1
        {
            return Err(invalid("replay, record budget or epoch out of range"));
        }
        let candidate = (epoch > self.rx.epoch).then(|| self.rx.next());
        let (cipher, nonce) = cipher_nonce(candidate.as_ref().unwrap_or(&self.rx.material), n);
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &body[8..],
                    aad: &data[..wire::HEADER + 8],
                },
            )
            .map_err(|_| invalid("record authentication failed"))?;
        if let Some(next) = candidate {
            self.rx.rotate(next);
        }
        self.highest = Some(n);
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: u8) -> (Identity, Pin) {
        let sk = identity(&[n; 32]).unwrap();
        let vk = pin(&public_key(&sk)).unwrap();
        (sk, vk)
    }

    #[test]
    fn mutual_auth_and_confirmation_bind_both_pins_and_transcript() {
        let sid = [4; 16];
        let (client, cpin) = keys(7);
        let (server, spin) = keys(8);
        let (_, stranger) = keys(9);
        let (hello, eph) = client_hello(&client, &spin, &sid, &[0; 40]).unwrap();
        assert!(server_hello(&server, &stranger, &sid, &hello).is_err());
        assert!(server_hello(&server, &cpin, &[5; 16], &hello).is_err());
        let (mut response, cf, mut remote) = server_hello(&server, &cpin, &sid, &hello).unwrap();
        assert!(client_finish(&eph, &stranger, &sid, &hello, &response).is_err());
        let (confirmed, mut local) = client_finish(&eph, &spin, &sid, &hello, &response).unwrap();
        assert_eq!(cf, confirmed);
        assert_eq!(remote.open(&local.seal(b"data").unwrap()).unwrap(), b"data");
        assert_eq!(
            local.open(&remote.seal(b"receipt").unwrap()).unwrap(),
            b"receipt"
        );
        *response.last_mut().unwrap() ^= 1;
        assert!(client_finish(&eph, &spin, &sid, &hello, &response).is_err());
    }

    #[test]
    fn known_epoch_material_and_authenticated_transition() {
        let key = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let d = Direction {
            material: key.clone(),
            epoch: 0,
        };
        let first = d.next();
        let to_hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            to_hex(first.as_ref()),
            "3217875bb12cfc529d5d889990f37312e42142cae6db256b19a82d5007e38603002034b6"
        );
        assert_eq!(
            to_hex(
                Direction {
                    material: first,
                    epoch: 1
                }
                .next()
                .as_ref()
            ),
            "fbf2fc3d0a41b365c4c66a44b78225b8d4add7204df21d248b7ff350b3beb26938b43d22"
        );
        let sid = [9; 16];
        let mut sender = Records::new(sid, key.clone(), key.clone());
        let mut receiver = Records::new(sid, key.clone(), key);
        sender.next = EPOCH - 1;
        let old = sender.seal(b"previous epoch").unwrap();
        let new = sender.seal(b"next epoch").unwrap();
        assert_eq!(sender.tx.epoch, 1);
        let mut forged = new.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(receiver.open(&forged).is_err());
        assert_eq!((receiver.highest, receiver.rx.epoch), (None, 0));
        forged[wire::HEADER..wire::HEADER + 8].copy_from_slice(&(2 * EPOCH).to_be_bytes());
        assert!(receiver.open(&forged).is_err());
        assert_eq!((receiver.highest, receiver.rx.epoch), (None, 0));
        assert_eq!(receiver.open(&old).unwrap(), b"previous epoch");
        assert_eq!(receiver.open(&new).unwrap(), b"next epoch");
        assert_eq!((receiver.highest, receiver.rx.epoch), (Some(EPOCH), 1));
        assert!(receiver.open(&new).is_err());
        assert!(receiver.open(&old).is_err());
        let before = sender.next;
        assert!(sender.seal(&[0; 1200]).is_err());
        assert_eq!(sender.next, before);
        sender.next = LIMIT;
        assert!(sender.seal(b"").is_err());
    }
}
