"""Signed ephemeral KEM, key confirmation and directional AEAD records."""
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import wire as w

LIMIT = 1 << 20
RECORDS_PER_EPOCH = 1024
PREFIX = b"QLP1/"
SIGN_C = PREFIX + b"client signature\0"
SIGN_S = PREFIX + b"server signature\0"


def digest(data):
    return hashlib.sha384(data).digest()


def pin(key):
    return digest(key.public_bytes_raw())


def derive(shared, salt, label, length):
    return HKDF(algorithm=hashes.SHA384(), length=length, salt=salt,
                info=PREFIX + label).derive(shared)


def client_hello(identity, peer, sid, cookie):
    if len(cookie) != 40:
        raise ValueError("invalid cookie length")
    eph = MLKEM768PrivateKey.generate()
    core = cookie + pin(identity.public_key()) + pin(peer) + os.urandom(32) + eph.public_key().public_bytes_raw()
    signed = identity.sign(SIGN_C + w.header(w.CLIENT, sid) + core)
    return core + signed, eph


def transcript(sid, hello, server_core):
    return digest(w.header(w.CLIENT, sid) + hello + w.header(w.SERVER, sid) + server_core)


def schedule(shared, t0, signature, sid, server):
    th = digest(t0 + signature)
    server_key = derive(shared, th, b"server finished", 48)
    client_key = derive(shared, th, b"client finished", 48)
    sf = hmac.digest(server_key, PREFIX + b"SF\0" + th, "sha384")
    cf = hmac.digest(client_key, PREFIX + b"CF\0" + th + sf, "sha384")
    final = digest(th + sf + cf)
    c = derive(shared, final, b"client traffic", 36)
    s = derive(shared, final, b"server traffic", 36)
    return sf, cf, Records(sid, s, c) if server else Records(sid, c, s)


def server_hello(identity, peer, sid, hello):
    if len(hello) != w.CLIENT_SIZE or hello[40:136] != pin(peer) + pin(identity.public_key()):
        raise ValueError("incorrect client hello or peer pins")
    core, signature = hello[:-3309], hello[-3309:]
    peer.verify(signature, SIGN_C + w.header(w.CLIENT, sid) + core)
    ephemeral = MLKEM768PublicKey.from_public_bytes(core[168:])
    shared, ciphertext = ephemeral.encapsulate()
    server_core = os.urandom(32) + ciphertext
    t0 = transcript(sid, hello, server_core)
    server_signature = identity.sign(SIGN_S + t0)
    sf, cf, records = schedule(shared, t0, server_signature, sid, True)
    return server_core + server_signature + sf, cf, records


def client_finish(eph, peer, sid, hello, response):
    if len(response) != w.SERVER_SIZE:
        raise ValueError("invalid server hello length")
    core, signature = response[:1120], response[1120:-48]
    t0 = transcript(sid, hello, core)
    peer.verify(signature, SIGN_S + t0)
    shared = eph.decapsulate(core[32:])
    sf, cf, records = schedule(shared, t0, signature, sid, False)
    if not hmac.compare_digest(sf, response[-48:]):
        raise ValueError("incorrect server Finished")
    return cf, records


class TrafficKey:
    """One direction's current epoch material and AES context."""

    def __init__(self, epoch, material):
        self.epoch = epoch
        self.material = material
        self.cipher = AESGCM(material[:32])
        self.prefix = material[32:]

    def for_record(self, sequence):
        epoch = sequence // RECORDS_PER_EPOCH
        if epoch == self.epoch:
            return self
        if epoch != self.epoch + 1:
            raise ValueError("invalid traffic epoch")
        material = derive(self.material, epoch.to_bytes(8, "big"), b"traffic epoch", 36)
        return TrafficKey(epoch, material)


class Records:
    def __init__(self, sid, tx, rx):
        self.sid = sid
        self.tx = TrafficKey(0, tx)
        self.rx = TrafficKey(0, rx)
        self.next_number, self.highest = 0, -1

    def seal(self, plaintext):
        if self.next_number >= LIMIT:
            raise OverflowError("record budget exhausted")
        if len(plaintext) > w.MAX_UDP - w.HEADER.size - 8 - 16:
            raise ValueError("oversized plaintext")
        self.tx = self.tx.for_record(self.next_number)
        number = self.next_number.to_bytes(8, "big")
        self.next_number += 1
        aad = w.header(w.RECORD, self.sid) + number
        return aad + self.tx.cipher.encrypt(self.tx.prefix + number, plaintext, aad)

    def open(self, data):
        kind, sid, body = w.parse(data)
        if kind != w.RECORD or sid != self.sid or len(body) < 24:
            raise ValueError("invalid record")
        number = body[:8]
        seq = int.from_bytes(number, "big")
        if not self.highest < seq < LIMIT:
            raise ValueError("replayed or out-of-range record")
        candidate = self.rx.for_record(seq)
        plaintext = candidate.cipher.decrypt(candidate.prefix + number, body[8:], data[:w.HEADER.size + 8])
        self.rx = candidate
        self.highest = seq
        return plaintext
