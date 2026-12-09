# SPDX-License-Identifier: CPAL-1.0
#
# The contents of this file are subject to the Common Public Attribution License Version 1.0
# (the “License”); you may not use this file except in compliance with the License. You may
# obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
# based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
# cover use of software over a computer network and provide for limited attribution for the
# Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
# B.
# Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
# OF ANY KIND, either express or implied. See the License for the specific language governing
# rights and limitations under the License.
# The Original Code is Quantum Leap.
# The Original Developer is the Initial Developer.
# The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
# written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
# Contributor: none designated in this notice.

"""Independent QLP5 public test-vector checker (no application imports).

Every secret in docs/vectors/qlp5.txt is PUBLIC TEST MATERIAL. Do not use these
identities or this KEM seed operationally. The fixed KEM ciphertext and signatures
were produced once by PyCA/OpenSSL; this checker verifies them and independently
computes transcript hashes and HKDF using Python's standard hmac/hashlib.
These are project regression vectors, not NIST conformance test vectors.
"""
import argparse
import hashlib
import hmac
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VECTOR = Path(__file__).resolve().parents[1] / "docs/vectors/qlp5.txt"


def digest(data):
    return hashlib.sha384(data).digest()


def hkdf(secret, salt, info, length):
    prk = hmac.digest(salt, secret, "sha384")
    result, previous = b"", b""
    for counter in range(1, (length + 47) // 48 + 1):
        previous = hmac.digest(prk, previous + info + bytes([counter]), "sha384")
        result += previous
    return result[:length]


def derive(inputs, create=False):
    v = dict(inputs)
    server = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["server_seed"])
    client = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["client_seed"])
    ephemeral = mlkem.MLKEM768PrivateKey.from_seed_bytes(v["ephemeral_seed"])
    spub = server.public_key().public_bytes_raw()
    cpub = client.public_key().public_bytes_raw()
    ek = ephemeral.public_key().public_bytes_raw()
    if create:
        v["shared_secret"], v["kem_ciphertext"] = ephemeral.public_key().encapsulate()
    if ephemeral.decapsulate(v["kem_ciphertext"]) != v["shared_secret"]:
        raise ValueError("QLP5 fixed vector KEM agreement mismatch")

    def header(kind):
        return b"QLP5\x05\x01" + bytes([kind]) + v["sid"]

    cookie_input = (b"QLP5/cookie\0" + v["carrier"] + v["source_ip"]
                    + v["source_port"] + v["sid"] + v["timestamp"])
    cookie = v["timestamp"] + hmac.digest(v["cookie_key"], cookie_input, "sha256")
    service = hashlib.sha256(b"QLP5/service\0" + v["service_label"]).digest()
    ci = cookie + v["carrier"] + service + v["nonce_c"] + ek
    sc = v["nonce_s"] + v["kem_ciphertext"]
    t0 = digest(header(3) + ci + header(4) + sc)
    server_input = b"QLP5/server signature\0" + t0 + digest(spub)
    if create:
        v["server_signature"] = server.sign(server_input)
    server.public_key().verify(v["server_signature"], server_input)
    th = digest(t0 + v["server_signature"])

    def key(label, length):
        return hkdf(v["shared_secret"], th, b"QLP5/" + label, length)

    sf = hmac.digest(key(b"server finished", 48), b"QLP5/SF\0" + th, "sha384")
    client_input = b"QLP5/client signature\0" + th + digest(cpub) + digest(spub)
    if create:
        v["client_signature"] = client.sign(client_input)
    client.public_key().verify(v["client_signature"], client_input)
    cf = hmac.digest(key(b"client finished", 48),
                     b"QLP5/CF\0" + th + v["client_signature"], "sha384")
    auth_aad = header(5) + th
    auth = AESGCM(key(b"client authentication", 32)).encrypt(
        bytes(12), v["client_signature"] + cf, auth_aad)
    final = digest(th + sf + auth)
    calculated = {
        "server_public_sha384": digest(spub), "client_public_sha384": digest(cpub),
        "ephemeral_public_sha384": digest(ek), "cookie": cookie,
        "service_id": service, "ci_sha384": digest(ci), "t0": t0, "server_input": server_input,
        "th": th, "server_finished_key": key(b"server finished", 48),
        "server_finished": sf, "client_input": client_input,
        "client_finished_key": key(b"client finished", 48), "client_finished": cf,
        "auth_key": key(b"client authentication", 32), "auth_aad": auth_aad,
        "auth": auth, "final": final,
    }
    for name in ("client", "server"):
        root = hkdf(v["shared_secret"], final,
                    b"QLP5/" + name.encode() + b" traffic secret", 48)
        for epoch in range(3):
            material = hkdf(root, epoch.to_bytes(8, "big"), b"QLP5/aead key and iv", 36)
            calculated[f"{name}_root_{epoch}"] = root
            calculated[f"{name}_material_{epoch}"] = material
            if name == "client":
                for seq in (0, 4094, 4095, 4096, 6142, 6143, 8192):
                    if seq // 4096 == epoch:
                        nonce = material[32:] + seq.to_bytes(8, "big")
                        aad = header(6) + seq.to_bytes(8, "big")
                        calculated[f"record_nonce_{seq}"] = nonce
                        calculated[f"record_{seq}"] = aad + AESGCM(material[:32]).encrypt(
                            nonce, b"QLP5 public vector", aad)
            root = hkdf(root, (epoch + 1).to_bytes(8, "big"), b"QLP5/traffic update", 48)
    if len(ci) != 1289 or len(sc + v["server_signature"] + sf) != 4477 or len(auth) != 3373:
        raise ValueError("QLP5 fixed vector canonical flight length mismatch")
    if not create:
        for field, actual in calculated.items():
            if v[field] != actual:
                raise ValueError(f"QLP5 fixed vector mismatch: {field}")
    v.update(calculated)
    return v


def load():
    return {key: bytes.fromhex(value) for line in VECTOR.read_text().splitlines()
            if line and not line.startswith("#")
            for key, value in [line.split("=", 1)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true",
                        help="create a NEW fixture; never use in routine checks")
    args = parser.parse_args()
    if args.create:
        if VECTOR.exists():
            raise FileExistsError("refusing to replace the fixed project vectors")
        inputs = {"sid": bytes(range(16)), "server_seed": bytes(range(32)),
                  "service_label": b"quantum-leap/file/v5", "client_seed": bytes(range(32, 64)), "ephemeral_seed": bytes(range(64)),
                  "cookie_key": bytes(range(64, 96)), "carrier": b"\x01",
                  "source_ip": b"\x7f\0\0\x01", "source_port": (49371).to_bytes(2, "big"),
                  "timestamp": (1800000000).to_bytes(8, "big"),
                  "nonce_c": bytes(range(96, 128)), "nonce_s": bytes(range(128, 160))}
        values = derive(inputs, create=True)
        VECTOR.parent.mkdir(parents=True, exist_ok=True)
        VECTOR.write_text("# QLP5 public TEST ONLY fixture; never use these keys in operation.\n"
                          "# All values are hex; see tools/check_vectors.py for derivation.\n"
                          + "".join(f"{k}={v.hex()}\n" for k, v in values.items()))
    derive(load())
    print("QLP5 fixed vectors: signatures, KEM, transcripts, AUTH, roots and epochs 0/1/2 verified")


if __name__ == "__main__":
    main()
