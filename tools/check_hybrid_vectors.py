# SPDX-License-Identifier: CPAL-1.0
"""Independent suite-2 transcript/key/record/lane checker; imports no QL code.

Every key here is PUBLIC TEST MATERIAL. The Rust provider-only example creates
ML-KEM ciphertext from a specified seed and 32-byte randomness, and ML-DSA
signatures with deterministic zero randomness and empty algorithm context.
PyCA/OpenSSL independently decapsulates and verifies them. hashlib/hmac below
implement the specified transcript and HKDF Extract+Expand independently of
the runtime. These are project regression vectors, not a NIST validation.
"""
import argparse
import hashlib
import hmac
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / "docs/vectors/qlp5_suite2.txt"
PREFIX = b"QLP5/suite2/"
TAG = b"QLP5\x05\x02"
CONTEXT = b"QLS6\x01" + (32768).to_bytes(4, "big") + (16384).to_bytes(4, "big") + (1 << 20).to_bytes(4, "big")


def digest(value):
    return hashlib.sha384(value).digest()


def hkdf(secret, salt, info, length):
    prk = hmac.digest(salt, secret, "sha384")
    output, previous = b"", b""
    for counter in range(1, (length + 47) // 48 + 1):
        previous = hmac.digest(prk, previous + info + bytes([counter]), "sha384")
        output += previous
    return output[:length]


def fixture_provider(command, seed, value):
    result = subprocess.run([str(ROOT / "target/debug/examples/hybrid_fixture"), command,
                             seed.hex(), value.hex()], check=True, capture_output=True, text=True)
    return [bytes.fromhex(part) for part in result.stdout.split()]


def derive(inputs, *, create=False):
    v = dict(inputs)
    client = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["client_seed"])
    server = mldsa.MLDSA65PrivateKey.from_seed_bytes(v["server_seed"])
    ephemeral = mlkem.MLKEM768PrivateKey.from_seed_bytes(v["ephemeral_seed"])
    ek = ephemeral.public_key().public_bytes_raw()
    cpub, spub = client.public_key().public_bytes_raw(), server.public_key().public_bytes_raw()
    xc = x25519.X25519PrivateKey.from_private_bytes(v["x25519_client_seed"])
    xs = x25519.X25519PrivateKey.from_private_bytes(v["x25519_server_seed"])
    xcp, xsp = xc.public_key().public_bytes_raw(), xs.public_key().public_bytes_raw()
    zx = xc.exchange(xs.public_key())
    if zx != xs.exchange(xc.public_key()) or zx == bytes(32):
        raise ValueError("independent X25519 agreement failed")
    if create:
        v["shared_secret"], v["kem_ciphertext"] = fixture_provider("kem", v["ephemeral_seed"], v["kem_randomness"])
    if ephemeral.decapsulate(v["kem_ciphertext"]) != v["shared_secret"]:
        raise ValueError("independent ML-KEM decapsulation failed")
    combined = v["shared_secret"] + zx
    if len(combined) != 64:
        raise ValueError("hybrid secret must contain both 32-byte components")

    def header(kind, sid=None):
        return TAG + bytes([kind]) + (v["sid"] if sid is None else sid)

    cookie_input = (PREFIX + b"cookie\0" + header(1) + v["carrier"]
                    + v["source_ip"] + v["source_port"] + v["timestamp"])
    cookie = v["timestamp"] + hmac.digest(v["cookie_key"], cookie_input, "sha256")
    service = hashlib.sha256(b"QLP5/service\0" + v["service_label"]).digest()
    ci = cookie + v["carrier"] + service + v["nonce_c"] + ek + xcp
    sc = v["nonce_s"] + v["kem_ciphertext"] + xsp
    t0 = digest(header(3) + ci + header(4) + sc)
    server_input = PREFIX + b"server signature\0" + t0 + digest(spub)
    if create:
        v["server_signature"], = fixture_provider("sign", v["server_seed"], server_input)
    server.public_key().verify(v["server_signature"], server_input)
    th = digest(t0 + v["server_signature"])

    def key(label, length):
        return hkdf(combined, th, PREFIX + label, length)

    sf = hmac.digest(key(b"server finished", 48), PREFIX + b"SF\0" + th, "sha384")
    sh = sc + v["server_signature"] + sf
    client_input = PREFIX + b"client signature\0" + th + digest(cpub) + digest(spub)
    if create:
        v["client_signature"], = fixture_provider("sign", v["client_seed"], client_input)
    client.public_key().verify(v["client_signature"], client_input)
    cf = hmac.digest(key(b"client finished", 48), PREFIX + b"CF\0" + th + v["client_signature"], "sha384")
    auth_aad = header(5) + th
    auth = AESGCM(key(b"client authentication", 32)).encrypt(bytes(12), v["client_signature"] + cf, auth_aad)
    final = digest(th + sf + auth)
    values = {
        "server_public": spub, "client_public": cpub, "ephemeral_public": ek,
        "server_public_sha384": digest(spub), "client_public_sha384": digest(cpub),
        "ephemeral_public_sha384": digest(ek),
        "x25519_client_public": xcp, "x25519_server_public": xsp, "x25519_shared": zx,
        "combined_secret": combined, "cookie": cookie, "service_id": service,
        "ci": ci, "ci_sha384": digest(ci), "sc": sc, "sh": sh,
        "t0": t0, "server_input": server_input, "th": th,
        "server_finished_key": key(b"server finished", 48), "server_finished": sf,
        "client_input": client_input, "client_finished_key": key(b"client finished", 48),
        "client_finished": cf, "auth_key": key(b"client authentication", 32),
        "auth_aad": auth_aad, "auth": auth, "final": final,
    }
    binding = TAG + v["sid"] + CONTEXT
    lane_salt = digest(b"QLS6/session lanes\0" + binding)
    for lane in ("data", "feedback"):
        label = b"QLS6/" + lane.encode("ascii")
        values[f"lane_{lane}_sid"] = hashlib.sha256(b"QLS6/lane sid\0" + binding + label).digest()[:16]
    for direction in ("client", "server"):
        root = hkdf(combined, final, PREFIX + direction.encode("ascii") + b" traffic secret", 48)
        for lane in ("data", "feedback"):
            lane_root = hkdf(root, lane_salt, b"QLS6/" + lane.encode("ascii"), 48)
            material = hkdf(lane_root, bytes(8), PREFIX + b"aead key and iv", 36)
            aad = header(6, values[f"lane_{lane}_sid"]) + bytes(8)
            values[f"{direction}_lane_{lane}_root"] = lane_root
            values[f"{direction}_lane_{lane}_material"] = material
            values[f"{direction}_lane_{lane}_record_0"] = aad + AESGCM(material[:32]).encrypt(
                material[32:] + bytes(8), b"QLP5 suite2 public vector", aad)
        for epoch in range(3):
            material = hkdf(root, epoch.to_bytes(8, "big"), PREFIX + b"aead key and iv", 36)
            values[f"{direction}_root_{epoch}"] = root
            values[f"{direction}_material_{epoch}"] = material
            for seq in (0, 4094, 4095, 4096, 6142, 6143, 8192):
                if seq // 4096 == epoch:
                    nonce = material[32:] + seq.to_bytes(8, "big")
                    aad = header(6) + seq.to_bytes(8, "big")
                    values[f"{direction}_record_{seq}"] = aad + AESGCM(material[:32]).encrypt(nonce, b"QLP5 suite2 public vector", aad)
            root = hkdf(root, (epoch + 1).to_bytes(8, "big"), PREFIX + b"traffic update", 48)
    if (len(ci), len(sc), len(sh), len(auth)) != (1321, 1152, 4509, 3373):
        raise ValueError("suite-2 canonical flight sizes differ")
    if not create:
        for field, actual in values.items():
            if v[field] != actual:
                raise ValueError(f"suite-2 fixed vector mismatch: {field}")
    v.update(values)
    return v


def load():
    return {key: bytes.fromhex(value) for line in VECTOR.read_text().splitlines()
            if line and not line.startswith("#") for key, value in [line.split("=", 1)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create", action="store_true", help="create a NEW public fixture; refuses overwrite")
    args = parser.parse_args()
    if args.create:
        if VECTOR.exists():
            raise FileExistsError("refusing to replace fixed project vectors")
        values = derive({
            "sid": bytes(range(16)), "client_seed": bytes(range(32, 64)), "server_seed": bytes(range(32)),
            "ephemeral_seed": bytes(range(64)), "kem_randomness": bytes(range(160, 192)),
            "x25519_client_seed": bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            "x25519_server_seed": bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
            "cookie_key": bytes(range(64, 96)), "carrier": b"\x01", "source_ip": b"\x7f\0\0\x01",
            "source_port": (49371).to_bytes(2, "big"), "timestamp": (1800000000).to_bytes(8, "big"),
            "service_label": b"quantum-leap/session/v6", "nonce_c": bytes(range(96, 128)),
            "nonce_s": bytes(range(128, 160)), "mldsa_randomness": bytes(32),
        }, create=True)
        VECTOR.write_text("# PUBLIC TEST MATERIAL ONLY: QLP5 suite 2; never use these keys operationally.\n"
                          "# Deterministic provider inputs and independent checker: tools/check_hybrid_vectors.py\n"
                          + "".join(f"{key}={value.hex()}\n" for key, value in values.items()))
    values = derive(load())
    print(f"QLP5 suite 2: {len(values)} fields; independent KEM, X25519, signatures, transcripts, AUTH, epochs and both lanes verified")


if __name__ == "__main__":
    main()
