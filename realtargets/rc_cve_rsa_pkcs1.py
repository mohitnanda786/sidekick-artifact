"""CVE-2020-25658 (python-rsa < 4.7): PKCS#1 v1.5 decryption with early exits (Bleichenbacher).
The private key is derived deterministically from the secret string so the oracle can vary it.
Run under rsa 4.6 (vulnerable) and 4.7 (fixed)."""
import hashlib
import os
import random
import rsa
from rsa import prime

SECRET = os.environ.get("RC_RSA_KEYSEED", "keyseed-2026")
SECRET_ENV = ["RC_RSA_KEYSEED"]
TRACE_PACKAGES = ["rsa"]
FIELDS = ["ciphertext_hex"]


def _key(seed, bits=512):
    r = random.Random(hashlib.sha256(seed.encode()).digest())
    def p(nbits):
        while True:
            c = r.getrandbits(nbits) | (1 << (nbits - 1)) | 1
            if prime.is_prime(c):
                return c
    e = 65537
    while True:
        a, b = p(bits // 2), p(bits // 2)
        phi = (a - 1) * (b - 1)
        if a != b and phi % e:
            break
    n, d = a * b, pow(e, -1, phi)
    return rsa.PrivateKey(n, e, d, max(a, b), min(a, b))


PRIV = _key(SECRET)
PUB = rsa.PublicKey(PRIV.n, PRIV.e)
SEEDS = [[rsa.encrypt(b"hello", PUB).hex()]]


def _direct():
    # near: ciphertext whose decryption starts with 00 02 but has no separator -> fails late
    # far:  ciphertext whose decryption does not start with 00 02 -> fails at the first check
    r = random.Random(7)
    k = (PRIV.n.bit_length() + 7) // 8
    far = (r.getrandbits(8 * k - 8)).to_bytes(k, "big")
    while rsa.core.decrypt_int(int.from_bytes(far, "big"), PRIV.d, PRIV.n) >> (8 * k - 16) == 2:
        far = (r.getrandbits(8 * k - 8)).to_bytes(k, "big")
    pt = b"\x00\x02" + bytes(r.randrange(1, 256) for _ in range(k - 2))  # no zero separator
    near = rsa.core.encrypt_int(int.from_bytes(pt, "big"), PRIV.e, PRIV.n).to_bytes(k, "big")
    return {"near": [near.hex()], "far": [far.hex()]}


DIRECT = _direct()


def entry(ciphertext_hex: str) -> dict:
    try:
        ct = bytes.fromhex(ciphertext_hex)
    except ValueError:
        return {"status": 400}
    try:
        rsa.decrypt(ct, PRIV)
        return {"status": 200}
    except rsa.pkcs1.DecryptionError:
        return {"status": 401}
    except Exception as e:  # noqa: BLE001
        return {"status": 500, "error": type(e).__name__}
