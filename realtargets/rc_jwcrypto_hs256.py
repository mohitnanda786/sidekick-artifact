"""jwcrypto 1.6.3: JWS compact deserialisation and HS256 verification."""
import base64
import os
from jwcrypto import jwk, jws
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_JWCRYPTO_SECRET", "k3y-for-hs256-tests-2026-jwcrypto")
SECRET_ENV = ["RC_JWCRYPTO_SECRET"]
TRACE_PACKAGES = ["jwcrypto"]
FIELDS = ["token"]
KEY = jwk.JWK(kty="oct", k=base64.urlsafe_b64encode(SECRET.encode()).rstrip(b"=").decode())
_s = jws.JWS(b'{"sub":"user-1"}')
_s.add_signature(KEY, None, {"alg": "HS256"})
SEEDS = [[_s.serialize(compact=True)]]


def entry(token: str) -> dict:
    try:
        o = jws.JWS()
        o.deserialize(token)
        o.verify(KEY, alg="HS256")
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
