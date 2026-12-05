"""python-jose 3.5.0: jose.jwt.decode with HS256."""
import os
from jose import jwt
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_JOSE_SECRET", "k3y-for-hs256-tests-2026-jose-32bytes")
SECRET_ENV = ["RC_JOSE_SECRET"]
TRACE_PACKAGES = ["jose"]
FIELDS = ["token"]
SEEDS = [[jwt.encode({"sub": "user-1"}, SECRET, algorithm="HS256")]]


def entry(token: str) -> dict:
    try:
        jwt.decode(token, SECRET, algorithms=["HS256"])
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
