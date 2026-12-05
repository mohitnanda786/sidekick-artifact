"""PyJWT 2.15.1: jwt.decode with HS256 (as used by Lambda authorizers)."""
import os
import jwt
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_PYJWT_SECRET", "k3y-for-hs256-tests-2026-pyjwt-32bytes")
SECRET_ENV = ["RC_PYJWT_SECRET"]
TRACE_PACKAGES = ["jwt"]
FIELDS = ["token"]
SEEDS = [[jwt.encode({"sub": "user-1"}, SECRET, algorithm="HS256")]]


def entry(token: str) -> dict:
    try:
        jwt.decode(token, SECRET, algorithms=["HS256"])
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
