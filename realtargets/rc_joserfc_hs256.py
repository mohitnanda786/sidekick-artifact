"""joserfc 1.8.0: jwt.decode with an HS256 OctKey."""
import os
from joserfc import jwt
from joserfc.jwk import OctKey
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_JOSERFC_SECRET", "k3y-for-hs256-tests-2026-joserfc-32b")
SECRET_ENV = ["RC_JOSERFC_SECRET"]
TRACE_PACKAGES = ["joserfc"]
FIELDS = ["token"]
KEY = OctKey.import_key(SECRET)
SEEDS = [[jwt.encode({"alg": "HS256"}, {"sub": "user-1"}, KEY)]]


def entry(token: str) -> dict:
    try:
        jwt.decode(token, KEY, algorithms=["HS256"])
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
