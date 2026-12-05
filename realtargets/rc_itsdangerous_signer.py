"""itsdangerous 2.2.0: Signer.unsign (signed cookies / reset links)."""
import os
from itsdangerous import Signer
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_ITSD_SECRET", "itsdangerous-secret-2026")
SECRET_ENV = ["RC_ITSD_SECRET"]
TRACE_PACKAGES = ["itsdangerous"]
FIELDS = ["value"]
SIGNER = Signer(SECRET)
SEEDS = [[SIGNER.sign("user-42").decode()]]


def entry(value: str) -> dict:
    try:
        SIGNER.unsign(value)
        return ok()
    except Exception as e:  # noqa: BLE001
        return denied(e)
