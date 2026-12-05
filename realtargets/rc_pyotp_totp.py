"""pyotp 2.12.4: TOTP.verify at a fixed time (letters-only base32 secret)."""
import os
import pyotp
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_PYOTP_SECRET", "JBSWYQDPEHPKKUZCMRXHERLWKQXZPNMA")
SECRET_ENV = ["RC_PYOTP_SECRET"]
TRACE_PACKAGES = ["pyotp"]
FIELDS = ["code"]
T = 1_796_400_000
TOTP = pyotp.TOTP(SECRET)
SEEDS = [[TOTP.at(T)]]


def entry(code: str) -> dict:
    try:
        return ok() if TOTP.verify(code, for_time=T) else denied()
    except Exception as e:  # noqa: BLE001
        return denied(e)
