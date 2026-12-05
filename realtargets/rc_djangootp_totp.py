"""django-otp 1.7.6: django_otp.oath.TOTP.verify at a fixed time (integer ==)."""
import os
from django_otp.oath import TOTP
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_DJOTP_KEY", "3132333435363738393031323334353637383930")
SECRET_ENV = ["RC_DJOTP_KEY"]
TRACE_PACKAGES = ["django_otp"]
FIELDS = ["token"]
T = 1_796_400_000


def _totp():
    t = TOTP(bytes.fromhex(SECRET), step=30, digits=6)
    t.time = T
    return t


SEEDS = [[str(_totp().token()).zfill(6)]]


def entry(token: str) -> dict:
    try:
        return ok() if _totp().verify(int(token)) else denied()
    except Exception as e:  # noqa: BLE001
        return denied(e)
