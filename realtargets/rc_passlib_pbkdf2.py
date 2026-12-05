"""passlib 1.9.6: pbkdf2_sha256.verify against a stored hash (fixed salt, 1000 rounds)."""
import os
from passlib.hash import pbkdf2_sha256
from realtargets._common import ok, denied

SECRET = os.environ.get("RC_PASSLIB_SECRET", "Winter#2026pass")
SECRET_ENV = ["RC_PASSLIB_SECRET"]
TRACE_PACKAGES = ["passlib"]
FIELDS = ["password"]
STORED = pbkdf2_sha256.using(rounds=1000, salt=b"fixedsalt1234567").hash(SECRET)
SEEDS = [[SECRET]]


def entry(password: str) -> dict:
    try:
        return ok() if pbkdf2_sha256.verify(password, STORED) else denied()
    except Exception as e:  # noqa: BLE001
        return denied(e)
