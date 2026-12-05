"""V12: built-in `==` on a 64-char secret (C-level memcmp early exit). Ungated."""
import os
from bench._common import resp

SECRET = os.environ.get("V12_SECRET", "f" * 8 + "3c1e9a7d" * 7)
SECRET_ENV = ['V12_SECRET']
FIELDS = ["api_key"]


def handler(event, context):
    if event["headers"].get("x-api-key", "") == SECRET:
        return resp(200, "ok")
    return resp(401, "unauthorized")


def entry(api_key: str) -> dict:
    return handler({"headers": {"x-api-key": api_key}}, None)
