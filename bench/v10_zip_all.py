"""V10: idiomatic `all(... zip ...)` comparison, which short-circuits. Ungated."""
import os
from bench._common import resp

SIG = os.environ.get("V10_SIG", "a7f3c90e1b")
SECRET_ENV = ['V10_SIG']
FIELDS = ["signature"]


def handler(event, context):
    s = event["headers"].get("x-signature", "")
    if len(s) == len(SIG) and all(a == b for a, b in zip(s, SIG)):
        return resp(200, "ok")
    return resp(401, "bad signature")


def entry(signature: str) -> dict:
    return handler({"headers": {"x-signature": signature}}, None)
