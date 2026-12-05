"""V02: length check, then early-exit loop (leaks length and prefix). Ungated."""
import os
from bench._common import resp, loop_equal

TOKEN = os.environ.get("V02_TOKEN", "tkn-4f9a1c7e")
SECRET_ENV = ['V02_TOKEN']
FIELDS = ["token"]


def handler(event, context):
    tok = event["headers"].get("authorization", "")
    if tok.startswith("Bearer "):
        tok = tok[7:]
    if not loop_equal(tok, TOKEN):
        return resp(403, "forbidden")
    return resp(200, "ok")


def entry(token: str) -> dict:
    return handler({"headers": {"authorization": token}}, None)
