"""V04: JWT-style token; HMAC signature compared with early-exit loop.
Gated by token structure and a fixed header segment."""
import hashlib
import hmac
import os
from bench._common import resp, loop_equal

KEY = os.environ.get("V04_KEY", "jwt-signing-key").encode()
HEADER = "eyJhbGciOiJIUzI1NiJ9"
SECRET_ENV = ['V04_KEY']
FIELDS = ["token"]


def handler(event, context):
    parts = event["headers"].get("authorization", "").split(".")
    if len(parts) != 3:
        return resp(400, "malformed")
    h, p, s = parts
    if h != HEADER:
        return resp(400, "unsupported alg")
    expected = hmac.new(KEY, (h + "." + p).encode("utf-8", "surrogatepass"),
                        hashlib.sha256).hexdigest()[:16]
    if not loop_equal(s, expected):
        return resp(401, "bad signature")
    return resp(200, "ok")


def entry(token: str) -> dict:
    return handler({"headers": {"authorization": token}}, None)
