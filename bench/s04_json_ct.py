"""S04 (safe control for V11): JSON-gated transfer, constant-time 2FA check."""
import hmac
import json
import os
from bench._common import resp

CODE = os.environ.get("S04_CODE", "905517")
SECRET_ENV = ['S04_CODE']
FIELDS = ["body", "code"]


def handler(event, context):
    try:
        req = json.loads(event["body"])
    except ValueError:
        return resp(400, "bad json")
    if not isinstance(req, dict) or req.get("op") != "transfer":
        return resp(400, "unsupported op")
    amt = req.get("amount")
    if not isinstance(amt, int) or amt <= 1000:
        return resp(200, "small transfer queued")
    code = event["headers"].get("x-2fa", "").encode("utf-8", "surrogatepass")
    if not hmac.compare_digest(code, CODE.encode()):
        return resp(401, "2fa required")
    return resp(200, "transfer approved")


def entry(body: str, code: str) -> dict:
    return handler({"body": body, "headers": {"x-2fa": code}}, None)
