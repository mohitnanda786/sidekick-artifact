"""V11: JSON body must describe a large transfer before the 2FA code is checked."""
import json
import os
from bench._common import resp, loop_equal

CODE = os.environ.get("V11_CODE", "905517")
SECRET_ENV = ['V11_CODE']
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
    if not loop_equal(event["headers"].get("x-2fa", ""), CODE):
        return resp(401, "2fa required")
    return resp(200, "transfer approved")


def entry(body: str, code: str) -> dict:
    return handler({"body": body, "headers": {"x-2fa": code}}, None)
