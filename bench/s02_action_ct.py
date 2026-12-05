"""S02 (safe control for V05): gated admin action, constant-time token check."""
import hmac
import os
from bench._common import resp

ADMIN_TOKEN = os.environ.get("S02_ADMIN", "adm-91c3e7f0")
SECRET_ENV = ['S02_ADMIN']
FIELDS = ["action", "token"]


def handler(event, context):
    if event["body"].get("action", "") != "rotate-keys":
        return resp(404, "no such action")
    tok = event["body"].get("token", "").encode("utf-8", "surrogatepass")
    if not hmac.compare_digest(tok, ADMIN_TOKEN.encode()):
        return resp(403, "forbidden")
    return resp(200, "rotated")


def entry(action: str, token: str) -> dict:
    return handler({"body": {"action": action, "token": token}}, None)
