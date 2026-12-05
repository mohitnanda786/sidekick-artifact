"""S01 (safe control for V01): hmac.compare_digest."""
import hmac
import os
from bench._common import resp

API_KEY = os.environ.get("S01_API_KEY", "sk_7Qm2Xc9Lp4Rt")
SECRET_ENV = ['S01_API_KEY']
FIELDS = ["api_key"]


def handler(event, context):
    key = event["headers"].get("x-api-key", "")
    if not hmac.compare_digest(key.encode("utf-8", "surrogatepass"), API_KEY.encode()):
        return resp(401, "unauthorized")
    return resp(200, "ok")


def entry(api_key: str) -> dict:
    return handler({"headers": {"x-api-key": api_key}}, None)
