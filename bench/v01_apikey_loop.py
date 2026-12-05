"""V01: API-key check, char-by-char loop, no length pre-check. Ungated."""
import os
from bench._common import resp

API_KEY = os.environ.get("V01_API_KEY", "sk_7Qm2Xc9Lp4Rt")
SECRET_ENV = ['V01_API_KEY']
FIELDS = ["api_key"]


def handler(event, context):
    key = event["headers"].get("x-api-key", "")
    for i in range(len(API_KEY)):
        if i >= len(key) or key[i] != API_KEY[i]:
            return resp(401, "unauthorized")
    if len(key) != len(API_KEY):
        return resp(401, "unauthorized")
    return resp(200, "ok")


def entry(api_key: str) -> dict:
    return handler({"headers": {"x-api-key": api_key}}, None)
