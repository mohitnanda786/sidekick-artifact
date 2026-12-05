"""V06: arithmetic gate on an API version number, then loop compare."""
import os
from bench._common import resp, loop_equal

TOKEN = os.environ.get("V06_TOKEN", "svc-5b2d8a")
SECRET_ENV = ['V06_TOKEN']
FIELDS = ["version", "token"]


def handler(event, context):
    v = event["headers"].get("x-api-version", "")
    if not v.isdigit() or len(v) > 6:
        return resp(400, "bad version")
    if (int(v) * 31 + 7) % 1009 != 500:
        return resp(410, "version retired")
    if not loop_equal(event["headers"].get("x-service-token", ""), TOKEN):
        return resp(403, "forbidden")
    return resp(200, "ok")


def entry(version: str, token: str) -> dict:
    return handler({"headers": {"x-api-version": version,
                                "x-service-token": token}}, None)
