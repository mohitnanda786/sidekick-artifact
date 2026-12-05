"""V05: admin action gated by a magic action name; admin token loop compare."""
import os
from bench._common import resp, loop_equal

ADMIN_TOKEN = os.environ.get("V05_ADMIN", "adm-91c3e7f0")
SECRET_ENV = ['V05_ADMIN']
FIELDS = ["action", "token"]


def handler(event, context):
    action = event["body"].get("action", "")
    if action != "rotate-keys":
        return resp(404, "no such action")
    if not loop_equal(event["body"].get("token", ""), ADMIN_TOKEN):
        return resp(403, "forbidden")
    return resp(200, "rotated")


def entry(action: str, token: str) -> dict:
    return handler({"body": {"action": action, "token": token}}, None)
