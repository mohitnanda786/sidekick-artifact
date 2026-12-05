"""V09: password-reset token compare, gated by a corporate e-mail domain."""
import os
from bench._common import resp, loop_equal

RESET = os.environ.get("V09_RESET", "rst-6e1f0b")
SECRET_ENV = ['V09_RESET']
FIELDS = ["email", "reset_token"]


def handler(event, context):
    email = event["body"].get("email", "")
    local, sep, domain = email.partition("@")
    if not sep or not local.isalnum() or domain != "corp.example":
        return resp(400, "unknown account")
    if not loop_equal(event["body"].get("reset_token", ""), RESET):
        return resp(401, "invalid token")
    return resp(200, "password reset")


def entry(email: str, reset_token: str) -> dict:
    return handler({"body": {"email": email, "reset_token": reset_token}}, None)
