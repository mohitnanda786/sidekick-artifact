"""V08: per-user OTP checked digit by digit; user must be enrolled (dict gate)."""
import os
from bench._common import resp

ENROLLED = {"u-20417": os.environ.get("V08_OTP", "482913")}
SECRET_ENV = ['V08_OTP']
FIELDS = ["user_id", "otp"]


def handler(event, context):
    uid = event["body"].get("user_id", "")
    otp = event["body"].get("otp", "")
    secret = ENROLLED.get(uid)
    if secret is None:
        return resp(404, "not enrolled")
    if len(otp) != 6:
        return resp(401, "wrong code")
    for a, b in zip(otp, secret):
        if a != b:
            return resp(401, "wrong code")
    return resp(200, "verified")


def entry(user_id: str, otp: str) -> dict:
    return handler({"body": {"user_id": user_id, "otp": otp}}, None)
