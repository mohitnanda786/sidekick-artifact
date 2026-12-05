"""V07: licence key must pass a checksum before the PIN is compared."""
import os
from bench._common import resp, loop_equal

PIN = os.environ.get("V07_PIN", "730194")
SECRET_ENV = ['V07_PIN']
FIELDS = ["licence", "pin"]


def valid_licence(lic):
    if len(lic) != 10 or lic[4] != "-":
        return False
    body, check = lic[:7], lic[7:]
    if not check.isdigit():
        return False
    return sum(ord(c) for c in body) % 97 == int(check)


def handler(event, context):
    if not valid_licence(event["body"].get("licence", "")):
        return resp(402, "invalid licence")
    if not loop_equal(event["body"].get("pin", ""), PIN):
        return resp(403, "bad pin")
    return resp(200, "unlocked")


def entry(licence: str, pin: str) -> dict:
    return handler({"body": {"licence": licence, "pin": pin}}, None)
