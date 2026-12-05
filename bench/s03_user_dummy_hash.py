"""S03 (safe control for V03): unknown users are hashed against a dummy value."""
import hashlib
import hmac
import os
from bench._common import resp

ITER = 1000
SALT = b"v03-salt"
USERS = {
    os.environ.get("S03_USER", "m.chen"): hashlib.pbkdf2_hmac(
        "sha256", b"Winter#2026", SALT, ITER),
}
DUMMY = hashlib.pbkdf2_hmac("sha256", b"dummy", SALT, ITER)
SECRET_ENV = ['S03_USER']
FIELDS = ["username", "password"]


def handler(event, context):
    user = event["body"].get("username", "")
    pw = event["body"].get("password", "")
    stored = USERS.get(user, DUMMY)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8", "surrogatepass"), SALT, ITER)
    ok = hmac.compare_digest(h, stored) and user in USERS
    if not ok:
        return resp(401, "invalid credentials")
    return resp(200, "welcome")


def entry(username: str, password: str) -> dict:
    return handler({"body": {"username": username, "password": password}}, None)
