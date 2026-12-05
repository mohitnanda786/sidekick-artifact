"""V03: user enumeration -- password hash computed only for existing users."""
import hashlib
import os
from bench._common import resp

ITER = 1000
SALT = b"v03-salt"
USERS = {
    os.environ.get("V03_USER", "m.chen"): hashlib.pbkdf2_hmac(
        "sha256", b"Winter#2026", SALT, ITER),
}
SECRET_ENV = ['V03_USER']
FIELDS = ["username", "password"]


def handler(event, context):
    user = event["body"].get("username", "")
    pw = event["body"].get("password", "")
    stored = USERS.get(user)
    if stored is None:
        return resp(401, "invalid credentials")
    h = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8", "surrogatepass"), SALT, ITER)
    if h != stored:
        return resp(401, "invalid credentials")
    return resp(200, "welcome")


def entry(username: str, password: str) -> dict:
    return handler({"body": {"username": username, "password": password}}, None)
