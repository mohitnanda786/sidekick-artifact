"""Held-out advisories: harnesses generated AFTER PREREGISTRATION.md (commit e5d776a).

Same method as adv_build.py: the changed function is copied verbatim from each release
archive and wrapped with minimal stubs. Version pairs follow the code, not the advisory
ranges, where those are wrong (noted per spec). Nothing in the oracle or the verdict rule
may change for these targets.
Usage: ADV_DL=/path/to/archives python3 realtargets/heldout_build.py
"""
import ast
import os

from adv_build import COMMON, HEADER, as_method, extract  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
SPECS = {}


def spec(key, cve, pkg, vuln, fixed, kind, note=""):
    def deco(fn):
        SPECS[key] = dict(cve=cve, pkg=pkg, vuln=vuln, fixed=fixed, kind=kind, note=note, build=fn)
        return fn
    return deco


GRADIO_STUBS = '''import secrets
APP_USER = "admin"   # public: the username of a password-protected demo
APP_PASS = os.environ.get("RC_GRADIO_PASS", "Demo-Pa55-8zKq")
ANALYTICS_KEY = os.environ.get("RC_GRADIO_AKEY", "ak-3f9QxL7mWt2Z")
class status:
    HTTP_302_FOUND = 302
class HTTPException(Exception):
    def __init__(self, status_code=None, detail=None):
        self.status_code = status_code
class JSONResponse:
    def __init__(self, content=None, status_code=200):
        self.status_code = status_code
    def set_cookie(self, **kw):
        pass
class RedirectResponse(JSONResponse):
    def __init__(self, url=None, status_code=302):
        self.status_code = status_code
class _App:
    auth = {APP_USER: APP_PASS}
    tokens = {}
    cookie_id = "c1"
    analytics_key = ANALYTICS_KEY
    monitoring_enabled = analytics_enabled = True
    def get_blocks(self):
        return None
app = _App()
class _Blocks:
    enable_monitoring = True
blocks = _Blocks()
def Depends():
    return None
OAuth2PasswordRequestForm = object
def compare_passwords_securely(input_password, correct_password):   # gradio.utils, verbatim
    return hmac.compare_digest(input_password.encode(), correct_password.encode())
class _Form:
    def __init__(self, u, p):
        self.username, self.password = u, p
'''


@spec("gradio_login", "CVE-2024-1729", "gradio", "4.19.0", "4.19.2", "string-compare",
      "advisory lists 4.19.1 as affected, but 4.19.1 already contains the fix")
def b_gradio_login(ver):
    code, prov = extract("gradio", ver, "gradio/routes.py", "login")
    body = COMMON + GRADIO_STUBS + "\n" + code + '''


FIELDS = ["username", "password"]
SEEDS = [["admin", "password"], ["", ""], ["user", "123456"]]
DIRECT = {"near": [APP_USER, APP_PASS[:-1] + "#"], "far": [APP_USER, "#" * len(APP_PASS)]}


def entry(username: str, password: str) -> dict:
    try:
        r = login(_Form(username, password))
        return {"status": r.status_code}
    except HTTPException as e:
        return {"status": e.status_code}
'''
    return body, prov


@spec("gradio_analytics", "CVE-2024-47869", "gradio", "4.36.0", "4.40.0", "string-compare",
      "advisory lists fixed=4.44.0, but 4.40.0-4.43.0 already compare securely; 4.36.0 uses ==")
def b_gradio_analytics(ver):
    code, prov = extract("gradio", ver, "gradio/routes.py", "analytics_dashboard")
    body = COMMON + GRADIO_STUBS + '''import asyncio
def mount_gradio_app(*a, **k):
    pass
''' + "\n" + code + '''


FIELDS = ["key"]
SEEDS = [["key"], [""], ["0000"]]
DIRECT = {"near": [ANALYTICS_KEY[:-1] + "#"], "far": ["#" * len(ANALYTICS_KEY)]}


def entry(key: str) -> dict:
    try:
        r = asyncio.run(analytics_dashboard(key))
        return {"status": r.status_code}
    except HTTPException as e:
        return {"status": e.status_code}
'''
    return body, prov


@spec("vantage6", "GHSA (vantage6-server <4.2.0)", "vantage6-server", "4.1.3", "4.2.0", "user-enum")
def b_vantage6(ver):
    code, prov = extract("vantage6-server", ver, "vantage6/server/resource/common/auth_helper.py", "user_login")
    body = COMMON + '''import datetime as dt
import logging
from http import HTTPStatus
import bcrypt
log = logging.getLogger("rc_ho_vantage6")
DEFAULT_MAX_FAILED_ATTEMPTS = 5
DEFAULT_INACTIVATION_MINUTES = 15
USERNAME = os.environ.get("RC_V6_USER", "researcher.ops")
_HASH = bcrypt.hashpw(b"correct horse", bcrypt.gensalt(4))   # work factor lowered for both paths
class User:
    _db = {}
    def __init__(self, username):
        self.username, self.failed_login_attempts, self.last_login_attempt = username, 0, None
    @classmethod
    def username_exists(cls, username):
        return username in cls._db
    @classmethod
    def get_by_username(cls, username):
        return cls._db[username]
    @classmethod
    def get_first_user(cls):
        return next(iter(cls._db.values()))
    def is_blocked(self, max_failed, minutes):
        return False, 0
    def check_password(self, pw):
        return bcrypt.checkpw(pw.encode("utf-8", "replace")[:72], _HASH)
    def save(self):
        pass
User._db = {"root": User("root"), USERNAME: User(USERNAME)}   # first user is a public admin account
Mail = object
def notify_user_blocked(*a, **k):
    pass
class Thread:   # 4.2.0 hands failed-login bookkeeping to a thread; it does not delay the response
    def __init__(self, target=None, args=()):
        pass
    def start(self):
        pass
def __handle_failed_login(*a):
    pass
class _CA:
    def _get_current_object(self):
        return None
current_app = _CA()
class _Req:
    access_route = ["127.0.0.1"]
request = _Req()
''' + "\n" + code + '''


FIELDS = ["username", "password"]
SEEDS = [["admin", "admin"], ["", ""], ["user", "password"]]
DIRECT = {"near": [USERNAME, "wrong"], "far": ["nobody.ops", "wrong"]}


def entry(username: str, password: str) -> dict:
    r, status = user_login({}, username, password, None)
    for u in User._db.values():
        u.failed_login_attempts = 0
    return {"status": int(status)}
'''
    return body, prov


def main():
    for key, s in SPECS.items():
        for which in ("vuln", "fixed"):
            ver = s[which]
            body, prov = s["build"](ver)
            name = f"rc_ho_{key}_{which}"
            out = HEADER.format(cve=s["cve"], kind=s["kind"], pkg=s["pkg"], ver=ver, which=which, prov=prov)
            out += f'TRACE_PACKAGES = []\nADVISORY = {{"cve": "{s["cve"]}", "pkg": "{s["pkg"]}", "version": "{ver}", "which": "{which}", "kind": "{s["kind"]}", "heldout": True, "note": "{s["note"]}"}}\n'
            out += body
            ast.parse(out)
            open(os.path.join(HERE, name + ".py"), "w").write(out)
            print(name)


if __name__ == "__main__":
    main()
